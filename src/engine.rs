use crate::{
    config::{Protocol, Proxy},
    socks::{self, Request, Target},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use socket2::{Domain, Protocol as SocketProtocol, SockRef, Socket, Type};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket, lookup_host},
};

pub const MARK: u32 = 0x504d;

async fn addresses(target: &Target) -> Result<Vec<SocketAddr>> {
    match target {
        Target::Ip(address) => Ok(vec![*address]),
        Target::Domain(host, port) => Ok(lookup_host((host.as_str(), *port))
            .await
            .context("DNS lookup failed")?
            .collect()),
    }
}

async fn tcp(address: SocketAddr, tun: bool) -> Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if tun {
        SockRef::from(&socket)
            .set_mark(MARK)
            .context("Could not mark the outbound TCP socket")?;
    }
    Ok(socket.connect(address).await?)
}

async fn tcp_target(target: &Target, tun: bool) -> Result<TcpStream> {
    let mut last_error = None;
    for address in addresses(target).await? {
        match tcp(address, tun).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No addresses available for TCP")))
}

async fn udp(address: SocketAddr, tun: bool) -> Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(SocketProtocol::UDP),
    )?;
    socket.set_nonblocking(true)?;
    if tun {
        socket
            .set_mark(MARK)
            .context("Could not mark the outbound UDP socket")?;
    }
    let local_address = if address.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    };
    socket.bind(&local_address.into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(address).await?;
    Ok(socket)
}

fn auth(proxy: &Proxy) -> Option<(&str, &str)> {
    proxy.username.as_deref().zip(proxy.password.as_deref())
}

async fn http_connect(stream: &mut TcpStream, target: &Target, proxy: &Proxy) -> Result<()> {
    let authority = target.to_string();
    ensure!(
        authority.bytes().all(|byte| byte.is_ascii_graphic()),
        "Invalid HTTP CONNECT address"
    );
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((username, password)) = auth(proxy) {
        let credentials = STANDARD.encode(format!("{username}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    // Read exactly the response headers so tunneled data stays in the socket.
    let mut response = Vec::new();
    loop {
        ensure!(
            response.len() < 16384,
            "HTTP proxy response headers exceed 16 KiB"
        );
        response.push(stream.read_u8().await?);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let status = response
        .split(|&byte| byte == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .context("Invalid HTTP proxy response")?;
    let mut fields = status.split_whitespace();
    ensure!(
        matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")),
        "Invalid HTTP proxy response"
    );
    let code = fields.next().and_then(|code| {
        if code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_digit()) {
            code.parse::<u16>().ok()
        } else {
            None
        }
    });
    let code = code.context("Invalid HTTP proxy status code")?;
    ensure!(
        (200..300).contains(&code),
        "HTTP proxy rejected CONNECT (status {code})"
    );
    Ok(())
}

pub async fn connect(target: &Target, proxy: Option<&Proxy>, tun: bool) -> Result<TcpStream> {
    let Some(proxy) = proxy else {
        return tcp_target(target, tun).await;
    };
    let mut stream = tcp(SocketAddr::new(proxy.server, proxy.port), tun).await?;
    match proxy.protocol {
        Protocol::Socks5 => {
            socks::request(&mut stream, &Request::Connect(target.clone()), auth(proxy)).await?;
        }
        Protocol::Http => {
            http_connect(&mut stream, target, proxy).await?;
        }
    }
    Ok(stream)
}

pub struct Datagram {
    socket: UdpSocket,
    association: Option<Association>,
}

struct Association {
    control: TcpStream,
    target: Target,
}

impl Datagram {
    pub async fn open(target: &Target, proxy: Option<&Proxy>, tun: bool) -> Result<Self> {
        let Some(proxy) = proxy else {
            let mut last_error = None;
            for address in addresses(target).await? {
                match udp(address, tun).await {
                    Ok(socket) => {
                        return Ok(Self {
                            socket,
                            association: None,
                        });
                    }
                    Err(error) => last_error = Some(error),
                }
            }
            return Err(
                last_error.unwrap_or_else(|| anyhow::anyhow!("No addresses available for UDP"))
            );
        };
        ensure!(
            proxy.protocol == Protocol::Socks5,
            "HTTP CONNECT does not support UDP"
        );
        let mut control = tcp(SocketAddr::new(proxy.server, proxy.port), tun).await?;
        let unspecified = if proxy.server.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0; 8], 0))
        };
        let bound = socks::request(
            &mut control,
            &Request::Associate(Target::Ip(unspecified)),
            auth(proxy),
        )
        .await?;
        let mut relay = addresses(&bound)
            .await?
            .into_iter()
            .next()
            .context("SOCKS5 proxy did not supply a UDP relay address")?;
        if relay.ip().is_unspecified() {
            relay.set_ip(proxy.server);
        }
        ensure!(relay.port() != 0, "SOCKS5 proxy returned UDP port zero");

        let socket = udp(relay, tun).await?;
        Ok(Self {
            socket,
            association: Some(Association {
                control,
                target: target.clone(),
            }),
        })
    }

    pub async fn send(&self, data: &[u8]) -> Result<()> {
        if let Some(association) = &self.association {
            let packet = socks::encode_udp(&association.target, data)?;
            tokio::select! {
                result = self.socket.send(&packet) => {
                    ensure!(result? == packet.len(), "Partial UDP send");
                }
                result = association.control_closed() => { result?; }
            }
        } else {
            ensure!(
                self.socket.send(data).await? == data.len(),
                "Partial UDP send"
            );
        }
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let Some(association) = &self.association else {
            return Ok(self.socket.recv(buf).await?);
        };
        let mut packet = vec![0; 65535];
        loop {
            let length = tokio::select! {
                result = self.socket.recv(&mut packet) => result?,
                result = association.control_closed() => {
                    result?;
                    unreachable!();
                }
            };
            let Ok((source, payload)) = socks::decode_udp(&packet[..length]) else {
                continue;
            };
            if !response_from(&association.target, &source) {
                continue;
            }
            ensure!(payload.len() <= buf.len(), "UDP datagram too large");
            buf[..payload.len()].copy_from_slice(payload);
            return Ok(payload.len());
        }
    }
}

impl Association {
    async fn control_closed(&self) -> Result<()> {
        loop {
            self.control.readable().await?;
            match self.control.try_read(&mut [0]) {
                Ok(_) => bail!("SOCKS5 UDP ASSOCIATE control connection closed or invalid"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn response_from(target: &Target, source: &Target) -> bool {
    match (target, source) {
        (Target::Ip(expected), Target::Ip(actual)) => {
            expected.ip().to_canonical() == actual.ip().to_canonical()
                && expected.port() == actual.port()
        }
        (Target::Domain(expected, port), Target::Domain(actual, actual_port)) => {
            expected.eq_ignore_ascii_case(actual) && port == actual_port
        }
        // The proxy can resolve the domain remotely and report its IP address.
        (Target::Domain(_, port), Target::Ip(actual)) => {
            *port == actual.port() && !actual.ip().is_unspecified()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn direct_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::Ip(listener.local_addr().unwrap());
        let mut client = connect(&target, None, false).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        client.write_all(b"test").await.unwrap();
        let mut data = [0; 4];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"test");
    }

    #[tokio::test]
    async fn direct_udp() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Target::Ip(server.local_addr().unwrap());
        let client = Datagram::open(&target, None, false).await.unwrap();
        client.send(b"test").await.unwrap();
        let mut data = [0; 4];
        let (length, sender) = server.recv_from(&mut data).await.unwrap();
        assert_eq!(length, 4);
        server.send_to(&data, sender).await.unwrap();
        assert_eq!(client.recv(&mut data).await.unwrap(), 4);
        assert_eq!(&data, b"test");
    }

    #[tokio::test]
    async fn http_auth_and_first_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = Proxy {
            name: "test".into(),
            protocol: Protocol::Http,
            server: address.ip(),
            port: address.port(),
            username: Some("user".into()),
            password: Some("pass".into()),
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("CONNECT example.test:443 HTTP/1.1\r\n"));
            assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
                .await
                .unwrap();
        });

        let target = Target::Domain("example.test".into(), 443);
        let mut stream = connect(&target, Some(&proxy), false).await.unwrap();
        let mut data = [0; 5];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hello");
        server.await.unwrap();
        assert!(Datagram::open(&target, Some(&proxy), false).await.is_err());
    }
}
