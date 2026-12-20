use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use anyhow::{Result, bail, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(formatter),
            Self::Domain(host, port) => write!(formatter, "{host}:{port}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Connect(Target),
    Associate(Target),
}

const UNSPECIFIED: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

fn check_domain(domain: &[u8]) -> Result<()> {
    let labels = domain.strip_suffix(b".").unwrap_or(domain);
    ensure!(
        !labels.is_empty() && labels.len() <= 253,
        "Invalid SOCKS5 hostname"
    );
    for label in labels.split(|&byte| byte == b'.') {
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && label[0].is_ascii_alphanumeric()
                && label[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-'),
            "Invalid SOCKS5 hostname"
        );
    }
    Ok(())
}

fn encode_address(target: &Target, output: &mut Vec<u8>) -> Result<()> {
    let port = match target {
        Target::Ip(SocketAddr::V4(address)) => {
            output.push(1);
            output.extend(address.ip().octets());
            address.port()
        }
        Target::Ip(SocketAddr::V6(address)) => {
            output.push(4);
            output.extend(address.ip().octets());
            address.port()
        }
        Target::Domain(domain, port) => {
            check_domain(domain.as_bytes())?;
            output.extend([3, domain.len() as u8]);
            output.extend(domain.as_bytes());
            *port
        }
    };
    output.extend(port.to_be_bytes());
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    ensure!(input.len() >= count, "Truncated SOCKS5 address");
    let (value, rest) = input.split_at(count);
    *input = rest;
    Ok(value)
}

fn decode_address(input: &mut &[u8]) -> Result<Target> {
    let kind = take(input, 1)?[0];
    let (address, domain) = match kind {
        1 => {
            let bytes: [u8; 4] = take(input, 4)?.try_into()?;
            (Some(Ipv4Addr::from(bytes).into()), None)
        }
        4 => {
            let bytes: [u8; 16] = take(input, 16)?.try_into()?;
            (Some(Ipv6Addr::from(bytes).into()), None)
        }
        3 => {
            let length = usize::from(take(input, 1)?[0]);
            let bytes = take(input, length)?;
            check_domain(bytes)?;
            (None, Some(std::str::from_utf8(bytes)?.to_owned()))
        }
        _ => bail!("Unsupported SOCKS5 address type"),
    };
    let port = u16::from_be_bytes(take(input, 2)?.try_into()?);
    match (address, domain) {
        (Some(ip), _) => Ok(Target::Ip(SocketAddr::new(ip, port))),
        (_, Some(domain)) => Ok(Target::Domain(domain, port)),
        _ => unreachable!(),
    }
}

async fn read_address(stream: &mut TcpStream, kind: u8) -> Result<Target> {
    let mut bytes = vec![kind];
    let length = match kind {
        1 => 4,
        4 => 16,
        3 => {
            let length = stream.read_u8().await?;
            bytes.push(length);
            usize::from(length)
        }
        _ => bail!("Unsupported SOCKS5 address type"),
    };
    let offset = bytes.len();
    bytes.resize(offset + length + 2, 0);
    stream.read_exact(&mut bytes[offset..]).await?;
    decode_address(&mut bytes.as_slice())
}

pub async fn accept(stream: &mut TcpStream) -> Result<Request> {
    ensure!(stream.read_u8().await? == 5, "Unsupported SOCKS version");
    let count = stream.read_u8().await?;
    let mut methods = vec![0; usize::from(count)];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 255]).await?;
        bail!("SOCKS5 client requires authentication");
    }
    stream.write_all(&[5, 0]).await?;

    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        reply(stream, 1, UNSPECIFIED).await?;
        bail!("Invalid SOCKS5 request header");
    }
    if !matches!(header[1], 1 | 3) {
        reply(stream, 7, UNSPECIFIED).await?;
        bail!("Unsupported SOCKS5 command");
    }
    if !matches!(header[3], 1 | 3 | 4) {
        reply(stream, 8, UNSPECIFIED).await?;
        bail!("Unsupported SOCKS5 address type");
    }

    let target = match read_address(stream, header[3]).await {
        Ok(target) => target,
        Err(error) => {
            reply(stream, 8, UNSPECIFIED).await?;
            return Err(error);
        }
    };
    Ok(match header[1] {
        1 => Request::Connect(target),
        3 => Request::Associate(target),
        _ => unreachable!(),
    })
}

pub async fn reply(stream: &mut TcpStream, code: u8, addr: SocketAddr) -> Result<()> {
    let mut bytes = vec![5, code, 0];
    encode_address(&Target::Ip(addr), &mut bytes)?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub async fn request(
    stream: &mut TcpStream,
    request: &Request,
    auth: Option<(&str, &str)>,
) -> Result<Target> {
    let (command, target) = match request {
        Request::Connect(target) => (1, target),
        Request::Associate(target) => (3, target),
    };
    let mut bytes = vec![5, command, 0];
    encode_address(target, &mut bytes)?;
    let method = if auth.is_some() { 2 } else { 0 };
    if let Some((username, password)) = auth {
        ensure!(
            (1..=255).contains(&username.len()) && (1..=255).contains(&password.len()),
            "Invalid SOCKS5 credential length"
        );
    }

    stream.write_all(&[5, 1, method]).await?;
    let mut selection = [0; 2];
    stream.read_exact(&mut selection).await?;
    ensure!(
        selection == [5, method],
        "SOCKS5 proxy rejected the authentication method"
    );
    if let Some((username, password)) = auth {
        let mut credentials = vec![1, username.len() as u8];
        credentials.extend(username.as_bytes());
        credentials.push(password.len() as u8);
        credentials.extend(password.as_bytes());
        stream.write_all(&credentials).await?;
        stream.read_exact(&mut selection).await?;
        ensure!(selection == [1, 0], "SOCKS5 authentication failed");
    }
    stream.write_all(&bytes).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "Invalid SOCKS5 response");
    ensure!(
        header[1] == 0,
        "SOCKS5 proxy rejected the request (code {})",
        header[1]
    );
    read_address(stream, header[3]).await
}

pub fn encode_udp(target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    let mut packet = vec![0, 0, 0];
    encode_address(target, &mut packet)?;
    packet.extend(payload);
    Ok(packet)
}

pub fn decode_udp(mut packet: &[u8]) -> Result<(Target, &[u8])> {
    let header = take(&mut packet, 3)?;
    ensure!(header[..2] == [0, 0], "Invalid SOCKS5 UDP header");
    ensure!(header[2] == 0, "SOCKS5 UDP fragmentation is unsupported");
    let target = decode_address(&mut packet)?;
    Ok((target, packet))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn udp_roundtrip_and_validation() {
        for target in [
            Target::Ip("127.0.0.1:53".parse().unwrap()),
            Target::Ip("[::1]:53".parse().unwrap()),
            Target::Domain("test.example.".into(), 53),
        ] {
            let encoded = encode_udp(&target, b"data").unwrap();
            assert_eq!(decode_udp(&encoded).unwrap(), (target, b"data".as_slice()));
            for length in 0..encoded.len() - 4 {
                assert!(decode_udp(&encoded[..length]).is_err());
            }
            let mut fragment = encoded;
            fragment[2] = 1;
            assert!(decode_udp(&fragment).is_err());
        }
        for domain in ["", "bad name", "-", ".test", "example..", "tést", "host\n"] {
            assert!(encode_udp(&Target::Domain(domain.into(), 80), b"").is_err());
        }
    }

    #[tokio::test]
    async fn handshake_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Target::Domain("test.example".into(), 443);
        let expected = Request::Connect(target);
        let (client, ()) = tokio::join!(
            async {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                request(&mut stream, &expected, None).await.unwrap()
            },
            async {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert_eq!(accept(&mut stream).await.unwrap(), expected);
                reply(&mut stream, 0, addr).await.unwrap();
            }
        );
        assert_eq!(client, Target::Ip(addr));
    }

    #[tokio::test]
    async fn authenticated_associate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, _) = tokio::join!(
            async {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                request(
                    &mut stream,
                    &Request::Associate(Target::Ip(UNSPECIFIED)),
                    Some(("u", "p")),
                )
                .await
                .unwrap()
            },
            async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                stream.write_all(&[5, 2]).await.unwrap();
                let mut credentials = [0; 5];
                stream.read_exact(&mut credentials).await.unwrap();
                assert_eq!(credentials, [1, 1, b'u', 1, b'p']);
                stream.write_all(&[1, 0]).await.unwrap();
                let mut command = [0; 10];
                stream.read_exact(&mut command).await.unwrap();
                assert_eq!(command, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                reply(&mut stream, 0, addr).await.unwrap();
            }
        );
        assert_eq!(client, Target::Ip(addr));
    }
}
