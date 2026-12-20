//! Inspect only the first client message. The caller forwards every byte unchanged.
use std::{io, net::IpAddr, time::Duration};

use rustls::server::Acceptor;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::timeout,
};

use crate::config::valid_domain;

const MAX_PREFIX: u64 = 32 * 1024;
const WAIT: Duration = Duration::from_millis(500);

#[derive(Default)]
pub struct Prefix {
    pub bytes: Vec<u8>,
    pub host: Option<String>,
}

fn hostname(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    (valid_domain(value) && name.parse::<IpAddr>().is_err()).then(|| name.to_ascii_lowercase())
}

fn http_host(headers: &[httparse::Header<'_>]) -> Option<String> {
    let mut hosts = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let value = std::str::from_utf8(hosts.next()?.value).ok()?;
    if hosts.next().is_some() {
        return None;
    }
    let name = match value.split_once(':') {
        Some((host, port)) => {
            port.parse::<u16>().ok()?;
            host
        }
        None => value,
    };
    hostname(name)
}

async fn inspect(
    stream: &mut (impl AsyncRead + Unpin),
    bytes: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    let mut reader = stream.take(MAX_PREFIX);
    let mut tls = Acceptor::default();
    loop {
        let start = bytes.len();
        if reader.read_buf(bytes).await? == 0 {
            return Ok(None);
        }
        match bytes[0] {
            0x16 => {
                let mut input = &bytes[start..];
                while !input.is_empty() {
                    if !matches!(tls.read_tls(&mut input), Ok(n) if n > 0) {
                        return Ok(None);
                    }
                    match tls.accept() {
                        Ok(None) => {}
                        Ok(Some(hello)) => {
                            return Ok(hello.client_hello().server_name().and_then(hostname));
                        }
                        Err(_) => return Ok(None),
                    }
                }
            }
            b'A'..=b'Z' => {
                let mut headers = [httparse::EMPTY_HEADER; 96];
                let mut request = httparse::Request::new(&mut headers);
                match request.parse(bytes) {
                    Ok(httparse::Status::Partial) => {}
                    Ok(httparse::Status::Complete(_)) => return Ok(http_host(request.headers)),
                    Err(_) => return Ok(None),
                }
            }
            _ => return Ok(None),
        }
    }
}

pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Prefix> {
    // Keep the bytes outside the timed future so a timeout cannot consume the prefix.
    let mut bytes = Vec::with_capacity(4096);
    let host = timeout(WAIT, inspect(stream, &mut bytes))
        .await
        .unwrap_or(Ok(None))?;
    Ok(Prefix { bytes, host })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn parses_split_http_request_without_losing_data() {
        let (mut client, mut server) = tokio::io::duplex(128);
        let first = b"GET / HTTP/1.1\r\nhOsT: Www.Ex";
        let last = b"ample.ORG:80\r\n\r\nbody";
        client.write_all(first).await.unwrap();
        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            client.write_all(last).await.unwrap();
        });
        let result = read(&mut server).await.unwrap();
        writer.await.unwrap();
        assert_eq!(result.host.as_deref(), Some("www.example.org"));
        assert_eq!(result.bytes, [first.as_slice(), last].concat());
    }

    #[tokio::test]
    async fn invalid_or_missing_names_keep_original_bytes() {
        for data in [
            "GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 192.0.2.1:8080\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: bad@host.test\r\n\r\n",
            "\x16\x03\x01\x00\x04oops",
            "GET / HTTP/1.1\r\nHo",
            "opaque",
        ] {
            let prefix = read(&mut data.as_bytes()).await.unwrap();
            assert!(prefix.host.is_none());
            assert_eq!(prefix.bytes, data.as_bytes());
        }
    }

    #[tokio::test]
    async fn timeout_and_size_limit_preserve_partial_data() {
        let (mut client, mut server) = tokio::io::duplex(32);
        client.write_all(b"GET /").await.unwrap();
        let prefix = read(&mut server).await.unwrap();
        assert!(prefix.host.is_none());
        assert_eq!(prefix.bytes, b"GET /");
        let mut long = b"GET / HTTP/1.1\r\nX-Test: ".to_vec();
        long.resize(MAX_PREFIX as usize + 64, b'x');
        let mut stream = long.as_slice();
        let prefix = read(&mut stream).await.unwrap();
        assert!(prefix.host.is_none());
        assert_eq!(prefix.bytes.len(), MAX_PREFIX as usize);
        assert_eq!([prefix.bytes.as_slice(), stream].concat(), long);
    }
}
