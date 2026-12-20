use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "enabled")]
    pub tun: bool,
    #[serde(default = "enabled")]
    pub tun_ipv6: bool,
    pub default: String,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub name: String,
    pub protocol: Protocol,
    pub server: IpAddr,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Socks5,
    Http,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub ip_cidr: Vec<IpNet>,
    #[serde(default)]
    pub process: Vec<String>,
    pub outbound: String,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 1080))
}

fn enabled() -> bool {
    true
}

pub(crate) fn valid_domain(domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| anyhow::anyhow!("Cannot read configuration ({})", error.kind()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        // TOML errors can include the source line and its credentials.
        let config: Self = toml::from_str(raw).map_err(|err: toml::de::Error| {
            let at = err
                .span()
                .map(|span| {
                    let line = raw.as_bytes()[..span.start.min(raw.len())]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count()
                        + 1;
                    format!(" (line {line})")
                })
                .unwrap_or_default();
            anyhow::anyhow!("Invalid TOML, key or value type{at}")
        })?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.listen.ip().is_loopback(),
            "listen must use a loopback address"
        );
        ensure!(self.listen.port() != 0, "listen must use a nonzero port");
        let mut outbounds = HashSet::from(["direct"]);
        for (index, proxy) in self.proxies.iter().enumerate() {
            let number = index + 1;
            ensure!(
                !proxy.name.is_empty()
                    && proxy.name.trim() == proxy.name
                    && !proxy.name.chars().any(char::is_control),
                "Invalid name for proxy {number}"
            );
            ensure!(
                outbounds.insert(proxy.name.as_str()),
                "Proxy {number} uses a duplicate or reserved name"
            );
            ensure!(proxy.port != 0, "Proxy {number} must use a nonzero port");
            let address = proxy.server.to_canonical();
            ensure!(
                !address.is_unspecified() && !address.is_multicast(),
                "Specify a server IP address for proxy {number}"
            );
            let local = address == self.listen.ip();
            ensure!(
                !(local && proxy.port == self.listen.port()),
                "Proxy {number} points to the local SOCKS5 listener"
            );
            ensure!(
                proxy.username.is_some() == proxy.password.is_some(),
                "Provide both username and password for proxy {number}"
            );
            for credential in [&proxy.username, &proxy.password].into_iter().flatten() {
                ensure!(
                    !credential.is_empty()
                        && credential.len() <= 255
                        && !credential.chars().any(char::is_control),
                    "Invalid credentials for proxy {number}"
                );
            }
            ensure!(
                proxy.protocol != Protocol::Http
                    || !proxy
                        .username
                        .as_ref()
                        .is_some_and(|username| username.contains(':')),
                "HTTP username for proxy {number} contains a colon"
            );
        }
        ensure!(
            outbounds.contains(self.default.as_str()),
            "Unknown default outbound"
        );
        for (index, rule) in self.rules.iter().enumerate() {
            let number = index + 1;
            ensure!(
                outbounds.contains(rule.outbound.as_str()),
                "Unknown outbound in rule {number}"
            );
            ensure!(
                [
                    rule.domain.is_empty(),
                    rule.ip_cidr.is_empty(),
                    rule.process.is_empty()
                ]
                .into_iter()
                .filter(|empty| !*empty)
                .count()
                    == 1,
                "Rule {number} must specify exactly one condition type"
            );
            for pattern in &rule.domain {
                ensure!(
                    valid_domain(&pattern.replace('*', "a")),
                    "Invalid domain pattern in rule {number}"
                );
            }
            for process in &rule.process {
                let path = Path::new(process);
                ensure!(
                    !process.is_empty()
                        && !process.chars().any(char::is_control)
                        && path.file_name().is_some()
                        && (path.is_absolute() || !process.contains('/')),
                    "Invalid executable path in rule {number}"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_example() {
        let config = Config::parse("default = 'direct'").unwrap();
        assert_eq!(config.listen, default_listen());
        assert!(config.tun);
        assert!(config.tun_ipv6);
        assert!(
            !Config::parse("default = 'direct'\ntun_ipv6 = false")
                .unwrap()
                .tun_ipv6
        );
        assert!(Config::parse(include_str!("../config.example.toml")).is_ok());
    }

    #[test]
    fn rejects_invalid_configuration() {
        for raw in [
            "default = 'missing'",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\ndomain_suffix = ['example.org']",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\ndomain = ['*..org']",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\ndomain = ['*example.org:443']",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\ndomain = ['']",
            "default = 'direct'\n[[rules]]\nprocess = ['bin/app']\noutbound = 'direct'",
            "default = 'direct'\n[[proxies]]\nname = 'local'\nprotocol = 'socks5'\nserver = '127.0.0.1'\nport = 1080",
            "default = 'direct'\n[[proxies]]\nname = 'x'\nprotocol = 'socks5'\nserver = '192.0.2.1'\nport = 1080\npassword = 'secret'",
            "default = 'direct'\nlisten = '0.0.0.0:1080'",
            "default = 'direct'\nlisten = '127.0.0.1:0'",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\ndomain = ['example.com']\nip_cidr = ['192.0.2.0/24']",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\nip_cidr = ['192.0.2.0/42']",
            "default = 'direct'\n[[rules]]\noutbound = 'direct'\ndomain = ['https://example.com']",
            "default = 'direct'\n[[proxies]]\nname = 'direct'\nprotocol = 'socks5'\nserver = '192.0.2.1'\nport = 1081",
            "default = 'direct'\n[[proxies]]\nname = 'test'\nprotocol = 'http'\nserver = 'localhost'\nport = 1080",
            "default = 'direct'\n[[proxies]]\nname = 'test'\nprotocol = 'http'\nserver = '192.0.2.1'\nport = 0",
        ] {
            assert!(Config::parse(raw).is_err());
        }
    }

    #[test]
    fn errors_do_not_include_credentials() {
        let raw = "default = 'direct'\n[[proxies]]\npassword = 'secret-password'\nunknown = 'secret-value'";
        let Err(error) = Config::parse(raw) else {
            panic!("expected error")
        };
        assert!(!format!("{error:?}").contains("secret"));
    }
}
