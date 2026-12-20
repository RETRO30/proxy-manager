use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{
    config::{Config, Protocol, Proxy},
    journal::Events,
    process,
    socks::Target,
};
use tokio::sync::Semaphore;

#[derive(Clone, Copy)]
pub enum Inbound {
    Socks5,
    TunTcp,
    TunUdp,
}

#[derive(Clone, Copy)]
pub struct Source {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub inbound: Inbound,
}

pub struct Router {
    pub config: Config,
    pub tcp_limit: Arc<Semaphore>,
    pub udp_limit: Arc<Semaphore>,
    lookup_limit: Arc<Semaphore>,
    logs: Events,
}

static NEXT_FLOW: AtomicU64 = AtomicU64::new(1);

pub struct Route<'a> {
    pub id: u64,
    pub proxy: Option<&'a Proxy>,
}

impl Router {
    pub fn new(config: Config, logs: Events) -> Self {
        Self {
            config,
            logs,
            tcp_limit: Arc::new(Semaphore::new(512)),
            udp_limit: Arc::new(Semaphore::new(512)),
            lookup_limit: Arc::new(Semaphore::new(4)),
        }
    }

    pub fn log(&self, message: String) {
        self.logs.send(message);
    }

    pub async fn route(&self, src: Source, target: &Target, protocol: &str) -> Route<'_> {
        let exe = self.lookup(src).await;
        self.decide(src, target, protocol, exe.as_deref(), None)
    }

    fn uses_processes(&self) -> bool {
        self.config.rules.iter().any(|r| !r.process.is_empty())
    }

    pub async fn lookup(&self, src: Source) -> Option<PathBuf> {
        if self.uses_processes() {
            let permit = self
                .lookup_limit
                .clone()
                .acquire_owned()
                .await
                .expect("process lookup semaphore is never closed");
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                process::lookup(
                    src.local,
                    src.remote,
                    matches!(src.inbound, Inbound::TunUdp),
                )
            })
            .await
            .unwrap_or_default()
        } else {
            None
        }
    }

    pub fn decide(
        &self,
        src: Source,
        target: &Target,
        protocol: &str,
        executable: Option<&Path>,
        host: Option<&str>,
    ) -> Route<'_> {
        let (name, rule) = select_with_host(&self.config, target, executable, host);
        let app = executable
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
            .unwrap_or(if self.uses_processes() {
                "unknown"
            } else {
                "unchecked"
            });
        let inbound = match src.inbound {
            Inbound::Socks5 => "SOCKS5",
            Inbound::TunTcp | Inbound::TunUdp => "TUN",
        };
        let id = NEXT_FLOW.fetch_add(1, Ordering::Relaxed);
        let reason = rule.map_or_else(|| "default".to_owned(), |index| format!("rule={index}"));
        let proxy = if name == "direct" {
            None
        } else {
            Some(
                self.config
                    .proxies
                    .iter()
                    .find(|p| p.name == name)
                    .expect("outbound validated when loading TOML"),
            )
        };
        let kind = match proxy.map(|p| p.protocol) {
            Some(Protocol::Socks5) => "socks5",
            Some(Protocol::Http) => "http",
            None => "direct",
        };
        let hint = host.map(|h| format!(" host={h}")).unwrap_or_default();
        self.log(format!(
            "#{id} {inbound} {protocol} {} -> {target} app={app} {reason} outbound={name} type={kind}{hint}",
            src.local
        ));
        Route { id, proxy }
    }
}

// Match the complete ASCII hostname. A star can span labels, including dots.
// On a mismatch, extend only the most recent star. No recursion or regex compilation.
fn matches_domain(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').as_bytes();
    let host = host.trim_end_matches('.').as_bytes();
    let (mut p, mut h) = (0, 0);
    let mut star = None;
    while h < host.len() {
        if pattern.get(p) == Some(&b'*') {
            p += 1;
            star = Some((p, h));
        } else if pattern
            .get(p)
            .is_some_and(|c| c.eq_ignore_ascii_case(&host[h]))
        {
            p += 1;
            h += 1;
        } else if let Some((resume, end)) = &mut star {
            *end += 1;
            p = *resume;
            h = *end;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

// An earlier process or IP match makes waiting for a client message unnecessary.
pub fn needs_host(config: &Config, target: &Target, exe: Option<&Path>) -> bool {
    let Some(first) = config.rules.iter().position(|r| !r.domain.is_empty()) else {
        return false;
    };
    let (_, matched) = select(config, target, exe);
    matched.is_none_or(|number| first + 1 < number)
}

fn select<'a>(config: &'a Config, target: &Target, exe: Option<&Path>) -> (&'a str, Option<usize>) {
    select_with_host(config, target, exe, None)
}

fn select_with_host<'a>(
    config: &'a Config,
    target: &Target,
    exe: Option<&Path>,
    hint: Option<&str>,
) -> (&'a str, Option<usize>) {
    let host = match target {
        Target::Domain(host, _) => Some(host.as_str()),
        Target::Ip(_) => hint,
    };
    for (index, rule) in config.rules.iter().enumerate() {
        let matches_app = exe.is_some_and(|path| {
            rule.process
                .iter()
                .any(|p| path == Path::new(p) || path.file_name() == Some(p.as_ref()))
        });
        let matches_target = match target {
            Target::Ip(addr) => rule
                .ip_cidr
                .iter()
                .any(|net| net.contains(&addr.ip().to_canonical())),
            Target::Domain(..) => false,
        };
        let matches_host = host.is_some_and(|h| rule.domain.iter().any(|p| matches_domain(p, h)));
        if matches_app || matches_target || matches_host {
            return (&rule.outbound, Some(index + 1));
        }
    }
    (&config.default, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_match_and_fallback() {
        let cfg = Config::parse(
            r#"
default = "outside"
[[proxies]]
name = "outside"
protocol = "socks5"
server = "192.0.2.1"
port = 1080
[[rules]]
process = ["curl", "/opt/bin/browser"]
outbound = "outside"
[[rules]]
ip_cidr = ["10.0.0.0/8", "2001:db8::/32"]
outbound = "direct"
[[rules]]
domain = ["example.org", "*.cdn.test", "api-*.example.net"]
outbound = "direct"
[[rules]]
domain = ["*"]
outbound = "outside"
"#,
        )
        .unwrap();
        for address in ["10.0.0.1:42", "[2001:db8::10]:42"] {
            let target = Target::Ip(address.parse().unwrap());
            assert_eq!(select(&cfg, &target, None), ("direct", Some(2)));
            for app in ["/usr/bin/curl", "/opt/bin/browser"] {
                assert_eq!(
                    select(&cfg, &target, Some(Path::new(app))),
                    ("outside", Some(1))
                );
            }
            assert_eq!(
                select(&cfg, &target, Some(Path::new("/usr/bin/browser"))),
                ("direct", Some(2))
            );
        }
        let domain = |s: &str| Target::Domain(s.into(), 80);
        for host in [
            "EXAMPLE.org.",
            "a.cdn.test",
            "a.b.cdn.test",
            "api-eu.example.net",
        ] {
            assert_eq!(select(&cfg, &domain(host), None), ("direct", Some(3)));
        }
        for host in [
            "notexample.org",
            "a.example.org",
            "cdn.test",
            "a.cdn.test.net",
        ] {
            assert_eq!(select(&cfg, &domain(host), None), ("outside", Some(4)));
        }
        assert_eq!(
            select(&cfg, &Target::Ip("192.0.2.3:80".parse().unwrap()), None),
            ("outside", None)
        );
    }

    #[test]
    fn local_proxy_exception_follows_the_executable_across_server_changes() {
        let cfg = Config::parse(
            r#"
default = "local"
[[proxies]]
name = "local"
protocol = "socks5"
server = "127.0.0.1"
port = 2080
[[rules]]
process = ["/usr/lib/sota-connect/sotavpn", "/usr/libexec/sota-connect/kittend"]
outbound = "direct"
"#,
        )
        .unwrap();
        for server in ["192.0.2.1:443", "198.51.100.2:443", "[2001:db8::1]:443"] {
            let target = Target::Ip(server.parse().unwrap());
            for exe in [
                "/usr/lib/sota-connect/sotavpn",
                "/usr/libexec/sota-connect/kittend",
            ] {
                assert_eq!(
                    select(&cfg, &target, Some(Path::new(exe))),
                    ("direct", Some(1))
                );
            }
            for other in [None, Some(Path::new("/usr/bin/kittend"))] {
                assert_eq!(select(&cfg, &target, other), ("local", None));
            }
        }
    }

    #[test]
    fn tun_host_preserves_rule_order_and_ip_fallback() {
        let cfg = Config::parse(
            r#"
default = "direct"
[[rules]]
process = ["kittend"]
outbound = "direct"
[[rules]]
domain = ["example.test", "*.example.test"]
outbound = "direct"
[[rules]]
ip_cidr = ["192.0.2.0/24"]
outbound = "direct"
"#,
        )
        .unwrap();
        let ip = Target::Ip("192.0.2.7:443".parse().unwrap());
        let app = Some(Path::new("/usr/bin/kittend"));
        let host = Some("www.example.test");
        assert!(!needs_host(&cfg, &ip, app));
        assert!(needs_host(&cfg, &ip, None));
        assert_eq!(select_with_host(&cfg, &ip, app, host).1, Some(1));
        assert_eq!(select_with_host(&cfg, &ip, None, host).1, Some(2));
        assert_eq!(
            select_with_host(&cfg, &ip, None, Some("other.test")).1,
            Some(3)
        );
        assert_eq!(select(&cfg, &ip, None).1, Some(3));
    }

    #[test]
    fn stars_can_match_empty_strings_and_multiple_parts() {
        assert!(matches_domain("a*b*c.example.", "abC.example"));
        assert!(matches_domain("a*B*c.*", "aaabbcc.example"));
        assert!(!matches_domain("a*b*c.example", "a.b.example"));
        assert!(!matches_domain("*.example", "example"));
    }
}
