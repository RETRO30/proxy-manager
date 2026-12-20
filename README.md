# proxy-manager

A Linux terminal application for routing traffic through SOCKS5, HTTP CONNECT or a direct connection. Start TUN and a local SOCKS5 listener together, or run the listener alone. Both inputs share the same routing rules. The network stack runs inside the Rust executable. TUN uses the system `ip` command from iproute2.

## Quick start

Build with stable Rust and Cargo. Try the local listener without privileges using a separate configuration file.

```sh
cargo build --release --locked
printf 'listen = "127.0.0.1:1080"\ntun = false\ndefault = "direct"\n' > demo.local.toml
./target/release/proxy-manager --check -c demo.local.toml
./target/release/proxy-manager -c demo.local.toml
```

Press **Space** to start. Applications can now use `socks5://127.0.0.1:1080`. The demo connects directly. The listener accepts unauthenticated connections from local users and binds only to loopback.

## Configure TUN

1. Copy [config.example.toml](config.example.toml) to `config.toml`. Replace the test proxy addresses and remove unused proxies and rules. Restrict files containing passwords to mode `0600`.
2. Run `./target/release/proxy-manager --check`. This validates TOML without connecting to proxies or changing routes.
3. TUN requires `/dev/net/tun`, IPv6 enabled, iproute2 and network administration privileges for the application and its `ip` subprocess. For a trusted local build, run `sudo ./target/release/proxy-manager -c config.toml`.
4. Start the network in the TUI. Disable other TUN clients for the first test. Changing routes can interrupt remote SSH sessions.

The default path is `./config.toml`. Pass a relative or absolute path with `-c` or `--config`. Restart the application to reload the configuration.

## Controls

| Action | Keyboard or mouse |
| --- | --- |
| Start or stop the network | Space, Enter or click the button |
| Scroll logs | ↑, ↓, PgUp, PgDn or mouse wheel |
| First or latest entry | Home or End |
| Stop and quit | q, Esc or Ctrl+C |

The interface uses the terminal palette and keeps the latest 1,000 messages in memory.

## Capture a diagnostic log

File logging is opt-in. To investigate a TUN issue, run the following command and press **Space**. Reproduce the problem, wait at least ten seconds for packet counters, then press **q**.

```sh
sudo ./target/release/proxy-manager -c config.toml --log-file "tun-$(date +%Y%m%d-%H%M%S).log"
```

The parent directory must exist. Each run creates a new file with mode `0600`. Existing paths are rejected. With sudo, root owns the file. The file grows until exit. Log entries contain addresses, domain names, executable names and outbound labels. Review them before sharing. The application does not log proxy credentials or traffic contents.

- Times use UTC with milliseconds. Follow a flow ID such as `#12` to connect a routing decision with a TCP connection, transfer summary, UDP reply or failure.
- `rule=2` means the second `[[rules]]` block matched. `default` means no rule matched. `app=unchecked` means the configuration has no process rules. `app=unknown` means lookup could not identify an owner.
- For TUN TCP, `host=www.example.org` shows the name detected in the first client message. The destination address still shows the original IP and port.
- TUN reports cumulative packet counts every ten seconds and on shutdown. `from_host` counts packets read from the TUN device. `to_host` counts packets written back. An unchanged `from_host` during a request is a reason to check policy routing. If it increases, inspect the matching flow and outbound errors.
- If the network event queue fills, the journal reports how many entries it dropped.

## Routing rules

```toml
listen = "127.0.0.1:1080"
tun = true
tun_ipv6 = true
default = "main"

[[proxies]]
name = "main"
protocol = "socks5"
server = "192.0.2.10"
port = 1080

[[rules]]
domain = ["example.org", "*.example.org", "api-*.example.net"]
outbound = "main"

[[rules]]
ip_cidr = ["192.168.0.0/16", "fd00::/8"]
outbound = "direct"

[[rules]]
process = ["curl", "/opt/browser/browser"]
outbound = "main"
```

`default` is required. Use a unique name for each proxy. The reserved name `direct` uses normal system routing outside this application's TUN. Set `server` to an IPv4 or IPv6 address without brackets. Set both `username` and `password` for authentication.

Rules run from top to bottom. Each rule has one condition list and one `outbound`. Any list entry can match. The first matching rule wins. Unmatched traffic uses `default`. Proxy failures never trigger automatic direct connections.

### Domain patterns

Use **`domain`** for both exact hostnames and patterns. Matching covers the entire hostname, ignores ASCII case and accepts a trailing dot. Each `*` matches zero or more characters, including dots. Use ASCII or Punycode hostnames without schemes, ports or paths.

| Pattern | Matches |
| --- | --- |
| `"example.org"` | Only `example.org` |
| `"*.example.org"` | Subdomains at any depth, excluding `example.org` itself |
| `"api-*.example.org"` | Names such as `api-eu.example.org` |
| `"*"` | Every connection with a known domain name |

Use `domain = ["example.org", "*.example.org"]` to cover both the base domain and its subdomains.

SOCKS5 clients can supply a hostname with `socks5h`. Such requests skip CIDR rules and use the system resolver for direct connections. SOCKS5 requests with an IP address skip domain rules.

For TUN TCP, the manager reads a visible TLS ClientHello server name (SNI) or an HTTP/1.x Host header when a domain rule could change the decision. An earlier matching process or CIDR rule skips this step. The first matching rule across all three kinds wins. The manager forwards bytes unchanged to the original IP and port through the selected outbound. It does not decrypt TLS, change DNS or switch routes for later requests on that connection.

Inspection waits up to 500 ms and reads at most 32 KiB. This may delay protocols where the server speaks first. If the name is missing, invalid or incomplete, routing continues with process rules, CIDRs and the default. Encrypted ClientHello can hide the intended name and expose only a public name. TUN UDP, including QUIC (HTTP/3), skips domain rules. Applications supply these names, so domain rules alone cannot enforce access restrictions.

### IP and application rules

- `ip_cidr` matches destination IPs. Use `/32` or `/128` for a single address.
- `process` matches an exact executable name or absolute path through `/proc/net`, `/proc/<pid>/fd` and `/proc/<pid>/exe`. A closed socket, ambiguous owner or restricted permissions can prevent a match. Evaluation then continues with the next rule. Scripts usually match their interpreter. SOCKS5 UDP uses the process that owns the TCP control connection.

### Avoid a loop with a local upstream

When TUN sends traffic to a SOCKS5 proxy running on the same machine, it can also capture the proxy's own outgoing connections. Add a rule for the executables that open those connections **before any other rule**. For example, Sota can run a desktop client and a separate network service.

```toml
[[rules]]
process = ["/usr/lib/sota-connect/sotavpn", "/usr/libexec/sota-connect/kittend"]
outbound = "direct"
```

Verify each path against `/proc/<pid>/exe` or the service's `ExecStart`. The exception covers all destinations for these executables even if the remote server changes IP. Other applications still follow the remaining rules. For Sota, check for `app=kittend rule=1 outbound=direct` on connections to the remote server. If ownership is unknown, the exception cannot match.

## Network behavior

| Outbound | TCP | UDP |
| --- | --- | --- |
| `direct` | Supported | Supported |
| `socks5` | CONNECT | Requires server support for UDP ASSOCIATE |
| `http` | HTTP CONNECT with optional Basic authentication | Rejected |

TUN handles outbound unicast TCP and UDP over IPv4 and IPv6. DNS traffic to external IPs follows the same rules. System DNS settings stay unchanged. When using an HTTP default, route UDP DNS to a UDP-capable SOCKS5 proxy or explicitly to `direct` by resolver IP. ICMP, multicast, IP fragmentation and SOCKS5 UDP fragmentation are unsupported. SOCKS5 and HTTP CONNECT do not themselves encrypt the connection to the proxy.

TUN creates a temporary interface with `198.18.0.1/32` and `fd50:4d::1/128`. Each address family uses a default route in table `20557` and a policy rule at priority `8900`. A conflicting table or priority prevents startup. Only unmarked locally generated traffic is selected. Loopback, transit packets, marked traffic and packets handled by higher-priority rules bypass capture. Outbound sockets use mark `0x504d`.

On networks with broken IPv6, set `tun_ipv6 = false` at the top level. While TUN is active, the manager omits its IPv6 address and default route. A temporary IPv6 policy rule at priority `8900` returns `Network is unreachable` for matching traffic, allowing clients to retry over IPv4. This leaves system IPv6 settings and the SOCKS5 listener unchanged. The default is `true`.

Stopping, quitting, SIGINT, SIGTERM and SIGHUP trigger cleanup. SIGKILL prevents automatic rule cleanup. Check `ip -4 rule show` and `ip -6 rule show` for leftover entries with priority `8900` and table `20557`. In IPv4-only mode the IPv6 rule shows `unreachable` and can keep blocking matching IPv6 traffic after a forced exit. After verifying that the manager has exited and the rule belongs to it, remove that rule with `sudo ip -6 rule del pref 8900 iif lo fwmark 0/0xffffffff unreachable`.

## Development checks

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --locked
python3 tests/smoke.py
python3 tests/tun.py
```

Python is only needed for integration tests. The first runs two TUI instances in pseudoterminals and checks SOCKS5 chaining, failure handling, domain masks, file logs and restart. The second uses `unshare` to exercise real TUN with dual-stack and IPv4-only routing, TCP/UDP, TLS SNI, HTTP Host, CIDR and process rules, logging and route cleanup. It needs unprivileged user namespaces, iproute2 and access to `/dev/net/tun`. Both tests use local peers.
