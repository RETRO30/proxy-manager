# Linux implementation plan

Build one Rust executable. TUN and SOCKS5 share an ordered set of rules. The first match selects the outbound. Unmatched requests use `default`. An upstream failure must never trigger an automatic switch to `direct`.

## Independent tasks

| Module | Acceptance criteria |
| --- | --- |
| `config.rs`, `config.example.toml` | Validate TOML, ports, outbounds, CIDRs, application paths and domain patterns. Keep credentials out of errors. |
| `ui.rs` | Render English controls and scrollable logs in terminal colors. Support the mouse, keyboard and small terminals. |
| `socks.rs` | Support CONNECT, UDP ASSOCIATE, IPv4, IPv6, domain names and outbound authentication. |
| `engine.rs` | Mark outbound sockets to bypass TUN. Support direct, SOCKS5 and HTTP CONNECT. Reject UDP on HTTP. |
| `process.rs`, `routing.rs` | Match Linux executable names and paths, exact domains, wildcard patterns and CIDRs. Preserve rule order when the process is unknown. |
| `hostname.rs` | Read visible TLS SNI and HTTP Host within time and size limits. Preserve the client bytes and original IP for forwarding. |
| `tun.rs`, `routes.rs` | Configure dual-stack or IPv4-only capture, reject matching IPv6 traffic in IPv4-only mode, avoid loops and clean up after startup failure or exit. Count packets in both directions. |
| `journal.rs` | Timestamp events, bound memory use, report dropped events and optionally save private logs. |

## Integration and verification

1. Combine both inputs in `network.rs`. Bound TCP connections and UDP sessions. Correlate route decisions, setup errors and replies by flow ID.
2. Connect CLI, TUI and network lifecycle in `main.rs`. Check custom paths, repeated start and stop, signal handling, log draining and terminal restoration.
3. Run formatting, Clippy, unit tests and the two Python integration tests. Use an isolated Linux network namespace for real TUN tests.

The modules and automated tests are implemented. The tests use local peers. Diagnosing a specific external proxy or host routing problem requires logs from a session that exhibits the issue.
