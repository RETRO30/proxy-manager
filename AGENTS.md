# proxy-manager

This Rust terminal application captures traffic through TUN and runs a local SOCKS5 server. It reads a TOML configuration file.

## Working on the project

- Read README.md and PLAN.md before editing. When working together, agree on module interfaces and identify the files each contributor will edit.
- Keep responsibilities separate. The UI renders state and returns commands. Validate configuration before starting the network. The network layer owns resource cleanup.
- Use Rust 2024 and the stable toolchain. Track Cargo.lock in Git. Discuss dependency changes with the user.
- Write documentation, interface text, logs, errors and code comments in English. Use English identifiers and TOML keys.
- Use the terminal palette and keep all primary actions available from the keyboard.

## Networking and verification

- Starting the UI must leave system routes unchanged. Bind the local SOCKS5 listener to loopback only.
- Keep credentials, raw configuration files and payloads out of logs, process arguments and errors. Keep working configurations and logs out of Git.
- Use loopback, temporary files and synthetic data for tests. Leave host routes unchanged during development. Test real TUN only in an isolated environment with explicit permission.
- Update the example TOML, README and tests when changing behavior. Before finishing, run `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --locked`. Report any checks you could not run.
