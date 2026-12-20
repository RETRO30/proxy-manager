use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow, ensure};

pub const TABLE: &str = "20557";
pub const PRIORITY: &str = "8900";
const FAMILIES: [&str; 2] = ["-4", "-6"];

#[derive(Clone, Copy)]
enum Entry {
    Route,
    Rule,
}

pub struct Routes {
    ip: PathBuf,
    name: String,
    ipv6: bool,
    installed: Vec<(&'static str, Entry)>,
}

impl Routes {
    pub fn install(name: &str, ipv6: bool) -> Result<Self> {
        ensure!(
            !name.is_empty() && !name.starts_with('-') && !name.chars().any(char::is_control),
            "Invalid TUN interface name"
        );
        let ip = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]
            .into_iter()
            .map(Path::new)
            .find(|path| path.is_file())
            .context("Install iproute2 to manage TUN routes")?;
        let mut routes = Self {
            ip: ip.to_owned(),
            name: name.to_owned(),
            ipv6,
            installed: Vec::new(),
        };
        for family in FAMILIES {
            let rules = routes.run(family, &["rule", "show"])?;
            let tables = routes.run(family, &["route", "show", "table", "all"])?;
            ensure!(
                !has_conflict(&rules, &tables),
                "Routing table {TABLE} or rule priority {PRIORITY} is already in use ({family})"
            );
        }
        let install = routes.add_entries();
        if let Err(error) = install {
            return match routes.cleanup() {
                Ok(()) => Err(error),
                Err(cleanup) => Err(anyhow!("{error:#}. Route rollback failed: {cleanup:#}")),
            };
        }
        Ok(routes)
    }

    fn add_entries(&mut self) -> Result<()> {
        for entry in [Entry::Route, Entry::Rule] {
            for family in FAMILIES {
                if family == "-6" && !self.ipv6 && matches!(entry, Entry::Route) {
                    continue;
                }
                self.change(family, entry, "add")?;
                self.installed.push((family, entry));
            }
        }
        Ok(())
    }

    pub fn cleanup(&mut self) -> Result<()> {
        let mut failed = Vec::new();
        let mut errors = Vec::new();
        while let Some((family, entry)) = self.installed.pop() {
            if let Err(error) = self.change(family, entry, "del") {
                failed.push((family, entry));
                errors.push(error.to_string());
            }
        }
        failed.reverse();
        self.installed = failed;
        ensure!(errors.is_empty(), "{}", errors.join(". "));
        Ok(())
    }

    fn change(&self, family: &str, entry: Entry, action: &str) -> Result<()> {
        // Only capture unmarked local packets. Skip sockets marked by this manager and other VPNs.
        let args = match entry {
            Entry::Route => vec![
                "route", action, "default", "dev", &self.name, "table", TABLE,
            ],
            Entry::Rule => {
                let mut args = vec![
                    "rule",
                    action,
                    "pref",
                    PRIORITY,
                    "iif",
                    "lo",
                    "fwmark",
                    "0/0xffffffff",
                ];
                if family == "-6" && !self.ipv6 {
                    // Fail immediately instead of allowing an unproxied IPv6 fallback.
                    args.push("unreachable");
                } else {
                    args.extend(["lookup", TABLE]);
                }
                args
            }
        };
        self.run(family, &args).map(|_| ())
    }

    fn run(&self, family: &str, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.ip)
            .args(["-N", family])
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .context("Could not run iproute2")?;
        ensure!(
            output.status.success(),
            "iproute2 failed ({family}, {}): {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        String::from_utf8(output.stdout).context("Invalid output from iproute2")
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn has_conflict(rules: &str, routes: &str) -> bool {
    rules.lines().any(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        words
            .first()
            .is_some_and(|word| *word == format!("{PRIORITY}:"))
            || words
                .windows(2)
                .any(|pair| matches!(pair, ["lookup" | "table", TABLE]))
    }) || routes.lines().any(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        words
            .windows(2)
            .any(|pair| matches!(pair, ["table", TABLE]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_existing_table_or_priority() {
        assert!(has_conflict("8900: from all lookup main", ""));
        assert!(has_conflict("1000: from all lookup 20557", ""));
        assert!(has_conflict(
            "",
            "default dev eth0 table 20557 proto static"
        ));
        assert!(!has_conflict(
            "89000: from all lookup 205570",
            "default dev eth0 table 254"
        ));
    }
}
