use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// Find the executable that owns an outbound socket in the current Linux network namespace.
pub fn lookup(src: SocketAddr, dst: SocketAddr, udp: bool) -> Option<PathBuf> {
    let (v4, v6) = if udp {
        ("/proc/net/udp", "/proc/net/udp6")
    } else {
        ("/proc/net/tcp", "/proc/net/tcp6")
    };
    let v4 = fs::read_to_string(v4).ok();
    let v6 = fs::read_to_string(v6).ok();
    let inode = find_inode(
        v4.iter().chain(v6.iter()).map(String::as_str),
        src,
        dst,
        udp,
    )?;
    find_executable(&inode)
}

fn find_inode<'a>(
    tables: impl Iterator<Item = &'a str>,
    src: SocketAddr,
    dst: SocketAddr,
    udp: bool,
) -> Option<String> {
    let mut best_score = 0;
    let mut candidates = HashSet::new();
    for table in tables {
        for line in table.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 10 || fields[9] == "0" || (!udp && fields[3] == "0A") {
                continue;
            }
            let Some(local) = parse_address(fields[1]) else {
                continue;
            };
            let Some(remote) = parse_address(fields[2]) else {
                continue;
            };
            let Some(score) = match_score(local, remote, src, dst, udp) else {
                continue;
            };
            if score > best_score {
                best_score = score;
                candidates.clear();
            }
            if score == best_score {
                candidates.insert(fields[9].to_owned());
            }
        }
    }
    if candidates.len() != 1 {
        return None;
    }
    candidates.into_iter().next()
}

fn match_score(
    local: SocketAddr,
    remote: SocketAddr,
    src: SocketAddr,
    dst: SocketAddr,
    udp: bool,
) -> Option<u8> {
    let same_ip = |left: IpAddr, right: IpAddr| left.to_canonical() == right.to_canonical();
    if local.port() != src.port() {
        return None;
    }
    let local_score = if same_ip(local.ip(), src.ip()) {
        2
    } else if udp
        && local.ip().is_unspecified()
        && (local.is_ipv6() || src.ip().to_canonical().is_ipv4())
    {
        1
    } else {
        return None;
    };
    let remote_score = if remote.port() == dst.port() && same_ip(remote.ip(), dst.ip()) {
        4
    } else if udp && remote.port() == 0 && remote.ip().is_unspecified() {
        0
    } else {
        return None;
    };
    Some(local_score + remote_score)
}

fn parse_address(value: &str) -> Option<SocketAddr> {
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(address, 16).ok()?.to_ne_bytes(),
        )),
        32 => {
            let mut bytes = [0; 16];
            for (index, word) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let offset = index * 8;
                word.copy_from_slice(
                    &u32::from_str_radix(&address[offset..offset + 8], 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn find_executable(inode: &str) -> Option<PathBuf> {
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    let mut executable = None;
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.parse::<u32>().is_ok())
        {
            continue;
        }
        let process = entry.path();
        let Ok(descriptors) = fs::read_dir(process.join("fd")) else {
            continue;
        };
        if descriptors
            .flatten()
            .any(|entry| fs::read_link(entry.path()).is_ok_and(|target| target == socket))
        {
            let path = fs::read_link(process.join("exe")).ok()?;
            if !path.is_absolute()
                || executable
                    .as_ref()
                    .is_some_and(|known: &PathBuf| known != &path)
            {
                return None;
            }
            executable = Some(path);
        }
    }
    executable.filter(|path| path != Path::new("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_and_mapped_ipv6() {
        let word = u32::from_ne_bytes([127, 0, 0, 1]);
        let mapped = u32::from_ne_bytes([0, 0, 255, 255]);
        assert_eq!(
            parse_address(&format!("{word:08X}:1234")).unwrap(),
            "127.0.0.1:4660".parse().unwrap()
        );
        assert_eq!(
            parse_address(&format!("0000000000000000{mapped:08X}{word:08X}:1234")).unwrap(),
            "[::ffff:127.0.0.1]:4660".parse().unwrap()
        );
    }

    #[test]
    fn prefers_exact_udp_and_rejects_ties() {
        let word = u32::from_ne_bytes([127, 0, 0, 1]);
        let wildcard = "  0: 00000000:1234 00000000:0000 07 a b c d e 100";
        let exact = format!("  1: {word:08X}:1234 {word:08X}:5678 01 a b c d e 101");
        let src = "127.0.0.1:4660".parse().unwrap();
        let dst = "127.0.0.1:22136".parse().unwrap();
        let table = format!("header\n{wildcard}\n{exact}");
        assert_eq!(
            find_inode([table.as_str()].into_iter(), src, dst, true).as_deref(),
            Some("101")
        );
        let duplicate = exact.replace("101", "102");
        let table = format!("{table}\n{duplicate}");
        assert!(find_inode([table.as_str()].into_iter(), src, dst, true).is_none());
    }
}
