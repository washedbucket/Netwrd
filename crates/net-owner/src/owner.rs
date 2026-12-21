//! Which local process owns a loopback connection, so the browser proxy serves only Cascade's own web views. Uses the
//! operating system's connection tables (Linux /proc, Windows IP Helper, BSD `sockstat` or `fstat`); other
//! systems cannot tell and let every loopback connection in.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const REMEMBER: Duration = Duration::from_secs(30);
const MAX_DEPTH: usize = 64;

static KNOWN: Mutex<Option<HashMap<u32, (Instant, bool)>>> = Mutex::new(None);

pub const VERIFIABLE: bool = cfg!(any(
    windows,
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
));

pub fn from_this_app(peer: SocketAddr, local: SocketAddr) -> bool {
    if !peer.ip().is_loopback() {
        return false;
    }
    if !VERIFIABLE {
        return true;
    }
    match platform::owner(peer, local, &recent()) {
        Some(pid) => ours(pid),
        None => false,
    }
}

/// Processes recently found to be Cascade's own (its web views), looked at first.
fn recent() -> Vec<u32> {
    let known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let mut pids: Vec<u32> = known
        .as_ref()
        .map(|k| k.iter().filter(|(_, (at, ok))| *ok && at.elapsed() < REMEMBER).map(|(pid, _)| *pid).collect())
        .unwrap_or_default();
    pids.push(std::process::id());
    pids
}

fn ours(pid: u32) -> bool {
    let me = std::process::id();
    if pid == me {
        return true;
    }
    {
        let known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, answer)) = known.as_ref().and_then(|k| k.get(&pid))
            && at.elapsed() < REMEMBER
        {
            return *answer;
        }
    }
    let mut system = sysinfo::System::new();
    let mut current = sysinfo::Pid::from_u32(pid);
    let mut answer = false;
    for _ in 0..MAX_DEPTH {
        system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[current]),
            false,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        let Some(parent) = system.process(current).and_then(|p| p.parent()) else { break };
        if parent.as_u32() == me {
            answer = true;
            break;
        }
        if parent == current {
            break;
        }
        current = parent;
    }
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let map = known.get_or_insert_with(HashMap::new);
    map.retain(|_, (at, _)| at.elapsed() < REMEMBER);
    map.insert(pid, (Instant::now(), answer));
    answer
}

#[cfg(windows)]
mod platform {
    use std::net::SocketAddr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_CONNECTIONS};
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    const ROW: usize = 24;

    fn word(bytes: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }

    fn port(value: u32) -> u16 {
        u16::from_be(value as u16)
    }

    pub fn owner(peer: SocketAddr, local: SocketAddr, _recent: &[u32]) -> Option<u32> {
        let mut size = 0u32;
        let mut buffer: Vec<u8> = Vec::new();
        for _ in 0..4 {
            let status = unsafe {
                GetExtendedTcpTable(
                    if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() },
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if status == 0 && !buffer.is_empty() {
                break;
            }
            buffer = vec![0u8; size as usize + 16 * ROW];
            size = buffer.len() as u32;
        }
        if buffer.len() < 4 {
            return None;
        }
        let count = word(&buffer, 0) as usize;
        (0..count).map(|i| 4 + i * ROW).take_while(|at| at + ROW <= buffer.len()).find_map(|at| {
            let (local_port, remote_port) = (port(word(&buffer, at + 8)), port(word(&buffer, at + 16)));
            (local_port == peer.port() && remote_port == local.port()).then(|| word(&buffer, at + 20))
        })
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::net::SocketAddr;

    fn inode(peer: SocketAddr, local: SocketAddr) -> Option<String> {
        let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
        table.lines().skip(1).find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let port = |field: &str| field.rsplit_once(':').and_then(|(_, p)| u16::from_str_radix(p, 16).ok());
            (fields.len() > 9 && port(fields[1]) == Some(peer.port()) && port(fields[2]) == Some(local.port()))
                .then(|| fields[9].to_string())
        })
    }

    fn holds(pid: u32, wanted: &str) -> bool {
        std::fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|fds| {
            fds.flatten().any(|fd| std::fs::read_link(fd.path()).is_ok_and(|target| target.to_string_lossy() == wanted))
        })
    }

    pub fn owner(peer: SocketAddr, local: SocketAddr, recent: &[u32]) -> Option<u32> {
        let wanted = format!("socket:[{}]", inode(peer, local)?);
        if let Some(pid) = recent.iter().copied().find(|pid| holds(*pid, &wanted)) {
            return Some(pid);
        }
        std::fs::read_dir("/proc")
            .ok()?
            .flatten()
            .filter_map(|entry| entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
            .find(|pid| !recent.contains(pid) && holds(*pid, &wanted))
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
mod platform {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::process::Command;

    /// The base system's own tool, by full path so that PATH cannot swap it. OpenBSD has no `sockstat`.
    fn table() -> Command {
        if cfg!(target_os = "openbsd") {
            return Command::new("/usr/bin/fstat");
        }
        let mut command = Command::new("/usr/bin/sockstat");
        command.args(["-4", "-c"]);
        if cfg!(target_os = "netbsd") {
            command.arg("-n");
        }
        command
    }

    /// `address:port`, or `address.port` as netstat writes it.
    fn port(field: &str) -> Option<u16> {
        let (address, port) = field.rsplit_once([':', '.'])?;
        address.parse::<Ipv4Addr>().ok()?;
        port.parse().ok()
    }

    /// Every layout is user, command, process, ... local address, foreign address.
    pub fn owner(peer: SocketAddr, local: SocketAddr, recent: &[u32]) -> Option<u32> {
        let out = table().output().ok().filter(|out| out.status.success())?;
        let text = String::from_utf8_lossy(&out.stdout);
        let holders: Vec<u32> = text
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace().skip(2);
                let pid = fields.next()?.parse().ok()?;
                let mut ports = fields.filter_map(port);
                (ports.next() == Some(peer.port()) && ports.next() == Some(local.port())).then_some(pid)
            })
            .collect();
        holders.iter().copied().find(|pid| recent.contains(pid)).or_else(|| holders.first().copied())
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
mod platform {
    pub fn owner(_: std::net::SocketAddr, _: std::net::SocketAddr, _: &[u32]) -> Option<u32> {
        None
    }
}
