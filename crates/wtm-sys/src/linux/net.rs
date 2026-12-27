//! TCP/UDP endpoints with their owning process.
//!
//! The kernel lists sockets by inode; which process holds one is found
//! through its open files, which only the process's own user and root may
//! list. The others keep PID 0: in use, owner unknown.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use super::Result;
use super::procfs::{self, Stat};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown(u32),
}

impl TcpState {
    /// From the kernel's `TCP_*` numbers.
    fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::Established,
            2 => Self::SynSent,
            3 | 12 => Self::SynReceived,
            4 => Self::FinWait1,
            5 => Self::FinWait2,
            6 => Self::TimeWait,
            7 => Self::Closed,
            8 => Self::CloseWait,
            9 => Self::LastAck,
            10 => Self::Listen,
            11 => Self::Closing,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub protocol: Protocol,
    pub local: SocketAddr,
    /// `None` for listening TCP sockets and unconnected UDP ones.
    pub remote: Option<SocketAddr>,
    pub state: Option<TcpState>,
    /// 0 when no process this user may inspect holds the socket.
    pub pid: u32,
}

/// `0100007F:0BB8`, or 32 digits before the colon for IPv6. The address is
/// printed as native 32-bit words that hold it in network order.
fn endpoint(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| {
        let digits = address.get(i * 8..i * 8 + 8)?;
        Some(u32::from_str_radix(digits, 16).ok()?.to_ne_bytes())
    };
    let ip = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut octets = [0u8; 16];
            for (i, chunk) in octets.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *chunk = word(i)?;
            }
            // ::ffff:127.0.0.1 is an IPv4 socket opened through IPv6.
            IpAddr::V6(Ipv6Addr::from(octets)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// One line of `/proc/net/{tcp,udp}{,6}` and its socket's inode.
fn parse(line: &str, protocol: Protocol) -> Option<(Connection, u64)> {
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();
    let state = TcpState::from_raw(u32::from_str_radix(fields.get(3)?, 16).ok()?);
    let connected = match protocol {
        Protocol::Tcp => state != TcpState::Listen,
        Protocol::Udp => state == TcpState::Established,
    };
    let remote = endpoint(fields.get(2)?)?;
    Some((
        Connection {
            protocol,
            local: endpoint(fields.get(1)?)?,
            remote: connected.then_some(remote),
            state: (protocol == Protocol::Tcp).then_some(state),
            pid: 0,
        },
        fields.get(9)?.parse().ok()?,
    ))
}

/// Every socket of this network namespace; those inside containers have
/// their own.
pub fn connections() -> Result<Vec<Connection>> {
    let mut found = Vec::new();
    for (path, protocol, required) in [
        ("/proc/net/tcp", Protocol::Tcp, true),
        ("/proc/net/tcp6", Protocol::Tcp, false),
        ("/proc/net/udp", Protocol::Udp, true),
        ("/proc/net/udp6", Protocol::Udp, false),
    ] {
        match procfs::read(path) {
            Ok(text) => found.extend(text.lines().skip(1).filter_map(|l| parse(l, protocol))),
            // Without IPv6 those tables do not exist.
            Err(e) if !required && e.is_not_found() => {}
            Err(e) => return Err(e),
        }
    }
    let wanted = found.iter().map(|(_, inode)| *inode).filter(|i| *i != 0);
    let owners = owners(&wanted.collect())?;
    Ok(found
        .into_iter()
        .map(|(mut c, inode)| {
            c.pid = owners.get(&inode).copied().unwrap_or(0);
            c
        })
        .collect())
}

/// Orders the processes that share a socket; the first one owns it. A server
/// comes before the workers it forked later, and before systemd, which opens
/// sockets on behalf of the services it starts (such as SSH's).
fn rank(stat: &Stat, pid: u32) -> (bool, u64, u32) {
    (stat.comm == b"systemd", stat.start, pid)
}

/// The process behind each of the sockets `wanted`.
fn owners(wanted: &HashSet<u64>) -> Result<HashMap<u64, u32>> {
    let mut owners: HashMap<u64, (bool, u64, u32)> = HashMap::new();
    let mut buf = Vec::new();
    for pid in procfs::pids()? {
        let Ok(files) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let held: Vec<u64> = files
            .flatten()
            .filter_map(|f| socket(std::fs::read_link(f.path()).ok()?.to_str()?))
            .filter(|inode| wanted.contains(inode))
            .collect();
        if held.is_empty() {
            continue;
        }
        let Ok(stat) = Stat::read(pid, &mut buf) else {
            continue;
        };
        for inode in held {
            let candidate = rank(&stat, pid);
            owners
                .entry(inode)
                .and_modify(|o| *o = candidate.min(*o))
                .or_insert(candidate);
        }
    }
    Ok(owners.into_iter().map(|(i, (.., pid))| (i, pid)).collect())
}

/// The inode in `socket:[12345]`.
fn socket(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `bytes` as the kernel prints them on this machine.
    fn hex(bytes: &[u8]) -> String {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| format!("{:08X}", u32::from_ne_bytes(*c)))
            .collect()
    }

    #[test]
    fn addresses_are_read_in_network_order() {
        let v4 = |ip: [u8; 4], port: u16| endpoint(&format!("{}:{port:04X}", hex(&ip)));
        assert_eq!(v4([127, 0, 0, 1], 3000), "127.0.0.1:3000".parse().ok());
        assert_eq!(v4([192, 168, 1, 5], 22), "192.168.1.5:22".parse().ok());
        let v6 = |ip: &str| {
            let ip: Ipv6Addr = ip.parse().unwrap();
            endpoint(&format!("{}:0050", hex(&ip.octets())))
        };
        assert_eq!(v6("2001:db8::1"), "[2001:db8::1]:80".parse().ok());
        assert_eq!(v6("::"), "[::]:80".parse().ok());
        assert_eq!(v6("::ffff:127.0.0.1"), "127.0.0.1:80".parse().ok());
        assert_eq!(endpoint("0100007F"), None);
        assert_eq!(endpoint("01:0050"), None);
        assert_eq!(endpoint("ZZZZZZZZ:0050"), None);
    }

    #[test]
    fn listening_connected_and_bound_sockets() {
        let line = |state: &str| {
            format!(
                "  0: {}:0BB8 {}:C350 {state} 00000000:00000000 00:00000000 00000000  1000 \
                 0 98765 1 0000000000000000 100 0 0 10 0",
                hex(&[127, 0, 0, 1]),
                hex(&[127, 0, 0, 1])
            )
        };
        let (c, inode) = parse(&line("0A"), Protocol::Tcp).unwrap();
        assert_eq!(
            (c.state, c.remote, inode),
            (Some(TcpState::Listen), None, 98765)
        );
        let (c, _) = parse(&line("01"), Protocol::Tcp).unwrap();
        assert_eq!(c.state, Some(TcpState::Established));
        assert_eq!(c.remote, "127.0.0.1:50000".parse().ok());
        let (c, _) = parse(&line("07"), Protocol::Udp).unwrap();
        assert_eq!((c.state, c.remote), (None, None), "bound");
        let (c, _) = parse(&line("01"), Protocol::Udp).unwrap();
        assert!(c.state.is_none() && c.remote.is_some(), "connected");
        assert!(parse("sl local_address", Protocol::Tcp).is_none());
        assert_eq!(socket("socket:[42]"), Some(42));
        assert_eq!(socket("pipe:[42]"), None);
    }

    #[test]
    fn a_shared_socket_belongs_to_the_server() {
        let stat = |comm: &str, start: u64| {
            let line = format!("1 ({comm}) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0");
            Stat::parse(line.as_bytes()).unwrap()
        };
        let server = rank(&stat("sshd", 500), 40);
        assert!(
            server < rank(&stat("systemd", 1), 1),
            "opened on its behalf"
        );
        assert!(server < rank(&stat("sshd", 900), 30), "a later worker");
    }

    #[test]
    fn own_sockets_are_found_with_their_owner() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let all = connections().unwrap();
        let me = std::process::id();
        for (protocol, local) in [
            (Protocol::Tcp, tcp.local_addr().unwrap()),
            (Protocol::Udp, udp.local_addr().unwrap()),
        ] {
            let c = all
                .iter()
                .find(|c| c.protocol == protocol && c.local == local)
                .unwrap();
            assert_eq!((c.pid, c.remote), (me, None), "{c:?}");
        }
    }
}
