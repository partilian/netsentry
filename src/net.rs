//! TCP and UDP sockets with the process that owns each of them.

use std::collections::HashSet;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

use anyhow::{Result, bail};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }
}

/// A port that a program has open for others to reach.
#[derive(Clone, Debug)]
pub struct OpenPort {
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub pid: u32,
}

impl OpenPort {
    /// Whether the socket accepts traffic from other computers. A firewall may still block it.
    pub fn reachable(&self) -> bool {
        !self.local.ip().is_loopback()
    }
}

#[derive(Clone, Debug)]
pub struct Connection {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: &'static str,
    pub direction: Direction,
    pub pid: u32,
}

#[derive(Debug, Default)]
pub struct Snapshot {
    pub connections: Vec<Connection>,
    pub ports: Vec<OpenPort>,
}

/// Ends a connection as if the network had. Needs administrator rights, IPv4 only.
pub fn close(connection: &Connection) -> bool {
    const DELETE: u32 = 12;
    let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (connection.local, connection.remote) else { return false };
    let address = |a: SocketAddrV4| u32::from_ne_bytes(a.ip().octets());
    let port = |a: SocketAddrV4| a.port().to_be() as u32;
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 { dwState: DELETE },
        dwLocalAddr: address(local),
        dwLocalPort: port(local),
        dwRemoteAddr: address(remote),
        dwRemotePort: port(remote),
    };
    // SAFETY: Windows only reads the row.
    unsafe { SetTcpEntry(&row) == NO_ERROR.0 }
}

const LISTEN: u32 = 2;
const SYN_SENT: u32 = 3;

struct TcpRow {
    state: u32,
    local: SocketAddr,
    remote: SocketAddr,
    pid: u32,
}

pub fn snapshot() -> Result<Snapshot> {
    let mut rows = Vec::new();
    for row in read_table::<MIB_TCPROW_OWNER_PID>("TCP", |buffer, size| unsafe {
        GetExtendedTcpTable(buffer, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })? {
        rows.push(TcpRow {
            state: row.dwState,
            local: v4(row.dwLocalAddr, row.dwLocalPort),
            remote: v4(row.dwRemoteAddr, row.dwRemotePort),
            pid: row.dwOwningPid,
        });
    }
    for row in read_table::<MIB_TCP6ROW_OWNER_PID>("TCP", |buffer, size| unsafe {
        GetExtendedTcpTable(buffer, size, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })? {
        rows.push(TcpRow {
            state: row.dwState,
            local: v6(row.ucLocalAddr, row.dwLocalPort),
            remote: v6(row.ucRemoteAddr, row.dwRemotePort),
            pid: row.dwOwningPid,
        });
    }
    let mut result = split(rows);
    for row in read_table::<MIB_UDPROW_OWNER_PID>("UDP", |buffer, size| unsafe {
        GetExtendedUdpTable(buffer, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
    })? {
        let local = v4(row.dwLocalAddr, row.dwLocalPort);
        result.ports.push(OpenPort { protocol: Protocol::Udp, local, pid: row.dwOwningPid });
    }
    for row in read_table::<MIB_UDP6ROW_OWNER_PID>("UDP", |buffer, size| unsafe {
        GetExtendedUdpTable(buffer, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
    })? {
        let local = v6(row.ucLocalAddr, row.dwLocalPort);
        result.ports.push(OpenPort { protocol: Protocol::Udp, local, pid: row.dwOwningPid });
    }
    // The ones that others can reach come first.
    result.ports.sort_by_key(|p| (!p.reachable(), p.protocol == Protocol::Udp, p.local.port(), p.local, p.pid));
    // Programs may open the same port several times, as browsers do for mDNS.
    result.ports.dedup_by_key(|p| (p.protocol, p.local, p.pid));
    Ok(result)
}

/// Separates listening sockets from connections. Windows does not record who opened a
/// connection, so one on a port that this computer listens on counts as incoming.
fn split(rows: Vec<TcpRow>) -> Snapshot {
    let listening: HashSet<u16> = rows.iter().filter(|r| r.state == LISTEN).map(|r| r.local.port()).collect();
    let mut result = Snapshot::default();
    for row in rows {
        if row.state == LISTEN {
            result.ports.push(OpenPort { protocol: Protocol::Tcp, local: row.local, pid: row.pid });
            continue;
        }
        let incoming = row.state != SYN_SENT && listening.contains(&row.local.port());
        result.connections.push(Connection {
            local: row.local,
            remote: row.remote,
            state: state_name(row.state),
            direction: if incoming { Direction::In } else { Direction::Out },
            pid: row.pid,
        });
    }
    result
}

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "closed",
        2 => "listen",
        3 => "syn-sent",
        4 => "syn-received",
        5 => "established",
        6 => "fin-wait-1",
        7 => "fin-wait-2",
        8 => "close-wait",
        9 => "closing",
        10 => "last-ack",
        11 => "time-wait",
        12 => "delete-tcb",
        _ => "unknown",
    }
}

/// Reads one IP Helper table: a u32 row count followed by the rows.
fn read_table<Row: Copy>(what: &str, call: impl Fn(Option<*mut c_void>, *mut u32) -> u32) -> Result<Vec<Row>> {
    // The rows consist of u32 and byte fields, so u32 alignment is enough for them.
    const { assert!(align_of::<Row>() == align_of::<u32>()) };
    let mut size = 0u32;
    let mut buffer: Vec<u32> = Vec::new();
    // The table can grow between two calls, so leave room and try again if needed.
    for _ in 0..8 {
        let pointer = (!buffer.is_empty()).then_some(buffer.as_mut_ptr().cast::<c_void>());
        let code = call(pointer, &mut size);
        if code == ERROR_INSUFFICIENT_BUFFER.0 || (code == NO_ERROR.0 && buffer.is_empty()) {
            size += 4096;
            buffer = vec![0; size as usize / 4 + 1];
            size = (buffer.len() * 4) as u32;
            continue;
        }
        if code != NO_ERROR.0 {
            bail!("cannot read the {what} table: {}", std::io::Error::from_raw_os_error(code as i32));
        }
        let count = buffer[0] as usize;
        let available = (buffer.len() - 1) * 4 / size_of::<Row>();
        if count > available {
            bail!("the {what} table is inconsistent");
        }
        // SAFETY: Windows filled `count` rows right after the counter, and they fit the buffer.
        return Ok(unsafe { std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<Row>(), count) }.to_vec());
    }
    bail!("the {what} table keeps growing")
}

/// Addresses and ports arrive in network byte order; the port is in the low 16 bits.
fn v4(address: u32, port: u32) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::from(address.to_ne_bytes()).into(), u16::from_be(port as u16))
}

fn v6(address: [u8; 16], port: u32) -> SocketAddr {
    SocketAddr::new(Ipv6Addr::from(address).to_canonical(), u16::from_be(port as u16))
}

/// The addresses of this computer, loopback included.
pub fn local_addresses() -> Result<HashSet<IpAddr>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut result = HashSet::new();
    // SAFETY: on success the table holds NumEntries rows and stays valid until FreeMibTable.
    unsafe {
        GetUnicastIpAddressTable(AF_UNSPEC, &mut table).ok()?;
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            if row.Address.si_family == AF_INET {
                result.insert(Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into());
            } else if row.Address.si_family == AF_INET6 {
                result.insert(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte).into());
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(result)
}

/// Whether the address belongs to the internet rather than to this computer or a local network.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || shared)
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn row(state: u32, local: &str, remote: &str) -> TcpRow {
        TcpRow { state, local: local.parse().unwrap(), remote: remote.parse().unwrap(), pid: 1 }
    }

    #[test]
    fn converts_network_byte_order() {
        let address = u32::from_ne_bytes([192, 168, 1, 2]);
        assert_eq!(v4(address, 443u16.to_be() as u32).to_string(), "192.168.1.2:443");
    }

    #[test]
    fn unwraps_mapped_ipv4() {
        let mapped = Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped().octets();
        assert_eq!(v6(mapped, 80u16.to_be() as u32).to_string(), "1.2.3.4:80");
    }

    #[test]
    fn direction_follows_listening_ports() {
        let result = split(vec![
            row(LISTEN, "0.0.0.0:3389", "0.0.0.0:0"),
            row(5, "10.0.0.5:3389", "10.0.0.9:50000"),
            row(5, "10.0.0.5:51000", "1.1.1.1:443"),
        ]);
        assert_eq!(result.ports.len(), 1);
        assert_eq!(result.connections[0].direction, Direction::In);
        assert_eq!(result.connections[1].direction, Direction::Out);
    }

    #[test]
    fn tells_public_from_local() {
        for ip in ["127.0.0.1", "10.1.1.1", "192.168.0.1", "100.64.0.1", "224.0.0.251", "::1", "fe80::1", "fd00::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "100.128.0.1", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn finds_own_sockets() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).unwrap();
            let server = listener.local_addr().unwrap();
            let client = TcpStream::connect(server).unwrap();
            let udp = UdpSocket::bind(address).unwrap();
            let snapshot = snapshot().unwrap();
            let pid = std::process::id();
            let port = |protocol, local| {
                snapshot.ports.iter().any(|p| p.protocol == protocol && p.local == local && p.pid == pid)
            };
            assert!(port(Protocol::Tcp, server));
            assert!(port(Protocol::Udp, udp.local_addr().unwrap()));
            let ours = client.local_addr().unwrap();
            let find = |local| snapshot.connections.iter().find(|c| c.local == local && c.pid == pid).unwrap();
            assert_eq!((find(ours).remote, find(ours).direction), (server, Direction::Out));
            assert_eq!((find(server).remote, find(server).direction), (ours, Direction::In));
        }
    }

    #[test]
    fn local_addresses_include_loopback() {
        let addresses = local_addresses().unwrap();
        assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
}
