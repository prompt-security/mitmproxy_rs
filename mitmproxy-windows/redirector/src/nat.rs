//! Address translation between intercepted connections and mitmproxy's loopback sockets.
//!
//! An intercepted packet `client -> server` is rewritten to `localhost:n -> localhost:proxy`, where
//! mitmproxy listens on `localhost:proxy` using regular sockets and `n` is a port that uniquely
//! identifies the connection. Replies `localhost:proxy -> localhost:n` are rewritten to
//! `server -> client`. The Windows TCP/IP stack is the endpoint of both halves; nothing in here
//! tracks TCP state, sequence numbers and options pass through unmodified.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use internet_packet::{ConnectionId, InternetPacket, TransportProtocol};
use mitmproxy::packet_sources::ProxyPorts;

/// Idle connections are forgotten after this time.
/// mitmproxy enables TCP keepalive with a much shorter interval, so this only hits dead connections.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 10);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const FIRST_PORT: u16 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct NatKey {
    proto: TransportProtocol,
    ipv6: bool,
    port: u16,
}

#[derive(Debug)]
struct Entry {
    /// The connection as seen by the client.
    connection: ConnectionId,
    last_used: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NatError {
    /// mitmproxy has no socket for this protocol and address family.
    NoProxySocket,
    /// All ports are in use.
    Exhausted,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Redirected {
    /// The source address from which mitmproxy sees this connection.
    pub nat_addr: SocketAddr,
    /// Whether mitmproxy needs to be told what's behind `nat_addr`.
    pub is_new: bool,
}

pub struct Nat {
    proxy_ports: ProxyPorts,
    connections: HashMap<NatKey, Entry>,
    ports: HashMap<ConnectionId, u16>,
    next_port: u16,
    last_sweep: Instant,
}

fn localhost(ipv6: bool) -> IpAddr {
    if ipv6 {
        Ipv6Addr::LOCALHOST.into()
    } else {
        Ipv4Addr::LOCALHOST.into()
    }
}

impl Nat {
    pub fn new(proxy_ports: ProxyPorts, now: Instant) -> Self {
        Self {
            proxy_ports,
            connections: HashMap::new(),
            ports: HashMap::new(),
            next_port: FIRST_PORT,
            last_sweep: now,
        }
    }

    fn proxy_port(&self, proto: TransportProtocol, ipv6: bool) -> Option<u16> {
        let port = match (proto, ipv6) {
            (TransportProtocol::Tcp, false) => self.proxy_ports.tcp4,
            (TransportProtocol::Tcp, true) => self.proxy_ports.tcp6,
            (TransportProtocol::Udp, false) => self.proxy_ports.udp4,
            (TransportProtocol::Udp, true) => self.proxy_ports.udp6,
        };
        (port != 0).then_some(port)
    }

    /// Rewrite an intercepted packet so that it is delivered to mitmproxy's socket.
    pub fn redirect_to_proxy(
        &mut self,
        packet: &mut InternetPacket,
        now: Instant,
    ) -> Result<Redirected, NatError> {
        let connection = packet.connection_id();
        let proto = connection.proto;
        let ipv6 = connection.dst.is_ipv6();
        let proxy_port = self
            .proxy_port(proto, ipv6)
            .ok_or(NatError::NoProxySocket)?;

        self.sweep(now);
        let (port, mut is_new) = match self.ports.get(&connection) {
            Some(port) => (*port, false),
            None => (self.allocate(proto, ipv6, proxy_port)?, true),
        };
        if proto == TransportProtocol::Tcp {
            // A client may reuse its port for a new connection to the same server, so every SYN is
            // potentially a new connection. Conversely, there is no connection without a SYN.
            is_new = packet.tcp_syn() && !packet.tcp_ack();
        }
        self.ports.insert(connection.clone(), port);
        self.connections.insert(
            NatKey { proto, ipv6, port },
            Entry {
                connection,
                last_used: now,
            },
        );

        let nat_addr = SocketAddr::new(localhost(ipv6), port);
        packet.set_src(&nat_addr);
        packet.set_dst(&SocketAddr::new(localhost(ipv6), proxy_port));
        recalculate_checksums(packet);
        Ok(Redirected { nat_addr, is_new })
    }

    /// Rewrite a packet sent by mitmproxy's socket so that it is delivered to the client.
    /// Returns `false` and leaves the packet as is if it does not belong to an intercepted connection.
    pub fn redirect_to_client(&mut self, packet: &mut InternetPacket, now: Instant) -> bool {
        let proto = packet.protocol();
        let (src, dst) = (packet.src(), packet.dst());
        let ipv6 = dst.is_ipv6();
        if src.ip() != localhost(ipv6)
            || dst.ip() != localhost(ipv6)
            || self.proxy_port(proto, ipv6) != Some(src.port())
        {
            return false;
        }
        let key = NatKey {
            proto,
            ipv6,
            port: dst.port(),
        };
        let Some(entry) = self.connections.get_mut(&key) else {
            return false;
        };
        entry.last_used = now;
        packet.set_src(&entry.connection.dst);
        packet.set_dst(&entry.connection.src);
        recalculate_checksums(packet);
        true
    }

    /// Ports are handed out round-robin so that a port is not reused while the
    /// previous connection may still be in TIME_WAIT.
    fn allocate(
        &mut self,
        proto: TransportProtocol,
        ipv6: bool,
        proxy_port: u16,
    ) -> Result<u16, NatError> {
        for _ in FIRST_PORT..=u16::MAX {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(FIRST_PORT);
            if port != proxy_port && !self.connections.contains_key(&NatKey { proto, ipv6, port }) {
                return Ok(port);
            }
        }
        Err(NatError::Exhausted)
    }

    fn sweep(&mut self, now: Instant) {
        if now.duration_since(self.last_sweep) < SWEEP_INTERVAL {
            return;
        }
        self.last_sweep = now;
        let ports = &mut self.ports;
        self.connections.retain(|_, entry| {
            let keep = now.duration_since(entry.last_used) < IDLE_TIMEOUT;
            if !keep {
                ports.remove(&entry.connection);
            }
            keep
        });
    }
}

/// Captured packets often don't have valid checksums (offloading), so we can't update incrementally.
fn recalculate_checksums(packet: &mut InternetPacket) {
    packet.recalculate_ip_checksum();
    match packet.protocol() {
        TransportProtocol::Tcp => packet.recalculate_tcp_checksum(),
        TransportProtocol::Udp => packet.recalculate_udp_checksum(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: ProxyPorts = ProxyPorts {
        tcp4: 40001,
        tcp6: 40002,
        udp4: 40003,
        udp6: 0,
    };
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    fn packet(proto: TransportProtocol, src: &str, dst: &str, flags: u8) -> InternetPacket {
        let (src, dst): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let (proto_num, transport) = match proto {
            TransportProtocol::Tcp => {
                let mut tcp = vec![0u8; 20];
                tcp[12] = 5 << 4;
                tcp[13] = flags;
                (6, tcp)
            }
            TransportProtocol::Udp => {
                let mut udp = vec![0u8; 8];
                udp[5] = 12;
                (17, udp)
            }
        };
        let payload = b"data";
        let len = transport.len() + payload.len();
        let mut buf = if src.is_ipv4() {
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[3] = (20 + len) as u8;
            ip[8] = 64;
            ip[9] = proto_num;
            ip
        } else {
            let mut ip = vec![0u8; 40];
            ip[0] = 0x60;
            ip[5] = len as u8;
            ip[6] = proto_num;
            ip[7] = 64;
            ip
        };
        buf.extend(transport);
        buf.extend(payload);
        let mut packet = InternetPacket::try_from(buf).unwrap();
        packet.set_src(&src);
        packet.set_dst(&dst);
        packet
    }

    fn tcp(src: &str, dst: &str, flags: u8) -> InternetPacket {
        packet(TransportProtocol::Tcp, src, dst, flags)
    }

    /// Ones' complement sum over data that includes a valid checksum is 0xffff.
    fn assert_valid_checksums(packet: &InternetPacket) {
        fn sum(data: &[u8]) -> u32 {
            data.chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
                .sum()
        }
        fn fold(mut sum: u32) -> u32 {
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            sum
        }
        let ipv4 = packet.dst().is_ipv4();
        let proto: u8 = if packet.protocol() == TransportProtocol::Tcp {
            6
        } else {
            17
        };
        let buf = packet.clone().inner();
        let (header, addrs) = if ipv4 { (20, 12..20) } else { (40, 8..40) };
        if ipv4 {
            assert_eq!(fold(sum(&buf[..header])), 0xffff);
        }
        let transport = &buf[header..];
        let pseudo = sum(&buf[addrs]) + proto as u32 + transport.len() as u32;
        assert_eq!(fold(pseudo + sum(transport)), 0xffff);
    }

    #[test]
    fn roundtrip() {
        let now = Instant::now();
        for (proto, client, server, proxy) in [
            (
                TransportProtocol::Tcp,
                "192.0.2.1:50000",
                "203.0.113.7:443",
                "127.0.0.1:40001",
            ),
            (
                TransportProtocol::Tcp,
                "[2001:db8::1]:50000",
                "[2001:db8::2]:443",
                "[::1]:40002",
            ),
            (
                TransportProtocol::Udp,
                "192.0.2.1:50000",
                "203.0.113.7:53",
                "127.0.0.1:40003",
            ),
        ] {
            let mut nat = Nat::new(PORTS, now);
            let mut p = packet(proto, client, server, SYN);
            let redirected = nat.redirect_to_proxy(&mut p, now).unwrap();
            assert!(redirected.is_new);
            assert_eq!(p.src(), redirected.nat_addr);
            assert_eq!(p.dst().to_string(), proxy);
            assert_eq!(p.payload(), b"data");
            assert_valid_checksums(&p);

            let mut reply = packet(proto, proxy, &redirected.nat_addr.to_string(), SYN | ACK);
            assert!(nat.redirect_to_client(&mut reply, now));
            assert_eq!(reply.src().to_string(), server);
            assert_eq!(reply.dst().to_string(), client);
            assert_valid_checksums(&reply);
        }
    }

    #[test]
    fn announces_new_connections_only() {
        let now = Instant::now();
        let mut nat = Nat::new(PORTS, now);
        let mut redirect = |mut p: InternetPacket| nat.redirect_to_proxy(&mut p, now).unwrap();
        let (client, server) = ("192.0.2.1:50000", "203.0.113.7:443");

        let syn = redirect(tcp(client, server, SYN));
        assert!(syn.is_new);
        let ack = redirect(tcp(client, server, ACK));
        assert!(!ack.is_new);
        assert_eq!(syn.nat_addr, ack.nat_addr);
        // port reuse
        assert!(redirect(tcp(client, server, SYN)).is_new);
        // A connection that predates the interception. mitmproxy's kernel answers with a RST.
        assert!(!redirect(tcp("192.0.2.1:50001", server, ACK)).is_new);

        let udp = |dst| packet(TransportProtocol::Udp, client, dst, 0);
        assert!(redirect(udp("203.0.113.7:53")).is_new);
        assert!(!redirect(udp("203.0.113.7:53")).is_new);
        // same client socket, different destination
        assert!(redirect(udp("203.0.113.8:53")).is_new);
    }

    #[test]
    fn same_client_port_to_different_servers() {
        let now = Instant::now();
        let mut nat = Nat::new(PORTS, now);
        let client = "192.0.2.1:50000";
        let servers = ["203.0.113.7:443", "203.0.113.7:80", "203.0.113.8:443"];
        let nat_addrs = servers.map(|server| {
            nat.redirect_to_proxy(&mut tcp(client, server, SYN), now)
                .unwrap()
                .nat_addr
        });
        for (server, nat_addr) in servers.iter().zip(nat_addrs) {
            let mut reply = tcp("127.0.0.1:40001", &nat_addr.to_string(), SYN | ACK);
            assert!(nat.redirect_to_client(&mut reply, now));
            assert_eq!(&reply.src().to_string(), server);
        }
    }

    #[test]
    fn unrelated_replies_are_untouched() {
        let now = Instant::now();
        let mut nat = Nat::new(PORTS, now);
        let nat_addr = nat
            .redirect_to_proxy(&mut tcp("192.0.2.1:50000", "203.0.113.7:443", SYN), now)
            .unwrap()
            .nat_addr
            .to_string();
        for (src, dst) in [
            ("127.0.0.1:40001", "127.0.0.1:9"),
            ("127.0.0.1:40009", nat_addr.as_str()),
            ("127.0.0.2:40001", nat_addr.as_str()),
        ] {
            let mut p = tcp(src, dst, ACK);
            assert!(!nat.redirect_to_client(&mut p, now));
            assert_eq!(
                (p.src().to_string().as_str(), p.dst().to_string().as_str()),
                (src, dst)
            );
        }
    }

    #[test]
    fn missing_proxy_socket() {
        let now = Instant::now();
        let mut p = packet(
            TransportProtocol::Udp,
            "[2001:db8::1]:1",
            "[2001:db8::2]:2",
            0,
        );
        assert_eq!(
            Nat::new(PORTS, now).redirect_to_proxy(&mut p, now),
            Err(NatError::NoProxySocket)
        );
    }

    #[test]
    fn exhaustion_and_expiry() {
        let now = Instant::now();
        let mut nat = Nat::new(PORTS, now);
        // All ports from 1024 on, except for the proxy's.
        let available = 65536 - 1024 - 1;
        let mut nat_addrs = std::collections::HashSet::new();
        for i in 0..available {
            let server = format!("203.0.{}.{}:443", i >> 8, i & 0xff);
            let mut p = tcp("192.0.2.1:50000", &server, SYN);
            nat_addrs.insert(nat.redirect_to_proxy(&mut p, now).unwrap().nat_addr);
        }
        assert_eq!(nat_addrs.len(), available);
        assert!(!nat_addrs.contains(&"127.0.0.1:40001".parse().unwrap()));

        let another = || tcp("192.0.2.1:50001", "203.0.113.7:443", SYN);
        assert_eq!(
            nat.redirect_to_proxy(&mut another(), now),
            Err(NatError::Exhausted)
        );
        // established connections are unaffected
        assert!(
            nat.redirect_to_proxy(&mut tcp("192.0.2.1:50000", "203.0.0.0:443", ACK), now)
                .is_ok()
        );

        let later = now + IDLE_TIMEOUT;
        assert!(nat.redirect_to_proxy(&mut another(), later).is_ok());
        assert_eq!((nat.connections.len(), nat.ports.len()), (1, 1));
    }
}
