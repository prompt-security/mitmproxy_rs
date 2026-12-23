
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use std::{env, thread};

use anyhow::{anyhow, Context, Result};
use internet_packet::{ConnectionId, InternetPacket, TransportProtocol};
use log::{debug, error, info, warn};
use lru_time_cache::LruCache;
use mitmproxy::intercept_conf::{InterceptConf, ProcessInfo};
use mitmproxy::ipc;
use mitmproxy::ipc::FromProxy;
use mitmproxy::ipc::redirected_connection::Protocol;
use mitmproxy::packet_sources::{IPC_BUF_SIZE, ProxyPorts};
use mitmproxy::windows::network::network_table;
use mitmproxy::processes::get_process_name;
use mitmproxy::MAX_PACKET_SIZE;
use prost::Message;
use std::io::Cursor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, PipeMode};
use tokio::sync::mpsc;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use windivert::address::WinDivertAddress;
use windivert::prelude::*;

use nat::Nat;

/// How many packets to receive from or send to WinDivert at once.
/// WinDivert does not wait for a batch to fill up, so this does not add latency.
const BATCH_SIZE: usize = 64;

#[derive(Debug)]
enum Event {
    /// A packet between a local application and the network.
    NetworkPacket(WinDivertAddress<NetworkLayer>, Vec<u8>),
    /// A packet sent by one of mitmproxy's loopback sockets.
    ProxyPacket(WinDivertAddress<NetworkLayer>, Vec<u8>),
    SocketInfo(WinDivertAddress<SocketLayer>),
    Ipc(ipc::from_proxy::Message),
}

#[derive(Debug)]
enum ConnectionState {
    Known(ConnectionAction),
    Unknown(Vec<(WinDivertAddress<NetworkLayer>, InternetPacket)>),
}

#[derive(Debug, Clone)]
enum ConnectionAction {
    None,
    Intercept(ProcessInfo),
}

struct ActiveListeners(HashMap<(SocketAddr, TransportProtocol), ProcessInfo>);

impl ActiveListeners {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    pub fn insert(
        &mut self,
        mut socket: SocketAddr,
        protocol: TransportProtocol,
        process_info: ProcessInfo,
    ) -> Option<ProcessInfo> {
        if socket.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
            // Dual-stack binds: binding to [::] actually binds to 0.0.0.0 as well.
            socket.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        }
        self.0.insert((socket, protocol), process_info)
    }

    pub fn remove(
        &mut self,
        mut socket: SocketAddr,
        protocol: TransportProtocol,
    ) -> Option<ProcessInfo> {
        if socket.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
            socket.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        }
        self.0.remove(&(socket, protocol))
    }

    pub fn get(&self, mut socket: SocketAddr, protocol: TransportProtocol) -> Option<&ProcessInfo> {
        if !self.0.contains_key(&(socket, protocol)) {
            socket.set_ip(Ipv4Addr::UNSPECIFIED.into());
        }
        self.0.get(&(socket, protocol))
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    if cfg!(debug_assertions) {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    }
    let args: Vec<String> = env::args().collect();
    let pipe_name = args
        .get(1)
        .map(|x| x.as_str())
        .context("Usage: windows-redirector.exe <pipe name> <proxy ports>")?;
    let proxy_ports: ProxyPorts = args.get(2).context("Missing proxy ports.")?.parse()?;

    let ipc_client = ClientOptions::new()
        .pipe_mode(PipeMode::Message)
        .open(pipe_name)
        .context("Cannot open pipe")?;

    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<Event>();
    let (mut ipc_tx, ipc_rx) = mpsc::unbounded_channel::<ipc::RedirectedConnection>();

    // We currently rely on handles being automatically closed when the program exits.
    // only needed for forward mode
    // let _icmp_handle = WinDivert::new("icmp", WinDivertLayer::Network, 1042, WinDivertFlags::new().set_drop()).context("Error opening WinDivert handle")?;

    // Socket events must cover every connection the network filter diverts, or its packets wait for an event that never comes.
    let socket_handle = WinDivert::socket(
        "tcp || udp",
        1041,
        WinDivertFlags::new().set_recv_only().set_sniff(),
    )?;
    // WinDivert's syntax supports IP ranges (https://github.com/basil00/Divert/issues/250#issuecomment-723515347)
    // Only port 443 (HTTPS and QUIC), TCP and UDP: other ports, plain HTTP included, go out untouched.
    let wd_net_filter = "!loopback && ((ip && remoteAddr < 224.0.0.0) || (ipv6 && remoteAddr < ff00::)) && remotePort == 443 && (tcp || udp)";
    let network_handle = WinDivert::network(wd_net_filter, 1040, WinDivertFlags::new())?;
    // Handles only see injected packets if their priority is lower than that of the injecting
    // handle, so nothing we inject comes back to us.
    let proxy_handle = WinDivert::network(proxy_filter(&proxy_ports), 1040, WinDivertFlags::new())?;
    let inject_handle = WinDivert::network("false", 1039, WinDivertFlags::new().set_send_only())?;

    let tx_clone = event_tx.clone();
    thread::spawn(move || relay_socket_events(socket_handle, tx_clone));
    let tx_clone = event_tx.clone();
    thread::spawn(move || relay_network_events(network_handle, tx_clone, Event::NetworkPacket));
    let tx_clone = event_tx.clone();
    thread::spawn(move || relay_network_events(proxy_handle, tx_clone, Event::ProxyPacket));

    let mut state = InterceptConf::disabled();
    event_tx.send(Event::Ipc(ipc::from_proxy::Message::InterceptConf(state.clone().into())))?;

    tokio::spawn(async move {
        if let Err(e) = handle_ipc(ipc_client, ipc_rx, event_tx).await {
            error!("Error handling IPC: {e}");
            std::process::exit(1);
        }
    });

    let mut connections = LruCache::<ConnectionId, ConnectionState>::with_expiry_duration(
        Duration::from_secs(60 * 10),
    );
    let mut active_listeners = ActiveListeners::new();
    let mut nat = Nat::new(proxy_ports, Instant::now());
    let mut injector = Injector::new(inject_handle);

    loop {
        let result = match event_rx.try_recv() {
            Ok(event) => event,
            Err(_) => {
                // Nothing left to do for now, so don't hold back any packets.
                injector.flush();
                event_rx.recv().await.unwrap()
            }
        };
        match result {
            Event::NetworkPacket(address, data) => {
                // We received a network packet and now need to figure out what to do with it.

                let packet = match InternetPacket::try_from(data) {
                    Ok(p) => p,
                    Err(e) => {
                        debug!("Error parsing packet: {e:?}");
                        continue;
                    }
                };

                debug!(
                    "Received packet: {} {} {}",
                    packet.connection_id(),
                    packet.tcp_flag_str(),
                    packet.payload().len()
                );

                let is_multicast = packet.src_ip().is_multicast() || packet.dst_ip().is_multicast();
                let is_loopback_only =
                    packet.src_ip().is_loopback() && packet.dst_ip().is_loopback();
                if is_multicast || is_loopback_only {
                    debug!(
                        "skipping multicast={is_multicast} loopback={is_loopback_only}"
                    );
                    injector.handle.send(&WinDivertPacket {
                        address,
                        data: packet.inner().into(),
                    })?;
                    continue;
                }

                match connections.get_mut(&packet.connection_id()) {
                    Some(state) => match state {
                        ConnectionState::Known(s) => {
                            process_packet(address, packet, s, &mut injector, &mut nat, &mut ipc_tx)?;
                        }
                        ConnectionState::Unknown(packets) => {
                            packets.push((address, packet));
                        }
                    },
                    None => {
                        // Sockets that were already open when the intercept spec was last changed don't
                        // necessarily emit another socket event. For example, the Windows DNS client reuses
                        // its UDP sockets, so waiting for an event would stall name resolution.
                        let is_udp = packet.protocol() == TransportProtocol::Udp;
                        let known_socket = if address.outbound() && is_udp {
                            active_listeners.get(packet.src(), packet.protocol())
                        } else if !address.outbound() {
                            active_listeners.get(packet.dst(), packet.protocol())
                        } else {
                            None
                        };

                        if address.outbound() && known_socket.is_none() {
                            // We expect a corresponding socket event soon.
                            debug!("Adding unknown packet: {}", packet.connection_id());
                            connections.insert(
                                packet.connection_id(),
                                ConnectionState::Unknown(vec![(address, packet)]),
                            );
                        } else {
                            // For incoming packets, there won't be a socket event if we capture
                            // before it reaches the socket, so we need to make a decision now.
                            let action = {
                                if let Some(proc_info) = known_socket {
                                    debug!(
                                        "Packet for known application: {:?} ({})",
                                        &proc_info.process_name, &proc_info.pid
                                    );
                                    if state.should_intercept(proc_info) {
                                        ConnectionAction::Intercept(proc_info.clone())
                                    } else {
                                        ConnectionAction::None
                                    }
                                } else {
                                    debug!("Unknown inbound packet. Passing through.");
                                    ConnectionAction::None
                                }
                            };
                            insert_into_connections(
                                packet.connection_id(),
                                &action,
                                &address.event(),
                                &mut connections,
                                &mut injector,
                                &mut nat,
                                &mut ipc_tx,
                            )?;
                            process_packet(
                                address,
                                packet,
                                &action,
                                &mut injector,
                                &mut nat,
                                &mut ipc_tx,
                            )?;
                        }
                    }
                }
            }
            Event::SocketInfo(address) => {
                if address.process_id() == 4 {
                    // We get some weird operating system events here, which are not useful.
                    debug!("Skipping PID 4");
                    continue;
                }

                let Ok(proto) = TransportProtocol::try_from(address.protocol()) else {
                    warn!("Unknown transport protocol: {}", address.protocol());
                    continue;
                };
                let connection_id = ConnectionId {
                    proto,
                    src: SocketAddr::from((address.local_address(), address.local_port())),
                    dst: SocketAddr::from((address.remote_address(), address.remote_port())),
                };

                if connection_id.src.ip().is_multicast() || connection_id.dst.ip().is_multicast() {
                    continue;
                }

                match address.event() {
                    WinDivertEvent::SocketConnect | WinDivertEvent::SocketAccept => {
                        let make_entry = match connections.get(&connection_id) {
                            None => true,
                            Some(e) => matches!(e, ConnectionState::Unknown(_)),
                        };

                        debug!(
                            "{:<15?} make_entry={} pid={} {}",
                            address.event(),
                            make_entry,
                            address.process_id(),
                            connection_id
                        );

                        if !make_entry {
                            continue;
                        }

                        let proc_info = {
                            let pid = address.process_id();
                            ProcessInfo {
                                pid,
                                process_name: get_process_name(pid)
                                    .map(|x| x.to_string_lossy().into_owned())
                                    .ok(),
                            }
                        };

                        let action = if state.should_intercept(&proc_info) {
                            ConnectionAction::Intercept(proc_info)
                        } else {
                            ConnectionAction::None
                        };

                        insert_into_connections(
                            connection_id,
                            &action,
                            &address.event(),
                            &mut connections,
                            &mut injector,
                            &mut nat,
                            &mut ipc_tx,
                        )?;
                    }
                    WinDivertEvent::SocketListen => {
                        let pid = address.process_id();
                        let process_name = get_process_name(pid)
                            .map(|x| x.to_string_lossy().into_owned())
                            .ok();
                        debug!("Registering {:?} on {}.", process_name, connection_id.src);
                        active_listeners.insert(
                            connection_id.src,
                            proto,
                            ProcessInfo { pid, process_name },
                        );
                    }
                    WinDivertEvent::SocketClose => {
                        // We cannot clean up here because there are still final packets on connections after this event,
                        // But at least we can release memory for unknown connections.
                        if let Some(ConnectionState::Unknown(packets)) =
                            connections.get_mut(&connection_id)
                        {
                            packets.clear();
                        }

                        // There might be listen sockets we can clean up.
                        active_listeners.remove(connection_id.src, proto);
                    }
                    _ => {}
                }
            }
            Event::ProxyPacket(address, data) => {
                let mut packet = match InternetPacket::try_from(data) {
                    Ok(p) => p,
                    Err(e) => {
                        debug!("Error parsing packet from proxy: {e:?}");
                        continue;
                    }
                };
                if nat.redirect_to_client(&mut packet, Instant::now()) {
                    debug!(
                        "Injecting: {} {} {}",
                        packet.connection_id(),
                        packet.tcp_flag_str(),
                        packet.payload().len()
                    );
                    injector.queue(packet);
                } else {
                    // Someone else is talking to mitmproxy's sockets, which is none of our business.
                    injector.handle.send(&WinDivertPacket::<NetworkLayer> {
                        address,
                        data: packet.inner().into(),
                    })?;
                }
            }
            Event::Ipc(ipc::from_proxy::Message::Packet(_)) => {
                return Err(anyhow!("Received unexpected packet over IPC."));
            }
            Event::Ipc(ipc::from_proxy::Message::InterceptConf(conf)) => {
                state = conf.try_into()?;
                info!("{}", state.description());

                // Handle preexisting connections.
                connections.clear();
                active_listeners.clear();
                for e in network_table()? {
                    let proc_info = ProcessInfo {
                        pid: e.pid,
                        process_name: get_process_name(e.pid)
                            .map(|x| x.to_string_lossy().into_owned())
                            .ok(),
                    };
                    let proto = TransportProtocol::try_from(e.protocol)?;
                    if e.remote_addr.ip().is_unspecified() {
                        active_listeners.insert(e.local_addr, proto, proc_info);
                    } else {
                        let connection_id = ConnectionId {
                            proto,
                            src: e.local_addr,
                            dst: e.remote_addr,
                        };
                        let action = if state.should_intercept(&proc_info) {
                            ConnectionAction::Intercept(proc_info)
                        } else {
                            ConnectionAction::None
                        };
                        insert_into_connections(
                            connection_id,
                            &action,
                            &WinDivertEvent::ReflectOpen,
                            &mut connections,
                            &mut injector,
                            &mut nat,
                            &mut ipc_tx,
                        )?;
                    }
                }
            }
        }
    }
}

async fn handle_ipc(
    mut ipc: NamedPipeClient,
    mut ipc_rx: UnboundedReceiver<ipc::RedirectedConnection>,
    tx: UnboundedSender<Event>,
) -> Result<()> {
    let mut buf = [0u8; IPC_BUF_SIZE];
    info!("IPC handler started, beginning read loop");
    loop {
        tokio::select! {
            r = ipc.read(&mut buf) => {
                match r {
                    Ok(len) if len > 0 => {
                        info!("Received IPC message: {} bytes", len);

                        let mut cursor = Cursor::new(&buf[..len]);
                        let Ok(FromProxy { message: Some(message)}) = FromProxy::decode(&mut cursor) else {
                            return Err(anyhow!("Received invalid IPC message: {:?}", &buf[..len]));
                        };
                        assert_eq!(cursor.position(), len as u64);

                        tx.send(Event::Ipc(message))?;
                    }
                    Ok(len) => {
                        warn!("IPC read returned 0 bytes. Exiting.");
                        std::process::exit(0);
                    }
                    Err(e) => {
                        error!("IPC read error: {}. Exiting.", e);
                        std::process::exit(1);
                    }
                }
            },
            Some(connection) = ipc_rx.recv() => {
                connection.encode(&mut buf.as_mut_slice())?;
                let len = connection.encoded_len();

                ipc.write_all(&buf[..len]).await?;
            }
        }
    }
}

/// Repeatedly call WinDivertRecvEx to get socket info and feed them into the channel.
fn relay_socket_events(handle: WinDivert<SocketLayer>, tx: UnboundedSender<Event>) {
    loop {
        let packets = handle.recv_ex(1); // FIXME: more?
        match packets {
            Ok(packets) => {
                for packet in packets {
                    if tx.send(Event::SocketInfo(packet.address)).is_err() {
                        return; // main thread shut down.
                    }
                }
            }
            Err(err) => {
                eprintln!("WinDivert Error: {err:?}");
                std::process::exit(74);
            }
        };
    }
}

/// Repeatedly call WinDivertRecvEx to get network packets and feed them into the channel.
fn relay_network_events(
    handle: WinDivert<NetworkLayer>,
    tx: UnboundedSender<Event>,
    make_event: fn(WinDivertAddress<NetworkLayer>, Vec<u8>) -> Event,
) {
    let mut buf = vec![0u8; MAX_PACKET_SIZE * BATCH_SIZE];
    loop {
        let packets = handle.recv_ex(Some(&mut buf), BATCH_SIZE);
        match packets {
            Ok(packets) => {
                for packet in packets {
                    if tx
                        .send(make_event(packet.address, packet.data.into()))
                        .is_err()
                    {
                        return; // main thread shut down.
                    }
                }
            }
            Err(err) => {
                eprintln!("WinDivert Error: {err:?}");
                std::process::exit(74);
            }
        };
    }
}

fn insert_into_connections(
    connection_id: ConnectionId,
    action: &ConnectionAction,
    event: &WinDivertEvent,
    connections: &mut LruCache<ConnectionId, ConnectionState>,
    injector: &mut Injector,
    nat: &mut Nat,
    ipc_tx: &mut UnboundedSender<ipc::RedirectedConnection>,
) -> Result<()> {
    debug!("Adding: {} with {:?} ({:?})", &connection_id, action, event);
    // no matter which action we do, the reverse direction is whitelisted.

    let existing1 = connections.insert(
        connection_id.reverse(),
        ConnectionState::Known(ConnectionAction::None),
    );
    let existing2 = connections.insert(connection_id, ConnectionState::Known(action.clone()));

    if let Some(ConnectionState::Unknown(packets)) = existing1 {
        for (a, p) in packets {
            process_packet(a, p, &ConnectionAction::None, injector, nat, ipc_tx)?;
        }
    }
    if let Some(ConnectionState::Unknown(packets)) = existing2 {
        for (a, p) in packets {
            process_packet(a, p, action, injector, nat, ipc_tx)?;
        }
    }
    Ok(())
}

fn process_packet(
    address: WinDivertAddress<NetworkLayer>,
    mut packet: InternetPacket,
    action: &ConnectionAction,
    injector: &mut Injector,
    nat: &mut Nat,
    ipc_tx: &mut UnboundedSender<ipc::RedirectedConnection>,
) -> Result<()> {
    match action {
        ConnectionAction::None => {
            debug!(
                "Forwarding: {} {} outbound={} loopback={}",
                packet.connection_id(),
                packet.tcp_flag_str(),
                address.outbound(),
                address.loopback()
            );
            injector
                .handle
                .send(&WinDivertPacket::<NetworkLayer> {
                    address,
                    data: packet.inner().into(),
                })
                .context("failed to re-inject packet")?;
        }
        ConnectionAction::Intercept(ProcessInfo { pid, process_name }) => {
            info!(
                "Intercepting: {} {} outbound={} loopback={}",
                packet.connection_id(),
                packet.tcp_flag_str(),
                address.outbound(),
                address.loopback()
            );

            let connection = packet.connection_id();
            let redirected = match nat.redirect_to_proxy(&mut packet, Instant::now()) {
                Ok(redirected) => redirected,
                Err(e) => {
                    // Fail closed: Do not let traffic bypass the proxy.
                    warn!("Dropping packet, cannot redirect {connection}: {e:?}");
                    return Ok(());
                }
            };
            if redirected.is_new {
                let protocol = match connection.proto {
                    TransportProtocol::Tcp => Protocol::Tcp,
                    TransportProtocol::Udp => Protocol::Udp,
                };
                ipc_tx.send(ipc::RedirectedConnection {
                    protocol: protocol.into(),
                    nat_address: Some(redirected.nat_addr.into()),
                    client_address: Some(connection.src.into()),
                    server_address: Some(connection.dst.into()),
                    tunnel_info: Some(ipc::TunnelInfo {
                        pid: Some(*pid),
                        process_name: process_name.clone(),
                    }),
                })?;
            }
            injector.queue(packet);
        }
    }
    Ok(())
}

/// Hands packets with rewritten addresses to the Windows TCP/IP stack, in batches to save system calls.
struct Injector {
    handle: WinDivert<NetworkLayer>,
    queue: Vec<WinDivertPacket<'static, NetworkLayer>>,
}

impl Injector {
    fn new(handle: WinDivert<NetworkLayer>) -> Self {
        Self {
            handle,
            queue: Vec::with_capacity(BATCH_SIZE),
        }
    }

    /// The packet is sent with the next flush at the latest.
    fn queue(&mut self, packet: InternetPacket) {
        let mut address = unsafe { WinDivertAddress::<NetworkLayer>::new() };
        // if outbound is false, incoming connections are not re-injected into the right iface.
        address.set_outbound(true);
        address.set_ip_checksum(true);
        address.set_tcp_checksum(true);
        address.set_udp_checksum(true);
        self.queue.push(WinDivertPacket::<NetworkLayer> {
            address,
            data: packet.inner().into(),
        });
        if self.queue.len() >= BATCH_SIZE {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.queue.is_empty() {
            return;
        }
        if let Err(e) = self.handle.send_ex(&self.queue) {
            // Not fatal, this is the same as packets lost on the network.
            warn!("Failed to inject packets: {e}");
        }
        self.queue.clear();
    }
}

/// Matches everything sent by mitmproxy's loopback sockets.
fn proxy_filter(ports: &ProxyPorts) -> String {
    let src_port = |proto: &str, v4: u16, v6: u16| {
        let ports: Vec<String> = [("ip", v4), ("ipv6", v6)]
            .into_iter()
            .filter(|(_, port)| *port != 0)
            .map(|(ip, port)| format!("({ip} && {proto}.SrcPort == {port})"))
            .collect();
        match ports.is_empty() {
            true => "false".to_string(),
            false => ports.join(" || "),
        }
    };
    format!(
        "loopback && ({} || {})",
        src_port("tcp", ports.tcp4, ports.tcp6),
        src_port("udp", ports.udp4, ports.udp6)
    )
}
