//! Serve connections that a redirector delivers to our loopback sockets.
//!
//! The Windows redirector rewrites the addresses of intercepted packets so that the operating
//! system's TCP/IP stack hands them to the regular sockets in here. For every connection, it also
//! tells us over IPC who is behind the (synthetic) source address. As both take different paths,
//! either one may arrive first.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use prost::Message;
use prost::bytes::{Buf, BytesMut};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::{Sender, UnboundedReceiver, unbounded_channel};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};

use crate::intercept_conf::InterceptConf;
use crate::ipc::redirected_connection::Protocol;
use crate::ipc::{self, RedirectedConnection};
use crate::messages::{
    ConnectionId, ConnectionIdGenerator, TransportCommand, TransportEvent, TunnelInfo,
};
use crate::network::MAX_PACKET_SIZE;
use crate::network::udp::{UdpHandler, UdpPacket};
use crate::packet_sources::{IPC_BUF_SIZE, ProxyPorts};
use crate::shutdown;

/// How long we wait for the redirector to tell us about a connection.
const ANNOUNCEMENT_TIMEOUT: Duration = Duration::from_secs(5);
/// How many datagrams we hold back per UDP flow during that time.
const MAX_WAITING_DATAGRAMS: usize = 32;
/// How long we continue to flush data and wait for the client's FIN after the proxy has closed a stream.
const LINGER_TIMEOUT: Duration = Duration::from_secs(60);
const KEEPALIVE_TIME: Duration = Duration::from_secs(28);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const MAX_READ_SIZE: usize = 1024 * 1024;
const UDP_SOCKET_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// The sockets to which connections are redirected. IPv6 may not be available.
pub struct ProxySockets {
    tcp4: TcpListener,
    tcp6: Option<TcpListener>,
    udp4: UdpSocket,
    udp6: Option<UdpSocket>,
}

impl ProxySockets {
    pub async fn bind() -> Result<Self> {
        let v4 = (Ipv4Addr::LOCALHOST, 0);
        let v6 = (Ipv6Addr::LOCALHOST, 0);
        let log_err = |e: &io::Error| log::warn!("Cannot intercept IPv6 connections: {e}");
        let sockets = Self {
            tcp4: TcpListener::bind(v4)
                .await
                .context("failed to bind TCP listener")?,
            tcp6: TcpListener::bind(v6).await.inspect_err(log_err).ok(),
            udp4: UdpSocket::bind(v4)
                .await
                .context("failed to bind UDP socket")?,
            udp6: UdpSocket::bind(v6).await.inspect_err(log_err).ok(),
        };
        for socket in [Some(&sockets.udp4), sockets.udp6.as_ref()]
            .into_iter()
            .flatten()
        {
            // Best effort: all flows share one socket.
            SockRef::from(socket)
                .set_recv_buffer_size(UDP_SOCKET_BUFFER_SIZE)
                .ok();
        }
        Ok(sockets)
    }

    pub fn ports(&self) -> ProxyPorts {
        fn port(addr: Option<io::Result<SocketAddr>>) -> u16 {
            addr.and_then(|a| a.ok()).map_or(0, |a| a.port())
        }
        ProxyPorts {
            tcp4: port(Some(self.tcp4.local_addr())),
            tcp6: port(self.tcp6.as_ref().map(|s| s.local_addr())),
            udp4: port(Some(self.udp4.local_addr())),
            udp6: port(self.udp6.as_ref().map(|s| s.local_addr())),
        }
    }
}

async fn accept(listener: &Option<TcpListener>) -> io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

async fn recv_from(socket: &Option<UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// The two ends of a connection from the client's perspective, and who the client is.
#[derive(Debug, Clone)]
struct Flow {
    client: SocketAddr,
    server: SocketAddr,
    tunnel_info: TunnelInfo,
}

/// A parsed `RedirectedConnection`.
struct Announcement {
    protocol: Protocol,
    nat_addr: SocketAddr,
    flow: Flow,
}

impl TryFrom<RedirectedConnection> for Announcement {
    type Error = anyhow::Error;

    fn try_from(msg: RedirectedConnection) -> Result<Self> {
        let addr = |a: &Option<ipc::Address>| -> Result<SocketAddr> {
            Ok(SocketAddr::try_from(
                a.as_ref().context("missing address")?,
            )?)
        };
        Ok(Self {
            protocol: msg.protocol(),
            nat_addr: addr(&msg.nat_address)?,
            flow: Flow {
                client: addr(&msg.client_address)?,
                server: addr(&msg.server_address)?,
                tunnel_info: TunnelInfo::LocalRedirector {
                    pid: msg.tunnel_info.as_ref().and_then(|t| t.pid),
                    process_name: msg.tunnel_info.and_then(|t| t.process_name),
                    remote_endpoint: None,
                },
            },
        })
    }
}

/// Matches accepted connections with announcements. Both sides are keyed by NAT address, which
/// comes from a 16-bit port, so this is bounded even if some announcements are never picked up.
#[derive(Default)]
struct TcpFlows {
    announced: HashMap<SocketAddr, Flow>,
    waiting: HashMap<SocketAddr, (TcpStream, Instant)>,
}

impl TcpFlows {
    fn announce(&mut self, nat_addr: SocketAddr, flow: Flow) -> Option<(TcpStream, Flow)> {
        match self.waiting.remove(&nat_addr) {
            Some((stream, _)) => Some((stream, flow)),
            None => {
                self.announced.insert(nat_addr, flow);
                None
            }
        }
    }

    fn accept(&mut self, nat_addr: SocketAddr, stream: TcpStream) -> Option<(TcpStream, Flow)> {
        match self.announced.remove(&nat_addr) {
            Some(flow) => Some((stream, flow)),
            None => {
                self.waiting.insert(nat_addr, (stream, Instant::now()));
                None
            }
        }
    }

    fn drop_expired(&mut self) {
        self.waiting.retain(|addr, (_, since)| {
            let keep = since.elapsed() < ANNOUNCEMENT_TIMEOUT;
            if !keep {
                log::warn!("Dropping connection from {addr}: not announced by the redirector.");
            }
            keep
        });
    }
}

/// Translates between NAT addresses and original addresses for datagrams.
#[derive(Default)]
struct UdpFlows {
    flows: HashMap<SocketAddr, Flow>,
    nat_addrs: HashMap<(SocketAddr, SocketAddr), SocketAddr>,
    waiting: HashMap<SocketAddr, (Vec<Vec<u8>>, Instant)>,
}

impl UdpFlows {
    /// Returns datagrams that arrived before the announcement.
    fn announce(&mut self, nat_addr: SocketAddr, flow: Flow) -> Vec<Vec<u8>> {
        let key = (flow.client, flow.server);
        if let Some(old) = self.flows.insert(nat_addr, flow) {
            let old_key = (old.client, old.server);
            if self.nat_addrs.get(&old_key) == Some(&nat_addr) {
                self.nat_addrs.remove(&old_key);
            }
        }
        if let Some(old) = self.nat_addrs.insert(key, nat_addr)
            && old != nat_addr
        {
            self.flows.remove(&old);
        }
        self.waiting
            .remove(&nat_addr)
            .map(|(datagrams, _)| datagrams)
            .unwrap_or_default()
    }

    fn receive(&mut self, nat_addr: SocketAddr, data: &[u8]) -> Option<&Flow> {
        if !self.flows.contains_key(&nat_addr) {
            let (datagrams, _) = self
                .waiting
                .entry(nat_addr)
                .or_insert_with(|| (Vec::new(), Instant::now()));
            if datagrams.len() < MAX_WAITING_DATAGRAMS {
                datagrams.push(data.to_vec());
            }
        }
        self.flows.get(&nat_addr)
    }

    fn drop_expired(&mut self) {
        self.waiting.retain(|addr, (_, since)| {
            let keep = since.elapsed() < ANNOUNCEMENT_TIMEOUT;
            if !keep {
                log::warn!("Dropping datagrams from {addr}: not announced by the redirector.");
            }
            keep
        });
    }
}

/// What outlives a redirector process, so that we can pick up again with a new one.
pub struct RedirectorState {
    /// The most recent interception config, which every new redirector needs to be told.
    conf: InterceptConf,
    // Connection ids must stay unique: Python may still hold streams from a previous session.
    tcp_ids: ConnectionIdGenerator,
    udp_handler: UdpHandler,
}

impl RedirectorState {
    pub fn new() -> Self {
        Self {
            conf: InterceptConf::disabled(),
            tcp_ids: ConnectionIdGenerator::tcp(),
            udp_handler: UdpHandler::new(),
        }
    }
}

/// Serve all connections of one redirector process. Returns `Ok` on shutdown,
/// and an error if the redirector is gone.
///
/// `channel` is the message-based IPC channel to the redirector. `sockets` must not be reused for
/// another redirector: it starts over with its port numbers, which would then clash with
/// what the operating system still remembers about our previous connections.
pub async fn serve_redirected<T: AsyncRead + AsyncWrite + Unpin>(
    sockets: ProxySockets,
    mut channel: T,
    state: &mut RedirectorState,
    transport_events_tx: &Sender<TransportEvent>,
    transport_commands_rx: &mut UnboundedReceiver<TransportCommand>,
    conf_rx: &mut UnboundedReceiver<InterceptConf>,
    shutdown: &shutdown::Receiver,
) -> Result<()> {
    let RedirectorState {
        conf: current_conf,
        tcp_ids,
        udp_handler,
    } = state;
    let mut ipc_buf = Vec::with_capacity(IPC_BUF_SIZE);
    let mut udp4_buf = vec![0u8; MAX_PACKET_SIZE];
    let mut udp6_buf = vec![0u8; MAX_PACKET_SIZE];

    let mut tcp_flows = TcpFlows::default();
    let mut udp_flows = UdpFlows::default();
    // Dropping this closes all connections. Without the redirector, they are dead anyhow.
    let mut tcp_tasks = JoinSet::new();

    let mut cleanup = tokio::time::interval(Duration::from_secs(1));
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let start_tcp = |tasks: &mut JoinSet<()>, id: ConnectionId, (stream, flow)| {
        tasks.spawn(serve_tcp(
            stream,
            flow,
            id,
            transport_events_tx.clone(),
            shutdown.clone(),
        ));
    };
    let receive_udp = |handler: &mut UdpHandler, flow: &Flow, payload: Vec<u8>| {
        // Like any other UDP receiver, we drop datagrams if we can't keep up.
        let Ok(permit) = transport_events_tx.try_reserve() else {
            log::warn!("Dropping incoming datagram, event channel is full.");
            return;
        };
        let packet = UdpPacket {
            src_addr: flow.client,
            dst_addr: flow.server,
            payload,
        };
        handler.receive_data(packet, flow.tunnel_info.clone(), permit);
    };
    let mut shutdown = shutdown.clone();

    // A new redirector does not intercept anything until we tell it to.
    send_conf(&mut channel, current_conf).await?;

    loop {
        ipc_buf.clear();
        let needs_cleanup = !tcp_flows.waiting.is_empty()
            || !udp_flows.waiting.is_empty()
            || udp_handler.poll_delay().is_some();

        tokio::select! {
            _ = shutdown.recv() => break,
            // pipe through changes to the intercept list
            Some(conf) = conf_rx.recv() => {
                *current_conf = conf;
                send_conf(&mut channel, current_conf).await?;
            },
            Some(_) = tcp_tasks.join_next() => {},
            // learn about new connections
            r = channel.read_buf(&mut ipc_buf) => {
                if let Err(e) = r {
                    return Err(e).context("failed to read from redirector");
                }
                if ipc_buf.is_empty() {
                    return Err(anyhow!("redirect daemon exited prematurely."));
                }
                let msg = RedirectedConnection::decode(ipc_buf.as_slice())
                    .map_err(anyhow::Error::from)
                    .and_then(Announcement::try_from)
                    .with_context(|| format!("Received invalid IPC message from redirector: {ipc_buf:?}"))?;
                match msg.protocol {
                    Protocol::Tcp => {
                        if let Some(conn) = tcp_flows.announce(msg.nat_addr, msg.flow) {
                            start_tcp(&mut tcp_tasks, tcp_ids.next_id(), conn);
                        }
                    }
                    Protocol::Udp => {
                        for payload in udp_flows.announce(msg.nat_addr, msg.flow.clone()) {
                            receive_udp(udp_handler, &msg.flow, payload);
                        }
                    }
                    Protocol::Unspecified => return Err(anyhow!("Redirector did not specify a protocol.")),
                }
            },
            // TCP connections
            r = async {
                tokio::select! {
                    r = sockets.tcp4.accept() => r,
                    r = accept(&sockets.tcp6) => r,
                }
            } => match r {
                Ok((stream, nat_addr)) => {
                    if let Some(conn) = tcp_flows.accept(nat_addr, stream) {
                        start_tcp(&mut tcp_tasks, tcp_ids.next_id(), conn);
                    }
                }
                Err(e) => log::warn!("Failed to accept redirected connection: {e}"),
            },
            // UDP datagrams
            (r, buf) = async {
                tokio::select! {
                    r = sockets.udp4.recv_from(&mut udp4_buf) => (r, &udp4_buf),
                    r = recv_from(&sockets.udp6, &mut udp6_buf) => (r, &udp6_buf),
                }
            } => match r {
                Ok((n, nat_addr)) => {
                    if let Some(flow) = udp_flows.receive(nat_addr, &buf[..n]) {
                        receive_udp(udp_handler, flow, buf[..n].to_vec());
                    }
                }
                // Windows reports ICMP errors for previously sent datagrams here.
                Err(e) => log::debug!("Failed to receive redirected datagram: {e}"),
            },
            // TCP streams have their own command channel, so this is UDP only.
            Some(command) = transport_commands_rx.recv() => {
                if let Some(packet) = udp_handler.handle_transport_command(command) {
                    // From the client's perspective, we are the server.
                    let key = (packet.dst_addr, packet.src_addr);
                    let Some(nat_addr) = udp_flows.nat_addrs.get(&key) else {
                        log::debug!("Dropping datagram for unknown client {}.", packet.dst_addr);
                        continue;
                    };
                    let socket = match nat_addr.ip() {
                        IpAddr::V4(_) => Some(&sockets.udp4),
                        IpAddr::V6(_) => sockets.udp6.as_ref(),
                    };
                    if let Some(socket) = socket
                        && let Err(e) = socket.send_to(&packet.payload, nat_addr).await
                    {
                        log::debug!("Failed to send datagram to {}: {e}", packet.dst_addr);
                    }
                }
            },
            _ = cleanup.tick(), if needs_cleanup => {
                tcp_flows.drop_expired();
                udp_flows.drop_expired();
                udp_handler.poll();
            },
        }
    }
    log::info!("Redirector shutting down.");
    Ok(())
}

async fn send_conf<T: AsyncWrite + Unpin>(channel: &mut T, conf: &InterceptConf) -> Result<()> {
    let msg = ipc::FromProxy {
        message: Some(ipc::from_proxy::Message::InterceptConf(conf.clone().into())),
    };
    channel
        .write_all(&msg.encode_to_vec())
        .await
        .context("failed to propagate interception config update")
}

/// Serve a single TCP connection.
async fn serve_tcp(
    mut stream: TcpStream,
    flow: Flow,
    connection_id: ConnectionId,
    transport_events_tx: Sender<TransportEvent>,
    mut shutdown: shutdown::Receiver,
) {
    stream.set_nodelay(true).ok();
    // Also keeps idle connections alive in the redirector.
    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_TIME)
        .with_interval(KEEPALIVE_INTERVAL);
    if let Err(e) = SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
        log::debug!("Failed to enable TCP keepalive: {e}");
    }

    let (command_tx, mut command_rx) = unbounded_channel();
    let event = TransportEvent::ConnectionEstablished {
        connection_id,
        src_addr: flow.client,
        dst_addr: flow.server,
        tunnel_info: flow.tunnel_info,
        command_tx: Some(command_tx),
    };
    if transport_events_tx.send(event).await.is_err() {
        return; // Python side is gone.
    }

    // Python's stream implementation assumes an infinite buffer, backpressure is applied by draining.
    let mut write_buf = BytesMut::new();
    let mut drain_waiters: Vec<oneshot::Sender<()>> = Vec::new();
    let mut read_waiter: Option<(usize, oneshot::Sender<Vec<u8>>)> = None;
    // The proxy wants to send a FIN once write_buf is empty.
    let mut write_eof = false;
    // FIN has been sent, or the connection is broken.
    let mut write_closed = false;
    // FIN has been received, or the connection is broken.
    let mut read_closed = false;
    // Set once the proxy has closed the stream for both reading and writing.
    let mut linger_until: Option<Instant> = None;

    loop {
        if write_buf.is_empty() {
            if !write_closed {
                for tx in drain_waiters.drain(..) {
                    tx.send(()).ok();
                }
                if write_eof {
                    stream.shutdown().await.ok();
                    write_closed = true;
                }
            }
            if write_closed && read_closed && linger_until.is_some() {
                break;
            }
        }

        let closed = linger_until.is_some();
        tokio::select! {
            _ = shutdown.recv() => break,
            _ = async { tokio::time::sleep_until(linger_until.unwrap()).await }, if closed => break,
            // Readiness may be stale, so we must not await in the handlers.
            Ok(()) = stream.writable(), if !write_buf.is_empty() => {
                match stream.try_write(&write_buf) {
                    Ok(n) => write_buf.advance(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {},
                    Err(e) => {
                        log::debug!("Failed to write to client: {e}");
                        write_buf.clear();
                        // Dropping the waiters raises an error in Python.
                        drain_waiters.clear();
                        write_closed = true;
                    }
                }
            },
            // After a close, we discard incoming data. Closing the socket with unread data
            // would send a RST, and the client may then lose the end of our response.
            Ok(()) = stream.readable(), if read_waiter.is_some() || (closed && !read_closed) => {
                let n = read_waiter.as_ref().map_or(MAX_PACKET_SIZE, |(n, _)| *n);
                let mut data = Vec::with_capacity(n);
                match stream.try_read_buf(&mut data) {
                    Ok(0) => read_closed = true,
                    Ok(_) => {},
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => {
                        log::debug!("Failed to read from client: {e}");
                        read_closed = true;
                    }
                }
                if let Some((_, tx)) = read_waiter.take() {
                    tx.send(data).ok();
                }
            },
            command = command_rx.recv(), if !closed => match command {
                Some(TransportCommand::ReadData(_, n, tx)) => {
                    if read_closed {
                        tx.send(Vec::new()).ok();
                    } else {
                        read_waiter = Some(((n as usize).clamp(1, MAX_READ_SIZE), tx));
                    }
                },
                Some(TransportCommand::WriteData(_, data)) => {
                    if !write_closed && !write_eof {
                        write_buf.extend_from_slice(&data);
                    }
                },
                Some(TransportCommand::DrainWriter(_, tx)) => {
                    // If the connection is broken, we drop tx, which raises an error in Python.
                    if !write_closed {
                        drain_waiters.push(tx);
                    } else if write_eof {
                        tx.send(()).ok();
                    }
                },
                Some(TransportCommand::CloseConnection(_, half_close)) => {
                    write_eof = true;
                    if !half_close {
                        read_waiter = None;
                        linger_until = Some(Instant::now() + LINGER_TIMEOUT);
                    }
                },
                // The stream has been garbage-collected.
                None => {
                    write_eof = true;
                    linger_until = Some(Instant::now() + LINGER_TIMEOUT);
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;
    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    const CLIENT: &str = "192.0.2.1:50000";
    const SERVER: &str = "203.0.113.7:443";

    struct Proxy {
        ports: ProxyPorts,
        redirector: DuplexStream,
        /// Ends the session of the current redirector and starts one with a new redirector.
        sessions: mpsc::UnboundedSender<(ProxySockets, DuplexStream)>,
        events: mpsc::Receiver<TransportEvent>,
        commands: mpsc::UnboundedSender<TransportCommand>,
        conf: mpsc::UnboundedSender<InterceptConf>,
        shutdown: watch::Sender<()>,
        task: JoinHandle<Result<()>>,
    }

    impl Proxy {
        async fn start() -> Self {
            let sockets = ProxySockets::bind().await.unwrap();
            let ports = sockets.ports();
            let (redirector, channel) = tokio::io::duplex(IPC_BUF_SIZE);
            let (events_tx, events) = mpsc::channel(16);
            let (commands, mut commands_rx) = unbounded_channel();
            let (conf, mut conf_rx) = unbounded_channel();
            let (shutdown, shutdown_rx) = shutdown::channel();
            let (sessions, mut sessions_rx) = unbounded_channel();
            sessions.send((sockets, channel)).unwrap();
            let task = tokio::spawn(async move {
                let mut state = RedirectorState::new();
                let mut result = Ok(());
                while let Some((sockets, channel)) = sessions_rx.recv().await {
                    result = serve_redirected(
                        sockets,
                        channel,
                        &mut state,
                        &events_tx,
                        &mut commands_rx,
                        &mut conf_rx,
                        &shutdown_rx,
                    )
                    .await;
                    if result.is_ok() {
                        break;
                    }
                }
                result
            });
            let mut proxy = Self {
                ports,
                redirector,
                sessions,
                events,
                commands,
                conf,
                shutdown,
                task,
            };
            assert_eq!(proxy.read_conf().await, InterceptConf::disabled().actions());
            proxy
        }

        /// Replace the redirector with a new one, as if it had crashed.
        async fn restart_redirector(&mut self) {
            let sockets = ProxySockets::bind().await.unwrap();
            self.ports = sockets.ports();
            let (redirector, channel) = tokio::io::duplex(IPC_BUF_SIZE);
            self.redirector = redirector;
            self.sessions.send((sockets, channel)).unwrap();
        }

        async fn read_conf(&mut self) -> Vec<String> {
            let mut buf = [0; 1024];
            let n = timeout(Duration::from_secs(5), self.redirector.read(&mut buf))
                .await
                .expect("no config")
                .unwrap();
            let msg = ipc::FromProxy::decode(&buf[..n]).unwrap();
            let Some(ipc::from_proxy::Message::InterceptConf(conf)) = msg.message else {
                panic!("{msg:?}");
            };
            conf.actions
        }

        async fn announce(&mut self, protocol: Protocol, nat_addr: SocketAddr) {
            let addr = |a: &str| Some(a.parse::<SocketAddr>().unwrap().into());
            let msg = RedirectedConnection {
                protocol: protocol.into(),
                nat_address: Some(nat_addr.into()),
                client_address: addr(CLIENT),
                server_address: addr(SERVER),
                tunnel_info: Some(ipc::TunnelInfo {
                    pid: Some(42),
                    process_name: Some("curl.exe".into()),
                }),
            };
            self.redirector
                .write_all(&msg.encode_to_vec())
                .await
                .unwrap();
        }

        /// Expect a new connection with the announced metadata.
        async fn established(
            &mut self,
        ) -> (
            ConnectionId,
            Option<mpsc::UnboundedSender<TransportCommand>>,
        ) {
            let TransportEvent::ConnectionEstablished {
                connection_id,
                src_addr,
                dst_addr,
                tunnel_info,
                command_tx,
            } = timeout(Duration::from_secs(5), self.events.recv())
                .await
                .expect("no connection")
                .unwrap();
            assert_eq!(src_addr.to_string(), CLIENT);
            assert_eq!(dst_addr.to_string(), SERVER);
            assert!(matches!(
                tunnel_info,
                TunnelInfo::LocalRedirector { pid: Some(42), process_name: Some(name), .. } if name == "curl.exe"
            ));
            (connection_id, command_tx)
        }

        async fn stop(self) {
            self.shutdown.send(()).unwrap();
            timeout(Duration::from_secs(5), self.task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    async fn read(tx: &mpsc::UnboundedSender<TransportCommand>, id: ConnectionId) -> Vec<u8> {
        let (reply, rx) = oneshot::channel();
        tx.send(TransportCommand::ReadData(id, 65535, reply))
            .unwrap();
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn drain(
        tx: &mpsc::UnboundedSender<TransportCommand>,
        id: ConnectionId,
    ) -> Result<(), oneshot::error::RecvError> {
        let (reply, rx) = oneshot::channel();
        tx.send(TransportCommand::DrainWriter(id, reply)).unwrap();
        timeout(Duration::from_secs(5), rx).await.unwrap()
    }

    #[test]
    fn proxy_ports_roundtrip() {
        let ports = ProxyPorts {
            tcp4: 1,
            tcp6: 0,
            udp4: 65535,
            udp6: 4,
        };
        assert_eq!(ports.to_string().parse::<ProxyPorts>().unwrap(), ports);
        for invalid in ["", "1,2,3", "1,2,3,4,5", "1,2,3,65536"] {
            assert!(invalid.parse::<ProxyPorts>().is_err());
        }
    }

    #[tokio::test]
    async fn tcp() {
        for announce_first in [true, false] {
            let mut proxy = Proxy::start().await;
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let nat_addr = socket.local_addr().unwrap();
            if announce_first {
                proxy.announce(Protocol::Tcp, nat_addr).await;
            }
            let mut client = socket
                .connect((Ipv4Addr::LOCALHOST, proxy.ports.tcp4).into())
                .await
                .unwrap();
            if !announce_first {
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(proxy.events.try_recv().is_err());
                proxy.announce(Protocol::Tcp, nat_addr).await;
            }
            let (id, tx) = proxy.established().await;
            assert!(id.is_tcp());
            let tx = tx.unwrap();

            client.write_all(b"request").await.unwrap();
            assert_eq!(read(&tx, id).await, b"request");
            client.shutdown().await.unwrap();
            assert_eq!(read(&tx, id).await, b"");
            assert_eq!(read(&tx, id).await, b"");

            // Larger than what fits into the socket buffers.
            let response = vec![42u8; 20_000_000];
            tx.send(TransportCommand::WriteData(id, response.clone()))
                .unwrap();
            tx.send(TransportCommand::CloseConnection(id, false))
                .unwrap();
            let mut received = Vec::new();
            timeout(Duration::from_secs(20), client.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert!(received == response);
            timeout(Duration::from_secs(5), tx.closed()).await.unwrap();
            proxy.stop().await;
        }
    }

    #[tokio::test]
    async fn tcp_half_close_and_discard() {
        let mut proxy = Proxy::start().await;
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.ports.tcp4))
            .await
            .unwrap();
        proxy
            .announce(Protocol::Tcp, client.local_addr().unwrap())
            .await;
        let (id, tx) = proxy.established().await;
        let tx = tx.unwrap();

        tx.send(TransportCommand::WriteData(id, b"bye".to_vec()))
            .unwrap();
        drain(&tx, id).await.unwrap();
        tx.send(TransportCommand::CloseConnection(id, true))
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"bye");
        // The other direction is still open...
        client.write_all(b"still here").await.unwrap();
        assert_eq!(read(&tx, id).await, b"still here");
        // ...and does not get a RST for unread data after a full close.
        tx.send(TransportCommand::CloseConnection(id, false))
            .unwrap();
        client.write_all(&vec![0; 1_000_000]).await.unwrap();
        client.shutdown().await.unwrap();
        timeout(Duration::from_secs(5), tx.closed()).await.unwrap();
        proxy.stop().await;
    }

    #[tokio::test]
    async fn tcp_reset() {
        let mut proxy = Proxy::start().await;
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.ports.tcp4))
            .await
            .unwrap();
        proxy
            .announce(Protocol::Tcp, client.local_addr().unwrap())
            .await;
        let (id, tx) = proxy.established().await;
        let tx = tx.unwrap();
        SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);

        assert_eq!(read(&tx, id).await, b"");
        let failed = async {
            loop {
                tx.send(TransportCommand::WriteData(id, vec![0; 1000]))
                    .unwrap();
                if drain(&tx, id).await.is_err() {
                    break;
                }
            }
        };
        timeout(Duration::from_secs(5), failed).await.unwrap();
        tx.send(TransportCommand::CloseConnection(id, false))
            .unwrap();
        timeout(Duration::from_secs(5), tx.closed()).await.unwrap();
        proxy.stop().await;
    }

    #[tokio::test]
    async fn unannounced_tcp_is_dropped() {
        let mut proxy = Proxy::start().await;
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.ports.tcp4))
            .await
            .unwrap();
        let mut buf = [0; 1];
        let n = timeout(ANNOUNCEMENT_TIMEOUT * 2, client.read(&mut buf))
            .await
            .expect("connection was not dropped");
        assert_eq!(n.unwrap_or(0), 0);
        assert!(proxy.events.try_recv().is_err());
        proxy.stop().await;
    }

    #[tokio::test]
    async fn udp() {
        for announce_first in [true, false] {
            let mut proxy = Proxy::start().await;
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            client
                .connect((Ipv4Addr::LOCALHOST, proxy.ports.udp4))
                .await
                .unwrap();
            let nat_addr = client.local_addr().unwrap();
            if announce_first {
                proxy.announce(Protocol::Udp, nat_addr).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            client.send(b"one").await.unwrap();
            client.send(b"two").await.unwrap();
            if !announce_first {
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(proxy.events.try_recv().is_err());
                proxy.announce(Protocol::Udp, nat_addr).await;
            }
            let (id, tx) = proxy.established().await;
            assert!(!id.is_tcp());
            assert!(tx.is_none());

            assert_eq!(read(&proxy.commands, id).await, b"one");
            assert_eq!(read(&proxy.commands, id).await, b"two");
            proxy
                .commands
                .send(TransportCommand::WriteData(id, b"reply".to_vec()))
                .unwrap();
            let mut buf = [0; 16];
            let n = timeout(Duration::from_secs(5), client.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"reply");
            assert!(proxy.events.try_recv().is_err());
            proxy.stop().await;
        }
    }

    #[tokio::test]
    async fn conf_and_redirector_exit() {
        let mut proxy = Proxy::start().await;
        proxy
            .conf
            .send(InterceptConf::try_from("curl").unwrap())
            .unwrap();
        assert_eq!(proxy.read_conf().await, ["curl"]);

        drop(proxy.redirector);
        drop(proxy.sessions);
        let result = timeout(Duration::from_secs(5), proxy.task).await.unwrap();
        assert!(result.unwrap().is_err());
    }

    #[tokio::test]
    async fn new_redirector() {
        let mut proxy = Proxy::start().await;
        proxy
            .conf
            .send(InterceptConf::try_from("curl").unwrap())
            .unwrap();
        assert_eq!(proxy.read_conf().await, ["curl"]);
        let mut old_client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.ports.tcp4))
            .await
            .unwrap();
        proxy
            .announce(Protocol::Tcp, old_client.local_addr().unwrap())
            .await;
        let (old_id, old_tx) = proxy.established().await;
        let old_tx = old_tx.unwrap();
        old_client.write_all(b"old").await.unwrap();
        assert_eq!(read(&old_tx, old_id).await, b"old");

        proxy.restart_redirector().await;
        // The new redirector learns what to intercept...
        assert_eq!(proxy.read_conf().await, ["curl"]);
        // ...connections of the old one are closed...
        timeout(Duration::from_secs(5), old_tx.closed())
            .await
            .unwrap();
        let mut buf = [0; 1];
        let n = timeout(Duration::from_secs(5), old_client.read(&mut buf))
            .await
            .unwrap();
        assert_eq!(n.unwrap_or(0), 0);
        // ...and new ones work, with an id of their own.
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.ports.tcp4))
            .await
            .unwrap();
        proxy
            .announce(Protocol::Tcp, client.local_addr().unwrap())
            .await;
        let (id, tx) = proxy.established().await;
        assert_ne!(id, old_id);
        client.write_all(b"new").await.unwrap();
        assert_eq!(read(&tx.unwrap(), id).await, b"new");
        proxy.stop().await;
    }
}
