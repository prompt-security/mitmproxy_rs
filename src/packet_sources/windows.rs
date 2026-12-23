use std::iter;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tokio::sync::mpsc::Sender;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{Instant, timeout};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
use windows::core::PCWSTR;
use windows::core::w;

use crate::intercept_conf::InterceptConf;
use crate::messages::{TransportCommand, TransportEvent};
use crate::packet_sources::redirected::{ProxySockets, RedirectorState, serve_redirected};
use crate::packet_sources::{IPC_BUF_SIZE, PacketSourceConf, PacketSourceTask};
use crate::shutdown;

const MIN_RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);
/// A redirector that has been running for this long is considered to have worked,
/// so the next failure starts over with the shortest delay.
const STABLE_AFTER: Duration = Duration::from_secs(30);
/// How long a started redirector may take to connect. This does not include the UAC prompt.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Spawn the redirector process (with elevated privileges).
fn start_redirector(executable_path: &Path, args: &str) -> Result<()> {
    log::debug!("Starting redirector: {} {args}", executable_path.display());

    let executable_path = executable_path
        .as_os_str()
        .encode_wide()
        .chain(iter::once(0))
        .collect::<Vec<u16>>();
    let args = args
        .encode_utf16()
        .chain(iter::once(0))
        .collect::<Vec<u16>>();

    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR::from_raw(executable_path.as_ptr()),
            PCWSTR::from_raw(args.as_ptr()),
            None,
            if cfg!(debug_assertions) {
                SW_SHOWNORMAL
            } else {
                SW_HIDE
            },
        )
    };
    if result.0 as u32 <= 32 {
        let err = windows::core::Error::from_thread();
        return Err(anyhow!(
            "failed to start the interception process as administrator: {err}"
        ));
    }
    Ok(())
}

pub struct WindowsConf {
    pub executable_path: PathBuf,
    pub max_reconnect_attempts: Option<u32>,
}

impl PacketSourceConf for WindowsConf {
    type Task = WindowsTask;
    type Data = UnboundedSender<InterceptConf>;

    fn name(&self) -> &'static str {
        "Windows proxy"
    }

    async fn build(
        self,
        transport_events_tx: Sender<TransportEvent>,
        transport_commands_rx: UnboundedReceiver<TransportCommand>,
        shutdown: shutdown::Receiver,
    ) -> Result<(Self::Task, Self::Data)> {
        let pipe_name = format!(
            r"\\.\pipe\mitmproxy-transparent-proxy-{}",
            std::process::id()
        );
        let (conf_tx, conf_rx) = unbounded_channel();

        Ok((
            WindowsTask {
                executable_path: self.executable_path,
                pipe_name,
                transport_events_tx,
                transport_commands_rx,
                conf_rx,
                shutdown,
                max_reconnect_attempts: self.max_reconnect_attempts,
            },
            conf_tx,
        ))
    }
}

pub struct WindowsTask {
    executable_path: PathBuf,
    pipe_name: String,
    transport_events_tx: Sender<TransportEvent>,
    transport_commands_rx: UnboundedReceiver<TransportCommand>,
    conf_rx: UnboundedReceiver<InterceptConf>,
    shutdown: shutdown::Receiver,
    max_reconnect_attempts: Option<u32>,
}

impl WindowsTask {
    /// Start a redirector and wait for it to connect.
    async fn connect(&self) -> Result<(ProxySockets, NamedPipeServer)> {
        // The pipe must exist before the redirector looks for it.
        let ipc_server = ServerOptions::new()
            .pipe_mode(PipeMode::Message)
            .first_pipe_instance(true)
            .max_instances(1)
            .in_buffer_size(IPC_BUF_SIZE as u32)
            .out_buffer_size(IPC_BUF_SIZE as u32)
            .reject_remote_clients(true)
            .create(&self.pipe_name)
            .context("failed to create named pipe")?;
        let sockets = ProxySockets::bind().await?;

        let args = format!("{} {}", self.pipe_name, sockets.ports());
        start_redirector(&self.executable_path, &args)?;

        log::debug!("Waiting for IPC connection...");
        timeout(CONNECT_TIMEOUT, ipc_server.connect())
            .await
            .context("the redirector did not connect")?
            .context("failed to connect to named pipe")?;
        log::info!("Connected to Windows redirector");
        Ok((sockets, ipc_server))
    }
}

impl PacketSourceTask for WindowsTask {
    async fn run(mut self) -> Result<()> {
        let mut state = RedirectorState::new();
        let mut shutdown = self.shutdown.clone();
        let mut delay = MIN_RECONNECT_DELAY;
        let mut attempts = 0u32;

        loop {
            let connected = tokio::select! {
                _ = shutdown.recv() => break,
                r = self.connect() => r,
            };
            let err = match connected {
                Ok((sockets, ipc_server)) => {
                    let since = Instant::now();
                    let result = serve_redirected(
                        sockets,
                        ipc_server,
                        &mut state,
                        &self.transport_events_tx,
                        &mut self.transport_commands_rx,
                        &mut self.conf_rx,
                        &self.shutdown,
                    )
                    .await;
                    if since.elapsed() >= STABLE_AFTER {
                        delay = MIN_RECONNECT_DELAY;
                        attempts = 0;
                    }
                    match result {
                        Ok(()) => break,
                        Err(e) => e,
                    }
                }
                Err(e) => e,
            };
            log::warn!("Redirector connection failed: {err:#}");

            attempts = attempts.saturating_add(1);
            if let Some(max) = self.max_reconnect_attempts
                && attempts > max
            {
                return Err(err.context(format!(
                    "Failed to reconnect to Windows redirector after {max} attempts"
                )));
            }
            log::info!(
                "Attempting to reconnect (attempt {attempts}, waiting {}s)...",
                delay.as_secs()
            );
            tokio::select! {
                _ = shutdown.recv() => break,
                _ = tokio::time::sleep(delay) => {},
            }
            delay = (delay * 2).min(MAX_RECONNECT_DELAY);
        }
        Ok(())
    }
}
