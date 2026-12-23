# mitmproxy-windows

This package contains the following precompiled binaries for Windows:
 
 - `windows-redirector.exe`: A Rust executable that redirects traffic to mitmproxy via a Windows named pipe.
 - A vendored copy of [WinDivert](https://reqrypt.org/windivert.html), used by the redirector.


## Architecture

Intercepted connections are terminated by the Windows TCP/IP stack, there is no userspace TCP stack involved:

1. mitmproxy (unprivileged) binds regular TCP and UDP sockets on `127.0.0.1` and `::1`,
   and starts `windows-redirector.exe <pipe name> <tcp4,tcp6,udp4,udp6 ports>` (elevated).
2. The redirector captures packets to and from remote port 443 (TCP and UDP) with WinDivert and determines the process
   they belong to. Other ports are not intercepted. For intercepted
   connections, it rewrites `client -> server` to `localhost:n -> localhost:proxy`, where the port `n` identifies
   the connection, and hands the packet back to Windows. Everything else is reinjected unmodified.
3. mitmproxy's sockets reply to `localhost:n`. The redirector captures these packets as well and rewrites them
   to `server -> client`.
4. The named pipe only carries the intercept spec (to the redirector) and, for each new connection, the original
   addresses and process behind `localhost:n` (to mitmproxy). Connections that have not been announced by the
   redirector are dropped.

If the redirector exits, mitmproxy starts a new one after a second (up to 30 seconds if that keeps failing). Every
redirector gets its own loopback sockets, and connections of the previous one are closed. Nothing is intercepted in the
meantime.

The address translation is in [`redirector/src/nat.rs`](./redirector/src/nat.rs), mitmproxy's side is in
[`src/packet_sources/redirected.rs`](../src/packet_sources/redirected.rs).

`mitmproxy_rs` and `mitmproxy_windows` must be built from the same version, the interface between them is not stable.


## End-to-End Test

[`tests/e2e.py`](./tests/e2e.py) exercises local redirect mode with the real WinDivert driver. Run it from an elevated
shell, in an environment with `mitmproxy`, `mitmproxy_rs` and `mitmproxy_windows`: `python tests/e2e.py`

The bundled `WinDivert64.sys` is x64-only. Windows on ARM64 needs an ARM64 build of the driver under the same file name
(the x64 `WinDivert.dll` and `windows-redirector.exe` work with it), which must be signed or loaded in test signing mode.


## Redirector Development Setup

1. Run `pip install -e .` to install `mitmproxy_windows` as editable.
2. Run something along the lines of `mitmdump --mode local:curl`.  
   You should see a `Development mode: Compiling windows-redirector.exe...` message.
