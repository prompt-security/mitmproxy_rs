"""
End-to-end check of local redirect mode with the real WinDivert driver.

Usage (elevated, in an environment with mitmproxy, mitmproxy_rs and mitmproxy_windows): python e2e.py

The test-net destinations are unreachable, so every reply must come from the proxy.
"""
import asyncio, hashlib, os, subprocess, sys, tempfile, time, traceback
import mitmproxy_rs
from mitmproxy_rs import local

# In a venv, sys.executable is a launcher: the actual interpreter has another PID.
PYTHON = getattr(sys, "_base_executable", sys.executable)
BIG = os.urandom(1 << 20) * 30
seen, results = [], []

async def tcp(s):
    info = {k: s.get_extra_info(k, None) for k in ("peername", "sockname", "pid", "process_name")}
    seen.append(("tcp", info))
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = await s.read(65535)
        if not d: s.close(); return
        buf += d
    head, body = buf.split(b"\r\n\r\n", 1)
    path = head.split()[1]
    if path == b"/hold":
        await asyncio.sleep(5)
    if path == b"/upload":
        n = int([l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0].split(b":")[1])
        h = hashlib.sha256(body); got = len(body)
        while got < n:
            d = await s.read(65535)
            if not d: break
            h.update(d); got += len(d)
        out = h.hexdigest().encode()
    else:
        out = BIG if path == b"/big" else b"proxied"
    s.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(out))
    for i in range(0, len(out), 1 << 16):
        s.write(out[i:i + (1 << 16)]); await s.drain()
    s.close()

async def udp(s):
    seen.append(("udp", {k: s.get_extra_info(k, None) for k in ("peername", "sockname", "pid", "process_name")}))
    while d := await s.read(65535):
        s.write(b"re:" + d); await s.drain()

async def run(*args, timeout=60):
    p = await asyncio.create_subprocess_exec(*args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        o, e = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill(); return -1, b"", b"timeout", p.pid
    return p.returncode, o, e, p.pid

def curl(*a, t=20):
    return run("curl.exe", "-sS", "-m", str(t), "--noproxy", "*", *a, timeout=t + 10)

def check(name, ok, detail=""):
    results.append(ok); print("PASS" if ok else "FAIL", name, detail, flush=True)

UDP_CLIENT = """
import socket,sys,time
time.sleep(2)
f=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
s=socket.socket(f,socket.SOCK_DGRAM); s.settimeout(8)
for host in sys.argv[1:]:
    for m in (b'a',b'b'*1200):
        s.sendto(m,(host,443)); d,a=s.recvfrom(65535)
        assert d==b're:'+m and a[0]==host,(d[:20],a)
print('ok')
"""

ADDON = """
def request(flow):
    from mitmproxy import http
    if flow.request.path == "/fake":
        flow.response = http.Response.make(200, b"from mitmproxy")
def response(flow):
    flow.response.headers["x-e2e"] = "intercepted"
"""

async def mitmdump():
    """The real thing: mitmproxy intercepting curl."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        addon, log = os.path.join(d, "addon.py"), os.path.join(d, "log.txt")
        with open(addon, "w") as f: f.write(ADDON)
        with open(log, "wb") as f:
            p = await asyncio.create_subprocess_exec(
                sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
                "--mode", "local:curl", "-s", addon, "--set", "confdir=" + d,
                # The test-net has no server to connect to.
                "--set", "connection_strategy=lazy", stdout=f, stderr=f)
            try:
                await asyncio.sleep(10)
                _, o, e, _ = await curl("http://203.0.113.7:443/fake")
                check("mitmdump http", o == b"from mitmproxy", repr(e))
                _, o, e, _ = await curl("-k", "-o", "NUL", "-D", "-", "https://github.com/")
                check("mitmdump https", b"x-e2e: intercepted" in o.lower(), f"{o[:60]!r} {e!r}")
            finally:
                p.terminate(); await p.wait()
        with open(log) as f: text = f.read()
        bad = [l for l in text.splitlines() if "Traceback" in l or "prematurely" in l or "invalid IPC" in l]
        check("mitmdump log is clean", not bad, repr(bad or ""))

async def main():
    r = await local.start_local_redirector(tcp, udp)
    async def step(name, coro):
        try: await coro
        except Exception as e:
            traceback.print_exc(); check(name, False, repr(e))
    r.set_intercept("curl")
    await asyncio.sleep(8)

    async def basic(host, want):
        seen.clear(); t = time.time()
        rc, o, e, pid = await curl(f"http://{host}:443/hello")
        i = seen[0][1] if seen else {}
        check(f"tcp {host}", o == b"proxied" and i.get("pid") == pid and i["sockname"][:2] == (want, 443)
              and i["process_name"].lower().endswith("curl.exe"), f"rc={rc} {e!r} {i} {time.time()-t:.2f}s")
    await step("ipv4", basic("203.0.113.7", "203.0.113.7"))
    await step("ipv6", basic("[2001:db8::7]", "2001:db8::7"))

    async def big():
        f = tempfile.mktemp(); t = time.time()
        rc, o, e, _ = await curl("-o", f, "http://203.0.113.7:443/big", t=60)
        ok = rc == 0 and open(f, "rb").read() == BIG
        check("30 MiB download", ok, f"rc={rc} {e!r} {30/(time.time()-t):.1f} MiB/s")
        open(f, "wb").write(BIG); t = time.time()
        rc, o, e, _ = await curl("-H", "Expect:", "--data-binary", "@" + f, "http://203.0.113.7:443/upload", t=60)
        check("30 MiB upload", o.decode() == hashlib.sha256(BIG).hexdigest(), f"rc={rc} {e!r} {30/(time.time()-t):.1f} MiB/s")
        os.unlink(f)
    await step("bulk", big())

    async def concurrent():
        rs = await asyncio.gather(*[curl(f"http://203.0.113.{i}:443/x", t=40) for i in range(1, 41)])
        check("40 concurrent", all(x[1] == b"proxied" for x in rs), str([x[2] for x in rs if x[1] != b"proxied"][:3]))
    await step("concurrent", concurrent())

    async def kernel():
        c = asyncio.create_task(curl("http://203.0.113.7:443/hold"))
        await asyncio.sleep(2)
        _, o, _, _ = await run("netstat.exe", "-ano", "-p", "TCP")
        lines = [l.split() for l in o.decode().splitlines() if l.strip().endswith(str(os.getpid()))]
        lis = {l[1] for l in lines if "LISTENING" in l}
        est = [l for l in lines if "ESTABLISHED" in l and l[1] in lis]
        check("kernel owns the proxy's TCP endpoint", bool(est) and all(l.startswith(("127.0.0.1:", "[::1]:")) for l in lis), f"{est} {lis}")
        await c
    await step("kernel", kernel())

    async def udp_t(*hosts):
        seen.clear()
        p = await asyncio.create_subprocess_exec(PYTHON, "-c", UDP_CLIENT, *hosts, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        r.set_intercept(f"curl,{p.pid}")
        o, e = await p.communicate()
        us = [i for k, i in seen if k == "udp"]
        check(f"udp {hosts}", o.strip() == b"ok" and [u["sockname"][0] for u in us] == list(hosts) and all(u["pid"] == p.pid for u in us), f"{us} {e[-200:]!r}")
    await step("udp4", udp_t("203.0.113.7", "203.0.113.8"))
    await step("udp6", udp_t("2001:db8::7"))

    async def direct():
        r.set_intercept("nothing-matches"); await asyncio.sleep(3); seen.clear()
        rc, o, e, _ = await curl("-o", "NUL", "-w", "%{http_code}", "https://github.com/")
        check("not intercepted goes direct", o == b"200" and not seen, f"{o} {e!r}")
    await step("direct", direct())

    async def other_port():
        r.set_intercept("curl"); await asyncio.sleep(3); seen.clear()
        rc, o, e, _ = await curl("http://203.0.113.7:8080/hello", t=4)
        rc2, o2, e2, _ = await curl("-o", "NUL", "-w", "%{http_code}", "http://example.com/")
        check("only port 443 is intercepted", rc == 28 and o2 == b"200" and not seen, f"{rc} {o2} {seen}")
    await step("other port", other_port())

    async def restart():
        # A held request must fail when the redirector dies, and a new redirector must take over.
        c = asyncio.create_task(curl("http://203.0.113.7:443/hold")); await asyncio.sleep(1)
        await run("taskkill.exe", "/F", "/IM", "windows-redirector.exe"); t = time.time(); ok = False
        while not ok and time.time() - t < 30:
            ok = (await curl("http://203.0.113.7:443/hello", t=2))[1] == b"proxied"
        took = time.time() - t
        more = await asyncio.gather(*[curl(f"http://203.0.113.{i}:443/x", t=20) for i in range(1, 41)])
        check("a new redirector takes over", ok and all(x[1] == b"proxied" for x in more), f"after {took:.1f}s")
        await c
    await step("restart", restart())

    async def preexisting():
        # An idle direct connection must be reset once its process gets intercepted, as before.
        code = "import socket,time;s=socket.create_connection(('github.com',443));print('up',flush=True);time.sleep(6)\ntry:\n s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n');s.settimeout(8);print('data',s.recv(9))\nexcept OSError as e: print('err',e.winerror)"
        p = await asyncio.create_subprocess_exec(PYTHON, "-c", code, stdout=subprocess.PIPE)
        await p.stdout.readline(); r.set_intercept(str(p.pid))
        o, _ = await p.communicate()
        check("pre-existing connection is reset", o.startswith(b"err 10054"), repr(o))
    await step("preexisting", preexisting())

    r.close(); await r.wait_closed()
    await asyncio.sleep(2)

    async def after():
        rc, o, e, _ = await curl("-o", "NUL", "-w", "%{http_code}", "https://github.com/")
        check("network works after shutdown", o == b"200", f"{o} {e!r}")
        _, o, _, _ = await run("tasklist.exe", "/FI", "IMAGENAME eq windows-redirector.exe")
        check("redirector exits", b"windows-redirector" not in o)
    await step("after", after())
    await step("mitmdump", mitmdump())
    print("RESULT", sum(results), "/", len(results))
    return all(results)

sys.exit(0 if asyncio.run(main()) else 1)
