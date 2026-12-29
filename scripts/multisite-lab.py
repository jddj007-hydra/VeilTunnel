"""Disposable Linux runner. Isolated switches, endpoints, tun devices and Relay."""
from concurrent.futures import ThreadPoolExecutor
import itertools
import json
import os
import secrets
import statistics
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

dotnet, relay, agent, client = sys.argv[1:5]
sites = "abc"
edges = ["ab", "ac", "bc"]
children = {}
created = []
ns = {s: f"vm-{os.getpid()}-{s}" for s in sites + "r"}
ip = {s: f"172.28.92.{i}" for i, s in enumerate("rabc", 1)}
lan = {s: f"10.9.{i}.1" for i, s in enumerate(sites, 1)}
primary = f"tls://{ip['r']}:18901"
backup = f"tls://{ip['r']}:18902"


def run(s, *cmd, check=True):
    return sp.run(["ip", "netns", "exec", ns[s], *cmd], check=check,
                  stdout=sp.PIPE, text=True, timeout=8)


def wait(test, message, limit=45):
    start = time.monotonic()
    while not test():
        if time.monotonic() - start > limit:
            raise RuntimeError(message)
        time.sleep(.3)


def start(s, label, args):
    with (work / (label + ".log")).open("a") as out:
        children[label] = sp.Popen(["ip", "netns", "exec", ns[s], *args],
                                   stdout=out, stderr=sp.STDOUT, cwd=work,
                                   env=dict(os.environ, HOME=str(work), DOTNET_EnableDiagnostics="0",
                                            SSL_CERT_FILE=str(work / "local.crt")))


def start_http(site, label, address, port, directory):
    start(site, label, [sys.executable, "-m", "http.server", str(port),
                        "--bind", address, "--directory", str(directory)])
    # A running Python process may not have bound its socket yet. Check the
    # actual file locally so no startup retry is counted as tunnel traffic.
    host = "127.0.0.1" if address == "0.0.0.0" else address

    def ready():
        if children[label].poll() is not None:
            raise RuntimeError(f"{label} exited during HTTP startup")
        return run(site, "curl", "--noproxy", "*", "-fsI", "--max-time", "1",
                   f"http://{host}:{port}/sample", check=False).returncode == 0

    wait(ready, f"{label} HTTP payload not ready", limit=15)


def stop(label):
    p = children.pop(label)
    p.terminate()
    try:
        p.wait(timeout=8)
    except sp.TimeoutExpired:
        p.kill()
        p.wait()


def launch(s, label, exe, cfg, *args):
    path = work / (label + ".json")
    path.write_text(json.dumps(cfg))
    start(s, label, [dotnet, exe, "--config", str(path), *args])


def setup():
    for s in ns:
        sp.run(["ip", "netns", "add", ns[s]], check=True)
        created.append(s)
        run(s, "ip", "link", "set", "lo", "up")
    run("r", "ip", "link", "add", "br0", "type", "bridge")
    run("r", "ip", "addr", "add", ip["r"] + "/24", "dev", "br0")
    run("r", "ip", "link", "set", "br0", "up")
    for s in sites:
        run("r", "ip", "link", "add", "dev", "port" + s, "type", "veth", "peer", "name", "wan", "netns", ns[s])
        run("r", "ip", "link", "set", "dev", "port" + s, "master", "br0")
        run("r", "ip", "link", "set", "dev", "port" + s, "up")
        run(s, "ip", "addr", "add", ip[s] + "/24", "dev", "wan")
        run(s, "ip", "link", "set", "wan", "up")
        run(s, "ip", "addr", "add", lan[s] + "/32", "dev", "lo")


def plan(edge, s):
    peer = edge.replace(s, "")
    prefix = "10.88." + str(edges.index(edge) + 1)
    return dict(Interface="v" + edge, Address=prefix + (".1" if s == edge[0] else ".2"),
                Peer=prefix + (".2" if s == edge[0] else ".1"),
                LocalSubnets=[lan[s] + "/32"], RemoteSubnets=[lan[peer][:-1] + "0/24"],
                Datagrams=True, DynamicRoutes=True)


def tls_listener(port):
    return dict(Tls=f"{ip['r']}:{port}", Certificate=str(work / "local.crt"), PrivateKey=str(work / "local.key"))


def server(port):
    cfg = dict(AdminToken=(work / "admin.token").read_text(), Native=tls_listener(port),
               Sites=[dict(Id=s, Token="site-" + s, AllowedTargets=[
                   "net://" + e for e in edges if e.endswith(s)]) for s in "bc"],
               Users=[dict(Name=e, Token="user-" + e, AllowedSites=[e[1]],
                           AllowedTargets=["net://" + e]) for e in edges])
    launch("r", str(port), relay + "/veil-relay.dll", {"VeilRelay": cfg},
           "--urls", f"http://127.0.0.1:{port + 100}")


def serve(s, extra=False):
    peers = [dict(Target="net://" + e, E2eToken="only-" + e, VeilNet=plan(e, s))
             for e in edges if e.endswith(s)]
    if extra:
        peers[0]["VeilNet"]["LocalSubnets"].append("10.9.2.2/32")
    cfg = dict(RelayUrl=primary, AdditionalRelays=[backup], ReconnectMaxDelay="00:00:04",
               SiteId=s, Token="site-" + s, QuicListenAddress=ip[s],
               AllowedTargets=[p["Target"] for p in peers], NetworkPeers=peers)
    launch(s, "agent-" + s, agent + "/veil-agent.dll", {"VeilAgent": cfg})


def dial(s, mode="direct-only"):
    nodes = {e: dict(server=primary, additionalRelays=[backup], site=e[1], user=e, token="user-" + e,
                     remote="net://" + e, e2eToken="only-" + e, veilNet=plan(e, s),
                     quicAddress=ip[e[1]], connectionMode=mode, reconnectDelay=1)
             for e in edges if e.startswith(s)}
    launch(s, "client-" + s, client + "/veil.dll", {"nodes": nodes}, "up" if s == "a" else "bc")


def route(s, address):
    return run(s, "ip", "-4", "route", "show", "exact", address + "/32").stdout.strip()


def online():
    return all("dev v" + "".join(sorted([s, t])) + " " in route(s, lan[t]) + " "
               for s, t in itertools.permutations(sites, 2))


def ping(s, t):
    run(s, "ping", "-nqc", "2", "-i", ".2", "-W", "2", "-I", lan[s], lan[t])


def failover(old, new):
    logfile = work / f"{new}.log"
    offset = logfile.stat().st_size if logfile.exists() else 0
    server(new)
    wait(lambda: all(f"agent online site={s} " in logfile.read_bytes()[offset:].decode(errors="replace")
                     for s in "bc"),
         "missing standby registrations")
    sources = [value for port in (old, new) for value in
               ("--source", f"http://127.0.0.1:{port + 100}/admin/sites", str(work / "admin.token"))]
    discovery = [sys.executable, str(Path("deploy/multisite/discover.py").resolve()), *sources]
    view = json.loads(run("r", *discovery).stdout)
    assert view == {"unavailable": [], "sites": [{"id": s, "onlineVia": [1, 2]} for s in "bc"]}
    before = {s: (work / f"client-{s}.log").stat().st_size for s in "ab"}
    start_time = time.monotonic()
    stop(str(old))

    def switched():
        for s in "ab":
            fresh = (work / f"client-{s}.log").read_bytes()[before[s]:].decode(errors="replace")
            if fresh.count(f"selected relay={ip['r']}:{new}") < (2 if s == "a" else 1):
                return False
            for e in edges:
                if e.startswith(s):
                    mode = "relay" if s == "b" else "QUIC direct DATAGRAM"
                    if f"v{e} active via {mode}" not in fresh:
                        return False
        return online()

    wait(switched, "did not reauthorize all edges on surviving relay", limit=75)
    elapsed = time.monotonic() - start_time
    partial = run("r", *discovery, check=False)
    assert partial.returncode == 2
    assert json.loads(partial.stdout) == {"unavailable": [1], "sites": [
        {"id": s, "onlineVia": [2]} for s in "bc"]}
    print("Verified authenticated discovery and partial Relay outage")
    for s, t in itertools.permutations(sites, 2):
        ping(s, t)
    print(f"Verified relay {old} -> {new} in {elapsed:.2f}s with two strict direct edges and one relay-only", flush=True)


def compare():
    # Same namespaces, veth bridge and inner MTU. WG is an isolated reference
    # interface for this experiment only and never carries VeilNet traffic.
    keys = {}
    for s in "ab":
        private = sp.check_output(["wg", "genkey"])
        (work / s).write_bytes(private)
        keys[s] = sp.check_output(["wg", "pubkey"], input=private).decode().strip()
    addresses = {"vab": {s: plan("ab", s)["Address"] for s in "ab"},
                 "wgbench": {"a": "10.90.0.1", "b": "10.90.0.2"}}
    wg = addresses["wgbench"]
    payload = work / "bench"
    payload.mkdir()
    data = os.urandom(8 * 1024 * 1024)
    (payload / "sample").write_bytes(data)
    for s, t in ("ab", "ba"):
        run(s, "ip", "link", "add", "wgbench", "type", "wireguard")
        run(s, "wg", "set", "wgbench", "private-key", str(work / s), "listen-port", "29901",
            "peer", keys[t], "allowed-ips", wg[t] + "/32", "endpoint", ip[t] + ":29901")
        (work / s).unlink()
        run(s, "ip", "addr", "add", wg[s] + "/32", "dev", "wgbench")
        run(s, "ip", "link", "set", "dev", "wgbench", "mtu", "1120", "up")
        run(s, "ip", "route", "add", wg[t] + "/32", "dev", "wgbench", "src", wg[s])
        start_http(s, "bench-" + s, "0.0.0.0", 12081, payload)

    for src, dst in ("ab", "ba"):
        rates = {dev: [] for dev in addresses}
        latency = {}
        for dev, hosts in addresses.items():
            link = json.loads(run(src, "ip", "-j", "link", "show", dev).stdout)[0]
            path = json.loads(run(src, "ip", "-j", "route", "get", hosts[dst]).stdout)[0]
            if path["dev"] != dev or link["mtu"] != 1120:
                raise RuntimeError("benchmark route or MTU mismatch")
            run(src, "ping", "-nqc", "1", "-W", "2", hosts[dst])
            report = run(src, "ping", "-nqc", "20", "-i", "0.05", "-W", "1", hosts[dst]).stdout
            latency[dev] = float(report.split(" = ")[-1].split("/")[1])
        for trial in range(6):
            for dev in (list(addresses) if trial % 2 else list(reversed(addresses))):
                hosts = addresses[dev]
                copy = work / "received"
                result = run(dst, "curl", "--noproxy", "*", "-fsS", "--max-time", "7",
                             "--interface", hosts[dst], "-o", str(copy), "-w", "%{speed_download}",
                             f"http://{hosts[src]}:12081/sample")
                if copy.read_bytes() != data:
                    raise RuntimeError("corrupt benchmark response")
                if trial:  # omit one warmup transfer per path and direction
                    rates[dev].append(round(float(result.stdout) * 8 / 1e6, 2))
        for dev, values in rates.items():
            name = "VeilNet" if dev == "vab" else "WireGuard"
            print(f"BENCH {name} {src}->{dst} mtu=1120 median_mbps={statistics.median(values)} "
                  f"avg_rtt_ms={latency[dev]} samples_mbps={values}", flush=True)
    for s in "ab":
        stop("bench-" + s)
        run(s, "ip", "link", "delete", "wgbench")


def sample():
    # Include the QUIC helper processes in each namespace. Report per-host
    # aggregates, not just the parent process that owns the TUN.
    rss = fds = processes = 0
    for s in sites:
        for pid in sp.check_output(["ip", "netns", "pids", ns[s]], text=True).split():
            proc = Path("/proc") / pid
            try:
                status = (proc / "status").read_text()
                rss += sum(int(row.split()[1]) for row in status.splitlines() if row.startswith("VmRSS:"))
                fds += len(list((proc / "fd").iterdir()))
                processes += 1
            except FileNotFoundError:
                pass
    return processes, rss, fds


def soak(seconds):
    payload = work / "data"
    payload.mkdir()
    source = payload / "sample"
    source.write_bytes(os.urandom(1024 * 1024))
    for s in sites:
        start_http(s, "http-" + s, lan[s], 12080, payload)

    def transfer(pair):
        src, dst = pair
        path = work / (src + dst + ".copy")
        run(src, "curl", "--noproxy", "*", "-fsS", "--max-time", "6", "--retry", "1",
            "--retry-connrefused", "--interface", lan[src], "-o", str(path),
            f"http://{lan[dst]}:12080/sample")
        if path.read_bytes() != source.read_bytes():
            raise RuntimeError("payload mismatch " + src + dst)

    begin = time.monotonic()
    next_fault = begin + 120
    current, standby = 18901, 18902
    rounds = faults = 0
    samples = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        while time.monotonic() - begin < seconds:
            if time.monotonic() >= next_fault:
                failover(current, standby)
                current, standby = standby, current
                next_fault = time.monotonic() + 120
                faults += 1
            list(pool.map(transfer, itertools.permutations(sites, 2)))
            rounds += 1
            if rounds == 1 or rounds % 10 == 0:
                values = sample()
                samples.append(values)
                print(f"sample round={rounds} processes={values[0]} rssKiB={values[1]} fds={values[2]}", flush=True)
                if not online() or any(p.poll() is not None for p in children.values()):
                    raise RuntimeError("lost route or process")
            time.sleep(1)
    last = sample()
    # Allow runtime warmup, but reject runaway growth and leaked helpers.
    first = samples[0]
    if last[0] > first[0] + 2 or last[2] > first[2] + 96 or last[1] > first[1] + 384 * 1024:
        raise RuntimeError(f"resource budget exceeded {first} -> {last}")
    print(f"Verified soak seconds={time.monotonic()-begin:.1f} MiB={rounds*6} "
          f"faults={faults} first={first} last={last}", flush=True)


def check_revisions():
    """Exercise the deployed config format and live ACL reload on a private TLS relay."""
    deploy = Path("deploy/multisite").resolve()
    spec = json.loads((deploy / "topology.example.json").read_text())
    spec.update(relays=[f"tls://{ip['r']}:18445"], stun="198.51.100.10")
    topology = work / "plan.json"
    topology.write_text(json.dumps(spec))
    first, second, third = (work / name for name in ("v1", "v2", "v3"))
    generate = [sys.executable, "-B", deploy / "manage.py", topology]
    sp.run([*generate, first], check=True)
    sp.run([*generate, second, "--previous", first, "--rotate-site", "office",
            "--rotate-link", "1"], check=True)
    spec["links"] = [link for link in spec["links"] if link["id"] != 1]
    topology.write_text(json.dumps(spec))
    sp.run([*generate, third, "--previous", second], check=True)
    assert json.loads((third / "retired.json").read_text()) == ["office/agent.json"]

    config = work / "managed.json"

    def apply_acl(revision):
        acl = json.loads((revision / "relay-acl.json").read_text())
        acl["VeilRelay"]["Native"] = tls_listener(18445)
        replacement = work / "next.json"
        replacement.write_text(json.dumps(acl))
        replacement.replace(config)

    def role(revision, site, kind):
        name = {"a": "home", "b": "office", "c": "lab"}[site]
        exe = agent + "/veil-agent.dll" if kind == "agent" else client + "/veil.dll"
        args = [dotnet, exe, "--config", str(revision / name / (kind + ".json"))]
        if kind == "client":
            args.append("up" if site == "a" else "edge-3")
        start(site, "managed-" + kind + site, args)

    def interfaces():
        return {(s, dev["ifname"]): dev["ifindex"] for s in sites
                for dev in json.loads(run(s, "ip", "-j", "link", "show").stdout)
                if dev["ifname"].startswith("vn")}

    def check_paths(numbers):
        expected = {(s, f"vn{i}"): f"10.88.{i}.{2 - index}"
                    for i in numbers for index, s in enumerate(edges[i - 1])}
        # The TUN appears before address configuration and peer route setup.
        wait(lambda: interfaces().keys() == expected.keys() and all(
            f"dev {dev} " in route(s, peer) + " " for (s, dev), peer in expected.items()),
            "wrong set of managed interfaces or routes")
        for (site, _), peer in expected.items():
            run(site, "ping", "-nqc", "1", "-W", "2", peer)

    apply_acl(first)
    start("r", "managed-relay", [dotnet, relay + "/veil-relay.dll", "--config", str(config),
                                 "--urls", "http://127.0.0.1:19122"])
    log = work / "managed-relay.log"
    wait(lambda: "Now listening" in log.read_text(), "managed TLS relay startup")
    for site in "bc":
        role(first, site, "agent")
    wait(lambda: all(f"agent online site={s} " in log.read_text() for s in ("office", "lab")),
         "generated agent registrations")
    for site in "ab":
        role(first, site, "client")
    check_paths([1, 2, 3])
    original = interfaces()

    apply_acl(second)
    wait(lambda: "agent auth rejected site=office " in log.read_text() and
         "client denied user=edge-1 " in log.read_text(), "old credentials were not rejected")
    check_paths([2, 3])
    assert all(original[k] == v for k, v in interfaces().items())
    stop("managed-agentb")
    stop("managed-clienta")
    check_paths([3])
    role(second, "b", "agent")
    role(second, "a", "client")
    check_paths([1, 2, 3])
    apply_acl(third)
    check_paths([2, 3])
    assert interfaces()["b", "vn3"] == original["b", "vn3"]
    for label in reversed([name for name in children if name.startswith("managed-")]):
        stop(label)
    check_paths([])
    print("Verified TLS credential rotation, rejection, selective withdrawal and recovery", flush=True)


def exercise():
    setup()
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN={ip['r']}", "-addext", f"subjectAltName=IP:{ip['r']}",
            "-keyout", work / "local.key", "-out", work / "local.crt"], check=True, stderr=sp.DEVNULL)
    check_revisions()
    (work / "admin.token").write_text(secrets.token_hex(32))
    server(18901)
    for s in "bc":
        serve(s)
        wait(lambda: "Agent online" in (work / ("agent-" + s + ".log")).read_text(), "registration")
    for s in "ab":
        dial(s)
    wait(online, "initial routes")
    for s, t in itertools.permutations(sites, 2):
        ping(s, t)
    for s in "ab":
        assert "QUIC direct DATAGRAM" in (work / ("client-" + s + ".log")).read_text()
    print("Verified three-site QUIC DATAGRAM mesh and six directed LAN paths", flush=True)
    compare()
    for extra in [True, False]:
        stop("agent-b")
        wait(lambda: not route("a", lan["b"]), "stale route after disconnect")
        ping("a", "c")
        ping("b", "c")
        serve("b", extra)
        wait(online, "routes after reconnect")
        assert bool(route("a", "10.9.2.2")) == extra
        ping("a", "b")
    print("Verified dynamic route addition, withdrawal and edge isolation", flush=True)
    stop("client-b")
    wait(lambda: not route("c", lan["b"]), "stale relay-only test route")
    dial("b", "relay-only")
    wait(online, "relay-only edge")
    failover(18901, 18902)
    failover(18902, 18901)
    if len(sys.argv) == 6:
        seconds = int(sys.argv[5])
        if not 1 <= seconds <= 14400:
            raise ValueError("soak duration must be 1..14400 seconds")
        soak(seconds)


os.umask(0o077)
with tempfile.TemporaryDirectory() as folder:
    work = Path(folder)
    try:
        exercise()
    except Exception:
        for file in work.glob("*.log"):
            print(file.name, file.read_text()[-1800:])
        raise
    finally:
        for label in list(children)[::-1]:
            stop(label)
        for s in created:
            for pid in sp.check_output(["ip", "netns", "pids", ns[s]]).split():
                sp.run(["kill", "-KILL", pid])
            sp.run(["ip", "netns", "del", ns[s]], check=True)
