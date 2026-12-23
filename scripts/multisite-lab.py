"""Disposable Linux runner. Isolated switches, endpoints, tun devices and Relay."""
import itertools
import json
import os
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
primary = f"tcp://{ip['r']}:18901"
backup = f"tcp://{ip['r']}:18902"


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
                                   env=dict(os.environ, HOME=str(work), DOTNET_EnableDiagnostics="0"))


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


def server(port):
    cfg = dict(Native={"Tcp": f"{ip['r']}:{port}"},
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
    server(new)
    wait(lambda: (work / f"{new}.log").read_text().count("agent online site=") >= 2,
         "missing standby registrations")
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
    for s, t in itertools.permutations(sites, 2):
        ping(s, t)
    print(f"Verified relay {old} -> {new} in {elapsed:.2f}s with two strict direct edges and one relay-only", flush=True)


def exercise():
    setup()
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
