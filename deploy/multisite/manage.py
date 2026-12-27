"""Offline, explicit authorization. Each revision is a separate private directory."""
import argparse
from ipaddress import IPv4Network, IPv4Address
import json
import os
from pathlib import Path
import re
import secrets
import stat
from init import tls_url, write

PRIVATE = [IPv4Network(p) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
RESERVED = IPv4Network("10.88.0.0/16")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def check_site(name):
    require(isinstance(name, str) and re.fullmatch("[a-z][a-z0-9_-]{0,31}", name)
            and name not in {"con", "prn", "aux", "nul"} and not re.fullmatch("(com|lpt)[0-9]", name),
            "invalid site name")


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate JSON field")
    return fields


def read_revision(path):
    # Read only the controller backup. Role files may have been distributed
    # already, so derive the expected manifest from the recorded endpoints.
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode), "regular controller file required")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(meta, opened) and (os.name != "posix" or opened.st_mode & 0o077 == 0),
                "private controller file required")
        state = json.load(stream, object_pairs_hook=unique_fields)
    files, links, sites = state["files"], state["links"], state["sites"]
    require(isinstance(files, list) and isinstance(links, dict) and isinstance(sites, dict),
            "incomplete revision")
    expected = {"relay-acl.json"}
    agents, pairs = set(), set()
    keys = list(sites.values())
    for label, link in links.items():
        require(re.fullmatch("[1-9][0-9]{0,2}", label) and int(label) <= 255, "invalid link ID")
        ends = link["ends"]
        require(isinstance(ends, list) and len(ends) == 2, "invalid endpoints")
        client, agent = ends
        check_site(client)
        check_site(agent)
        pair = frozenset(ends)
        require(len(pair) == 2 and pair not in pairs, "invalid link")
        pairs.add(pair)
        agents.add(agent)
        expected.update((client + "/client.json", agent + "/agent.json"))
        keys.extend([link["user"], link["e2e"]])
    require(agents == sites.keys() and len(files) == len(expected) and set(files) == expected,
            "inconsistent revision")
    require(all(re.fullmatch("[0-9a-f]{64}", key) for key in keys)
            and len(set(keys)) == len(keys), "invalid credentials")
    return state


def render(spec, previous, rotate_links, rotate_sites):
    sites, links = spec["sites"], spec["links"]
    require(isinstance(sites, dict) and isinstance(links, list), "invalid topology")
    relays = [tls_url(r) for r in spec["relays"]]
    require(1 <= len(relays) <= 4 and len(set(relays)) == len(relays), "invalid Relay set")
    stun = IPv4Address(spec["stun"])
    require(not (stun.is_multicast or stun.is_unspecified or stun.is_loopback), "invalid STUN")
    require(stun not in RESERVED, "STUN overlaps tunnel range")
    networks = []
    for name, prefixes in sites.items():
        check_site(name)
        require(isinstance(prefixes, list) and len(prefixes) <= 16, "invalid LAN list")
        for p in prefixes:
            n = IPv4Network(p)
            require(str(n) == p and any(n.subnet_of(block) for block in PRIVATE)
                    and not n.overlaps(RESERVED) and stun not in n
                    and not any(n.overlaps(other) for other in networks), "unsafe or overlapping LAN")
            networks.append(n)

    state = {"sites": {}, "links": {}}
    users, agents, clients, pairs = [], {}, {}, set()
    for link in links:
        i, a, b = link["id"], link["client"], link["agent"]
        require(type(i) is int and 1 <= i <= 255 and str(i) not in state["links"], "invalid link ID")
        pair = frozenset((a, b))
        require(a in sites and b in sites and len(pair) == 2 and pair not in pairs, "invalid link")
        pairs.add(pair)
        site_key = state["sites"].get(b)
        if not site_key:
            site_key = previous.get("sites", {}).get(b)
            if not site_key or b in rotate_sites:
                site_key = secrets.token_hex(32)
            state["sites"][b] = site_key
        saved = previous.get("links", {}).get(str(i), {})
        if i in rotate_links or saved.get("ends") != [a, b]:
            saved = dict(ends=[a, b], user=secrets.token_hex(32), e2e=secrets.token_hex(32))
        state["links"][str(i)] = saved
        label = "edge-" + str(i)
        target = "net://" + label
        users.append(dict(Name=label, Token=saved["user"], AllowedSites=[b], AllowedTargets=[target]))
        common = dict(Interface="vn" + str(i), Mtu=1120, Datagrams=True, DynamicRoutes=True)
        left, right = f"10.88.{i}.1", f"10.88.{i}.2"
        cfg = agents.setdefault(b, dict(RelayUrl=relays[0], AdditionalRelays=relays[1:],
            SiteId=b, Token=site_key, QuicStun=f"{stun}:3478", NetworkPeers=[], AllowedTargets=[]))
        cfg["AllowedTargets"].append(target)
        cfg["NetworkPeers"].append(dict(Target=target, E2eToken=saved["e2e"],
            VeilNet=dict(common, Address=right, Peer=left, LocalSubnets=sites[b], RemoteSubnets=sites[a])))
        count = len(cfg["NetworkPeers"])
        require(count <= 32, "too many Agent links")
        cfg["MaxSessions"] = max(32, count * (len(relays) + 2))
        clients.setdefault(a, {})[label] = dict(server=relays[0], additionalRelays=relays[1:],
            site=b, user=label, token=saved["user"], remote=target, e2eToken=saved["e2e"],
            connectionMode="auto", probeIntervalSeconds=30, reconnect=True, quicStun=f"{stun}:3478",
            veilNet=dict(common, Address=left, Peer=right, LocalSubnets=sites[a], RemoteSubnets=sites[b]))
    require(set(map(str, rotate_links)) <= state["links"].keys() and
            set(rotate_sites) <= state["sites"].keys(), "unknown rotation target")
    registrations = [dict(Id=s, Token=c["Token"], AllowedTargets=c["AllowedTargets"],
                          MaxSessions=c["MaxSessions"]) for s, c in agents.items()]
    outputs = {"relay-acl.json": {"VeilRelay": dict(Users=users, Sites=registrations)}}
    for s, cfg in agents.items():
        outputs[s + "/agent.json"] = {"VeilAgent": cfg}
    for s, nodes in clients.items():
        outputs[s + "/client.json"] = {"nodes": nodes}
    state["files"] = sorted(outputs)
    outputs["retired.json"] = sorted(set(previous.get("files", [])) - set(outputs))
    outputs["controller.json"] = state
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("topology", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--rotate-link", action="append", type=int, default=[])
    parser.add_argument("--rotate-site", action="append", default=[])
    args = parser.parse_args()
    os.umask(0o077)
    try:
        previous = read_revision(args.previous / "controller.json") if args.previous else {}
        spec = json.loads(args.topology.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        outputs = render(spec, previous, args.rotate_link, args.rotate_site)
        args.output.mkdir(mode=0o700, exist_ok=False)
        # The controller file is the completion marker. Never use a partial revision.
        for name, data in outputs.items():
            write(args.output, name, data)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, argparse.ArgumentTypeError) as exc:
        parser.error("revision failed, check topology, credentials and output directory (" +
                     type(exc).__name__ + ")")


if __name__ == "__main__":
    main()
