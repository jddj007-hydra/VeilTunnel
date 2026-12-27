"""Generate private config for a three-site VeilNet deployment. No network or system changes."""
import argparse
from ipaddress import IPv4Address, IPv4Network
import itertools
import json
import os
from pathlib import Path
import secrets
from urllib.parse import urlsplit

PRIVATE = [IPv4Network(p) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
RESERVED = IPv4Network("10.88.0.0/16")


def stun_address(value):
    if not isinstance(value, str):
        raise ValueError("expected an IPv4 address string")
    address = IPv4Address(value)
    if not 0 < address.packed[0] < 224 or address.is_loopback or address in RESERVED:
        raise ValueError("expected a unicast STUN address outside the tunnel range")
    return address


def tls_url(value):
    url = urlsplit(value)
    if (url.scheme != "tls" or not url.hostname or not url.port or url.path or
            url.username is not None or url.query or url.fragment or any(c.isspace() for c in value)):
        raise argparse.ArgumentTypeError("expected tls://hostname:port")
    return f"tls://{url.hostname if ':' not in url.hostname else '[' + url.hostname + ']'}:{url.port}"


def write(root, name, config):
    path = root / name
    path.parent.mkdir(mode=0o700, exist_ok=True)
    with path.open("x", encoding="utf-8") as out:
        json.dump(config, out, indent=2)
        out.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--primary", type=tls_url, required=True)
    parser.add_argument("--secondary", type=tls_url, required=True)
    parser.add_argument("--stun", type=stun_address, required=True, help="trusted IPv4 STUN server on port 3478")
    parser.add_argument("--lans", nargs=3, type=IPv4Network, metavar=("HOME", "OFFICE", "LAB"),
                        help="optional non-overlapping RFC1918 networks, published immediately if supplied")
    args = parser.parse_args()
    if args.primary == args.secondary:
        parser.error("choose two different Relay endpoints")
    for network in args.lans or []:
        if (not any(network.subnet_of(n) for n in PRIVATE) or network.overlaps(RESERVED)
                or args.stun in network or sum(n.overlaps(network) for n in args.lans) != 1):
            parser.error("LAN overlap, non-private prefix or conflict with STUN or 10.88.0.0/16")

    os.umask(0o077)
    args.output.mkdir(mode=0o700, exist_ok=False)
    sites = ["home", "office", "lab"]
    lans = {s: [str(args.lans[i])] if args.lans else [] for i, s in enumerate(sites)}
    users, agents, registrations = [], {}, []
    clients = {"home": {}, "office": {}}
    stun = str(args.stun) + ":3478"
    for s in sites[1:]:
        key = secrets.token_hex(32)
        targets = []
        registrations.append(dict(Id=s, Token=key, AllowedTargets=targets))
        agents[s] = dict(RelayUrl=args.primary, AdditionalRelays=[args.secondary], SiteId=s,
                         Token=key, QuicStun=stun, AllowedTargets=targets, NetworkPeers=[])

    for i, (a, b) in enumerate(itertools.combinations(sites, 2), start=1):
        edge = a + "-" + b
        target = "net://" + edge
        credential, key = secrets.token_hex(32), secrets.token_hex(32)
        users.append(dict(Name=edge, Token=credential, AllowedSites=[b], AllowedTargets=[target]))
        left, right = f"10.88.{i}.1", f"10.88.{i}.2"
        common = dict(Interface="v" + str(i), DynamicRoutes=True, Mtu=1120, Datagrams=True)
        clients[a][edge] = dict(server=args.primary, additionalRelays=[args.secondary],
                                user=edge, site=b, token=credential, e2eToken=key,
                                remote=target, connectionMode="auto", probeIntervalSeconds=30,
                                reconnect=True, quicStun=stun,
                                veilNet=dict(common, Address=left, Peer=right,
                                             LocalSubnets=lans[a], RemoteSubnets=lans[b]))
        agents[b]["AllowedTargets"].append(target)
        agents[b]["NetworkPeers"].append(dict(Target=target, E2eToken=key,
            VeilNet=dict(common, Address=right, Peer=left, LocalSubnets=lans[b], RemoteSubnets=lans[a])))

    for site, cfg in clients.items():
        write(args.output, site + "/client.json", {"nodes": cfg})
    for site, cfg in agents.items():
        write(args.output, site + "/agent.json", {"VeilAgent": cfg})
    write(args.output, "relay-acl.json", {"VeilRelay": dict(Users=users, Sites=registrations)})


if __name__ == "__main__":
    main()
