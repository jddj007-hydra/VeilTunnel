"""Read the authorized Relay directory. Never enroll peers or install routes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import re
import stat
import time
from urllib.parse import urlsplit

NAME = re.compile(r"[A-Za-z0-9_-]{1,48}")


def fetch(entry):
    url, token_path = entry
    endpoint = urlsplit(url)
    if (endpoint.scheme != "https" and not
            (endpoint.scheme == "http" and endpoint.hostname in ("127.0.0.1", "::1"))):
        raise ValueError("HTTPS required")
    if not endpoint.hostname or endpoint.username is not None or endpoint.query or endpoint.fragment:
        raise ValueError("invalid admin URL")
    path = Path(token_path)
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or (os.name == "posix" and meta.st_mode & 0o077):
        raise ValueError("private regular token file required")
    token = path.read_text(encoding="utf-8").strip()
    if not token or not token.isascii() or not token.isprintable():
        raise ValueError("invalid token")
    connection = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
    conn = connection(endpoint.hostname, endpoint.port, timeout=5)
    try:
        conn.request("GET", endpoint.path or "/admin/sites", headers={"Authorization": "Bearer " + token})
        response = conn.getresponse()
        if response.status != 200:
            response.close()
            raise ValueError("unexpected HTTP status")
        raw = response.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("directory too large")
        rows = json.loads(raw)["sites"]
        if not isinstance(rows, list):
            raise ValueError("expected site list")
        result, seen = {}, set()
        for row in rows:
            name, enabled, online = row["id"], row["enabled"], row["online"]
            if not NAME.fullmatch(name) or name.lower() in seen:
                raise ValueError("invalid site")
            if type(enabled) is not bool or type(online) is not bool:
                raise ValueError("invalid site status")
            # Relay's registry compares IDs without case. Reject an ambiguous
            # source before applying any of its rows to the combined view.
            seen.add(name.lower())
            result[name] = enabled and online
        return result
    finally:
        conn.close()


def discover(entries):
    sites, unavailable = {}, []
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks = [pool.submit(fetch, e) for e in entries]
        for i, task in enumerate(tasks, 1):
            try:
                rows = task.result()
            except (OSError, ValueError, KeyError, TypeError, RecursionError, http.client.HTTPException):
                unavailable.append(i)
                continue
            for name, online in rows.items():
                site = sites.setdefault(name.lower(), {"id": name, "onlineVia": []})
                if online:
                    site["onlineVia"].append(i)
    return {"unavailable": unavailable, "sites": [sites[k] for k in sorted(sites)]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", nargs=2, action="append", required=True, metavar=("ADMIN_URL", "TOKEN_FILE"))
    parser.add_argument("--watch", type=int, default=0, help="refresh seconds, at least 5")
    args = parser.parse_args()
    if len(args.source) > 4 or (args.watch and args.watch < 5):
        parser.error("use 1 to 4 sources and refresh intervals of at least 5 seconds")
    while True:
        view = discover(args.source)
        print(json.dumps(view), flush=True)
        if not args.watch:
            raise SystemExit(2 if view["unavailable"] else 0)
        time.sleep(args.watch)
