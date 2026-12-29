"""Recompute the per-run and grouped metrics from the saved observations (stdlib)."""
import argparse
import csv
import io
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parent


def validate(run, expected):
    rows = run["trace"]
    start = rows[0]
    assert start["event"] == "setup" and start["head"] == expected["base"]
    assert start["profile"] == "release" and start["phase"] == "limited"
    if run.get("failed_shutdown"):
        assert rows[-1]["event"] == "shutdown" and len(start["modes"]) == 1
    else:
        assert rows[-1] == {"event": "done", "name": run["id"], "success": True}
    assert len(set(start["modes"])) == len(start["modes"])
    assert set(row["mode"] for row in rows[1:-1]) == set(start["modes"])
    assert start["round"] in (1, 2)
    assert set(start["sha"]) == set(expected["base_sha"])
    for binary, digest in start["sha"].items():
        source = run.get("overrides", {}).get(binary, run["binary"])
        assert digest == expected[source + "_sha"][binary], (run["id"], binary)
    if run["suite"] == "policy":
        rate, path = {"1M": (650, "relay128"), "32M": (27000, "dgram")}[run["link"]]
        assert len(start["modes"]) == 1 and start["modes"][0] in ("wg", path)
        assert start["selected"] == "max" and start["round"] == 1
        assert start["inner_kbps"] == run["pacing"] == rate
        assert start["policy"] == {"fifo": "fifo", "codel": "codel", "paced": "native"}[run["config"]]
        assert start["modes"] != ["wg"] or start["policy"] == "codel"
        assert start["send_kbps"] == (rate if run["config"] == "paced" else 0)
        assert run["binary"] == ("candidate" if run["config"] == "paced" else "base")
        if rate == 650:
            assert (start["runtime"], start["warmup"], start["linger"]) == (30, 6, 14)
        else:
            assert start["full"] and "driver" not in start
    else:
        assert start["send_kbps"] == run["pacing"] and "policy" not in start
    assert start["shape"] == expected["links"][run["link"]]
    if run["suite"] in ("asymmetric", "scheduler"):
        assert run["link"] == "4-32M" and start["shape"] == dict(rate=4, rate_b=32, cap=128, delay=5)
        config = run["config"]
        if run["suite"] == "scheduler":
            assert config == run["binary"] and config in ("fifo", "quantum")
            config = "paced"
        assert (run["pacing"], start["send_kbps_b"]) in {
            "old": [(0, 0)], "default": [(0, 0)], "slow_only": [(3000, 0)],
            "paced": [(3000, 24000), (2400, 24000), (2000, 16000),
                      (1500, 16000), (2000, 21000), (1400, 12000)]
        }[config]
        assert (run["binary"] == "base") == (config == "old")
        assert len(start["modes"]) == 1 and start["modes"][0] in ("wg", "dgram", "relay128")
        assert start["modes"] != ["wg"] or run["config"] == "old"
        assert (start["runtime"], start["warmup"], start["linger"]) == (20, 4, 8)
    else:
        assert "rate_b" not in start["shape"] and "send_kbps_b" not in start
    if run["suite"] == "interactive":
        assert start["transport"] == "tcp" and len(start["modes"]) == 1 and start["selected"] == "max"
        assert run["link"] in ("1M", "32M")
        path = start["modes"][0]
        speeds = {"1M": {"relay128": 650}, "32M": {"relay128": 26000, "dgram": 27000}}
        if run["binary"] == "candidate":
            assert run["pacing"] == speeds[run["link"]][path] and run["config"] == "paced"
        else:
            assert run["binary"] == "base" and run["pacing"] == 0 and run["config"] == "old"
            assert path == "wg" or path in speeds[run["link"]]
        if run["link"] == "1M":
            assert (start["runtime"], start["warmup"], start["linger"]) == (30, 6, 14)
        else:
            assert start["full"] and "driver" not in start
    else:
        assert "transport" not in start
    if run["suite"] == "backlog":
        assert run["link"] == "32M" and start["selected"] == "max" and start["full"]
        assert len(start["modes"]) == 1 and (start["modes"][0], run["binary"], run["config"], start["send_kbps"]) in {
            ("relay512", "base", "old", 0), ("relay512", "candidate", "default", 0),
            ("relay512", "candidate", "paced", 24000), ("relay128", "candidate", "paced", 24000)}
    multi = run["suite"] in ("backlog", "parallel", "parallel_check", "fifo_test")
    assert start.get("streams", 1) == (4 if multi else 1)
    for path in start["modes"]:
        events = [r for r in rows if r.get("mode") == path]
        payload, *rest = events
        assert payload["event"] == "payload" and payload["bytes"] > 0
        if run["suite"] == "policy":
            for side in ("a", "b"):
                qs = payload["inner"][side]
                roots = [q for q in qs if q["kind"] == "tbf" and q["handle"] == "1:"]
                fq = [q for q in qs if q["kind"] == "fq_codel" and q["handle"] == "10:"]
                if start["policy"] == "native":
                    assert not roots and not fq
                    continue
                assert len(roots) == 1 and bool(fq) == (start["policy"] == "codel")
                assert roots[0]["params"]["rate"] == rate * 125
                assert abs(roots[0]["params"]["burst"] - rate - 1120) <= 2
                if fq:
                    assert fq[0]["params"]["limit"] == 128
                usage = rest[1]["link"][side]
                assert usage["tbf_tx"] > 0 and usage["tbf_drop"] >= 0 and usage["tbf_over"] >= 0
                if fq:
                    assert usage["fq_drop"] >= 0 and usage["fq_mark"] >= 0
        if path not in ("raw", "wg"):
            last = rest.pop()
            assert last["event"] == "shutdown"
            assert set(last["roles"]) == {"client", "agent", "relay"}
            for name, proc in last["roles"].items():
                if run.get("failed_shutdown") and name == "relay":
                    assert proc["exit"] == -9 and proc["shutdown"] >= 10
                else:
                    limit = 40 if run.get("extended_wait") and name == "relay" else 10.1
                    assert proc["exit"] == 0 and 0 < proc["shutdown"] < limit
            for end in ("agent", "client"):
                role = last["roles"][end]
                stats = role["stats"]
                limit = int(path[5:]) if path.startswith("relay") else 128
                assert role["active"] == 1 and stats["readBuffers"] <= limit + 1
                assert stats["queueWaits"] == stats["queueResumed"] == 0
                assert stats["txPackets"] and stats["rxPackets"]
                assert stats["dropOutbound"] == stats["dropInbound"] == 0
                assert stats.get("flowReplaced", 0) <= stats["queueFull"]
        if "driver" in start:
            recovery = rest.pop()
            assert recovery["event"] == "recovery"
            assert all(x["attempt"] >= 1 for x in recovery["sides"].values())
        assert rest[0]["stage"] == "idle56"
        stages = [r["stage"] for r in rest]
        assert len(set(stages)) == len(stages)
        tested = [] if path == "raw" else start["selected"].split(",")
        if start["round"] == 2:
            tested.reverse()
        assert stages == ["idle56", *tested]
        for row in rest:
            assert row["event"] == "measurement"
            loaded = not row["stage"].startswith("idle")
            assert loaded == ("flow" in row)
            probes = (136 if "driver" in start or start["full"] else 84) if loaded else (100 if start["full"] else 28)
            for side, peer in ("ab", "ba"):
                p = row["probe"][side]
                if run["suite"] == "interactive":
                    if not run["id"].startswith("keystroke"):
                        assert p["io"] == "nonblocking"
                        assert p["blocked_writes"] >= 0
                        assert 0 <= p["pending_bytes"] <= p["max_pending_bytes"] <= probes * 2 * 56
                        assert p["pending_bytes"] <= (probes + p["echo_replies"]) * 56
                    assert p["transport"] == "tcp" and p["nodelay"] == 1
                    assert list(range(1 + len(p["ms"]), probes + 1)) == p["lost"]
                    if not loaded:
                        assert not p["lost"]
                assert p["size"] == 56 and p["sent"] == probes
                assert len(set(p["lost"])) == len(p["lost"]) and set(p["lost"]) <= set(range(1, probes + 1))
                assert len(p["ms"]) + len(set(p["lost"])) == p["sent"]
                assert all(math.isfinite(ms) and ms > 0 for ms in p["ms"])
                assert len(p["ms"]) <= row["probe"][peer]["echo_replies"] <= p["sent"]
                if not loaded:
                    continue
                f = row["flow"][side + peer]
                assert 0 < row["started"] < row["finished"] < row["command_seconds"]
                assert f["mbps"] > 0 and f["received"] > 0
                if "driver" in start:
                    assert start["driver"] == "independent" and row["command_seconds"] == start["runtime"]
                    r = row["readings"][peer]
                    assert r["series"] == sorted(r["series"])
                    assert r["series"][-1] == r["received"] == f["received"]
                    assert r["received"] <= row["readings"][side]["sent"]
                    assert len(r["series"]) == f["seconds"] == row["command_seconds"]
                    assert abs(f["mbps"] - 8 * r["received"] / f["seconds"] / 1e6) < .000051
                    if "target_kbps" in start:
                        assert row["stage"] in ("even512", "burst512")
                        assert r["chunk"] == row["write_size"] == (2048 if row["stage"] == "even512" else 65536)
                        assert r["app_kbps"] == start["target_kbps"] == 512
                        assert r["sent"] == 64000 * row["command_seconds"]
                else:
                    assert row["command_seconds"] == (11 if start["full"] else 7)
                    # iperf3 receiver time and rate were rounded separately
                    # to the nearest millisecond and 0.001 Mbit/s.
                    elapsed = f["seconds"]
                    size = f["received"] * 8 / 1e6
                    assert elapsed > .0005
                    assert size / (elapsed + .0005) - .0005 <= f["mbps"] <= size / (elapsed - .0005) + .0005
                    assert row["write_size"] == (2048 if row["stage"] in ("steady", "pace24") else 131072)
            yield row


def metrics(rows):
    samples = [p for r in rows for p in r["probe"].values()]
    ms = sorted(v for sample in samples for v in sample["ms"])
    sent = sum(s["sent"] for s in samples)
    stats = dict(runs=len(rows), sent=sent, received=len(ms), missed=sent - len(ms))
    for k in (50, 95, 99):
        stats[f"p{k}_ms"] = ms[math.ceil(k * len(ms) / 100) - 1] if ms else ""
    stats["max_ms"] = ms[-1] if ms else ""
    stats["within_50ms"] = sum(x <= 50 for x in ms)
    stats["within_100ms"] = sum(x <= 100 for x in ms)
    stats["start_late_ms"] = max(p["send_late_ms"] for p in samples)
    if "flow" in rows[0]:
        flows = [f for r in rows for f in r["flow"].values()]
        for d in ("ab", "ba"):
            stats[d + "_mbps"] = round(mean(r["flow"][d]["mbps"] for r in rows), 5)
        stats["mean_mbps"] = round(mean(f["mbps"] for f in flows), 5)
        stats["tcp_retrans"] = sum(f["retrans"] for f in flows)
        stats["wan_dropped"] = sum(d["wan_drop"] for r in rows for d in r["link"].values())
        stats["delivered_bytes"] = sum(f["received"] for f in flows)
        stats["udp_receive_errors"] = sum(d["udp_rxerr"] for r in rows for d in r["link"].values())
        stats["dev_dropped"] = sum(d["txdrop"] + d["rxdrop"] for r in rows for d in r["link"].values())
        stats["host_busy"] = round(mean(r["host_busy"] for r in rows), 4)
        cpu = sum(r["cpu_seconds"] for r in rows)
        if cpu:
            stats["app_cpu_ms_per_mib"] = round(1000 * cpu * 1048576 / stats["delivered_bytes"], 3)
        for key in ("tbf_tx", "tbf_drop", "tbf_over", "fq_drop", "fq_mark"):
            if key in rows[0]["link"]["a"]:
                stats[key] = sum(d[key] for r in rows for d in r["link"].values())
        helpers = [cost for r in rows for name, cost in r["proc_cost"].items() if name.startswith("dgram-")]
        if helpers and all("syscr" in c for c in helpers):
            stats["helper_reads_per_mib"] = round(sum(c["syscr"] for c in helpers) *
                                                  1048576 / stats["delivered_bytes"], 1)
    return stats


def table(groups):
    items = [dict(zip(("suite", "link", "path", "config", "inner_kbps", "inner_b_kbps", "phase", "run"), key),
                  **metrics(rows)) for key, rows in sorted(groups.items())]
    columns = dict.fromkeys(col for item in items for col in item)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(items)
    return buf.getvalue().encode()


def lifecycle(datasets, write):
    fields = ["dataset", "run", "link", "path", "config", "inner_kbps", "inner_b_kbps", "role", "exit_code",
              "shutdown_s", "active", "readBuffers", "queueFull", "flowReplaced", "deviceBusy",
              "queueWaits", "queueResumed", "txPackets", "rxPackets", "dropInbound", "dropOutbound"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fields, lineterminator="\n", extrasaction="ignore")
    writer.writeheader()
    for name, data in datasets:
        for run in data["runs"]:
            for t in run["trace"]:
                if t["event"] != "shutdown":
                    continue
                for role, result in sorted(t["roles"].items()):
                    writer.writerow(dict(dataset=name, run=run["id"], link=run["link"], path=t["mode"],
                                        config=run["config"], inner_kbps=run["pacing"], role=role,
                                        inner_b_kbps=run["trace"][0].get("send_kbps_b", run["pacing"]),
                                        exit_code=result["exit"], shutdown_s=result["shutdown"],
                                        active=result["active"] if role != "relay" else "",
                                        **result.get("stats", {})))
    path = ROOT / "sessions.csv"
    if write:
        path.write_bytes(buf.getvalue().encode())
    assert path.read_bytes() == buf.getvalue().encode(), path.name


def main(write=False, prefix=""):
    data = json.loads((ROOT / (prefix + "observations.json")).read_bytes())
    runs = data["runs"]
    assert runs and len({r["id"] for r in runs}) == len(runs)
    groups, detail = defaultdict(list), defaultdict(list)
    checks = 0
    for run in runs:
        key = run["id"]
        for row in validate(run, data):
            path = row["mode"]
            config = path if path in ("wg", "raw") else run["config"]
            g = (run["suite"], run["link"], path, config, run["pacing"],
                 run["trace"][0].get("send_kbps_b", run["pacing"]), row["stage"])
            groups[g + ("all",)].append(row)
            detail[g + (key,)].append(row)
        checks += sum(t["bytes"] for t in run["trace"] if t["event"] == "payload")
    for name, items in [("runs.csv", detail), ("summary.csv", groups)]:
        dest = ROOT / (prefix + name)
        content = table(items)
        if write:
            dest.write_bytes(content)
        assert dest.read_bytes() == content, name
    p = [r for results in groups.values() for r in results]
    total = metrics([{"probe": row["probe"]} for row in p])
    failed = [r["id"] for r in runs if r.get("failed_shutdown")]
    slow = [r["id"] for r in runs for t in r["trace"] if t["event"] == "shutdown"
            and t["roles"]["relay"]["shutdown"] >= 10 and t["roles"]["relay"]["exit"] == 0]
    name = prefix.rstrip("-") or "delivery"
    print(f"{name} {len(runs)} runs verified, {total['received']}/{total['sent']} replies, "
          f"{checks / 1048576:.2f} MiB checked in separate transfers")
    print("Shutdown failures retained:", ", ".join(failed) or "none")
    print("Graceful relay shutdown taking at least 10 s:", ", ".join(slow) or "none")
    return name, data


def clock_checks(data, write, prefix=""):
    """Sensitivity to wall-clock steps. All main RTTs use the monotonic clock."""
    grouped = defaultdict(list)
    for run in data["runs"]:
        for row in run["trace"]:
            if row["event"] != "measurement":
                continue
            mode = row["mode"]
            config = mode if mode in ("wg", "raw") else run["config"]
            key = (run["suite"], run["link"], mode, config, run["pacing"],
                   run["trace"][0].get("send_kbps_b", run["pacing"]), row["stage"])
            grouped[key].append(row)

    def p95(values):
        if not values:
            return ""
        return sorted(values)[math.ceil(.95 * len(values)) - 1]

    buf = io.StringIO()
    out = csv.writer(buf, lineterminator="\n")
    out.writerow(["suite", "link", "path", "config", "inner_kbps", "inner_b_kbps", "phase",
                  "received", "p95_ms", "a_p95_ms", "b_p95_ms", "crossed_step",
                  "consistent_replies", "consistent_p95_ms", "no_step_replies", "no_step_p95_ms"])
    for key, measurements in sorted(grouped.items()):
        all_ms, consistent, no_step = [], [], []
        by_side = {"a": [], "b": []}
        for row in measurements:
            clean = not any(p["wall_steps_ms"] for p in row["probe"].values())
            for side, p in row["probe"].items():
                seq = [i for i in range(1, p["sent"] + 1) if i not in p["lost"]]
                times = dict(zip(seq, p["ms"], strict=True))
                marked = set()
                for n, wall, mono in p["disagreement"]:
                    assert times[n] == mono and abs(wall - mono) >= 9.998 and n not in marked
                    marked.add(n)
                assert all(abs(shift) >= 9.999 for _, shift in p["wall_steps_ms"])
                all_ms.extend(p["ms"])
                by_side[side].extend(p["ms"])
                consistent.extend(ms for n, ms in times.items() if n not in marked)
                if clean:
                    no_step.extend(p["ms"])
        out.writerow([*key, len(all_ms), p95(all_ms), p95(by_side["a"]), p95(by_side["b"]),
                      len(all_ms) - len(consistent), len(consistent), p95(consistent),
                      len(no_step), p95(no_step)])
    dest = ROOT / (prefix + "timecheck.csv")
    if write:
        dest.write_bytes(buf.getvalue().encode())
    assert dest.read_bytes() == buf.getvalue().encode(), dest.name


def chart_data():
    """Only the displayed fields are embedded. CSVs remain the source of truth."""
    keys = ("suite link path config inner_kbps inner_b_kbps phase run sent missed "
            "p50_ms p95_ms p99_ms ab_mbps ba_mbps app_cpu_ms_per_mib").split()
    result = {"keys": keys}
    for group in ("summary", "runs"):
        with (ROOT / (group + ".csv")).open() as f:
            result[group] = [
                [r[k] for k in keys] for r in csv.DictReader(f)
                if r["suite"] != "compat" and (r["phase"] != "idle56" or r["suite"] == "wan")
            ]
    return result


def check_chart(write):
    html = ROOT / "compare.html"
    if not html.exists():
        return
    doc = html.read_text()
    before, rest = doc.split('<script type="application/json" id="readings">')
    embedded, after = rest.split("</script>", 1)
    expected = chart_data()
    if write:
        payload = json.dumps(expected, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
        doc = before + '<script type="application/json" id="readings">\n' + payload + "\n</script>" + after
        html.write_text(doc)
        embedded = payload
    assert json.loads(embedded) == expected, "Unexpected chart data"
    print(f"Chart verified: {len(expected['summary'])} groups and {len(expected['runs'])} measurements")


def check_soak():
    """Cross-check round totals, switch counts and final process budgets."""
    if not (ROOT / "validation.json").is_file():
        return
    details = json.loads((ROOT / "validation.json").read_text())
    assert details["base"] == json.loads((ROOT / "observations.json").read_bytes())["base"]
    assert details["dotnet"]["passed"] == 190
    assert details["dotnet"]["failed"] == details["dotnet"]["skipped"] == 0
    assert details["first_dual_nat_attempt"]["status"] == "incomplete"
    assert details["dual_nat_with_h2"]["switch_to_h2_and_back"]
    paced = details["paced_dual_nat"]
    assert (paced["endpoint_kbps"], paced["queue_packets"]) == (24000, 512)
    assert len(paced["relay_seconds"]) == len(paced["direct_seconds"]) == 2
    assert len(paced["downloads"]) == 5 and paced["switch_to_h2_and_back"]
    for attempt in paced["downloads"]:
        assert abs(attempt["bytes_per_second"] * attempt["elapsed_seconds"] - 16 * 1048576) < 32
    assert len(details["packaged_rechecks"]) == 13
    for trial in details["packaged_rechecks"]:
        assert trial["sent"] == 272 and 0 <= trial["missed"] < 272
        assert trial["p95_ms"] > 0 and trial["ab_mbps"] > 0 and trial["ba_mbps"] > 0
    s = details["multisite"]
    assert s["mib"] == 6 * s["rounds"] and s["full_seconds"] >= 1800
    assert len(s["before_soak_seconds"]) == 2 and len(s["in_soak_seconds"]) == s["faults"]
    assert s["faults"] and all(0 <= t < 120 for t in s["in_soak_seconds"] + s["before_soak_seconds"])
    with (ROOT / "soak.csv").open() as f:
        samples = list(csv.DictReader(f))
    assert [int(r["round"]) for r in samples] == [1, *range(10, s["rounds"] + 1, 10), s["rounds"]]
    assert all(r["sample"] == "periodic" for r in samples[:-1]) and samples[-1]["sample"] == "final"
    for row, key in [(samples[0], "first"), (samples[-1], "last")]:
        assert [int(row[k]) for k in ("processes", "rss_kib", "fds")] == s[key]
    for start, end, delta in zip(s["first"], s["last"], (2, 384 * 1024, 96), strict=True):
        assert 0 < end <= start + delta
    assert len(s["one_direction_downloads"]) == 4
    for row in s["one_direction_downloads"]:
        assert len(row["samples_mbps"]) == 5 and median(row["samples_mbps"]) == row["median_mbps"]
    print(f"Three-site test verified: {s['rounds']} rounds, {s['mib']} MiB, {s['faults']} failovers")


def check_initial_echo(ref):
    """Retain the first TCP series separately, including its interrupted run."""
    path = ROOT / "tcp-initial.json"
    if not path.exists():
        return
    data = json.loads(path.read_bytes())
    for field in ("base", "base_sha", "candidate_sha"):
        assert data[field] == ref[field]
    first = data["runs"]
    assert len(first) == 15
    assert all(r["suite"] == "interactive" and r["id"].startswith("keystroke") for r in first)
    assert not {r["id"] for r in first} & {r["id"] for r in ref["runs"]}
    rows = [row for r in first for row in validate(r, data)]
    assert len(rows) == 30
    assert sum(x["sent"] for row in rows for x in row["probe"].values()) == 6360
    assert sum(len(x["ms"]) for row in rows for x in row["probe"].values()) == 6360
    trial = data["incomplete"]
    assert trial["id"] == "keystroke1-06" and trial["timeout_seconds"] == 1
    assert trial["reason"] == "TimeoutError: timed out"
    start, payload, idle, end = trial["trace"]
    assert start["sha"] == data["base_sha"] and start["shape"] == data["links"]["1M"]
    assert start["modes"] == ["relay128"] and start["send_kbps"] == 0
    assert payload["event"] == "payload" and idle["stage"] == "idle56"
    assert end["event"] == "shutdown" and all(r["exit"] == 0 for r in end["roles"].values())
    print("Initial TCP series kept separate: 15 completed runs, 1 write timeout at the test client")


def verify_framing():
    batches = defaultdict(list)
    with (ROOT / "go-framing.csv").open() as f:
        for row in csv.DictReader(f):
            block = int(row["block"])
            side = row["source"]
            size = int(row["packet_bytes"])
            assert 1 <= block <= 4 and side == ("previous" if block in (1, 4) else "current")
            assert size in (84, 1120) and int(row["packets"]) == 8192 and int(row["iters"]) > 0
            batch = batches[size, side]
            assert int(row["run"]) == len(batch) + 1
            batch.append([float(row[k]) for k in ("ns_per_batch", "allocated_bytes", "allocations")])
    for size in (84, 1120):
        ratios = []
        for side in ("previous", "current"):
            results = batches[size, side]
            assert len(results) == 6 and all(min(v) > 0 for v in results)
            ratios.append([median(v) for v in zip(*results)])
        print(f"{size} B framing ratios (time, bytes allocated, allocations):",
              *(round(a / b, 2) for a, b in zip(*ratios)))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate the summary, per-run and session CSV files")
    args = parser.parse_args()
    datasets = [main(args.write)]
    for prefix in ("early-", "trial-", "scheduler-", "queue-"):
        if (ROOT / (prefix + "observations.json")).is_file():
            entry = main(args.write, prefix)
            assert entry[1]["base_sha"] == datasets[0][1]["base_sha"]
            if prefix == "trial-":
                assert entry[1]["fifo_sha"] == datasets[0][1]["fifo_sha"]
            if prefix == "scheduler-":
                assert entry[1]["fifo_sha"] == datasets[0][1]["fifo_sha"]
                assert entry[1]["quantum_sha"] == datasets[0][1]["quantum_sha"]
            if prefix == "queue-":
                assert entry[1]["candidate_sha"] == datasets[0][1]["fifo_sha"]
                clock_checks(entry[1], args.write, prefix)
            datasets.append(entry)
    lifecycle(datasets, args.write)
    clock_checks(datasets[0][1], args.write)
    check_chart(args.write)
    check_soak()
    check_initial_echo(datasets[0][1])
    if (ROOT / "go-framing.csv").is_file():
        verify_framing()
