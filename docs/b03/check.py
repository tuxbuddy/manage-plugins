"""Offline checks for the pinned B03 sample (Python 3.11+). No VM or credentials."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics
import zipfile

HERE = Path(__file__).resolve().parent
RUNS = {52250383809: {"old", "new"}, 52250389964: {"arm64"}, 52253411845: {"old419"}}
SCENARIOS = {"blockio", "vfs", "irq", "offcpu", "profile", "reclaim", "tcp", "oom"}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def check_archive(path, run):
    """Compare only the original pinned archives. Never extract guest files."""
    with path.open("rb") as file:
        check("sha256:" + digest(file) == run["archive_digest"], "archive checksum")
    count = 0
    with zipfile.ZipFile(path) as archive:
        original = json.loads(archive.read("matrix-result.json"))
        check(original["tiers_source"]["sha256"] == run["tiers_sha256"], "tier source")
        for tier in run["tiers"]:
            prefix = tier["tier"] + "/ebpf-matrix/"
            summary = json.loads(archive.read(prefix + "summary.json"))
            check(summary in original["tiers"], "inconsistent tier")
            for key in ("kernel", "arch", "attached", "degraded", "failed", "noted", "verdict"):
                check(tier[key] == summary[key], key)
            for name, case in tier["scenarios"].items():
                root = prefix + "correctness/" + name + "/"
                raw = archive.read(root + "report.sha256")
                check(hashlib.sha256(raw).hexdigest() == case["manifest_sha256"], "manifest")
                lines = raw.decode().splitlines()
                check(len(lines) == case["checksummed_files"], "file count")
                for line in lines:
                    expected, filename = line.split("  ", 1)
                    with archive.open(root + filename.removeprefix("./")) as file:
                        check(expected == digest(file), "scenario file")
                    count += 1
                text = archive.read(root + "assertions.txt").decode().splitlines()
                check(any(line.startswith(case["result"] + " ") for line in text), "case verdict")
                if case.get("reconcile"):
                    results = archive.read(root + name + "-reconcile.txt").decode().splitlines()
                    check(all(line in results for line in case["reconcile"]), "counter comparison")
                if "sums" in case:
                    events = [json.loads(line) for line in
                              archive.read(root + "sensor-" + name + ".jsonl").splitlines() if line.startswith(b"{")]
                    stats = [e for e in events if e.get("record") == name + ".stats"]
                    check(len(stats) == case["windows"], "window count")
                    for key, total in case["sums"].items():
                        check(sum(e[key] for e in stats) == total, key)
                    if name == "blockio":
                        from collections import Counter
                        events = [e for e in events if e.get("kind") == "blockio.latency" and "record" not in e]
                        check(Counter(e["labels"]["quality"] for e in events) == case["latency_quality"], "quality")
                        check(all(e["labels"].get("degraded_reason") for e in events
                                  if e["labels"]["quality"] == "degraded"), "unexplained degradation")
                        check(sum(e["key_collisions"] > 0 for e in stats) == case["collision_windows"], "collisions")
            if "perf" in summary:
                check(all(tier["perf"][k] == v for k, v in summary["perf"].items()), "perf summary")
                with archive.open(prefix + "perf-sensor.csv") as file:
                    check(digest(file) == tier["perf"]["csv_sha256"], "original samples")
    return count


def check_tier(tier):
    label = tier["tier"]
    verdicts = [s["result"] for s in tier["scenarios"].values()]
    check(set(tier["scenarios"]) == SCENARIOS and set(verdicts) <= {"PASS", "SKIP"}, "scenario set")
    check(len(tier["probes"]) == sum(tier[k] for k in ("attached", "degraded", "failed", "noted")), "probes")
    check(tier["unload_checked"] == (tier["objects"] is not None), "unload evidence")
    if tier["unload_checked"]:
        for kind in ("prog", "map"):
            o = tier["objects"]
            check(o[kind + "_after"] == o[kind + "_baseline"] < o[kind + "_during"], "residual " + kind)
    print(label, "passed", verdicts.count("PASS"), "skipped", verdicts.count("SKIP"))
    if label == "old419":
        check("perf" not in tier and tier["objects"] is None, "4.19 scope")
        return
    curve = HERE / (label + "-perf.csv")
    perf = tier["perf"]
    with curve.open("rb") as file:
        check(digest(file) == perf["csv_sha256"], "curve")
    with curve.open(newline="") as file:
        rows = list(csv.DictReader(file))
    check(len(rows) == perf["rows"] and max(int(r["rss_kb"]) for r in rows) == perf["rss_peak_kb"], "RSS")
    cpu = [float(r["cpu_pct"]) for r in rows if r["phase"] in {"recovery", "steady"}]
    steady = [float(r["cpu_pct"]) for r in rows if r["phase"] == "steady"]
    check(abs(statistics.mean(cpu) - perf["cpu_steady_pct"]) <= 0.0051, "CPU")
    print("  recovery+steady %.2f%% (%d), steady %.2f%% (%d)" %
          (statistics.mean(cpu), len(cpu), statistics.mean(steady), len(steady)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="optional directory containing RUN_ID.zip for each run")
    args = parser.parse_args()
    for rid, expected in RUNS.items():
        run = json.loads((HERE / f"{rid}.json").read_text())
        check(run["workflow"] == rid and {t["tier"] for t in run["tiers"]} == expected, "unexpected run")
        if args.archives:
            print(rid, "validated files", check_archive(args.archives / f"{rid}.zip", run))
        for tier in run["tiers"]:
            check_tier(tier)


if __name__ == "__main__":
    main()
