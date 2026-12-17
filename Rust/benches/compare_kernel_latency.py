"""Run release probes in alternating order and validate workloads before comparing.

Accepts either two example binaries, or two Rust libtest executables with
--probe history, --probe encrypted or --probe fallback. Requires Python 3.10+.
"""

import argparse
import csv
import json
from pathlib import Path
import re
import statistics
import subprocess

COUNTERS = {"n", "queries", "hits", "pair_slow_dials", "digest"}
FILTERS = {
    "history": ("pool_history_latency", {"pool-history"}),
    "encrypted": ("encrypted_dns_latency", {"dot-cold", "dot-warm", "doh-cold", "doh-warm"}),
    "fallback": ("bootstrap_fallback_latency", {"dns-tc", "dns-udp-loss", "wan-bootstrap-loss"}),
}


def parse(text, expected=None):
    rows = {}
    for line in text.splitlines():
        if not line.strip() or (expected and " n=" not in line):
            continue
        name, *items = line.split()
        if name in rows:
            raise ValueError(f"duplicate row {name}")
        row = {}
        for item in items:
            key, value = item.split("=", 1)
            if re.fullmatch(r"\d+us", value):  # direct_latency
                key += "_ns"
                value = str(int(value[:-2]) * 1000)
            if key in row or not value.isdigit():
                raise ValueError(f"invalid field {item} in {name}")
            row[key] = int(value)
        if row.get("n", 0) < 1 or not ({"p50_ns", "digest", "hits", "bytes"} & row.keys()):
            raise ValueError(f"incomplete row {name}")
        times = [row[k] for k in ("p50_ns", "p95_ns", "p99_ns", "max_ns") if k in row]
        if times != sorted(times):
            raise ValueError(f"invalid percentiles in {name}")
        rows[name] = row
    if not rows or (expected and rows.keys() != expected):
        raise ValueError(f"missing probe rows, got {list(rows)}")
    for name, row in rows.items():
        if "hits" in row and row["hits"] > row["n"]:
            raise ValueError(f"too many checkouts in {name}")
        if name.endswith("-checkouts") and rows[name.removesuffix("-checkouts")]["n"] != row["n"]:
            raise ValueError(f"checkout sample size differs in {name}")
    if "warm-chain" in rows:
        checkouts = rows["warm-chain-checkouts"]
        if rows["warm-chain"]["queries"] + checkouts["hits"] != checkouts["n"]:
            raise ValueError("warm chain must use exactly one lookup per miss")
    return rows


def validate(reference, rows, same_build):
    if reference.keys() != rows.keys():
        raise ValueError(f"scenarios differ {reference.keys() ^ rows.keys()}")
    for name, row in rows.items():
        before = reference[name]
        if before.keys() != row.keys():
            raise ValueError(f"fields differ for {name}")
        for key in COUNTERS.intersection(row):
            if not same_build and (key in {"hits", "pair_slow_dials"} or
                                   (key == "queries" and name == "warm-chain")):
                continue
            if before[key] != row[key]:
                raise ValueError(f"{name} {key} changed from {before[key]} to {row[key]}")


def paired_change(samples, name, field):
    """Median of within-round ratios. Missing for counters or a zero denominator."""
    if field in COUNTERS:
        return ""
    changes = []
    for a, b in zip(samples["before"], samples["after"], strict=True):
        start = a[name][field]
        if not start:
            return ""
        changes.append(100 * (b[name][field] / start - 1))
    return round(statistics.median(changes), 2)


def summary(runs):
    # Keep integer counters (especially 64-bit decision hashes) exact.
    return {
        name: {
            field: row[field] if field in COUNTERS else
            statistics.median(r[name][field] for r in runs)
            for field in row
        }
        for name, row in runs[0].items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=8, help="even run count per binary")
    parser.add_argument("--probe", choices=["example", *FILTERS], default="example")
    parser.add_argument("flags", nargs=argparse.REMAINDER, help="example flags after --")
    args = parser.parse_args()
    if args.runs < 2 or args.runs % 2:
        parser.error("use a positive even run count")
    flags = args.flags[1:] if args.flags[:1] == ["--"] else args.flags
    expected = None
    if args.probe in FILTERS:
        if flags:
            parser.error("flags are only supported with example binaries")
        test, expected = FILTERS[args.probe]
        flags = [test, "--nocapture", "--test-threads=2"]
    args.out.mkdir(parents=True, exist_ok=False)
    raw = {"before": [], "after": []}
    order = ["before", "after"]
    for i in range(1, args.runs + 1):
        for label in order:
            print(f"{i}/{args.runs} {label}", flush=True)
            result = subprocess.run(
                [getattr(args, label).resolve(), *flags], text=True,
                capture_output=True, timeout=180, check=False,
            )
            dest = args.out / f"{label}-{i}.txt"
            dest.write_text(result.stdout + result.stderr)
            if result.returncode or result.stderr:
                raise RuntimeError(f"probe failed, inspect {dest}")
            rows = parse(result.stdout, expected)
            validate(raw[label][0] if raw[label] else rows, rows, True)
            if raw["before"]:
                validate(raw["before"][0], rows, False)
            raw[label].append(rows)
        order.reverse()
    (args.out / "runs.json").write_text(json.dumps(raw, indent=2) + "\n")
    before, after = summary(raw["before"]), summary(raw["after"])
    with (args.out / "summary.csv").open("w", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["scenario", "metric", "before", "after", "change_pct", "paired_median_pct"])
        for name, row in before.items():
            for key, a in row.items():
                b = after[name][key]
                delta = round(100 * (b - a) / a, 2) if a and key not in COUNTERS else ""
                writer.writerow([name, key, a, b, delta, paired_change(raw, name, key)])
            print(name, row.get("p50_ns", row), "->", after[name].get("p50_ns", after[name]))


if __name__ == "__main__":
    main()
