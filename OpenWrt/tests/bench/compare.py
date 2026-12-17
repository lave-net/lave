#!/usr/bin/env python3
"""Compare alternating multi-round benchmark JSONs with noise-band regression verdict."""

import argparse
import json
import statistics
from pathlib import Path

# (metric_key, label, extractor, higher_is_better, min_noise_floor)
METRICS = [
    ("hot_p50", "热代理 TTFB p50 (ms)", lambda d: (d.get("hot_all") or {}).get("p50"), False, 5.0),
    ("hot_p90", "热代理 TTFB p90 (ms)", lambda d: (d.get("hot_all") or {}).get("p90"), False, 10.0),
    ("cold_p50", "冷门国外 TTFB p50 (ms)", lambda d: (d.get("cold_ttfb") or {}).get("p50"), False, 15.0),
    ("cold_p90", "冷门国外 TTFB p90 (ms)", lambda d: (d.get("cold_ttfb") or {}).get("p90"), False, 25.0),
    ("cold_cn_p50", "冷门国内 TTFB p50 (ms)", lambda d: (d.get("cold_cn_ttfb") or {}).get("p50"), False, 15.0),
    ("page8_ttfb_p50", "8路并发单流 TTFB p50 (ms)", lambda d: (d.get("page8_ttfb") or {}).get("p50"), False, 15.0),
    ("page8_wall_p50", "8路并发墙钟 p50 (ms)", lambda d: (d.get("page8_wall") or {}).get("p50"), False, 30.0),
    ("wave_b_p50", "两波第二波 TTFB p50 (ms)", lambda d: (d.get("wave_b_ttfb") or {}).get("p50"), False, 15.0),
    ("idle_p50", "闲置18s首开 p50 (ms)", lambda d: (d.get("idle_ttfb") or {}).get("p50"), False, 15.0),
    ("quic_p50", "QUIC 拒绝耗时 p50 (ms)", lambda d: (d.get("quic_refusal_ms") or {}).get("p50"), False, 5.0),
    ("load_up_delta", "上行打满代理增量 (ms)", lambda d: d.get("load_up_proxy_delta_ms"), False, 15.0),
    ("load_up_cn_delta", "上行打满直连增量 (ms)", lambda d: d.get("load_up_cn_delta_ms"), False, 15.0),
    ("load_up_MBps", "上行打满吞吐 (MB/s)", lambda d: d.get("load_up_upload_MBps"), True, 0.3),
    ("load_down_delta", "下行打满代理增量 (ms)", lambda d: d.get("load_down_proxy_delta_ms"), False, 15.0),
    ("load_down_cn_delta", "下行打满直连增量 (ms)", lambda d: d.get("load_down_cn_delta_ms"), False, 15.0),
    ("load_down_MBps", "下行打满吞吐 (MB/s)", lambda d: d.get("load_down_download_MBps"), True, 0.3),
    ("dl_MBps", "代理下载吞吐 (MB/s)", lambda d: statistics.median(d["proxy_dl_MBps"]) if d.get("proxy_dl_MBps") else None, True, 0.5),
    ("cn_p50", "国内直连 TTFB p50 (ms)", lambda d: (d.get("cn_ttfb") or {}).get("p50"), False, 5.0),
]


def load_files(paths):
    out = []
    for p in paths:
        out.append(json.loads(Path(p).read_text(encoding="utf-8")))
    return out


def summarize(runs, extractor):
    vals = [extractor(r) for r in runs]
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return None
    med = statistics.median(vals)
    spread = max(vals) - min(vals)
    return {"values": vals, "median": round(med, 2), "min": round(min(vals), 2), "max": round(max(vals), 2), "spread": round(spread, 2)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label-a", default="A (baseline)")
    ap.add_argument("--label-b", default="B (candidate)")
    ap.add_argument("--a", nargs="+", required=True, help="Baseline JSON files")
    ap.add_argument("--b", nargs="*", default=[], help="Candidate JSON files (omit for single-variant summary)")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    runs_a = load_files(args.a)
    runs_b = load_files(args.b) if args.b else []

    rows = []
    any_regression = False
    for key, label, fn, higher_better, floor in METRICS:
        sa = summarize(runs_a, fn)
        sb = summarize(runs_b, fn) if runs_b else None
        if sa is None and sb is None:
            continue
        if not runs_b:
            rows.append({"metric": key, "label": label, "a": sa})
            continue
        if sa is None or sb is None:
            rows.append({"metric": key, "label": label, "a": sa, "b": sb, "verdict": "N/A"})
            continue
        delta = round(sb["median"] - sa["median"], 2)
        pct = round((delta / sa["median"]) * 100.0, 1) if sa["median"] != 0 else 0.0
        # Noise band = max(spread_A, spread_B, floor, 5% of baseline median)
        noise = round(max(sa["spread"], sb["spread"], floor, abs(sa["median"]) * 0.05), 2)
        regressed = (delta < -noise) if higher_better else (delta > noise)
        improved = (delta > noise) if higher_better else (delta < -noise)
        verdict = "REGRESS" if regressed else ("IMPROVE" if improved else "PASS(noise)")
        if regressed:
            any_regression = True
        rows.append(
            {
                "metric": key,
                "label": label,
                "a": sa,
                "b": sb,
                "delta": delta,
                "pct": pct,
                "noise_band": noise,
                "verdict": verdict,
            }
        )

    result = {
        "label_a": args.label_a,
        "label_b": args.label_b if runs_b else None,
        "rounds_a": len(runs_a),
        "rounds_b": len(runs_b),
        "overall_pass": not any_regression,
        "rows": rows,
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if not runs_b:
        print(f"| 指标 | {args.label_a} 中位数 | 范围 [min, max] | 轮间波动 |")
        print("|---|---:|---:|---:|")
        for r in rows:
            sa = r["a"]
            print(f"| {r['label']} | {sa['median']} | [{sa['min']}, {sa['max']}] | ±{round(sa['spread']/2, 2)} |")
    else:
        print(f"| 指标 | {args.label_a} | {args.label_b} | 变化 | 噪声带 | 判定 |")
        print("|---|---:|---:|---:|---:|---|")
        for r in rows:
            sa, sb = r["a"], r["b"]
            if not sa or not sb:
                print(f"| {r['label']} | — | — | — | — | N/A |")
                continue
            sign = "+" if r["delta"] > 0 else ""
            print(
                f"| {r['label']} | {sa['median']} [{sa['min']}..{sa['max']}] | "
                f"{sb['median']} [{sb['min']}..{sb['max']}] | "
                f"{sign}{r['delta']} ({sign}{r['pct']}%) | ±{r['noise_band']} | {r['verdict']} |"
            )
        print(f"\nOverall verdict: {'PASS' if result['overall_pass'] else 'FAIL (regression detected)'}")
        if any_regression:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
