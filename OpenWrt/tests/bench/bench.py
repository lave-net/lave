#!/usr/bin/env python3
"""Lave Tide LAN-client benchmark suite (runs inside CT 902).

Suites:
  hot      - 4 hot proxy URLs x 12 rounds
  cold     - 18 foreign cold domains (run after daemon + dnsmasq cold reset)
  cold-cn  - 18 domestic CN .com/.net domains exercising GEOIP,CN -> DIRECT
  page8    - 5 rounds x 8 concurrent proxy fetches (per-stream TTFB + wall clock)
  wave     - 5 rounds x (8 concurrent wave-A + 150 ms gap + 8 concurrent wave-B)
  idle     - 3 rounds x (warm -> sleep 18 s -> request)
  quic     - QUIC v1 Initial UDP/443 packets to proxied Fake-IP, measuring ECONNREFUSED ms
  load-up  - 4 concurrent direct uplink streams saturating WAN + 12 interactive TTFB probes
  dl       - 2 x 100 MB proxy downloads (MB/s)
  cn       - 3 hot CN sites x 6 rounds
  all      - runs all suites in order (hot, cold, cold-cn, page8, wave, idle, quic, dl, cn;
             plus load-up if --load-up-url is provided)
"""

import argparse
import concurrent.futures as cf
import errno
import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse


def curl(url, timeout=15, extra=()):
    fmt = (
        "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} "
        "%{time_starttransfer} %{time_total} %{speed_download} %{size_download}"
    )
    p = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "-m", str(timeout), "-w", fmt, *extra, url],
        capture_output=True,
        text=True,
    )
    parts = p.stdout.split()
    if len(parts) != 8:
        return {"code": "000", "rc": p.returncode, "ttfb": None, "total": None, "speed": 0.0, "size": 0}
    return {
        "code": parts[0],
        "rc": p.returncode,
        "dns": float(parts[1]),
        "connect": float(parts[2]),
        "tls": float(parts[3]),
        "ttfb": float(parts[4]),
        "total": float(parts[5]),
        "speed": float(parts[6]),
        "size": int(float(parts[7])),
    }


def stats_sec(vals):
    ok = sorted(v for v in vals if v is not None)
    if not ok:
        return {"n": 0, "fail": len(vals), "p50": None, "p90": None, "max": None}

    def pick(q):
        return ok[min(len(ok) - 1, int(round(q * (len(ok) - 1))))]

    return {
        "n": len(ok),
        "fail": len(vals) - len(ok),
        "p50": round(pick(0.5) * 1000, 1),
        "p90": round(pick(0.9) * 1000, 1),
        "max": round(ok[-1] * 1000, 1),
    }


def stats_ms(vals):
    return stats_sec([v / 1000.0 if v is not None else None for v in vals])


def run_hot(doms):
    urls = doms["hot"]
    for u in urls:
        curl(u, timeout=12)
    per_host = {u: [] for u in urls}
    for _ in range(12):
        for u in urls:
            r = curl(u, timeout=12)
            per_host[u].append(r["ttfb"] if r["code"] in ("200", "204", "301", "302") else None)
    return {
        "hot_ttfb": {urlparse(u).hostname: stats_sec(v) for u, v in per_host.items()},
        "hot_all": stats_sec([x for v in per_host.values() for x in v]),
    }


def run_cold_list(domains, key_prefix):
    details = []
    ttfbs = []
    totals = []
    for d in domains:
        r = curl("https://" + d + "/", timeout=15)
        ok = r["code"] != "000"
        ttfbs.append(r["ttfb"] if ok else None)
        totals.append(r["total"] if ok else None)
        details.append(
            {
                "domain": d,
                "code": r["code"],
                "dns_ms": round(r["dns"] * 1000, 1) if ok else None,
                "ttfb_ms": round(r["ttfb"] * 1000, 1) if ok else None,
                "total_ms": round(r["total"] * 1000, 1) if ok else None,
            }
        )
    return {
        f"{key_prefix}_ttfb": stats_sec(ttfbs),
        f"{key_prefix}_total": stats_sec(totals),
        f"{key_prefix}_details": details,
    }


def run_page8(doms):
    urls = doms["page8"]
    walls = []
    all_ttfbs = []
    for _ in range(5):
        t0 = time.monotonic()
        with cf.ThreadPoolExecutor(8) as ex:
            rs = list(ex.map(lambda u: curl(u, timeout=15), urls))
        elapsed = time.monotonic() - t0
        walls.append(elapsed if all(r["code"] != "000" for r in rs) else None)
        for r in rs:
            all_ttfbs.append(r["ttfb"] if r["code"] != "000" else None)
    return {
        "page8_wall": stats_sec(walls),
        "page8_ttfb": stats_sec(all_ttfbs),
    }


def run_wave(doms):
    wave_a = doms["page8"]
    wave_b = doms["wave_b"]
    a_ttfbs = []
    b_ttfbs = []
    walls = []
    for _ in range(5):
        t0 = time.monotonic()
        with cf.ThreadPoolExecutor(16) as ex:
            futs_a = [ex.submit(curl, u, 15) for u in wave_a]
            time.sleep(0.150)
            futs_b = [ex.submit(curl, u, 15) for u in wave_b]
            rs_a = [f.result() for f in futs_a]
            rs_b = [f.result() for f in futs_b]
        elapsed = time.monotonic() - t0
        ok_all = all(r["code"] != "000" for r in rs_a + rs_b)
        walls.append(elapsed if ok_all else None)
        for r in rs_a:
            a_ttfbs.append(r["ttfb"] if r["code"] != "000" else None)
        for r in rs_b:
            b_ttfbs.append(r["ttfb"] if r["code"] != "000" else None)
    return {
        "wave_a_ttfb": stats_sec(a_ttfbs),
        "wave_b_ttfb": stats_sec(b_ttfbs),
        "wave_wall": stats_sec(walls),
    }


def run_idle(doms, sleep_secs=18):
    url = doms["idle"]
    samples = []
    for _ in range(3):
        curl(url, timeout=12)
        time.sleep(sleep_secs)
        r = curl(url, timeout=15)
        samples.append(r["ttfb"] if r["code"] in ("200", "204", "301", "302") else None)
    return {"idle_sleep_s": sleep_secs, "idle_ttfb": stats_sec(samples)}


def build_quic_initial():
    # RFC 9000 QUIC v1 Initial Long Header (first byte 0xc0..0xcf, version 0x00000001) padded to 1200 B.
    pkt = bytearray(1200)
    pkt[0] = 0xC3
    struct.pack_into("!I", pkt, 1, 0x00000001)
    pkt[5] = 8  # DCID len
    pkt[6:14] = os.urandom(8)
    pkt[14] = 8  # SCID len
    pkt[15:23] = os.urandom(8)
    pkt[23] = 0  # token len = 0
    return bytes(pkt)


def probe_quic_one(domain, timeout_s=2.0):
    try:
        ip = socket.gethostbyname(domain)
    except OSError as e:
        return {"domain": domain, "ip": None, "status": f"dns_err:{e}", "ms": None}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    try:
        s.connect((ip, 443))
        payload = build_quic_initial()
        t0 = time.monotonic()
        s.send(payload)
        deadline = t0 + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return {"domain": domain, "ip": ip, "status": "timeout", "ms": None}
            r, _, e = select.select([s], [], [s], rem)
            if r or e:
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == errno.ECONNREFUSED:
                    return {
                        "domain": domain,
                        "ip": ip,
                        "status": "econnrefused",
                        "ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }
                try:
                    data = s.recv(2048)
                    return {
                        "domain": domain,
                        "ip": ip,
                        "status": f"udp_reply_{len(data)}B",
                        "ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }
                except ConnectionRefusedError:
                    return {
                        "domain": domain,
                        "ip": ip,
                        "status": "econnrefused",
                        "ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }
                except BlockingIOError:
                    continue
                except OSError as exc:
                    return {
                        "domain": domain,
                        "ip": ip,
                        "status": f"os_err:{exc.errno}",
                        "ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }
    finally:
        s.close()


def run_quic(doms):
    details = []
    refused_ms = []
    for d in doms["quic"]:
        for _ in range(3):
            item = probe_quic_one(d)
            details.append(item)
            if item["status"] == "econnrefused":
                refused_ms.append(item["ms"])
            time.sleep(0.05)
    controls = []
    for kind, key in (("cn_direct", "quic_cn_control"), ("normal_fake", "quic_normal_fake_control")):
        for d in doms.get(key, []):
            item = probe_quic_one(d, timeout_s=1.0)
            item["control_kind"] = kind
            item["not_refused"] = item["status"] != "econnrefused"
            controls.append(item)
    return {
        "quic_refusal_ms": stats_ms(refused_ms),
        "quic_refused": len(refused_ms),
        "quic_total": len(details),
        "quic_details": details,
        "quic_controls": controls,
        "quic_controls_ok": all(c["not_refused"] for c in controls),
    }


def upload_worker(host, port, path, stop_evt, counter):
    chunk = b"W" * 65536
    hdr = (
        f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        f"Content-Type: application/octet-stream\r\n"
        f"Content-Length: 1073741824\r\nConnection: close\r\n\r\n"
    ).encode()
    while not stop_evt.is_set():
        s = None
        try:
            s = socket.create_connection((host, port), timeout=5)
            s.settimeout(2.0)
            s.sendall(hdr)
            while not stop_evt.is_set():
                try:
                    n = s.send(chunk)
                    if n <= 0:
                        break
                    counter[0] += n
                except socket.timeout:
                    continue
        except OSError:
            time.sleep(0.1)
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def run_load_up(doms, upload_url):
    parsed = urlparse(upload_url)
    host = parsed.hostname
    port = parsed.port or 80
    path = parsed.path or "/upload"
    # Baseline interactive probes before uplink load
    proxy_url = doms["hot"][0]
    cn_url = doms["cn"][0]
    curl(proxy_url, timeout=12)
    curl(cn_url, timeout=12)
    base_proxy = []
    base_cn = []
    for _ in range(6):
        r1 = curl(proxy_url, timeout=12)
        base_proxy.append(r1["ttfb"] if r1["code"] != "000" else None)
        r2 = curl(cn_url, timeout=12)
        base_cn.append(r2["ttfb"] if r2["code"] != "000" else None)

    stop_evt = threading.Event()
    counters = [[0] for _ in range(4)]
    threads = [
        threading.Thread(target=upload_worker, args=(host, port, path, stop_evt, counters[i]), daemon=True)
        for i in range(4)
    ]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    time.sleep(2.0)

    loaded_proxy = []
    loaded_cn = []
    for _ in range(12):
        r1 = curl(proxy_url, timeout=15)
        loaded_proxy.append(r1["ttfb"] if r1["code"] != "000" else None)
        r2 = curl(cn_url, timeout=15)
        loaded_cn.append(r2["ttfb"] if r2["code"] != "000" else None)

    elapsed = time.monotonic() - t0
    stop_evt.set()
    for t in threads:
        t.join(timeout=3.0)
    total_bytes = sum(c[0] for c in counters)
    base_p_st = stats_sec(base_proxy)
    load_p_st = stats_sec(loaded_proxy)
    base_c_st = stats_sec(base_cn)
    load_c_st = stats_sec(loaded_cn)
    delta_proxy = (
        round(load_p_st["p50"] - base_p_st["p50"], 1)
        if load_p_st["p50"] is not None and base_p_st["p50"] is not None
        else None
    )
    delta_cn = (
        round(load_c_st["p50"] - base_c_st["p50"], 1)
        if load_c_st["p50"] is not None and base_c_st["p50"] is not None
        else None
    )
    return {
        "load_up_upload_MBps": round(total_bytes / max(elapsed, 0.001) / 1e6, 2),
        "load_up_base_proxy_ttfb": base_p_st,
        "load_up_proxy_ttfb": load_p_st,
        "load_up_proxy_delta_ms": delta_proxy,
        "load_up_base_cn_ttfb": base_c_st,
        "load_up_cn_ttfb": load_c_st,
        "load_up_cn_delta_ms": delta_cn,
    }


def download_worker(host, port, path, stop_evt, counter):
    req = (
        f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    ).encode()
    while not stop_evt.is_set():
        s = None
        try:
            s = socket.create_connection((host, port), timeout=5)
            s.settimeout(2.0)
            s.sendall(req)
            hdr_done = False
            buf = b""
            while not stop_evt.is_set():
                try:
                    data = s.recv(65536)
                    if not data:
                        break
                    if not hdr_done:
                        buf += data
                        pos = buf.find(b"\r\n\r\n")
                        if pos != -1:
                            hdr_done = True
                            counter[0] += len(buf) - (pos + 4)
                            buf = b""
                    else:
                        counter[0] += len(data)
                except socket.timeout:
                    continue
        except OSError:
            time.sleep(0.1)
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def run_load_down(doms, download_url):
    parsed = urlparse(download_url)
    host = parsed.hostname
    port = parsed.port or 80
    path = parsed.path or "/stream"
    proxy_url = doms["hot"][0]
    cn_url = doms["cn"][0]
    curl(proxy_url, timeout=12)
    curl(cn_url, timeout=12)
    base_proxy = []
    base_cn = []
    for _ in range(6):
        r1 = curl(proxy_url, timeout=12)
        base_proxy.append(r1["ttfb"] if r1["code"] != "000" else None)
        r2 = curl(cn_url, timeout=12)
        base_cn.append(r2["ttfb"] if r2["code"] != "000" else None)

    stop_evt = threading.Event()
    counters = [[0] for _ in range(4)]
    threads = [
        threading.Thread(
            target=download_worker, args=(host, port, path, stop_evt, counters[i]), daemon=True
        )
        for i in range(4)
    ]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    time.sleep(2.0)

    loaded_proxy = []
    loaded_cn = []
    for _ in range(12):
        r1 = curl(proxy_url, timeout=15)
        loaded_proxy.append(r1["ttfb"] if r1["code"] != "000" else None)
        r2 = curl(cn_url, timeout=15)
        loaded_cn.append(r2["ttfb"] if r2["code"] != "000" else None)

    elapsed = time.monotonic() - t0
    stop_evt.set()
    for t in threads:
        t.join(timeout=3.0)
    total_bytes = sum(c[0] for c in counters)
    base_p_st = stats_sec(base_proxy)
    load_p_st = stats_sec(loaded_proxy)
    base_c_st = stats_sec(base_cn)
    load_c_st = stats_sec(loaded_cn)
    delta_proxy = (
        round(load_p_st["p50"] - base_p_st["p50"], 1)
        if load_p_st["p50"] is not None and base_p_st["p50"] is not None
        else None
    )
    delta_cn = (
        round(load_c_st["p50"] - base_c_st["p50"], 1)
        if load_c_st["p50"] is not None and base_c_st["p50"] is not None
        else None
    )
    return {
        "load_down_download_MBps": round(total_bytes / max(elapsed, 0.001) / 1e6, 2),
        "load_down_base_proxy_ttfb": base_p_st,
        "load_down_proxy_ttfb": load_p_st,
        "load_down_proxy_delta_ms": delta_proxy,
        "load_down_base_cn_ttfb": base_c_st,
        "load_down_cn_ttfb": load_c_st,
        "load_down_cn_delta_ms": delta_cn,
    }


def run_dl(doms):
    url = doms["dl"]
    dls = [curl(url, timeout=15, extra=("-L",)) for _ in range(2)]
    return {"proxy_dl_MBps": [round(d.get("speed", 0.0) / 1e6, 2) for d in dls]}


def run_cn(doms):
    urls = doms["cn"]
    per = {u: [] for u in urls}
    for _ in range(6):
        for u in urls:
            r = curl(u, timeout=12)
            per[u].append(r["ttfb"] if r["code"] != "000" else None)
    return {
        "cn_ttfb": stats_sec([x for v in per.values() for x in v]),
        "cn_per_host": {urlparse(u).hostname: stats_sec(v) for u, v in per.items()},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tag", nargs="?", default="run")
    ap.add_argument("suite", nargs="?", default="all")
    ap.add_argument("--domains", default=str(Path(__file__).with_name("domains.json")))
    ap.add_argument("--load-up-url", default="")
    ap.add_argument("--load-down-url", default="")
    ap.add_argument("--idle-secs", type=int, default=18)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    doms = json.loads(Path(args.domains).read_text(encoding="utf-8"))
    suites = (
        ["hot", "cold", "cold-cn", "page8", "wave", "idle", "quic", "dl", "cn"]
        + (["load-up"] if args.load_up_url else [])
        + (["load-down"] if args.load_down_url else [])
        if args.suite == "all"
        else [s.strip() for s in args.suite.split(",") if s.strip()]
    )

    res = {
        "tag": args.tag,
        "suite": args.suite,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    for s in suites:
        if s == "hot":
            res.update(run_hot(doms))
        elif s == "cold":
            res.update(run_cold_list(doms["cold"], "cold"))
        elif s == "cold-cn":
            res.update(run_cold_list(doms["cold_cn"], "cold_cn"))
        elif s == "page8":
            res.update(run_page8(doms))
        elif s == "wave":
            res.update(run_wave(doms))
        elif s == "idle":
            res.update(run_idle(doms, sleep_secs=args.idle_secs))
        elif s == "quic":
            res.update(run_quic(doms))
        elif s == "load-up":
            if not args.load_up_url:
                raise SystemExit("load-up requires --load-up-url")
            res.update(run_load_up(doms, args.load_up_url))
        elif s == "load-down":
            if not args.load_down_url:
                raise SystemExit("load-down requires --load-down-url")
            res.update(run_load_down(doms, args.load_down_url))
        elif s == "dl":
            res.update(run_dl(doms))
        elif s == "cn":
            res.update(run_cn(doms))
        else:
            raise SystemExit(f"unknown suite: {s}")

    text = json.dumps(res, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
