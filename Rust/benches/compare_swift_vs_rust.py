#!/usr/bin/env python3
"""Fair head-to-head benchmark comparing Swift Lave vs Rust 2024 Lave."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import math
from pathlib import Path
import secrets
import select
import socket
import socketserver
import statistics
import struct
import subprocess
import tempfile
import threading
import time


def exact(sock, count):
    result = bytearray()
    while len(result) < count:
        part = sock.recv(count - len(result))
        if not part:
            raise EOFError("peer closed early")
        result += part
    return bytes(result)


def socks_connect(proxy_port, target_port):
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"\x05\x01\x00")
        assert exact(sock, 2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", target_port))
        head = exact(sock, 4)
        assert head[:3] == b"\x05\x00\x00", head
        exact(sock, {1: 4, 4: 16}[head[3]] + 2)
        return sock
    except BaseException:
        sock.close()
        raise


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        digest = hashlib.sha256()
        while data := self.request.recv(65536):
            digest.update(data)
        self.request.sendall(digest.digest())


@contextlib.contextmanager
def echo_server():
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 256

    with Server(("127.0.0.1", 0), Echo) as srv:
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            yield srv.server_address[1]
        finally:
            srv.shutdown()
            thread.join()


def rss_kib(pid):
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out) if out else 0


@contextlib.contextmanager
def launch_proxy(cmd):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        assert select.select([proc.stdout], [], [], 15)[0], f"startup timed out: {cmd}"
        parts = proc.stdout.readline().split()
        assert parts[:2] == ["LISTEN", "127.0.0.1"], parts
        time.sleep(0.15)
        yield int(parts[2]), proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def one_transfer(mode_port, target_port, payload, expected):
    start = time.perf_counter_ns()
    if mode_port is None:
        conn = socket.create_connection(("127.0.0.1", target_port), timeout=10)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    else:
        conn = socks_connect(mode_port, target_port)
    with conn:
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)
        assert exact(conn, 32) == expected
    return (time.perf_counter_ns() - start) / 1e6


def bench_serial(modes, target_port, size, reps):
    payload = secrets.token_bytes(size)
    expected = hashlib.sha256(payload).digest()
    samples = {name: [] for name, _ in modes}
    # Warmup
    for _, port in modes:
        one_transfer(port, target_port, payload, expected)
    # Interleaved rotation across all candidates to cancel host jitter
    for i in range(reps):
        rotated = modes[i % len(modes):] + modes[:i % len(modes)]
        for name, port in rotated:
            samples[name].append(one_transfer(port, target_port, payload, expected))
    out = {}
    for name, vals in samples.items():
        vals_sorted = sorted(vals)
        med = statistics.median(vals_sorted)
        p95 = vals_sorted[math.ceil(0.95 * len(vals_sorted)) - 1]
        out[name] = {
            "median_ms": round(med, 3),
            "p95_ms": round(p95, 3),
            "median_MiB_s": round((size / 1048576.0) * 1000.0 / med, 1),
        }
    return out


def bench_concurrent(port, pid, target_port, concurrency=64, per_stream_bytes=512 * 1024):
    payload = secrets.token_bytes(per_stream_bytes)
    expected = hashlib.sha256(payload).digest()
    stop_poll = threading.Event()
    peak_rss = [rss_kib(pid)]

    def poll():
        while not stop_poll.is_set():
            try:
                r = rss_kib(pid)
                if r > peak_rss[0]:
                    peak_rss[0] = r
            except Exception:
                pass
            time.sleep(0.01)

    poller = threading.Thread(target=poll, daemon=True)
    poller.start()
    start = time.perf_counter_ns()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = [
                pool.submit(one_transfer, port, target_port, payload, expected)
                for _ in range(concurrency)
            ]
            latencies = [f.result() for f in futs]
    finally:
        stop_poll.set()
        poller.join()
    elapsed_ms = (time.perf_counter_ns() - start) / 1e6
    total_mib = (concurrency * per_stream_bytes) / 1048576.0
    lat_sorted = sorted(latencies)
    return {
        "wall_ms": round(elapsed_ms, 2),
        "aggregate_MiB_s": round(total_mib * 1000.0 / elapsed_ms, 1),
        "p95_stream_ms": round(lat_sorted[math.ceil(0.95 * len(lat_sorted)) - 1], 2),
        "peak_rss_MiB": round(peak_rss[0] / 1024.0, 2),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--swift", required=True, type=Path)
    parser.add_argument("--rust", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(dir=args.work_dir.resolve()) as folder, echo_server() as target_port:
        policy = Path(folder) / "policy.json"
        # Realistic 512-rule policy to reflect real runtime footprint
        rules = [{"suffix": f"svc{i}.example.net", "action": "direct"} for i in range(512)]
        policy.write_text(json.dumps({"version": 1, "default": "direct", "rules": rules}))

        with launch_proxy([str(args.swift.resolve()), "0", str(policy)]) as (swift_port, swift_proc), \
             launch_proxy([str(args.rust.resolve()), "0", str(policy)]) as (rust_mt_port, rust_mt_proc), \
             launch_proxy([str(args.rust.resolve()), "--low-memory", "0", str(policy)]) as (rust_lm_port, rust_lm_proc):

            report = {
                "binary_size_KiB": {
                    "swift": round(args.swift.stat().st_size / 1024.0, 1),
                    "rust": round(args.rust.stat().st_size / 1024.0, 1),
                },
                "idle_rss_MiB": {
                    "swift": round(rss_kib(swift_proc.pid) / 1024.0, 2),
                    "rust_mt": round(rss_kib(rust_mt_proc.pid) / 1024.0, 2),
                    "rust_low_mem": round(rss_kib(rust_lm_proc.pid) / 1024.0, 2),
                },
            }

            modes = [
                ("direct", None),
                ("swift", swift_port),
                ("rust_mt", rust_mt_port),
                ("rust_low_mem", rust_lm_port),
            ]
            report["serial_1KiB_x100"] = bench_serial(modes, target_port, 1024, 100)
            report["serial_8MiB_x15"] = bench_serial(modes, target_port, 8 * 1048576, 15)
            report["concurrent_64x512KiB"] = {
                "swift": bench_concurrent(swift_port, swift_proc.pid, target_port),
                "rust_mt": bench_concurrent(rust_mt_port, rust_mt_proc.pid, target_port),
                "rust_low_mem": bench_concurrent(rust_lm_port, rust_lm_proc.pid, target_port),
            }
            print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
