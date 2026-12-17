#!/usr/bin/env python3
"""Lave Tide LAN-client behavior regression helpers (runs inside CT 902)."""

import json
import subprocess
import sys
import time


def sh(cmd, timeout=45):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: bt.py <predial|slow|stall|download|dns-checks> [args...]")
    test = sys.argv[1]
    out = {"test": test}

    if test == "predial":
        doms = [d for d in sys.argv[2].split(",") if d]
        for d in doms:
            sh(f"dig +short +time=2 +tries=1 {d} >/dev/null")
        out["queried"] = len(doms)

    elif test == "slow":
        url = sys.argv[2] if len(sys.argv) > 2 else "http://speed.wltest:28080/big.bin"
        rc, o, _ = sh(
            f"curl -s -o /dev/null -m 25 --limit-rate 100k -w '%{{http_code}} %{{size_download}}' '{url}'"
        )
        parts = o.split()
        code = parts[0] if parts else "000"
        size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        # rc == 28 (our own 25s timeout) or rc == 0 (full transfer >= 2 MB) with HTTP 200 is healthy.
        ok = (rc in (0, 28)) and code == "200" and size >= 2_000_000
        out.update(rc=rc, code=code, size_bytes=size, ok=ok)

    elif test == "stall":
        bh_url = sys.argv[2] if len(sys.argv) > 2 else "http://blackhole.wltest/"
        good_url = sys.argv[3] if len(sys.argv) > 3 else "http://speed.wltest:28080/ads.yaml"
        bg = [
            subprocess.Popen(f"curl -s -o /dev/null -m 20 '{bh_url}'", shell=True)
            for _ in range(8)
        ]
        time.sleep(1.0)
        lat = []
        ok_cnt = 0
        for _ in range(6):
            rc, o, _ = sh(
                f"curl -s -o /dev/null -m 15 -w '%{{http_code}} %{{time_total}}' '{good_url}'"
            )
            parts = o.split()
            code = parts[0] if parts else "000"
            sec = float(parts[1]) if len(parts) > 1 else 99.0
            if rc == 0 and code == "200" and sec < 2.0:
                ok_cnt += 1
            lat.append({"code": code, "sec": round(sec, 3), "rc": rc})
        for p in bg:
            p.kill()
            p.wait()
        out.update(sibling_while_8_blackholes=lat, ok=(ok_cnt == 6))

    elif test == "download":
        url = sys.argv[2]
        secs = int(sys.argv[3]) if len(sys.argv) > 3 else 18
        rc, o, _ = sh(
            f"curl -sL -o /dev/null -m {secs} -w '%{{http_code}} %{{size_download}} %{{speed_download}}' '{url}'",
            timeout=secs + 15,
        )
        parts = o.split()
        code = parts[0] if parts else "000"
        size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        speed = float(parts[2]) if len(parts) > 2 else 0.0
        # Unbroken transfer: either completed (rc 0) or ran full window (rc 28) with >= 1 MiB.
        ok = (rc in (0, 28)) and code == "200" and size >= 1_000_000
        out.update(rc=rc, code=code, size_bytes=size, speed_MBps=round(speed / 1e6, 2), ok=ok)

    elif test == "dns-checks":
        # 1) Public DNS hijack: dig @8.8.8.8 www.google.com must return Fake-IP 198.19.*
        _, hij_out, _ = sh("dig +short +time=3 +tries=1 @8.8.8.8 www.google.com A")
        hijack_ips = [l.strip() for l in hij_out.splitlines() if l.strip()]
        hijack_ok = any(ip.startswith("198.19.") for ip in hijack_ips)

        # 2) Ad reject: curl http://adtest-lave.com/ must be rejected quickly (non-200 / connect err)
        t0 = time.monotonic()
        ad_rc, ad_out, _ = sh("curl -s -o /dev/null -m 5 -w '%{http_code}' http://adtest-lave.com/")
        ad_ms = round((time.monotonic() - t0) * 1000, 1)
        ad_ok = ad_rc != 0 and ad_out == "000" and ad_ms < 2500

        # 3) GEOIP CN direct: www.zhihu.com (not in explicit rules, relies on GEOIP,CN) resolves real IP & gets HTTP
        _, cn_ip_out, _ = sh("dig +short +time=3 +tries=1 www.zhihu.com A")
        cn_ips = [l.strip() for l in cn_ip_out.splitlines() if l.strip()]
        cn_rc, cn_code, _ = sh("curl -s -o /dev/null -m 10 -w '%{http_code}' https://www.zhihu.com/")
        geoip_ok = cn_rc == 0 and cn_code != "000" and len(cn_ips) > 0

        # 4) AAAA filtering: dig AAAA www.google.com must return empty under filter_aaaa
        _, aaaa_out, _ = sh("dig +short +time=3 +tries=1 www.google.com AAAA")
        aaaa_ok = len(aaaa_out.strip()) == 0

        out.update(
            hijack={"ips": hijack_ips, "ok": hijack_ok},
            ad_reject={"rc": ad_rc, "code": ad_out, "ms": ad_ms, "ok": ad_ok},
            geoip_direct={"ips": cn_ips[:3], "code": cn_code, "ok": geoip_ok},
            aaaa_filter={"raw": aaaa_out, "ok": aaaa_ok},
            ok=(hijack_ok and ad_ok and geoip_ok and aaaa_ok),
        )
    elif test == "abort-fresh":
        import socket
        from urllib.parse import urlparse

        big_url = sys.argv[2] if len(sys.argv) > 2 else "http://speed.wltest:29080/big.bin"
        fresh_url = sys.argv[3] if len(sys.argv) > 3 else "http://speed.wltest:29080/ads.yaml"
        u = urlparse(big_url)
        host = u.hostname
        port = u.port or 80
        path = u.path or "/"
        aborted_bytes = 0
        abort_err = None
        try:
            s = socket.create_connection((host, port), timeout=10)
            s.settimeout(10)
            req = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode()
            s.sendall(req)
            target_abort = 2 * 1024 * 1024  # 2 MiB >> 64 KiB draining budget
            while aborted_bytes < target_abort:
                chunk = s.recv(65536)
                if not chunk:
                    break
                aborted_bytes += len(chunk)
            # Abruptly close mid-download while server still has ~30 MiB left to push
            s.close()
        except Exception as exc:
            abort_err = str(exc)

        fresh_runs = []
        fresh_ok = 0
        for _ in range(3):
            t0 = time.monotonic()
            rc, o, _ = sh(
                f"curl -s -o /dev/null -m 8 -w '%{{http_code}} %{{time_starttransfer}} %{{time_total}}' '{fresh_url}'"
            )
            wall_ms = round((time.monotonic() - t0) * 1000, 1)
            parts = o.split()
            code = parts[0] if parts else "000"
            ttfb_ms = round(float(parts[1]) * 1000, 1) if len(parts) > 1 else 9999.0
            total_ms = round(float(parts[2]) * 1000, 1) if len(parts) > 2 else 9999.0
            run_ok = rc == 0 and code in ("200", "204") and total_ms < 1500.0
            if run_ok:
                fresh_ok += 1
            fresh_runs.append(
                {
                    "rc": rc,
                    "code": code,
                    "ttfb_ms": ttfb_ms,
                    "total_ms": total_ms,
                    "wall_ms": wall_ms,
                    "ok": run_ok,
                }
            )
        ok = (aborted_bytes >= 512 * 1024) and (fresh_ok == 3)
        out.update(
            aborted_bytes=aborted_bytes,
            abort_err=abort_err,
            fresh_runs=fresh_runs,
            ok=ok,
        )

    elif test == "half-close":
        import hashlib
        import socket
        import struct

        proxy_host = sys.argv[2]
        http_port = int(sys.argv[3])
        direct_ip = sys.argv[4]
        mixed_port = int(sys.argv[5])
        path = sys.argv[6] if len(sys.argv) > 6 else "/delay256k"
        expected_body = bytes(i % 251 for i in range(262144))
        expected_sha = hashlib.sha256(expected_body).hexdigest()

        # Discover router LAN gateway IP dynamically from CT 902's default route
        _, gw_out, _ = sh("ip route | awk '/^default/ {print $3; exit}'")
        router_lan = gw_out.strip() or "192.168.1.1"

        def run_one(mode: str):
            t0 = time.monotonic()
            s = None
            try:
                if mode == "proxy":
                    s = socket.create_connection((proxy_host, http_port), timeout=10)
                    host_hdr = f"{proxy_host}:{http_port}"
                else:
                    # Direct path through laved Mixed SOCKS5 -> EgressTcpStream::Direct (splice)
                    s = socket.create_connection((router_lan, mixed_port), timeout=10)
                    s.settimeout(15)
                    s.sendall(b"\x05\x01\x00")
                    if s.recv(2) != b"\x05\x00":
                        return {"mode": mode, "ok": False, "err": "socks5_greet_failed"}
                    ip_bytes = socket.inet_aton(direct_ip)
                    s.sendall(b"\x05\x01\x00\x01" + ip_bytes + struct.pack("!H", http_port))
                    rep = b""
                    while len(rep) < 10:
                        c = s.recv(10 - len(rep))
                        if not c:
                            break
                        rep += c
                    if len(rep) < 10 or rep[1] != 0:
                        return {"mode": mode, "ok": False, "err": f"socks5_connect_failed:{rep!r}"}
                    host_hdr = f"{direct_ip}:{http_port}"

                s.settimeout(15)
                req = f"GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\n\r\n".encode()
                s.sendall(req)
                # CRITICAL: half-close client write half IMMEDIATELY before origin responds!
                s.shutdown(socket.SHUT_WR)
                chunks = []
                while True:
                    c = s.recv(65536)
                    if not c:
                        break
                    chunks.append(c)
                raw = b"".join(chunks)
                elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
                sep = raw.find(b"\r\n\r\n")
                if sep < 0:
                    return {"mode": mode, "ok": False, "bytes": len(raw), "elapsed_ms": elapsed_ms, "err": "no_http_header"}
                head = raw[:sep].decode("latin1", "replace").splitlines()[0]
                body = raw[sep + 4 :]
                body_sha = hashlib.sha256(body).hexdigest()
                ok = (" 200 " in head) and (len(body) == len(expected_body)) and (body_sha == expected_sha) and (elapsed_ms >= 450.0)
                return {
                    "mode": mode,
                    "status": head,
                    "body_bytes": len(body),
                    "sha_match": body_sha == expected_sha,
                    "elapsed_ms": elapsed_ms,
                    "ok": ok,
                }
            except Exception as exc:
                return {"mode": mode, "ok": False, "err": str(exc)}
            finally:
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

        proxy_res = run_one("proxy")
        direct_res = run_one("direct")
        out.update(
            proxy=proxy_res,
            direct=direct_res,
            ok=bool(proxy_res.get("ok")) and bool(direct_res.get("ok")),
        )

    else:
        raise SystemExit(f"unknown test: {test}")

    print(json.dumps(out, ensure_ascii=False))
    if not out.get("ok", True):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
