# Lave Rust 2024 Workspace

Original **Rust 2024 Edition** (`resolver = "3"`, `rustc >= 1.91`) shared proxy core, async runtime, in-process zero-loopback IPv4/IPv6 packet plane, C ABI FFI, and CLI for Lave.

## Crates

| Crate | `unsafe` Policy | Responsibility |
| --- | --- | --- |
| `lave-core` | `#![forbid(unsafe_code)]` | Zero-I/O pure protocol & routing state machines: `Domain`, flat 16-byte-edge `SuffixIndex`/`Policy`, one shared `matcher` module (host keys, label-boundary suffixes, exact/suffix/subdomain/one-label/glob/keyword `DomainMatcher`) used by every rule engine, **Lave Rule Language (`WRL v1`)** compiler/linter/explainer & [foreign-rule import coverage](../docs/lave-rule-language.md), zero-alloc TLS SNI / HTTP Host `sniff`, full 32 MiB `CompiledRoutingProfile`, merged IPv4/IPv6 `PrefixSet`, `SOCKS5` + RFC 1929 auth, RFC 9112 `CONNECT`, `AnyTLS` v2 + `UoT` v2 wire codecs, RFC 1035 DNS, IPv4/IPv6/UDP/ICMP checksums, `QuicInitial` detector, and `FakeIpPool`. |
| `lave-runtime` | `#![forbid(unsafe_code)]` | `tokio` + `rustls` (`aws-lc-rs` + `rustls-platform-verifier` + constant-time leaf-cert SHA-256 pinning): `AnyTLS` v2 **warm idle session pool (`AnyTlsSessionPool`) + 3-slot prewarm + 0-RTT early-payload coalescing**, Happy-Eyeballs racing, chained `SOCKS5`, `UoT` v2 UDP relay, `RuntimeDns` (**keep-alive DoH pool** / `udp` + TCP fallback / `system`), demand-triggered zero-loopback `url-test` probing, `TunnelRouter`, `ProxyServer`, `ProfileProxyServer`, and `SingleTargetProbeServer`. |
| `lave-packet-plane` | `#![forbid(unsafe_code)]` | Pure-Rust in-process zero-loopback packet engine powered by `smoltcp 0.14` (`Medium::Ip`, IPv4/IPv6, TCP CUBIC) replacing external `HevSocks5Tunnel.xcframework` and `127.0.0.1` loopback double-copy. Features sub-5µs synchronous virtual DNS fast-path (`A` Fake-IP + `AAAA` + `SVCB/64` + `HTTPS/65`), ML-KEM-768 split `ClientHello` coalescing, transparent stale-pool redial, Google QUIC Initial ICMP refusal, and single pinned timer + pre-allocated scratch loop. |
| `lave-ffi` | Controlled C ABI boundary | C header (`include/lave_ffi.h`) + `module.modulemap` + `staticlib` compiled into 3-slice `LaveFFI.xcframework` (`macos-arm64`, `ios-arm64`, `ios-arm64-simulator`), exposing tunnel, profile, proxy, DNS check, and `WRL v1` compile/lint/explain/import APIs. |
| `lave-cli` | `#![forbid(unsafe_code)]` | `lave-proxy` CLI compatible with `loopback.py`, `SIGHUP` hot reload, `--low-memory`, `--bench-core`, `--bench-wrl`, `--check-wrl`, `--explain-wrl`, and `--convert-rules <file> [default_action] [--strict]`. |
| `lave-openwrt` | Audited Linux syscall boundary (`linux_sys.rs`) | `laved` OpenWrt soft-router daemon: `TPROXY` TCP/UDP, `Redirect`, `smoltcp` `/dev/net/tun` bridge, unified `SOCKS5`+`HTTP` mixed proxy, dual-transport zero-leak DNS server, isolated `table inet lave` `nftables` generator, REST Control API, and embedded Switchyard WebUI (`OpenWrt/README.md`). |

## Direct TCP latency

The router starts the first permitted IPv4 connection while it collects a pending AAAA answer for up to 25 ms. It preserves the IPv4 preference when AAAA arrives first, filters both batches against the same local policy, and permits at most two simultaneous TCP attempts. Only the winning stream carries application data. A routing lookup that has already received A NODATA can start AAAA immediately.

Direct DNS may reuse a fresh positive routing answer for the same name and family if no dedicated direct resolver or preferred domestic DoT policy applies. This reuse is one-way. Proxy, bootstrap, negative, expired, and previous-network results are excluded.

Run `cargo run --locked --release --no-default-features -p lave-runtime --example direct_latency` from this directory. The loopback probe reports per-scenario median and p95 in microseconds plus upstream query counts. The IPv6 rows measure address selection. The direct rows include rule evaluation, DNS, TCP connection and a one-byte echo. The probe disables domestic DoT acceleration and uses synthetic resolver delays. It does not measure a physical WAN.

## Proxy connection latency

A single-hop Shadowsocks UDP session uses one proxy address for its lifetime. In dual-stack mode it can start as soon as a usable A answer arrives. The shared AAAA lookup still serves other callers and the cache. An earlier AAAA keeps the existing IPv4 preference window, and an IPv6-only node remains eligible. SOCKS control connections and the public `resolve_udp_egress` helpers still collect both address families within the usual deadline.

Trojan races up to four distinct addresses across IPv4 and IPv6. A candidate wins after TLS verification. The next candidate starts after 100 ms or immediately on failure, within the same dial deadline. Only the winner receives the proxy request. AnyTLS keeps at most two candidates in flight and samples TCP RTT from the winning attempt's own start time.

Primary and backup Trojan nodes check the warm pool before resolving the proxy. A chained SOCKS5 dial checks the authenticated chain first, then the warm Trojan entry. A stale entry can fall back before method selection. The client sends application bytes only after SOCKS5 CONNECT succeeds. TLS tickets alone keep an idle stream eligible, while closure, read errors and unsolicited application data retire it. AnyTLS allows 50 ms total for monitored pool checkout, with a 12 ms slice while a spare is queued.

Run `cargo test --locked -p lave-runtime --lib latency_ -- --nocapture --test-threads=1` here to exercise the loopback cases. The dual-address cases require IPv6 loopback. Times include the injected stalls and local scheduling.

### Warm sessions and relay memory

When the first address family is ready, proxy dials can make progress while the other family is still resolving. The same policy checks apply to both batches. Only the winning verified connection receives the proxy request. The split and owned AnyTLS paths both consult the warm pool before cold dialing. The AnyTLS → SOCKS5 path can send the three-byte method offer with the stream opening. Credentials wait for method selection, and application data waits for a successful CONNECT. A rejection terminates the negotiation.

Pool sizing maintains its percentile when a time bucket closes. Reading the target no longer sorts the history. Idle monitors release empty TLS read-ahead buffers. Per-worker 16 and 32 KiB queue buffers share a retention limit with initialized codec workspaces. Partial writes, unconsumed ciphertext and queued spans keep their storage until consumed or cancelled. No periodic cleanup timer is required.

### OpenWrt TUN and direct TCP

The Linux TUN reader and writer register for separate readiness events on a nonblocking device. With no older writes pending, the driver tries up to eight packets inline. After a blocked write it queues only the unsent suffix. A queue reservation comes before copying, and a queued batch stores its payloads in one allocation. Later batches stay behind the in-flight batch until the writer has finished it. Queue capacity remains 256 batches. A short write fails the datagram, so a fragment cannot be submitted as a new IP packet.

The Linux direct TCP relay still uses nonblocking pipes and yields after eight chunks. It publishes byte counts before waiting and when a transfer ends or is cancelled. Test the writer on a Unix host with `cargo test --locked -p lave-openwrt --lib tun_bridge::`. On Linux the `linux_sys::` tests also exercise large concurrent transfers and a half-closed connection that continues to make progress.

### DNS and routing

With smart routing enabled, `url-test` groups keep a healthy exit for up to ten minutes per group, client IP and site. ChatGPT's service family (`chatgpt.com`, `openai.com`, `oaistatic.com`, `oaiusercontent.com` and `chatgpt.livekit.cloud`) shares the `chatgpt.com` pin in that group. A different customer of LiveKit, another group or a different client cannot replace the pin. A removed or unhealthy exit can be replaced immediately. The mapping only applies to domain-based decisions. It does not rewrite DNS, classify bare IPs as ChatGPT or override manual groups.

The DNS cache uses 16 name shards under one combined budget of 4,096 entries and 16,384 addresses. Concurrent misses share the result, including an upstream failure. A subsequent lookup can retry immediately. The packet engine and OpenWrt listener can serve small fresh answers inline. Refreshes and contended shards use the asynchronous path.

DoH and DoT try pooled connections across eligible addresses first. Cold TLS handshakes are staggered by 120 ms with at most three addresses. The request budgets include permit waits and retries (5 s for DoH and 3.5 s for DoT). A silent UDP resolver may receive a TCP query at the same address after 240 ms. A truncated answer starts TCP immediately. Only the existing OpenWrt resolver-host bootstrap path can start the second WAN resolver after an 800 ms stall. Ordinary LAN traffic does not gain a plaintext WAN fallback. Proxy-server recovery after all configured resolvers fail keeps its separate policy.

A node dial can start as soon as a usable address arrives. Before emergency recovery it checks the configured families. NXDOMAIN or a matching refusal prevents automatic fallback for that name, even when a later address or pool fails. NODATA applies to one family. If only the other family failed, only that family is eligible for recovery. A handoff invalidates the entire result, including late TCP candidates.

Concurrent node callers share one recovery for the same name and missing families. OpenWrt tries its existing WAN resolvers in order and sends only unresolved questions. These plaintext bootstrap queries expose the node name to the ISP. WAN answers stay out of cache. Native lookup remains subject to the existing recursion guards and is skipped if the node pool already includes System. The OS controls which questions it sends. Lave filters results to the failed families and keeps positive system answers for 60 seconds in a separate cache, consulted only after another configured failure. This cache has no stale grace or background refresh. The `upstreamRecovery.proxyFallback` counters record joins, successful leaders, failed leaders and canceled leaders.

A matching encrypted SERVFAIL keeps a reusable HTTP or TLS connection eligible. The final pool may retry once on the same endpoint with the same method. The normal backoff is 40 ms. On ordinary A and AAAA lookups, two or more encrypted candidates that all return matching SERVFAIL before the peer grace expires also impose a floor of 120 ms from pool start.

If peers are still pending, the first matching SERVFAIL starts a 160 ms grace period. Normally the retry follows 40 ms later. One case defers dispatch by another 120 ms. The final A or AAAA pool must be entirely encrypted, the first failure must arrive within 120 ms of pool start, and at grace expiry at least two distinct configured peers must have replied, all with matching SERVFAIL. The deferred retry takes a shared slot and rate token only at dispatch. This gives a late original answer time to win and reduces repeat failures during a short outage. If the outage persists, the error can arrive up to 120 ms later. About 160 ms remain for the retry exchange in this case.

A public direct lookup after a preferred encrypted pool can hold its existing retry until the other peers fail or the final pool reaches 690 ms. Three distinct candidates must return matching SERVFAILs while at least one candidate is pending. For a staggered retry, this requires two live callers at the 160 ms grace deadline. If the pool already qualifies for staggering, a second check at the end of that 120 ms window requires three live callers. A lone caller, an unattended refresh, a domain policy, a local name or a proxy bootstrap cannot trigger a hold.

For a final encrypted direct pool with at least four candidates and three waiting callers, an ordinary retry can also use the existing 40 ms backoff to collect evidence. The same three distinct matching errors and a pending candidate must be present at dispatch. The hold applies only if three callers still need the result. Mixed errors, a late third error or too few callers keep the original schedule. `upstreamRecovery.lateServfail` counts these holds, dispatched attempts and recoveries separately from `heldServfail` and `staggeredServfail`.

Both holds overlap the backoff. Each keeps its original earliest send time and I/O allowance. A staggered retry gets at most 160 ms of I/O and ends by 850 ms from final pool start. An ordinary retry gets up to 280 ms and ends by 970 ms when held. If the endpoint recovers early while another peer stays silent, holding the retry can cost up to about 370 ms for staggered requests or 490 ms for ordinary requests. A usable original answer still wins immediately.

The original candidates stay in flight. A valid answer, including a negative, cancels pending recovery. Explicit invalidation cancels old lookup leaders, standalone domestic DoT queries, and other record queries, including silent preferred pools and retries in progress. Each canceled operation increments `upstreamRecovery.invalidatedLookups` once. Followers share the result. Outside the hold, the retry has at most 320 ms including backoff and deferral, inside the original deadline. Each runtime admits at most four concurrent recoveries and eight reservations per rolling second. No retry starts a new bootstrap lookup or changes DNS transports. The `upstreamRecovery.unanimousServfail` and `upstreamRecovery.staggeredServfail` counters identify the two timing cases within the overall attempts and recoveries.

A network handoff advances the lookup generation once. The first DoH or DoT checkout on the new network discards previous sockets even if the asynchronous flush has not run yet. A delayed flush keeps newer sockets and active lookups. The real IP association table rejects late writes from the old network. Sleep and memory relief reclaim stored answers and idle connections without canceling pending queries or starting new connections.

The DNS listener carries the network generation from classification to dispatch. A canceled job returns SERVFAIL and counts as a client error without degrading resolver health or recording an IPv6 fallback. Virtual UDP DNS replies are checked again when the packet driver drains its queue. On a handoff the driver returns a matching SERVFAIL so the client can retry immediately.

The `upstreamRecovery.heldServfail` counters show holds, actual retries and recoveries. The last two are subsets of `staggeredServfail`. `recheckedHolds` counts the subset of holds that started at the second check.

Each decision counts only errors observed within its own window. Time lost to scheduling consumes the existing budget. Late usable answers can still win. For DoT retries and repairs, the outer recovery deadline cancels only the pending question, including when the write queue is full. Ordinary I/O deadlines still detect an unresponsive shared connection.

`upstreamRecovery.exhaustedServfail` counts failed final multi-peer A and AAAA pools where every original peer returned a matching SERVFAIL. Its four exclusive bins measure time from pool start until the last original reply, with upper bounds of 160, 320 and 650 ms and a final overflow bin. A preferred pool or OS fallback can still satisfy the client. No name or endpoint is recorded. `mixedServfail` uses the same bins for failed pools with both matching SERVFAIL and other original failures. A retry never counts as an original peer.

Standalone domestic A and AAAA lookups use the same retry limits with the original 2.5 s deadline. They use only the pinned DoT endpoints, starting the second after 120 ms or a primary error. When domestic DoT is a preliminary preference for direct traffic, the subsequent configured pool retains the retry opportunity.

For public direct A and AAAA lookups, each preferred encrypted pool gets a 650 ms head start. If that pool stalls, the next configured encrypted pool may also answer. An outright failure advances immediately. Two stalled preliminary pools leave the final one about 2.7 s within a 4 s client deadline. A pending negative answer blocks a new pool during its response grace period. Local names, loopback resolvers, matching domain policies, and pools containing UDP or system DNS keep the original serial order. OS fallback still requires all configured pools to fail.

A final A or AAAA lookup on a previously responsive DoT connection may try one fresh TLS connection to the same IP, port and server name after 650 ms without a matching response on the lane. Other queries sharing the lane can suppress this repair by making progress. The original request stays active. A repair has up to 800 ms within the original deadline. A pool can try this once alongside its single SERVFAIL retry. Both share the same concurrency and rate limits. Only a validated answer can replace the pooled lane. Concurrent lookups can join that replacement. Waiting for the same dial does not occupy a recovery slot. Only a join on a proven replacement may wait up to 160 ms for an exchange slot within the 800 ms budget. A negative blocks new work while a positive already in flight can still win during the response grace period. A network change invalidates the repair. Cold connections, bootstrap queries and preliminary pools are excluded.

Ordinary Shadowsocks routes keep pristine TCP sockets in the warm pool. Two successful opens on the same route within two seconds can trigger preconnect when TCP setup costs at least 4 ms. Loopback peers never trigger preconnect, even under scheduler load. LAN proxies remain eligible. Each checkout requires a current address, matching node, port, routing epoch and traffic class, and a quiet socket. Each connection uses a new cipher stream and a single destination. Application payloads are forwarded once. Empty connections expire without background refills. On OpenWrt, the first plain spare for an empty route can stay idle for 6 s. Other spares expire after 3 s. Checkout prefers the earliest expiry among interchangeable plain spares for the selected peer. Reusing a quiet spare after at least 3 s on both clocks lets one replacement stay idle for up to 9 s. This evidence expires after 30 s. A hit can sustain that route across the longer interval. Cold opens still need the original two-second demand signal. The mobile policy keeps its 1.5 s ceiling. Network handoff, configuration changes, memory relief and shutdown invalidate pending and idle sockets.

The `retainedHits` counter records checkouts at least 3 s after preparation. Its `extendedHits` subset counts plain checkouts at least 6 s after preparation. Both use the shorter of wall and monotonic elapsed time. Neither counter measures application response success.

OpenWrt relays and `lave-packet-plane` can request a one-use recovery route on single-hop Shadowsocks dials to `chatgpt.com`, `openai.com`, `oaistatic.com`, `oaiusercontent.com` and `chatgpt.livekit.cloud` (including subdomains) on TCP 443. Before any downstream data, an unexpected EOF can open one fresh TCP and cipher stream to the same peer with the same traffic class. Only an entire single TLS ClientHello (including multi-segment Post-Quantum records up to 4096 bytes) matching the original destination qualifies. A partial record, extra bytes, ECH, PSK, a non-empty session ticket, early data, a client close or a routing change cancels eligibility. No application request or encrypted SS write is repeated. This path leaves server-first streams, SOCKS chains, IP destinations and other protocols unchanged.

Each process holds up to 64 temporary hello copies of at most 4096 bytes and allows at most one recovery attempt per second. Copies are released on the first reply or when the attempt is discarded. Only an unexpected EOF spends that budget. The original flow never waits on a timer for recovery. The new connection has 450 ms to open and 1100 ms to receive its first data. Measured first-byte time includes both attempts. The waterfall labels the replacement `redial` and counts each client byte once. A reply indicates transport progress only.

If checkout detects a clean FIN on a retained spare it drops that socket and counts a `retainedFin` within `discarded`. The age is when checkout detected the FIN. For the next 30 s, new plain spares revert to at most 6 s if detection was at age 6 s or later. Detection at 3–6 s reduces the limit to 3 s. A stricter existing limit wins. The limit applies at publication, including dials already underway. No timer starts another handshake. Feedback is bounded to 24 routes independently of ordinary demand history. An earlier FIN, unexpected bytes or a socket error still pause preconnection on that route. An expired socket counts once in `expired` without starting a failure pause.

For a SOCKS5 exit over Shadowsocks, the first encrypted write includes the method greeting. Two successful hop negotiations on the same route within 2 s can prepare one single-use spare under the shared socket and handshake limits. Setup has a 2 s timeout after TCP establishment. The immutable profile, parent, peer, exit, network epoch and traffic class scope each spare. A background hop negotiation failure triggers a 30 s pause. No timer creates another connection.

On routers, when hop authentication took at least 120 ms, two successful negotiations up to 20 s apart can qualify for one spare with at most 10 s of idle time. A late FIN at checkout reduces that route's idle limit to 3 s for 30 s. Recovery after a failed background attempt still requires fresh demand within 2 s. Mobile limits are unchanged.

Only a foreground flow can issue CONNECT or UDP ASSOCIATE. A UDP-enabled chain can take a ready authenticated socket without waiting for a pending handshake. Each association still needs its own successful reply before forwarding datagrams. A rejected or stale spare cannot replay application data. The counter `chainUdpHits` is included in `chainHits`.

For a TCP request, a ready hop or a pristine parent TCP connection takes priority. Otherwise, once a spare has received the expected method selection, the pool uses the previous successful authentication time on that route to estimate when the final reply will arrive. One foreground caller can wait for up to one third of that time, capped at 96 ms. A missed estimate disables waiting for 30 s on that route. Ready connections remain usable.

The spare stays in the pool until the caller takes it. Cancellation or expiry releases the reservation even if the caller has already been notified. Memory relief drops the spare and allows a fresh foreground dial. Network changes, configuration reloads and shutdown cancel waits on the old route. The counters `chainWaits`, `chainWaitHits`, `chainWaitTimeouts` distinguish waits, timely handoffs and timeouts. Successful handoffs are included in `chainHits`.

Each Shadowsocks or Trojan TCP direction yields to the scheduler after forwarding 32 KiB, so a large upload cannot occupy the relay task for hundreds of KiB before a small reply is read. Each chunk is forwarded immediately, without waiting to fill a batch.

On the TUN path the first Shadowsocks or Trojan reply clears the URL test group's consecutive failure count. A later reset remains an upstream abort in the flow waterfall. It does not count as a failed connection attempt. The relay wakes the packet driver before recording first-byte telemetry. For recognized AI hosts, completed streams may also report `streamTiming` (small reads, interruptions during a burst and local write delays). These timings neither identify individual tokens nor trigger retries.

For immediate delivery, the OpenWrt transparent listener and Rust packet plane use `UdpSessionPlan::spawn_borrowed`. The callback borrows a verified datagram only until it returns. OpenWrt can write that slice straight to the client socket. The packet plane copies the reply into the final IP packet after reserving a feedback slot. Neither needs an intermediate payload vector. `spawn` and `spawn_udp_session` still give their callers independent owned replies. The allocation regression test measures 256 warmed direct loopback replies of 160 bytes. Encryption, packet assembly, input queues and socket setup are outside this measurement.

Each proxied UDP relay queues at most 256 datagrams and 256 KiB of payload, subject to a 2 MiB aggregate budget. A full mailbox drops the excess packet. A closed mailbox can be replaced on the next send. The driver limits feedback draining to batches of 128 so sustained datagrams leave time for TCP. Replies and close notifications from a retired association cannot update its replacement.

After one failed background dial, preconnect pauses for 2 s on that route. Two new successful opens within 2 s can then reserve one socket. Normal capacity returns when a foreground flow takes a usable socket prepared after the pause. A further failure before that hit, or an unusable socket at checkout, pauses the route for 30 s. Foreground connections do not wait for these timers.

The OpenWrt buffered direct relay and the Trojan and Shadowsocks relays on OpenWrt and the macOS local proxy allow 30 s of downlink inactivity after the client finishes writing. Receiving bytes or making progress on a partial write extends the wait. Time spent uploading does not consume the first response window.

On a Shadowsocks pool miss with one eligible address and no pending address family (including `@sticky` routes, because this only reuses or races the exact same proxy peer without switching exits), a stalled TCP handshake triggers one more pool check. A ready primary wins first. Otherwise a matching spare that became available during the dial can take over immediately without a new handshake permit. The spare passes the same route, reservation, age and socket checks as at initial checkout. An exact setup already in progress can notify one stalled dial when it finishes. This does not reserve the spare. The dial must recheck admission and socket health, and a completed primary never waits for notification. In the absence of a spare, one extra attempt to the same peer and traffic class may start within the original 8 s deadline. It consumes a hedge token, a pool slot and a handshake permit. Only the winner receives the destination and payload. A network change cancels the additional dial.

For the same single-address case, a plain Shadowsocks dial can use a refill even before the stall check. When one or two plain TCP refills are pending on the same node, address, port, traffic class and route generation, only the oldest reservation can notify a foreground dial. It has at most one observer. A larger burst keeps its spares for ordinary checkout. The foreground dial starts immediately. A ready foreground result, including an error, wins ties. A notification can claim only the original slot after rechecking its identity, socket health, age and current policy. Chains, recovery during cooldown and stall hedges are excluded.

If the refill wins early and the stream opens, the pool can keep the untouched foreground dial as a replacement within its normal demand, node and global limits. Its 900 ms preconnect deadline starts with the foreground dial. The transfer does not initiate another handshake. Any additional dial still needs a permit. The next request can observe this replacement under the same limits. A slower replacement may still delay that request. No payload is sent to a second socket.

`overlapHits` counts successful early checkouts. `overlapTransfers` counts admitted replacement dials, including ones that later time out. The waterfall labels the winning spare as warm even if part of the TCP handshake overlapped the request. Each stall check increments `stalls`. A successful recheck increments `stallReuses`, including `stallWakeHits` after a notification. An early or stalled reuse adds one `hits` entry and leaves `misses`, `stallRaces` and `stallWins` unchanged. When the dial finishes without reuse, the pool records one miss. The hit rate remains `hits / (hits + misses)` when the denominator is positive.

The macOS local and OpenWrt byte-stream relays distinguish client cancellations from upstream failures. A first reply resets consecutive failures for the selected automatic group member. A subsequent upstream reset still reaches the client and remains visible in the OpenWrt waterfall.

Run the local transport and failure tests from `Rust/` with `cargo test --locked -p lave-runtime -p lave-openwrt --lib -- dns ss_preconnect fragmented_obfs relay_drain`. They use loopback resolvers, encrypted echo peers and simulated failures. Device timings require a separate measurement on the deployed runtime.

### Reproduce the kernel measurements

From `Rust/`, use a writable test directory, Python 3.10+, Git, tar, a Rust toolchain, IPv4 and IPv6 loopback, and a file descriptor limit of at least 600. The build script exports two commits into a new directory. Both use the same example and measurement sources from the current checkout, their own locked dependencies and separate release build directories. The probes disable default features (including the JS plugin) and enable `perf-probe` on both sides. Each build writes a manifest with the revision, compiler and SHA-256 digests.

```bash
set -eu
root="$(agent-governor test-dir --topic lave-kernel-compare --unique)/comparison"
python3 -B benches/build_kernel_probes.py --before 9afba0e --after HEAD --out "$root"
compare_lave_case() {
    bin="$1" name="$2" runs="$3"
    shift 3
    python3 -B benches/compare_kernel_latency.py \
        --before "$root/before/$bin" --after "$root/after/$bin" \
        --out "$root/$name" --runs "$runs" "$@"
}
compare_lave_case kernel_latency kernel 8
compare_lave_case direct_latency direct 8
compare_lave_case direct_latency family-cache 16 -- --family-cache
compare_lave_case runtime-tests history 10 --probe history
compare_lave_case runtime-tests encrypted 6 --probe encrypted
compare_lave_case runtime-tests fallback 6 --probe fallback
compare_lave_case kernel_latency settled 6 -- --pool-only --settled
compare_lave_case reuse_latency reuse-tasks 24 -- --tasks
compare_lave_case reuse_latency reuse-inline 24
compare_lave_case relay_latency relay-split 12 -- --rss --split
compare_lave_case relay_latency relay-owned 12 -- --rss --owned
compare_lave_case relay_latency relay-direct 12 -- --rss
compare_lave_case relay_latency duplex 10 -- --in-memory --single-worker
```

Outside an Orca workspace, set `root` to an unused absolute path. Each comparison alternates execution order, validates counters and emits individual logs, `runs.json` and `summary.csv`. The main columns give medians across runs. `paired_median_pct` is the median of each round's relative change. The direct probe counts any late AAAA datagram outside the timed echo. The family-cache probe seeds both answers and requires zero additional DNS queries. The warm probes exclude prewarming, and `--settled` waits 20 ms after prewarming. The relay RSS delta includes the proxy and both loopback endpoints. The duplex probe drives the actual frame relay over in-memory streams without TLS or the task scheduler. No benchmark contacts a live proxy or an ISP.

The `reuse_latency` probe runs the single-task AnyTLS confirmation and relay against an independent loopback TLS peer. Repeated streams have a unique response ID and complete a mutual FIN before the next checkout. It checks all 1,040 streams per socket and measures the last 1,024. The immediate case prepares a new socket for each of 128 streams. Only the `including-prewarm` metric includes TLS setup. With `--tasks`, prewarming and each client stream run as individual Tokio tasks, matching the proxy worker model. The inline control drives both operations from the caller. All three cases verify the number of checkouts and returns and require zero DNS traffic.

## Quick Commands

```bash
# Lint & test all crates (pedantic, zero warnings)
cargo fmt --manifest-path Rust/Cargo.toml --all -- --check
cargo clippy --manifest-path Rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path Rust/Cargo.toml --workspace

# Build 3-slice Apple XCFramework (macOS, iOS device, iOS simulator) -> Rust/LaveFFI.xcframework
./Rust/scripts/build-xcframework.sh

# Head-to-head Swift vs Rust proxy benchmark
python3 Rust/benches/compare_swift_vs_rust.py
```
