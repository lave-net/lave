#ifndef LAVE_FFI_H
#define LAVE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LaveTunnel LaveTunnel;
typedef struct LaveProfileProxy LaveProfileProxy;
typedef struct LaveProbeSession LaveProbeSession;

/* Callback invoked by LaveTunnel to emit a batch of raw IPv4/IPv6 packets back to the OS tunnel. */
typedef bool (*LavePacketSinkFn)(
    void *ctx,
    const uint8_t *const *packet_ptrs,
    const size_t *packet_lens,
    size_t count
);

/* Optional callback invoked before accepting new flows or health probes (returns true when memory headroom is OK). */
typedef bool (*LaveMemoryCheckFn)(void *ctx);

/* Frees a UTF-8 JSON buffer allocated by any `lave_*` output function. */
void lave_bytes_free(uint8_t *ptr, size_t len);

/* -------- Compiled Routing Profile Validation & Standalone Streaming Node Prober -------- */

int32_t lave_profile_validate_summary(
    const uint8_t *json_ptr,
    size_t json_len,
    bool strict_egress,
    uint8_t **out_json_ptr,
    size_t *out_json_len
);

LaveProbeSession *lave_profile_probe_start(
    const uint8_t *profile_json_ptr,
    size_t profile_json_len,
    const uint8_t *url_ptr,
    size_t url_len,
    uint32_t timeout_ms,
    bool unified_delay
);

int32_t lave_profile_probe_poll_json(
    const LaveProbeSession *session,
    uint8_t **out_ptr,
    size_t *out_len
);

void lave_profile_probe_stop_and_free(LaveProbeSession *session);

/* -------- Zero-Loopback Pure-Rust Packet Tunnel Plane (iOS / macOS / Linux / Android) -------- */

LaveTunnel *lave_tunnel_create(
    const uint8_t *profile_json_ptr,
    size_t profile_json_len,
    const uint8_t *config_json_ptr,
    size_t config_json_len,
    bool low_memory,
    void *sink_ctx,
    LavePacketSinkFn sink_cb,
    void *mem_ctx,
    LaveMemoryCheckFn mem_cb
);

bool lave_tunnel_push_packets(
    const LaveTunnel *tunnel,
    const uint8_t *const *packet_ptrs,
    const size_t *packet_lens,
    size_t count
);

/* Single combined snapshot (`counters`, `packets`, `resources`, `flows`, `warmPool`, `geoAccel`, `dataPlane`). */
int32_t lave_tunnel_telemetry_json(
    const LaveTunnel *tunnel,
    uint8_t **out_ptr,
    size_t *out_len
);

void lave_tunnel_notify_network_change(const LaveTunnel *tunnel);

void lave_tunnel_on_sleep(const LaveTunnel *tunnel);

/* Config JSON is the launch config. Its "externalResourcesJson" may be the full bundle JSON or
 * "sha256:<64 lowercase hex>" (SHA-256 of the trimmed bundle) to reuse an identical bundle the
 * kernel already holds. The update and swap calls below (tunnel and profile proxy) return
 * LAVE_RC_RESOURCES_NOT_RESIDENT when no live bundle matches that marker; nothing changed, so
 * resend the call with the full bundle JSON. */
#define LAVE_RC_RESOURCES_NOT_RESIDENT (-5)

int32_t lave_tunnel_update_config(
    const LaveTunnel *tunnel,
    const uint8_t *config_json_ptr,
    size_t config_json_len
);

/* Atomically hot-swaps routing.json + live config inside a running tunnel with zero disconnect. */
int32_t lave_tunnel_swap_profile(
    const LaveTunnel *tunnel,
    const uint8_t *profile_json_ptr,
    size_t profile_json_len,
    const uint8_t *config_json_ptr,
    size_t config_json_len
);

/* Non-blocking streaming all-node speed test inside VPN (never blocks tunnel stop). */
uint64_t lave_tunnel_probe_start(
    const LaveTunnel *tunnel,
    const uint8_t *url_ptr,
    size_t url_len,
    uint32_t timeout_ms,
    bool unified_delay
);

int32_t lave_tunnel_probe_poll_json(
    const LaveTunnel *tunnel,
    uint64_t job_id,
    uint8_t **out_ptr,
    size_t *out_len
);

void lave_tunnel_stop_and_free(LaveTunnel *tunnel);

/* -------- Profile-Backed Local SOCKS5 Proxy (macOS App Mode) -------- */

LaveProfileProxy *lave_profile_proxy_start(
    uint16_t port,
    const uint8_t *profile_json_ptr,
    size_t profile_json_len,
    const uint8_t *config_json_ptr,
    size_t config_json_len
);

uint16_t lave_profile_proxy_port(const LaveProfileProxy *proxy);

int32_t lave_profile_proxy_telemetry_json(
    const LaveProfileProxy *proxy,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_profile_proxy_update_config(
    const LaveProfileProxy *proxy,
    const uint8_t *config_json_ptr,
    size_t config_json_len
);

int32_t lave_profile_proxy_swap_profile(
    const LaveProfileProxy *proxy,
    const uint8_t *profile_json_ptr,
    size_t profile_json_len,
    const uint8_t *config_json_ptr,
    size_t config_json_len
);

void lave_profile_proxy_stop_and_free(LaveProfileProxy *proxy);

/* -------- Lave Rule Language (WRL v1): Compile, Lint, Explain & Universal Importer -------- */

/* Returns 0 with the compile report, or -1. On -1 a JSON error {line, message} is present
 * when *out_ptr is non-NULL; free any non-NULL buffer with lave_bytes_free. */
int32_t lave_wrl_compile_and_lint(
    const uint8_t *wrl_ptr,
    size_t wrl_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Same as lave_wrl_compile_and_lint, plus W007 diagnostics for every proxy target that is
 * not listed in targets_json (a JSON array of the profile's group and node names). */
int32_t lave_wrl_compile_and_lint_with_targets(
    const uint8_t *wrl_ptr,
    size_t wrl_len,
    const uint8_t *targets_json_ptr,
    size_t targets_json_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_wrl_explain(
    const uint8_t *wrl_ptr,
    size_t wrl_len,
    const uint8_t *query_json_ptr,
    size_t query_json_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_wrl_import_foreign(
    const uint8_t *src_ptr,
    size_t src_len,
    const uint8_t *default_action_ptr,
    size_t default_action_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* -------- External Resources Engine (Rule-Sets, GeoIP/ASN MMDB, Modules, Subscriptions) -------- */

int32_t lave_resource_inspect_json(
    const uint8_t *kind_ptr,
    size_t kind_len,
    const uint8_t *bytes_ptr,
    size_t bytes_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_resource_compile_geo_json(
    const uint8_t *kind_ptr,
    size_t kind_len,
    const uint8_t *bytes_ptr,
    size_t bytes_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_subscription_convert_json(
    const uint8_t *sub_ptr,
    size_t sub_len,
    const uint8_t *existing_profile_ptr,
    size_t existing_profile_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* Same conversion as lave_subscription_convert_json, with a report. Returns 0 with
 * {"profile": "<routing.json text>", "report": {...}}, or -1 with {"error": "<reason>"} when
 * *out_ptr is non-NULL (keep the current profile). Free any non-NULL buffer with
 * lave_bytes_free. */
int32_t lave_subscription_import_json(
    const uint8_t *sub_ptr,
    size_t sub_len,
    const uint8_t *existing_profile_ptr,
    size_t existing_profile_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/* -------- Unified Cross-Platform Plugin Engine (Loon / Surge / Stash / QX / MITM / JS) -------- */

int32_t lave_plugin_parse_json(
    const uint8_t *src_ptr,
    size_t src_len,
    const uint8_t *url_ptr,
    size_t url_len,
    const uint8_t *format_ptr,
    size_t format_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_plugin_bundle_compile_json(
    const uint8_t *bundle_ptr,
    size_t bundle_len,
    const uint8_t *role_ptr,
    size_t role_len,
    bool router_mitm_peer_active,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_plugin_bundle_merge_json(
    const uint8_t *local_ptr,
    size_t local_len,
    const uint8_t *remote_ptr,
    size_t remote_len,
    const uint8_t *strategy_ptr,
    size_t strategy_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_plugin_eval_http_json(
    const uint8_t *bundle_ptr,
    size_t bundle_len,
    const uint8_t *role_ptr,
    size_t role_len,
    bool router_mitm_peer_active,
    const uint8_t *eval_req_ptr,
    size_t eval_req_len,
    uint8_t **out_ptr,
    size_t *out_len
);

int32_t lave_mitm_generate_ca_json(
    const uint8_t *cn_ptr,
    size_t cn_len,
    uint8_t **out_ptr,
    size_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* LAVE_FFI_H */
