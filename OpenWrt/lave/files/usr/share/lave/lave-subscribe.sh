#!/bin/sh
# Lave OpenWrt native subscription & GeoIP/CN-IP updater
# Features:
#   - Zero external subconverter (parsed locally by `laved convert-sub`)
#   - Drop-cliff protection: refuses to overwrite a healthy >200-entry CN-IP/rule-set when
#     an upstream hiccup drops >50% of entries!
#   - Atomic hot-swap via `laved` HTTP API (zero network interruption)

set -eu

PROG="/usr/bin/laved"
CONF_DIR="/etc/lave"
RUN_DIR="/var/run/lave"
CRON_FILE="/etc/crontabs/root"
CRON_TAG="# lave-auto-update"
LOCK_FILE="/var/lock/lave-sub.lock"

case "${1:-}" in
	update-sub|update-geo|update-all)
		if [ "${LAVE_SUB_LOCKED:-0}" != "1" ] && command -v flock >/dev/null 2>&1; then
			mkdir -p /var/lock
			LAVE_SUB_LOCKED=1 exec flock -x "$LOCK_FILE" "$0" "$@"
		fi
		;;
esac

log_info() { logger -t lave-sub -p daemon.info "$*"; }
log_warn() { logger -t lave-sub -p daemon.warn "$*"; }
log_err()  { logger -t lave-sub -p daemon.err  "$*"; }

# When laved runs it owns subscription refreshes (scheduler + WebUI/LuCI status), so the
# shell path only delegates; it fetches by itself only while the daemon is stopped.
daemon_api_post() {
	local path="$1" api_listen api_port sec
	api_listen="$(uci -q get lave.main.api_listen || echo '127.0.0.1:9090')"
	api_port="${api_listen##*:}"
	sec="$(uci -q get lave.main.api_secret || true)"
	printf '{}' | LAVE_API_TOKEN="$sec" "$PROG" ctl POST "$path" --port "$api_port" --timeout 8 >/dev/null 2>&1
}

# Returns `127.0.0.1:<mixed_port>` when laved is running so CLI fetches (e.g. daily
# GeoIP cron) tunnel cleanly through Lave instead of hitting the router's Fake-IP DNS.
local_proxy_addr() {
	/etc/init.d/lave running 2>/dev/null || return 1
	local mixed port
	mixed="$(uci -q get lave.main.mixed_listen || echo '0.0.0.0:7890')"
	port="${mixed##*:}"
	[ -n "$port" ] && [ "$port" != "0" ] || return 1
	printf '127.0.0.1:%s' "$port"
}

fetch_with_optional_proxy() {
	local url="$1" out="$2" max_mb="$3" ua="${4:-}" extra="${5:-}" proxy_addr=""
	proxy_addr="$(local_proxy_addr 2>/dev/null || true)"
	if [ -n "$proxy_addr" ]; then
		if [ -n "$ua" ]; then
			"$PROG" fetch "$url" "$out" --max-mb "$max_mb" --ua "$ua" --proxy "$proxy_addr" ${extra:+"$extra"} && return 0
		else
			"$PROG" fetch "$url" "$out" --max-mb "$max_mb" --proxy "$proxy_addr" ${extra:+"$extra"} && return 0
		fi
	fi
	if [ -n "$ua" ]; then
		"$PROG" fetch "$url" "$out" --max-mb "$max_mb" --ua "$ua" ${extra:+"$extra"}
	else
		"$PROG" fetch "$url" "$out" --max-mb "$max_mb" ${extra:+"$extra"}
	fi
}

update_subscription() {
	if /etc/init.d/lave running 2>/dev/null && daemon_api_post /api/v1/subscriptions/nodes/update; then
		log_info "Subscription refresh handed to laved"
		return 0
	fi
	local url ua tmp_raw tmp_out old_umask
	url="$(uci -q get lave.main.subscription_url || true)"
	ua="$(uci -q get lave.main.subscription_ua || echo 'Lave/0.1 (OpenWrt; mihomo)')"
	[ -n "$url" ] || { echo "No subscription_url configured" >&2; return 1; }

	mkdir -p "$CONF_DIR" "$RUN_DIR"
	old_umask="$(umask)"
	umask 077
	tmp_raw="$(mktemp "$RUN_DIR/sub-raw.XXXXXX" 2>/dev/null || printf '%s/sub-raw.%s.tmp' "$RUN_DIR" "$$")"
	# Stage output in CONF_DIR (same filesystem as /etc/lave) for atomic rename(2).
	tmp_out="$(mktemp "$CONF_DIR/.profile.json.XXXXXX" 2>/dev/null || printf '%s/.profile.json.%s.tmp' "$CONF_DIR" "$$")"

	if ! fetch_with_optional_proxy "$url" "$tmp_raw" 16 "$ua" "--zhidu-lave"; then
		rm -f "$tmp_raw" "$tmp_out"
		umask "$old_umask"
		# Never log the URL: subscription links embed private access tokens.
		log_err "Failed to download subscription"
		return 1
	fi

	if [ -f "$CONF_DIR/profile.json" ]; then
		if ! "$PROG" convert-sub "$tmp_raw" "$tmp_out" --base "$CONF_DIR/profile.json"; then
			rm -f "$tmp_raw" "$tmp_out"
			umask "$old_umask"
			log_err "Subscription failed strict Lave validation; keeping previous profile"
			return 1
		fi
	else
		if ! "$PROG" convert-sub "$tmp_raw" "$tmp_out"; then
			rm -f "$tmp_raw" "$tmp_out"
			umask "$old_umask"
			log_err "Subscription failed strict Lave validation"
			return 1
		fi
	fi

	chmod 0600 "$tmp_out"
	mv "$tmp_out" "$CONF_DIR/profile.json"
	rm -f "$tmp_raw"
	umask "$old_umask"
	log_info "Subscription updated and compiled locally"

	# Zero-downtime hot-swap via local API first; fall back to restart only if unreachable
	if /etc/init.d/lave running 2>/dev/null; then
		local api_listen api_port sec hot_ok
		api_listen="$(uci -q get lave.main.api_listen || echo '127.0.0.1:9090')"
		api_port="${api_listen##*:}"
		sec="$(uci -q get lave.main.api_secret || true)"
		hot_ok=0
		# Stream the JSON body through stdin: profiles easily exceed the 128 KiB argv limit.
		{
			printf '{"applyLive":true,"content":"'
			sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g' "$CONF_DIR/profile.json" | tr -d '\r' | awk 'NR>1{printf "\\n"} {printf "%s", $0}'
			printf '"}'
		} | LAVE_API_TOKEN="$sec" "$PROG" ctl POST /api/v1/subscription/convert --port "$api_port" --timeout 15 >/dev/null 2>&1 && hot_ok=1
		if [ "$hot_ok" -eq 1 ]; then
			log_info "Hot-swapped live routing profile with zero downtime"
		else
			/etc/init.d/lave restart >/dev/null 2>&1 || true
		fi
	fi
}

update_geo() {
	local url tmp_raw tmp_geo tmp_v4 tmp_v6 cand ok=0
	url="$(uci -q get lave.main.geoip_url || true)"
	[ -n "$url" ] || { echo "No geoip_url configured" >&2; return 1; }

	mkdir -p "$CONF_DIR" "$RUN_DIR"
	tmp_raw="$(mktemp "$RUN_DIR/geo-raw.XXXXXX")"
	# Stage outputs inside CONF_DIR so `mv` is a same-filesystem atomic rename(2).
	tmp_geo="$(mktemp "$CONF_DIR/.geo-index.XXXXXX")"
	tmp_v4="$(mktemp "$CONF_DIR/.cn-ipv4.XXXXXX")"
	tmp_v6="$(mktemp "$CONF_DIR/.cn-ipv6.XXXXXX")"
	trap 'rm -f "$tmp_raw" "$tmp_geo" "$tmp_v4" "$tmp_v6"' EXIT INT TERM

	# Multi-mirror fallback chain: try user-configured URL first, then neutral public mirrors.
	local tried=" "
	for cand in \
		"$url" \
		"https://fastly.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb" \
		"https://testingcf.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb" \
		"https://github.com/Loyalsoldier/geoip/releases/latest/download/Country-only-cn-private.mmdb"
	do
		[ -n "$cand" ] || continue
		case "$tried" in
			*" $cand "*) continue ;;
		esac
		tried="$tried$cand "
		if fetch_with_optional_proxy "$cand" "$tmp_raw" 32 \
			&& "$PROG" compile-geo "$tmp_raw" "$tmp_geo" --cn-v4 "$tmp_v4" --cn-v6 "$tmp_v6"
		then
			local new_v4
			new_v4="$(wc -l < "$tmp_v4" 2>/dev/null | tr -d ' ')"
			case "$new_v4" in ''|*[!0-9]*) new_v4=0 ;; esac
			if [ "$new_v4" -ge 500 ]; then
				ok=1
				break
			fi
			log_warn "GeoIP candidate returned too few CN IPv4 CIDRs ($new_v4 < 500); trying next mirror"
		fi
	done

	if [ "$ok" -ne 1 ]; then
		rm -f "$tmp_raw" "$tmp_geo" "$tmp_v4" "$tmp_v6"
		trap - EXIT INT TERM
		log_err "All GeoIP mirrors failed or produced < 500 CN IPv4 entries; keeping previous files"
		return 1
	fi

	# Drop-cliff guard (>50% entry loss when previous list had >=200 entries) for BOTH IPv4 & IPv6.
	if [ -f "$CONF_DIR/cn_ipv4.txt" ] && [ -f "$tmp_v4" ]; then
		local old_cnt new_cnt
		old_cnt="$(wc -l < "$CONF_DIR/cn_ipv4.txt" | tr -d ' ')"
		new_cnt="$(wc -l < "$tmp_v4" | tr -d ' ')"
		if [ "$old_cnt" -ge 200 ] && [ $((new_cnt * 2)) -lt "$old_cnt" ]; then
			log_warn "Drop-cliff guard triggered: CN IPv4 dropped from $old_cnt to $new_cnt; keeping previous file"
			rm -f "$tmp_raw" "$tmp_geo" "$tmp_v4" "$tmp_v6"
			trap - EXIT INT TERM
			return 1
		fi
	fi
	if [ -f "$CONF_DIR/cn_ipv6.txt" ] && [ -s "$tmp_v6" ]; then
		local old6 new6
		old6="$(wc -l < "$CONF_DIR/cn_ipv6.txt" | tr -d ' ')"
		new6="$(wc -l < "$tmp_v6" | tr -d ' ')"
		if [ "$old6" -ge 200 ] && [ $((new6 * 2)) -lt "$old6" ]; then
			log_warn "Drop-cliff guard triggered: CN IPv6 dropped from $old6 to $new6; keeping previous IPv6 list"
			rm -f "$tmp_v6"
		fi
	fi

	mv "$tmp_geo" "$CONF_DIR/geo-index.json"
	[ -s "$tmp_v4" ] && mv "$tmp_v4" "$CONF_DIR/cn_ipv4.txt" || rm -f "$tmp_v4"
	[ -s "$tmp_v6" ] && mv "$tmp_v6" "$CONF_DIR/cn_ipv6.txt" || rm -f "$tmp_v6"
	rm -f "$tmp_raw"
	trap - EXIT INT TERM
	log_info "GeoIP & kernel CN-IP bypass lists updated"

	if /etc/init.d/lave running 2>/dev/null; then
		/usr/share/lave/lave-firewall.sh reload || true
		# SIGHUP makes laved re-read geo-index.json for GEOIP rules (no connection drop).
		/etc/init.d/lave reload >/dev/null 2>&1 || true
	fi
}

# Subscriptions are refreshed by laved's own scheduler; cron only keeps GeoIP fresh (daily).
sync_cron() {
	local enabled geo
	enabled="$(uci -q get lave.main.enabled || echo 0)"
	geo="$(uci -q get lave.main.geoip_url || true)"

	touch "$CRON_FILE" 2>/dev/null || return 0
	grep -v "$CRON_TAG" "$CRON_FILE" > "$CRON_FILE.tmp" 2>/dev/null || true
	if [ "$enabled" = "1" ] && [ -n "$geo" ]; then
		printf '30 4 * * * /usr/share/lave/lave-subscribe.sh update-geo >/dev/null 2>&1 %s\n' "$CRON_TAG" >> "$CRON_FILE.tmp"
	fi
	mv "$CRON_FILE.tmp" "$CRON_FILE"
	/etc/init.d/cron reload 2>/dev/null || true
}

case "${1:-}" in
	update-sub)
		update_subscription
		;;
	update-geo)
		update_geo
		;;
	update-all)
		update_subscription || true
		[ -n "$(uci -q get lave.main.geoip_url || true)" ] && update_geo || true
		;;
	sync-cron)
		sync_cron
		;;
	*)
		echo "Usage: $0 {update-sub|update-geo|update-all|sync-cron}" >&2
		exit 64
		;;
esac
