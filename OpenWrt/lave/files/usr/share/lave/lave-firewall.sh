#!/bin/sh
# Lave isolated nftables (fw4-native) & policy-routing manager
# Never mutates `table inet fw4`; validates via `nft -c -f` before applying.

set -eu

PROG="/usr/bin/laved"
RUN_DIR="/var/run/lave"
DEFAULT_CONF="$RUN_DIR/runtime.json"
DEFAULT_NFT="$RUN_DIR/lave.nft"
LOCK_FILE="/var/lock/lave-fw.lock"

# Serialize start/reload/stop across init, watchdog, hotplug, and GeoIP cron so two callers
# can never race on nftables or policy-routing state (BusyBox flock supports `-x`, not `-w`).
case "${1:-}" in
	start|reload|stop)
		if [ "${LAVE_FW_LOCKED:-0}" != "1" ] && command -v flock >/dev/null 2>&1; then
			mkdir -p /var/lock
			LAVE_FW_LOCKED=1 exec flock -x "$LOCK_FILE" "$0" "$@"
		fi
		;;
esac

log_info() { logger -t lave-fw -p daemon.info "$*"; }
log_warn() { logger -t lave-fw -p daemon.warn "$*"; }
log_err()  { logger -t lave-fw -p daemon.err  "$*"; }

teardown_routes() {
	local table="${1:-161}"
	local mark="${2:-353}"
	local mark_hex
	mark_hex="$(printf '0x%x' $((mark & 65535)))"

	while ip -4 rule del fwmark "$mark_hex/0xffff" table "$table" 2>/dev/null; do :; done
	while ip -4 rule del fwmark "$mark_hex" table "$table" 2>/dev/null; do :; done
	ip -4 route flush table "$table" 2>/dev/null || true
	while ip -6 rule del fwmark "$mark_hex/0xffff" table "$table" 2>/dev/null; do :; done
	while ip -6 rule del fwmark "$mark_hex" table "$table" 2>/dev/null; do :; done
	ip -6 route flush table "$table" 2>/dev/null || true
}

# fw4 drops what its zones do not allow, and our separate table cannot override that:
#  - TUN: intercepted LAN traffic is forwarded out of the tun device, which is in no fw4 zone;
#  - extra LANs (guest bridges): intercepted traffic is delivered locally and hits a zone's
#    `input REJECT`. Narrow accepts are injected into fw4 through its include directory.
FW4_INC_FWD=/usr/share/nftables.d/chain-pre/forward/90-lave.nft
FW4_INC_IN=/usr/share/nftables.d/chain-pre/input/90-lave.nft

# Writes (or removes, when $2 is empty) one include; returns 0 when the file changed.
write_include() {
	if [ -z "$2" ]; then
		[ -f "$1" ] || return 1
		rm -f "$1"
		return 0
	fi
	[ -f "$1" ] && [ "$(cat "$1")" = "$2" ] && return 1
	mkdir -p "$(dirname "$1")"
	printf '%s\n' "$2" > "$1"
	return 0
}

valid_iface() {
	case "$1" in
		''|*[!A-Za-z0-9._+*-]*) return 1 ;;
	esac
	[ "${#1}" -le 15 ]
}

# $1: proxy mode, or `off` to remove every include. fw4 is reloaded only on a real change, so the
# firewall hotplug (which re-runs `start`) cannot loop.
sync_fw4_includes() {
	local mode="$1" fwd="" inp="" lans="" i changed=0 mark port tun
	for i in $(uci -q get lave.main.lan_interface); do
		if valid_iface "$i"; then
			lans="${lans:+$lans, }\"$i\""
		else
			log_warn "Ignoring invalid lan_interface name '$i' in fw4 include"
		fi
	done
	[ -n "$lans" ] || lans='"br-lan"'
	mark="$(printf '0x%x' $(( $(uci -q get lave.main.tproxy_mark || echo 353) & 65535 )))"
	case "$mode" in
		tun)
			tun="$(uci -q get lave.main.tun_name || echo lave0)"
			if ! valid_iface "$tun"; then
				log_warn "Invalid tun_name '$tun'; falling back to lave0"
				tun="lave0"
			fi
			fwd="oifname \"$tun\" accept
iifname \"$tun\" accept"
			;;
		tproxy)
			[ "$lans" = '"br-lan"' ] || inp="iifname { $lans } meta mark & 0x0000ffff == $mark accept"
			;;
		redirect)
			port="$(uci -q get lave.main.redir_port || echo 7896)"
			case "$port" in ''|*[!0-9]*) port=7896 ;; esac
			[ "$lans" = '"br-lan"' ] || inp="iifname { $lans } tcp dport $port ct status dnat accept"
			;;
	esac
	write_include "$FW4_INC_FWD" "$fwd" && changed=1
	write_include "$FW4_INC_IN" "$inp" && changed=1
	if [ "$changed" = 1 ]; then
		fw4 -q reload 2>/dev/null || /etc/init.d/firewall reload >/dev/null 2>&1 || true
		log_info "Updated fw4 includes for mode $mode"
	fi
	return 0
}

teardown_cake() {
	local wan owns_ifb=0
	ip link show ifb4lave >/dev/null 2>&1 && owns_ifb=1
	wan="$(uci -q get lave.main.outbound_interface || true)"
	if [ -z "$wan" ]; then
		wan="$(ip -4 route show default 2>/dev/null | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
	fi
	if [ -n "$wan" ] && command -v tc >/dev/null 2>&1; then
		# Only remove Lave's dedicated CAKE handle (8016:) so sqm-scripts / WanFuse qdiscs are untouched.
		if tc qdisc show dev "$wan" 2>/dev/null | grep -q 'qdisc cake 8016: root'; then
			tc qdisc del dev "$wan" root 2>/dev/null || true
		fi
		if [ "$owns_ifb" -eq 1 ] || tc filter show dev "$wan" parent ffff: 2>/dev/null | grep -q 'ifb4lave'; then
			tc qdisc del dev "$wan" ingress 2>/dev/null || true
		fi
	fi
	if [ "$owns_ifb" -eq 1 ]; then
		command -v tc >/dev/null 2>&1 && tc qdisc del dev ifb4lave root 2>/dev/null || true
		ip link set ifb4lave down 2>/dev/null || true
		ip link del ifb4lave 2>/dev/null || true
	fi
}

stop_fw() {
	nft delete table inet lave 2>/dev/null || true
	teardown_cake
	sync_fw4_includes off
	local table mark
	table="$(uci -q get lave.main.route_table || echo 161)"
	mark="$(uci -q get lave.main.tproxy_mark || echo 353)"
	teardown_routes "$table" "$mark"
	mkdir -p "$RUN_DIR"
	printf '0\n' > "$RUN_DIR/dataplane.state"
	log_info "Cleared table inet lave, CAKE/IFB qdiscs, and policy routing table $table"
}

start_fw() {
	local conf="${1:-$DEFAULT_CONF}"
	local nft_out="${2:-$DEFAULT_NFT}"
	mkdir -p "$RUN_DIR"

	# Master switch off (`/etc/init.d/lave intercept off`): every caller — hotplug,
	# GeoIP refresh, reload — must leave LAN traffic untouched.
	if [ "$(uci -q get lave.main.intercept || echo 1)" = "0" ]; then
		stop_fw
		log_info "LAN takeover paused by master switch; isolated table not loaded"
		return 0
	fi

	if [ ! -x "$PROG" ]; then
		log_err "laved binary not found at $PROG"
		return 1
	fi

	local nft_tmp="$nft_out.$$.tmp"
	local nft_guard="$nft_out.$$.guard.tmp"

	# 1. Render deterministic nftables ruleset from Rust core
	"$PROG" render-nft --config "$conf" --out "$nft_tmp"

	# 1b. Fail-closed active guard integration: when an external `/etc/nftables.d/*.nft`
	#     ruleset expects Lave's active guard mark (`0x00000163`), stamp it inside `table inet lave`
	#     so DNS and explicit direct/CN traffic pass ONLY while Lave's table is loaded; any teardown
	#     or daemon outage immediately triggers fail-closed rejection (zero unintended direct leak).
	local has_failclosed_guard=0
	for _fc_file in /etc/nftables.d/*.nft; do
		if [ -f "$_fc_file" ] && grep -q '0x00000163' "$_fc_file" 2>/dev/null; then
			has_failclosed_guard=1
			break
		fi
	done
	if [ "$has_failclosed_guard" = 1 ]; then
		awk '
			/^}$/ && !done {
				print ""
				print "    chain lave_active_guard {"
				print "        type filter hook prerouting priority mangle + 5; policy accept;"
				print "        meta nfproto ipv4 meta mark & 0x0000ffff == 0x00000000 meta mark set meta mark & 0xffff0000 | 0x00000163 counter comment \"Lave Active Guard Mark\""
				print "    }"
				done = 1
			}
			{ print }
		' "$nft_tmp" > "$nft_guard" && mv "$nft_guard" "$nft_tmp"
		rm -f "$nft_guard"
	fi

	# 2. Syntax dry-run check BEFORE touching kernel state!
	if ! nft -c -f "$nft_tmp" 2>"$RUN_DIR/nft-check.err"; then
		log_err "nftables syntax check failed: $(cat "$RUN_DIR/nft-check.err")"
		rm -f "$nft_tmp" "$nft_guard"
		return 1
	fi
	mv "$nft_tmp" "$nft_out"

	# 3. Apply fresh ip rules/routes idempotently without a zero-route gap
	local table mark mark_hex mode ipv6_mode route_script
	table="$(uci -q get lave.main.route_table || echo 161)"
	mark="$(uci -q get lave.main.tproxy_mark || echo 353)"
	mark_hex="$(printf '0x%x' $((mark & 65535)))"
	mode="$(uci -q get lave.main.proxy_mode || echo tproxy)"
	ipv6_mode="$(uci -q get lave.main.ipv6_mode || echo filter_aaaa)"

	route_script="$RUN_DIR/ip-routes.$$.sh"
	"$PROG" render-routes --config "$conf" > "$route_script"
	while IFS= read -r cmd; do
		[ -n "$cmd" ] || continue
		case "$cmd" in
			*[';&|`$()<>'\''"']*)
				log_warn "Refusing unsafe route command: $cmd"
				continue
				;;
			ip\ -4\ rule\ add\ *)
				# Avoid duplicate identical rules while keeping zero-gap reload
				if ip -4 rule show 2>/dev/null | grep -qi "fwmark ${mark_hex}/0xffff.*lookup ${table}"; then
					continue
				fi
				set -f
				# shellcheck disable=SC2086
				set -- $cmd
				set +f
				"$@" || log_warn "Route command warning: $cmd"
				;;
			ip\ -6\ rule\ add\ *)
				if ip -6 rule show 2>/dev/null | grep -qi "fwmark ${mark_hex}/0xffff.*lookup ${table}"; then
					continue
				fi
				set -f
				# shellcheck disable=SC2086
				set -- $cmd
				set +f
				"$@" || log_warn "Route command warning: $cmd"
				;;
			ip\ *)
				# Execute validated ip(8) argv directly (no globbing, no subshell)
				set -f
				# shellcheck disable=SC2086
				set -- $cmd
				set +f
				"$@" || log_warn "Route command warning: $cmd"
				;;
			*)
				log_warn "Ignoring unexpected route command: $cmd"
				;;
		esac
	done < "$route_script"
	rm -f "$route_script"

	# Clean obsolete route entries from a previous mode or disabled IPv6 AFTER fresh routes are live.
	# IMPORTANT: In Linux iproute2, bare `ip route del default` matches `local 0.0.0.0/0` too!
	# Only remove a stale TUN default route scoped explicitly to `dev $tun_old`, and assert
	# `local 0.0.0.0/0 dev lo` remains present in TPROXY mode.
	case "$mode" in
		tproxy)
			local tun_old
			tun_old="$(uci -q get lave.main.tun_name || echo lave0)"
			if ip -4 route show table "$table" 2>/dev/null | grep -q "dev ${tun_old}"; then
				ip -4 route del default dev "$tun_old" table "$table" 2>/dev/null || true
			fi
			if [ "$ipv6_mode" = "dual_stack" ] && ip -6 route show table "$table" 2>/dev/null | grep -q "dev ${tun_old}"; then
				ip -6 route del default dev "$tun_old" table "$table" 2>/dev/null || true
			fi
			if ! ip -4 route show table "$table" 2>/dev/null | grep -q 'local '; then
				ip -4 route replace local 0.0.0.0/0 dev lo table "$table"
			fi
			;;
		tun)
			ip -4 route del local 0.0.0.0/0 dev lo table "$table" 2>/dev/null || true
			[ "$ipv6_mode" = "dual_stack" ] && ip -6 route del local ::/0 dev lo table "$table" 2>/dev/null || true
			;;
		redirect)
			teardown_routes "$table" "$mark"
			;;
	esac
	if [ "$ipv6_mode" != "dual_stack" ]; then
		while ip -6 rule del fwmark "$mark_hex/0xffff" table "$table" 2>/dev/null; do :; done
		while ip -6 rule del fwmark "$mark_hex" table "$table" 2>/dev/null; do :; done
		ip -6 route flush table "$table" 2>/dev/null || true
	fi

	# 4. Atomic apply of isolated `table inet lave` (rollback routes on error!)
	if ! nft -f "$nft_out"; then
		log_err "nft -f failed; rolling back policy routes to keep router online"
		teardown_routes "$table" "$mark"
		printf '0\n' > "$RUN_DIR/dataplane.state"
		return 1
	fi
	sync_fw4_includes "$mode"
	printf '1\n' > "$RUN_DIR/dataplane.state"
	log_info "Applied isolated nftables table inet lave cleanly"
}

check_conflicts() {
	local quiet=0 found=""
	[ "${1:-}" = "--quiet" ] || [ "${1:-}" = "-q" ] && quiet=1
	# Keep in sync with CONFLICTING in lave-openwrt/src/tune.rs.
	for svc in openclash nikki homeproxy passwall passwall2 shadowsocksr bypass dae daed v2raya; do
		if [ -x "/etc/init.d/$svc" ] && /etc/init.d/"$svc" running 2>/dev/null; then
			found="$found $svc"
		fi
	done
	if [ -n "$found" ]; then
		[ "$quiet" -eq 1 ] || log_warn "Detected conflicting proxy services running:$found — disable them to avoid firewall/DNS loops!"
		printf '%s\n' "${found# }"
		return 0
	fi
	return 0
}

case "${1:-}" in
	start|reload)
		start_fw "${2:-$DEFAULT_CONF}" "${3:-$DEFAULT_NFT}"
		;;
	stop)
		stop_fw
		;;
	check-conflicts)
		check_conflicts "${2:-}"
		;;
	*)
		echo "Usage: $0 {start|reload|stop|check-conflicts}" >&2
		exit 64
		;;
esac
