#!/bin/sh
# Lave OpenWrt DNS manager
#   dnsmasq     : points dnsmasq at laved through a RUNTIME drop-in in dnsmasq's conf-dir
#                 (/tmp, gone on reboot). /etc/config/dhcp is never modified, so a crashed,
#                 disabled, upgraded or removed Lave can never leave the router without DNS.
#   nft_hijack  : dnsmasq untouched; nftables redirects LAN port 53 to laved
#   mosdns_coop : dnsmasq and port 53 untouched (MosDNS forwards to laved itself)
#   disabled    : dnsmasq untouched

set -u

DROPIN=lave.conf
LEGACY_BACKUP="/etc/lave/.dnsmasq-backup.env"

log_info() { logger -t lave-dns -p daemon.info "$*"; }

dns_port() {
	local listen
	listen="$(uci -q get lave.main.dns_listen || echo 0.0.0.0:7853)"
	echo "${listen##*:}"
}

dns_host() {
	local listen host
	listen="$(uci -q get lave.main.dns_listen || echo 0.0.0.0:7853)"
	host="${listen%:*}"
	host="${host#[}"
	host="${host%]}"
	case "$host" in
		''|0.0.0.0|::|::1) echo "127.0.0.1" ;;
		*) echo "$host" ;;
	esac
}

# conf-dir of every dnsmasq instance (24.10/25.12 use /tmp/dnsmasq.<section>.d, older /tmp/dnsmasq.d).
confdirs() {
	local f d found="" sec
	for f in /var/etc/dnsmasq.conf.*; do
		[ -f "$f" ] || continue
		d="$(sed -n 's/^conf-dir=\([^,]*\).*/\1/p' "$f" | head -n1)"
		if [ -n "$d" ]; then
			case " $found " in
				*" $d "*) ;;
				*) found="${found:+$found }$d" ;;
			esac
		fi
	done
	# Fallback to UCI dhcp dnsmasq instance sections if dnsmasq has not materialized /var/etc yet.
	if [ -z "$found" ] && command -v uci >/dev/null 2>&1; then
		for sec in $(uci show dhcp 2>/dev/null | sed -n 's/^dhcp\.\([^.=]*\)=dnsmasq$/\1/p'); do
			d="/tmp/dnsmasq.${sec}.d"
			case " $found " in
				*" $d "*) ;;
				*) found="${found:+$found }$d" ;;
			esac
		done
	fi
	[ -n "$found" ] || found="/tmp/dnsmasq.d"
	echo "$found"
}

flush_dnsmasq() {
	killall -HUP dnsmasq 2>/dev/null || true
}

restart_dnsmasq() {
	/etc/init.d/dnsmasq restart >/dev/null 2>&1 || /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
}

# Undo the UCI edits made by Lave releases before the runtime drop-in existed.
restore_legacy_uci() {
	local port changed=0 s
	port="$(dns_port)"
	if [ -f "$LEGACY_BACKUP" ]; then
		# shellcheck disable=SC1090
		. "$LEGACY_BACKUP"
		uci -q delete dhcp.@dnsmasq[0].server
		for s in ${ORIG_SERVERS:-}; do
			uci add_list dhcp.@dnsmasq[0].server="$s"
		done
		if [ -n "${ORIG_NORESOLV:-}" ]; then uci set dhcp.@dnsmasq[0].noresolv="$ORIG_NORESOLV"; else uci -q delete dhcp.@dnsmasq[0].noresolv; fi
		if [ -n "${ORIG_CACHE_SIZE:-}" ]; then uci set dhcp.@dnsmasq[0].cachesize="$ORIG_CACHE_SIZE"; else uci -q delete dhcp.@dnsmasq[0].cachesize; fi
		rm -f "$LEGACY_BACKUP"
		changed=1
	elif uci -q get dhcp.@dnsmasq[0].server | grep -q "127\.0\.0\.1#${port}"; then
		# Backup lost but the old hijack is still committed: remove just our upstream.
		uci -q del_list dhcp.@dnsmasq[0].server="127.0.0.1#${port}"
		uci -q delete dhcp.@dnsmasq[0].noresolv
		uci -q delete dhcp.@dnsmasq[0].cachesize
		changed=1
	fi
	if [ "$changed" = 1 ]; then
		uci commit dhcp
		log_info "Removed legacy persistent dnsmasq takeover"
	fi
	return 0
}

remove_dropins() {
	local d removed=1
	for d in $(confdirs) /tmp/dnsmasq.d; do
		if [ -f "$d/$DROPIN" ]; then
			rm -f "$d/$DROPIN"
			removed=0
		fi
	done
	return $removed
}

restore_dnsmasq() {
	local legacy=0
	[ -f "$LEGACY_BACKUP" ] && legacy=1
	restore_legacy_uci
	if remove_dropins || [ "$legacy" = 1 ]; then
		restart_dnsmasq
		log_info "dnsmasq restored to its own upstreams"
	fi
}

apply_dns() {
	local dns_mode port d tmp
	dns_mode="$(uci -q get lave.main.dns_mode || echo dnsmasq)"
	restore_legacy_uci

	if [ "$(uci -q get lave.main.intercept || echo 1)" = "0" ] || [ "$dns_mode" != "dnsmasq" ]; then
		restore_dnsmasq
		log_info "DNS mode '$dns_mode' (takeover $(uci -q get lave.main.intercept || echo 1)): dnsmasq untouched"
		return 0
	fi

	local host
	host="$(dns_host)"
	port="$(dns_port)"
	# With `no-resolv` the WAN-provided upstreams are ignored, so laved is dnsmasq's only
	# generic upstream. Domain-specific servers (`/lan/…`) keep working. Generic `list server`
	# entries a user added in /etc/config/dhcp would still be used alongside (dnsmasq picks
	# one per query), so warn about them instead of editing that file.
	if uci -q get dhcp.@dnsmasq[0].server | tr ' ' '\n' | grep -q '^[^/]'; then
		logger -t lave-dns -p daemon.warn "dnsmasq has custom upstream servers in DHCP/DNS settings; some queries may bypass Lave (remove them for exclusive takeover)"
	fi
	tmp="$(mktemp)"
	trap 'rm -f "$tmp"' EXIT INT TERM
	cat > "$tmp" <<EOF
# Lave DNS takeover: runtime only (removed on stop, gone after reboot)
server=${host}#${port}
no-resolv
EOF
	local changed=0
	for d in $(confdirs); do
		mkdir -p "$d"
		if [ ! -f "$d/$DROPIN" ] || ! cmp -s "$tmp" "$d/$DROPIN"; then
			cp "$tmp" "$d/$DROPIN"
			chmod 0644 "$d/$DROPIN"
			changed=1
		fi
	done
	rm -f "$tmp"
	trap - EXIT INT TERM
	if [ "$changed" -eq 1 ]; then
		restart_dnsmasq
		log_info "dnsmasq -> ${host}#${port} (runtime drop-in updated)"
	else
		log_info "dnsmasq -> ${host}#${port} (runtime drop-in unchanged; zero restart)"
	fi
}

case "${1:-}" in
	apply) apply_dns ;;
	restore) restore_dnsmasq ;;
	flush) flush_dnsmasq ;;
	*)
		echo "Usage: $0 {apply|restore|flush}" >&2
		exit 64
		;;
esac
