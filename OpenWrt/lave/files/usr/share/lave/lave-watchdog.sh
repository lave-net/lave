#!/bin/sh
# Keeps the LAN takeover consistent with daemon health (runs as a procd instance next to
# laved). If laved stops answering — crash loop, OOM, hang — the isolated firewall table
# and the dnsmasq drop-in are released so the home network keeps working without the proxy;
# once the daemon is healthy again the takeover is restored.

FW=/usr/share/lave/lave-firewall.sh
DNS=/usr/share/lave/lave-dns.sh

api_port() {
	local listen
	listen="$(uci -q get lave.main.api_listen || echo 127.0.0.1:9090)"
	echo "${listen##*:}"
}

healthy() {
	/usr/bin/laved health --port "$(api_port)" --timeout 3 >/dev/null 2>&1
}

# Verify not only the nftables table, but also policy routes & TUN interface state so a
# daemon restart, netifd bounce, or fw4 reload never silently blackholes LAN traffic.
dataplane_ready() {
	nft -t list table inet lave >/dev/null 2>&1 || return 1
	local mode table mark mark_hex tun
	mode="$(uci -q get lave.main.proxy_mode || echo tproxy)"
	table="$(uci -q get lave.main.route_table || echo 161)"
	mark="$(uci -q get lave.main.tproxy_mark || echo 353)"
	mark_hex="$(printf '0x%x' $((mark & 65535)))"
	case "$mode" in
		tproxy)
			ip -4 rule show 2>/dev/null | grep -qi "fwmark ${mark_hex}.*lookup ${table}" || return 1
			ip -4 route show table "$table" 2>/dev/null | grep -q 'local ' || return 1
			;;
		tun)
			tun="$(uci -q get lave.main.tun_name || echo lave0)"
			ip link show dev "$tun" 2>/dev/null | grep -q 'UP' || return 1
			ip -4 rule show 2>/dev/null | grep -qi "fwmark ${mark_hex}.*lookup ${table}" || return 1
			ip -4 route show table "$table" 2>/dev/null | grep -q "dev $tun" || return 1
			;;
	esac
	return 0
}

# A hang costs the whole LAN its DNS, so probe often: 3 misses in a row (≈15-25 s) release
# the takeover. A crash is respawned by procd within ~5 s, well inside that window.
INTERVAL=5
fails=0
released=0
backoff=0
# service_started applies the takeover after startup; give it room before judging health.
sleep 30
while :; do
	if [ "$(uci -q get lave.main.intercept || echo 1)" != 1 ]; then
		fails=0
		released=0
	elif healthy; then
		fails=0
		if [ "$released" = 1 ] || ! dataplane_ready; then
			if [ "$backoff" -gt 0 ]; then
				backoff=$((backoff - 1))
			elif "$FW" start && "$DNS" apply; then
				released=0
				logger -t lave-watchdog "laved healthy again: LAN takeover restored"
			else
				# e.g. a ruleset the kernel rejects: retry about once a minute, not every probe.
				backoff=12
			fi
		fi
	else
		fails=$((fails + 1))
		if [ "$fails" -ge 3 ] && [ "$released" = 0 ]; then
			"$FW" stop
			"$DNS" restore
			released=1
			logger -t lave-watchdog -p daemon.err "laved unresponsive: LAN takeover released to keep the network online"
		fi
	fi
	sleep "$INTERVAL"
done
