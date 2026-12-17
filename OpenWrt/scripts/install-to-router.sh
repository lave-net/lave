#!/bin/sh
# Installs, upgrades or removes Lave on an OpenWrt / ImmortalWrt router over SSH (no SDK).
#
#   ./OpenWrt/scripts/install-to-router.sh root@192.168.1.1              install / upgrade
#   ./OpenWrt/scripts/install-to-router.sh root@192.168.1.1 --deps       also install missing packages
#   ./OpenWrt/scripts/install-to-router.sh root@192.168.1.1 --uninstall  stop, restore DNS/firewall, remove
#
# Upgrades keep /etc/config/lave and /etc/lave/*. A fresh install stays OFF until you press
# the power button in LuCI → 服务 → Lave 道岔 → 总览 (or set `uci set lave.main.enabled=1`).

set -eu

HOST="${1:?usage: $0 user@router [--deps|--uninstall]}"
MODE="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# LAVE_SSH overrides the ssh command, e.g. LAVE_SSH="ssh -i ~/.ssh/router -p 2222".
SSH="${LAVE_SSH:-ssh -o ConnectTimeout=8}"

if [ "$MODE" = "--uninstall" ]; then
	$SSH "$HOST" 'sh -s' <<'EOF'
set -u
if [ -x /etc/init.d/lave ]; then
	/etc/init.d/lave stop 2>/dev/null
	/etc/init.d/lave disable 2>/dev/null
fi
# stop_service already does this; repeat in case the init script was missing.
/usr/share/lave/lave-firewall.sh stop 2>/dev/null || true
/usr/share/lave/lave-dns.sh restore 2>/dev/null || true
sed -i '/# lave-auto-update/d' /etc/crontabs/root 2>/dev/null && /etc/init.d/cron reload 2>/dev/null
rm -f /usr/bin/laved /etc/init.d/lave /etc/hotplug.d/iface/99-lave /etc/hotplug.d/firewall/99-lave \
	/lib/upgrade/keep.d/lave /etc/uci-defaults/99-lave \
	/usr/libexec/rpcd/luci.lave /usr/share/rpcd/acl.d/luci-app-lave.json /usr/share/luci/menu.d/luci-app-lave.json
fw4_dirty=0
for inc in /usr/share/nftables.d/chain-pre/forward/90-lave.nft /usr/share/nftables.d/chain-pre/input/90-lave.nft; do
	if [ -f "$inc" ]; then
		rm -f "$inc"
		fw4_dirty=1
	fi
done
[ "$fw4_dirty" = 1 ] && { fw4 -q reload 2>/dev/null || /etc/init.d/firewall reload >/dev/null 2>&1 || true; }
rm -rf /usr/share/lave /var/run/lave /www/luci-static/resources/lave /www/luci-static/resources/view/lave /tmp/luci-*
# LuCI caches static JS/CSS under ?v=<luci version>-<mtime of the package db>; see the install path below.
for db in /lib/apk/db/installed /usr/lib/opkg/status; do [ -f "$db" ] && touch "$db"; done
/etc/init.d/rpcd restart
echo "Lave removed. Settings kept in /etc/config/lave and /etc/lave (delete them by hand if unwanted)."
EOF
	exit 0
fi

ARCH="$($SSH "$HOST" uname -m)"
echo "Router architecture: $ARCH"
"$SCRIPT_DIR/build-openwrt-binary.sh" "$ARCH" >/dev/null
case "$ARCH" in
	x86_64) BIN="$ROOT/../Rust/target/x86_64-unknown-linux-musl/release/laved" ;;
	aarch64) BIN="$ROOT/../Rust/target/aarch64-unknown-linux-musl/release/laved" ;;
	armv7*) BIN="$ROOT/../Rust/target/armv7-unknown-linux-musleabihf/release/laved" ;;
	*) echo "Unsupported router architecture: $ARCH" >&2; exit 64 ;;
esac

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/usr/bin" "$STAGE/www"
cp "$BIN" "$STAGE/usr/bin/laved"
cp -R "$ROOT/lave/files/." "$STAGE/"
mv "$STAGE/etc/config/lave" "$STAGE/etc/config/lave.dist"
cp -R "$ROOT/luci-app-lave/root/." "$STAGE/"
cp -R "$ROOT/luci-app-lave/htdocs/." "$STAGE/www/"

echo "Uploading…"
COPYFILE_DISABLE=1 tar -cf - -C "$STAGE" . | $SSH "$HOST" 'rm -rf /tmp/lave-stage && mkdir -p /tmp/lave-stage && tar -xf - -C /tmp/lave-stage'

$SSH "$HOST" "WANT_DEPS='$MODE' sh -s" <<'EOF'
set -eu
S=/tmp/lave-stage
chown -R root:root "$S"
WAS_RUNNING=0
[ -x /etc/init.d/lave ] && /etc/init.d/lave running 2>/dev/null && WAS_RUNNING=1

# Pre-validate the new laved binary BEFORE replacing any live files so a broken binary
# can never disrupt an already-running home router.
chmod 0755 "$S/usr/bin/laved"
"$S/usr/bin/laved" version >/dev/null
if [ -s /var/run/lave/runtime.json ] && command -v nft >/dev/null 2>&1; then
	NFT_DRY="/tmp/lave-dry.$$.nft"
	"$S/usr/bin/laved" render-nft --config /var/run/lave/runtime.json --out "$NFT_DRY"
	if ! nft -c -f "$NFT_DRY"; then
		rm -f "$NFT_DRY"
		echo "Error: new laved failed nftables dry-run check; aborting upgrade without touching live router!" >&2
		exit 1
	fi
	rm -f "$NFT_DRY"
fi

PREV_BIN=""
if [ "$WAS_RUNNING" = 1 ] && [ -x /usr/bin/laved ]; then
	PREV_BIN="/tmp/laved.prev.$$"
	cp -p /usr/bin/laved "$PREV_BIN"
fi

(cd "$S" && find . -type f ! -name lave.dist) | while read -r f; do
	mkdir -p "/$(dirname "$f")"
	cp -p "$S/$f" "/$f.lave-new" && mv -f "/$f.lave-new" "/$f"
done
UPGRADE=1
if [ ! -f /etc/config/lave ]; then
	cp "$S/etc/config/lave.dist" /etc/config/lave
	chmod 0600 /etc/config/lave
	UPGRADE=0
fi
chmod 0755 /usr/bin/laved /etc/init.d/lave /usr/share/lave/*.sh /usr/libexec/rpcd/luci.lave
# First-install defaults (random api_secret). On an upgrade it changes nothing, so the existing
# /etc/config/lave keeps every value; on failure it stays queued for the next boot.
if [ -f /etc/uci-defaults/99-lave ]; then
	if PKG_UPGRADE="$UPGRADE" sh /etc/uci-defaults/99-lave; then
		rm -f /etc/uci-defaults/99-lave
	else
		echo "Warning: first-install defaults failed; they will be retried at the next boot." >&2
	fi
fi
rm -rf "$S" /tmp/luci-indexcache* /tmp/luci-modulecache
# Browsers cache LuCI's static JS/CSS under ?v=<luci version>-<mtime of the package db>
# (luci/runtime.uc pkgs_update_time). apk/opkg bump that mtime on every install; a plain
# file copy does not, so without this browsers keep the previous release's modules and
# mix them with new ones (e.g. a stale lave/api.js under a new view -> TypeError).
for db in /lib/apk/db/installed /usr/lib/opkg/status; do [ -f "$db" ] && touch "$db"; done
/etc/init.d/rpcd restart
/etc/init.d/lave enable

# Packages the transparent proxy needs (fresh images often lack the TPROXY/socket modules).
missing=""
kmod_present() {
	[ -d "/sys/module/$1" ] \
		|| ls "/lib/modules/$(uname -r)/$1.ko"* >/dev/null 2>&1 \
		|| lsmod 2>/dev/null | grep -q "^$1 "
}
kmod_present nft_tproxy || missing="$missing kmod-nft-tproxy"
kmod_present nft_socket || missing="$missing kmod-nft-socket"
kmod_present tun || [ -c /dev/net/tun ] || missing="$missing kmod-tun"
ip -V 2>&1 | grep -q iproute2 || missing="$missing ip-full"
[ -s /etc/ssl/certs/ca-certificates.crt ] || missing="$missing ca-bundle"
if [ "$(uci -q get lave.main.tide_bbr || echo 0)" = "1" ]; then
	kmod_present tcp_bbr || missing="$missing kmod-tcp-bbr"
fi
# WP6 Load Latency Guard (CAKE + IFB + act_ctinfo + act_mirred): installed when --deps is requested,
# or flagged if tide_cake / tide_cake_ingress is enabled in UCI.
cake_want=0
[ "$WANT_DEPS" = "--deps" ] && cake_want=1
[ "$(uci -q get lave.main.tide_cake || echo 0)" = "1" ] && cake_want=1
[ "$(uci -q get lave.main.tide_cake_ingress || echo 0)" = "1" ] && cake_want=1
if [ "$cake_want" = 1 ]; then
	kmod_present sch_cake || missing="$missing kmod-sched-cake"
	kmod_present ifb || missing="$missing kmod-ifb"
	kmod_present act_ctinfo || missing="$missing kmod-sched-ctinfo"
	kmod_present act_mirred || missing="$missing kmod-sched-core"
	command -v tc >/dev/null 2>&1 || missing="$missing tc-tiny"
fi
if [ -n "$missing" ]; then
	if [ "$WANT_DEPS" = "--deps" ]; then
		if command -v apk >/dev/null 2>&1; then apk update && apk add $missing
		else opkg update && opkg install $missing; fi
	else
		echo "Missing packages:$missing"
		if command -v apk >/dev/null 2>&1; then echo "  install them with: apk update && apk add$missing   (or rerun with --deps)"
		else echo "  install them with: opkg update && opkg install$missing   (or rerun with --deps)"; fi
	fi
fi

if [ "$WAS_RUNNING" = 1 ]; then
	# Seamless in-place restart preserves table inet lave, policy routes, and dnsmasq
	# (zero fail-closed RSTs and zero drop on existing direct/LAN/CN connections).
	if ! /etc/init.d/lave seamless_restart; then
		if [ -n "$PREV_BIN" ] && [ -x "$PREV_BIN" ]; then
			echo "Error: seamless_restart failed; rolling back previous laved binary!" >&2
			mv -f "$PREV_BIN" /usr/bin/laved
			/etc/init.d/lave seamless_restart || true
		fi
		exit 1
	fi
	rm -f "$PREV_BIN"
	api_listen="$(uci -q get lave.main.api_listen || echo '127.0.0.1:9090')"
	api_port="${api_listen##*:}"
	healthy=0
	for _ in 1 2 3 4 5 6 7 8; do
		if /usr/bin/laved health --port "${api_port:-9090}" --timeout 2 >/dev/null 2>&1; then
			healthy=1
			break
		fi
		sleep 1
	done
	if [ "$healthy" = 1 ]; then
		echo "Health check passed on loopback port ${api_port:-9090} (seamless upgrade complete)."
	else
		echo "Warning: laved did not answer health check within 8s (check logread -e lave)." >&2
	fi
fi
echo "Installed: $(/usr/bin/laved version 2>/dev/null)"
[ "$WAS_RUNNING" = 1 ] || echo "Lave is OFF. Turn it on from LuCI → 服务 → Lave 道岔 → 总览 (power button)."
EOF
