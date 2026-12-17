#!/bin/sh
# Downloads, verifies, installs, upgrades, or uninstalls prebuilt Lave OpenWrt releases
# directly on an OpenWrt / ImmortalWrt router (zero build toolchain required).
#
# Quick start on OpenWrt:
#   wget -qO- https://raw.githubusercontent.com/lave-net/lave/main/OpenWrt/scripts/install-release.sh | sh -s -- --deps
#
# Options:
#   --deps             Also install required runtime packages (kmod-nft-tproxy, kmod-nft-socket, kmod-tun, ip-full, ca-bundle)
#   --cake             Also install optional CAKE/IFB/tc shaping packages (with --deps)
#   --uninstall        Stop Lave, restore DNS/firewall, and remove installed files
#   --version <tag>    Release tag to install (default: latest)
#   --repo <o/r>       GitHub repository (default: lave-net/lave)
#   --mirror <prefix>  Optional download URL prefix (e.g. https://mirror.example/)

set -eu

REPO="lave-net/lave"
VERSION="latest"
MIRROR=""
WANT_DEPS=0
WANT_CAKE=0
UNINSTALL=0

usage() {
	cat <<'EOF'
Usage: install-release.sh [--deps] [--cake] [--uninstall] [--version <tag>] [--repo <owner/repo>] [--mirror <prefix>]
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--deps) WANT_DEPS=1; shift ;;
		--cake) WANT_CAKE=1; shift ;;
		--uninstall) UNINSTALL=1; shift ;;
		--version)
			[ "$#" -ge 2 ] || { echo "Missing value for --version" >&2; exit 64; }
			VERSION="$2"; shift 2 ;;
		--version=*) VERSION="${1#--version=}"; shift ;;
		--repo)
			[ "$#" -ge 2 ] || { echo "Missing value for --repo" >&2; exit 64; }
			REPO="$2"; shift 2 ;;
		--repo=*) REPO="${1#--repo=}"; shift ;;
		--mirror)
			[ "$#" -ge 2 ] || { echo "Missing value for --mirror" >&2; exit 64; }
			MIRROR="$2"; shift 2 ;;
		--mirror=*) MIRROR="${1#--mirror=}"; shift ;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "Unknown option: $1" >&2
			usage >&2
			exit 64
			;;
	esac
done

if [ "$UNINSTALL" = 1 ]; then
	set +e
	if [ -x /etc/init.d/lave ]; then
		/etc/init.d/lave stop 2>/dev/null
		/etc/init.d/lave disable 2>/dev/null
	fi
	/usr/share/lave/lave-firewall.sh stop 2>/dev/null
	/usr/share/lave/lave-dns.sh restore 2>/dev/null
	sed -i '/# lave-auto-update/d' /etc/crontabs/root 2>/dev/null && /etc/init.d/cron reload 2>/dev/null
	rm -f /usr/bin/laved /usr/bin/lave /etc/init.d/lave /etc/hotplug.d/iface/99-lave /etc/hotplug.d/firewall/99-lave \
		/lib/upgrade/keep.d/lave /etc/uci-defaults/99-lave \
		/usr/libexec/rpcd/luci.lave /usr/share/rpcd/acl.d/luci-app-lave.json /usr/share/luci/menu.d/luci-app-lave.json
	fw4_dirty=0
	for inc in /usr/share/nftables.d/chain-pre/forward/90-lave.nft /usr/share/nftables.d/chain-pre/input/90-lave.nft; do
		if [ -f "$inc" ]; then
			rm -f "$inc"
			fw4_dirty=1
		fi
	done
	[ "$fw4_dirty" = 1 ] && { fw4 -q reload 2>/dev/null || /etc/init.d/firewall reload >/dev/null 2>&1; }
	rm -rf /usr/share/lave /var/run/lave /www/luci-static/resources/lave /www/luci-static/resources/view/lave /tmp/luci-*
	for db in /lib/apk/db/installed /usr/lib/opkg/status; do [ -f "$db" ] && touch "$db"; done
	/etc/init.d/rpcd restart 2>/dev/null
	echo "Lave removed. Settings kept in /etc/config/lave and /etc/lave (delete them by hand if unwanted)."
	exit 0
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
	x86_64|amd64) ARCH="x86_64" ;;
	aarch64|arm64) ARCH="aarch64" ;;
	armv7*) ARCH="armv7" ;;
	*)
		echo "Unsupported router architecture: $RAW_ARCH (supported: x86_64, aarch64, armv7)" >&2
		exit 64
		;;
esac

if [ "$VERSION" = "latest" ]; then
	BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
	BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TARBALL="lave-openwrt-${ARCH}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

CA_BOOTSTRAPPED=0
bootstrap_ca_bundle() {
	[ "$CA_BOOTSTRAPPED" = 0 ] || return 1
	CA_BOOTSTRAPPED=1
	echo "Installing ca-bundle so HTTPS downloads can verify TLS certificates..." >&2
	if command -v apk >/dev/null 2>&1; then
		apk update && apk add ca-bundle
	elif command -v opkg >/dev/null 2>&1; then
		opkg update && opkg install ca-bundle
	else
		return 1
	fi
}

download_once() {
	local url="$1" out="$2"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 15 --max-time 120 -o "$out" "$url" && return 0
	fi
	if command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -q -T 30 -O "$out" "$url" && return 0
	fi
	if command -v wget >/dev/null 2>&1; then
		wget -q -O "$out" "$url" && return 0
	fi
	return 1
}

fetch_file() {
	local raw_url="$1" out="$2" dl_url="$1"
	if [ -n "$MIRROR" ]; then
		dl_url="${MIRROR%/}/$raw_url"
	fi
	if download_once "$dl_url" "$out"; then
		return 0
	fi
	if [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
		if [ "$WANT_DEPS" = 1 ] && bootstrap_ca_bundle; then
			if download_once "$dl_url" "$out"; then
				return 0
			fi
		fi
		echo "Error: HTTPS download failed ($dl_url) and /etc/ssl/certs/ca-certificates.crt is missing." >&2
		if command -v apk >/dev/null 2>&1; then
			echo "  Install CA certificates first: apk update && apk add ca-bundle   (or rerun with --deps)" >&2
		elif command -v opkg >/dev/null 2>&1; then
			echo "  Install CA certificates first: opkg update && opkg install ca-bundle   (or rerun with --deps)" >&2
		fi
	else
		echo "Error: failed to download $dl_url" >&2
	fi
	return 1
}

echo "Router architecture: $ARCH ($RAW_ARCH)"
echo "Downloading $TARBALL and SHA256SUMS from $REPO ($VERSION)..."
fetch_file "${BASE_URL}/SHA256SUMS" "$TMP_DIR/SHA256SUMS"
fetch_file "${BASE_URL}/${TARBALL}" "$TMP_DIR/${TARBALL}"

command -v sha256sum >/dev/null 2>&1 || {
	echo "Error: sha256sum is required to verify release integrity." >&2
	exit 1
}
EXPECTED_SHA="$(awk -v f="$TARBALL" '$2 == f || $2 == ("./" f) || $2 == ("*" f) {print $1; exit}' "$TMP_DIR/SHA256SUMS")"
if [ -z "$EXPECTED_SHA" ]; then
	echo "Error: checksum entry for $TARBALL not found in SHA256SUMS" >&2
	exit 1
fi
ACTUAL_SHA="$(sha256sum "$TMP_DIR/${TARBALL}" | awk '{print $1}')"
if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
	echo "Error: SHA-256 mismatch for $TARBALL! expected=$EXPECTED_SHA actual=$ACTUAL_SHA" >&2
	exit 1
fi
echo "SHA-256 verified: $ACTUAL_SHA"

S="$TMP_DIR/stage"
mkdir -p "$S"
tar -xzf "$TMP_DIR/${TARBALL}" -C "$S"
chown -R root:root "$S"

WAS_RUNNING=0
[ -x /etc/init.d/lave ] && /etc/init.d/lave running 2>/dev/null && WAS_RUNNING=1

# Pre-validate the new laved binary BEFORE replacing live files so a corrupt/incompatible
# binary can never disrupt a running home router.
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

(cd "$S" && find . \( -type f -o -type l \) ! -name lave.dist) | while read -r f; do
	mkdir -p "/$(dirname "$f")"
	if [ -L "$S/$f" ]; then
		_link_target="$(readlink "$S/$f" 2>/dev/null || true)"
		if [ -n "$_link_target" ]; then
			ln -sf "$_link_target" "/$f"
		fi
	else
		cp -p "$S/$f" "/$f.lave-new" && mv -f "/$f.lave-new" "/$f"
	fi
done
ln -sf laved /usr/bin/lave

UPGRADE=1
if [ ! -f /etc/config/lave ]; then
	cp "$S/etc/config/lave.dist" /etc/config/lave
	chmod 0600 /etc/config/lave
	UPGRADE=0
fi

chmod 0755 /usr/bin/laved /etc/init.d/lave /usr/share/lave/*.sh /usr/libexec/rpcd/luci.lave
for _hp in /etc/hotplug.d/iface/99-lave /etc/hotplug.d/firewall/99-lave; do
	[ -f "$_hp" ] && chmod 0755 "$_hp"
done

if [ -f /etc/uci-defaults/99-lave ]; then
	if PKG_UPGRADE="$UPGRADE" sh /etc/uci-defaults/99-lave; then
		rm -f /etc/uci-defaults/99-lave
	else
		echo "Warning: first-install defaults failed; they will be retried at the next boot." >&2
	fi
fi

rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
for db in /lib/apk/db/installed /usr/lib/opkg/status; do [ -f "$db" ] && touch "$db"; done
/etc/init.d/rpcd restart
/etc/init.d/lave enable

core_missing=""
opt_missing=""
kmod_present() {
	[ -d "/sys/module/$1" ] \
		|| ls "/lib/modules/$(uname -r)/$1.ko"* >/dev/null 2>&1 \
		|| lsmod 2>/dev/null | grep -q "^$1 "
}
kmod_present nft_tproxy || core_missing="$core_missing kmod-nft-tproxy"
kmod_present nft_socket || core_missing="$core_missing kmod-nft-socket"
kmod_present tun || [ -c /dev/net/tun ] || core_missing="$core_missing kmod-tun"
ip -V 2>&1 | grep -q iproute2 || core_missing="$core_missing ip-full"
[ -s /etc/ssl/certs/ca-certificates.crt ] || core_missing="$core_missing ca-bundle"
if [ "$(uci -q get lave.main.tide_bbr || echo 0)" = "1" ]; then
	kmod_present tcp_bbr || opt_missing="$opt_missing kmod-tcp-bbr"
fi

cake_want=0
[ "$WANT_CAKE" = 1 ] && cake_want=1
[ "$(uci -q get lave.main.tide_cake || echo 0)" = "1" ] && cake_want=1
[ "$(uci -q get lave.main.tide_cake_ingress || echo 0)" = "1" ] && cake_want=1
if [ "$cake_want" = 1 ]; then
	kmod_present sch_cake || opt_missing="$opt_missing kmod-sched-cake"
	kmod_present ifb || opt_missing="$opt_missing kmod-ifb"
	kmod_present act_ctinfo || opt_missing="$opt_missing kmod-sched-ctinfo"
	kmod_present act_mirred || opt_missing="$opt_missing kmod-sched-core"
	command -v tc >/dev/null 2>&1 || opt_missing="$opt_missing tc-tiny"
fi

if [ -n "$core_missing" ] || [ -n "$opt_missing" ]; then
	if [ "$WANT_DEPS" = 1 ]; then
		if command -v apk >/dev/null 2>&1; then
			apk update
			[ -z "$core_missing" ] || apk add $core_missing
			if [ -n "$opt_missing" ]; then
				apk add $opt_missing || echo "Warning: optional packages could not be installed ($opt_missing); continuing without them." >&2
			fi
		else
			opkg update
			[ -z "$core_missing" ] || opkg install $core_missing
			if [ -n "$opt_missing" ]; then
				opkg install $opt_missing || echo "Warning: optional packages could not be installed ($opt_missing); continuing without them." >&2
			fi
		fi
	else
		if [ -n "$core_missing" ]; then
			echo "Missing required packages:$core_missing"
			if command -v apk >/dev/null 2>&1; then
				echo "  install them with: apk update && apk add$core_missing   (or rerun with --deps)"
			else
				echo "  install them with: opkg update && opkg install$core_missing   (or rerun with --deps)"
			fi
		fi
		if [ -n "$opt_missing" ]; then
			echo "Missing optional tuning packages:$opt_missing"
			if command -v apk >/dev/null 2>&1; then
				echo "  install them with: apk update && apk add$opt_missing   (or rerun with --deps --cake)"
			else
				echo "  install them with: opkg update && opkg install$opt_missing   (or rerun with --deps --cake)"
			fi
		fi
	fi
fi

if [ "$WAS_RUNNING" = 1 ]; then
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
