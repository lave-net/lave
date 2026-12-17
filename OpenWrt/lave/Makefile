include $(TOPDIR)/rules.mk

PKG_NAME:=lave
PKG_VERSION:=0.2.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=Lave Contributors

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/lave
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=Lave Rust 2024 Soft-Router Proxy Daemon (TPROXY/TUN/DNS/WRL)
  URL:=https://github.com/lave-net/lave
  DEPENDS:=+ca-bundle +ip-full +kmod-nft-tproxy +kmod-nft-socket +kmod-tun +nftables
endef

define Package/lave/description
  Original Rust 2024 transparent proxy daemon for OpenWrt 24.10+ (fw4/nftables).
  Features zero-loop SO_MARK TPROXY & smoltcp TUN data planes, sub-5us Fake-IP &
  zero-leak DNS engine, AnyTLS v2 0-RTT warm session pool, WRL v1 rule compiler,
  isolated table inet lave firewall management, and an embedded Switchyard WebUI.
endef

define Package/lave/conffiles
/etc/config/lave
/etc/lave/rules.wrl
endef

RUST_PKG_FEATURES:=
LAVE_MAKEFILE_DIR:=$(realpath $(dir $(lastword $(MAKEFILE_LIST))))
LAVE_RUST_DIR?=$(abspath $(LAVE_MAKEFILE_DIR)/../../Rust)
CARGO_PKG_MANIFEST_PATH:=$(LAVE_RUST_DIR)/Cargo.toml

LAVE_REPO_ROOT:=$(abspath $(LAVE_RUST_DIR)/..)
LAVE_CARGO_HOME:=$(if $(CARGO_HOME),$(CARGO_HOME),$(HOME)/.cargo)
LAVE_REMAP_FLAGS:=--remap-path-prefix=$(LAVE_REPO_ROOT)=/lave --remap-path-prefix=$(LAVE_CARGO_HOME)=/cargo --remap-path-prefix=$(HOME)=/home

define Build/Compile
	$(CARGO_VARS) RUSTFLAGS="$$RUSTFLAGS $(LAVE_REMAP_FLAGS)" cargo build \
		--manifest-path $(CARGO_PKG_MANIFEST_PATH) \
		--locked \
		--bin laved \
		--release \
		--target $(RUSTC_TARGET_ARCH)
endef

define Package/lave/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(LAVE_RUST_DIR)/target/$(RUSTC_TARGET_ARCH)/release/laved $(1)/usr/bin/laved
	$(LN) laved $(1)/usr/bin/lave

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/lave $(1)/etc/config/lave
	chmod 0600 $(1)/etc/config/lave

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/lave $(1)/etc/init.d/lave

	# First-install defaults (random api_secret); default_postinst runs it, upgrades skip it.
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-lave $(1)/etc/uci-defaults/99-lave

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/99-lave $(1)/etc/hotplug.d/iface/99-lave

	$(INSTALL_DIR) $(1)/etc/hotplug.d/firewall
	$(INSTALL_BIN) ./files/etc/hotplug.d/firewall/99-lave $(1)/etc/hotplug.d/firewall/99-lave

	$(INSTALL_DIR) $(1)/usr/share/lave
	$(INSTALL_BIN) ./files/usr/share/lave/lave-firewall.sh $(1)/usr/share/lave/lave-firewall.sh
	$(INSTALL_BIN) ./files/usr/share/lave/lave-dns.sh $(1)/usr/share/lave/lave-dns.sh
	$(INSTALL_BIN) ./files/usr/share/lave/lave-subscribe.sh $(1)/usr/share/lave/lave-subscribe.sh
	$(INSTALL_BIN) ./files/usr/share/lave/lave-watchdog.sh $(1)/usr/share/lave/lave-watchdog.sh
	$(INSTALL_DATA) ./files/usr/share/lave/default-rules.wrl $(1)/usr/share/lave/default-rules.wrl

	$(INSTALL_DIR) $(1)/etc/lave
	$(INSTALL_CONF) ./files/usr/share/lave/default-rules.wrl $(1)/etc/lave/rules.wrl

	# Keep profile, rules and subscription state across firmware upgrades (sysupgrade).
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/lave $(1)/lib/upgrade/keep.d/lave
endef

define Package/lave/prerm
#!/bin/sh
# Upgrades keep the service enabled (default_postinst does not re-enable it); only a real
# removal disables it. Stopping always releases the firewall table and dnsmasq drop-in.
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/lave stop 2>/dev/null || true
	[ "$${PKG_UPGRADE:-0}" = 1 ] || /etc/init.d/lave disable 2>/dev/null || true
}
exit 0
endef

$(eval $(call BuildPackage,lave))
