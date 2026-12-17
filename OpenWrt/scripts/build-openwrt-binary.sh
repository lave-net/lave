#!/bin/sh
# Cross-compile a static `laved` for OpenWrt targets.
# Usage:
#   ./OpenWrt/scripts/build-openwrt-binary.sh [x86_64|aarch64|armv7|native] [output_dir]
#
# On macOS (or any host without a Linux C cross compiler) the `aws-lc-sys` dependency needs
# `cargo-zigbuild` + `zig`; set ZIG_HOME to a zig directory if `zig` is not on PATH.

set -eu

ARCH="${1:-native}"
OUT_DIR="${2:-}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MANIFEST="$REPO_ROOT/Rust/Cargo.toml"

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
REMAP_FLAGS="--remap-path-prefix=$REPO_ROOT=/lave --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$HOME=/home"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAGS"

case "$ARCH" in
	native) TARGET="" ;;
	x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
	aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
	armv7|armv7l|arm) TARGET="armv7-unknown-linux-musleabihf" ;;
	*)
		echo "Unsupported architecture '$ARCH'. Choose: native | x86_64 | aarch64 | armv7" >&2
		exit 64
		;;
esac

if [ -z "$TARGET" ]; then
	echo "Building laved for the host"
	cargo build --manifest-path "$MANIFEST" --locked --bin laved --release
	BIN="$REPO_ROOT/Rust/target/release/laved"
else
	if [ -n "${ZIG_HOME:-}" ]; then
		PATH="$ZIG_HOME:$PATH"
	fi
	rustup target list --installed 2>/dev/null | grep -qx "$TARGET" || rustup target add "$TARGET"
	echo "Building laved for OpenWrt target: $TARGET"
	if [ "$(uname -s)" != "Linux" ] || command -v cargo-zigbuild >/dev/null 2>&1; then
		command -v cargo-zigbuild >/dev/null 2>&1 || {
			echo "cargo-zigbuild is required here: cargo install --locked cargo-zigbuild (and put zig on PATH or set ZIG_HOME)" >&2
			exit 69
		}
		command -v zig >/dev/null 2>&1 || { echo "zig not found: install it or set ZIG_HOME" >&2; exit 69; }
		cargo-zigbuild build --manifest-path "$MANIFEST" --locked --bin laved --release --target "$TARGET"
	else
		cargo build --manifest-path "$MANIFEST" --locked --bin laved --release --target "$TARGET"
	fi
	BIN="$REPO_ROOT/Rust/target/$TARGET/release/laved"
fi

if [ -n "$OUT_DIR" ]; then
	mkdir -p "$OUT_DIR"
	cp "$BIN" "$OUT_DIR/laved"
	ln -sf laved "$OUT_DIR/lave"
	echo "Copied binary to $OUT_DIR/laved (and symlinked $OUT_DIR/lave -> laved)"
fi

ls -lh "$BIN"
