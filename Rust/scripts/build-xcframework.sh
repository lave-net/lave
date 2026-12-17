#!/bin/bash
# Build a multi-platform LaveFFI.xcframework (macOS, iOS device, iOS simulator)
# from the original Rust 2024 Lave core + runtime + zero-loopback packet plane.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
rust_root=$(cd "$here/.." && pwd)
repo_root=$(cd "$rust_root/.." && pwd)

out_dir="${1:-$rust_root}"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    target_dir="$CARGO_TARGET_DIR"
elif command -v agent-governor >/dev/null 2>&1; then
    target_dir="$(agent-governor test-dir --project "$repo_root" --topic lave-rust-xcf)/target"
else
    target_dir="$rust_root/target"
fi
mkdir -p "$out_dir" "$target_dir"

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
export CARGO_TARGET_DIR="$target_dir"
cargo_home_dir="${CARGO_HOME:-$HOME/.cargo}"
remap_flags="--remap-path-prefix=$repo_root=/lave --remap-path-prefix=$cargo_home_dir=/cargo --remap-path-prefix=$HOME=/home"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$remap_flags"

echo "Building lave-ffi for aarch64-apple-darwin..."
# Keep native dependencies (including TLS) on the library's macOS baseline.
# Otherwise the C compiler can use the build machine's newer SDK as its minimum.
MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}" \
cargo build --manifest-path "$rust_root/Cargo.toml" -p lave-ffi --release --target aarch64-apple-darwin

echo "Building lave-ffi for aarch64-apple-ios..."
cargo build --manifest-path "$rust_root/Cargo.toml" -p lave-ffi --release --target aarch64-apple-ios

echo "Building lave-ffi for aarch64-apple-ios-sim..."
cargo build --manifest-path "$rust_root/Cargo.toml" -p lave-ffi --release --target aarch64-apple-ios-sim

headers="$rust_root/crates/lave-ffi/include"
xcframework="$out_dir/LaveFFI.xcframework"
if [[ -e "$xcframework" ]]; then
    if command -v agent-governor >/dev/null 2>&1; then
        stash="$(agent-governor scratch --project "$repo_root" --topic old-xcframework --unique)"
    else
        stash="$(mktemp -d "${TMPDIR:-/tmp}/lave-old-xcframework.XXXXXX")"
    fi
    mv "$xcframework" "$stash/"
fi

xcodebuild -create-xcframework \
    -library "$target_dir/aarch64-apple-darwin/release/liblave_ffi.a" -headers "$headers" \
    -library "$target_dir/aarch64-apple-ios/release/liblave_ffi.a" -headers "$headers" \
    -library "$target_dir/aarch64-apple-ios-sim/release/liblave_ffi.a" -headers "$headers" \
    -output "$xcframework"

touch "$xcframework/.metadata_never_index"
echo "Built XCFramework: $xcframework"
du -sh "$xcframework"
