//! Embedded standalone Lave Switchyard ("道岔") `WebUI` served directly by `laved`.
//!
//! Works out-of-the-box on any `OpenWrt` router (even minimal builds without `LuCI` installed)
//! with zero external CDN dependencies and automatic Light/Dark mode support.

pub const INDEX_HTML: &str = include_str!("webui.html");

/// Compile-time FNV-1a digest of [`INDEX_HTML`] used as the `ETag`, so any edit (even one
/// that keeps the byte length) invalidates browser caches.
pub const INDEX_HTML_HASH: u64 = fnv1a64(INDEX_HTML.as_bytes());

const fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    hash
}
