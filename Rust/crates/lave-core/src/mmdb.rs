//! Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` `MaxMind` DB (`.mmdb` / `.metadb`) reader.
//!
//! Supports standard `MaxMind` `Country.mmdb` / `GeoLite2-Country.mmdb` / `GeoLite2-ASN.mmdb`
//! as well as `MetaCubeX` `geoip.metadb` (where leaves are bare country strings or string arrays).
//! Also provides fast iterative prefix extraction so the host app can compile multi-megabyte
//! MMDB downloads into sub-300 KiB `PrefixSet` tables for iOS's 50 MiB `NetworkExtension` budget.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MAX_METADATA_SEARCH_WINDOW: usize = 128 * 1024;
const DATA_SECTION_SEPARATOR: usize = 16;
const MAX_DECODE_DEPTH: usize = 16;
/// Upper bound on values decoded for one record. Depth alone does not bound the work: a
/// crafted file can point many array slots at the same nested array and multiply it.
const MAX_DECODE_NODES: usize = 4096;

/// Errors raised while parsing or validating an MMDB binary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MmdbError {
    #[error("missing MMDB metadata marker")]
    MissingMetadata,
    #[error("invalid MMDB metadata")]
    InvalidMetadata,
    #[error("unsupported MMDB record size")]
    UnsupportedRecordSize,
    #[error("truncated or corrupt MMDB data")]
    CorruptData,
}

/// Summary metadata parsed from an MMDB / `MetaDB` file header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MmdbMetadata {
    pub database_type: String,
    pub node_count: u32,
    pub record_size: u16,
    pub ip_version: u16,
    pub build_epoch: u64,
}

/// Validated zero-copy MMDB reader borrowing or owning the raw database bytes.
#[derive(Debug, Clone)]
pub struct MmdbReader {
    data: Vec<u8>,
    metadata: MmdbMetadata,
    node_byte_size: usize,
    search_tree_size: usize,
    data_section_start: usize,
    ipv4_start_node: u32,
}

#[derive(Debug, Clone)]
enum DataValue {
    Utf8(String),
    Uint(u64),
    Map(HashMap<String, Self>),
    Array(Vec<Self>),
    Other,
}

impl MmdbReader {
    /// Parses and validates a `.mmdb` or `.metadb` byte buffer.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, MmdbError> {
        let search_start = data.len().saturating_sub(MAX_METADATA_SEARCH_WINDOW);
        let marker_rel = find_last_subslice(&data[search_start..], METADATA_MARKER)
            .ok_or(MmdbError::MissingMetadata)?;
        let meta_start = search_start + marker_rel + METADATA_MARKER.len();
        let (meta_val, _) = decode_record(&data, meta_start, meta_start)?;
        let DataValue::Map(meta_map) = meta_val else {
            return Err(MmdbError::InvalidMetadata);
        };

        let node_count = match meta_map.get("node_count") {
            Some(DataValue::Uint(v)) => {
                u32::try_from(*v).map_err(|_| MmdbError::InvalidMetadata)?
            }
            _ => return Err(MmdbError::InvalidMetadata),
        };
        let record_size = match meta_map.get("record_size") {
            Some(DataValue::Uint(v)) => {
                u16::try_from(*v).map_err(|_| MmdbError::InvalidMetadata)?
            }
            _ => return Err(MmdbError::InvalidMetadata),
        };
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(MmdbError::UnsupportedRecordSize);
        }
        let ip_version = match meta_map.get("ip_version") {
            Some(DataValue::Uint(v)) => {
                u16::try_from(*v).map_err(|_| MmdbError::InvalidMetadata)?
            }
            _ => 4,
        };
        if !matches!(ip_version, 4 | 6) {
            return Err(MmdbError::InvalidMetadata);
        }
        let database_type = match meta_map.get("database_type") {
            Some(DataValue::Utf8(s)) => s.clone(),
            _ => "MMDB".to_owned(),
        };
        let build_epoch = match meta_map.get("build_epoch") {
            Some(DataValue::Uint(v)) => *v,
            _ => 0,
        };

        let node_byte_size = usize::from(record_size) * 2 / 8;
        let search_tree_size = (node_count as usize)
            .checked_mul(node_byte_size)
            .ok_or(MmdbError::InvalidMetadata)?;
        let data_section_start = search_tree_size
            .checked_add(DATA_SECTION_SEPARATOR)
            .ok_or(MmdbError::InvalidMetadata)?;
        if data_section_start > meta_start || data_section_start > data.len() {
            return Err(MmdbError::CorruptData);
        }

        let mut reader = Self {
            data,
            metadata: MmdbMetadata {
                database_type,
                node_count,
                record_size,
                ip_version,
                build_epoch,
            },
            node_byte_size,
            search_tree_size,
            data_section_start,
            ipv4_start_node: 0,
        };
        if reader.metadata.ip_version == 6 {
            reader.ipv4_start_node = reader.find_ipv4_start_node();
        }
        Ok(reader)
    }

    pub fn metadata(&self) -> &MmdbMetadata {
        &self.metadata
    }

    /// Looks up country/tag ISO codes associated with `ip` (e.g. `"CN"`, `"US"`, `"GOOGLE"`).
    pub fn lookup_countries(&self, ip: IpAddr) -> Vec<String> {
        let Some(offset) = self.lookup_data_offset(ip) else {
            return Vec::new();
        };
        let Ok((val, _)) = decode_record(&self.data, self.data_section_start, offset) else {
            return Vec::new();
        };
        extract_country_codes(&val)
    }

    /// Looks up the primary country ISO code for `ip` (uppercased, e.g. `"CN"`).
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        self.lookup_countries(ip).into_iter().next()
    }

    /// Looks up the Autonomous System Number (ASN) for `ip` (e.g. `13335`).
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let offset = self.lookup_data_offset(ip)?;
        let (val, _) = decode_record(&self.data, self.data_section_start, offset).ok()?;
        extract_asn(&val)
    }

    /// Walks the MMDB search tree once and extracts CIDR strings for each country code in `wanted`.
    /// Formats CIDRs *only* after matching `wanted`, avoiding hundreds of thousands of wasted
    /// temporary `String` allocations during `GeoIP` extraction.
    pub fn extract_country_cidrs(&self, wanted: &HashSet<String>) -> HashMap<String, Vec<String>> {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        let mut decoded_cache: HashMap<usize, Vec<String>> = HashMap::new();

        self.walk_tree_raw(|ip, depth, offset| {
            let codes = decoded_cache.entry(offset).or_insert_with(|| {
                decode_record(&self.data, self.data_section_start, offset)
                    .map(|(v, _)| extract_country_codes(&v))
                    .unwrap_or_default()
            });
            let mut formatted: Option<String> = None;
            for code in codes.iter() {
                if wanted.is_empty() || wanted.contains(code) {
                    let cidr = formatted
                        .get_or_insert_with(|| format!("{ip}/{depth}"))
                        .clone();
                    out.entry(code.clone()).or_default().push(cidr);
                }
            }
        });
        out
    }

    /// Walks the MMDB search tree once and extracts CIDR strings for each ASN in `wanted`.
    pub fn extract_asn_cidrs(&self, wanted: &HashSet<u32>) -> HashMap<u32, Vec<String>> {
        let mut out: HashMap<u32, Vec<String>> = HashMap::new();
        let mut decoded_cache: HashMap<usize, Option<u32>> = HashMap::new();

        self.walk_tree_raw(|ip, depth, offset| {
            let asn = *decoded_cache.entry(offset).or_insert_with(|| {
                decode_record(&self.data, self.data_section_start, offset)
                    .ok()
                    .and_then(|(v, _)| extract_asn(&v))
            });
            if let Some(num) = asn
                && (wanted.is_empty() || wanted.contains(&num))
            {
                out.entry(num).or_default().push(format!("{ip}/{depth}"));
            }
        });
        out
    }

    /// Counts distinct country codes or ASNs present in the tree (zero-allocation summary for UI).
    pub fn inspect_summary(&self) -> (usize, usize) {
        let mut prefixes = 0usize;
        let mut unique_offsets = HashSet::new();
        self.walk_tree_raw(|_, _, offset| {
            prefixes += 1;
            unique_offsets.insert(offset);
        });
        (prefixes, unique_offsets.len())
    }

    fn find_ipv4_start_node(&self) -> u32 {
        let mut node = 0u32;
        for _ in 0..96 {
            if node >= self.metadata.node_count {
                break;
            }
            let Some(next) = self.read_record(node, false) else {
                return self.metadata.node_count;
            };
            node = next;
        }
        node
    }

    fn lookup_data_offset(&self, ip: IpAddr) -> Option<usize> {
        let mut node = match ip {
            IpAddr::V4(_) => self.ipv4_start_node,
            IpAddr::V6(_) => {
                if self.metadata.ip_version != 6 {
                    return None;
                }
                0
            }
        };
        let node_count = self.metadata.node_count;
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                for shift in (0..32).rev() {
                    if node >= node_count {
                        break;
                    }
                    let right = ((bits >> shift) & 1) != 0;
                    node = self.read_record(node, right)?;
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                for shift in (0..128).rev() {
                    if node >= node_count {
                        break;
                    }
                    let right = ((bits >> shift) & 1) != 0;
                    node = self.read_record(node, right)?;
                }
            }
        }
        self.record_to_data_offset(node)
    }

    fn read_record(&self, node: u32, right: bool) -> Option<u32> {
        let base = (node as usize).checked_mul(self.node_byte_size)?;
        let end = base.checked_add(self.node_byte_size)?;
        if end > self.search_tree_size {
            return None;
        }
        let b = &self.data[base..end];
        let val = match self.metadata.record_size {
            24 => {
                if right {
                    (u32::from(b[3]) << 16) | (u32::from(b[4]) << 8) | u32::from(b[5])
                } else {
                    (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2])
                }
            }
            28 => {
                if right {
                    (u32::from(b[3] & 0x0F) << 24)
                        | (u32::from(b[4]) << 16)
                        | (u32::from(b[5]) << 8)
                        | u32::from(b[6])
                } else {
                    (u32::from(b[3] & 0xF0) << 20)
                        | (u32::from(b[0]) << 16)
                        | (u32::from(b[1]) << 8)
                        | u32::from(b[2])
                }
            }
            32 => {
                if right {
                    u32::from_be_bytes([b[4], b[5], b[6], b[7]])
                } else {
                    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                }
            }
            _ => return None,
        };
        Some(val)
    }

    fn record_to_data_offset(&self, record: u32) -> Option<usize> {
        if record <= self.metadata.node_count {
            return None;
        }
        let rel = (record - self.metadata.node_count).checked_sub(DATA_SECTION_SEPARATOR as u32)?;
        let offset = self.data_section_start.checked_add(rel as usize)?;
        (offset < self.data.len()).then_some(offset)
    }

    /// Iterative DFS walk over all IPv4 (and native IPv6 when `ip_version == 6`) leaf records.
    ///
    /// A well-formed tree reaches every node once, so the walk stops after a few times
    /// `node_count` steps: a crafted file whose records point back into shared nodes cannot
    /// turn a small download into billions of CIDRs.
    fn walk_tree_raw(&self, mut visit: impl FnMut(IpAddr, u8, usize)) {
        let mut budget = (self.metadata.node_count as usize)
            .saturating_mul(4)
            .saturating_add(64);
        // 1. Walk IPv4 subtree cleanly (either root 0 for IPv4 DB or `ipv4_start_node` for IPv6 DB).
        if self.ipv4_start_node < self.metadata.node_count {
            let mut stack: Vec<(u32, u32, u8)> = vec![(self.ipv4_start_node, 0u32, 0u8)];
            while let Some((node, prefix_bits, depth)) = stack.pop() {
                if budget == 0 {
                    return;
                }
                budget -= 1;
                if depth > 32 {
                    continue;
                }
                if let Some(offset) = self.record_to_data_offset(node) {
                    visit(IpAddr::V4(Ipv4Addr::from(prefix_bits)), depth, offset);
                    continue;
                }
                if node >= self.metadata.node_count || depth == 32 {
                    continue;
                }
                let bit = 1u32 << (31 - depth);
                if let Some(right) = self.read_record(node, true)
                    && right != self.metadata.node_count
                {
                    stack.push((right, prefix_bits | bit, depth + 1));
                }
                if let Some(left) = self.read_record(node, false)
                    && left != self.metadata.node_count
                {
                    stack.push((left, prefix_bits, depth + 1));
                }
            }
        } else if let Some(offset) = self.record_to_data_offset(self.ipv4_start_node) {
            visit(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, offset);
        }

        // 2. Walk native IPv6 branches (skipping the `::/96` IPv4-embedded subtree already walked).
        if self.metadata.ip_version == 6 && self.metadata.node_count > 0 {
            let mut stack: Vec<(u32, u128, u8)> = vec![(0u32, 0u128, 0u8)];
            // IPv6 databases alias `::ffff:0:0/96`, `2002::/16` and others to the IPv4
            // subtree. It was emitted above as IPv4 CIDRs; walking it again would add each
            // IPv4 prefix several more times as IPv6 CIDRs.
            let alias = (self.ipv4_start_node != 0).then_some(self.ipv4_start_node);
            while let Some((node, prefix_bits, depth)) = stack.pop() {
                if budget == 0 {
                    return;
                }
                budget -= 1;
                if depth > 128 || (depth > 0 && Some(node) == alias) {
                    continue;
                }
                // Skip `::/96` (IPv4 subtree handled above with cleaner IPv4 CIDRs).
                if depth == 96 && prefix_bits == 0 {
                    continue;
                }
                if let Some(offset) = self.record_to_data_offset(node) {
                    // Only emit IPv6 CIDRs outside `::/96`.
                    if depth < 96 && prefix_bits == 0 {
                        continue;
                    }
                    visit(IpAddr::V6(Ipv6Addr::from(prefix_bits)), depth, offset);
                    continue;
                }
                if node >= self.metadata.node_count || depth == 128 {
                    continue;
                }
                let bit = 1u128 << (127 - depth);
                if let Some(right) = self.read_record(node, true)
                    && right != self.metadata.node_count
                {
                    stack.push((right, prefix_bits | bit, depth + 1));
                }
                if let Some(left) = self.read_record(node, false)
                    && left != self.metadata.node_count
                {
                    stack.push((left, prefix_bits, depth + 1));
                }
            }
        }
    }
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn extract_country_codes(val: &DataValue) -> Vec<String> {
    let mut out = Vec::new();
    match val {
        DataValue::Utf8(s) if !s.is_empty() => out.push(s.to_ascii_uppercase()),
        DataValue::Array(arr) => {
            for item in arr {
                if let DataValue::Utf8(s) = item
                    && !s.is_empty()
                {
                    let upper = s.to_ascii_uppercase();
                    if !out.contains(&upper) {
                        out.push(upper);
                    }
                }
            }
        }
        DataValue::Map(map) => {
            for key in ["country", "registered_country", "represented_country"] {
                if let Some(DataValue::Map(sub)) = map.get(key)
                    && let Some(DataValue::Utf8(iso)) = sub.get("iso_code")
                    && !iso.is_empty()
                {
                    let upper = iso.to_ascii_uppercase();
                    if !out.contains(&upper) {
                        out.push(upper);
                    }
                    break;
                }
            }
            if out.is_empty()
                && let Some(DataValue::Utf8(iso)) = map.get("iso_code")
                && !iso.is_empty()
            {
                out.push(iso.to_ascii_uppercase());
            }
        }
        _ => {}
    }
    out
}

fn extract_asn(val: &DataValue) -> Option<u32> {
    match val {
        DataValue::Uint(v) => u32::try_from(*v).ok(),
        DataValue::Map(map) => match map.get("autonomous_system_number") {
            Some(DataValue::Uint(v)) => u32::try_from(*v).ok(),
            _ => None,
        },
        _ => None,
    }
}

/// Decodes one record with a fresh [`MAX_DECODE_NODES`] budget.
fn decode_record(
    buf: &[u8],
    section_start: usize,
    offset: usize,
) -> Result<(DataValue, usize), MmdbError> {
    let mut budget = MAX_DECODE_NODES;
    decode_value(buf, section_start, offset, 0, &mut budget)
}

#[allow(clippy::too_many_lines)]
fn decode_value(
    buf: &[u8],
    section_start: usize,
    offset: usize,
    depth: usize,
    budget: &mut usize,
) -> Result<(DataValue, usize), MmdbError> {
    if depth > MAX_DECODE_DEPTH || offset >= buf.len() || *budget == 0 {
        return Err(MmdbError::CorruptData);
    }
    *budget -= 1;
    let ctrl = buf[offset];
    let mut pos = offset + 1;
    let mut type_num = ctrl >> 5;

    if type_num == 1 {
        // Pointer type: relative to `section_start`.
        let ptr_size = (ctrl >> 3) & 0x03;
        let vvv = usize::from(ctrl & 0x07);
        let rel = match ptr_size {
            0 => {
                let b0 = usize::from(*buf.get(pos).ok_or(MmdbError::CorruptData)?);
                pos += 1;
                (vvv << 8) | b0
            }
            1 => {
                if pos + 2 > buf.len() {
                    return Err(MmdbError::CorruptData);
                }
                let val = (vvv << 16) | (usize::from(buf[pos]) << 8) | usize::from(buf[pos + 1]);
                pos += 2;
                val + 2048
            }
            2 => {
                if pos + 3 > buf.len() {
                    return Err(MmdbError::CorruptData);
                }
                let val = (vvv << 24)
                    | (usize::from(buf[pos]) << 16)
                    | (usize::from(buf[pos + 1]) << 8)
                    | usize::from(buf[pos + 2]);
                pos += 3;
                val + 526_336
            }
            _ => {
                if pos + 4 > buf.len() {
                    return Err(MmdbError::CorruptData);
                }
                let val = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]])
                    as usize;
                pos += 4;
                val
            }
        };
        let target = section_start
            .checked_add(rel)
            .ok_or(MmdbError::CorruptData)?;
        let (val, _) = decode_value(buf, section_start, target, depth + 1, budget)?;
        return Ok((val, pos));
    }

    if type_num == 0 {
        let ext = *buf.get(pos).ok_or(MmdbError::CorruptData)?;
        pos += 1;
        type_num = ext.checked_add(7).ok_or(MmdbError::CorruptData)?;
    }

    let size_field = ctrl & 0x1F;
    let size = if type_num == 14 || size_field < 29 {
        usize::from(size_field)
    } else if size_field == 29 {
        let b0 = usize::from(*buf.get(pos).ok_or(MmdbError::CorruptData)?);
        pos += 1;
        29 + b0
    } else if size_field == 30 {
        if pos + 2 > buf.len() {
            return Err(MmdbError::CorruptData);
        }
        let v = (usize::from(buf[pos]) << 8) | usize::from(buf[pos + 1]);
        pos += 2;
        285 + v
    } else {
        if pos + 3 > buf.len() {
            return Err(MmdbError::CorruptData);
        }
        let v = (usize::from(buf[pos]) << 16)
            | (usize::from(buf[pos + 1]) << 8)
            | usize::from(buf[pos + 2]);
        pos += 3;
        65_821 + v
    };

    match type_num {
        2 => {
            let end = pos.checked_add(size).ok_or(MmdbError::CorruptData)?;
            if end > buf.len() {
                return Err(MmdbError::CorruptData);
            }
            let s = std::str::from_utf8(&buf[pos..end])
                .map_err(|_| MmdbError::CorruptData)?
                .to_owned();
            Ok((DataValue::Utf8(s), end))
        }
        5 | 6 | 9 => {
            if size > 8 {
                return Err(MmdbError::CorruptData);
            }
            let end = pos.checked_add(size).ok_or(MmdbError::CorruptData)?;
            if end > buf.len() {
                return Err(MmdbError::CorruptData);
            }
            let mut val = 0u64;
            for &b in &buf[pos..end] {
                val = (val << 8) | u64::from(b);
            }
            Ok((DataValue::Uint(val), end))
        }
        8 => {
            if size > 4 {
                return Err(MmdbError::CorruptData);
            }
            let end = pos.checked_add(size).ok_or(MmdbError::CorruptData)?;
            if end > buf.len() {
                return Err(MmdbError::CorruptData);
            }
            Ok((DataValue::Other, end))
        }
        14 => Ok((DataValue::Other, pos)),
        7 => {
            let mut map = HashMap::with_capacity(size.min(32));
            for _ in 0..size {
                let (k_val, next_pos) = decode_value(buf, section_start, pos, depth + 1, budget)?;
                let DataValue::Utf8(key) = k_val else {
                    return Err(MmdbError::CorruptData);
                };
                let (v_val, after_val) =
                    decode_value(buf, section_start, next_pos, depth + 1, budget)?;
                map.insert(key, v_val);
                pos = after_val;
            }
            Ok((DataValue::Map(map), pos))
        }
        11 => {
            let mut arr = Vec::with_capacity(size.min(32));
            for _ in 0..size {
                let (item, next_pos) = decode_value(buf, section_start, pos, depth + 1, budget)?;
                arr.push(item);
                pos = next_pos;
            }
            Ok((DataValue::Array(arr), pos))
        }
        3 | 4 | 10 | 12 | 13 | 15 => {
            let end = pos.checked_add(size).ok_or(MmdbError::CorruptData)?;
            if end > buf.len() {
                return Err(MmdbError::CorruptData);
            }
            Ok((DataValue::Other, end))
        }
        _ => Err(MmdbError::CorruptData),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_utf8(s: &str, out: &mut Vec<u8>) {
        let b = s.as_bytes();
        assert!(b.len() < 29);
        out.push((2 << 5) | (b.len() as u8));
        out.extend_from_slice(b);
    }

    fn encode_uint32(val: u32, out: &mut Vec<u8>) {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&x| x != 0).unwrap_or(4);
        let slice = &bytes[first_nz..];
        out.push((6 << 5) | (slice.len() as u8));
        out.extend_from_slice(slice);
    }

    fn encode_uint16(val: u16, out: &mut Vec<u8>) {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&x| x != 0).unwrap_or(2);
        let slice = &bytes[first_nz..];
        out.push((5 << 5) | (slice.len() as u8));
        out.extend_from_slice(slice);
    }

    fn encode_map_header(len: u8, out: &mut Vec<u8>) {
        assert!(len < 29);
        out.push((7 << 5) | len);
    }

    /// Builds a minimal valid 24-bit IPv4 MMDB where:
    /// - `0.0.0.0/1` (left of root) -> `MetaCubeX` bare `"CN"` string
    /// - `128.0.0.0/1` (right of root) -> `MaxMind` `{country: {iso_code: "US"}, autonomous_system_number: 13335}`
    fn build_synthetic_mmdb() -> Vec<u8> {
        let mut data_section = Vec::new();
        let cn_offset = data_section.len();
        encode_utf8("CN", &mut data_section);

        let us_offset = data_section.len();
        encode_map_header(2, &mut data_section);
        encode_utf8("country", &mut data_section);
        encode_map_header(1, &mut data_section);
        encode_utf8("iso_code", &mut data_section);
        encode_utf8("US", &mut data_section);
        encode_utf8("autonomous_system_number", &mut data_section);
        encode_uint32(13_335, &mut data_section);

        // 1 node (root = 0), record_size = 24 bits -> 6 bytes search tree
        let node_count: u32 = 1;
        let left_rec = node_count + 16 + cn_offset as u32;
        let right_rec = node_count + 16 + us_offset as u32;

        let mut buf = Vec::new();
        buf.extend_from_slice(&left_rec.to_be_bytes()[1..4]);
        buf.extend_from_slice(&right_rec.to_be_bytes()[1..4]);
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&data_section);
        buf.extend_from_slice(METADATA_MARKER);

        encode_map_header(4, &mut buf);
        encode_utf8("node_count", &mut buf);
        encode_uint32(node_count, &mut buf);
        encode_utf8("record_size", &mut buf);
        encode_uint16(24, &mut buf);
        encode_utf8("ip_version", &mut buf);
        encode_uint16(4, &mut buf);
        encode_utf8("database_type", &mut buf);
        encode_utf8("Lave-Test-Geo", &mut buf);
        buf
    }

    #[test]
    fn reads_country_asn_and_extracts_cidrs_from_mmdb() {
        let raw = build_synthetic_mmdb();
        let reader = MmdbReader::from_bytes(raw).expect("valid mmdb");
        assert_eq!(reader.metadata().database_type, "Lave-Test-Geo");
        assert_eq!(
            reader.lookup_country(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))),
            Some("CN".to_owned())
        );
        assert_eq!(
            reader.lookup_country(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            Some("US".to_owned())
        );
        assert_eq!(
            reader.lookup_asn(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            Some(13_335)
        );

        let wanted_countries = HashSet::from(["CN".to_owned(), "US".to_owned()]);
        let cidrs = reader.extract_country_cidrs(&wanted_countries);
        assert_eq!(cidrs.get("CN"), Some(&vec!["0.0.0.0/1".to_owned()]));
        assert_eq!(cidrs.get("US"), Some(&vec!["128.0.0.0/1".to_owned()]));

        let wanted_asns = HashSet::from([13_335u32]);
        let asn_cidrs = reader.extract_asn_cidrs(&wanted_asns);
        assert_eq!(
            asn_cidrs.get(&13_335),
            Some(&vec!["128.0.0.0/1".to_owned()])
        );
    }

    #[test]
    fn pointer_fan_out_cannot_multiply_decoding_work() {
        // Six arrays, each holding 28 pointers to the next: 28^6 values if decoded naively,
        // while the depth (12) stays inside MAX_DECODE_DEPTH.
        let mut data = Vec::new();
        let mut target = data.len();
        encode_utf8("CN", &mut data);
        for _ in 0..6 {
            let at = data.len();
            data.push(28); // extended type, size 28
            data.push(11 - 7); // array
            for _ in 0..28 {
                // Pointer, size 0: 0b001_00_vvv followed by one byte.
                data.push((1 << 5) | ((target >> 8) as u8 & 0x07));
                data.push(target as u8);
            }
            target = at;
        }
        let mut budget = MAX_DECODE_NODES;
        assert!(decode_value(&data, 0, target, 0, &mut budget).is_err());

        // One level of the same structure decodes normally.
        let mut ok = Vec::new();
        encode_utf8("CN", &mut ok);
        ok.extend_from_slice(&[2, 11 - 7, 1 << 5, 0, 1 << 5, 0]);
        let (val, _) = decode_record(&ok, 0, 3).unwrap();
        assert!(matches!(val, DataValue::Array(ref items) if items.len() == 2));
    }
}
