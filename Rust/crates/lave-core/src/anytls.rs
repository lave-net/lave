//! Original `AnyTLS` wire-frame codec (authentication digest + multiplexed frame framing).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::KernelError;
use crate::domain::Domain;
use crate::socks::{Address, SocksTarget};

/// Default client handshake padding length floor (kept for public compatibility).
pub const DEFAULT_HANDSHAKE_PADDING_LEN: u16 = 30;
/// Default `AnyTLS` v2 8-packet padding scheme aligned byte-for-byte with `anytls-go` / `mihomo`
/// (137 bytes, MD5 `75cff2ad89aadf5e257059ee571ebe11`).
pub const DEFAULT_PADDING_SCHEME_RAW: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
/// Precomputed lowercase hex MD5 of [`DEFAULT_PADDING_SCHEME_RAW`].
pub const DEFAULT_PADDING_SCHEME_MD5: &str = "75cff2ad89aadf5e257059ee571ebe11";
/// Privacy-preserving `AnyTLS` v2 client settings payload (`v=2` + `padding-md5`, omitting
/// software/version strings matching `mihomo` v1.19.30+ to prevent client fingerprinting).
pub const CLIENT_SETTINGS_PAYLOAD: &[u8] = b"v=2\npadding-md5=75cff2ad89aadf5e257059ee571ebe11";
/// Virtual service domain used to negotiate sing-box / `AnyTLS` `UoT` v2 over a TCP stream.
pub const UOT_V2_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";
/// Maximum single `AnyTLS` frame payload length (`u16::MAX`).
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;
/// Exact TLS-record-aligned uplink `PSH` payload size: `32761 + 7 = 32768 = 2 × 16 KiB` records.
pub const ALIGNED_UPLINK_CHUNK: usize = 32_768 - FrameHeader::WIRE_LEN;
/// Maximum number of rule items supported in a single padding packet line.
pub const MAX_PADDING_RULE_ITEMS: usize = 16;

/// Fast non-cryptographic splitmix64 seed for padding length randomization.
#[must_use]
pub fn next_padding_seed() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let seq = COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    splitmix64(nanos ^ seq)
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Generates a lightweight non-deterministic handshake padding length in `16..=96` bytes so
/// early `AnyTLS` TLS records never share an identical constant length fingerprint.
pub fn random_handshake_padding_len() -> u16 {
    16 + (next_padding_seed() % 81) as u16
}

/// Pure-Rust RFC 1321 MD5 digest (used exclusively for `AnyTLS` `padding-md5` negotiation).
#[must_use]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in block.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*w);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Computes lowercase 32-char hex MD5 of `input`.
#[must_use]
pub fn md5_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = md5_digest(input);
    let mut out = String::with_capacity(32);
    for b in digest {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Parsed `AnyTLS` `ServerSettings` (command 10) key-value metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSettings {
    /// Negotiated protocol version (`1` by default, `2` when `v=2` is advertised).
    pub version: u8,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self { version: 1 }
    }
}

impl ServerSettings {
    /// Parses newline-delimited `key=value` lines from a `ServerSettings` frame payload.
    /// Unknown keys or non-UTF8 noise are ignored safely.
    #[must_use]
    pub fn parse(payload: &[u8]) -> Self {
        let mut settings = Self::default();
        let Ok(text) = std::str::from_utf8(payload) else {
            return settings;
        };
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == "v"
                && let Ok(ver) = v.trim().parse::<u8>()
                && ver > 0
            {
                settings.version = ver;
            }
        }
        settings
    }

    /// Whether the remote `AnyTLS` server supports v2 heartbeat (`HeartRequest`/`HeartResponse`).
    #[must_use]
    pub const fn supports_heartbeat(self) -> bool {
        self.version >= 2
    }
}

/// Single directive inside an `AnyTLS` padding packet line (`<min>-<max>` or `c` check-mark).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingRuleItem {
    Range { min: u16, max: u16 },
    CheckMark,
}

/// Stack-allocated sampled write plan for one padded `AnyTLS` packet (`-1` = check-mark).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingWritePlan {
    pub items: [i32; MAX_PADDING_RULE_ITEMS],
    pub len: usize,
}

impl PaddingWritePlan {
    /// Sentinel value representing a `c` (check-mark) stop point when remaining data is empty.
    pub const CHECK_MARK: i32 = -1;

    #[must_use]
    pub fn as_slice(&self) -> &[i32] {
        &self.items[..self.len]
    }
}

/// Compiled `AnyTLS` v2 padding scheme (aligned with `anytls-go` / `mihomo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingScheme {
    raw: String,
    settings: String,
    stop: u32,
    rules: Vec<Vec<PaddingRuleItem>>,
}

impl PaddingScheme {
    const SETTINGS_PREFIX: &'static str = "v=2\npadding-md5=";

    /// Returns the built-in 8-packet `AnyTLS` default padding scheme (`stop=8`).
    #[must_use]
    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME_RAW).expect("built-in default padding scheme is valid")
    }

    /// Parses an `AnyTLS` padding scheme string (`stop=N` + `<pkt>=<min>-<max>|c,...`).
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        let mut stop: Option<u32> = None;
        let mut parsed_lines: Vec<(usize, Vec<PaddingRuleItem>)> = Vec::new();
        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(KernelError::InvalidConfig);
            };
            let key = k.trim();
            let val = v.trim();
            if key == "stop" {
                let s = val.parse::<u32>().map_err(|_| KernelError::InvalidConfig)?;
                if s > 64 {
                    return Err(KernelError::InvalidConfig);
                }
                stop = Some(s);
                continue;
            }
            let Ok(idx) = key.parse::<usize>() else {
                // Ignore unknown metadata keys for forward compatibility.
                continue;
            };
            if idx >= 64 {
                continue;
            }
            let mut items = Vec::new();
            for token in val.split(',') {
                let tok = token.trim();
                if tok.is_empty() {
                    continue;
                }
                if tok == "c" {
                    items.push(PaddingRuleItem::CheckMark);
                } else if let Some((lo_s, hi_s)) = tok.split_once('-') {
                    let lo = lo_s
                        .trim()
                        .parse::<u16>()
                        .map_err(|_| KernelError::InvalidConfig)?;
                    let hi = hi_s
                        .trim()
                        .parse::<u16>()
                        .map_err(|_| KernelError::InvalidConfig)?;
                    if lo > hi || hi > 16_384 {
                        return Err(KernelError::InvalidConfig);
                    }
                    items.push(PaddingRuleItem::Range { min: lo, max: hi });
                } else {
                    return Err(KernelError::InvalidConfig);
                }
                if items.len() >= MAX_PADDING_RULE_ITEMS {
                    break;
                }
            }
            parsed_lines.push((idx, items));
        }
        let stop = stop.ok_or(KernelError::InvalidConfig)?;
        let mut rules = vec![Vec::new(); stop as usize];
        for (idx, items) in parsed_lines {
            if idx < rules.len() {
                rules[idx] = items;
            }
        }
        Ok(Self {
            settings: format!("{}{}", Self::SETTINGS_PREFIX, md5_hex(raw.as_bytes())),
            raw: raw.to_owned(),
            stop,
            rules,
        })
    }

    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[must_use]
    pub fn md5_hex(&self) -> &str {
        &self.settings[Self::SETTINGS_PREFIX.len()..]
    }

    #[must_use]
    pub const fn stop(&self) -> u32 {
        self.stop
    }

    /// Builds the `AnyTLS` v2 `Settings` frame payload (`v=2\npadding-md5=<hex>`).
    #[must_use]
    pub fn client_settings_payload(&self) -> String {
        self.settings.clone()
    }

    /// Samples packet 0's authentication header padding length (falls back to `30` if unset).
    #[must_use]
    pub fn sample_auth_padding_len(&self, seed: u64) -> u16 {
        let Some(pkt0) = self.rules.first() else {
            return DEFAULT_HANDSHAKE_PADDING_LEN;
        };
        for &item in pkt0 {
            if let PaddingRuleItem::Range { min, max } = item {
                return sample_range(min, max, seed);
            }
        }
        DEFAULT_HANDSHAKE_PADDING_LEN
    }

    /// Samples the target record sizes / check-marks for packet index `pkt` into a stack plan.
    #[must_use]
    pub fn sample_packet_plan(&self, pkt: u32, mut seed: u64) -> Option<PaddingWritePlan> {
        let rule = self.rules.get(pkt as usize)?;
        if rule.is_empty() {
            return None;
        }
        let mut plan = PaddingWritePlan {
            items: [0; MAX_PADDING_RULE_ITEMS],
            len: 0,
        };
        for &item in rule.iter().take(MAX_PADDING_RULE_ITEMS) {
            plan.items[plan.len] = match item {
                PaddingRuleItem::CheckMark => PaddingWritePlan::CHECK_MARK,
                PaddingRuleItem::Range { min, max } => {
                    seed = splitmix64(seed);
                    i32::from(sample_range(min, max, seed))
                }
            };
            plan.len += 1;
        }
        Some(plan)
    }
}

#[inline]
const fn sample_range(min: u16, max: u16, seed: u64) -> u16 {
    if min >= max {
        return min;
    }
    let span = (max - min) as u64 + 1;
    min + (seed % span) as u16
}

/// Per-session padding packet counter tracking packets `1..stop` (packet `0` is auth padding).
#[derive(Debug, Clone, Copy)]
pub struct PaddingSessionState {
    next_pkt: u32,
    stop: u32,
    rng: u64,
}

impl PaddingSessionState {
    /// Creates a new state positioned at packet `1` (immediately after packet `0` auth).
    #[must_use]
    pub fn new(scheme: &PaddingScheme) -> Self {
        Self::with_seed(scheme, next_padding_seed())
    }

    /// Deterministic constructor for unit/fuzz tests.
    #[must_use]
    pub const fn with_seed(scheme: &PaddingScheme, seed: u64) -> Self {
        Self {
            next_pkt: 1,
            stop: scheme.stop(),
            rng: seed,
        }
    }

    /// Disabled padding state (e.g. already past `stop`).
    #[must_use]
    pub const fn completed() -> Self {
        Self {
            next_pkt: 0,
            stop: 0,
            rng: 0,
        }
    }

    /// Whether the next uplink write still falls within `1..stop`.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.next_pkt < self.stop
    }

    /// Synchronizes `stop` after a dynamic `UpdatePaddingScheme` frame.
    pub const fn update_stop(&mut self, stop: u32) {
        self.stop = stop;
    }

    /// Consumes the next packet index and samples its write plan (if any).
    pub fn next_plan(&mut self, scheme: &PaddingScheme) -> Option<PaddingWritePlan> {
        if self.next_pkt >= self.stop {
            return None;
        }
        let pkt = self.next_pkt;
        self.next_pkt = self.next_pkt.saturating_add(1);
        self.rng = splitmix64(self.rng);
        scheme.sample_packet_plan(pkt, self.rng)
    }
}

/// `AnyTLS` frame command identifiers. Unknown command bytes are preserved via [`Self::Unknown`]
/// and ignored cleanly without aborting the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameCommand {
    Waste,
    Syn,
    Psh,
    Fin,
    Settings,
    Alert,
    UpdatePaddingScheme,
    SynAck,
    HeartRequest,
    HeartResponse,
    ServerSettings,
    Unknown(u8),
}

impl FrameCommand {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Waste => 0,
            Self::Syn => 1,
            Self::Psh => 2,
            Self::Fin => 3,
            Self::Settings => 4,
            Self::Alert => 5,
            Self::UpdatePaddingScheme => 6,
            Self::SynAck => 7,
            Self::HeartRequest => 8,
            Self::HeartResponse => 9,
            Self::ServerSettings => 10,
            Self::Unknown(b) => b,
        }
    }

    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0 => Self::Waste,
            1 => Self::Syn,
            2 => Self::Psh,
            3 => Self::Fin,
            4 => Self::Settings,
            5 => Self::Alert,
            6 => Self::UpdatePaddingScheme,
            7 => Self::SynAck,
            8 => Self::HeartRequest,
            9 => Self::HeartResponse,
            10 => Self::ServerSettings,
            other => Self::Unknown(other),
        }
    }
}

/// Fixed 7-byte `AnyTLS` frame header: `[cmd(1), stream_id(4 BE), length(2 BE)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub command: FrameCommand,
    pub stream_id: u32,
    pub length: u16,
}

impl FrameHeader {
    pub const WIRE_LEN: usize = 7;

    #[must_use]
    pub const fn encode(self) -> [u8; Self::WIRE_LEN] {
        let id = self.stream_id.to_be_bytes();
        let len = self.length.to_be_bytes();
        [
            self.command.to_byte(),
            id[0],
            id[1],
            id[2],
            id[3],
            len[0],
            len[1],
        ]
    }

    /// Infallible wire decoder: preserves unrecognized command IDs as [`FrameCommand::Unknown`].
    #[must_use]
    pub const fn decode_infallible(raw: [u8; Self::WIRE_LEN]) -> Self {
        Self {
            command: FrameCommand::from_byte(raw[0]),
            stream_id: u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]),
            length: u16::from_be_bytes([raw[5], raw[6]]),
        }
    }

    pub fn decode(raw: [u8; Self::WIRE_LEN]) -> Result<Self, KernelError> {
        Ok(Self::decode_infallible(raw))
    }
}

/// Computes the 32-byte SHA-256 authentication token from an `AnyTLS` password.
pub fn password_hash(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Appends an `AnyTLS` authentication header (`sha256(password) + padding_len(2 BE) + padding`).
pub fn encode_auth_prefix(password: &str, padding_len: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&password_hash(password));
    out.extend_from_slice(&padding_len.to_be_bytes());
    if padding_len > 0 {
        out.resize(out.len() + usize::from(padding_len), 0);
    }
}

/// Appends a framed `SYN` + destination `PSH` sequence opening a stream to `target`.
pub fn encode_open_stream(stream_id: u32, target: &SocksTarget, out: &mut Vec<u8>) {
    out.extend_from_slice(
        &FrameHeader {
            command: FrameCommand::Syn,
            stream_id,
            length: 0,
        }
        .encode(),
    );

    out.extend_from_slice(
        &FrameHeader {
            command: FrameCommand::Psh,
            stream_id,
            length: target.wire_len() as u16,
        }
        .encode(),
    );
    target.encode_wire(out);
}

/// Parses a hex SHA-256 leaf certificate fingerprint into 32 raw bytes. Accepts the plain
/// 64-digit form and the colon-separated `AB:CD:…` form (Mihomo strips the colons too).
pub fn parse_cert_fingerprint_hex(hex: &str) -> Result<[u8; 32], KernelError> {
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    if bytes.len() == 64 {
        for (idx, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = decode_hex_nibble(hi_b)?;
            let lo = decode_hex_nibble(lo_b)?;
            out[idx] = (hi << 4) | lo;
        }
        return Ok(out);
    }
    // `AB:CD:…:EF` — exactly 32 two-digit groups separated by single colons.
    if bytes.len() != 95 {
        return Err(KernelError::InvalidConfig);
    }
    for (idx, group) in hex.split(':').enumerate() {
        let &[hi_b, lo_b] = group.as_bytes() else {
            return Err(KernelError::InvalidConfig);
        };
        if idx >= 32 {
            return Err(KernelError::InvalidConfig);
        }
        out[idx] = (decode_hex_nibble(hi_b)? << 4) | decode_hex_nibble(lo_b)?;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, KernelError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KernelError::InvalidConfig),
    }
}

/// Appends an arbitrary `AnyTLS` frame (`header(7) + payload`).
/// Splits payloads larger than `u16::MAX` into consecutive frames when `command == Psh`.
pub fn encode_frame(command: FrameCommand, stream_id: u32, payload: &[u8], out: &mut Vec<u8>) {
    if payload.is_empty() {
        out.extend_from_slice(
            &FrameHeader {
                command,
                stream_id,
                length: 0,
            }
            .encode(),
        );
        return;
    }
    for chunk in payload.chunks(MAX_FRAME_PAYLOAD) {
        out.extend_from_slice(
            &FrameHeader {
                command,
                stream_id,
                length: chunk.len() as u16,
            }
            .encode(),
        );
        out.extend_from_slice(chunk);
    }
}

/// Additional space for auth, settings, SYN, destination and all early PSH frames.
fn opening_len(pad: u16, target: &SocksTarget, early_len: usize) -> usize {
    34 + usize::from(pad)
        + CLIENT_SETTINGS_PAYLOAD.len()
        + (3 + early_len.div_ceil(MAX_FRAME_PAYLOAD)) * FrameHeader::WIRE_LEN
        + target.wire_len()
        + early_len
}

/// Appends the complete `AnyTLS` v2 opening sequence using an explicit [`PaddingScheme`]:
/// `auth + padding(pkt 0) + Settings(0, "v=2\npadding-md5=<hex>") + Syn(stream_id) + Psh(target) [+ Psh(early_data)]`.
pub fn encode_session_open_with_scheme(
    password: &str,
    stream_id: u32,
    target: &SocksTarget,
    early_data: &[u8],
    scheme: &PaddingScheme,
    out: &mut Vec<u8>,
) {
    let pad0 = scheme.sample_auth_padding_len(next_padding_seed());
    out.reserve(opening_len(pad0, target, early_data.len()));
    encode_auth_prefix(password, pad0, out);
    encode_frame(FrameCommand::Settings, 0, scheme.settings.as_bytes(), out);
    encode_open_stream(stream_id, target, out);
    if !early_data.is_empty() {
        encode_frame(FrameCommand::Psh, stream_id, early_data, out);
    }
}

/// Appends the `AnyTLS` v2 pre-warm authentication sequence (`auth + padding(pkt 0) + Settings`)
/// without opening a target stream.
pub fn encode_prewarm_with_scheme(password: &str, scheme: &PaddingScheme, out: &mut Vec<u8>) {
    let pad0 = scheme.sample_auth_padding_len(next_padding_seed());
    encode_auth_prefix(password, pad0, out);
    encode_frame(FrameCommand::Settings, 0, scheme.settings.as_bytes(), out);
}

/// Appends the complete `AnyTLS` v2 opening sequence using the default 8-packet padding scheme:
/// `auth + padding(30) + Settings(0, "v=2\npadding-md5=<default>") + Syn(stream_id) + Psh(target)`.
pub fn encode_session_open(
    password: &str,
    stream_id: u32,
    target: &SocksTarget,
    early_data: &[u8],
    out: &mut Vec<u8>,
) {
    out.reserve(opening_len(
        DEFAULT_HANDSHAKE_PADDING_LEN,
        target,
        early_data.len(),
    ));
    encode_auth_prefix(password, DEFAULT_HANDSHAKE_PADDING_LEN, out);
    encode_frame(FrameCommand::Settings, 0, CLIENT_SETTINGS_PAYLOAD, out);
    encode_open_stream(stream_id, target, out);
    if !early_data.is_empty() {
        encode_frame(FrameCommand::Psh, stream_id, early_data, out);
    }
}

/// Constructs the magic `UoT` v2 `SocksTarget` (`sp.v2.udp-over-tcp.arpa:0`).
pub fn uot_v2_service_target() -> SocksTarget {
    SocksTarget {
        address: Address::Domain(Domain::parse(UOT_V2_DOMAIN).expect("valid UoT v2 domain")),
        port: 0,
    }
}

/// Encodes the `UoT` v2 connect setup frame (`isConnect = 0` + SOCKS5 address + port).
pub fn encode_uot_v2_setup(target: &SocksTarget, out: &mut Vec<u8>) {
    out.push(0); // isConnect = 0 (multi-destination / standard UoT v2 header)
    target.encode_wire(out);
}

/// Encodes a single `UoT` v2 datagram record (`uot_atyp + addr + port(2 BE) + len(2 BE) + payload`).
/// Address type mapping matches sing-box / Lave Apple `UDPRelay.swift`:
/// IPv4 -> 0, IPv6 -> 1, Domain -> 2.
pub fn encode_uot_v2_datagram(
    target: &SocksTarget,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), KernelError> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(KernelError::InvalidRequest);
    }
    match &target.address {
        Address::Ipv4(ip) => {
            out.push(0);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ipv6(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            out.push(2);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Decoded `UoT` v2 datagram record slice and total bytes consumed from the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedUotDatagram<'a> {
    pub target: SocksTarget,
    pub payload: &'a [u8],
    pub consumed: usize,
}

/// Decodes one `UoT` v2 datagram from the front of `buf`.
/// Returns `Ok(Some(...))`, `Ok(None)` if incomplete, or `Err` if malformed.
pub fn decode_uot_v2_datagram(buf: &[u8]) -> Result<Option<DecodedUotDatagram<'_>>, KernelError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let atyp = buf[0];
    let (address, port_offset) = match atyp {
        0 => {
            if buf.len() < 1 + 4 + 2 + 2 {
                return Ok(None);
            }
            let octets: [u8; 4] = buf[1..5].try_into().unwrap();
            (Address::Ipv4(Ipv4Addr::from(octets)), 5)
        }
        1 => {
            if buf.len() < 1 + 16 + 2 + 2 {
                return Ok(None);
            }
            let octets: [u8; 16] = buf[1..17].try_into().unwrap();
            (Address::Ipv6(Ipv6Addr::from(octets)), 17)
        }
        2 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let name_len = usize::from(buf[1]);
            if name_len == 0 {
                return Err(KernelError::InvalidRequest);
            }
            if buf.len() < 2 + name_len + 2 + 2 {
                return Ok(None);
            }
            let raw =
                std::str::from_utf8(&buf[2..2 + name_len]).map_err(|_| KernelError::InvalidHost)?;
            let domain = Domain::parse(raw)?;
            (Address::Domain(domain), 2 + name_len)
        }
        _ => return Err(KernelError::UnsupportedAddress),
    };
    let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
    if port == 0 {
        return Err(KernelError::InvalidPort);
    }
    let payload_len = usize::from(u16::from_be_bytes([
        buf[port_offset + 2],
        buf[port_offset + 3],
    ]));
    let payload_start = port_offset + 4;
    let payload_end = payload_start + payload_len;
    if buf.len() < payload_end {
        return Ok(None);
    }
    Ok(Some(DecodedUotDatagram {
        target: SocksTarget { address, port },
        payload: &buf[payload_start..payload_end],
        consumed: payload_end,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_matches_independently_framed_targets_and_split_payloads() {
        let long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(61));
        let custom = PaddingScheme::parse("stop=1\n0=37-37").unwrap();
        let payload = vec![5; MAX_FRAME_PAYLOAD + 1];
        for host in ["192.0.2.1", "2001:db8::1", "a.b", &long] {
            let target = SocksTarget::from_host_port(host, 443).unwrap();
            let mut addr = Vec::new();
            target.encode_wire(&mut addr);
            assert_eq!(target.wire_len(), addr.len());
            for early in [&[][..], &payload[..3], &payload[..]] {
                for (pad, scheme) in [(30, None), (37, Some(&custom))] {
                    let mut expected = vec![0xff];
                    encode_auth_prefix("test", pad, &mut expected);
                    let md5 = scheme.map_or(DEFAULT_PADDING_SCHEME_MD5, PaddingScheme::md5_hex);
                    let settings = format!("v=2\npadding-md5={md5}");
                    encode_frame(
                        FrameCommand::Settings,
                        0,
                        settings.as_bytes(),
                        &mut expected,
                    );
                    encode_frame(FrameCommand::Syn, 7, &[], &mut expected);
                    encode_frame(FrameCommand::Psh, 7, &addr, &mut expected);
                    if !early.is_empty() {
                        encode_frame(FrameCommand::Psh, 7, early, &mut expected);
                    }
                    let mut actual = vec![0xff];
                    if let Some(scheme) = scheme {
                        encode_session_open_with_scheme(
                            "test",
                            7,
                            &target,
                            early,
                            scheme,
                            &mut actual,
                        );
                    } else {
                        encode_session_open("test", 7, &target, early, &mut actual);
                    }
                    assert_eq!(actual.len() - 1, opening_len(pad, &target, early.len()));
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn frame_header_and_open_stream_roundtrip() {
        let header = FrameHeader {
            command: FrameCommand::Psh,
            stream_id: 42,
            length: 1024,
        };
        let decoded = FrameHeader::decode(header.encode()).unwrap();
        assert_eq!(decoded, header);

        let target = SocksTarget::parse(3, b"example.com", [1, 187]).unwrap();
        let mut wire = Vec::new();
        encode_open_stream(7, &target, &mut wire);

        let syn = FrameHeader::decode(wire[..7].try_into().unwrap()).unwrap();
        assert_eq!(syn.command, FrameCommand::Syn);
        assert_eq!(syn.stream_id, 7);
        assert_eq!(syn.length, 0);

        let psh = FrameHeader::decode(wire[7..14].try_into().unwrap()).unwrap();
        assert_eq!(psh.command, FrameCommand::Psh);
        assert_eq!(psh.stream_id, 7);
        assert_eq!(usize::from(psh.length), wire.len() - 14);
    }

    #[test]
    fn md5_rfc1321_vectors_and_default_padding_scheme_match_mihomo() {
        // Official RFC 1321 Section A.5 test suite
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        assert_eq!(
            md5_hex(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );

        assert_eq!(DEFAULT_PADDING_SCHEME_RAW.len(), 137);
        assert_eq!(
            md5_hex(DEFAULT_PADDING_SCHEME_RAW.as_bytes()),
            DEFAULT_PADDING_SCHEME_MD5
        );

        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.stop(), 8);
        assert_eq!(scheme.md5_hex(), DEFAULT_PADDING_SCHEME_MD5);
        assert_eq!(
            scheme.client_settings_payload().as_bytes(),
            CLIENT_SETTINGS_PAYLOAD
        );
        assert_eq!(scheme.sample_auth_padding_len(42), 30);

        let mut st = PaddingSessionState::with_seed(&scheme, 12345);
        for pkt in 1..8u32 {
            assert!(st.is_active(), "pkt {pkt} should be active");
            let plan = st.next_plan(&scheme).expect("plan for default pkt");
            assert!(plan.len > 0);
            if pkt == 2 {
                // 2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000 -> 9 entries with 4 check-marks
                assert_eq!(plan.len, 9);
                assert_eq!(plan.items[1], PaddingWritePlan::CHECK_MARK);
                assert_eq!(plan.items[3], PaddingWritePlan::CHECK_MARK);
                assert!((400..=500).contains(&plan.items[0]));
            }
            if pkt == 3 {
                assert_eq!(plan.len, 2);
                assert_eq!(plan.items[0], 9);
                assert!((500..=1000).contains(&plan.items[1]));
            }
        }
        assert!(!st.is_active());
        assert!(st.next_plan(&scheme).is_none());
    }

    #[test]
    fn padding_scheme_rejects_malformed_and_parses_custom() {
        assert!(PaddingScheme::parse("0=10-20").is_err()); // missing stop
        assert!(PaddingScheme::parse("stop=999\n0=10-20").is_err()); // stop > 64
        assert!(PaddingScheme::parse("stop=2\n0=50-10").is_err()); // min > max
        assert!(PaddingScheme::parse("stop=2\n0=notarange").is_err());

        let custom = PaddingScheme::parse("stop=3\n0=16-32\n1=64-128,c,200-300\n2=50-50").unwrap();
        assert_eq!(custom.stop(), 3);
        let pad0 = custom.sample_auth_padding_len(99);
        assert!((16..=32).contains(&pad0));
        let p1 = custom.sample_packet_plan(1, 7).unwrap();
        assert_eq!(p1.len, 3);
        assert!((64..=128).contains(&p1.items[0]));
        assert_eq!(p1.items[1], PaddingWritePlan::CHECK_MARK);
        assert!((200..=300).contains(&p1.items[2]));
    }

    #[test]
    fn server_settings_and_unknown_commands_fuzz_roundtrip() {
        assert_eq!(ServerSettings::parse(b"v=2").version, 2);
        assert!(ServerSettings::parse(b"v=2\nextra=foo\n").supports_heartbeat());
        assert!(!ServerSettings::parse(b"").supports_heartbeat());
        assert_eq!(ServerSettings::parse(b"v=1").version, 1);
        assert_eq!(ServerSettings::parse(b"\xff\xfe").version, 1);

        // Exhaustive all-256 command bytes + fuzz stream_id/length roundtrip (unknown never errors)
        let mut rng = 0x1234_5678_9abc_def0u64;
        for cmd_byte in 0u8..=255 {
            rng = splitmix64(rng);
            let stream_id = rng as u32;
            let length = (rng >> 32) as u16;
            let raw = [
                cmd_byte,
                (stream_id >> 24) as u8,
                (stream_id >> 16) as u8,
                (stream_id >> 8) as u8,
                stream_id as u8,
                (length >> 8) as u8,
                length as u8,
            ];
            let hdr = FrameHeader::decode(raw).expect("unknown commands must never error");
            assert_eq!(hdr.command.to_byte(), cmd_byte);
            assert_eq!(hdr.stream_id, stream_id);
            assert_eq!(hdr.length, length);
            assert_eq!(hdr.encode(), raw);
            if cmd_byte > 10 {
                assert_eq!(hdr.command, FrameCommand::Unknown(cmd_byte));
            }
        }
    }
}
