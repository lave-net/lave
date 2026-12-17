//! Zero-allocation protocol sniffer extracting TLS `ClientHello` SNI (RFC 6066)
//! and HTTP/1.x `Host` headers from the initial payload of a TCP stream.

use crate::domain::{Domain, HostLiteral};

/// Result of inspecting the initial bytes of an outbound TCP flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffedHost {
    pub protocol: SniffedProtocol,
    pub domain: Domain,
    /// The `ClientHello` carries an Encrypted Client Hello extension, so `domain` may be the
    /// client-facing server's public name rather than the site. Browsers also send GREASE
    /// ECH, which is indistinguishable, so the name is kept but must not override a better
    /// source such as a live Fake-IP mapping.
    pub ech_offered: bool,
    /// `true` when the `ClientHello` was truncated before all extensions could be scanned
    /// (for example, a post-quantum `ClientHello` split across two TCP segments where ECH
    /// may reside in the second segment). Callers must not let a truncated sniff overwrite
    /// an existing Fake-IP domain mapping.
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedProtocol {
    TlsSni,
    HttpHost,
}

/// Attempts to sniff a valid domain name from a TLS `ClientHello` or HTTP/1.x request prefix.
/// Returns `None` for non-matching traffic, IP literals, or incomplete headers (never errors).
pub fn sniff_initial_payload(buf: &[u8]) -> Option<SniffedHost> {
    if let Some((domain, ech_offered, truncated)) = parse_client_hello(buf) {
        return Some(SniffedHost {
            protocol: SniffedProtocol::TlsSni,
            domain,
            ech_offered,
            truncated,
        });
    }
    if let Some(domain) = sniff_http_host(buf) {
        return Some(SniffedHost {
            protocol: SniffedProtocol::HttpHost,
            domain,
            ech_offered: false,
            truncated: false,
        });
    }
    None
}

/// TLS extension type of Encrypted Client Hello (draft-ietf-tls-esni).
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Returns `true` ONLY when `buf` is strictly safe to replay onto a fresh upstream connection
/// (e.g., after an idle warm-pool socket dies or during speculative hedging / node failover):
/// - Empty initial buffer (`0` bytes sent yet)
/// - Pure TLS `ClientHello` handshake record (`ContentType=0x16`, legacy version `0x03 0x00..=0x04`,
///   `HandshakeType=0x01`), complete or truncated across TCP segments, with NO trailing `0x17`
///   (TLS 1.3 0-RTT `ApplicationData`) or other non-handshake records.
///   (A single RFC 8446 middlebox-compatibility `ChangeCipherSpec` record `0x14 0x03 0x03 0x00 0x01 0x01`
///   is permitted if present, and nothing else.)
///
/// Plaintext HTTP requests (even `GET`, which can be pipelined with `POST` or trigger side effects)
/// and TLS 1.3 0-RTT early data strictly return `false`.
#[must_use]
pub fn is_strictly_replayable_tls_client_hello(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf.len() < 6 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 || buf[5] != 0x01 {
        return false;
    }
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if !(4..=16_384).contains(&record_len) {
        return false;
    }
    let Some(mut pos) = 5usize.checked_add(record_len) else {
        return false;
    };
    if buf.len() <= pos {
        // Complete or still-fragmented single TLS ClientHello record — zero application data.
        return true;
    }
    // Any trailing bytes MUST NOT contain 0x17 ApplicationData (TLS 1.3 0-RTT) or arbitrary records.
    // Permit at most a single middlebox-compat ChangeCipherSpec record (0x14, len=1, body=0x01).
    let rem = &buf[pos..];
    if rem == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01] || rem == [0x14, 0x03, 0x01, 0x00, 0x01, 0x01] {
        pos += rem.len();
        return pos == buf.len();
    }
    false
}

/// Returns the full TLS record length (`5 + record_len`) if `buf` starts with a TLS Handshake
/// `ClientHello` record that is truncated across TCP segments (common with post-quantum
/// `X25519MLKEM768` ~1.8 KiB `ClientHello` frames), capped to 16 KiB.
#[must_use]
pub fn tls_client_hello_expected_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 6 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let expected = 5usize.checked_add(record_len)?;
    (buf.len() < expected && expected <= 16_389).then_some(expected)
}

/// Extracts the RFC 6066 `server_name` (SNI) hostname from a TLS record containing a `ClientHello`.
pub fn sniff_tls_sni(buf: &[u8]) -> Option<Domain> {
    parse_client_hello(buf).map(|(domain, _, _)| domain)
}

/// Returns `(sni, ech_offered, truncated)`. Every available extension is scanned because the
/// ECH extension usually follows `server_name`; if the record/extensions are truncated before
/// completion, `truncated` is set to `true` so callers won't overwrite a valid Fake-IP mapping.
fn parse_client_hello(buf: &[u8]) -> Option<(Domain, bool, bool)> {
    // TLS record header: [ContentType=22 (Handshake), Version(2), Length(2)]
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let mut truncated = buf.len() < 5usize.saturating_add(record_len);
    let record = buf.get(5..5 + record_len.min(buf.len() - 5))?;

    // Handshake header: [HandshakeType=1 (ClientHello), Length(3)]
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let hs_len =
        (usize::from(record[1]) << 16) | (usize::from(record[2]) << 8) | usize::from(record[3]);
    if record.len() < 4usize.saturating_add(hs_len) {
        truncated = true;
    }
    let body = record.get(4..4 + hs_len.min(record.len() - 4))?;

    // ClientHello: legacy_version(2) + random(32)
    let mut pos = 34usize;
    // session_id: len(1) + bytes
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    // cipher_suites: len(2) + bytes
    let cs_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos = pos.checked_add(2 + cs_len)?;
    // compression_methods: len(1) + bytes
    let comp_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    // extensions: total_len(2)
    let ext_total = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos += 2;
    let full_ext_end = pos.checked_add(ext_total)?;
    if full_ext_end > body.len() {
        truncated = true;
    }
    let ext_end = full_ext_end.min(body.len());

    let mut sni: Option<Domain> = None;
    let mut ech_offered = false;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        let Some(ext_end_pos) = pos.checked_add(ext_len) else {
            truncated = true;
            break;
        };
        let Some(ext_data) = body.get(pos..ext_end_pos) else {
            // Later extension truncated across TCP segments (e.g. post-quantum ML-KEM key_share):
            // preserve any SNI already parsed earlier in the ClientHello, and mark truncated!
            truncated = true;
            break;
        };
        if ext_type == EXT_ENCRYPTED_CLIENT_HELLO {
            ech_offered = true;
        } else if ext_type == 0x0000
            && let Some(parsed) = parse_server_name(ext_data)
        {
            sni = Some(parsed);
        }
        pos = ext_end_pos;
    }
    if pos < full_ext_end {
        truncated = true;
    }
    sni.map(|domain| (domain, ech_offered, truncated))
}

/// Parses a `server_name` extension body: `list_len(2)` + `[name_type(1)=0, name_len(2), name]`.
fn parse_server_name(ext_data: &[u8]) -> Option<Domain> {
    if ext_data.len() < 5 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
    let list = ext_data.get(2..2 + list_len.min(ext_data.len() - 2))?;
    let mut lpos = 0usize;
    while lpos + 3 <= list.len() {
        let name_type = list[lpos];
        let name_len = usize::from(u16::from_be_bytes([list[lpos + 1], list[lpos + 2]]));
        lpos += 3;
        let name_bytes = list.get(lpos..lpos.checked_add(name_len)?)?;
        if name_type == 0 {
            let text = std::str::from_utf8(name_bytes).ok()?;
            let domain = Domain::parse(text).ok()?;
            return (HostLiteral::classify(&domain) == HostLiteral::Domain).then_some(domain);
        }
        lpos += name_len;
    }
    None
}

/// Extracts the `Host:` header domain from an HTTP/1.x request prefix (rejecting IP literals).
pub fn sniff_http_host(buf: &[u8]) -> Option<Domain> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    // Headers are ASCII, but a body sent in the same write (or a 4 KiB cut inside a
    // multi-byte character) need not be UTF-8, so lines are scanned as bytes.
    let inspect = &buf[..buf.len().min(4096)];
    for line in inspect.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(b"host") {
            let value = std::str::from_utf8(&line[colon + 1..]).ok()?;
            let trimmed = value.trim();
            if trimmed.starts_with('[') {
                return None; // IPv6 literal
            }
            let host = trimmed.split(':').next().unwrap_or(trimmed);
            let domain = Domain::parse(host).ok()?;
            if HostLiteral::classify(&domain) == HostLiteral::Domain {
                return Some(domain);
            }
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_client_hello(sni: &str) -> Vec<u8> {
        build_client_hello_with(sni, &[])
    }

    /// `extra` is appended after the `server_name` extension (type, length and body).
    fn build_client_hello_with(sni: &str, extra: &[u8]) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + name.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // SNI type
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        exts.extend_from_slice(extra);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len() as u32;
        hs.extend_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn sniffs_tls_sni_and_http_host_cleanly() {
        let ch = build_minimal_client_hello("api.GitHub.com");
        let sniffed = sniff_initial_payload(&ch).unwrap();
        assert_eq!(sniffed.protocol, SniffedProtocol::TlsSni);
        assert_eq!(sniffed.domain.as_str(), "api.github.com");

        let http = b"GET /index.html HTTP/1.1\r\nHost: Example.ORG:8080\r\n\r\n";
        let sniffed_http = sniff_initial_payload(http).unwrap();
        assert_eq!(sniffed_http.protocol, SniffedProtocol::HttpHost);
        assert_eq!(sniffed_http.domain.as_str(), "example.org");

        // IP literals must not be sniffed as domains
        let ip_http = b"GET / HTTP/1.1\r\nHost: 192.168.1.1:80\r\n\r\n";
        assert!(sniff_initial_payload(ip_http).is_none());
    }

    #[test]
    fn http_host_survives_a_binary_body_in_the_same_write() {
        let mut req =
            b"POST /upload HTTP/1.1\r\nhOsT: API.Example.com:8080\r\nContent-Length: 2\r\n\r\n"
                .to_vec();
        req.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(
            sniff_http_host(&req).map(|d| d.as_str().to_owned()),
            Some("api.example.com".to_owned())
        );
    }

    #[test]
    fn client_hello_with_ech_is_flagged_but_keeps_its_name() {
        let plain = sniff_initial_payload(&build_minimal_client_hello("www.example.com")).unwrap();
        assert!(!plain.ech_offered);
        // encrypted_client_hello (0xfe0d) after server_name, as browsers send it.
        let hello =
            build_client_hello_with("www.example.com", &[0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb]);
        let sniffed = sniff_initial_payload(&hello).unwrap();
        assert_eq!(sniffed.domain.as_str(), "www.example.com");
        assert!(sniffed.ech_offered);
    }

    #[test]
    fn sniffs_sni_from_truncated_post_quantum_client_hello() {
        // Simulate Chrome/Firefox X25519MLKEM768 (~1.8 KiB ClientHello) split across 2 TCP segments:
        // SNI appears first, followed by a 1500-byte key_share extension truncated mid-way in segment 1.
        let mut fake_pq_ext = vec![0x00, 0x33]; // key_share extension
        fake_pq_ext.extend_from_slice(&1500u16.to_be_bytes());
        fake_pq_ext.resize(4 + 1500, 0xAB);
        let full = build_client_hello_with("pq.youtube.com", &fake_pq_ext);
        let seg1 = &full[..1400];

        assert_eq!(tls_client_hello_expected_len(seg1), Some(full.len()));
        let sniffed = sniff_initial_payload(seg1)
            .expect("already-parsed SNI must survive truncated trailing post-quantum extension");
        assert_eq!(sniffed.domain.as_str(), "pq.youtube.com");
        assert!(
            sniffed.truncated,
            "truncated post-quantum ClientHello must flag truncated=true so Fake-IP mappings are not overwritten"
        );

        let complete = sniff_initial_payload(&full).unwrap();
        assert_eq!(complete.domain.as_str(), "pq.youtube.com");
        assert!(!complete.truncated);
    }

    #[test]
    fn strict_tls_client_hello_replay_gate_blocks_zero_rtt_and_http() {
        assert!(is_strictly_replayable_tls_client_hello(b""));
        let ch = build_minimal_client_hello("example.com");
        assert!(is_strictly_replayable_tls_client_hello(&ch));
        // Fragmented post-quantum ClientHello is still pure handshake.
        assert!(is_strictly_replayable_tls_client_hello(&ch[..20]));
        // Middlebox-compat ChangeCipherSpec after ClientHello is safe.
        let mut with_ccs = ch.clone();
        with_ccs.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert!(is_strictly_replayable_tls_client_hello(&with_ccs));
        // TLS 1.3 0-RTT ApplicationData (0x17) appended after ClientHello MUST NOT replay.
        let mut with_0rtt = ch;
        with_0rtt.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]);
        assert!(!is_strictly_replayable_tls_client_hello(&with_0rtt));
        // Plaintext HTTP (even GET or single-byte prefix or pipelined POST) MUST NOT replay.
        assert!(!is_strictly_replayable_tls_client_hello(b"G"));
        assert!(!is_strictly_replayable_tls_client_hello(
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        ));
        assert!(!is_strictly_replayable_tls_client_hello(
            b"GET /a HTTP/1.1\r\n\r\nPOST /pay HTTP/1.1\r\n\r\n"
        ));
        assert!(!is_strictly_replayable_tls_client_hello(
            b"POST /pay HTTP/1.1\r\n\r\n"
        ));
    }
}
