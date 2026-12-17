//! Mutation-fuzz loops over every `lave-core` parser that consumes untrusted bytes
//! (packets, DNS, TLS/HTTP sniff, SOCKS, `AnyTLS` frames, MMDB, subscriptions, WRL).
//!
//! Each target must never panic. Iterations default to a quick smoke run; set
//! `LAVE_AUDIT_FUZZ_ITERS` for a longer campaign.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};

use lave_core::dns::{DnsRequest, parse_first_question, validate_response_match};
use lave_core::packet::{
    PacketPlaneDirection, QuicInitial, VirtualDnsDatagram, build_udp_ip_packet,
    icmp_packet_too_big, icmp_port_unreachable, is_reserved_dns_destination, parse_udp_ip_packet,
    reply_icmp_echo,
};
use lave_core::sniff::{
    is_strictly_replayable_tls_client_hello, sniff_initial_payload, tls_client_hello_expected_len,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn iters() -> usize {
    std::env::var("LAVE_AUDIT_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000)
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    let rounds = 1 + rng.below(6);
    for _ in 0..rounds {
        match rng.below(9) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
            2 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = [0x00, 0xFF, 0x7F, 0x80, 0x3F, 0xC0][rng.below(6)];
            }
            3 => {
                let n = rng.below(out.len() + 1);
                out.truncate(n);
            }
            4 => {
                let i = rng.below(out.len() + 1);
                let n = rng.below(16);
                for _ in 0..n {
                    out.insert(i, rng.byte());
                }
            }
            5 if out.len() > 1 => {
                // big-endian u16 length field smash
                let i = rng.below(out.len() - 1);
                let v: u16 = [0, 1, 0xFFFF, 0x7FFF, 0x4000, rng.next() as u16][rng.below(6)];
                out[i..i + 2].copy_from_slice(&v.to_be_bytes());
            }
            6 if !out.is_empty() => {
                let a = rng.below(out.len());
                let b = rng.below(out.len());
                let (lo, hi) = (a.min(b), a.max(b));
                let chunk = out[lo..hi].to_vec();
                let at = rng.below(out.len() + 1);
                out.splice(at..at, chunk);
            }
            7 if out.len() > 2 => {
                let i = rng.below(out.len() - 2);
                out.drain(i..i + 1 + rng.below(2));
            }
            _ => {
                let n = rng.below(64);
                for _ in 0..n {
                    out.push(rng.byte());
                }
            }
        }
    }
    out
}

fn run_target(name: &str, seeds: &[Vec<u8>], f: impl Fn(&[u8])) {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ name.len() as u64);
    let n = iters();
    for seed in seeds {
        assert!(
            catch_unwind(AssertUnwindSafe(|| f(seed))).is_ok(),
            "{name}: panic on seed input {}",
            hex(seed)
        );
    }
    for _ in 0..n {
        let seed = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seed);
        assert!(
            catch_unwind(AssertUnwindSafe(|| f(&input))).is_ok(),
            "{name}: panic on input {}",
            hex(&input)
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut out, x| {
        use std::fmt::Write as _;
        let _ = write!(out, "{x:02x}");
        out
    })
}

fn client_hello(sni: &str, extra: &[u8]) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((3 + name.len()) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);
    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(extra);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![0x01];
    let l = body.len() as u32;
    hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn fuzz_sniff() {
    let seeds = vec![
        client_hello("www.example.com", &[]),
        client_hello("a.b", &[0xfe, 0x0d, 0x00, 0x02, 0x00, 0x00]),
        b"GET / HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: x\r\n\r\n".to_vec(),
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        vec![0x16, 0x03, 0x01, 0x07, 0x00, 0x01, 0x00, 0x06, 0xfc],
    ];
    run_target("sniff", &seeds, |b| {
        let _ = sniff_initial_payload(b);
        let _ = is_strictly_replayable_tls_client_hello(b);
        let _ = tls_client_hello_expected_len(b);
    });
}

fn dns_response_seed(name: &str, qtype: u16) -> (DnsRequest, Vec<u8>) {
    let req = DnsRequest::build_query(name, qtype, 0x1234).unwrap();
    let a = [93u8, 184, 216, 34];
    let aaaa = [0x20u8, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let rdata: &[u8] = if qtype == 28 { &aaaa } else { &a };
    let resp = req.build_response(&[(rdata, 300)], 0);
    (req, resp)
}

fn cname_response(req: &DnsRequest) -> Vec<u8> {
    // header
    let mut out = Vec::new();
    out.extend_from_slice(&req.id.to_be_bytes());
    out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    out.extend_from_slice(&req.raw[12..req.question_end]);
    // CNAME: owner ptr to qname (0xC00C) -> target "cdn.example.net"
    out.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60]);
    let target = b"\x03cdn\x07example\x03net\x00";
    out.extend_from_slice(&(target.len() as u16).to_be_bytes());
    let target_off = out.len();
    out.extend_from_slice(target);
    out.extend_from_slice(&[0xC0 | ((target_off >> 8) as u8), target_off as u8]);
    out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
    out
}

#[test]
fn fuzz_dns() {
    let (req_a, resp_a) = dns_response_seed("www.example.com", 1);
    let (req_aaaa, resp_aaaa) = dns_response_seed("www.example.com", 28);
    let cname = cname_response(&req_a);
    let nx = req_a.build_nxdomain_with_soa(30);
    let seeds = vec![
        resp_a.clone(),
        resp_aaaa.clone(),
        cname,
        nx,
        req_a.raw.clone(),
    ];
    let mtu = 1500usize;
    run_target("dns", &seeds, |b| {
        for req in [&req_a, &req_aaaa] {
            let _ = req.validate_response(b);
            let _ = req.matches_response_header(b);
            let _ = req.parse_address_answer(b);
            let _ = req.extract_response_associations(b);
            let _ = req.is_positive_reply(b);
        }
        if let Ok(parsed) = DnsRequest::parse_wire(b) {
            let _ = parsed.short_reply(true);
            let _ = parsed.servfail();
            let _ = parsed.build_response(&[(&[1, 2, 3, 4], 5)], 0);
            let _ = parsed.build_nxdomain_with_soa(5);
            let _ = parsed.parse_address_answer(&resp_a);
            let _ = parsed.extract_response_associations(&resp_aaaa);
        }
        let _ = parse_first_question(b);
        let _ = validate_response_match(&req_a.raw, b);
        let _ = validate_response_match(b, &resp_a);
        let _ = mtu;
    });
}

#[test]
fn fuzz_packets() {
    let v4c = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
    let v4s = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    let v6c = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    let v6s = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
    let (req, _) = dns_response_seed("www.example.com", 1);
    let mut seeds = vec![
        build_udp_ip_packet(v4c, 5353, v4s, 53, &req.raw).unwrap(),
        build_udp_ip_packet(v6c, 5353, v6s, 53, &req.raw).unwrap(),
        build_udp_ip_packet(v4c, 4444, v4s, 443, &[0xC3; 1300]).unwrap(),
        build_udp_ip_packet(v6c, 4444, v6s, 443, &[0xC3; 1300]).unwrap(),
    ];
    // ICMP echo v4
    let mut echo = vec![
        0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 1, 0, 0, 198, 18, 0, 1, 198, 18, 0, 2,
    ];
    echo.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    seeds.push(echo);
    // TCP SYN v4
    let mut syn = vec![
        0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 198, 18, 0, 1, 1, 1, 1, 1,
    ];
    syn.extend_from_slice(&[
        0x13, 0x88, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
    ]);
    seeds.push(syn);
    let assoc = lave_core::PacketDnsAssociations::new();
    run_target("packets", &seeds, |b| {
        let _ = parse_udp_ip_packet(b);
        let _ = is_reserved_dns_destination(b);
        for mtu in [0usize, 1, 68, 576, 1280, 1500, 65_535] {
            if let Some(d) = VirtualDnsDatagram::parse(b, mtu) {
                let _ = d.envelope(b);
                let _ = d.prepare_udp_reply(b, &assoc, true);
                let _ = d.prepare_udp_reply(&[0u8; 3000], &assoc, false);
            }
            let _ = icmp_packet_too_big(b, mtu);
        }
        if let Some(q) = QuicInitial::detect(b) {
            let _ = q.port_unreachable(b);
        }
        let _ = icmp_port_unreachable(b);
        let _ = reply_icmp_echo(b);
        let mut dir = PacketPlaneDirection::default();
        dir.record(b);
        let mut counters = lave_core::PacketPlaneCounters::new(1500);
        let _ = &mut counters;
    });
}

#[test]
fn fuzz_socks_anytls_connect() {
    use lave_core::anytls::{FrameHeader, PaddingScheme, ServerSettings, decode_uot_v2_datagram};
    use lave_core::connect::ConnectResponse;
    use lave_core::socks::{SocksTarget, decode_udp_packet};
    let mut udp = Vec::new();
    lave_core::socks::encode_udp_packet(
        &SocksTarget::from_host_port("example.com", 53).unwrap(),
        b"hello",
        &mut udp,
    );
    let mut udp6 = Vec::new();
    lave_core::socks::encode_udp_packet(
        &SocksTarget::from_host_port("2001:db8::1", 53).unwrap(),
        b"hello",
        &mut udp6,
    );
    let mut uot = Vec::new();
    let _ = lave_core::anytls::encode_uot_v2_datagram(
        &SocksTarget::from_host_port("example.com", 53).unwrap(),
        b"abc",
        &mut uot,
    );
    let seeds = vec![
        udp,
        udp6,
        uot,
        b"HTTP/1.1 200 Connection established\r\nProxy-Agent: x\r\n\r\nDATA".to_vec(),
        b"v=2\nserver=x\npadding-md5=abc\n".to_vec(),
        b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000\n".to_vec(),
        vec![2, 0, 0, 0, 1, 0, 5],
    ];
    run_target("socks_anytls_connect", &seeds, |b| {
        let _ = decode_udp_packet(b);
        let _ = decode_uot_v2_datagram(b);
        let _ = ServerSettings::parse(b);
        if b.len() >= FrameHeader::WIRE_LEN {
            let mut raw = [0u8; FrameHeader::WIRE_LEN];
            raw.copy_from_slice(&b[..FrameHeader::WIRE_LEN]);
            let _ = FrameHeader::decode(raw);
        }
        if let Ok(s) = std::str::from_utf8(b) {
            if let Ok(scheme) = PaddingScheme::parse(s) {
                let mut st = lave_core::anytls::PaddingSessionState::new(&scheme);
                for _ in 0..12 {
                    let _ = st.next_plan(&scheme);
                }
                for pkt in 0..10u32 {
                    let _ = scheme.sample_packet_plan(pkt, 12345);
                }
                let _ = scheme.sample_auth_padding_len(99);
            }
            let _ = SocksTarget::from_host_port(s, 1);
            let _ = lave_core::Domain::parse(s);
        }
        for at in [1u8, 3, 4] {
            let _ = SocksTarget::parse_with_options(at, b, [0, 80], true);
        }
        let mut c = ConnectResponse::new();
        for chunk in b.chunks(7) {
            if c.receive(chunk).is_err() {
                break;
            }
        }
    });
}

// ---- MMDB ----
fn enc_ctrl(t: u8, len: usize, out: &mut Vec<u8>) {
    if t <= 7 {
        out.push((t << 5) | len as u8);
    } else {
        out.push(len as u8);
        out.push(t - 7);
    }
}
fn enc_str(s: &str, out: &mut Vec<u8>) {
    enc_ctrl(2, s.len(), out);
    out.extend_from_slice(s.as_bytes());
}
fn enc_u32(v: u32, out: &mut Vec<u8>) {
    out.push((6 << 5) | 4);
    out.extend_from_slice(&v.to_be_bytes());
}
fn enc_u16(v: u16, out: &mut Vec<u8>) {
    out.push((5 << 5) | 2);
    out.extend_from_slice(&v.to_be_bytes());
}
fn enc_map(n: usize, out: &mut Vec<u8>) {
    enc_ctrl(7, n, out);
}

fn synthetic_mmdb(ip_version: u16) -> Vec<u8> {
    let mut data = Vec::new();
    let cn = data.len();
    enc_str("CN", &mut data);
    let us = data.len();
    enc_map(2, &mut data);
    enc_str("country", &mut data);
    enc_map(1, &mut data);
    enc_str("iso_code", &mut data);
    enc_str("US", &mut data);
    enc_str("autonomous_system_number", &mut data);
    enc_u32(13_335, &mut data);
    let node_count: u32 = 2;
    let mut buf = Vec::new();
    // node 0: left -> node 1, right -> us ; node 1: left -> cn, right -> empty(node_count)
    for rec in [
        1u32,
        node_count + 16 + us as u32,
        node_count + 16 + cn as u32,
        node_count,
    ] {
        buf.extend_from_slice(&rec.to_be_bytes()[1..4]);
    }
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(&data);
    buf.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    enc_map(4, &mut buf);
    enc_str("node_count", &mut buf);
    enc_u32(node_count, &mut buf);
    enc_str("record_size", &mut buf);
    enc_u16(24, &mut buf);
    enc_str("ip_version", &mut buf);
    enc_u16(ip_version, &mut buf);
    enc_str("database_type", &mut buf);
    enc_str("Fuzz", &mut buf);
    buf
}

#[test]
fn fuzz_mmdb() {
    let seeds = vec![synthetic_mmdb(4), synthetic_mmdb(6)];
    let countries: HashSet<String> = ["CN".to_owned(), "US".to_owned()].into();
    let asns: HashSet<u32> = [13_335u32].into();
    run_target("mmdb", &seeds, |b| {
        if let Ok(r) = lave_core::MmdbReader::from_bytes(b.to_vec()) {
            for ip in [
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(200, 2, 3, 4)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 1)),
            ] {
                let _ = r.lookup_countries(ip);
                let _ = r.lookup_asn(ip);
            }
            let _ = r.extract_country_cidrs(&countries);
            let _ = r.extract_asn_cidrs(&asns);
            let _ = r.inspect_summary();
        }
        let _ = lave_core::inspect_external_resource("geoip", b);
    });
}

// ---- text formats: subscriptions, rule sets, WRL, profiles ----
const SUB_CLASH: &str = "proxies:\n  - name: \"n1\"\n    type: anytls\n    server: a.example.com\n    port: 443\n    password: p\n    sni: a.example.com\n    skip-cert-verify: false\n  - {name: n2, type: trojan, server: 1.2.3.4, port: 443, password: x, sni: b.example}\n  - {name: n3, type: ss, server: 1.2.3.5, port: 8388, cipher: aes-128-gcm, password: y}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [n1, n2, n3]}\nrules:\n  - DOMAIN-SUFFIX,google.com,PROXY\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - GEOIP,CN,DIRECT\n  - MATCH,PROXY\n";
const SUB_URIS: &str = "anytls://pass@a.example.com:443/?sni=a.example.com&insecure=1#Node%20A\ntrojan://pw@b.example.com:443?sni=b.example.com#B\nss://YWVzLTEyOC1nY206eQ@1.2.3.5:8388#C\nvless://uuid@c.example:443?security=reality#D\n";
const RULESET: &str = "payload:\n  - '+.google.com'\n  - 'DOMAIN-SUFFIX,example.org'\n  - 'IP-CIDR,1.1.1.0/24'\n  - 'IP-CIDR6,2001:db8::/32'\n  - 'DOMAIN-KEYWORD,ads'\n  - 'DOMAIN-REGEX,^a.*b$'\n";
const WRL: &str = "# comment\nmodule base {\n  domain-suffix google.com => proxy\n  domain example.com => direct\n  ip-cidr 10.0.0.0/8 => direct\n  geoip cn => direct\n  port 22 => reject\n  final => proxy\n}\n";

fn text_mutate(rng: &mut Rng, seed: &str) -> Vec<u8> {
    let mut v = mutate(rng, seed.as_bytes());
    // bias toward interesting tokens
    if rng.below(3) == 0 {
        let toks: [&[u8]; 14] = [
            b"/", b"/999", b"/-1", b"::", b"[", b"]", b"{", b"}", b"%", b"\xff", b"0x", b"@", b"#",
            b"\n- ",
        ];
        let t = toks[rng.below(toks.len())];
        let at = rng.below(v.len() + 1);
        v.splice(at..at, t.iter().copied());
    }
    v
}

fn run_text(name: &str, seeds: &[&str], f: impl Fn(&[u8])) {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03 ^ name.len() as u64);
    for s in seeds {
        assert!(
            catch_unwind(AssertUnwindSafe(|| f(s.as_bytes()))).is_ok(),
            "{name}: panic on seed {s:?}"
        );
    }
    let n = iters() / 4;
    for _ in 0..n {
        let s = seeds[rng.below(seeds.len())];
        let input = text_mutate(&mut rng, s);
        assert!(
            catch_unwind(AssertUnwindSafe(|| f(&input))).is_ok(),
            "{name}: panic on input {:?}",
            String::from_utf8_lossy(&input)
        );
    }
}

#[test]
fn fuzz_subscriptions_and_rulesets() {
    use base64_like::encode;
    let b64 = encode(SUB_URIS.as_bytes());
    let seeds = [SUB_CLASH, SUB_URIS, RULESET, b64.as_str()];
    run_text("subscriptions", &seeds, |b| {
        let _ = lave_core::convert_subscription_to_profile_json(b, None);
        for kind in [
            "ruleset",
            "geosite",
            "module",
            "subscription",
            "domain",
            "ipcidr",
            "classical",
        ] {
            let _ = lave_core::inspect_external_resource(kind, b);
        }
        if let Ok(s) = std::str::from_utf8(b) {
            let _ = lave_core::import_foreign_rules(s, "PROXY");
        }
    });
}

#[test]
fn fuzz_wrl() {
    let foreign = "DOMAIN-SUFFIX,google.com,PROXY\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nGEOIP,CN,DIRECT\nAND,((DOMAIN,a.com),(DST-PORT,443)),REJECT\nMATCH,PROXY\n";
    run_text("wrl", &[WRL, foreign], |b| {
        if let Ok(s) = std::str::from_utf8(b) {
            let _ = lave_core::WrlEngine::compile_modules(s);
            if let Ok(engine) = lave_core::WrlEngine::compile(s) {
                for host in [
                    "www.google.com",
                    "10.1.2.3",
                    "example.com",
                    "2001:db8::1",
                    "",
                ] {
                    let q = lave_core::WrlQuery::simple(host, 443, lave_core::NetworkKind::Tcp);
                    let _ = engine.decide(&q);
                    let _ = engine.explain(&q);
                    let _ = engine.dns_override_for_domain(host);
                    let _ = engine.rejects_quic(host);
                }
                let _ = engine.report();
            }
            let _ = lave_core::import_foreign_rules(s, "PROXY");
        }
    });
}

#[test]
fn fuzz_profile_json() {
    // Use a converted subscription as a valid routing.json seed.
    let seed = lave_core::convert_subscription_to_profile_json(SUB_CLASH.as_bytes(), None)
        .map_or_else(|_| "{}".to_owned(), |v| String::from_utf8(v).unwrap());
    let seeds = [seed.as_str()];
    run_text("profile_json", &seeds, |b| {
        if let Ok(p) = lave_core::CompiledRoutingProfile::from_json_bytes(b) {
            let _ = p.summary();
            let _ = p.validate_egress_nodes();
            for ip in [
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ] {
                let _ = p.lookup_cn_geoip(ip);
            }
        }
        let _ = lave_core::CompiledRoutingProfile::from_json_nodes_and_dns(b);
    });
    let _ = HashMap::<u8, u8>::new();
}

mod base64_like {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    pub fn encode(b: &[u8]) -> String {
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            s.push(T[(n >> 18) as usize & 63] as char);
            s.push(T[(n >> 12) as usize & 63] as char);
            s.push(if c.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            s.push(if c.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        s
    }
}
