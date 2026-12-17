//! Pure IPv4/IPv6/UDP/TCP/ICMP packet helpers, virtual DNS envelope codec,
//! QUIC Initial detector & ICMP Port Unreachable builder, in-process Fake-IP pool,
//! real-IP DNS association cache, and JSON-compatible `PacketPlaneCounters`.

use crate::recency::RecencyMap;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::dns::DnsRequest;

/// Virtual tunnel IPv4 client address (`198.18.0.1`).
pub const TUNNEL_CLIENT_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// Virtual tunnel IPv4 gateway / DNS server address (`198.18.0.2`).
pub const TUNNEL_DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// Virtual tunnel IPv6 client address (`fd77:776c::1`).
pub const TUNNEL_CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd77, 0x776c, 0, 0, 0, 0, 0, 1);
/// Virtual tunnel IPv6 gateway / DNS server address (`fd77:776c::2`).
pub const TUNNEL_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd77, 0x776c, 0, 0, 0, 0, 0, 2);

/// Computes the standard RFC 1071 16-bit ones-complement Internet checksum using wide 64-bit
/// accumulation (~3-4x faster than 16-bit word-by-word loops while preserving exact RFC 1071
/// carries across odd-length slice boundaries).
pub fn internet_checksum(slices: &[&[u8]]) -> u16 {
    let mut sum: u128 = 0;
    let mut carry_byte: Option<u8> = None;

    for &slice in slices {
        let mut i = 0;
        if let Some(hi) = carry_byte.take()
            && !slice.is_empty()
        {
            sum += u128::from(u16::from_be_bytes([hi, slice[0]]));
            i = 1;
        }
        let rest = &slice[i..];
        let (chunks, rem) = rest.as_chunks::<8>();
        for chunk in chunks {
            let w0 = u16::from_be_bytes([chunk[0], chunk[1]]);
            let w1 = u16::from_be_bytes([chunk[2], chunk[3]]);
            let w2 = u16::from_be_bytes([chunk[4], chunk[5]]);
            let w3 = u16::from_be_bytes([chunk[6], chunk[7]]);
            sum += u128::from(u32::from(w0) + u32::from(w1) + u32::from(w2) + u32::from(w3));
        }
        let mut j = 0;
        while j + 1 < rem.len() {
            sum += u128::from(u16::from_be_bytes([rem[j], rem[j + 1]]));
            j += 2;
        }
        if j < rem.len() {
            carry_byte = Some(rem[j]);
        }
    }
    if let Some(hi) = carry_byte {
        sum += u128::from(hi) << 8;
    }
    let mut folded = (sum as u64).wrapping_add((sum >> 64) as u64);
    folded = (folded & 0xFFFF_FFFF) + (folded >> 32);
    let mut s32 = (folded as u32).wrapping_add((folded >> 32) as u32);
    while (s32 >> 16) != 0 {
        s32 = (s32 & 0xFFFF) + (s32 >> 16);
    }
    !(s32 as u16)
}

/// Computes IPv4/IPv6 transport checksum over pseudo-header + transport segment.
pub fn transport_checksum(src: IpAddr, dst: IpAddr, next_proto: u8, payload: &[u8]) -> u16 {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s.octets());
            pseudo[4..8].copy_from_slice(&d.octets());
            pseudo[8] = 0;
            pseudo[9] = next_proto;
            pseudo[10..12].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            internet_checksum(&[&pseudo, payload])
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s.octets());
            pseudo[16..32].copy_from_slice(&d.octets());
            pseudo[32..36].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            pseudo[39] = next_proto;
            internet_checksum(&[&pseudo, payload])
        }
        _ => 0,
    }
}

/// Builds a complete IPv4 or IPv6 UDP packet from `(src_ip, src_port)` to `(dst_ip, dst_port)`
/// in a single heap allocation (zero intermediate UDP buffer copy).
pub fn build_udp_ip_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = payload.len().checked_add(8)?;
    if udp_len > usize::from(u16::MAX) {
        return None;
    }

    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > usize::from(u16::MAX) {
                return None;
            }
            let mut pkt = Vec::with_capacity(total_len);
            pkt.extend_from_slice(&[0x45, 0]);
            pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
            pkt.extend_from_slice(&s.octets());
            pkt.extend_from_slice(&d.octets());
            let ip_sum = internet_checksum(&[&pkt[..20]]);
            pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

            pkt.extend_from_slice(&src_port.to_be_bytes());
            pkt.extend_from_slice(&dst_port.to_be_bytes());
            pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 0]);
            pkt.extend_from_slice(payload);

            let sum = transport_checksum(src_ip, dst_ip, 17, &pkt[20..]);
            let final_sum = if sum == 0 { 0xFFFF } else { sum };
            pkt[26..28].copy_from_slice(&final_sum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut pkt = Vec::with_capacity(40 + udp_len);
            pkt.extend_from_slice(&[0x60, 0, 0, 0]);
            pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pkt.extend_from_slice(&[17, 64]);
            pkt.extend_from_slice(&s.octets());
            pkt.extend_from_slice(&d.octets());

            pkt.extend_from_slice(&src_port.to_be_bytes());
            pkt.extend_from_slice(&dst_port.to_be_bytes());
            pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 0]);
            pkt.extend_from_slice(payload);

            let sum = transport_checksum(src_ip, dst_ip, 17, &pkt[40..]);
            let final_sum = if sum == 0 { 0xFFFF } else { sum };
            pkt[46..48].copy_from_slice(&final_sum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Parsed raw IPv4/IPv6 UDP packet view.
#[derive(Debug, Clone, Copy)]
pub struct ParsedUdpPacket<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Parses and checksum-validates a raw IPv4 or IPv6 UDP packet.
pub fn parse_udp_ip_packet(packet: &[u8]) -> Option<ParsedUdpPacket<'_>> {
    let first = *packet.first()?;
    let (src_ip, dst_ip, udp_offset) = match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0F) * 4;
            if ihl < 20 || packet.len() < ihl + 8 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if total_len != packet.len()
                || packet[9] != 17
                || (frag & 0xBFFF) != 0
                || internet_checksum(&[&packet[..ihl]]) != 0
            {
                return None;
            }
            let s = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let d = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            (IpAddr::V4(s), IpAddr::V4(d), ihl)
        }
        6 => {
            if packet.len() < 48 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len != packet.len() - 40 || packet[6] != 17 {
                return None;
            }
            let s: [u8; 16] = packet[8..24].try_into().ok()?;
            let d: [u8; 16] = packet[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                40,
            )
        }
        _ => return None,
    };

    let udp = &packet[udp_offset..];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if src_port == 0 || dst_port == 0 || udp_len != udp.len() {
        return None;
    }
    let csum = u16::from_be_bytes([udp[6], udp[7]]);
    if csum == 0 {
        if src_ip.is_ipv6() {
            return None;
        }
    } else if transport_checksum(src_ip, dst_ip, 17, udp) != 0 {
        return None;
    }
    Some(ParsedUdpPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload: &udp[8..],
    })
}

/// Checks if a raw IP packet is addressed to one of the two reserved virtual DNS IPs.
pub fn is_reserved_dns_destination(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    match first >> 4 {
        4 => packet.len() >= 20 && packet[16..20] == TUNNEL_DNS_V4.octets(),
        6 => packet.len() >= 40 && packet[24..40] == TUNNEL_DNS_V6.octets(),
        _ => false,
    }
}

/// Decoded UDP DNS query arriving at the virtual tunnel DNS address (`198.18.0.2` / `fd77:776c::2`).
#[derive(Debug, Clone)]
pub struct VirtualDnsDatagram {
    pub client_ip: IpAddr,
    pub server_ip: IpAddr,
    pub client_port: u16,
    pub request: DnsRequest,
    pub udp_limit: usize,
}

impl VirtualDnsDatagram {
    pub fn parse(packet: &[u8], mtu: usize) -> Option<Self> {
        let udp = parse_udp_ip_packet(packet)?;
        if udp.dst_port != 53 {
            return None;
        }
        let expected_server = match udp.src_ip {
            IpAddr::V4(_) => IpAddr::V4(TUNNEL_DNS_V4),
            IpAddr::V6(_) => IpAddr::V6(TUNNEL_DNS_V6),
        };
        if udp.dst_ip != expected_server {
            return None;
        }
        let request = DnsRequest::parse_wire(udp.payload).ok()?;
        let overhead = if udp.src_ip.is_ipv4() { 28 } else { 48 };
        let udp_limit = request
            .advertised_udp_size
            .min(mtu.saturating_sub(overhead));
        Some(Self {
            client_ip: udp.src_ip,
            server_ip: udp.dst_ip,
            client_port: udp.src_port,
            request,
            udp_limit,
        })
    }

    /// Wraps a raw DNS reply payload back into an IPv4/IPv6 UDP packet to the requesting app.
    pub fn envelope(&self, dns_reply: &[u8]) -> Option<Vec<u8>> {
        build_udp_ip_packet(
            self.server_ip,
            53,
            self.client_ip,
            self.client_port,
            dns_reply,
        )
    }

    /// Applies size/TC truncation and association validation before returning the UDP DNS payload.
    pub fn prepare_udp_reply(
        &self,
        response: &[u8],
        associations: &PacketDnsAssociations,
        allows_tcp: bool,
    ) -> Vec<u8> {
        self.checked_udp_reply(response, associations, allows_tcp)
            .into_owned()
    }

    /// Keep a valid reply borrowed while building its UDP envelope. Only
    /// replacements for truncation or validation errors allocate a new body.
    pub fn checked_udp_reply<'a>(
        &self,
        response: &'a [u8],
        associations: &PacketDnsAssociations,
        allows_tcp: bool,
    ) -> std::borrow::Cow<'a, [u8]> {
        self.checked_udp_reply_for_generation(
            response,
            associations,
            allows_tcp,
            associations.generation(),
        )
    }

    /// Validate a delayed answer against the network on which it was requested.
    pub fn checked_udp_reply_for_generation<'a>(
        &self,
        response: &'a [u8],
        associations: &PacketDnsAssociations,
        allows_tcp: bool,
        generation: u64,
    ) -> std::borrow::Cow<'a, [u8]> {
        if associations.generation() != generation {
            return self.request.servfail().into();
        }
        if allows_tcp
            && response.len() <= 65_535
            && (response.len() > self.udp_limit
                || (response.len() >= 3 && (response[2] & 0x02) != 0))
            && self.request.matches_response_header(response)
        {
            return self.request.short_reply(true).into();
        }
        if response.len() <= self.udp_limit
            && let Ok(maybe_map) = self.request.extract_response_associations(response)
        {
            match maybe_map {
                None => return response.into(),
                Some(map) => {
                    if associations.admit_for_generation(&map, &self.request.name, generation) {
                        return response.into();
                    }
                }
            }
        }
        self.request.servfail().into()
    }
}

/// Detected client QUIC Initial packet on UDP/443 (matching `QUICInitial.swift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicInitial {
    pub destination: IpAddr,
}

impl QuicInitial {
    pub fn detect(packet: &[u8]) -> Option<Self> {
        if packet.len() < 1228 {
            return None;
        }
        let first = packet[0];
        let (udp_offset, dst_ip) = match first >> 4 {
            4 => {
                let ihl = usize::from(first & 0x0F) * 4;
                if ihl < 20
                    || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
                    || packet[9] != 17
                    || (u16::from_be_bytes([packet[6], packet[7]]) & 0xBFFF) != 0
                    || packet[12..16] != TUNNEL_CLIENT_V4.octets()
                {
                    return None;
                }
                let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                (ihl, IpAddr::V4(dst))
            }
            6 => {
                if usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len() - 40
                    || packet[6] != 17
                    || packet[8..24] != TUNNEL_CLIENT_V6.octets()
                {
                    return None;
                }
                let dst: [u8; 16] = packet[24..40].try_into().ok()?;
                (40, IpAddr::V6(Ipv6Addr::from(dst)))
            }
            _ => return None,
        };

        let q = udp_offset + 8;
        if packet.len() < q + 1200 {
            return None;
        }
        let src_port = u16::from_be_bytes([packet[udp_offset], packet[udp_offset + 1]]);
        let dst_port = u16::from_be_bytes([packet[udp_offset + 2], packet[udp_offset + 3]]);
        let udp_len = usize::from(u16::from_be_bytes([
            packet[udp_offset + 4],
            packet[udp_offset + 5],
        ]));
        if src_port == 0 || dst_port != 443 || udp_len != packet.len() - udp_offset {
            return None;
        }
        // Long header + fixed bit
        if (packet[q] & 0xC0) != 0xC0 {
            return None;
        }
        let pkt_type = packet[q] & 0x30;
        let version =
            u32::from_be_bytes([packet[q + 1], packet[q + 2], packet[q + 3], packet[q + 4]]);
        if !((version == 1 && pkt_type == 0) || (version == 0x6b33_43cf && pkt_type == 0x10)) {
            return None;
        }
        let dcid_len = usize::from(packet[q + 5]);
        if !(8..=20).contains(&dcid_len) {
            return None;
        }
        let scid_len = usize::from(packet[q + 6 + dcid_len]);
        if scid_len > 20 {
            return None;
        }
        let mut cursor = q + 7 + dcid_len + scid_len;
        let token_len = read_quic_varint(packet, &mut cursor)?;
        let token_len_usize = usize::try_from(token_len).ok()?;
        if token_len_usize > packet.len().saturating_sub(cursor) {
            return None;
        }
        cursor += token_len_usize;
        let payload_len = read_quic_varint(packet, &mut cursor)?;
        if payload_len < 17 || payload_len > (packet.len().saturating_sub(cursor)) as u64 {
            return None;
        }

        Some(Self {
            destination: dst_ip,
        })
    }

    /// Synthesizes an ICMPv4/ICMPv6 Port Unreachable quoting the original packet so the
    /// client immediately falls back from HTTP/3 QUIC to TCP/TLS without stall.
    pub fn port_unreachable(&self, original: &[u8]) -> Vec<u8> {
        icmp_port_unreachable(original).unwrap_or_default()
    }
}

/// Synthesizes an RFC 792 / RFC 4443 `ICMPv4` or `ICMPv6` Port Unreachable packet for any
/// IPv4/IPv6 packet, triggering instant `< 1 ms` `ECONNREFUSED` fallback from QUIC/HTTP3
/// to reliable TCP/TLS HTTP/2 without waiting on QUIC handshake timeouts.
pub fn icmp_port_unreachable(original: &[u8]) -> Option<Vec<u8>> {
    let version = *original.first()? >> 4;
    match version {
        4 => {
            if original.len() < 20 {
                return None;
            }
            let quote_len = original.len().min(548);
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
            icmp.extend_from_slice(&original[..quote_len]);
            let csum = internet_checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());

            let total_len = (20 + icmp.len()) as u16;
            let mut pkt = Vec::with_capacity(usize::from(total_len));
            pkt.extend_from_slice(&[0x45, 0]);
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
            pkt.extend_from_slice(&TUNNEL_DNS_V4.octets());
            // Send ICMP directly back to the original packet's source IPv4 address.
            pkt.extend_from_slice(&original[12..16]);
            let ip_sum = internet_checksum(&[&pkt[..20]]);
            pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            pkt.extend_from_slice(&icmp);
            Some(pkt)
        }
        6 => {
            if original.len() < 40 {
                return None;
            }
            let dst_octets: [u8; 16] = original[8..24].try_into().ok()?;
            let dst_v6 = Ipv6Addr::from(dst_octets);
            let quote_len = original.len().min(1232);
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 0]);
            icmp.extend_from_slice(&original[..quote_len]);
            let csum = transport_checksum(IpAddr::V6(TUNNEL_DNS_V6), IpAddr::V6(dst_v6), 58, &icmp);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());

            let mut pkt = Vec::with_capacity(40 + icmp.len());
            pkt.extend_from_slice(&[0x60, 0, 0, 0]);
            pkt.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&[58, 64]);
            pkt.extend_from_slice(&TUNNEL_DNS_V6.octets());
            pkt.extend_from_slice(&dst_octets);
            pkt.extend_from_slice(&icmp);
            Some(pkt)
        }
        _ => None,
    }
}

/// Synthesizes an RFC 1191 `ICMPv4` Fragmentation Needed (Type 3, Code 4) or RFC 4443
/// `ICMPv6` Packet Too Big (Type 2, Code 0) carrying `mtu`, preventing cellular/PPPoE/IPv6
/// Path MTU Discovery blackholes when an app sends an oversized datagram into the TUN.
pub fn icmp_packet_too_big(original: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let version = *original.first()? >> 4;
    let clamped_mtu = mtu.clamp(576, usize::from(u16::MAX));
    match version {
        4 => {
            if original.len() < 20 {
                return None;
            }
            let quote_len = original.len().min(548).min(clamped_mtu.saturating_sub(28));
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
            icmp.extend_from_slice(&(clamped_mtu as u16).to_be_bytes());
            icmp.extend_from_slice(&original[..quote_len]);
            let csum = internet_checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());

            let total_len = (20 + icmp.len()) as u16;
            let mut pkt = Vec::with_capacity(usize::from(total_len));
            pkt.extend_from_slice(&[0x45, 0]);
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
            pkt.extend_from_slice(&TUNNEL_DNS_V4.octets());
            pkt.extend_from_slice(&original[12..16]);
            let ip_sum = internet_checksum(&[&pkt[..20]]);
            pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            pkt.extend_from_slice(&icmp);
            Some(pkt)
        }
        6 => {
            if original.len() < 40 {
                return None;
            }
            let dst_octets: [u8; 16] = original[8..24].try_into().ok()?;
            let dst_v6 = Ipv6Addr::from(dst_octets);
            let v6_mtu = clamped_mtu.max(1280);
            let quote_len = original.len().min(1232).min(v6_mtu.saturating_sub(48));
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.extend_from_slice(&[2, 0, 0, 0]);
            icmp.extend_from_slice(&(v6_mtu as u32).to_be_bytes());
            icmp.extend_from_slice(&original[..quote_len]);
            let csum = transport_checksum(IpAddr::V6(TUNNEL_DNS_V6), IpAddr::V6(dst_v6), 58, &icmp);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());

            let mut pkt = Vec::with_capacity(40 + icmp.len());
            pkt.extend_from_slice(&[0x60, 0, 0, 0]);
            pkt.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&[58, 64]);
            pkt.extend_from_slice(&TUNNEL_DNS_V6.octets());
            pkt.extend_from_slice(&dst_octets);
            pkt.extend_from_slice(&icmp);
            Some(pkt)
        }
        _ => None,
    }
}

/// Immediately answers `ICMPv4` / `ICMPv6` Echo Requests (Ping) aimed at the virtual tunnel
/// gateway (`198.18.0.2` / `fd77:776c::2`) or a synthetic Fake-IP (`198.19.0.0/16`) so network
/// diagnostics and games probing Fake-IP targets receive sub-millisecond replies instead of stalls.
pub fn reply_icmp_echo(packet: &[u8]) -> Option<Vec<u8>> {
    let first = *packet.first()?;
    match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0F) * 4;
            if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 1 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if total_len != packet.len() || (frag & 0xBFFF) != 0 {
                return None;
            }
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if dst != TUNNEL_DNS_V4 && !FakeIpPool::is_fake_ip(IpAddr::V4(dst)) {
                return None;
            }
            let icmp_in = &packet[ihl..];
            if icmp_in[0] != 8 || icmp_in[1] != 0 || internet_checksum(&[icmp_in]) != 0 {
                return None;
            }
            let out_total = 20usize.checked_add(icmp_in.len())?;
            if out_total > usize::from(u16::MAX) {
                return None;
            }
            let mut out = Vec::with_capacity(out_total);
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&(out_total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
            out.extend_from_slice(&packet[16..20]); // src = original dst
            out.extend_from_slice(&packet[12..16]); // dst = original src
            let ip_sum = internet_checksum(&[&out[..20]]);
            out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

            out.extend_from_slice(icmp_in);
            out[20] = 0; // Echo Reply
            out[22] = 0;
            out[23] = 0;
            let icmp_sum = internet_checksum(&[&out[20..]]);
            out[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
            Some(out)
        }
        6 => {
            if packet.len() < 48 || packet[6] != 58 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len != packet.len() - 40 {
                return None;
            }
            let src_octets: [u8; 16] = packet[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = packet[24..40].try_into().ok()?;
            let dst = Ipv6Addr::from(dst_octets);
            if dst != TUNNEL_DNS_V6 {
                return None;
            }
            let icmp_in = &packet[40..];
            if icmp_in[0] != 128 || icmp_in[1] != 0 {
                return None;
            }
            let src = Ipv6Addr::from(src_octets);
            if transport_checksum(IpAddr::V6(src), IpAddr::V6(dst), 58, icmp_in) != 0 {
                return None;
            }
            let mut out = Vec::with_capacity(packet.len());
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(icmp_in.len() as u16).to_be_bytes());
            out.extend_from_slice(&[58, 64]);
            out.extend_from_slice(&dst_octets);
            out.extend_from_slice(&src_octets);
            out.extend_from_slice(icmp_in);
            out[40] = 129; // ICMPv6 Echo Reply
            out[42] = 0;
            out[43] = 0;
            let csum = transport_checksum(IpAddr::V6(dst), IpAddr::V6(src), 58, &out[40..]);
            out[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

fn read_quic_varint(buf: &[u8], cursor: &mut usize) -> Option<u64> {
    let first = *buf.get(*cursor)?;
    let size = 1usize << (first >> 6);
    if *cursor + size > buf.len() {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for i in 1..size {
        val = (val << 8) | u64::from(buf[*cursor + i]);
    }
    *cursor += size;
    Some(val)
}

/// Static IPv4 Fake-IP partition CIDR for regular domains (`198.19.0.0/17`).
pub const FAKE_IP_NORMAL_CIDR: &str = "198.19.0.0/17";
/// Static IPv4 Fake-IP partition CIDR for QUIC-rejected domains (`198.19.128.0/17`).
pub const FAKE_IP_REJECT_QUIC_CIDR: &str = "198.19.128.0/17";

/// Static partition of the `198.19.0.0/16` Fake-IPv4 pool (WP5 zero-race QUIC refusal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpZone {
    /// Regular half (`198.19.0.16 ..= 198.19.127.254`): UDP/443 passes normally.
    Normal,
    /// QUIC-reject half (`198.19.128.1 ..= 198.19.255.254`): static nft rule rejects UDP/443
    /// with `icmpx port-unreachable` on packet #1 with zero userspace/set-update race.
    RejectQuic,
}

/// Deterministic FNV-1a hash-seeded Fake-IP allocator (`198.19.0.16 ..= 198.19.255.254`,
/// split into two static `/17` halves with bounded 4,096 active LRU entries and SNI self-healing).
///
/// Using deterministic hash-probing instead of a sequential counter means the same domain
/// hashes to the exact same Fake-IP across VPN restarts with zero disk I/O or database
/// corruption, eliminating stale-cache cross-domain TLS mismatches.
#[derive(Debug)]
pub struct FakeIpPool {
    inner: Mutex<FakeIpState>,
}

/// Normal `/17` half: `198.19.0.16 ..= 198.19.127.254` (32,751 slots).
const FAKE_IP_NORMAL_MIN: u32 = 16;
const FAKE_IP_NORMAL_COUNT: u32 = 32_751;
/// Reject-QUIC `/17` half: `198.19.128.1 ..= 198.19.255.254` (32,766 slots, skipping `.128.0`/`.255.255`).
const FAKE_IP_REJECT_MIN: u32 = 32_769;
const FAKE_IP_REJECT_COUNT: u32 = 32_766;

#[derive(Debug)]
struct FakeIpState {
    capacity: usize,
    domain_to_ip: HashMap<Arc<str>, Ipv4Addr>,
    ip_to_domain: RecencyMap<Ipv4Addr, Arc<str>>,
}

impl FakeIpState {
    fn evict_oldest(&mut self) {
        if let Some((ip, domain)) = self.ip_to_domain.pop_oldest()
            && self.domain_to_ip.get(&domain) == Some(&ip)
        {
            self.domain_to_ip.remove(&domain);
        }
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new(4096)
    }
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[inline]
fn zone_slot_bounds(zone: FakeIpZone) -> (u32, u32) {
    match zone {
        FakeIpZone::Normal => (FAKE_IP_NORMAL_MIN, FAKE_IP_NORMAL_COUNT),
        FakeIpZone::RejectQuic => (FAKE_IP_REJECT_MIN, FAKE_IP_REJECT_COUNT),
    }
}

#[inline]
fn slot_to_fake_ipv4_in_zone(zone: FakeIpZone, slot: u32) -> Ipv4Addr {
    let (min_off, count) = zone_slot_bounds(zone);
    let off = (min_off + (slot % count)) as u16;
    Ipv4Addr::new(198, 19, (off >> 8) as u8, (off & 0xFF) as u8)
}

impl FakeIpPool {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(FakeIpState {
                // Below the smaller zone's size, so a zone always has a free slot and probing
                // can never land on (and silently overwrite) a live mapping.
                capacity: capacity.clamp(
                    16,
                    (FAKE_IP_NORMAL_COUNT.min(FAKE_IP_REJECT_COUNT) - 1) as usize,
                ),
                domain_to_ip: HashMap::new(),
                ip_to_domain: RecencyMap::default(),
            }),
        }
    }

    #[inline]
    pub fn is_fake_ip(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && v4.octets()[1] == 19)
    }

    /// Classifies a `198.19.0.0/16` Fake-IP into its static `/17` zone, or `None` for real IPs.
    #[inline]
    pub fn zone_of(ip: IpAddr) -> Option<FakeIpZone> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        let octets = v4.octets();
        if octets[0] != 198 || octets[1] != 19 {
            return None;
        }
        if octets[2] >= 128 {
            Some(FakeIpZone::RejectQuic)
        } else {
            Some(FakeIpZone::Normal)
        }
    }

    /// Returns `true` when `ip` lies in the static QUIC-reject half (`198.19.128.0/17`).
    #[inline]
    pub fn is_reject_quic_fake_ip(ip: IpAddr) -> bool {
        Self::zone_of(ip) == Some(FakeIpZone::RejectQuic)
    }

    /// Returns an existing or deterministically hashed synthetic IPv4 in the normal `/17` half.
    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        self.allocate_in_zone(domain, FakeIpZone::Normal)
    }

    /// Allocates a deterministic synthetic IPv4 inside `zone` (`198.19.0.0/17` or `198.19.128.0/17`).
    pub fn allocate_in_zone(&self, domain: &str, zone: FakeIpZone) -> Ipv4Addr {
        self.allocate_in_zone_migrating(domain, zone).0
    }

    /// Allocates a deterministic synthetic IPv4 inside `zone`. When a rule hot-reload moves an
    /// already-mapped domain into the opposite `/17` half, allocates a new IP in `zone`, keeps the
    /// old `ip -> domain` reverse entry alive until LRU eviction, and returns `(new_ip, Some(old_ip))`
    /// so callers can also pin `old_ip` in DNS associations for in-flight flows.
    pub fn allocate_in_zone_migrating(
        &self,
        domain: &str,
        zone: FakeIpZone,
    ) -> (Ipv4Addr, Option<Ipv4Addr>) {
        let lowercase;
        let key = if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            lowercase = domain.to_ascii_lowercase();
            lowercase.as_str()
        } else {
            domain
        };
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut migrated_old = None;
        if let Some(&existing) = state.domain_to_ip.get(key) {
            if Self::zone_of(IpAddr::V4(existing)) == Some(zone) {
                let _ = state.ip_to_domain.get(&existing);
                return (existing, None);
            }
            migrated_old = Some(existing);
        }
        if state.ip_to_domain.len() >= state.capacity {
            state.evict_oldest();
        }

        let (_, count) = zone_slot_bounds(zone);
        let start_slot = (fnv1a_64(key.as_bytes()) % u64::from(count)) as u32;
        let mut chosen = slot_to_fake_ipv4_in_zone(zone, start_slot);
        for probe in 0..count {
            let candidate = slot_to_fake_ipv4_in_zone(zone, start_slot + probe);
            if state.ip_to_domain.peek(&candidate).is_none() {
                chosen = candidate;
                break;
            }
        }
        let key = Arc::<str>::from(key);
        state.domain_to_ip.insert(Arc::clone(&key), chosen);
        state.ip_to_domain.insert(chosen, key);
        (chosen, migrated_old)
    }

    /// Self-heals a Fake-IP mapping from a verified TLS SNI / HTTP `Host` header when an app
    /// reconnects to a cached `198.19.x.y` address across VPN restarts or LRU eviction.
    pub fn bind_healed(&self, ip: Ipv4Addr, domain: &str) {
        if !Self::is_fake_ip(IpAddr::V4(ip)) {
            return;
        }
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(old_domain) = state.ip_to_domain.peek(&ip)
            && old_domain.eq_ignore_ascii_case(domain)
        {
            return;
        }
        let key = if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            Arc::<str>::from(domain.to_ascii_lowercase())
        } else {
            Arc::<str>::from(domain)
        };
        if state.ip_to_domain.len() >= state.capacity && state.ip_to_domain.peek(&ip).is_none() {
            state.evict_oldest();
        }
        if let Some(prev_domain) = state.ip_to_domain.insert(ip, Arc::clone(&key))
            && state.domain_to_ip.get(&prev_domain) == Some(&ip)
        {
            state.domain_to_ip.remove(&prev_domain);
        }
        // Only the flow's own address is rebound. A live address the domain already has (handed
        // out by DNS to other clients) keeps working; it stays the domain's canonical address.
        let has_live_ip = state
            .domain_to_ip
            .get(&key)
            .is_some_and(|prev| *prev != ip && state.ip_to_domain.peek(prev) == Some(&key));
        if !has_live_ip {
            state.domain_to_ip.insert(key, ip);
        }
    }

    fn with_mapping<T>(&self, ip: IpAddr, f: impl FnOnce(&Arc<str>) -> T) -> Option<T> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        if !Self::is_fake_ip(ip) {
            return None;
        }
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.ip_to_domain.get(&v4).map(|name| f(name))
    }

    /// Check and touch a live mapping without copying the name.
    #[must_use]
    pub fn has_mapping(&self, ip: IpAddr) -> bool {
        self.with_mapping(ip, |_| ()).is_some()
    }

    /// Retain the current name across eviction or rebinding without holding the pool lock.
    #[must_use]
    pub fn lookup_shared(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.with_mapping(ip, Arc::clone)
    }

    /// Reverse-resolves a `198.19.0.0/16` address back to its original hostname.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.lookup_shared(ip).map(|domain| domain.to_string())
    }
}

/// Real-IP DNS association match result (matching `PacketDNSAssociations.swift`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAssociationMatch {
    Unknown,
    Unique(String),
    Ambiguous,
}

/// Bounded 4096-entry real-IP → domain hint table populated from validated real DNS answers.
#[derive(Debug, Default)]
pub struct PacketDnsAssociations {
    generation: AtomicU64,
    records: Mutex<AssociationTable>,
}

const MAX_ASSOCIATED_IPS: usize = 4096;
const MAX_DOMAINS_PER_IP: usize = 32;

#[derive(Debug, Default)]
struct AssociationTable {
    records: HashMap<IpAddr, HashMap<String, Instant>>,
    /// Min-heap of `(latest deadline, ip)`, pushed whenever an address's latest deadline
    /// changes. An entry is current only while it still equals that address's latest
    /// deadline; older ones are skipped when popped. Lets expiry and capacity eviction take
    /// the earliest-expiring addresses without sweeping and sorting all 4096 of them.
    by_expiry: BinaryHeap<Reverse<(Instant, IpAddr)>>,
}

fn latest_deadline(domains: &HashMap<String, Instant>) -> Option<Instant> {
    domains.values().copied().max()
}

impl AssociationTable {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.records.len()
    }

    fn is_current(&self, deadline: Instant, ip: IpAddr) -> bool {
        self.records.get(&ip).and_then(latest_deadline) == Some(deadline)
    }

    /// Drops every address whose hostnames have all expired.
    fn purge_expired(&mut self, now: Instant) {
        while let Some(&Reverse((deadline, ip))) = self.by_expiry.peek() {
            if deadline > now {
                break;
            }
            self.by_expiry.pop();
            if self.is_current(deadline, ip) {
                self.records.remove(&ip);
            }
        }
    }

    /// Removes the `count` addresses whose latest deadline is earliest.
    fn evict_earliest(&mut self, count: usize) {
        let mut evicted = 0;
        while evicted < count {
            let Some(Reverse((deadline, ip))) = self.by_expiry.pop() else {
                break;
            };
            if self.is_current(deadline, ip) {
                self.records.remove(&ip);
                evicted += 1;
            }
        }
    }

    /// Rebuilds the heap once outdated entries outnumber the live ones.
    fn compact(&mut self) {
        if self.by_expiry.len() > 2 * self.records.len() + 1024 {
            self.by_expiry = self
                .records
                .iter()
                .filter_map(|(&ip, domains)| latest_deadline(domains).map(|d| Reverse((d, ip))))
                .collect();
        }
    }
}

impl PacketDnsAssociations {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AssociationTable> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn clear(&self) {
        let mut table = self.lock();
        table.records.clear();
        table.by_expiry.clear();
    }

    /// Capture before DNS work that might finish on a different network.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Invalidate earlier publishers under the same lock used for admission.
    /// Plain memory relief may still clear records without canceling queries.
    pub fn on_network_change(&self) {
        let mut table = self.lock();
        self.generation.fetch_add(1, Ordering::AcqRel);
        table.records.clear();
        table.by_expiry.clear();
    }

    pub fn lookup(&self, ip: IpAddr) -> DnsAssociationMatch {
        self.lookup_at(Instant::now(), ip)
    }

    fn lookup_at(&self, now: Instant, ip: IpAddr) -> DnsAssociationMatch {
        let mut table = self.lock();
        let Some(entry) = table.records.get_mut(&ip) else {
            return DnsAssociationMatch::Unknown;
        };
        entry.retain(|_, &mut expiry| expiry > now);
        if entry.is_empty() {
            table.records.remove(&ip);
            return DnsAssociationMatch::Unknown;
        }
        if entry.len() > 1 {
            return DnsAssociationMatch::Ambiguous;
        }
        entry
            .keys()
            .next()
            .cloned()
            .map_or(DnsAssociationMatch::Unknown, DnsAssociationMatch::Unique)
    }

    pub fn admit(&self, addresses: &HashMap<IpAddr, u32>, domain: &str) -> bool {
        self.admit_for_generation(addresses, domain, self.generation())
    }

    /// Reject an old answer even if a network handoff raced its parsing.
    pub fn admit_for_generation(
        &self,
        addresses: &HashMap<IpAddr, u32>,
        domain: &str,
        generation: u64,
    ) -> bool {
        self.admit_for_generation_at(Instant::now(), addresses, domain, generation)
    }

    #[cfg(test)]
    fn admit_at(&self, now: Instant, addresses: &HashMap<IpAddr, u32>, domain: &str) -> bool {
        self.admit_for_generation_at(now, addresses, domain, self.generation())
    }

    fn admit_for_generation_at(
        &self,
        now: Instant,
        addresses: &HashMap<IpAddr, u32>,
        domain: &str,
        generation: u64,
    ) -> bool {
        // RFC 2181 §8: a TTL with the most significant bit set is treated as zero.
        let sanitized: HashMap<IpAddr, u32>;
        let addresses = if addresses.values().any(|&ttl| ttl > i32::MAX as u32) {
            sanitized = addresses
                .iter()
                .map(|(&ip, &ttl)| (ip, if ttl > i32::MAX as u32 { 0 } else { ttl }))
                .collect();
            &sanitized
        } else {
            addresses
        };
        let mut table = self.lock();
        if generation != self.generation() {
            return false;
        }
        // Expired addresses would only be swept once the table nears capacity; dropping them
        // as they expire leaves the same addresses visible and keeps that sweep off the
        // DNS reply path.
        table.purge_expired(now);
        let released = addresses
            .iter()
            .filter(|&(ip, &ttl)| ttl == 0 && table.records.contains_key(ip))
            .count();
        let added = addresses
            .iter()
            .filter(|&(ip, &ttl)| ttl > 0 && !table.records.contains_key(ip))
            .count();
        let projected = table.records.len().saturating_sub(released) + added;
        if projected > MAX_ASSOCIATED_IPS {
            // Evict the earliest-expiring IP entries so real-IP DNS lookups NEVER degrade
            // into SERVFAIL after long browsing sessions with many domestic DIRECT domains.
            let to_evict = (projected - MAX_ASSOCIATED_IPS)
                .saturating_add(64)
                .min(table.records.len());
            table.evict_earliest(to_evict);
        }
        let AssociationTable {
            records, by_expiry, ..
        } = &mut *table;
        for (&ip, &ttl) in addresses {
            if ttl == 0 {
                records.remove(&ip);
            } else {
                let entry = records.entry(ip).or_default();
                entry.retain(|_, &mut exp| exp > now);
                let before = latest_deadline(entry);
                let deadline = now + Duration::from_secs(u64::from(ttl));
                if let Some(prev) = entry.get_mut(domain) {
                    *prev = (*prev).max(deadline);
                } else if entry.len() < MAX_DOMAINS_PER_IP {
                    entry.insert(domain.to_owned(), deadline);
                }
                // Shared Anycast/CDN IPs with >=32 live hostnames are already `Ambiguous`;
                // keep the cap bounded without rejecting the DNS reply with SERVFAIL.
                let after = latest_deadline(entry);
                if let Some(latest) = after
                    && after != before
                {
                    by_expiry.push(Reverse((latest, ip)));
                }
            }
        }
        table.compact();
        true
    }
}

/// Per-direction packet accounting matching `PacketPlaneDirection` JSON schema.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketPlaneDirection {
    pub packets: u64,
    pub bytes: u64,
    pub max_bytes: usize,
    pub ipv4: u64,
    pub ipv6: u64,
    pub tcp: u64,
    pub udp: u64,
}

impl PacketPlaneDirection {
    pub fn record(&mut self, packet: &[u8]) {
        self.packets = self.packets.wrapping_add(1);
        self.bytes = self.bytes.wrapping_add(packet.len() as u64);
        self.max_bytes = self.max_bytes.max(packet.len());
        let Some(&first) = packet.first() else {
            return;
        };
        let mut proto = match first >> 4 {
            4 => {
                self.ipv4 = self.ipv4.wrapping_add(1);
                if packet.len() < 20 {
                    return;
                }
                packet[9]
            }
            6 => {
                self.ipv6 = self.ipv6.wrapping_add(1);
                if packet.len() < 40 {
                    return;
                }
                let mut p = packet[6];
                let mut pos = 40usize;
                for _ in 0..8 {
                    if !matches!(p, 0 | 43 | 44 | 51 | 60) {
                        break;
                    }
                    if pos + 2 > packet.len() {
                        return;
                    }
                    let len = match p {
                        44 => 8,
                        51 => (usize::from(packet[pos + 1]) + 2) * 4,
                        _ => (usize::from(packet[pos + 1]) + 1) * 8,
                    };
                    if pos + len > packet.len() {
                        return;
                    }
                    p = packet[pos];
                    pos += len;
                }
                p
            }
            _ => return,
        };
        if proto == 6 {
            self.tcp = self.tcp.wrapping_add(1);
        } else if proto == 17 {
            self.udp = self.udp.wrapping_add(1);
        }
        let _ = &mut proto;
    }
}

/// Full packet-plane diagnostic snapshot matching `PacketPlaneCounters.swift` JSON keys.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketPlaneCounters {
    pub mtu: usize,
    pub input: PacketPlaneDirection,
    pub output: PacketPlaneDirection,
    pub system_read_batches: u64,
    pub system_write_batches: u64,
    pub input_oversize_drops: u64,
    pub output_oversize_drops: u64,
    #[serde(rename = "mappedQUICInitials")]
    pub mapped_quic_initials: u64,
    #[serde(rename = "attributedMappedQUICInitials")]
    pub attributed_mapped_quic_initials: u64,
    pub quic_initial_refusals: u64,
    pub invalid_input_drops: u64,
    pub system_write_failures: u64,
    pub bridge_send_retries: u64,
    pub bridge_send_failures: u64,
    pub bridge_congestion_drops: u64,
    pub stack_max_output_bytes: usize,
    pub socket_send_buffer: usize,
    pub socket_receive_buffer: usize,
}

impl PacketPlaneCounters {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            input: PacketPlaneDirection::default(),
            output: PacketPlaneDirection::default(),
            system_read_batches: 0,
            system_write_batches: 0,
            input_oversize_drops: 0,
            output_oversize_drops: 0,
            mapped_quic_initials: 0,
            attributed_mapped_quic_initials: 0,
            quic_initial_refusals: 0,
            invalid_input_drops: 0,
            system_write_failures: 0,
            bridge_send_retries: 0,
            bridge_send_failures: 0,
            bridge_congestion_drops: 0,
            stack_max_output_bytes: 0,
            socket_send_buffer: 0,
            socket_receive_buffer: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_dns_and_fake_ip_roundtrip() {
        let req = DnsRequest::build_query("www.google.com", 1, 0x2244).unwrap();
        let pkt = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            53123,
            IpAddr::V4(TUNNEL_DNS_V4),
            53,
            &req.raw,
        )
        .unwrap();
        assert!(is_reserved_dns_destination(&pkt));

        let dgram = VirtualDnsDatagram::parse(&pkt, 1500).unwrap();
        assert_eq!(dgram.request.name, "www.google.com");
        assert_eq!(dgram.client_port, 53123);

        let pool = FakeIpPool::new(16);
        let fake = pool.allocate("www.google.com");
        assert!(FakeIpPool::is_fake_ip(IpAddr::V4(fake)));
        assert_eq!(
            pool.lookup(IpAddr::V4(fake)).as_deref(),
            Some("www.google.com")
        );

        let reply_dns = dgram.request.build_response(&[(&fake.octets(), 60)], 0);
        let reply_ip = dgram.envelope(&reply_dns).unwrap();
        let parsed = parse_udp_ip_packet(&reply_ip).unwrap();
        assert_eq!(parsed.src_port, 53);
        assert_eq!(parsed.dst_port, 53123);
        dgram.request.validate_response(parsed.payload).unwrap();
    }

    #[test]
    fn detects_quic_initial_and_synthesizes_icmp_unreachable() {
        let mut quic = vec![0u8; 1200];
        quic[0] = 0xC0; // Long header + fixed bit + Initial (v1)
        quic[1..5].copy_from_slice(&1u32.to_be_bytes());
        quic[5] = 8; // DCID len
        quic[14] = 0; // SCID len
        quic[15] = 0; // token len varint = 0
        quic[16] = 0x40; // 2-byte varint length = 64
        quic[17] = 64;
        let pkt = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            55000,
            IpAddr::V4(Ipv4Addr::new(198, 19, 0, 7)),
            443,
            &quic,
        )
        .unwrap();

        let initial = QuicInitial::detect(&pkt).unwrap();
        assert_eq!(
            initial.destination,
            IpAddr::V4(Ipv4Addr::new(198, 19, 0, 7))
        );
        let icmp = initial.port_unreachable(&pkt);
        assert_eq!(icmp[0] >> 4, 4);
        assert_eq!(icmp[9], 1); // ICMP
        assert_eq!(icmp[20], 3); // Dest Unreachable
        assert_eq!(icmp[21], 3); // Port Unreachable
        assert_eq!(internet_checksum(&[&icmp[..20]]), 0);
        assert_eq!(internet_checksum(&[&icmp[20..]]), 0);
    }

    #[test]
    fn deterministic_fake_ip_and_sni_self_healing_across_restarts() {
        let pool_before_restart = FakeIpPool::default();
        let pool_after_restart = FakeIpPool::default();

        // Same domain hashes to the exact same Fake-IP across VPN restarts with zero disk I/O!
        let ip1 = pool_before_restart.allocate("www.google.com");
        let ip2 = pool_after_restart.allocate("WWW.GOOGLE.COM");
        assert_eq!(ip1, ip2);

        // Self-healing restores missing or mismatched cached Fake-IP mappings via SNI.
        let cached_ip = Ipv4Addr::new(198, 19, 42, 77);
        assert!(pool_after_restart.lookup(IpAddr::V4(cached_ip)).is_none());
        pool_after_restart.bind_healed(cached_ip, "api.openai.com");
        assert_eq!(
            pool_after_restart.lookup(IpAddr::V4(cached_ip)).as_deref(),
            Some("api.openai.com")
        );
        // Re-healing on eviction/mismatch updates cleanly without leaving stale reverse pointers.
        pool_after_restart.bind_healed(cached_ip, "claude.ai");
        assert_eq!(
            pool_after_restart.lookup(IpAddr::V4(cached_ip)).as_deref(),
            Some("claude.ai")
        );
    }

    #[test]
    fn late_dns_answer_cannot_restore_an_association_after_handoff() {
        let table = PacketDnsAssociations::new();
        let ip = IpAddr::from([192, 0, 2, 14]);
        let addresses = HashMap::from([(ip, 60)]);
        let before = table.generation();
        table.clear();
        assert!(table.admit_for_generation(&addresses, "before.test", before));
        table.on_network_change();
        assert_eq!(table.lookup(ip), DnsAssociationMatch::Unknown);
        assert!(!table.admit_for_generation(&addresses, "before.test", before));
        assert!(table.admit_for_generation(&addresses, "after.test", table.generation()));
        assert!(!table.admit_for_generation(&HashMap::from([(ip, 0)]), "before.test", before));
        assert_eq!(
            table.lookup(ip),
            DnsAssociationMatch::Unique("after.test".into())
        );
    }

    #[test]
    fn dns_associations_never_servfail_on_cdn_fanout_or_capacity() {
        let assoc = PacketDnsAssociations::new();
        let shared_cdn = IpAddr::V4(Ipv4Addr::new(104, 18, 1, 1));
        for i in 0..64 {
            let mut m = HashMap::new();
            m.insert(shared_cdn, 300);
            assert!(
                assoc.admit(&m, &format!("s{i}.cdn.example")),
                "shared CDN IP fanout must not cause SERVFAIL at host {i}"
            );
        }
        assert_eq!(assoc.lookup(shared_cdn), DnsAssociationMatch::Ambiguous);

        for i in 0..4200u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                203,
                0,
                ((i >> 8) & 0xFF) as u8,
                (i & 0xFF) as u8,
            ));
            let mut m = HashMap::new();
            m.insert(ip, 300);
            assert!(
                assoc.admit(&m, &format!("h{i}.direct.example")),
                "capacity overflow must evict oldest instead of SERVFAIL at {i}"
            );
        }
        assert!(assoc.records.lock().unwrap().len() <= 4096);
    }

    #[test]
    fn icmp_echo_reply_and_packet_too_big_checksums() {
        // 1. ICMPv4 Echo Request to Fake-IP 198.19.0.42 -> valid Echo Reply
        let mut req = vec![0u8; 32];
        req[0] = 0x45;
        req[2..4].copy_from_slice(&32u16.to_be_bytes());
        req[8] = 64;
        req[9] = 1; // ICMP
        req[12..16].copy_from_slice(&TUNNEL_CLIENT_V4.octets());
        req[16..20].copy_from_slice(&[198, 19, 0, 42]);
        let ip_sum = internet_checksum(&[&req[..20]]);
        req[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        req[20] = 8; // Echo Request
        req[24..28].copy_from_slice(&[0x12, 0x34, 0x00, 0x01]);
        req[28..32].copy_from_slice(b"ping");
        let icmp_sum = internet_checksum(&[&req[20..]]);
        req[22..24].copy_from_slice(&icmp_sum.to_be_bytes());

        let reply = reply_icmp_echo(&req).expect("Fake-IP ICMP ping should reply");
        assert_eq!(reply[20], 0); // Echo Reply
        assert_eq!(&reply[12..16], &[198, 19, 0, 42]);
        assert_eq!(&reply[16..20], &TUNNEL_CLIENT_V4.octets());
        assert_eq!(&reply[28..32], b"ping");
        assert_eq!(internet_checksum(&[&reply[..20]]), 0);
        assert_eq!(internet_checksum(&[&reply[20..]]), 0);

        // 2. Oversized IPv4 packet -> RFC 1191 Fragmentation Needed carrying MTU 1400
        let ptb4 = icmp_packet_too_big(&req, 1400).unwrap();
        assert_eq!(ptb4[9], 1);
        assert_eq!(ptb4[20], 3); // Dest Unreachable
        assert_eq!(ptb4[21], 4); // Fragmentation Needed
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1400);
        assert_eq!(internet_checksum(&[&ptb4[..20]]), 0);
        assert_eq!(internet_checksum(&[&ptb4[20..]]), 0);

        // 3. Oversized IPv6 packet -> RFC 4443 Packet Too Big carrying MTU 1400
        let mut v6 = vec![0u8; 64];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&24u16.to_be_bytes());
        v6[6] = 17;
        v6[7] = 64;
        v6[8..24].copy_from_slice(&TUNNEL_CLIENT_V6.octets());
        v6[24..40].copy_from_slice(&TUNNEL_DNS_V6.octets());
        let ptb6 = icmp_packet_too_big(&v6, 1400).unwrap();
        assert_eq!(ptb6[6], 58); // ICMPv6
        assert_eq!(ptb6[40], 2); // Packet Too Big
        assert_eq!(
            u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
            1400
        );
        assert_eq!(
            transport_checksum(
                IpAddr::V6(TUNNEL_DNS_V6),
                IpAddr::V6(TUNNEL_CLIENT_V6),
                58,
                &ptb6[40..]
            ),
            0
        );
    }

    #[test]
    fn accepted_udp_reply_is_borrowed_but_truncation_and_errors_replace_the_wire() {
        let req = DnsRequest::build_query("wire.bench.example", 1, 314).unwrap();
        let mut dg = VirtualDnsDatagram {
            client_ip: TUNNEL_CLIENT_V4.into(),
            server_ip: TUNNEL_DNS_V4.into(),
            client_port: 9000,
            request: req,
            udp_limit: 512,
        };
        let wire = dg
            .request
            .build_address_response([Ipv4Addr::new(192, 0, 2, 2).into()], 60);
        let hints = PacketDnsAssociations::new();
        assert!(matches!(
            dg.checked_udp_reply(&wire, &hints, true),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(dg.prepare_udp_reply(&wire, &hints, true), wire);
        assert_eq!(
            dg.checked_udp_reply(&wire[..8], &hints, true),
            dg.request.servfail()
        );
        dg.udp_limit = wire.len() - 1;
        assert_eq!(
            dg.checked_udp_reply(&wire, &hints, true),
            dg.request.short_reply(true)
        );
        assert_eq!(
            dg.checked_udp_reply(&wire, &hints, false),
            dg.request.servfail()
        );
    }

    #[test]
    fn healing_keeps_the_fake_ip_queue_exact_and_bounded() {
        // The pool's minimum capacity is 16.
        let pool = FakeIpPool::new(16);
        let a = pool.allocate("a.example");
        let first_other = pool.allocate("b0.example");
        for i in 1..15 {
            pool.allocate(&format!("b{i}.example"));
        }
        for i in 0..100 {
            pool.bind_healed(a, if i % 2 == 0 { "c.example" } else { "d.example" });
        }
        {
            let state = pool.inner.lock().unwrap();
            assert_eq!(state.ip_to_domain.len(), state.capacity);
            assert_eq!(state.domain_to_ip.len(), state.capacity);
            assert_eq!(state.ip_to_domain.peek(&a).unwrap().as_ref(), "d.example");
        }
        // `a` was healed last, so the next allocation evicts `b0`, not the fresh binding.
        pool.allocate("e.example");
        assert_eq!(pool.lookup(IpAddr::V4(a)).as_deref(), Some("d.example"));
        assert_ne!(
            pool.lookup(IpAddr::V4(first_other)).as_deref(),
            Some("b0.example")
        );
    }

    #[test]
    fn fake_ip_in_use_survives_eviction_and_heal_only_rebinds_the_flows_own_address() {
        let pool = FakeIpPool::new(16);
        // Connections keep hitting the address while DNS is never re-queried.
        let hot = pool.allocate("hot.example");
        for i in 0..200 {
            pool.allocate(&format!("cold{i}.example"));
            assert_eq!(pool.lookup(IpAddr::V4(hot)).as_deref(), Some("hot.example"));
        }

        // A flow to `a`'s address carrying SNI `b` must not strip `b`'s own address.
        let pool = FakeIpPool::new(64);
        let ip_b = pool.allocate("b.example");
        let ip_a = pool.allocate("a.example");
        pool.bind_healed(ip_a, "b.example");
        assert_eq!(pool.lookup(IpAddr::V4(ip_a)).as_deref(), Some("b.example"));
        assert_eq!(pool.lookup(IpAddr::V4(ip_b)).as_deref(), Some("b.example"));
        assert_eq!(pool.allocate("b.example"), ip_b);
        let state = pool.inner.lock().unwrap();
        assert_eq!(state.ip_to_domain.len(), 2);
        assert_eq!(state.domain_to_ip.len(), 1);
        assert_eq!(state.domain_to_ip.get("b.example"), Some(&ip_b));
    }

    #[test]
    fn fake_ip_capacity_never_exceeds_a_zone() {
        let pool = FakeIpPool::new(65_000);
        let cap = pool.inner.lock().unwrap().capacity;
        assert!(cap < FAKE_IP_NORMAL_COUNT.min(FAKE_IP_REJECT_COUNT) as usize);
    }

    #[test]
    fn fake_ip_checks_touch_lru_and_shared_names_survive_rebinding() {
        let pool = FakeIpPool::new(16);
        let hot = pool.allocate("first.example");
        let cold = pool.allocate("second.example");
        for i in 0..14 {
            pool.allocate(&format!("cold{i}.example"));
        }
        assert!(pool.has_mapping(hot.into()));
        pool.allocate("overflow.example");
        assert!(!pool.has_mapping(cold.into()));
        let before = pool.lookup_shared(hot.into()).unwrap();
        pool.bind_healed(hot, "FIRST.example");
        assert!(Arc::ptr_eq(
            &before,
            &pool.lookup_shared(hot.into()).unwrap()
        ));
        pool.bind_healed(hot, "New.example");
        assert_eq!(&*before, "first.example");
        assert_eq!(pool.lookup(hot.into()).as_deref(), Some("new.example"));
        assert_eq!(pool.allocate("new.example"), hot);
        assert!(!pool.has_mapping("198.18.0.1".parse().unwrap()));
        assert!(!pool.has_mapping("::1".parse().unwrap()));
    }

    #[test]
    fn fake_ip_eviction_is_least_recently_used() {
        let pool = FakeIpPool::new(16);
        let hot = pool.allocate("hot.example");
        for i in 0..200 {
            pool.allocate(&format!("cold{i}.example"));
            // Re-queried on every step: an LRU keeps it, a FIFO would evict it after 16 names.
            assert_eq!(pool.allocate("hot.example"), hot);
        }
        assert_eq!(pool.lookup(IpAddr::V4(hot)).as_deref(), Some("hot.example"));
        let state = pool.inner.lock().unwrap();
        assert_eq!(state.ip_to_domain.len(), 16);
        assert!(state.domain_to_ip.len() <= state.capacity);
    }

    #[test]
    fn ttl_with_the_sign_bit_set_counts_as_zero() {
        let assoc = PacketDnsAssociations::new();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(assoc.admit(&HashMap::from([(ip, 0x8000_0000)]), "x.example"));
        assert!(matches!(assoc.lookup(ip), DnsAssociationMatch::Unknown));
    }

    #[test]
    fn fake_ip_static_partition_zones_and_hot_reload_migration() {
        let pool = FakeIpPool::new(16);
        let normal_ip = pool.allocate_in_zone("www.example.com", FakeIpZone::Normal);
        assert_eq!(
            FakeIpPool::zone_of(IpAddr::V4(normal_ip)),
            Some(FakeIpZone::Normal)
        );
        assert!(!FakeIpPool::is_reject_quic_fake_ip(IpAddr::V4(normal_ip)));
        assert!(normal_ip.octets()[2] < 128);

        let reject_ip = pool.allocate_in_zone("www.youtube.com", FakeIpZone::RejectQuic);
        assert_eq!(
            FakeIpPool::zone_of(IpAddr::V4(reject_ip)),
            Some(FakeIpZone::RejectQuic)
        );
        assert!(FakeIpPool::is_reject_quic_fake_ip(IpAddr::V4(reject_ip)));
        assert!(reject_ip.octets()[2] >= 128);

        // Deterministic across restarts in both halves
        let pool2 = FakeIpPool::new(16);
        assert_eq!(
            pool2.allocate_in_zone("www.example.com", FakeIpZone::Normal),
            normal_ip
        );
        assert_eq!(
            pool2.allocate_in_zone("www.youtube.com", FakeIpZone::RejectQuic),
            reject_ip
        );

        // Rule hot-reload moves `www.youtube.com` from RejectQuic -> Normal:
        // DNS moves immediately to Normal half while old RejectQuic IP stays reverse-resolvable.
        let (migrated_normal, old_opt) =
            pool.allocate_in_zone_migrating("www.youtube.com", FakeIpZone::Normal);
        assert_eq!(old_opt, Some(reject_ip));
        assert_eq!(
            FakeIpPool::zone_of(IpAddr::V4(migrated_normal)),
            Some(FakeIpZone::Normal)
        );
        assert_ne!(migrated_normal, reject_ip);
        assert_eq!(
            pool.lookup(IpAddr::V4(migrated_normal)).as_deref(),
            Some("www.youtube.com")
        );
        assert_eq!(
            pool.lookup(IpAddr::V4(reject_ip)).as_deref(),
            Some("www.youtube.com")
        );

        // Fill capacity so the older `reject_ip` gets LRU-evicted while keeping `migrated_normal` hot:
        // evicting `reject_ip` MUST NOT erase `domain_to_ip["www.youtube.com"] -> migrated_normal`!
        for i in 0..20 {
            let _ = pool.allocate_in_zone(&format!("fill{i}.example"), FakeIpZone::Normal);
            let (cur, old2) =
                pool.allocate_in_zone_migrating("www.youtube.com", FakeIpZone::Normal);
            assert_eq!(cur, migrated_normal);
            assert_eq!(old2, None);
        }
        assert!(pool.lookup(IpAddr::V4(reject_ip)).is_none());
        assert_eq!(
            pool.lookup(IpAddr::V4(migrated_normal)).as_deref(),
            Some("www.youtube.com")
        );
    }

    #[test]
    fn heap_indexed_associations_match_the_sweeping_table() {
        let fast = PacketDnsAssociations::new();
        let reference = ReferenceAssociations::default();
        let mut seed = 0x2f6b_1c3d_94e5_a7b9_u64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let ip = |i: u64| IpAddr::V4(Ipv4Addr::from(0x0b00_0000 | u32::try_from(i).unwrap()));
        let domains: Vec<String> = (0..40).map(|i| format!("d{i}.example")).collect();
        let base = Instant::now();
        // Microsecond clock steps keep every deadline distinct, so "earliest expiring" is
        // never a tie that the two tables could break differently.
        let mut clock_us = 0u64;
        let mut evictions = 0usize;
        for round in 0..30_000u64 {
            clock_us += 1 + next(3);
            if next(4_000) == 0 {
                clock_us += next(400) * 1_000_000 + 1;
            }
            let now = base + Duration::from_micros(clock_us);
            let mut answer = HashMap::new();
            for _ in 0..=next(4) {
                let ttl = match next(20) {
                    0 => 0,
                    1 => u32::MAX - u32::try_from(next(5)).unwrap(),
                    _ => 1 + u32::try_from(next(600)).unwrap(),
                };
                answer.insert(ip(next(6_000)), ttl);
            }
            let domain = &domains[usize::try_from(next(40)).unwrap()];
            let before = fast.lock().len();
            assert_eq!(
                fast.admit_at(now, &answer, domain),
                reference.admit(now, &answer, domain)
            );
            evictions += usize::from(fast.lock().len() + 32 < before);
            for _ in 0..3 {
                let probe = ip(next(6_000));
                assert_eq!(
                    fast.lookup_at(now, probe),
                    reference.lookup(now, probe),
                    "round {round}"
                );
            }
        }
        let now = base + Duration::from_micros(clock_us);
        for i in 0..6_000 {
            assert_eq!(fast.lookup_at(now, ip(i)), reference.lookup(now, ip(i)));
        }
        assert!(fast.lock().len() <= MAX_ASSOCIATED_IPS);
        assert!(
            evictions > 10,
            "capacity eviction ran only {evictions} times"
        );
    }

    /// The previous sweep-and-sort implementation, with an injectable clock.
    #[derive(Debug, Default)]
    struct ReferenceAssociations {
        records: Mutex<HashMap<IpAddr, HashMap<String, Instant>>>,
    }

    impl ReferenceAssociations {
        fn lookup(&self, now: Instant, ip: IpAddr) -> DnsAssociationMatch {
            let mut map = self
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = map.get_mut(&ip) else {
                return DnsAssociationMatch::Unknown;
            };
            entry.retain(|_, &mut expiry| expiry > now);
            if entry.is_empty() {
                map.remove(&ip);
                return DnsAssociationMatch::Unknown;
            }
            if entry.len() > 1 {
                return DnsAssociationMatch::Ambiguous;
            }
            entry
                .keys()
                .next()
                .cloned()
                .map_or(DnsAssociationMatch::Unknown, DnsAssociationMatch::Unique)
        }

        fn admit(&self, now: Instant, addresses: &HashMap<IpAddr, u32>, domain: &str) -> bool {
            // RFC 2181 §8: a TTL with the most significant bit set is treated as zero.
            let sanitized: HashMap<IpAddr, u32>;
            let addresses = if addresses.values().any(|&ttl| ttl > i32::MAX as u32) {
                sanitized = addresses
                    .iter()
                    .map(|(&ip, &ttl)| (ip, if ttl > i32::MAX as u32 { 0 } else { ttl }))
                    .collect();
                &sanitized
            } else {
                addresses
            };
            let mut map = self
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cacheable_count = addresses.values().filter(|&&ttl| ttl > 0).count();
            if map.len() + cacheable_count > 4096 {
                map.retain(|_, domains| {
                    domains.retain(|_, &mut exp| exp > now);
                    !domains.is_empty()
                });
            }
            let released = addresses
                .iter()
                .filter(|&(ip, &ttl)| ttl == 0 && map.contains_key(ip))
                .count();
            let added = addresses
                .iter()
                .filter(|&(ip, &ttl)| ttl > 0 && !map.contains_key(ip))
                .count();
            let projected = map.len().saturating_sub(released) + added;
            if projected > 4096 {
                // Evict the earliest-expiring IP entries so real-IP DNS lookups NEVER degrade
                // into SERVFAIL after long browsing sessions with many domestic DIRECT domains.
                let to_evict = (projected - 4096).saturating_add(64).min(map.len());
                let mut by_expiry: Vec<(IpAddr, Instant)> = map
                    .iter()
                    .map(|(&ip, domains)| {
                        let latest = domains.values().copied().max().unwrap_or(now);
                        (ip, latest)
                    })
                    .collect();
                by_expiry.sort_unstable_by_key(|&(_, exp)| exp);
                for (ip, _) in by_expiry.into_iter().take(to_evict) {
                    map.remove(&ip);
                }
            }
            for (&ip, &ttl) in addresses {
                if ttl == 0 {
                    map.remove(&ip);
                } else {
                    let entry = map.entry(ip).or_default();
                    entry.retain(|_, &mut exp| exp > now);
                    let deadline = now + Duration::from_secs(u64::from(ttl));
                    if let Some(prev) = entry.get_mut(domain) {
                        *prev = (*prev).max(deadline);
                    } else if entry.len() < 32 {
                        entry.insert(domain.to_owned(), deadline);
                    }
                    // Shared Anycast/CDN IPs with >=32 live hostnames are already `Ambiguous`;
                    // keep the cap bounded without rejecting the DNS reply with SERVFAIL.
                }
            }
            true
        }
    }
}
