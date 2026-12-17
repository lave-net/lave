//! RFC 1035 DNS wire parser, validator, answer extractor, and response synthesizer
//! with compression pointer loop protection and EDNS0 OPT handling.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::KernelError;
use crate::domain::Domain;

const MAX_POINTER_HOPS: usize = 16;

/// Decoded first question of a DNS query packet (legacy minimal view).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub transaction_id: u16,
    pub domain: Domain,
    pub qtype: u16,
    pub qclass: u16,
}

/// Errors returned by strict DNS wire parsing and validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DnsWireError {
    #[error("malformed DNS packet")]
    Malformed,
    #[error("truncated DNS response (TC=1)")]
    Truncated,
    #[error("upstream DNS error")]
    Upstream,
}

/// Extracted address answer from a validated DNS response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub addresses: Vec<IpAddr>,
    pub ttl: u32,
    /// Wire RCODE (`0` = NOERROR / NODATA, `3` = NXDOMAIN) for accurate single-query negative caching.
    pub rcode: u8,
}

/// Full parsed DNS query preserving original wire bytes and EDNS0 parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRequest {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub question_end: usize,
    pub advertised_udp_size: usize,
    pub used_edns: bool,
    pub raw: Vec<u8>,
}

impl DnsRequest {
    /// Builds a fresh standard RD=1 IN query for `(name, qtype)` with the given transaction ID.
    pub fn build_query(name: &str, qtype: u16, id: u16) -> Result<Self, DnsWireError> {
        let lower = Domain::normalize_cow(name)
            .map_err(|_| DnsWireError::Malformed)?
            .into_owned();

        let mut raw = Vec::with_capacity(lower.len() + 29);
        raw.extend_from_slice(&id.to_be_bytes());
        // RD=1, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=1 (EDNS0 OPT 1232B prevents UDP TC fallback)
        raw.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        for label in lower.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsWireError::Malformed);
            }
            raw.push(label.len() as u8);
            raw.extend_from_slice(label.as_bytes());
        }
        raw.push(0);
        raw.extend_from_slice(&qtype.to_be_bytes());
        raw.extend_from_slice(&1u16.to_be_bytes()); // IN
        let question_end = raw.len();
        // RFC 6891 OPT pseudo-RR: root(0), type=41(OPT), class=1232 (flag-day UDP payload), ttl=0, rdlen=0
        raw.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);

        Ok(Self {
            id,
            name: lower,
            qtype,
            question_end,
            advertised_udp_size: 1232,
            used_edns: true,
            raw,
        })
    }

    /// Parses and strictly validates an incoming DNS query wire packet (including EDNS0 OPT).
    pub fn parse_wire(packet: &[u8]) -> Result<Self, DnsWireError> {
        if packet.len() < 17 || packet.len() > 65_535 {
            return Err(DnsWireError::Malformed);
        }
        // QR must be 0, opcode must be 0 (standard query)
        if (packet[2] & 0xF8) != 0 {
            return Err(DnsWireError::Malformed);
        }
        let qdcount = read_u16(packet, 4);
        let answer_count = read_u16(packet, 6);
        let authority_count = read_u16(packet, 8);
        let additional_count = read_u16(packet, 10);
        if qdcount != 1 || answer_count != 0 || authority_count != 0 {
            return Err(DnsWireError::Malformed);
        }

        let mut cursor = 12usize;
        let name = decode_wire_name(packet, &mut cursor, false)?;
        // `decode_wire_name` already caps the name at 255 wire bytes (a 253-character name).
        if cursor + 4 > packet.len() {
            return Err(DnsWireError::Malformed);
        }
        let qtype = read_u16(packet, cursor);
        let qclass = read_u16(packet, cursor + 2);
        if qclass != 1 {
            return Err(DnsWireError::Malformed);
        }
        let question_end = cursor + 4;
        cursor = question_end;

        let mut advertised_udp_size = 512usize;
        let mut used_edns = false;
        for _ in 0..additional_count {
            let owner = decode_wire_name(packet, &mut cursor, true)?;
            if cursor + 10 > packet.len() {
                return Err(DnsWireError::Malformed);
            }
            let rr_type = read_u16(packet, cursor);
            if rr_type == 41 {
                if !owner.is_empty() || used_edns {
                    return Err(DnsWireError::Malformed);
                }
                advertised_udp_size = usize::from(read_u16(packet, cursor + 2)).max(512);
                used_edns = true;
            }
            let rdlen = usize::from(read_u16(packet, cursor + 8));
            cursor += 10 + rdlen;
            if cursor > packet.len() {
                return Err(DnsWireError::Malformed);
            }
        }
        if cursor != packet.len() {
            return Err(DnsWireError::Malformed);
        }

        Ok(Self {
            id: read_u16(packet, 0),
            name,
            qtype,
            question_end,
            advertised_udp_size,
            used_edns,
            raw: packet.to_vec(),
        })
    }

    /// Validates that `response` matches this query (ID, QR=1, non-TC, matching question, NOERROR/NXDOMAIN).
    pub fn validate_response(&self, response: &[u8]) -> Result<(), DnsWireError> {
        self.validated_question_end(response).map(|_| ())
    }

    fn validated_question_end(&self, response: &[u8]) -> Result<usize, DnsWireError> {
        if response.len() < 12 || response.len() > 65_535 {
            return Err(DnsWireError::Malformed);
        }
        if read_u16(response, 0) != self.id || (response[2] & 0xF8) != 0x80 {
            return Err(DnsWireError::Malformed);
        }
        if (response[2] & 0x02) != 0 {
            return Err(DnsWireError::Truncated);
        }
        if read_u16(response, 4) != 1 {
            return Err(DnsWireError::Malformed);
        }
        let mut cursor = 12usize;
        let echoed_name = decode_wire_name(response, &mut cursor, true)?;
        if cursor + 4 > response.len() {
            return Err(DnsWireError::Malformed);
        }
        let echoed_type = read_u16(response, cursor);
        let echoed_class = read_u16(response, cursor + 2);
        if echoed_name != self.name || echoed_type != self.qtype || echoed_class != 1 {
            return Err(DnsWireError::Malformed);
        }
        let rcode = response[3] & 0x0F;
        if rcode != 0 && rcode != 3 {
            return Err(DnsWireError::Upstream);
        }
        Ok(cursor + 4)
    }

    /// Checks whether `response` matches this query's ID, QR=1, name, and type (allows TC=1).
    pub fn matches_response_header(&self, response: &[u8]) -> bool {
        if response.len() < 17 || read_u16(response, 0) != self.id || (response[2] & 0x80) == 0 {
            return false;
        }
        if read_u16(response, 4) != 1 || (response[2] & 0x78) != 0 {
            return false;
        }
        let mut cursor = 12usize;
        let Ok(echoed_name) = decode_wire_name(response, &mut cursor, true) else {
            return false;
        };
        if cursor + 4 > response.len() {
            return false;
        }
        echoed_name == self.name
            && read_u16(response, cursor) == self.qtype
            && read_u16(response, cursor + 2) == 1
    }

    /// Synthesizes a minimal `SERVFAIL` or `TC=1` reply preserving original question & EDNS OPT.
    pub fn short_reply(&self, truncated: bool) -> Vec<u8> {
        let mut bytes = self.raw[..self.question_end].to_vec();
        bytes[2] = 0x80 | if truncated { 0x02 } else { 0x00 } | (bytes[2] & 0x01);
        bytes[3] = 0x80 | if truncated { 0x00 } else { 0x02 } | (bytes[3] & 0x10);
        bytes[6..12].fill(0);
        if self.used_edns {
            bytes[11] = 1;
            bytes.extend_from_slice(&[0, 0, 41]);
            bytes.extend_from_slice(&(self.advertised_udp_size as u16).to_be_bytes());
            bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        bytes
    }

    /// Builds a `SERVFAIL` response for this query.
    pub fn servfail(&self) -> Vec<u8> {
        self.short_reply(false)
    }

    /// Synthesizes a DNS response with the provided `(rdata, ttl)` records for `self.qtype`.
    pub fn build_response(&self, records: &[(&[u8], u32)], rcode: u8) -> Vec<u8> {
        let mut out = self.response_prefix(records.len(), rcode);
        for &(rdata, ttl) in records {
            self.append_record(&mut out, rdata, ttl);
        }
        out
    }

    /// Write A or AAAA records straight into the response, keeping address
    /// order and duplicates. Ignore addresses of the other family.
    pub fn build_address_response(
        &self,
        addresses: impl IntoIterator<Item = IpAddr>,
        ttl: u32,
    ) -> Vec<u8> {
        let addresses = addresses.into_iter();
        let mut out = self.response_prefix(addresses.size_hint().0.min(64), 0);
        let mut count = 0u16;
        for addr in addresses {
            match (self.qtype, addr) {
                (1, IpAddr::V4(ip)) => self.append_record(&mut out, &ip.octets(), ttl),
                (28, IpAddr::V6(ip)) => self.append_record(&mut out, &ip.octets(), ttl),
                _ => continue,
            }
            count += 1;
            if count == u16::MAX {
                break;
            }
        }
        out[6..8].copy_from_slice(&count.to_be_bytes());
        out
    }

    fn response_prefix(&self, count: usize, rcode: u8) -> Vec<u8> {
        let per_record = if self.qtype == 1 { 16 } else { 28 };
        let mut out = Vec::with_capacity(self.question_end + count * per_record);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.push(0x81);
        out.push(0x80 | (rcode & 0x0F));
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&(count as u16).to_be_bytes()); // ANCOUNT
        out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        out.extend_from_slice(&self.raw[12..self.question_end]);
        out
    }

    fn append_record(&self, out: &mut Vec<u8>, rdata: &[u8], ttl: u32) {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&self.qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    /// Synthesizes an RFC 2308 §5 `NXDOMAIN` (`RCODE=3`) response with an Authority `SOA` record
    /// carrying `neg_ttl_secs` as both RR TTL and `SOA.MINIMUM` so `dnsmasq` and LAN resolvers
    /// negative-cache rejected ad/tracker domains instead of hammering DNS in a tight loop.
    pub fn build_nxdomain_with_soa(&self, neg_ttl_secs: u32) -> Vec<u8> {
        // RFC 2606 `.invalid` synthetic MNAME/RNAME (uncompressed wire format per RFC 3597).
        const MNAME: &[u8] = b"\x04lave\x07invalid\x00";
        const RNAME: &[u8] = b"\x07noreply\x04lave\x07invalid\x00";
        let rdata_len = MNAME.len() + RNAME.len() + 20;

        let mut out = Vec::with_capacity(self.question_end + 12 + rdata_len);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.push(0x81); // QR=1, OPCODE=0, AA=0, TC=0, RD=1
        out.push(0x83); // RA=1, RCODE=3 (NXDOMAIN)
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        out.extend_from_slice(&1u16.to_be_bytes()); // NSCOUNT = 1 (Authority SOA)
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
        out.extend_from_slice(&self.raw[12..self.question_end]);

        // Authority SOA RR owned by the queried name (pointer to offset 12).
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&6u16.to_be_bytes()); // TYPE = SOA
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
        out.extend_from_slice(&neg_ttl_secs.to_be_bytes());
        out.extend_from_slice(&(rdata_len as u16).to_be_bytes());
        out.extend_from_slice(MNAME);
        out.extend_from_slice(RNAME);
        out.extend_from_slice(&1u32.to_be_bytes()); // SERIAL
        out.extend_from_slice(&3600u32.to_be_bytes()); // REFRESH
        out.extend_from_slice(&600u32.to_be_bytes()); // RETRY
        out.extend_from_slice(&86_400u32.to_be_bytes()); // EXPIRE
        out.extend_from_slice(&neg_ttl_secs.to_be_bytes()); // MINIMUM (RFC 2308 negative TTL)
        out
    }

    /// With the echoed question already validated, the common wire shape
    /// (one address set, owner = pointer to that uncompressed question) needs no
    /// per-record strings, alias table or chain traversal. Any variation
    /// falls back to the full parser, including extra sections and CNAMEs.
    fn address_rrset<'a>(
        &self,
        response: &'a [u8],
        offset: usize,
        count: usize,
    ) -> Option<impl ExactSizeIterator<Item = (IpAddr, u32)> + 'a> {
        let width = match self.qtype {
            1 => 4,
            28 => 16,
            _ => return None,
        };
        if count == 0
            || response[8..12] != [0; 4]
            || response.len() - offset != count * (12 + width)
            || !response[12..offset - 4].is_ascii()
        {
            return None;
        }
        let records = response[offset..].chunks_exact(12 + width);
        if !records.clone().all(|rr| {
            rr[..2] == [0xc0, 0x0c]
                && read_u16(rr, 2) == self.qtype
                && read_u16(rr, 4) == 1
                && usize::from(read_u16(rr, 10)) == width
        }) {
            return None;
        }
        Some(records.map(move |rr| {
            let ip = if width == 4 {
                IpAddr::V4(Ipv4Addr::new(rr[12], rr[13], rr[14], rr[15]))
            } else {
                let octets: [u8; 16] = rr[12..].try_into().unwrap();
                IpAddr::V6(Ipv6Addr::from(octets))
            };
            (ip, read_ttl(rr, 6))
        }))
    }

    /// Parses A or AAAA answers from `response`, following CNAME chains safely.
    pub fn parse_address_answer(&self, response: &[u8]) -> Result<DnsAnswer, DnsWireError> {
        let mut cursor = self.validated_question_end(response)?;
        let rcode = response[3] & 0x0F;
        if rcode == 3 {
            return Ok(DnsAnswer {
                addresses: Vec::new(),
                ttl: 0,
                rcode: 3,
            });
        }
        let ancount = usize::from(read_u16(response, 6));
        if let Some(rrset) = self.address_rrset(response, cursor, ancount) {
            let mut addresses = Vec::with_capacity(ancount);
            let mut ttl = u32::MAX;
            for (ip, secs) in rrset {
                addresses.push(ip);
                ttl = ttl.min(secs);
            }
            return Ok(DnsAnswer {
                addresses,
                ttl,
                rcode,
            });
        }

        let mut records: Vec<(String, IpAddr, u32)> = Vec::new();
        let mut aliases: HashMap<String, (String, u32)> = HashMap::new();

        for _ in 0..ancount {
            let owner = decode_wire_name(response, &mut cursor, true)?;
            if cursor + 10 > response.len() {
                return Err(DnsWireError::Malformed);
            }
            let rr_type = read_u16(response, cursor);
            let rr_class = read_u16(response, cursor + 2);
            let ttl = read_ttl(response, cursor + 4);
            let rdlen = usize::from(read_u16(response, cursor + 8));
            cursor += 10;
            let end = cursor + rdlen;
            if end > response.len() {
                return Err(DnsWireError::Malformed);
            }
            if rr_class == 1 {
                if rr_type == 5 {
                    let mut target_cursor = cursor;
                    let target = decode_wire_name(response, &mut target_cursor, true)?;
                    if target_cursor != end {
                        return Err(DnsWireError::Malformed);
                    }
                    aliases.insert(owner, (target, ttl));
                } else if rr_type == self.qtype {
                    if rr_type == 1 && rdlen == 4 {
                        let ip = Ipv4Addr::new(
                            response[cursor],
                            response[cursor + 1],
                            response[cursor + 2],
                            response[cursor + 3],
                        );
                        records.push((owner, IpAddr::V4(ip), ttl));
                    } else if rr_type == 28 && rdlen == 16 {
                        let octets: [u8; 16] = response[cursor..end].try_into().unwrap();
                        records.push((owner, IpAddr::V6(Ipv6Addr::from(octets)), ttl));
                    } else {
                        return Err(DnsWireError::Malformed);
                    }
                }
            }
            cursor = end;
        }

        let mut terminal = self.name.clone();
        let mut min_ttl = u32::MAX;
        let mut seen = HashSet::new();
        while let Some((target, alias_ttl)) = aliases.get(&terminal) {
            if !seen.insert(terminal.clone()) || seen.len() > 32 {
                return Err(DnsWireError::Malformed);
            }
            min_ttl = min_ttl.min(*alias_ttl);
            terminal = target.clone();
        }

        let mut addresses = Vec::new();
        let mut record_min_ttl = u32::MAX;
        for (owner, ip, ttl) in records {
            if owner == terminal {
                addresses.push(ip);
                record_min_ttl = record_min_ttl.min(ttl);
            }
        }
        let ttl = if addresses.is_empty() {
            0
        } else {
            min_ttl.min(record_min_ttl)
        };
        Ok(DnsAnswer {
            addresses,
            ttl,
            rcode,
        })
    }

    /// Validates a full DNS response wire packet and extracts all A, AAAA, and SVCB/HTTPS
    /// (`ipv4hint`/`ipv6hint`) addresses bound to the queried domain (after CNAME resolution).
    /// Returns `Ok(None)` if the response has no address records (e.g. NXDOMAIN/TXT/empty),
    /// `Ok(Some(map))` with `ip -> min_ttl` if valid address records exist, or `Err` if malformed
    /// or attempting to bind reserved tunnel/fake-IP prefixes.
    #[allow(clippy::too_many_lines)]
    pub fn extract_response_associations(
        &self,
        response: &[u8],
    ) -> Result<Option<HashMap<IpAddr, u32>>, DnsWireError> {
        if response.len() > 65_535 || response.len() < 17 {
            return Err(DnsWireError::Malformed);
        }
        if read_u16(response, 0) != self.id || (response[2] & 0x82) != 0x80 {
            return Err(DnsWireError::Malformed);
        }
        if read_u16(response, 4) != 1 || (response[2] & 0x78) != 0 {
            return Err(DnsWireError::Malformed);
        }
        let mut offset = 12usize;
        let qname = decode_wire_name(response, &mut offset, true)?;
        if offset + 4 > response.len()
            || qname != self.name
            || read_u16(response, offset) != self.qtype
            || read_u16(response, offset + 2) != 1
        {
            return Err(DnsWireError::Malformed);
        }
        offset += 4;

        let num_answers = usize::from(read_u16(response, 6));
        if let Some(rrset) = self.address_rrset(response, offset, num_answers) {
            if response[3] & 0x0f != 0 {
                return Err(DnsWireError::Malformed);
            }
            let mut out = HashMap::with_capacity(num_answers);
            for (ip, ttl) in rrset {
                insert_association(&mut out, ip, ttl)?;
            }
            return Ok(Some(out));
        }
        let num_authority = usize::from(read_u16(response, 8));
        let num_additional = usize::from(read_u16(response, 10));
        let num_records = num_answers + num_authority + num_additional;
        if num_records > (response.len().saturating_sub(offset)) / 11 {
            return Err(DnsWireError::Malformed);
        }

        let mut aliases: HashMap<String, (String, u32)> = HashMap::new();
        let mut records: Vec<(String, IpAddr, u32)> = Vec::new();

        for idx in 0..num_records {
            let owner = decode_wire_name(response, &mut offset, true)?;
            if offset + 10 > response.len() {
                return Err(DnsWireError::Malformed);
            }
            let rr_type = read_u16(response, offset);
            let rr_class = read_u16(response, offset + 2);
            let ttl = read_ttl(response, offset + 4);
            let rdlen = usize::from(read_u16(response, offset + 8));
            offset += 10;
            let end = offset + rdlen;
            if end > response.len() {
                return Err(DnsWireError::Malformed);
            }
            if idx < num_answers && rr_class == 1 {
                if rr_type == 5 {
                    let mut pos = offset;
                    let alias = decode_wire_name(response, &mut pos, true)?;
                    if pos != end {
                        return Err(DnsWireError::Malformed);
                    }
                    // Some ISP/CDN resolvers emit duplicate CNAME entries; keep the first
                    // cleanly instead of degrading a valid answer into SERVFAIL.
                    aliases.entry(owner).or_insert((alias, ttl));
                } else if rr_type == 64 || rr_type == 65 {
                    let hints = parse_svcb_ip_hints(response, offset, end)?;
                    for ip in hints {
                        records.push((owner.clone(), ip, ttl));
                    }
                } else if rr_type == 1 {
                    if rdlen != 4 {
                        return Err(DnsWireError::Malformed);
                    }
                    let ip = Ipv4Addr::new(
                        response[offset],
                        response[offset + 1],
                        response[offset + 2],
                        response[offset + 3],
                    );
                    records.push((owner, IpAddr::V4(ip), ttl));
                } else if rr_type == 28 {
                    if rdlen != 16 {
                        return Err(DnsWireError::Malformed);
                    }
                    let octets: [u8; 16] = response[offset..end].try_into().unwrap();
                    records.push((owner, IpAddr::V6(Ipv6Addr::from(octets)), ttl));
                }
            }
            offset = end;
        }
        if offset != response.len() {
            return Err(DnsWireError::Malformed);
        }
        if records.is_empty() {
            return Ok(None);
        }
        if (response[3] & 0x0F) != 0 {
            return Err(DnsWireError::Malformed);
        }

        let mut owner = self.name.clone();
        let mut chain_ttl = u32::MAX;
        let mut seen = HashSet::new();
        while let Some((target, ttl)) = aliases.get(&owner) {
            if !seen.insert(owner.clone()) || seen.len() > 32 {
                return Err(DnsWireError::Malformed);
            }
            chain_ttl = chain_ttl.min(*ttl);
            owner = target.clone();
        }

        let mut out: HashMap<IpAddr, u32> = HashMap::new();
        for (name, ip, ttl) in records {
            if name != owner {
                // Ignore unrelated/intermediate answer RRs (e.g. mixed SVCB/HTTPS + CNAME
                // answers from CDN DNS) instead of rejecting the entire reply with SERVFAIL.
                continue;
            }
            insert_association(&mut out, ip, chain_ttl.min(ttl))?;
        }
        if out.is_empty() {
            return Ok(None);
        }
        Ok(Some(out))
    }

    /// Returns `true` if `response` is a validated positive DNS reply for this question.
    pub fn is_positive_reply(&self, response: &[u8]) -> Result<bool, DnsWireError> {
        self.validate_response(response)?;
        if self.qtype == 1 || self.qtype == 28 {
            return Ok(!self.parse_address_answer(response)?.addresses.is_empty());
        }
        Ok(response[3].trailing_zeros() >= 4 && (response[6] != 0 || response[7] != 0))
    }
}

fn parse_svcb_ip_hints(
    packet: &[u8],
    start: usize,
    end: usize,
) -> Result<Vec<IpAddr>, DnsWireError> {
    if start + 3 > end {
        return Err(DnsWireError::Malformed);
    }
    let mut offset = start + 2; // SvcPriority
    let _ = decode_wire_name(packet, &mut offset, true)?;
    if offset > end {
        return Err(DnsWireError::Malformed);
    }
    let mut prev_key: i32 = -1;
    let mut hints = Vec::new();
    while offset < end {
        if offset + 4 > end {
            return Err(DnsWireError::Malformed);
        }
        let key = i32::from(read_u16(packet, offset));
        let len = usize::from(read_u16(packet, offset + 2));
        offset += 4;
        if key <= prev_key || offset + len > end {
            return Err(DnsWireError::Malformed);
        }
        prev_key = key;
        if key == 4 {
            if len == 0 || !len.is_multiple_of(4) {
                return Err(DnsWireError::Malformed);
            }
            for &chunk in packet[offset..offset + len].as_chunks::<4>().0 {
                hints.push(IpAddr::V4(Ipv4Addr::from(chunk)));
            }
        } else if key == 6 {
            if len == 0 || !len.is_multiple_of(16) {
                return Err(DnsWireError::Malformed);
            }
            for &chunk in packet[offset..offset + len].as_chunks::<16>().0 {
                hints.push(IpAddr::V6(Ipv6Addr::from(chunk)));
            }
        }
        offset += len;
    }
    Ok(hints)
}

/// Parses the transaction ID and first question from a DNS wire message.
pub fn parse_first_question(packet: &[u8]) -> Result<DnsQuestion, KernelError> {
    if packet.len() < 12 {
        return Err(KernelError::InvalidRequest);
    }
    let transaction_id = read_u16(packet, 0);
    let qdcount = read_u16(packet, 4);
    if qdcount == 0 {
        return Err(KernelError::InvalidRequest);
    }

    let mut next_offset = 12usize;
    let name = decode_wire_name(packet, &mut next_offset, true)
        .map_err(|_| KernelError::InvalidRequest)?;
    if next_offset + 4 > packet.len() {
        return Err(KernelError::InvalidRequest);
    }
    let qtype = read_u16(packet, next_offset);
    let qclass = read_u16(packet, next_offset + 2);

    Ok(DnsQuestion {
        transaction_id,
        domain: Domain::parse(&name)?,
        qtype,
        qclass,
    })
}

/// Validates that `response` is a DNS reply (`QR=1`) matching `query`'s transaction ID.
pub fn validate_response_match(query: &[u8], response: &[u8]) -> bool {
    query.len() >= 12
        && response.len() >= 12
        && query[0] == response[0]
        && query[1] == response[1]
        && (response[2] & 0x80) != 0
}

fn insert_association(
    out: &mut HashMap<IpAddr, u32>,
    ip: IpAddr,
    ttl: u32,
) -> Result<(), DnsWireError> {
    // Reject answers pointing into the private tunnel or fake-IP pool.
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if (o[0] == 198 && o[1] == 19) || (o[0] == 198 && o[1] == 18 && o[2] == 0) {
                return Err(DnsWireError::Malformed);
            }
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if o[0..8] == [0xfd, 0x77, 0x77, 0x6c, 0, 0, 0, 0] {
                return Err(DnsWireError::Malformed);
            }
        }
    }

    out.entry(ip)
        .and_modify(|prev| *prev = (*prev).min(ttl))
        .or_insert(ttl);
    Ok(())
}

fn decode_wire_name(
    packet: &[u8],
    offset: &mut usize,
    allow_pointers: bool,
) -> Result<String, DnsWireError> {
    if packet.get(*offset) == Some(&0) {
        *offset += 1;
        return Ok(String::new());
    }
    let mut name = String::with_capacity(packet.len().saturating_sub(*offset).min(64));
    let mut cursor = *offset;
    let mut after_pointer: Option<usize> = None;
    let mut total_wire_len = 1usize;
    let mut hops = 0usize;

    while cursor < packet.len() {
        let len_byte = packet[cursor];
        if len_byte == 0 {
            *offset = after_pointer.unwrap_or(cursor + 1);
            return Ok(name);
        }
        match len_byte & 0xC0 {
            0xC0 => {
                if !allow_pointers || cursor + 1 >= packet.len() || hops >= MAX_POINTER_HOPS {
                    return Err(DnsWireError::Malformed);
                }
                let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(packet[cursor + 1]);
                if target < 12 || target >= cursor {
                    return Err(DnsWireError::Malformed);
                }
                if after_pointer.is_none() {
                    after_pointer = Some(cursor + 2);
                }
                cursor = target;
                hops += 1;
            }
            0x00 => {
                let label_len = usize::from(len_byte);
                total_wire_len += label_len + 1;
                if label_len > 63 || total_wire_len > 255 || cursor + 1 + label_len > packet.len() {
                    return Err(DnsWireError::Malformed);
                }
                let label = &packet[cursor + 1..cursor + 1 + label_len];
                if !name.is_empty() {
                    name.push('.');
                }
                for &b in label {
                    if !(33..=126).contains(&b) || b == b'.' || b == b'\\' {
                        return Err(DnsWireError::Malformed);
                    }
                    name.push(char::from(b.to_ascii_lowercase()));
                }
                cursor += label_len + 1;
            }
            _ => return Err(DnsWireError::Malformed),
        }
    }
    Err(DnsWireError::Malformed)
}

#[inline]
fn read_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

#[inline]
fn read_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// RFC 2181 §8: a TTL with the most significant bit set is treated as zero.
#[inline]
fn read_ttl(buf: &[u8], at: usize) -> u32 {
    let ttl = read_u32(buf, at);
    if ttl > 0x7fff_ffff { 0 } else { ttl }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_address_rrsets_match_full_decoder_and_guard_associations() {
        for (kind, first, other, reserved) in [
            (1, "192.0.2.4", "203.0.113.9", "198.19.1.1"),
            (28, "2001:db8::1", "2001:db8::2", "fd77:776c::1"),
        ] {
            let req = DnsRequest::build_query("rrset.example", kind, 17).unwrap();
            let bytes = |text: &str| match text.parse::<IpAddr>().unwrap() {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            let a = bytes(first);
            let b = bytes(other);
            let wire = req.build_response(&[(&a, 60), (&b, u32::MAX), (&a, 12)], 0);
            assert_eq!(
                req.address_rrset(&wire, req.question_end, 3).unwrap().len(),
                3
            );

            // Adding EDNS forces the general decoder on an equivalent reply.
            let mut full = wire.clone();
            full[11] = 1;
            full.extend_from_slice(&req.raw[req.question_end..]);
            assert!(req.address_rrset(&full, req.question_end, 3).is_none());
            let ans = req.parse_address_answer(&wire).unwrap();
            assert_eq!(ans, req.parse_address_answer(&full).unwrap());
            assert_eq!(ans.ttl, 0);
            assert_eq!(ans.addresses[0], ans.addresses[2]);
            let assoc = req.extract_response_associations(&wire).unwrap().unwrap();
            assert_eq!(
                assoc,
                req.extract_response_associations(&full).unwrap().unwrap()
            );
            assert_eq!(assoc[&ans.addresses[0]], 12);
            assert_eq!(assoc[&ans.addresses[1]], 0);
            let private = req.build_response(&[(&a, 60), (&bytes(reserved), 30)], 0);
            assert_eq!(
                req.extract_response_associations(&private),
                Err(DnsWireError::Malformed)
            );
            for i in 0..wire.len() {
                assert!(req.extract_response_associations(&wire[..i]).is_err());
                assert!(req.parse_address_answer(&wire[..i]).is_err());
            }
            for idx in [0, 1, 2, 3, 4, 5, 10, 11] {
                let mut malformed = wire.clone();
                malformed[req.question_end + 12 + a.len() + idx] ^= 1;
                assert!(req.address_rrset(&malformed, req.question_end, 3).is_none());
            }
            for (idx, mask) in [(1, 1), (2, 2), (3, 3), (13, 1), (req.question_end + 11, 1)] {
                let mut malformed = wire.clone();
                malformed[idx] ^= mask;
                assert!(req.extract_response_associations(&malformed).is_err());
            }
        }
    }

    #[test]
    fn address_writer_matches_wire_records_including_case_and_duplicates() {
        let v4 = Ipv4Addr::new(192, 0, 2, 14);
        let v6 = Ipv6Addr::LOCALHOST;
        for qtype in [1, 28] {
            let mut raw = DnsRequest::build_query("_Http._tcp.Example.", qtype, 37)
                .unwrap()
                .raw;
            raw[14] = b'H';
            let query = DnsRequest::parse_wire(&raw).unwrap();
            assert_eq!(query.name, "_http._tcp.example");
            let addresses = [IpAddr::V4(v4), IpAddr::V6(v6), IpAddr::V4(v4)];
            let ttl = 73;
            let old = if qtype == 1 {
                query.build_response(&[(&v4.octets(), ttl), (&v4.octets(), ttl)], 0)
            } else {
                query.build_response(&[(&v6.octets(), ttl)], 0)
            };
            let response = query.build_address_response(addresses, ttl);
            assert_eq!(response, old);
            assert_eq!(query.parse_address_answer(&response).unwrap().ttl, ttl);
            assert_eq!(
                query.build_address_response([], ttl),
                query.build_response(&[], 0)
            );
        }
        for bad in ["", ".", "a..", "a..b", "a.-test", "a.b-"] {
            assert!(DnsRequest::build_query(bad, 1, 11).is_err());
        }
    }

    #[test]
    fn parses_standard_query_and_rejects_pointer_loops() {
        let query: [u8; 29] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'a', b'p',
            b'i', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = parse_first_question(&query).unwrap();
        assert_eq!(q.transaction_id, 0x1234);
        assert_eq!(q.domain.as_str(), "api.example");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);

        let mut loop_pkt = query;
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C;
        assert_eq!(
            parse_first_question(&loop_pkt),
            Err(KernelError::InvalidRequest)
        );

        let mut resp = query;
        resp[2] |= 0x80;
        assert!(validate_response_match(&query, &resp));
        resp[1] ^= 1;
        assert!(!validate_response_match(&query, &resp));
    }

    #[test]
    fn builds_validates_and_parses_a_response() {
        let req = DnsRequest::build_query("www.google.com", 1, 0xABCD).unwrap();
        let resp = req.build_response(&[(&[142, 250, 190, 46], 120)], 0);
        req.validate_response(&resp).unwrap();
        let ans = req.parse_address_answer(&resp).unwrap();
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(142, 250, 190, 46))]
        );
        assert_eq!(ans.ttl, 120);

        let assoc = req.extract_response_associations(&resp).unwrap().unwrap();
        assert_eq!(
            assoc.get(&IpAddr::V4(Ipv4Addr::new(142, 250, 190, 46))),
            Some(&120)
        );

        // Reserved fake-IP range must be rejected in public DNS responses
        let poisoned = req.build_response(&[(&[198, 19, 0, 5], 60)], 0);
        assert!(req.extract_response_associations(&poisoned).is_err());
    }

    #[test]
    fn ttl_with_high_bit_set_is_treated_as_zero() {
        let req = DnsRequest::build_query("www.google.com", 1, 0xABCD).unwrap();
        for (wire_ttl, expected) in [(0x8000_0000, 0), (u32::MAX, 0), (0x7fff_ffff, 0x7fff_ffff)] {
            let resp = req.build_response(&[(&[142, 250, 190, 46], wire_ttl)], 0);
            assert_eq!(req.parse_address_answer(&resp).unwrap().ttl, expected);
            let assoc = req.extract_response_associations(&resp).unwrap().unwrap();
            assert_eq!(assoc.values().copied().collect::<Vec<_>>(), [expected]);
        }
    }

    #[test]
    fn builds_rfc2308_nxdomain_with_soa_negative_cache() {
        let req = DnsRequest::build_query("sdk.open.talk.getui.net", 1, 0x4242).unwrap();
        let resp = req.build_nxdomain_with_soa(60);

        req.validate_response(&resp).unwrap();
        assert_eq!(resp[3] & 0x0F, 3, "RCODE must be NXDOMAIN (3)");
        assert_eq!(read_u16(&resp, 6), 0, "ANCOUNT must be 0");
        assert_eq!(read_u16(&resp, 8), 1, "NSCOUNT must be 1 (Authority SOA)");
        assert_eq!(read_u16(&resp, 10), 0, "ARCOUNT must be 0");

        // Verify SOA RR header, wire-encoded MNAME/RNAME, & RFC 2308 MINIMUM field.
        let soa_off = req.question_end;
        assert_eq!(&resp[soa_off..soa_off + 2], &[0xC0, 0x0C]);
        assert_eq!(read_u16(&resp, soa_off + 2), 6, "TYPE must be SOA (6)");
        assert_eq!(read_u16(&resp, soa_off + 4), 1, "CLASS must be IN (1)");
        assert_eq!(read_u32(&resp, soa_off + 6), 60, "SOA RR TTL must be 60s");
        let mut cursor = soa_off + 12;
        let mname = decode_wire_name(&resp, &mut cursor, false).expect("valid SOA MNAME");
        assert_eq!(mname, "lave.invalid");
        let rname = decode_wire_name(&resp, &mut cursor, false).expect("valid SOA RNAME");
        assert_eq!(rname, "noreply.lave.invalid");
        assert_eq!(cursor + 20, resp.len(), "SOA fixed fields must be 20 bytes");
        assert_eq!(
            read_u32(&resp, resp.len() - 4),
            60,
            "SOA MINIMUM negative-cache TTL must be 60s"
        );

        let ans = req.parse_address_answer(&resp).unwrap();
        assert_eq!(ans.rcode, 3);
        assert_eq!(ans.addresses, Vec::<IpAddr>::new());
        assert_eq!(req.extract_response_associations(&resp).unwrap(), None);
    }

    #[test]
    fn extract_response_associations_ignores_extra_rr_and_duplicate_cname() {
        let req = DnsRequest::build_query("api.cdn.example", 1, 0x7788).unwrap();
        // Hand-craft a valid answer with duplicate CNAME + unrelated extra A record + matching A.
        let mut resp = req.raw[..req.question_end].to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&4u16.to_be_bytes()); // ANCOUNT = 4
        resp[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0 (no OPT in synthetic test)
        let append_label = |out: &mut Vec<u8>, domain: &str| {
            for label in domain.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
        };
        // 1 & 2: Duplicate CNAME api.cdn.example -> edge.cdn.example
        for _ in 0..2 {
            resp.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1]);
            resp.extend_from_slice(&120u32.to_be_bytes());
            let mut rdata = Vec::new();
            append_label(&mut rdata, "edge.cdn.example");
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(&rdata);
        }
        // 3: Extra unrelated A record for other.cdn.example (must be ignored, not SERVFAIL!)
        append_label(&mut resp, "other.cdn.example");
        resp.extend_from_slice(&[0, 1, 0, 1]);
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[203, 0, 113, 9]);
        // 4: Real A record for edge.cdn.example
        append_label(&mut resp, "edge.cdn.example");
        resp.extend_from_slice(&[0, 1, 0, 1]);
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[203, 0, 113, 42]);

        let assoc = req
            .extract_response_associations(&resp)
            .expect("extra RR and duplicate CNAME must not trigger SERVFAIL")
            .expect("expected matching association");
        assert_eq!(assoc.len(), 1);
        assert_eq!(
            assoc.get(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
            Some(&60)
        );
    }
}
