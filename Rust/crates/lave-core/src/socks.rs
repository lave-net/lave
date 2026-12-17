use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::KernelError;
use crate::domain::{Domain, HostLiteral};

/// SOCKS5 protocol version byte.
pub const SOCKS5_VERSION: u8 = 5;

/// Supported SOCKS5 commands (RFC 1928 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Command {
    Connect = 1,
    UdpAssociate = 3,
}

/// RFC 1928 §6 SOCKS5 reply status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReplyCode {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowedByRuleset = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    TtlExpired = 6,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

/// Normalized SOCKS5 destination address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Domain(Domain),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Address {
    #[inline]
    pub fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Domain(d) => Some(d),
            Self::Ipv4(_) | Self::Ipv6(_) => None,
        }
    }

    /// Formats the HTTP/1.1 `CONNECT` authority (`host:port` / `[ipv6]:port`).
    pub fn format_authority(&self, port: u16) -> String {
        match self {
            Self::Domain(d) => format!("{d}:{port}"),
            Self::Ipv4(ip) => format!("{ip}:{port}"),
            Self::Ipv6(ip) => format!("[{ip}]:{port}"),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(d) => d.fmt(f),
            Self::Ipv4(ip) => ip.fmt(f),
            Self::Ipv6(ip) => ip.fmt(f),
        }
    }
}

/// Validated SOCKS5 target (address + non-zero port).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SocksTarget {
    pub address: Address,
    pub port: u16,
}

impl SocksTarget {
    /// Parses a SOCKS5 destination, optionally permitting port `0` (for `UDP ASSOCIATE` / `UoT` v2).
    pub fn parse_with_options(
        address_type: u8,
        address_bytes: &[u8],
        port_bytes: [u8; 2],
        allow_zero_port: bool,
    ) -> Result<Self, KernelError> {
        let address = match address_type {
            1 => {
                let octets: [u8; 4] = address_bytes
                    .try_into()
                    .map_err(|_| KernelError::UnsupportedAddress)?;
                Address::Ipv4(Ipv4Addr::from(octets))
            }
            4 => {
                let octets: [u8; 16] = address_bytes
                    .try_into()
                    .map_err(|_| KernelError::UnsupportedAddress)?;
                Address::Ipv6(Ipv6Addr::from(octets))
            }
            3 => {
                if !address_bytes.is_ascii() {
                    return Err(KernelError::InvalidHost);
                }
                let text =
                    std::str::from_utf8(address_bytes).map_err(|_| KernelError::InvalidHost)?;
                let domain = Domain::parse(text)?;
                match HostLiteral::classify(&domain) {
                    HostLiteral::Domain => Address::Domain(domain),
                    HostLiteral::Ipv4(ip) => Address::Ipv4(ip),
                    HostLiteral::InvalidNumeric => return Err(KernelError::InvalidHost),
                }
            }
            _ => return Err(KernelError::UnsupportedAddress),
        };

        let port = u16::from_be_bytes(port_bytes);
        if port == 0 && !allow_zero_port {
            return Err(KernelError::InvalidPort);
        }
        Ok(Self { address, port })
    }

    /// Parses a SOCKS5 destination from ATYP, raw address bytes, and 2-byte big-endian port.
    pub fn parse(
        address_type: u8,
        address_bytes: &[u8],
        port_bytes: [u8; 2],
    ) -> Result<Self, KernelError> {
        Self::parse_with_options(address_type, address_bytes, port_bytes, false)
    }

    /// Constructs a `SocksTarget` from a host string (IPv4, IPv6, or domain) and port.
    pub fn from_host_port(host: &str, port: u16) -> Result<Self, KernelError> {
        if port == 0 {
            return Err(KernelError::InvalidPort);
        }
        let trimmed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            return Ok(Self {
                address: Address::Ipv4(ip),
                port,
            });
        }
        if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
            return Ok(Self {
                address: Address::Ipv6(ip),
                port,
            });
        }
        let domain = Domain::parse(trimmed)?;
        let address = match HostLiteral::classify(&domain) {
            HostLiteral::Domain => Address::Domain(domain),
            HostLiteral::Ipv4(ip) => Address::Ipv4(ip),
            HostLiteral::InvalidNumeric => return Err(KernelError::InvalidHost),
        };
        Ok(Self { address, port })
    }

    /// Byte count of ATYP, address (including a domain's length byte) and port.
    pub fn wire_len(&self) -> usize {
        match &self.address {
            Address::Ipv4(_) => 7,
            Address::Ipv6(_) => 19,
            Address::Domain(domain) => 4 + domain.as_bytes().len(),
        }
    }

    /// Encodes the target into SOCKS5 wire format (`ATYP + ADDR + PORT`), reused by `AnyTLS`.
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        match &self.address {
            Address::Ipv4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            Address::Ipv6(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            Address::Domain(domain) => {
                let bytes = domain.as_bytes();
                out.push(3);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
    }
}

/// Validates a 4-byte SOCKS5 request header (CONNECT or UDP ASSOCIATE) and returns `(command, atyp)`.
pub fn parse_request_header(header: [u8; 4]) -> Result<(Command, u8), KernelError> {
    if header[0] != SOCKS5_VERSION || header[2] != 0 {
        return Err(KernelError::InvalidRequest);
    }
    let command = match header[1] {
        1 => Command::Connect,
        3 => Command::UdpAssociate,
        _ => return Err(KernelError::UnsupportedCommand),
    };
    match header[3] {
        1 | 3 | 4 => Ok((command, header[3])),
        _ => Err(KernelError::UnsupportedAddress),
    }
}

/// Validates a 4-byte SOCKS5 CONNECT request header and returns the address type (1, 3, or 4).
pub fn parse_connect_header(header: [u8; 4]) -> Result<u8, KernelError> {
    let (cmd, atyp) = parse_request_header(header)?;
    if cmd != Command::Connect {
        return Err(KernelError::UnsupportedCommand);
    }
    Ok(atyp)
}

/// Encodes an RFC 1929 username/password subnegotiation packet.
pub fn encode_userpass_auth(
    username: &str,
    password: &str,
    out: &mut Vec<u8>,
) -> Result<(), KernelError> {
    let u = username.as_bytes();
    let p = password.as_bytes();
    if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
        return Err(KernelError::InvalidConfig);
    }
    out.push(1);
    out.push(u.len() as u8);
    out.extend_from_slice(u);
    out.push(p.len() as u8);
    out.extend_from_slice(p);
    Ok(())
}

/// Encodes a SOCKS5 client command request (`VER=5, CMD, RSV=0, ATYP, ADDR, PORT`).
pub fn encode_client_request(command: Command, target: &SocksTarget, out: &mut Vec<u8>) {
    out.extend_from_slice(&[SOCKS5_VERSION, command as u8, 0]);
    target.encode_wire(out);
}

/// Stack-allocated encoded SOCKS5 reply (10 bytes for IPv4, 22 bytes for IPv6) with zero heap allocation.
#[derive(Debug, Clone, Copy)]
pub struct EncodedReply {
    buf: [u8; 22],
    len: usize,
}

impl EncodedReply {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Encodes a SOCKS5 reply into a fixed stack buffer without heap allocation.
pub fn encode_reply(status: ReplyCode, bound: Option<SocketAddr>) -> EncodedReply {
    let mut buf = [0u8; 22];
    buf[0] = SOCKS5_VERSION;
    buf[1] = status as u8;
    buf[2] = 0;

    match bound {
        Some(SocketAddr::V6(v6)) => {
            buf[3] = 4;
            buf[4..20].copy_from_slice(&v6.ip().octets());
            buf[20..22].copy_from_slice(&v6.port().to_be_bytes());
            EncodedReply { buf, len: 22 }
        }
        Some(SocketAddr::V4(v4)) => {
            buf[3] = 1;
            buf[4..8].copy_from_slice(&v4.ip().octets());
            buf[8..10].copy_from_slice(&v4.port().to_be_bytes());
            EncodedReply { buf, len: 10 }
        }
        None => {
            buf[3] = 1;
            EncodedReply { buf, len: 10 }
        }
    }
}

/// Encodes a SOCKS5 UDP relay header (RFC 1928 §7) into `out` and appends `payload`.
pub fn encode_udp_packet(target: &SocksTarget, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0, 0]); // RSV(2) + FRAG(1)=0
    target.encode_wire(out);
    out.extend_from_slice(payload);
}

/// Decodes a SOCKS5 UDP relay datagram (rejecting fragmented datagrams where `FRAG != 0`).
pub fn decode_udp_packet(packet: &[u8]) -> Result<(SocksTarget, &[u8]), KernelError> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return Err(KernelError::InvalidRequest);
    }
    let atyp = packet[3];
    let (addr_slice, port_offset) = match atyp {
        1 => {
            if packet.len() < 10 {
                return Err(KernelError::InvalidRequest);
            }
            (&packet[4..8], 8)
        }
        4 => {
            if packet.len() < 22 {
                return Err(KernelError::InvalidRequest);
            }
            (&packet[4..20], 20)
        }
        3 => {
            if packet.len() < 5 {
                return Err(KernelError::InvalidRequest);
            }
            let len = usize::from(packet[4]);
            if len == 0 || packet.len() < 5 + len + 2 {
                return Err(KernelError::InvalidRequest);
            }
            (&packet[5..5 + len], 5 + len)
        }
        _ => return Err(KernelError::UnsupportedAddress),
    };
    let port_bytes = [packet[port_offset], packet[port_offset + 1]];
    let target = SocksTarget::parse(atyp, addr_slice, port_bytes)?;
    Ok((target, &packet[port_offset + 2..]))
}

/// Maps an OS I/O error on direct dial to the appropriate RFC 1928 reply code.
pub fn reply_code_for_direct_error(err: &std::io::Error) -> ReplyCode {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::ConnectionRefused => ReplyCode::ConnectionRefused,
        ErrorKind::NetworkUnreachable => ReplyCode::NetworkUnreachable,
        ErrorKind::HostUnreachable => ReplyCode::HostUnreachable,
        ErrorKind::TimedOut => ReplyCode::TtlExpired,
        _ => ReplyCode::GeneralFailure,
    }
}

/// Helper to construct a zero-bound reply for an IP literal.
pub fn reply_with_ip(status: ReplyCode, ip: IpAddr, port: u16) -> EncodedReply {
    encode_reply(status, Some(SocketAddr::new(ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_target_validation() {
        assert_eq!(
            parse_connect_header([5, 3, 0, 1]),
            Err(KernelError::UnsupportedCommand)
        );
        assert_eq!(
            parse_connect_header([5, 1, 0, 9]),
            Err(KernelError::UnsupportedAddress)
        );
        assert_eq!(
            parse_connect_header([4, 1, 0, 1]),
            Err(KernelError::InvalidRequest)
        );

        let raw = SocksTarget::parse(1, &[127, 0, 0, 1], [0, 80]).unwrap();
        let text = SocksTarget::parse(3, b"127.0.0.1.", [0, 80]).unwrap();
        assert_eq!(raw, text);
        assert_eq!(
            SocksTarget::parse(3, b"0177.0.0.1", [0, 80]),
            Err(KernelError::InvalidHost)
        );
        assert_eq!(
            SocksTarget::parse(1, &[127, 0, 0, 1], [0, 0]),
            Err(KernelError::InvalidPort)
        );
    }

    #[test]
    fn stack_reply_and_udp_roundtrip() {
        let r4 = encode_reply(
            ReplyCode::Succeeded,
            Some(SocketAddr::from(([127, 0, 0, 1], 1080))),
        );
        assert_eq!(r4.as_bytes(), &[5, 0, 0, 1, 127, 0, 0, 1, 4, 56]);

        let r6 = encode_reply(
            ReplyCode::Succeeded,
            Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 443))),
        );
        assert_eq!(r6.as_bytes().len(), 22);
        assert_eq!(r6.as_bytes()[3], 4);

        let target = SocksTarget::parse(3, b"dns.google", [0, 53]).unwrap();
        let mut wire = Vec::new();
        encode_udp_packet(&target, b"hello", &mut wire);
        let (decoded, payload) = decode_udp_packet(&wire).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"hello");
    }
}
