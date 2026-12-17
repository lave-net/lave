use std::fmt;
use std::net::Ipv4Addr;

use crate::KernelError;

/// Normalized ASCII DNS name (lowercase, trailing root dot stripped, 1..=253 bytes).
/// Labels hold letters, digits, hyphens (not at either end) and underscores.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Domain(Box<str>);

impl Domain {
    /// Validates and normalizes a domain name without allocating when `input` is already
    /// lowercase ASCII (the >99.9% hot-path case).
    pub fn normalize_cow(input: &str) -> Result<std::borrow::Cow<'_, str>, KernelError> {
        let raw = input.as_bytes();
        if raw.is_empty() {
            return Err(KernelError::InvalidHost);
        }

        let effective = if raw.last() == Some(&b'.') {
            &raw[..raw.len() - 1]
        } else {
            raw
        };

        if effective.is_empty() || effective.len() > 253 {
            return Err(KernelError::InvalidHost);
        }

        let mut needs_lowercasing = false;
        let mut label_len: usize = 0;
        let mut last_byte: u8 = 0;

        for &byte in effective {
            match byte {
                b'.' => {
                    if label_len == 0 || label_len > 63 || last_byte == b'-' {
                        return Err(KernelError::InvalidHost);
                    }
                    label_len = 0;
                }
                // Underscores are not LDH, but real hosts use them (`_dmarc`, legacy CDN
                // names) and browsers resolve them, so a proxy must not refuse them.
                b'a'..=b'z' | b'0'..=b'9' | b'_' => {
                    label_len += 1;
                    if label_len > 63 {
                        return Err(KernelError::InvalidHost);
                    }
                }
                b'A'..=b'Z' => {
                    needs_lowercasing = true;
                    label_len += 1;
                    if label_len > 63 {
                        return Err(KernelError::InvalidHost);
                    }
                }
                b'-' => {
                    if label_len == 0 {
                        return Err(KernelError::InvalidHost);
                    }
                    label_len += 1;
                    if label_len > 63 {
                        return Err(KernelError::InvalidHost);
                    }
                }
                _ => return Err(KernelError::InvalidHost),
            }
            last_byte = byte;
        }

        if label_len == 0 || label_len > 63 || last_byte == b'-' {
            return Err(KernelError::InvalidHost);
        }

        if !needs_lowercasing {
            let text = std::str::from_utf8(effective).map_err(|_| KernelError::InvalidHost)?;
            return Ok(std::borrow::Cow::Borrowed(text));
        }

        let mut lowered = String::with_capacity(effective.len());
        for &byte in effective {
            lowered.push(byte.to_ascii_lowercase() as char);
        }
        Ok(std::borrow::Cow::Owned(lowered))
    }

    /// Parses and normalizes a domain name in a single UTF-8/ASCII pass.
    pub fn parse(input: &str) -> Result<Self, KernelError> {
        match Self::normalize_cow(input)? {
            std::borrow::Cow::Borrowed(s) => Ok(Self(Box::from(s))),
            std::borrow::Cow::Owned(s) => Ok(Self(s.into_boxed_str())),
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The normalized name, without copying it.
    #[inline]
    #[must_use]
    pub fn into_boxed_str(self) -> Box<str> {
        self.0
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<str> for Domain {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Distinguishes DNS domains, unambiguous decimal IPv4 literals, and ambiguous numeric hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostLiteral {
    Domain,
    Ipv4(Ipv4Addr),
    InvalidNumeric,
}

impl HostLiteral {
    /// BSD resolvers also recognize octal, shortened, and hexadecimal IPv4 forms.
    /// Accept only unambiguous decimal dotted-quad IPv4 when all labels are numeric or `0x`-hex.
    pub fn classify(domain: &Domain) -> Self {
        let bytes = domain.as_bytes();
        let mut label_count: usize = 0;
        let mut octets = [0u8; 4];
        let mut valid_decimal_ipv4 = true;

        for label in bytes.split(|&b| b == b'.') {
            let is_decimal = !label.is_empty() && label.iter().all(u8::is_ascii_digit);
            let is_hex = !is_decimal
                && label.len() > 2
                && label[0] == b'0'
                && label[1] == b'x'
                && label[2..]
                    .iter()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));

            if !is_decimal && !is_hex {
                return Self::Domain;
            }

            if valid_decimal_ipv4 {
                if is_decimal && label_count < 4 && (label.len() == 1 || label[0] != b'0') {
                    let mut value: u16 = 0;
                    for &digit in label {
                        value = value * 10 + u16::from(digit - b'0');
                        if value > 255 {
                            break;
                        }
                    }
                    if value <= 255 {
                        octets[label_count] = value as u8;
                    } else {
                        valid_decimal_ipv4 = false;
                    }
                } else {
                    valid_decimal_ipv4 = false;
                }
            }

            label_count += 1;
        }

        if label_count == 4 && valid_decimal_ipv4 {
            Self::Ipv4(Ipv4Addr::from(octets))
        } else {
            Self::InvalidNumeric
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_boundaries_and_normalization() {
        let max_label = "a".repeat(63);
        assert_eq!(Domain::parse(&max_label).unwrap().as_str(), max_label);
        assert_eq!(
            Domain::parse(&"a".repeat(64)),
            Err(KernelError::InvalidHost)
        );

        let max_domain = format!("{max_label}.{max_label}.{max_label}.{}", "b".repeat(61));
        assert_eq!(max_domain.len(), 253);
        assert_eq!(
            Domain::parse(&format!("{max_domain}.")).unwrap().as_str(),
            max_domain
        );
        assert_eq!(
            Domain::parse(&format!("{max_domain}c")),
            Err(KernelError::InvalidHost)
        );

        assert_eq!(
            Domain::parse("XN--NXASMQ6B.Example.").unwrap().as_str(),
            "xn--nxasmq6b.example"
        );
        assert_eq!(
            Domain::parse("_DMARC.Legacy_Host.example")
                .unwrap()
                .as_str(),
            "_dmarc.legacy_host.example"
        );

        for invalid in [
            "",
            ".",
            "..",
            ".example",
            "example..",
            "-a.com",
            "a-.com",
            "a..b",
            "bad host",
            "a b.com",
            "中国.cn",
        ] {
            assert_eq!(Domain::parse(invalid), Err(KernelError::InvalidHost));
        }
    }

    #[test]
    fn host_literal_classification() {
        assert_eq!(
            HostLiteral::classify(&Domain::parse("127.0.0.1.").unwrap()),
            HostLiteral::Ipv4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            HostLiteral::classify(&Domain::parse("api.example.com").unwrap()),
            HostLiteral::Domain
        );
        for ambiguous in [
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "256.1.2.3",
            "00.0.0.1",
            "127.0.0.0x1",
        ] {
            assert_eq!(
                HostLiteral::classify(&Domain::parse(ambiguous).unwrap()),
                HostLiteral::InvalidNumeric,
                "expected InvalidNumeric for {ambiguous}"
            );
        }
    }
}
