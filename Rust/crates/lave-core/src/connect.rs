use crate::KernelError;

const MAX_HEADER_BYTES: usize = 16_384;
const TERMINATOR: &[u8; 4] = b"\r\n\r\n";

/// Incremental, bounded HTTP/1.x `CONNECT` response parser (RFC 9110 §9.3.6 / RFC 9112).
///
/// Supports arbitrary fragmentation, multiple `1xx` interim responses (rejecting `101`),
/// enforces a strict 16 KiB cumulative header cap, and preserves any binary tunnel bytes
/// that arrive alongside the final `2xx` header.
#[derive(Debug, Default)]
pub struct ConnectResponse {
    buffer: Vec<u8>,
    consumed: usize,
}

impl ConnectResponse {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            consumed: 0,
        }
    }

    /// Feeds the next upstream fragment. Returns `Ok(Some(tunnel_prefix))` once a `2xx`
    /// response header completes, or `Ok(None)` if more header bytes are needed.
    pub fn receive(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>, KernelError> {
        if fragment.is_empty() {
            return Ok(None);
        }

        let remaining_budget = MAX_HEADER_BYTES.saturating_sub(self.consumed);
        if self.buffer.is_empty() && fragment.len() >= remaining_budget {
            let probe = &fragment[..remaining_budget];
            if find_subslice(probe, TERMINATOR).is_none() {
                return Err(KernelError::InvalidRequest);
            }
        }

        let previous_len = self.buffer.len();
        self.buffer.extend_from_slice(fragment);
        let mut search_start = previous_len.saturating_sub(3);

        while let Some(rel) = find_subslice(&self.buffer[search_start..], TERMINATOR) {
            let header_end = search_start + rel;
            let block_len = header_end + TERMINATOR.len();
            self.consumed = self.consumed.saturating_add(block_len);
            if self.consumed > MAX_HEADER_BYTES {
                return Err(KernelError::InvalidRequest);
            }

            let header_block = &self.buffer[..header_end];
            let line_end = find_subslice(header_block, b"\r\n").unwrap_or(header_block.len());
            let status = parse_status_code(&header_block[..line_end])?;

            self.buffer.drain(..block_len);
            search_start = 0;

            if (200..300).contains(&status) {
                return Ok(Some(std::mem::take(&mut self.buffer)));
            }
            if !(100..200).contains(&status) || status == 101 {
                return Err(KernelError::InvalidRequest);
            }
        }

        if self.consumed.saturating_add(self.buffer.len()) >= MAX_HEADER_BYTES {
            return Err(KernelError::InvalidRequest);
        }
        Ok(None)
    }
}

/// Parses RFC 9112 status-line: `HTTP/1.(0|1) SP 3DIGIT [ SP ... ]`.
fn parse_status_code(line: &[u8]) -> Result<u16, KernelError> {
    if line.len() < 12 {
        return Err(KernelError::InvalidRequest);
    }
    if &line[..7] != b"HTTP/1." || (line[7] != b'0' && line[7] != b'1') || line[8] != b' ' {
        return Err(KernelError::InvalidRequest);
    }
    let (d0, d1, d2) = (line[9], line[10], line[11]);
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return Err(KernelError::InvalidRequest);
    }
    if line.len() > 12 && line[12] != b' ' {
        return Err(KernelError::InvalidRequest);
    }
    Ok(u16::from(d0 - b'0') * 100 + u16::from(d1 - b'0') * 10 + u16::from(d2 - b'0'))
}

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_connect_preserves_binary_prefix() {
        let mut parser = ConnectResponse::new();
        for &byte in b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nProxy-Agent: test\r\n" {
            assert_eq!(parser.receive(&[byte]).unwrap(), None);
        }
        assert_eq!(
            parser.receive(&[13, 10, 0, 255]).unwrap(),
            Some(vec![0, 255])
        );
    }

    #[test]
    fn exact_16384_byte_header_with_tunnel_payload_succeeds() {
        let mut parser = ConnectResponse::new();
        let prefix = "HTTP/1.1 200 OK\r\nX-Pad: ";
        let suffix = "\r\n\r\n";
        let pad = "A".repeat(16_384 - prefix.len() - suffix.len());
        let mut bytes = format!("{prefix}{pad}{suffix}").into_bytes();
        bytes.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x05]);
        assert_eq!(
            parser.receive(&bytes).unwrap(),
            Some(vec![0x16, 0x03, 0x01, 0x00, 0x05])
        );
    }

    #[test]
    fn rejects_invalid_upgrade_auth_and_oversized() {
        for bad in [
            b"HTTP/1.1 101 Upgrade\r\n\r\n".as_slice(),
            b"HTTP/1.1 407 Auth\r\n\r\n".as_slice(),
            b"HTTP/1.1  200 OK\r\n\r\n".as_slice(),
            b" HTTP/1.1 200 OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 200OK\r\n\r\n".as_slice(),
            b"HTTP/2 200 OK\r\n\r\n".as_slice(),
        ] {
            let mut parser = ConnectResponse::new();
            assert_eq!(parser.receive(bad), Err(KernelError::InvalidRequest));
        }

        let mut p1 = ConnectResponse::new();
        assert_eq!(
            p1.receive(&vec![b'X'; 16_384]),
            Err(KernelError::InvalidRequest)
        );
        let mut p2 = ConnectResponse::new();
        assert_eq!(
            p2.receive(&vec![b'Y'; 32_768]),
            Err(KernelError::InvalidRequest)
        );
    }
}
