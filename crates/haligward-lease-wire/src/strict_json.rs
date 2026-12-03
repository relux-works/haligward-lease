use std::collections::HashSet;

use haligward_lease_core::CoreError;

use crate::MAX_FRAME_BYTES;

/// Validates a wire JSON object frame:
/// - size <= `MAX_FRAME_BYTES` (65,536)
/// - valid UTF-8
/// - strictly one JSON object, no trailing tokens
/// - unique object keys at every nesting level
/// - no unpaired UTF-16 surrogates in `\uXXXX` escapes
pub fn validate_strict_json_object(raw: &[u8]) -> Result<(), CoreError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge);
    }
    let text = std::str::from_utf8(raw).map_err(|_| CoreError::InvalidJson)?;
    let mut parser = StrictJsonScanner::new(text.as_bytes());
    parser.skip_ws();
    if parser.peek() != Some(b'{') {
        return Err(CoreError::InvalidJson);
    }
    parser.scan_object(0)?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(CoreError::InvalidJson);
    }
    Ok(())
}

/// Parses a strict base-10 JSON integer (`^-?(0|[1-9][0-9]*)$`), rejecting floats,
/// exponents, strings, and booleans.
pub fn parse_strict_i64(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let digits = if bytes[0] == b'-' {
        &bytes[1..]
    } else {
        bytes
    };
    if digits.is_empty() {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Decodes a JSON string token and verifies valid UTF-8 with no unpaired UTF-16 surrogates.
pub fn parse_strict_json_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return None;
    }
    let mut scanner = StrictJsonScanner::new(bytes);
    let decoded = scanner.scan_string().ok()?;
    if scanner.pos != bytes.len() {
        return None;
    }
    Some(decoded)
}

const MAX_NESTING: usize = 64;

struct StrictJsonScanner<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonScanner<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), CoreError> {
        if depth > MAX_NESTING {
            return Err(CoreError::InvalidJson);
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b'"') => self.scan_string().map(|_| ()),
            Some(b't') => self.expect_bytes(b"true"),
            Some(b'f') => self.expect_bytes(b"false"),
            Some(b'n') => self.expect_bytes(b"null"),
            Some(b'-') | Some(b'0'..=b'9') => self.scan_number(),
            _ => Err(CoreError::InvalidJson),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), CoreError> {
        if self.src.len().saturating_sub(self.pos) < expected.len() {
            return Err(CoreError::InvalidJson);
        }
        if &self.src[self.pos..self.pos + expected.len()] != expected {
            return Err(CoreError::InvalidJson);
        }
        self.pos += expected.len();
        Ok(())
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), CoreError> {
        if self.next() != Some(b'{') {
            return Err(CoreError::InvalidJson);
        }
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CoreError::InvalidJson);
            }
            let key = self.scan_string()?;
            if !keys.insert(key) {
                return Err(CoreError::InvalidJson);
            }
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(CoreError::InvalidJson);
            }
            self.scan_value(depth)?;
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(()),
                _ => return Err(CoreError::InvalidJson),
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), CoreError> {
        if self.next() != Some(b'[') {
            return Err(CoreError::InvalidJson);
        }
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.scan_value(depth)?;
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(()),
                _ => return Err(CoreError::InvalidJson),
            }
        }
    }

    fn scan_string(&mut self) -> Result<String, CoreError> {
        if self.next() != Some(b'"') {
            return Err(CoreError::InvalidJson);
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                0x00..=0x1F => return Err(CoreError::InvalidJson),
                b'\\' => {
                    let esc = self.next().ok_or(CoreError::InvalidJson)?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.scan_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err(CoreError::InvalidJson);
                                }
                                let low = self.scan_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(CoreError::InvalidJson);
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or(CoreError::InvalidJson)?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(CoreError::InvalidJson);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or(CoreError::InvalidJson)?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(CoreError::InvalidJson),
                    }
                }
                _ => {
                    // Already validated UTF-8 slice; decode full char cleanly.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.src[start..])
                        .map_err(|_| CoreError::InvalidJson)?;
                    let ch = rest.chars().next().ok_or(CoreError::InvalidJson)?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(CoreError::InvalidJson)
    }

    fn scan_hex4(&mut self) -> Result<u16, CoreError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next().ok_or(CoreError::InvalidJson)?;
            let nib: u16 = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(CoreError::InvalidJson),
            };
            val = (val << 4) | nib;
        }
        Ok(val)
    }

    fn scan_number(&mut self) -> Result<(), CoreError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(CoreError::InvalidJson),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}
