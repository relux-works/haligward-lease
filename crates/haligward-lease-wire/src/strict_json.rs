use std::collections::HashSet;

use haligward_lease_core::CoreError;

use crate::MAX_FRAME_BYTES;

/// Maximum container nesting depth matching Go's `encoding/json` (`maxNestingDepth = 10000`).
const MAX_NESTING: usize = 10_000;

/// Validates a wire JSON object frame in O(N) time and iterative O(depth) heap memory:
/// - size <= `MAX_FRAME_BYTES` (65,536)
/// - valid UTF-8
/// - strictly one JSON object, no trailing tokens
/// - unique object keys at every nesting level
/// - matches Go's `encoding/json` frame boundary (unpaired `\uXXXX` surrogates inside
///   strings are decoded as U+FFFD at the frame layer so field-specific validators like
///   `valid_json_string_unicode` return field-specific errors such as `invalid_requester_id`).
pub fn validate_strict_json_object(raw: &[u8]) -> Result<(), CoreError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge);
    }
    let text = std::str::from_utf8(raw).map_err(|_| CoreError::InvalidJson)?;
    let mut parser = StrictJsonScanner::new(text);
    parser.skip_ws();
    if parser.peek() != Some(b'{') {
        return Err(CoreError::InvalidJson);
    }
    parser.scan_root_object()?;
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

/// Returns true iff `raw` is a valid JSON string literal containing valid UTF-8
/// with NO unpaired UTF-16 surrogates (matching Go's `validJSONStringUnicode`).
pub fn valid_json_string_unicode(raw: &str) -> bool {
    parse_strict_json_string(raw).is_some()
}

/// Decodes a JSON string token and verifies valid UTF-8 with no unpaired UTF-16 surrogates.
pub fn parse_strict_json_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return None;
    }
    let mut scanner = StrictJsonScanner::new(trimmed);
    let decoded = scanner.scan_string(true).ok()?;
    if scanner.pos != bytes.len() {
        return None;
    }
    Some(decoded)
}

enum Container {
    Object {
        keys: HashSet<String>,
        expect_key_or_end: bool,
        first: bool,
    },
    Array {
        first: bool,
    },
}

struct StrictJsonScanner<'a> {
    text: &'a str,
    src: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonScanner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            src: text.as_bytes(),
            pos: 0,
        }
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

    fn scan_root_object(&mut self) -> Result<(), CoreError> {
        if self.next() != Some(b'{') {
            return Err(CoreError::InvalidJson);
        }
        let mut stack: Vec<Container> = vec![Container::Object {
            keys: HashSet::new(),
            expect_key_or_end: true,
            first: true,
        }];

        while let Some(top) = stack.last_mut() {
            self.skip_ws();
            match top {
                Container::Object {
                    keys,
                    expect_key_or_end,
                    first,
                } => {
                    if *expect_key_or_end {
                        if *first && self.peek() == Some(b'}') {
                            self.pos += 1;
                            stack.pop();
                            continue;
                        }
                        if self.peek() != Some(b'"') {
                            return Err(CoreError::InvalidJson);
                        }
                        let key = self.scan_string(false)?;
                        if !keys.insert(key) {
                            return Err(CoreError::InvalidJson);
                        }
                        self.skip_ws();
                        if self.next() != Some(b':') {
                            return Err(CoreError::InvalidJson);
                        }
                        *expect_key_or_end = false;
                        *first = false;
                        self.skip_ws();
                        if let Some(child) = self.scan_value_or_open(stack.len())? {
                            stack.push(child);
                        }
                    } else {
                        match self.next() {
                            Some(b',') => {
                                *expect_key_or_end = true;
                            }
                            Some(b'}') => {
                                stack.pop();
                            }
                            _ => return Err(CoreError::InvalidJson),
                        }
                    }
                }
                Container::Array { first } => {
                    if *first {
                        if self.peek() == Some(b']') {
                            self.pos += 1;
                            stack.pop();
                            continue;
                        }
                        *first = false;
                        if let Some(child) = self.scan_value_or_open(stack.len())? {
                            stack.push(child);
                        }
                    } else {
                        match self.next() {
                            Some(b',') => {
                                self.skip_ws();
                                if let Some(child) = self.scan_value_or_open(stack.len())? {
                                    stack.push(child);
                                }
                            }
                            Some(b']') => {
                                stack.pop();
                            }
                            _ => return Err(CoreError::InvalidJson),
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn scan_value_or_open(&mut self, current_depth: usize) -> Result<Option<Container>, CoreError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                if current_depth >= MAX_NESTING {
                    return Err(CoreError::InvalidJson);
                }
                self.pos += 1;
                Ok(Some(Container::Object {
                    keys: HashSet::new(),
                    expect_key_or_end: true,
                    first: true,
                }))
            }
            Some(b'[') => {
                if current_depth >= MAX_NESTING {
                    return Err(CoreError::InvalidJson);
                }
                self.pos += 1;
                Ok(Some(Container::Array { first: true }))
            }
            Some(b'"') => {
                let _ = self.scan_string(false)?;
                Ok(None)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(None)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(None)
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(None)
            }
            Some(b'-') | Some(b'0'..=b'9') => {
                self.scan_number()?;
                Ok(None)
            }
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

    fn scan_string(&mut self, strict_surrogates: bool) -> Result<String, CoreError> {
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
                                let saved = self.pos;
                                let paired = if self.peek() == Some(b'\\')
                                    && self.src.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    match self.scan_hex4() {
                                        Ok(low) if (0xDC00..=0xDFFF).contains(&low) => Some(low),
                                        Ok(_) => {
                                            self.pos = saved;
                                            None
                                        }
                                        Err(e) => return Err(e),
                                    }
                                } else {
                                    None
                                };
                                if let Some(low) = paired {
                                    let cp = 0x10000
                                        + (((u32::from(code) - 0xD800) << 10)
                                            | (u32::from(low) - 0xDC00));
                                    let ch = char::from_u32(cp).ok_or(CoreError::InvalidJson)?;
                                    out.push(ch);
                                } else if strict_surrogates {
                                    return Err(CoreError::InvalidJson);
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                if strict_surrogates {
                                    return Err(CoreError::InvalidJson);
                                }
                                out.push('\u{FFFD}');
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or(CoreError::InvalidJson)?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(CoreError::InvalidJson),
                    }
                }
                0x20..=0x7F => {
                    out.push(b as char);
                }
                _ => {
                    // O(1) decode from the already-validated UTF-8 `&str`.
                    let start = self.pos - 1;
                    let ch = self.text[start..]
                        .chars()
                        .next()
                        .ok_or(CoreError::InvalidJson)?;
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
        match self.next() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(CoreError::InvalidJson),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.next(), Some(b'0'..=b'9')) {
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
            if !matches!(self.next(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}
