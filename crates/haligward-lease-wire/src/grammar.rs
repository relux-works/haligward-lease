use haligward_lease_core::{CoreError, LeaseClass};
use unicode_general_category::{GeneralCategory, get_general_category};
use url::Url;

/// Canonical tag or resource ID: `^[a-z0-9]+([._-][a-z0-9]+)*$` (matches Go `tagIDPattern`).
pub fn valid_tag_or_resource_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut prev_sep = true;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_sep = false;
        } else if (b == b'.' || b == b'_' || b == b'-') && !prev_sep && i + 1 < bytes.len() {
            prev_sep = true;
        } else {
            return false;
        }
    }
    !prev_sep
}

/// Canonical request ID: `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`, 1..=128 ASCII bytes.
pub fn valid_request_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b':' || b == b'-'
    })
}

/// Canonical lease ID: exactly 32 lowercase hexadecimal ASCII characters.
pub fn valid_lease_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 32
        && bytes
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical lowercase hyphenated 36-byte UUID (`8-4-4-4-12`).
pub fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            continue;
        }
        if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
    }
    true
}

/// Returns true iff `c` is printable UTF-8 matching Go's `unicode.IsPrint`
/// (categories L, M, N, P, S, plus ASCII space `0x20`).
fn is_go_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    matches!(
        get_general_category(c),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::NonspacingMark
            | GeneralCategory::SpacingMark
            | GeneralCategory::EnclosingMark
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
            | GeneralCategory::ConnectorPunctuation
            | GeneralCategory::DashPunctuation
            | GeneralCategory::OpenPunctuation
            | GeneralCategory::ClosePunctuation
            | GeneralCategory::InitialPunctuation
            | GeneralCategory::FinalPunctuation
            | GeneralCategory::OtherPunctuation
            | GeneralCategory::MathSymbol
            | GeneralCategory::CurrencySymbol
            | GeneralCategory::ModifierSymbol
            | GeneralCategory::OtherSymbol
    )
}

/// Canonical `requester_id` or `reason`: 1..=128 bytes of printable UTF-8.
pub fn valid_requester_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.chars().all(is_go_printable)
}

/// Canonical optional eviction reason: 1..=128 bytes of printable UTF-8.
pub fn valid_printable_reason(value: &str) -> bool {
    valid_requester_id(value)
}

/// Canonical webhook URL: `<= 512` bytes, no control chars/whitespace/backslashes,
/// explicit `http://` or `https://` authority with non-empty host (matching Go `url.ParseRequestURI`).
pub fn valid_webhook_url(value: &str) -> bool {
    if value.is_empty() || value.len() > 512 {
        return false;
    }
    if value
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return false;
    }
    let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    match Url::parse(value) {
        Ok(parsed) => {
            (parsed.scheme() == "http" || parsed.scheme() == "https") && parsed.has_host()
        }
        Err(_) => false,
    }
}

/// Canonical hook target name (`sanctuary_holder`, `sanctuary_supervisor`, `callback_name`)
/// or empty string for clearing a pool default.
pub fn valid_hook_name_or_clear(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    valid_short_id(value)
}

/// Short ASCII ID: 1..=64 bytes matching `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn valid_short_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
    })
}

pub fn valid_lease_class(value: &str) -> bool {
    matches!(value, "go-test" | "jvm-build")
}

pub fn parse_lease_class(value: &str) -> Option<LeaseClass> {
    match value {
        "go-test" => Some(LeaseClass::GoTest),
        "jvm-build" => Some(LeaseClass::JvmBuild),
        _ => None,
    }
}

pub fn mapped_lease_class(tag: &str) -> Option<&'static str> {
    match tag {
        "mac.go-test-manual" => Some("go-test"),
        "mac.jvm-build" => Some("jvm-build"),
        _ => None,
    }
}

/// Parses CLI duration grammar: positive base-10 integer + suffix in `{ns, us, ms, s, m, h}`.
pub fn parse_cli_duration(input: &str) -> Result<i64, CoreError> {
    if input.is_empty() {
        return Err(CoreError::InvalidDuration);
    }
    let units: [(&str, i64); 6] = [
        ("ns", 1),
        ("us", 1_000),
        ("ms", 1_000_000),
        ("s", 1_000_000_000),
        ("m", 60_000_000_000),
        ("h", 3_600_000_000_000),
    ];
    let mut matched: Option<(&str, i64)> = None;
    for (suffix, mult) in units {
        if let Some(digits) = input.strip_suffix(suffix) {
            matched = Some((digits, mult));
            break;
        }
    }
    let Some((digits, unit_ns)) = matched else {
        return Err(CoreError::InvalidDuration);
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidDuration);
    }
    let amount: i64 = digits.parse().map_err(|_| CoreError::InvalidDuration)?;
    if amount <= 0 {
        return Err(CoreError::InvalidDuration);
    }
    amount
        .checked_mul(unit_ns)
        .ok_or(CoreError::InvalidDuration)
}

/// Formats Unix UTC seconds + subsecond nanoseconds as `YYYY-MM-DDTHH:MM:SS.NNNNNNNNNZ`.
/// Uses Howard Hinnant's civil-from-days algorithm with zero external time-formatting panics.
pub fn format_utc_nanos(unix_secs: i64, subsec_nanos: u32) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let nanos = subsec_nanos.min(999_999_999);
    format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
    )
}
