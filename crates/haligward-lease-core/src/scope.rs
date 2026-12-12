//! Pure SPEC-002 subject, grant and scope rules shared by the wire and policy layers.
use crate::types::{CoreError, EffectiveRole};

fn alphanumeric(b: u8) -> bool {
    (b >= b'a' && b <= b'z') || (b >= b'0' && b <= b'9')
}

fn separator(b: u8) -> bool {
    b == b'.' || b == b'_' || b == b'-'
}

pub fn valid_tag_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let mut needs_alphanumeric = true;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if alphanumeric(b) {
            needs_alphanumeric = false;
        } else if !needs_alphanumeric && separator(b) {
            needs_alphanumeric = true;
        } else {
            return false;
        }
        i += 1;
    }
    !needs_alphanumeric
}

pub fn valid_scope_prefix_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 128 || !alphanumeric(bytes[0]) {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        if !alphanumeric(bytes[i]) && !separator(bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

pub fn valid_short_id_bytes(bytes: &[u8]) -> bool {
    bytes.len() <= 64 && valid_scope_prefix_bytes(bytes)
}

pub fn valid_subject_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 128 || !alphanumeric(bytes[0]) {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' {
            // Reject a complete ".." segment, while allowing dots within a name.
            if i + 2 < bytes.len()
                && bytes[i + 1] == b'.'
                && bytes[i + 2] == b'.'
                && (i + 3 == bytes.len() || bytes[i + 3] == b'/')
            {
                return false;
            }
        } else if b != b':' && !separator(b) && !alphanumeric(b) {
            return false;
        }
        i += 1;
    }
    true
}

fn starts_with(bytes: &[u8], prefix: &[u8]) -> bool {
    if bytes.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if bytes[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && starts_with(a, b)
}

fn global(pattern: &[u8]) -> bool {
    pattern.len() == 1 && pattern[0] == b'*'
}

pub fn validate_scope_bytes(pattern: &[u8]) -> bool {
    if global(pattern) {
        return true;
    }
    if starts_with(pattern, b"tag:") {
        return valid_tag_bytes(&pattern[4..]);
    }
    starts_with(pattern, b"prefix:") && valid_scope_prefix_bytes(&pattern[7..])
}

pub fn validate_subject_pattern_bytes(pat: &[u8]) -> bool {
    if starts_with(pat, b"role:") {
        valid_short_id_bytes(&pat[5..])
    } else {
        valid_subject_bytes(pat)
    }
}

pub fn scope_matches_bytes(pattern: &[u8], target_tag: &[u8]) -> bool {
    if !validate_scope_bytes(pattern) {
        return false;
    }
    if target_tag.is_empty() {
        return global(pattern);
    }
    if !valid_tag_bytes(target_tag) {
        return false;
    }
    if global(pattern) {
        return true;
    }
    if starts_with(pattern, b"tag:") {
        return equal(&pattern[4..], target_tag);
    }
    let prefix = &pattern[7..];
    if !starts_with(target_tag, prefix) {
        return false;
    }
    let n = prefix.len();
    n == target_tag.len() || separator(prefix[n - 1]) || separator(target_tag[n])
}

pub fn subject_matches_bytes(
    grant_subject: &[u8],
    caller_sub: &[u8],
    caller_role_profile: &[u8],
) -> bool {
    if !valid_subject_bytes(caller_sub) || !validate_subject_pattern_bytes(grant_subject) {
        return false;
    }
    if starts_with(grant_subject, b"role:") {
        equal(&grant_subject[5..], caller_role_profile)
    } else {
        equal(grant_subject, caller_sub)
    }
}

pub fn role_max(a: EffectiveRole, b: EffectiveRole) -> EffectiveRole {
    match (a, b) {
        (EffectiveRole::Admin, _) | (_, EffectiveRole::Admin) => EffectiveRole::Admin,
        (EffectiveRole::Consumer, _) | (_, EffectiveRole::Consumer) => EffectiveRole::Consumer,
        (EffectiveRole::Watcher, _) | (_, EffectiveRole::Watcher) => EffectiveRole::Watcher,
        _ => EffectiveRole::None,
    }
}

pub fn effective_role_step(
    current: EffectiveRole,
    matches_grant: bool,
    grant_role: EffectiveRole,
) -> EffectiveRole {
    if matches_grant {
        role_max(current, grant_role)
    } else {
        current
    }
}

/// Normalized SealLink levels: 1 = read, 2 = write, 3 = admin.
pub fn translate_seallink_level_code(code: u8) -> EffectiveRole {
    match code {
        1 => EffectiveRole::Watcher,
        2 => EffectiveRole::Consumer,
        3 => EffectiveRole::Admin,
        _ => EffectiveRole::None,
    }
}

/// Inclusive skew bounds. Positive claim times allow subtraction from iat
/// and comparison of a positive expiry lag without overflowing i64.
pub fn check_claim_times(
    iat: i64,
    exp: i64,
    now_unix: i64,
    max_skew_secs: i64,
) -> Result<(), CoreError> {
    if iat <= 0 || exp <= iat || max_skew_secs < 0 {
        return Err(CoreError::Unauthenticated);
    }
    if now_unix < iat - max_skew_secs || (now_unix > exp && now_unix - exp > max_skew_secs) {
        return Err(CoreError::Unauthenticated);
    }
    Ok(())
}
