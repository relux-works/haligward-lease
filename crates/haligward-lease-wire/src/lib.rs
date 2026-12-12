#![forbid(unsafe_code)]

pub mod auth;
pub mod dto;
pub mod errors;
pub mod grammar;
pub mod refined;
pub mod strict_json;

pub use auth::*;
pub use dto::*;
pub use errors::*;
pub use grammar::*;
pub use refined::*;
pub use strict_json::*;

/// Maximum Unix-socket JSON-Lines frame and HTTP JSON body size (SPEC-001 HL-NET-005).
pub const MAX_FRAME_BYTES: usize = 65_536;

/// Maximum body size for `POST /auth/verify` (SPEC-003 §4.1).
pub const MAX_SSO_VERIFY_BODY: usize = 256 * 1024;

/// Returns the first non-empty trimmed environment variable value matching precedence.
pub fn first_non_empty_env(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}
