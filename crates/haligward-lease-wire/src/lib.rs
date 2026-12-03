#![forbid(unsafe_code)]

pub mod auth;
pub mod dto;
pub mod grammar;
pub mod strict_json;

pub use auth::*;
pub use dto::*;
pub use grammar::*;
pub use strict_json::*;

/// Maximum Unix-socket JSON-Lines frame and HTTP JSON body size (SPEC-001 HL-NET-005).
pub const MAX_FRAME_BYTES: usize = 65_536;

/// Maximum body size for `POST /auth/verify` (SPEC-003 §4.1).
pub const MAX_SSO_VERIFY_BODY: usize = 256 * 1024;

/// Maps a deterministic wire refusal code to its HTTP status code (SPEC-001 §4.5).
pub fn http_status_for_code(code: &str) -> u16 {
    match code {
        "" => 200,
        "frame_too_large" => 413,
        "unauthenticated" => 401,
        "forbidden" => 403,
        "unknown_tag" | "unknown_resource" | "unknown_lease" | "unknown_request" => 404,
        "request_id_conflict"
        | "duplicate_resource_id"
        | "pool_mode_mismatch"
        | "invalid_transition"
        | "request_not_cancellable"
        | "no_wait_busy"
        | "pool_disabled"
        | "duration_exceeds_max"
        | "wait_exceeds_max"
        | "adapter_required"
        | "queue_sequence_exhausted"
        | "lease_released"
        | "lease_expired"
        | "lease_evicted"
        | "request_timed_out"
        | "request_cancelled" => 409,
        "storage_unavailable"
        | "clock_unavailable"
        | "result_unknown"
        | "daemon_unavailable" => 503,
        _ => 400,
    }
}

/// Maps a deterministic wire refusal code to its CLI exit code (SPEC-001 §4.5).
pub fn cli_exit_status_for_code(code: &str) -> i32 {
    match code {
        "" => 0,
        "invalid_json"
        | "frame_too_large"
        | "unsupported_version"
        | "unknown_operation"
        | "invalid_request"
        | "invalid_tag"
        | "invalid_resource_id"
        | "invalid_lease_id"
        | "invalid_request_id"
        | "invalid_requester_id"
        | "invalid_duration"
        | "invalid_wait_mode"
        | "invalid_wait_timeout"
        | "invalid_pool_mode" => 2,
        "unknown_tag" | "unknown_resource" | "unknown_lease" | "unknown_request" => 3,
        "request_timed_out"
        | "request_cancelled"
        | "lease_released"
        | "lease_expired"
        | "lease_evicted" => 4,
        "duration_exceeds_max"
        | "wait_exceeds_max"
        | "adapter_required"
        | "pool_disabled"
        | "queue_sequence_exhausted"
        | "request_id_conflict"
        | "duplicate_resource_id"
        | "pool_mode_mismatch"
        | "invalid_transition"
        | "request_not_cancellable" => 5,
        "no_wait_busy" => 75,
        "unauthenticated" | "forbidden" => 6,
        "client_interrupted" => 130,
        _ => 69,
    }
}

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
