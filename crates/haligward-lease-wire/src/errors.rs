//! SPEC-001 §4.5 and SPEC-002 deterministic refusal codes.
use haligward_lease_core::CoreError;

fn error_spec(err: CoreError) -> (&'static str, Option<u16>, i32) {
    match err {
        CoreError::InvalidJson => ("invalid_json", Some(400), 2),
        CoreError::FrameTooLarge => ("frame_too_large", Some(413), 2),
        CoreError::UnsupportedVersion => ("unsupported_version", Some(400), 2),
        CoreError::UnknownOperation => ("unknown_operation", Some(400), 2),
        CoreError::InvalidRequest => ("invalid_request", Some(400), 2),
        CoreError::InvalidTag => ("invalid_tag", Some(400), 2),
        CoreError::InvalidResourceId => ("invalid_resource_id", Some(400), 2),
        CoreError::InvalidLeaseId => ("invalid_lease_id", Some(400), 2),
        CoreError::InvalidRequestId => ("invalid_request_id", Some(400), 2),
        CoreError::InvalidRequesterId => ("invalid_requester_id", Some(400), 2),
        CoreError::InvalidDuration => ("invalid_duration", Some(400), 2),
        CoreError::InvalidWaitMode => ("invalid_wait_mode", Some(400), 2),
        CoreError::InvalidWaitTimeout => ("invalid_wait_timeout", Some(400), 2),
        CoreError::InvalidPoolMode => ("invalid_pool_mode", Some(400), 2),
        CoreError::UnknownTag => ("unknown_tag", Some(404), 3),
        CoreError::UnknownResource => ("unknown_resource", Some(404), 3),
        CoreError::UnknownLease => ("unknown_lease", Some(404), 3),
        CoreError::UnknownRequest => ("unknown_request", Some(404), 3),
        CoreError::RequestTimedOut => ("request_timed_out", Some(409), 4),
        CoreError::RequestCancelled => ("request_cancelled", Some(409), 4),
        CoreError::LeaseReleased => ("lease_released", Some(409), 4),
        CoreError::LeaseExpired => ("lease_expired", Some(409), 4),
        CoreError::LeaseEvicted => ("lease_evicted", Some(409), 4),
        CoreError::DurationExceedsMax => ("duration_exceeds_max", Some(409), 5),
        CoreError::WaitExceedsMax => ("wait_exceeds_max", Some(409), 5),
        CoreError::AdapterRequired => ("adapter_required", Some(409), 5),
        CoreError::PoolDisabled => ("pool_disabled", Some(409), 5),
        CoreError::QueueSequenceExhausted => ("queue_sequence_exhausted", Some(409), 5),
        CoreError::RequestIdConflict => ("request_id_conflict", Some(409), 5),
        CoreError::DuplicateResourceId => ("duplicate_resource_id", Some(409), 5),
        CoreError::PoolModeMismatch => ("pool_mode_mismatch", Some(409), 5),
        CoreError::InvalidTransition => ("invalid_transition", Some(409), 5),
        CoreError::RequestNotCancellable => ("request_not_cancellable", Some(409), 5),
        CoreError::NoWaitBusy => ("no_wait_busy", Some(409), 75),
        CoreError::Unauthenticated => ("unauthenticated", Some(401), 6),
        CoreError::Forbidden => ("forbidden", Some(403), 6),
        CoreError::DaemonUnavailable => ("daemon_unavailable", Some(503), 69),
        CoreError::ClockUnavailable => ("clock_unavailable", Some(503), 69),
        CoreError::ResultUnknown => ("result_unknown", Some(503), 69),
        CoreError::StorageUnavailable => ("storage_unavailable", Some(503), 69),
        CoreError::StateCorrupt => ("state_corrupt", Some(503), 69),
        CoreError::StateIncompatible => ("state_incompatible", Some(503), 69),
        CoreError::PermissionsInvalid => ("permissions_invalid", Some(503), 69),
        CoreError::UnsafeStatePath => ("unsafe_state_path", Some(503), 69),
        CoreError::SocketPathTooLong => ("socket_path_too_long", Some(503), 69),
        CoreError::InstanceRunning => ("instance_running", Some(503), 69),
        CoreError::SocketStaleUncertain => ("socket_stale_uncertain", Some(503), 69),
        CoreError::ClientInterrupted => ("client_interrupted", None, 130),
    }
}

pub fn core_error_code(err: CoreError) -> &'static str {
    error_spec(err).0
}

pub fn parse_core_error_code(code: &str) -> Option<CoreError> {
    match code {
        "invalid_json" => Some(CoreError::InvalidJson),
        "frame_too_large" => Some(CoreError::FrameTooLarge),
        "unsupported_version" => Some(CoreError::UnsupportedVersion),
        "unknown_operation" => Some(CoreError::UnknownOperation),
        "invalid_request" => Some(CoreError::InvalidRequest),
        "invalid_tag" => Some(CoreError::InvalidTag),
        "invalid_resource_id" => Some(CoreError::InvalidResourceId),
        "invalid_lease_id" => Some(CoreError::InvalidLeaseId),
        "invalid_request_id" => Some(CoreError::InvalidRequestId),
        "invalid_requester_id" => Some(CoreError::InvalidRequesterId),
        "invalid_duration" => Some(CoreError::InvalidDuration),
        "invalid_wait_mode" => Some(CoreError::InvalidWaitMode),
        "invalid_wait_timeout" => Some(CoreError::InvalidWaitTimeout),
        "invalid_pool_mode" => Some(CoreError::InvalidPoolMode),
        "unknown_tag" => Some(CoreError::UnknownTag),
        "unknown_resource" => Some(CoreError::UnknownResource),
        "unknown_lease" => Some(CoreError::UnknownLease),
        "unknown_request" => Some(CoreError::UnknownRequest),
        "request_timed_out" => Some(CoreError::RequestTimedOut),
        "request_cancelled" => Some(CoreError::RequestCancelled),
        "lease_released" => Some(CoreError::LeaseReleased),
        "lease_expired" => Some(CoreError::LeaseExpired),
        "lease_evicted" => Some(CoreError::LeaseEvicted),
        "duration_exceeds_max" => Some(CoreError::DurationExceedsMax),
        "wait_exceeds_max" => Some(CoreError::WaitExceedsMax),
        "adapter_required" => Some(CoreError::AdapterRequired),
        "pool_disabled" => Some(CoreError::PoolDisabled),
        "queue_sequence_exhausted" => Some(CoreError::QueueSequenceExhausted),
        "request_id_conflict" => Some(CoreError::RequestIdConflict),
        "duplicate_resource_id" => Some(CoreError::DuplicateResourceId),
        "pool_mode_mismatch" => Some(CoreError::PoolModeMismatch),
        "invalid_transition" => Some(CoreError::InvalidTransition),
        "request_not_cancellable" => Some(CoreError::RequestNotCancellable),
        "no_wait_busy" => Some(CoreError::NoWaitBusy),
        "unauthenticated" => Some(CoreError::Unauthenticated),
        "forbidden" => Some(CoreError::Forbidden),
        "daemon_unavailable" => Some(CoreError::DaemonUnavailable),
        "clock_unavailable" => Some(CoreError::ClockUnavailable),
        "result_unknown" => Some(CoreError::ResultUnknown),
        "storage_unavailable" => Some(CoreError::StorageUnavailable),
        "state_corrupt" => Some(CoreError::StateCorrupt),
        "state_incompatible" => Some(CoreError::StateIncompatible),
        "permissions_invalid" => Some(CoreError::PermissionsInvalid),
        "unsafe_state_path" => Some(CoreError::UnsafeStatePath),
        "socket_path_too_long" => Some(CoreError::SocketPathTooLong),
        "instance_running" => Some(CoreError::InstanceRunning),
        "socket_stale_uncertain" => Some(CoreError::SocketStaleUncertain),
        "client_interrupted" => Some(CoreError::ClientInterrupted),
        _ => None,
    }
}

pub fn core_error_http_status(err: CoreError) -> Option<u16> {
    error_spec(err).1
}

pub fn core_error_cli_exit_status(err: CoreError) -> i32 {
    error_spec(err).2
}

/// Preserve the string adapter's 400 fallback for unknown or CLI-only codes.
pub fn http_status_for_code(code: &str) -> u16 {
    if code.is_empty() {
        return 200;
    }
    parse_core_error_code(code)
        .and_then(core_error_http_status)
        .unwrap_or(400)
}

pub fn cli_exit_status_for_code(code: &str) -> i32 {
    if code.is_empty() {
        return 0;
    }
    parse_core_error_code(code).map_or(69, core_error_cli_exit_status)
}
