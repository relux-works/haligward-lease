/// Maximum signed 64-bit integer (`i64::MAX`, precomputed hex literal for Aeneas).
pub const MAX_INT64: i64 = 0x7FFF_FFFF_FFFF_FFFF;

/// Default maximum single lease duration for unclassified & go-test pools (20m in ns).
pub const DEFAULT_MAX_LEASE_NS: i64 = 1_200_000_000_000;

/// Default maximum single lease duration for jvm-build class pools (30m in ns).
pub const JVM_MAX_LEASE_NS: i64 = 1_800_000_000_000;

/// Default maximum queue wait timeout (4h in ns).
pub const DEFAULT_MAX_WAIT_NS: i64 = 14_400_000_000_000;

/// Closed deterministic refusal codes governed by SPEC-001, SPEC-002, and SPEC-004.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum CoreError {
    InvalidJson,
    FrameTooLarge,
    UnsupportedVersion,
    UnknownOperation,
    InvalidRequest,
    InvalidTag,
    InvalidResourceId,
    InvalidLeaseId,
    InvalidRequestId,
    InvalidRequesterId,
    InvalidDuration,
    InvalidWaitMode,
    InvalidWaitTimeout,
    InvalidPoolMode,
    UnknownTag,
    UnknownResource,
    UnknownLease,
    UnknownRequest,
    RequestTimedOut,
    RequestCancelled,
    LeaseReleased,
    LeaseExpired,
    LeaseEvicted,
    DurationExceedsMax,
    WaitExceedsMax,
    AdapterRequired,
    PoolDisabled,
    QueueSequenceExhausted,
    RequestIdConflict,
    DuplicateResourceId,
    PoolModeMismatch,
    InvalidTransition,
    RequestNotCancellable,
    NoWaitBusy,
    Unauthenticated,
    Forbidden,
    DaemonUnavailable,
    ClockUnavailable,
    ResultUnknown,
    StorageUnavailable,
    StateCorrupt,
    StateIncompatible,
    PermissionsInvalid,
    UnsafeStatePath,
    SocketPathTooLong,
    InstanceRunning,
    SocketStaleUncertain,
    ClientInterrupted,
}

#[cfg(feature = "debug")]
impl CoreError {
    pub fn as_str(self) -> &'static str {
        match self {
            CoreError::InvalidJson => "invalid_json",
            CoreError::FrameTooLarge => "frame_too_large",
            CoreError::UnsupportedVersion => "unsupported_version",
            CoreError::UnknownOperation => "unknown_operation",
            CoreError::InvalidRequest => "invalid_request",
            CoreError::InvalidTag => "invalid_tag",
            CoreError::InvalidResourceId => "invalid_resource_id",
            CoreError::InvalidLeaseId => "invalid_lease_id",
            CoreError::InvalidRequestId => "invalid_request_id",
            CoreError::InvalidRequesterId => "invalid_requester_id",
            CoreError::InvalidDuration => "invalid_duration",
            CoreError::InvalidWaitMode => "invalid_wait_mode",
            CoreError::InvalidWaitTimeout => "invalid_wait_timeout",
            CoreError::InvalidPoolMode => "invalid_pool_mode",
            CoreError::UnknownTag => "unknown_tag",
            CoreError::UnknownResource => "unknown_resource",
            CoreError::UnknownLease => "unknown_lease",
            CoreError::UnknownRequest => "unknown_request",
            CoreError::RequestTimedOut => "request_timed_out",
            CoreError::RequestCancelled => "request_cancelled",
            CoreError::LeaseReleased => "lease_released",
            CoreError::LeaseExpired => "lease_expired",
            CoreError::LeaseEvicted => "lease_evicted",
            CoreError::DurationExceedsMax => "duration_exceeds_max",
            CoreError::WaitExceedsMax => "wait_exceeds_max",
            CoreError::AdapterRequired => "adapter_required",
            CoreError::PoolDisabled => "pool_disabled",
            CoreError::QueueSequenceExhausted => "queue_sequence_exhausted",
            CoreError::RequestIdConflict => "request_id_conflict",
            CoreError::DuplicateResourceId => "duplicate_resource_id",
            CoreError::PoolModeMismatch => "pool_mode_mismatch",
            CoreError::InvalidTransition => "invalid_transition",
            CoreError::RequestNotCancellable => "request_not_cancellable",
            CoreError::NoWaitBusy => "no_wait_busy",
            CoreError::Unauthenticated => "unauthenticated",
            CoreError::Forbidden => "forbidden",
            CoreError::DaemonUnavailable => "daemon_unavailable",
            CoreError::ClockUnavailable => "clock_unavailable",
            CoreError::ResultUnknown => "result_unknown",
            CoreError::StorageUnavailable => "storage_unavailable",
            CoreError::StateCorrupt => "state_corrupt",
            CoreError::StateIncompatible => "state_incompatible",
            CoreError::PermissionsInvalid => "permissions_invalid",
            CoreError::UnsafeStatePath => "unsafe_state_path",
            CoreError::SocketPathTooLong => "socket_path_too_long",
            CoreError::InstanceRunning => "instance_running",
            CoreError::SocketStaleUncertain => "socket_stale_uncertain",
            CoreError::ClientInterrupted => "client_interrupted",
        }
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum PoolMode {
    Manual,
    Command,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum LeaseClass {
    Unclassified,
    GoTest,
    JvmBuild,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum ResourceState {
    Available,
    Leased,
    Disabled,
    CleanupPending,
    Quarantined,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum RequestState {
    Queued,
    Leased,
    Released,
    Expired,
    Evicted,
    Cancelled,
    TimedOut,
    Refused,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum LeaseState {
    Active,
    Released,
    Expired,
    Evicted,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum WaitMode {
    Wait,
    NoWait,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum EffectiveRole {
    None,
    Watcher,
    Consumer,
    Admin,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum LeaseAction {
    ResourceAdd,
    ResourceDisable,
    ResourceEnable,
    ResourceRecover,
    PoolConfigure,
    LeaseAcquire,
    LeaseWait,
    LeaseRenew,
    LeaseCancel,
    LeaseRelease,
    LeaseEvict,
    LeaseStatus,
    ServiceStatus,
    QueueStatus,
    AuditList,
    EvictionList,
    RbacGrant,
    RbacRevoke,
    RbacList,
}
