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

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct NonNegativeI64(i64);

impl NonNegativeI64 {
    pub fn parse(v: i64) -> Result<Self, CoreError> {
        if v < 0 {
            Err(CoreError::InvalidRequest)
        } else {
            Ok(Self(v))
        }
    }

    pub fn value(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct PositiveI64(i64);

impl PositiveI64 {
    pub fn parse(v: i64) -> Result<Self, CoreError> {
        if v < 1 {
            Err(CoreError::InvalidRequest)
        } else {
            Ok(Self(v))
        }
    }

    pub fn value(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct FencingToken(i64);

impl FencingToken {
    pub fn parse(v: i64) -> Result<Self, CoreError> {
        if v < 0 {
            Err(CoreError::InvalidTransition)
        } else {
            Ok(Self(v))
        }
    }

    pub fn value(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct LeaseFencingToken(i64);

impl LeaseFencingToken {
    pub fn parse(v: i64) -> Result<Self, CoreError> {
        if v < 1 {
            Err(CoreError::InvalidTransition)
        } else {
            Ok(Self(v))
        }
    }

    pub fn value(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum StopConfirmation {
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum BootEpochMatch {
    SameBoot,
    BootChanged,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum WaitSpec {
    NoWait,
    Wait(PositiveI64),
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum MaxActiveCap {
    Unlimited,
    Bounded(PositiveI64),
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum MaxActivePatch {
    Unchanged,
    Clear,
    Set(PositiveI64),
}

/// Only an omitted timeout is legal with no_wait, including when the supplied value is zero.
pub fn parse_wait_spec(
    mode: WaitMode,
    has_timeout: bool,
    timeout_ns: i64,
) -> Result<WaitSpec, CoreError> {
    match mode {
        WaitMode::NoWait => {
            if has_timeout || timeout_ns != 0 {
                Err(CoreError::InvalidWaitTimeout)
            } else {
                Ok(WaitSpec::NoWait)
            }
        }
        WaitMode::Wait => {
            if !has_timeout {
                return Err(CoreError::InvalidWaitTimeout);
            }
            match PositiveI64::parse(timeout_ns) {
                Ok(timeout) => Ok(WaitSpec::Wait(timeout)),
                Err(_) => Err(CoreError::InvalidWaitTimeout),
            }
        }
    }
}

pub fn parse_max_active_cap(has_max: bool, max_active: i64) -> Result<MaxActiveCap, CoreError> {
    if has_max {
        Ok(MaxActiveCap::Bounded(PositiveI64::parse(max_active)?))
    } else {
        Ok(MaxActiveCap::Unlimited)
    }
}

pub fn parse_max_active_patch(
    clear: bool,
    has_value: bool,
    value: i64,
) -> Result<MaxActivePatch, CoreError> {
    if clear && has_value {
        return Err(CoreError::InvalidRequest);
    }
    if clear {
        return Ok(MaxActivePatch::Clear);
    }
    if has_value {
        Ok(MaxActivePatch::Set(PositiveI64::parse(value)?))
    } else {
        Ok(MaxActivePatch::Unchanged)
    }
}
