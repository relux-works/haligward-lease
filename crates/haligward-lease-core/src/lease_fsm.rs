use crate::types::{BootEpochMatch, CoreError, LeaseState, MAX_INT64, RequestState};

/// Returns true iff `s` is a terminal request state (immutable forever).
pub fn is_request_terminal(s: RequestState) -> bool {
    match s {
        RequestState::Queued | RequestState::Leased => false,
        RequestState::Released
        | RequestState::Expired
        | RequestState::Evicted
        | RequestState::Cancelled
        | RequestState::TimedOut
        | RequestState::Refused => true,
    }
}

/// Returns true iff `s` is a terminal lease state (immutable forever).
pub fn is_lease_terminal(s: LeaseState) -> bool {
    match s {
        LeaseState::Active => false,
        LeaseState::Released | LeaseState::Expired | LeaseState::Evicted => true,
    }
}

/// Inclusive monotonic deadline check (SPEC-001 HL-CORE-006):
/// at `monotonic_now >= deadline_monotonic_ns`, the lease or wait has expired.
pub fn is_deadline_reached(monotonic_now: i64, deadline_monotonic_ns: i64) -> bool {
    monotonic_now >= deadline_monotonic_ns
}

/// Monotonic deadlines from a different boot cannot authorize a live lease or wait.
pub fn is_deadline_or_boot_reached(
    epoch: BootEpochMatch,
    monotonic_now: i64,
    deadline_monotonic_ns: i64,
) -> bool {
    match epoch {
        BootEpochMatch::BootChanged => true,
        BootEpochMatch::SameBoot => is_deadline_reached(monotonic_now, deadline_monotonic_ns),
    }
}

/// Returns true iff a request is currently `Queued` and strictly before its wait deadline.
pub fn can_promote_waiter(
    req_state: RequestState,
    epoch: BootEpochMatch,
    monotonic_now: i64,
    wait_deadline_monotonic_ns: i64,
) -> bool {
    match req_state {
        RequestState::Queued => {
            !is_deadline_or_boot_reached(epoch, monotonic_now, wait_deadline_monotonic_ns)
        }
        _ => false,
    }
}

/// Input for pure `lease.renew` validation (SPEC-001 HL-CORE-005).
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct RenewInput {
    pub lease_state: LeaseState,
    pub boot_epoch: BootEpochMatch,
    pub monotonic_now: i64,
    pub granted_monotonic_ns: i64,
    pub current_hard_end_monotonic_ns: i64,
    pub duration_ns: i64,
    pub max_lease_ns: i64,
    pub max_total_lease_ns: i64,
}

/// Verified renewal result returned by `evaluate_renew`.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct RenewVerdict {
    pub new_hard_end_monotonic_ns: i64,
    pub new_duration_ns: i64,
}

pub fn check_renew_duration_positive(duration_ns: i64) -> Result<(), CoreError> {
    if duration_ns <= 0 {
        Err(CoreError::InvalidRequest)
    } else {
        Ok(())
    }
}

pub fn check_renew_clocks_non_negative(
    monotonic_now: i64,
    granted_monotonic_ns: i64,
) -> Result<(), CoreError> {
    if monotonic_now < 0 || granted_monotonic_ns < 0 {
        Err(CoreError::ClockUnavailable)
    } else {
        Ok(())
    }
}

pub fn check_lease_active_for_renew(state: LeaseState) -> Result<(), CoreError> {
    match state {
        LeaseState::Active => Ok(()),
        LeaseState::Released => Err(CoreError::LeaseReleased),
        LeaseState::Expired => Err(CoreError::LeaseExpired),
        LeaseState::Evicted => Err(CoreError::LeaseEvicted),
    }
}

pub fn check_lease_not_overdue(
    epoch: BootEpochMatch,
    monotonic_now: i64,
    current_hard_end_monotonic_ns: i64,
) -> Result<(), CoreError> {
    if is_deadline_or_boot_reached(epoch, monotonic_now, current_hard_end_monotonic_ns) {
        Err(CoreError::LeaseExpired)
    } else {
        Ok(())
    }
}

pub fn check_renew_single_cap(
    duration_ns: i64,
    max_lease_ns: i64,
    monotonic_now: i64,
) -> Result<(), CoreError> {
    if duration_ns > max_lease_ns {
        return Err(CoreError::DurationExceedsMax);
    }
    if monotonic_now < 0 {
        return Err(CoreError::ClockUnavailable);
    }
    if duration_ns > MAX_INT64 - monotonic_now {
        return Err(CoreError::DurationExceedsMax);
    }
    Ok(())
}

/// Evaluates `lease.renew` atomically:
/// `new_hard_end = max(current_hard_end, monotonic_now + duration_ns)`,
/// bounded by `max_lease_ns` and `max_total_lease_ns`, refusing overdue/terminal leases.
pub fn evaluate_renew(inp: RenewInput) -> Result<RenewVerdict, CoreError> {
    check_renew_duration_positive(inp.duration_ns)?;
    check_renew_clocks_non_negative(inp.monotonic_now, inp.granted_monotonic_ns)?;
    check_lease_active_for_renew(inp.lease_state)?;
    check_lease_not_overdue(
        inp.boot_epoch,
        inp.monotonic_now,
        inp.current_hard_end_monotonic_ns,
    )?;
    check_renew_single_cap(inp.duration_ns, inp.max_lease_ns, inp.monotonic_now)?;
    let candidate = inp.monotonic_now + inp.duration_ns;
    let new_hard_end = if candidate > inp.current_hard_end_monotonic_ns {
        candidate
    } else {
        inp.current_hard_end_monotonic_ns
    };
    if new_hard_end < inp.granted_monotonic_ns {
        return Err(CoreError::DurationExceedsMax);
    }
    let new_duration = new_hard_end - inp.granted_monotonic_ns;
    if new_duration > inp.max_total_lease_ns {
        return Err(CoreError::DurationExceedsMax);
    }
    Ok(RenewVerdict {
        new_hard_end_monotonic_ns: new_hard_end,
        new_duration_ns: new_duration,
    })
}

/// Evaluates `lease.cancel` with strict mutual exclusion against granted/terminal requests,
/// replaying `stored_refusal` when the request is already `Refused` (matching Go `scheduler.go`).
pub fn evaluate_cancel_with_outcome(
    req_state: RequestState,
    epoch: BootEpochMatch,
    monotonic_now: i64,
    wait_deadline_monotonic_ns: i64,
    stored_refusal: CoreError,
) -> Result<RequestState, CoreError> {
    match req_state {
        RequestState::Queued => {
            if is_deadline_or_boot_reached(epoch, monotonic_now, wait_deadline_monotonic_ns) {
                Err(CoreError::RequestTimedOut)
            } else {
                Ok(RequestState::Cancelled)
            }
        }
        RequestState::Leased
        | RequestState::Released
        | RequestState::Expired
        | RequestState::Evicted => Err(CoreError::RequestNotCancellable),
        RequestState::Cancelled => Err(CoreError::RequestCancelled),
        RequestState::TimedOut => Err(CoreError::RequestTimedOut),
        RequestState::Refused => Err(stored_refusal),
    }
}

/// Evaluates `lease.release`: active non-overdue becomes `Released`, overdue becomes `Expired`,
/// and already-terminal leases remain idempotently unchanged.
pub fn evaluate_release(
    lease_state: LeaseState,
    epoch: BootEpochMatch,
    monotonic_now: i64,
    hard_end_monotonic_ns: i64,
) -> LeaseState {
    match lease_state {
        LeaseState::Active => {
            if is_deadline_or_boot_reached(epoch, monotonic_now, hard_end_monotonic_ns) {
                LeaseState::Expired
            } else {
                LeaseState::Released
            }
        }
        other => other,
    }
}

/// Evaluates `lease.evict`: active non-overdue becomes `Evicted`, overdue becomes `Expired`,
/// and already-terminal leases remain idempotently unchanged.
pub fn evaluate_evict(
    lease_state: LeaseState,
    epoch: BootEpochMatch,
    monotonic_now: i64,
    hard_end_monotonic_ns: i64,
) -> LeaseState {
    match lease_state {
        LeaseState::Active => {
            if is_deadline_or_boot_reached(epoch, monotonic_now, hard_end_monotonic_ns) {
                LeaseState::Expired
            } else {
                LeaseState::Evicted
            }
        }
        other => other,
    }
}

/// Lease lifecycle step operation used for trace-level irreversibility proofs.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum LeaseStepOp {
    ExpireCheck,
    Release,
    Evict,
}

/// Executes one pure lease transition step; terminal states are absorbing fixed points.
pub fn step_lease(
    lease_state: LeaseState,
    op: LeaseStepOp,
    epoch: BootEpochMatch,
    monotonic_now: i64,
    hard_end_monotonic_ns: i64,
) -> LeaseState {
    match op {
        LeaseStepOp::ExpireCheck => match lease_state {
            LeaseState::Active => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, hard_end_monotonic_ns) {
                    LeaseState::Expired
                } else {
                    LeaseState::Active
                }
            }
            other => other,
        },
        LeaseStepOp::Release => {
            evaluate_release(lease_state, epoch, monotonic_now, hard_end_monotonic_ns)
        }
        LeaseStepOp::Evict => {
            evaluate_evict(lease_state, epoch, monotonic_now, hard_end_monotonic_ns)
        }
    }
}

/// Request lifecycle step operation used for trace-level irreversibility proofs.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum RequestStepOp {
    Promote,
    TimeoutCheck,
    Cancel,
    Release,
    Expire,
    Evict,
}

/// Executes one pure request transition step; terminal states are absorbing fixed points.
pub fn step_request(
    req_state: RequestState,
    op: RequestStepOp,
    epoch: BootEpochMatch,
    monotonic_now: i64,
    deadline_monotonic_ns: i64,
) -> RequestState {
    match req_state {
        RequestState::Queued => match op {
            RequestStepOp::Promote => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, deadline_monotonic_ns) {
                    RequestState::TimedOut
                } else {
                    RequestState::Leased
                }
            }
            RequestStepOp::TimeoutCheck => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, deadline_monotonic_ns) {
                    RequestState::TimedOut
                } else {
                    RequestState::Queued
                }
            }
            RequestStepOp::Cancel => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, deadline_monotonic_ns) {
                    RequestState::TimedOut
                } else {
                    RequestState::Cancelled
                }
            }
            RequestStepOp::Release | RequestStepOp::Expire | RequestStepOp::Evict => {
                RequestState::Queued
            }
        },
        RequestState::Leased => match op {
            RequestStepOp::Release => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, deadline_monotonic_ns) {
                    RequestState::Expired
                } else {
                    RequestState::Released
                }
            }
            RequestStepOp::Expire => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, deadline_monotonic_ns) {
                    RequestState::Expired
                } else {
                    RequestState::Leased
                }
            }
            RequestStepOp::Evict => {
                if is_deadline_or_boot_reached(epoch, monotonic_now, deadline_monotonic_ns) {
                    RequestState::Expired
                } else {
                    RequestState::Evicted
                }
            }
            RequestStepOp::Promote | RequestStepOp::TimeoutCheck | RequestStepOp::Cancel => {
                RequestState::Leased
            }
        },
        terminal => terminal,
    }
}
