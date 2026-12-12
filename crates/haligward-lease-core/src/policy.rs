use crate::types::{
    CoreError, MAX_INT64, MaxActiveCap, NonNegativeI64, PoolMode, PositiveI64, WaitMode, WaitSpec,
    parse_max_active_cap, parse_wait_spec,
};

/// Pure pool policy bounds validated by `pool.configure` (SPEC-001 HL-CORE-003).
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct PoolPolicyBounds {
    pub max_lease_ns: i64,
    pub max_total_lease_ns: i64,
    pub max_wait_ns: i64,
    pub priority: i64,
    pub has_max_active: bool,
    pub max_active: i64,
}

pub fn check_policy_max_lease(max_lease_ns: i64) -> Result<(), CoreError> {
    PositiveI64::parse(max_lease_ns)?;
    Ok(())
}

pub fn check_policy_max_total(max_lease_ns: i64, max_total_lease_ns: i64) -> Result<(), CoreError> {
    if max_total_lease_ns < max_lease_ns {
        Err(CoreError::InvalidRequest)
    } else {
        Ok(())
    }
}

pub fn check_policy_max_wait(max_wait_ns: i64) -> Result<(), CoreError> {
    PositiveI64::parse(max_wait_ns)?;
    Ok(())
}

pub fn check_policy_priority(priority: i64) -> Result<(), CoreError> {
    NonNegativeI64::parse(priority)?;
    Ok(())
}

pub fn check_policy_max_active(has_max_active: bool, max_active: i64) -> Result<(), CoreError> {
    parse_max_active_cap(has_max_active, max_active)?;
    Ok(())
}

/// Validates dynamic pool policy bounds atomically before persisting `pool_policies`.
pub fn validate_pool_policy(p: PoolPolicyBounds) -> Result<(), CoreError> {
    check_policy_max_lease(p.max_lease_ns)?;
    check_policy_max_total(p.max_lease_ns, p.max_total_lease_ns)?;
    check_policy_max_wait(p.max_wait_ns)?;
    check_policy_priority(p.priority)?;
    check_policy_max_active(p.has_max_active, p.max_active)?;
    Ok(())
}

/// Input to the fixed-precedence `lease.acquire` policy gate (SPEC-001 §4.5).
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct AcquirePolicyInput {
    pub tag_exists: bool,
    pub pool_mode: PoolMode,
    pub duration_ns: i64,
    pub wait_mode: WaitMode,
    pub wait_timeout_ns: i64,
    pub effective_max_lease_ns: i64,
    pub effective_max_wait_ns: i64,
    pub all_resources_disabled: bool,
    pub has_available_resource: bool,
    pub pool_active_count: i64,
    pub pool_max_active: MaxActiveCap,
    pub class_active_count: i64,
    pub class_max_active: MaxActiveCap,
    pub same_class_waiting: bool,
    pub higher_class_waiting: bool,
    pub tag_next_queue_seq: i64,
    pub has_class: bool,
    pub class_next_queue_seq: i64,
}

#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum AcquireVerdict {
    GrantNow,
    Enqueue,
}

pub fn check_acquire_duration(duration_ns: i64, max_lease_ns: i64) -> Result<(), CoreError> {
    if duration_ns <= 0 {
        Err(CoreError::InvalidDuration)
    } else if duration_ns > max_lease_ns {
        Err(CoreError::DurationExceedsMax)
    } else {
        Ok(())
    }
}

pub fn check_acquire_wait_strict(
    wait_mode: WaitMode,
    has_wait_timeout: bool,
    wait_timeout_ns: i64,
    max_wait_ns: i64,
) -> Result<(), CoreError> {
    match parse_wait_spec(wait_mode, has_wait_timeout, wait_timeout_ns)? {
        WaitSpec::NoWait => Ok(()),
        WaitSpec::Wait(timeout) => {
            if timeout.value() > max_wait_ns {
                Err(CoreError::WaitExceedsMax)
            } else {
                Ok(())
            }
        }
    }
}

/// Recheck a normalized request after the wire presence check.
pub fn check_acquire_wait(
    wait_mode: WaitMode,
    wait_timeout_ns: i64,
    max_wait_ns: i64,
) -> Result<(), CoreError> {
    let has_timeout = matches!(wait_mode, WaitMode::Wait);
    check_acquire_wait_strict(wait_mode, has_timeout, wait_timeout_ns, max_wait_ns)
}

fn has_capacity(active_count: i64, cap: MaxActiveCap) -> bool {
    let count = match NonNegativeI64::parse(active_count) {
        Ok(value) => value.value(),
        Err(_) => return false,
    };
    match cap {
        MaxActiveCap::Unlimited => true,
        MaxActiveCap::Bounded(limit) => count < limit.value(),
    }
}

/// An older same-class waiter retains its place even if its own tag has no free resource.
pub fn can_grant_direct_acquire(
    has_available_resource: bool,
    pool_active_count: i64,
    pool_max_active: MaxActiveCap,
    has_class: bool,
    class_active_count: i64,
    class_max_active: MaxActiveCap,
    same_class_waiting: bool,
    higher_class_waiting: bool,
) -> bool {
    has_available_resource
        && has_capacity(pool_active_count, pool_max_active)
        && (!has_class || has_capacity(class_active_count, class_max_active))
        && !same_class_waiting
        && !higher_class_waiting
}

pub fn can_promote_class_head(
    is_class_head: bool,
    has_available_resource: bool,
    pool_active_count: i64,
    pool_max_active: MaxActiveCap,
    class_active_count: i64,
    class_max_active: MaxActiveCap,
    higher_class_waiting: bool,
) -> bool {
    is_class_head
        && has_available_resource
        && has_capacity(pool_active_count, pool_max_active)
        && has_capacity(class_active_count, class_max_active)
        && !higher_class_waiting
}

pub fn check_tag_exists(tag_exists: bool) -> Result<(), CoreError> {
    if tag_exists {
        Ok(())
    } else {
        Err(CoreError::UnknownTag)
    }
}

pub fn check_pool_mode_admissible(mode: PoolMode) -> Result<(), CoreError> {
    match mode {
        PoolMode::Manual => Ok(()),
        PoolMode::Command => Err(CoreError::AdapterRequired),
    }
}

pub fn check_pool_not_disabled(all_resources_disabled: bool) -> Result<(), CoreError> {
    if all_resources_disabled {
        Err(CoreError::PoolDisabled)
    } else {
        Ok(())
    }
}

pub fn check_queue_capacity(
    tag_next_queue_seq: i64,
    has_class: bool,
    class_next_queue_seq: i64,
) -> Result<(), CoreError> {
    if tag_next_queue_seq < 1 || tag_next_queue_seq == MAX_INT64 {
        return Err(CoreError::QueueSequenceExhausted);
    }
    if has_class && (class_next_queue_seq < 1 || class_next_queue_seq == MAX_INT64) {
        return Err(CoreError::QueueSequenceExhausted);
    }
    Ok(())
}

/// Evaluates `lease.acquire` in exact SPEC-001 §4.5 precedence order:
/// `DurationExceedsMax` > `WaitExceedsMax` > `UnknownTag` > `AdapterRequired` >
/// `PoolDisabled` > `GrantNow` | `NoWaitBusy` | `QueueSequenceExhausted` | `Enqueue`.
pub fn evaluate_acquire_policy(inp: AcquirePolicyInput) -> Result<AcquireVerdict, CoreError> {
    check_acquire_duration(inp.duration_ns, inp.effective_max_lease_ns)?;
    check_acquire_wait(
        inp.wait_mode,
        inp.wait_timeout_ns,
        inp.effective_max_wait_ns,
    )?;
    check_tag_exists(inp.tag_exists)?;
    check_pool_mode_admissible(inp.pool_mode)?;
    check_pool_not_disabled(inp.all_resources_disabled)?;
    if can_grant_direct_acquire(
        inp.has_available_resource,
        inp.pool_active_count,
        inp.pool_max_active,
        inp.has_class,
        inp.class_active_count,
        inp.class_max_active,
        inp.same_class_waiting,
        inp.higher_class_waiting,
    ) {
        return Ok(AcquireVerdict::GrantNow);
    }
    match inp.wait_mode {
        WaitMode::NoWait => Err(CoreError::NoWaitBusy),
        WaitMode::Wait => {
            check_queue_capacity(
                inp.tag_next_queue_seq,
                inp.has_class,
                inp.class_next_queue_seq,
            )?;
            Ok(AcquireVerdict::Enqueue)
        }
    }
}

/// Returns true iff waiter A outranks waiter B by priority (descending) then FIFO sequence (ascending).
pub fn waiter_outranks(priority_a: i64, seq_a: i64, priority_b: i64, seq_b: i64) -> bool {
    if priority_a != priority_b {
        priority_a > priority_b
    } else {
        seq_a < seq_b
    }
}
