use crate::types::{
    CoreError, FencingToken, LeaseFencingToken, MAX_INT64, PoolMode, ResourceState,
    StopConfirmation,
};

/// Pure snapshot of a resource's FSM state and monotonic fencing token.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct ResourceSnapshot {
    pub mode: PoolMode,
    pub state: ResourceState,
    pub fencing_token: i64,
}

pub fn check_resource_available(state: ResourceState) -> Result<(), CoreError> {
    match state {
        ResourceState::Available => Ok(()),
        _ => Err(CoreError::InvalidTransition),
    }
}

pub fn check_fencing_below_max(fencing_token: i64) -> Result<(), CoreError> {
    if FencingToken::parse(fencing_token)?.value() == MAX_INT64 {
        Err(CoreError::InvalidTransition)
    } else {
        Ok(())
    }
}

pub fn check_pool_mode_manual(mode: PoolMode) -> Result<(), CoreError> {
    match mode {
        PoolMode::Manual => Ok(()),
        PoolMode::Command => Err(CoreError::AdapterRequired),
    }
}

/// Grants an available manual resource, incrementing its fencing token strictly by 1.
/// Refuses command-mode pools, any non-available resource, or any resource saturated at `MAX_INT64`.
pub fn grant_resource(res: ResourceSnapshot) -> Result<ResourceSnapshot, CoreError> {
    check_pool_mode_manual(res.mode)?;
    check_resource_available(res.state)?;
    check_fencing_below_max(res.fencing_token)?;
    Ok(ResourceSnapshot {
        mode: res.mode,
        state: ResourceState::Leased,
        fencing_token: res.fencing_token + 1,
    })
}

/// Transitions a leased resource at release, TTL expiry, or admin eviction.
/// Manual resources saturate to `Disabled` at `MAX_INT64`; command resources enter `CleanupPending`.
pub fn end_resource_lease(res: ResourceSnapshot) -> Result<ResourceSnapshot, CoreError> {
    match res.state {
        ResourceState::Leased => {}
        _ => return Err(CoreError::InvalidTransition),
    }
    let token = LeaseFencingToken::parse(res.fencing_token)?;
    let next_state = match res.mode {
        PoolMode::Command => ResourceState::CleanupPending,
        PoolMode::Manual => {
            if token.value() == MAX_INT64 {
                ResourceState::Disabled
            } else {
                ResourceState::Available
            }
        }
    };
    Ok(ResourceSnapshot {
        mode: res.mode,
        state: next_state,
        fencing_token: res.fencing_token,
    })
}

/// Disables an available resource (idempotent when already disabled).
/// Refuses leased, cleanup-pending, or quarantined resources.
pub fn disable_resource(res: ResourceSnapshot) -> Result<ResourceSnapshot, CoreError> {
    match res.state {
        ResourceState::Available | ResourceState::Disabled => Ok(ResourceSnapshot {
            mode: res.mode,
            state: ResourceState::Disabled,
            fencing_token: res.fencing_token,
        }),
        ResourceState::Leased | ResourceState::CleanupPending | ResourceState::Quarantined => {
            Err(CoreError::InvalidTransition)
        }
    }
}

/// Re-enables a disabled resource (idempotent when already available) if its fencing token
/// is strictly below `MAX_INT64`.
pub fn enable_resource(res: ResourceSnapshot) -> Result<ResourceSnapshot, CoreError> {
    check_fencing_below_max(res.fencing_token)?;
    match res.state {
        ResourceState::Disabled | ResourceState::Available => Ok(ResourceSnapshot {
            mode: res.mode,
            state: ResourceState::Available,
            fencing_token: res.fencing_token,
        }),
        ResourceState::Leased | ResourceState::CleanupPending | ResourceState::Quarantined => {
            Err(CoreError::InvalidTransition)
        }
    }
}

/// Recovers a quarantined command-mode resource after explicit operator stop confirmation.
/// Resources saturated at `MAX_INT64` transition to `Disabled` instead of `Available`.
pub fn recover_resource(
    res: ResourceSnapshot,
    confirm_stopped: StopConfirmation,
) -> Result<ResourceSnapshot, CoreError> {
    if let StopConfirmation::Unconfirmed = confirm_stopped {
        return Err(CoreError::InvalidRequest);
    }
    match res.mode {
        PoolMode::Command => {}
        PoolMode::Manual => return Err(CoreError::InvalidTransition),
    }
    match res.state {
        ResourceState::Quarantined => {}
        _ => return Err(CoreError::InvalidTransition),
    }
    let token = FencingToken::parse(res.fencing_token)?;
    let next_state = if token.value() == MAX_INT64 {
        ResourceState::Disabled
    } else {
        ResourceState::Available
    };
    Ok(ResourceSnapshot {
        mode: res.mode,
        state: next_state,
        fencing_token: res.fencing_token,
    })
}

/// Scheduler pass rule: any available resource already at `MAX_INT64` is transitioned to `Disabled`.
pub fn disable_if_saturated(res: ResourceSnapshot) -> ResourceSnapshot {
    match res.state {
        ResourceState::Available => {
            if res.fencing_token == MAX_INT64 {
                ResourceSnapshot {
                    mode: res.mode,
                    state: ResourceState::Disabled,
                    fencing_token: res.fencing_token,
                }
            } else {
                res
            }
        }
        _ => res,
    }
}
