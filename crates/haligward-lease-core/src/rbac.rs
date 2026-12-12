use crate::types::{CoreError, EffectiveRole, LeaseAction};

/// Pure input to the scoped 3-role RBAC evaluator (SPEC-002 §3.3 + SPEC-003 HL-SSO-005).
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct RbacEvalInput {
    pub is_guest_or_disabled: bool,
    pub requester_matches_sub: bool,
    pub global_role: EffectiveRole,
    pub scoped_role: EffectiveRole,
    pub has_any_grant_for_action: bool,
    pub target_found: bool,
    pub has_target_tag: bool,
    pub is_owner: bool,
    pub action: LeaseAction,
}

/// Returns true iff `action` mutates lease, pool, resource, or RBAC state.
pub fn is_mutating_action(action: LeaseAction) -> bool {
    match action {
        LeaseAction::ServiceStatus
        | LeaseAction::QueueStatus
        | LeaseAction::LeaseStatus
        | LeaseAction::AuditList
        | LeaseAction::EvictionList
        | LeaseAction::RbacList => false,
        LeaseAction::ResourceAdd
        | LeaseAction::ResourceDisable
        | LeaseAction::ResourceEnable
        | LeaseAction::ResourceRecover
        | LeaseAction::PoolConfigure
        | LeaseAction::LeaseAcquire
        | LeaseAction::LeaseWait
        | LeaseAction::LeaseRenew
        | LeaseAction::LeaseCancel
        | LeaseAction::LeaseRelease
        | LeaseAction::LeaseEvict
        | LeaseAction::RbacGrant
        | LeaseAction::RbacRevoke => true,
    }
}

pub fn check_not_guest_or_disabled(is_guest_or_disabled: bool) -> Result<(), CoreError> {
    if is_guest_or_disabled {
        Err(CoreError::Forbidden)
    } else {
        Ok(())
    }
}

pub fn check_requester_bound(requester_matches_sub: bool) -> Result<(), CoreError> {
    if requester_matches_sub {
        Ok(())
    } else {
        Err(CoreError::Forbidden)
    }
}

pub fn check_missing_target_authority(
    global_role: EffectiveRole,
    has_any_grant_for_action: bool,
    action: LeaseAction,
) -> Result<(), CoreError> {
    match global_role {
        EffectiveRole::None => return Err(CoreError::Forbidden),
        _ => {}
    }
    match action {
        LeaseAction::RbacGrant
        | LeaseAction::RbacRevoke
        | LeaseAction::RbacList
        | LeaseAction::ResourceAdd
        | LeaseAction::PoolConfigure
        | LeaseAction::ResourceDisable
        | LeaseAction::ResourceEnable
        | LeaseAction::ResourceRecover
        | LeaseAction::LeaseEvict => match global_role {
            EffectiveRole::Admin => Ok(()),
            _ => Err(CoreError::Forbidden),
        },
        LeaseAction::LeaseWait
        | LeaseAction::LeaseCancel
        | LeaseAction::LeaseRenew
        | LeaseAction::LeaseRelease => match global_role {
            EffectiveRole::Admin | EffectiveRole::Consumer => Ok(()),
            _ => Err(CoreError::Forbidden),
        },
        LeaseAction::LeaseStatus | LeaseAction::EvictionList => Ok(()),
        _ => {
            if has_any_grant_for_action {
                Ok(())
            } else {
                Err(CoreError::Forbidden)
            }
        }
    }
}

pub fn check_found_target_authority(
    global_role: EffectiveRole,
    scoped_role: EffectiveRole,
    has_target_tag: bool,
    is_owner: bool,
    action: LeaseAction,
) -> Result<(), CoreError> {
    let effective_scoped = if has_target_tag {
        scoped_role
    } else {
        EffectiveRole::None
    };
    match action {
        LeaseAction::RbacGrant | LeaseAction::RbacRevoke | LeaseAction::RbacList => {
            match global_role {
                EffectiveRole::Admin => Ok(()),
                _ => Err(CoreError::Forbidden),
            }
        }
        LeaseAction::ResourceAdd
        | LeaseAction::ResourceDisable
        | LeaseAction::ResourceEnable
        | LeaseAction::ResourceRecover
        | LeaseAction::PoolConfigure
        | LeaseAction::LeaseEvict => match effective_scoped {
            EffectiveRole::Admin => Ok(()),
            _ => Err(CoreError::Forbidden),
        },
        LeaseAction::LeaseAcquire | LeaseAction::LeaseWait => match effective_scoped {
            EffectiveRole::Admin | EffectiveRole::Consumer => Ok(()),
            _ => Err(CoreError::Forbidden),
        },
        LeaseAction::LeaseRenew | LeaseAction::LeaseCancel | LeaseAction::LeaseRelease => {
            match effective_scoped {
                EffectiveRole::Admin => Ok(()),
                EffectiveRole::Consumer => {
                    if is_owner {
                        Ok(())
                    } else {
                        Err(CoreError::Forbidden)
                    }
                }
                _ => Err(CoreError::Forbidden),
            }
        }
        LeaseAction::ServiceStatus | LeaseAction::AuditList => match global_role {
            EffectiveRole::None => Err(CoreError::Forbidden),
            _ => Ok(()),
        },
        LeaseAction::EvictionList => match global_role {
            EffectiveRole::None => match effective_scoped {
                EffectiveRole::None => Err(CoreError::Forbidden),
                _ => Ok(()),
            },
            _ => Ok(()),
        },
        LeaseAction::QueueStatus | LeaseAction::LeaseStatus => {
            let r = if has_target_tag {
                effective_scoped
            } else {
                global_role
            };
            match r {
                EffectiveRole::None => Err(CoreError::Forbidden),
                _ => Ok(()),
            }
        }
    }
}

/// Evaluates RBAC authorization strictly default-deny (SPEC-002 HL-RBAC-001..006).
pub fn evaluate_rbac(inp: RbacEvalInput) -> Result<(), CoreError> {
    check_not_guest_or_disabled(inp.is_guest_or_disabled)?;
    check_requester_bound(inp.requester_matches_sub)?;
    if !inp.target_found {
        check_missing_target_authority(inp.global_role, inp.has_any_grant_for_action, inp.action)
    } else {
        check_found_target_authority(
            inp.global_role,
            inp.scoped_role,
            inp.has_target_tag,
            inp.is_owner,
            inp.action,
        )
    }
}

/// Self-lockout protection with idempotent missing-grant semantics (SPEC-002 HL-RBAC-004):
/// returns `Ok(false)` when the grant does not exist, refuses revoking the final global `admin`
/// grant with `InvalidTransition`, and returns `Ok(true)` otherwise.
pub fn evaluate_rbac_revoke_checked(
    grant_exists: bool,
    is_global_admin_grant: bool,
    remaining_global_admins: i64,
) -> Result<bool, CoreError> {
    if !grant_exists {
        return Ok(false);
    }
    evaluate_rbac_revoke(is_global_admin_grant, remaining_global_admins)?;
    Ok(true)
}

/// Self-lockout protection (SPEC-002 HL-RBAC-004): refuses revoking an existing final global `admin` grant.
pub fn evaluate_rbac_revoke(
    is_global_admin_grant: bool,
    remaining_global_admins: i64,
) -> Result<(), CoreError> {
    if is_global_admin_grant && remaining_global_admins <= 1 {
        Err(CoreError::InvalidTransition)
    } else {
        Ok(())
    }
}
