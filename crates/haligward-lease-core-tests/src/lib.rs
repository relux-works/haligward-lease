#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use haligward_lease_core::*;
    use proptest::prelude::*;

    fn arb_pool_mode() -> impl Strategy<Value = PoolMode> {
        prop_oneof![Just(PoolMode::Manual), Just(PoolMode::Command)]
    }

    fn arb_resource_state() -> impl Strategy<Value = ResourceState> {
        prop_oneof![
            Just(ResourceState::Available),
            Just(ResourceState::Leased),
            Just(ResourceState::Disabled),
            Just(ResourceState::CleanupPending),
            Just(ResourceState::Quarantined),
        ]
    }

    fn arb_role() -> impl Strategy<Value = EffectiveRole> {
        prop_oneof![
            Just(EffectiveRole::None),
            Just(EffectiveRole::Watcher),
            Just(EffectiveRole::Consumer),
            Just(EffectiveRole::Admin),
        ]
    }

    fn arb_action() -> impl Strategy<Value = LeaseAction> {
        prop_oneof![
            Just(LeaseAction::ResourceAdd),
            Just(LeaseAction::ResourceDisable),
            Just(LeaseAction::ResourceEnable),
            Just(LeaseAction::ResourceRecover),
            Just(LeaseAction::PoolConfigure),
            Just(LeaseAction::LeaseAcquire),
            Just(LeaseAction::LeaseWait),
            Just(LeaseAction::LeaseRenew),
            Just(LeaseAction::LeaseCancel),
            Just(LeaseAction::LeaseRelease),
            Just(LeaseAction::LeaseEvict),
            Just(LeaseAction::LeaseStatus),
            Just(LeaseAction::ServiceStatus),
            Just(LeaseAction::QueueStatus),
            Just(LeaseAction::AuditList),
            Just(LeaseAction::EvictionList),
            Just(LeaseAction::RbacGrant),
            Just(LeaseAction::RbacRevoke),
            Just(LeaseAction::RbacList),
        ]
    }

    proptest! {
        #[test]
        fn prop_fencing_strictly_monotonic(mode in arb_pool_mode(), token in 0i64..(MAX_INT64 - 1)) {
            let snap = ResourceSnapshot { mode, state: ResourceState::Available, fencing_token: token };
            let granted = grant_resource(snap);
            match mode {
                PoolMode::Manual => {
                    prop_assert!(granted.is_ok());
                    if let Ok(next) = granted {
                        prop_assert_eq!(next.state, ResourceState::Leased);
                        prop_assert_eq!(next.fencing_token, token + 1);
                        prop_assert!(next.fencing_token > token);
                        prop_assert_eq!(grant_resource(next), Err(CoreError::InvalidTransition));
                    }
                }
                PoolMode::Command => {
                    prop_assert_eq!(granted, Err(CoreError::AdapterRequired));
                }
            }
        }

        #[test]
        fn prop_fencing_saturation_disables(state in arb_resource_state()) {
            let leased = ResourceSnapshot {
                mode: PoolMode::Manual,
                state: ResourceState::Leased,
                fencing_token: MAX_INT64,
            };
            prop_assert_eq!(
                end_resource_lease(leased),
                Ok(ResourceSnapshot { mode: PoolMode::Manual, state: ResourceState::Disabled, fencing_token: MAX_INT64 })
            );
            let sat = ResourceSnapshot { mode: PoolMode::Manual, state, fencing_token: MAX_INT64 };
            prop_assert_eq!(enable_resource(sat), Err(CoreError::InvalidTransition));
            prop_assert_eq!(grant_resource(sat), Err(CoreError::InvalidTransition));
        }

        #[test]
        fn prop_renew_respects_caps(
            granted_mono in 0i64..1_000_000_000_000i64,
            elapsed in 0i64..500_000_000_000i64,
            orig_dur in 1i64..DEFAULT_MAX_LEASE_NS,
            req_dur in 1i64..DEFAULT_MAX_LEASE_NS,
            max_total in DEFAULT_MAX_LEASE_NS..(4 * DEFAULT_MAX_LEASE_NS),
        ) {
            let now = granted_mono + elapsed;
            let hard_end = granted_mono + orig_dur;
            let res = evaluate_renew(RenewInput {
                lease_state: LeaseState::Active,
                monotonic_now: now,
                granted_monotonic_ns: granted_mono,
                current_hard_end_monotonic_ns: hard_end,
                duration_ns: req_dur,
                max_lease_ns: DEFAULT_MAX_LEASE_NS,
                max_total_lease_ns: max_total,
            });
            if let Ok(v) = res {
                prop_assert!(now < hard_end);
                prop_assert!(v.new_hard_end_monotonic_ns >= hard_end);
                prop_assert!(v.new_duration_ns <= max_total);
                prop_assert_eq!(v.new_duration_ns, v.new_hard_end_monotonic_ns - granted_mono);
            }
        }

        #[test]
        fn prop_rbac_guest_or_watcher_mutation_denied(
            global_role in arb_role(),
            scoped_role in arb_role(),
            action in arb_action(),
            target_found in any::<bool>(),
            has_target_tag in any::<bool>(),
            is_owner in any::<bool>(),
        ) {
            let guest_res = evaluate_rbac(RbacEvalInput {
                is_guest_or_disabled: true,
                requester_matches_sub: true,
                global_role,
                scoped_role,
                has_any_grant_for_action: true,
                target_found,
                has_target_tag,
                is_owner,
                action,
            });
            prop_assert_eq!(guest_res, Err(CoreError::Forbidden));

            if is_mutating_action(action) && target_found {
                let watcher_res = evaluate_rbac(RbacEvalInput {
                    is_guest_or_disabled: false,
                    requester_matches_sub: true,
                    global_role: EffectiveRole::Watcher,
                    scoped_role: EffectiveRole::Watcher,
                    has_any_grant_for_action: false,
                    target_found: true,
                    has_target_tag,
                    is_owner,
                    action,
                });
                prop_assert_eq!(watcher_res, Err(CoreError::Forbidden));
            }
        }
    }

    #[test]
    fn command_pool_always_refuses_adapter_required() {
        let res = evaluate_acquire_policy(AcquirePolicyInput {
            tag_exists: true,
            pool_mode: PoolMode::Command,
            duration_ns: 60_000_000_000,
            wait_mode: WaitMode::NoWait,
            wait_timeout_ns: 0,
            effective_max_lease_ns: DEFAULT_MAX_LEASE_NS,
            effective_max_wait_ns: DEFAULT_MAX_WAIT_NS,
            all_resources_disabled: false,
            can_grant_now: true,
            tag_next_queue_seq: 1,
            has_class: false,
            class_next_queue_seq: 1,
        });
        assert_eq!(res, Err(CoreError::AdapterRequired));
        assert_eq!(
            grant_resource(ResourceSnapshot {
                mode: PoolMode::Command,
                state: ResourceState::Available,
                fencing_token: 0,
            }),
            Err(CoreError::AdapterRequired)
        );
    }

    #[test]
    fn last_global_admin_revoke_refused() {
        assert_eq!(evaluate_rbac_revoke(true, 1), Err(CoreError::InvalidTransition));
        assert_eq!(evaluate_rbac_revoke(true, 0), Err(CoreError::InvalidTransition));
        assert_eq!(evaluate_rbac_revoke(true, 2), Ok(()));
        assert_eq!(evaluate_rbac_revoke(false, 1), Ok(()));
        assert_eq!(evaluate_rbac_revoke_checked(false, true, 1), Ok(false));
        assert_eq!(
            evaluate_rbac_revoke_checked(true, true, 1),
            Err(CoreError::InvalidTransition)
        );
        assert_eq!(evaluate_rbac_revoke_checked(true, true, 2), Ok(true));
    }

    #[test]
    fn review_regressions_wait_renew_cancel_and_missing_target_oracle() {
        assert_eq!(
            check_acquire_wait_strict(WaitMode::NoWait, true, 0, DEFAULT_MAX_WAIT_NS),
            Err(CoreError::InvalidWaitTimeout)
        );
        assert_eq!(
            check_acquire_wait(WaitMode::NoWait, 1, DEFAULT_MAX_WAIT_NS),
            Err(CoreError::InvalidWaitTimeout)
        );
        assert_eq!(
            check_renew_duration_positive(0),
            Err(CoreError::InvalidRequest)
        );
        assert_eq!(
            evaluate_cancel_with_outcome(RequestState::Refused, 10, 20, CoreError::UnknownTag),
            Err(CoreError::UnknownTag)
        );
        // Scoped-only caller without a global role MUST be refused Forbidden on missing target.
        assert_eq!(
            evaluate_rbac(RbacEvalInput {
                is_guest_or_disabled: false,
                requester_matches_sub: true,
                global_role: EffectiveRole::None,
                scoped_role: EffectiveRole::Consumer,
                has_any_grant_for_action: true,
                target_found: false,
                has_target_tag: false,
                is_owner: false,
                action: LeaseAction::LeaseAcquire,
            }),
            Err(CoreError::Forbidden)
        );
    }
}
