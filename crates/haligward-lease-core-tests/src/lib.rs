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
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            cases: if cfg!(miri) { 8 } else { 256 },
            ..Default::default()
        })]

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
            changed in any::<bool>(),
        ) {
            let now = granted_mono + elapsed;
            let hard_end = granted_mono + orig_dur;
            let res = evaluate_renew(RenewInput {
                lease_state: LeaseState::Active,
                boot_epoch: if changed { BootEpochMatch::BootChanged } else { BootEpochMatch::SameBoot },
                monotonic_now: now,
                granted_monotonic_ns: granted_mono,
                current_hard_end_monotonic_ns: hard_end,
                duration_ns: req_dur,
                max_lease_ns: DEFAULT_MAX_LEASE_NS,
                max_total_lease_ns: max_total,
            });
            if changed || now >= hard_end {
                prop_assert_eq!(res, Err(CoreError::LeaseExpired));
            }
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

        #[test]
        fn prop_scope_boundaries(prefix in "[a-z0-9]{1,16}", suffix in "[a-z0-9]{1,16}", sep in prop_oneof![Just("."), Just("_"), Just("-")]) {
            let scope = format!("prefix:{prefix}");
            let trailing = format!("{scope}{sep}");
            let tag = format!("{prefix}{sep}{suffix}");
            prop_assert!(scope_matches_bytes(scope.as_bytes(), tag.as_bytes()));
            prop_assert!(scope_matches_bytes(trailing.as_bytes(), tag.as_bytes()));
            prop_assert!(!scope_matches_bytes(trailing.as_bytes(), prefix.as_bytes()));
            let neighbor = format!("{prefix}{suffix}");
            prop_assert!(!scope_matches_bytes(scope.as_bytes(), neighbor.as_bytes()));
            let exact = format!("tag:{prefix}");
            prop_assert!(!scope_matches_bytes(exact.as_bytes(), tag.as_bytes()));
            prop_assert!(scope_matches_bytes(exact.as_bytes(), prefix.as_bytes()));
        }

        #[test]
        fn prop_tag_grammar(bytes in proptest::collection::vec(
            prop_oneof![b'a'..=b'z', b'0'..=b'9', Just(b'-'), Just(b'.'), Just(b'_'), any::<u8>()], 0..135)) {
            let valid = bytes.len() <= 128 && bytes.split(|b| matches!(b, b'-' | b'.' | b'_'))
                .all(|part| !part.is_empty() && part.iter().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()));
            prop_assert_eq!(valid_tag_bytes(&bytes), valid);
            prop_assert_eq!(scope_matches_bytes(b"*", &bytes), bytes.is_empty() || valid);
        }

        #[test]
        fn prop_skew_matches_wide_arithmetic(iat in any::<i64>(), exp in any::<i64>(), now in any::<i64>(), skew in any::<i64>()) {
            let valid = iat > 0 && exp > iat && skew >= 0
                && i128::from(iat) <= i128::from(now) + i128::from(skew)
                && i128::from(exp) >= i128::from(now) - i128::from(skew);
            prop_assert_eq!(check_claim_times(iat, exp, now, skew).is_ok(), valid);
        }

        #[test]
        fn prop_role_fold(a in arb_role(), b in arb_role()) {
            let rank = |r| match r {
                EffectiveRole::None => 0,
                EffectiveRole::Watcher => 1,
                EffectiveRole::Consumer => 2,
                EffectiveRole::Admin => 3,
            };
            prop_assert_eq!(effective_role_step(a, false, b), a);
            prop_assert_eq!(rank(effective_role_step(a, true, b)), rank(a).max(rank(b)));
            prop_assert_eq!(role_max(a, b), role_max(b, a));
        }

        #[test]
        fn prop_boot_and_deadline(changed in any::<bool>(), now in any::<i64>(), deadline in any::<i64>()) {
            let epoch = if changed { BootEpochMatch::BootChanged } else { BootEpochMatch::SameBoot };
            let expired = changed || now >= deadline;
            prop_assert_eq!(is_deadline_or_boot_reached(epoch, now, deadline), expired);
            prop_assert_eq!(can_promote_waiter(RequestState::Queued, epoch, now, deadline), !expired);
            prop_assert_eq!(evaluate_cancel_with_outcome(RequestState::Queued, epoch, now, deadline, CoreError::InvalidTransition),
                if expired { Err(CoreError::RequestTimedOut) } else { Ok(RequestState::Cancelled) });
            prop_assert_eq!(step_request(RequestState::Leased, RequestStepOp::Expire, epoch, now, deadline),
                if expired { RequestState::Expired } else { RequestState::Leased });
            prop_assert_eq!(step_request(RequestState::Queued, RequestStepOp::Promote, epoch, now, deadline),
                if expired { RequestState::TimedOut } else { RequestState::Leased });
            for (op, live) in [(LeaseStepOp::ExpireCheck, LeaseState::Active), (LeaseStepOp::Release, LeaseState::Released), (LeaseStepOp::Evict, LeaseState::Evicted)] {
                prop_assert_eq!(step_lease(LeaseState::Active, op, epoch, now, deadline),
                    if expired { LeaseState::Expired } else { live });
                prop_assert_eq!(step_lease(LeaseState::Released, op, epoch, now, deadline), LeaseState::Released);
            }
        }
    }

    fn acquire_input() -> AcquirePolicyInput {
        AcquirePolicyInput {
            tag_exists: true,
            pool_mode: PoolMode::Manual,
            duration_ns: 60_000_000_000,
            wait_mode: WaitMode::NoWait,
            wait_timeout_ns: 0,
            effective_max_lease_ns: DEFAULT_MAX_LEASE_NS,
            effective_max_wait_ns: DEFAULT_MAX_WAIT_NS,
            all_resources_disabled: false,
            has_available_resource: true,
            pool_active_count: 0,
            pool_max_active: MaxActiveCap::Unlimited,
            class_active_count: 0,
            class_max_active: MaxActiveCap::Unlimited,
            same_class_waiting: false,
            higher_class_waiting: false,
            tag_next_queue_seq: 1,
            has_class: false,
            class_next_queue_seq: 1,
        }
    }

    #[test]
    fn command_pool_always_refuses_adapter_required() {
        let res = evaluate_acquire_policy(AcquirePolicyInput {
            pool_mode: PoolMode::Command,
            ..acquire_input()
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
        assert_eq!(
            evaluate_rbac_revoke(true, 1),
            Err(CoreError::InvalidTransition)
        );
        assert_eq!(
            evaluate_rbac_revoke(true, 0),
            Err(CoreError::InvalidTransition)
        );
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
    fn renew_single_cap_rejects_negative_clock_before_subtraction() {
        for now in [-1, i64::MIN] {
            assert_eq!(
                check_renew_single_cap(1, 10, now),
                Err(CoreError::ClockUnavailable)
            );
        }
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
            evaluate_cancel_with_outcome(
                RequestState::Refused,
                BootEpochMatch::SameBoot,
                10,
                20,
                CoreError::UnknownTag
            ),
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

    #[test]
    fn refined_boundaries_and_presence() -> Result<(), CoreError> {
        assert_eq!(NonNegativeI64::parse(-1), Err(CoreError::InvalidRequest));
        assert_eq!(PositiveI64::parse(0), Err(CoreError::InvalidRequest));
        assert_eq!(FencingToken::parse(-1), Err(CoreError::InvalidTransition));
        assert_eq!(
            LeaseFencingToken::parse(0),
            Err(CoreError::InvalidTransition)
        );
        assert_eq!(NonNegativeI64::parse(0)?.value(), 0);
        assert_eq!(PositiveI64::parse(1)?.value(), 1);
        assert_eq!(FencingToken::parse(0)?.value(), 0);
        assert_eq!(LeaseFencingToken::parse(1)?.value(), 1);
        assert_eq!(NonNegativeI64::parse(MAX_INT64)?.value(), MAX_INT64);
        assert_eq!(FencingToken::parse(MAX_INT64)?.value(), MAX_INT64);
        assert_eq!(LeaseFencingToken::parse(MAX_INT64)?.value(), MAX_INT64);
        let max = PositiveI64::parse(MAX_INT64)?;
        assert_eq!(max.value(), MAX_INT64);
        assert_eq!(
            parse_wait_spec(WaitMode::NoWait, false, 0),
            Ok(WaitSpec::NoWait)
        );
        assert_eq!(
            parse_wait_spec(WaitMode::Wait, true, MAX_INT64),
            Ok(WaitSpec::Wait(max))
        );
        for (mode, present, timeout) in [
            (WaitMode::NoWait, true, 0),
            (WaitMode::NoWait, false, 1),
            (WaitMode::Wait, false, 1),
            (WaitMode::Wait, true, 0),
            (WaitMode::Wait, true, -1),
        ] {
            assert_eq!(
                parse_wait_spec(mode, present, timeout),
                Err(CoreError::InvalidWaitTimeout)
            );
        }
        assert_eq!(parse_max_active_cap(false, 0), Ok(MaxActiveCap::Unlimited));
        assert_eq!(
            parse_max_active_cap(true, MAX_INT64),
            Ok(MaxActiveCap::Bounded(max))
        );
        assert_eq!(
            parse_max_active_cap(true, 0),
            Err(CoreError::InvalidRequest)
        );
        assert_eq!(
            parse_max_active_patch(false, false, 0),
            Ok(MaxActivePatch::Unchanged)
        );
        assert_eq!(
            parse_max_active_patch(true, false, 0),
            Ok(MaxActivePatch::Clear)
        );
        assert_eq!(
            parse_max_active_patch(false, true, MAX_INT64),
            Ok(MaxActivePatch::Set(max))
        );
        assert_eq!(
            parse_max_active_patch(true, true, 1),
            Err(CoreError::InvalidRequest)
        );
        assert_eq!(
            parse_max_active_patch(false, true, 0),
            Err(CoreError::InvalidRequest)
        );
        let resource = ResourceSnapshot {
            mode: PoolMode::Command,
            state: ResourceState::Quarantined,
            fencing_token: MAX_INT64,
        };
        assert_eq!(
            recover_resource(resource, StopConfirmation::Unconfirmed),
            Err(CoreError::InvalidRequest)
        );
        assert_eq!(
            recover_resource(resource, StopConfirmation::Confirmed)?.state,
            ResourceState::Disabled
        );
        Ok(())
    }

    #[test]
    fn direct_grants_and_class_promotions_require_all_admission_conditions() -> Result<(), CoreError>
    {
        let cap = parse_max_active_cap(true, MAX_INT64)?;
        let free = MAX_INT64 - 1;
        for available in [true, false] {
            for pool in [free, MAX_INT64, -1] {
                for class in [free, MAX_INT64, -1] {
                    for older in [true, false] {
                        for higher in [true, false] {
                            let grant =
                                available && pool == free && class == free && !older && !higher;
                            let input = AcquirePolicyInput {
                                has_class: true,
                                pool_max_active: cap,
                                class_max_active: cap,
                                has_available_resource: available,
                                pool_active_count: pool,
                                class_active_count: class,
                                same_class_waiting: older,
                                higher_class_waiting: higher,
                                ..acquire_input()
                            };
                            assert_eq!(
                                evaluate_acquire_policy(input),
                                if grant {
                                    Ok(AcquireVerdict::GrantNow)
                                } else {
                                    Err(CoreError::NoWaitBusy)
                                }
                            );
                            assert_eq!(
                                evaluate_acquire_policy(AcquirePolicyInput {
                                    wait_mode: WaitMode::Wait,
                                    wait_timeout_ns: 1,
                                    ..input
                                })?,
                                if grant {
                                    AcquireVerdict::GrantNow
                                } else {
                                    AcquireVerdict::Enqueue
                                }
                            );
                            assert_eq!(
                                can_promote_class_head(
                                    !older, available, pool, cap, class, cap, higher
                                ),
                                grant
                            );
                        }
                    }
                }
            }
        }
        assert!(can_grant_direct_acquire(
            true, free, cap, false, MAX_INT64, cap, false, false
        ));
        Ok(())
    }

    #[test]
    fn missing_admin_targets_require_global_admin_even_with_other_grants() {
        use LeaseAction::*;
        for action in [
            ResourceAdd,
            ResourceDisable,
            ResourceEnable,
            ResourceRecover,
            PoolConfigure,
            LeaseEvict,
            RbacGrant,
            RbacRevoke,
            RbacList,
        ] {
            for global_role in [
                EffectiveRole::None,
                EffectiveRole::Watcher,
                EffectiveRole::Consumer,
                EffectiveRole::Admin,
            ] {
                for has_any_grant_for_action in [true, false] {
                    let result = evaluate_rbac(RbacEvalInput {
                        is_guest_or_disabled: false,
                        requester_matches_sub: true,
                        global_role,
                        scoped_role: EffectiveRole::Admin,
                        has_any_grant_for_action,
                        target_found: false,
                        has_target_tag: true,
                        is_owner: true,
                        action,
                    });
                    assert_eq!(
                        result,
                        if global_role == EffectiveRole::Admin {
                            Ok(())
                        } else {
                            Err(CoreError::Forbidden)
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn subject_patterns_and_normalized_levels() {
        assert!(subject_matches_bytes(b"role:ops", b"agent:worker", b"ops"));
        assert!(!subject_matches_bytes(b"role:ops", b"role:ops", b""));
        assert!(!subject_matches_bytes(b"role:ops", b"worker/../x", b"ops"));
        assert!(!subject_matches_bytes(b"role:", b"worker", b""));
        assert!(subject_matches_bytes(b"a/.../b", b"a/.../b", b""));
        assert_eq!(translate_seallink_level_code(1), EffectiveRole::Watcher);
        assert_eq!(translate_seallink_level_code(2), EffectiveRole::Consumer);
        assert_eq!(translate_seallink_level_code(3), EffectiveRole::Admin);
        assert_eq!(translate_seallink_level_code(255), EffectiveRole::None);
    }
}
