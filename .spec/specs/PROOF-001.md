# PROOF-001: Lean 4 Formal Proof Suite for FSPEC-001 (38 Gated Theorems, SpecModel+Refinement, 0 Sorry, Strict Shell Seam)

<!-- axiloom-spec-sync: key=PROOF-001 type=proof state=accepted rev_no=8 rev_id=rev_gucwht36cayhwoffm7cz7nyjly -->

> **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r8` (`rev_gucwht36cayhwoffm7cz7nyjly`)
> **Grounded On:** [FSPEC-001](./FSPEC-001.md)

## 1. Purpose & Proof Engine Binding

Formal Verification Proof Suite (`PROOF-001`) machine-checking 100% of `FSPEC-001` (`HL-FCORE-001..055`) and `SPEC-001..003` pure-core obligations (`HL-CORE-003..006`, `HL-CORE-010`, `HL-FSM-001..006`, `HL-RBAC-001..004`, `HL-RBAC-006`, `HL-SSO-005`) directly over Charon + Aeneas-extracted Rust MIR from `crates/haligward-lease-core` in Lean 4 (`v4.36.0`).

- **Governing Formal Core Spec:** `FSPEC-001`
- **Verification Mode:** `spec_and_code` (`SpecModel` + Refinement in `HaligwardLeaseCore.Proofs.SpecModel` for multi-obligation RBAC, acquire policy, and coupled FSM decisions; direct Aeneas proofs for single-purpose functions and refined `parse_iff` constructors)
- **Proof Engine Tool:** `TOOL-002` (`verification_kind=proof_engine`, pure-Rust `rust-test 0.2.3`)
- **Core Crate:** `crates/haligward-lease-core` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external deps, zero `feature = "debug"` methods)
- **Extraction Pipeline:** `charon cargo --preset=aeneas --dest-file <tmp>/haligward_lease_core.llbc -- --no-default-features` -> `aeneas -backend lean` (`0` bytes drift against committed `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean`)
- **Modular Proof Layout:** Subordinate modules `lean/HaligwardLeaseCore/Proofs/{Common,SpecModel,Resource,Policy,LeaseFsm,Rbac,Scope}.lean` (each `<= 500` LOC) with all 38 gated top-level theorems declared directly in `lean/HaligwardLeaseCore/Proofs.lean` naming their target `haligward_lease_core.*` definitions in their elaborated types.
- **Manifest:** `lean/proof-manifest.json` (`schema_version: 2`, `strict_fspec: true`, `strict_shell_seam: true`, `0` wire boundary methods, `0` seam waivers)
- **Axiom Allowlist:** `{propext, Classical.choice, Quot.sound}` only (`0 sorry`, `0 admit`, `0 bv_decide`, `0 noncomputable`, `0 axiom`, `0 opaque`, `0 unsafe`, `0 extern`, `0 implemented_by`)

## 2. Gated Theorem-to-Rule & Shell-Seam Matrix (38 Gated Theorems, 55 `FSPEC-001` Rules, 72 Manifest Proven Bindings)

| # | Lean 4 Theorem (`HaligwardLeaseCore.Proofs.*`) | `FSPEC-001` / `SPEC-*` Rule(s) | Core Rust Symbol(s) | Binding Kind |
| --- | --- | --- | --- | --- |
| 1 | `fencing_strictly_monotonic` | `HL-FCORE-001` | `resource::grant_resource` | `direct_call` |
| 2 | `fencing_saturation_disables` | `HL-FCORE-002`, `HL-FCORE-003` | `resource::end_resource_lease`, `resource::enable_resource` | `direct_call` |
| 3 | `disable_if_saturated_sound` | `HL-FCORE-004` | `resource::disable_if_saturated` | `direct_call` |
| 4 | `manual_single_active_lease_exclusion` | `HL-FCORE-005`, `HL-FSM-001` | `resource::disable_resource`, `resource::grant_resource` | `direct_call` |
| 5 | `command_pool_fail_closed` | `HL-FCORE-006`, `HL-FCORE-007`, `HL-FSM-005`, `HL-FSM-006` | `policy::evaluate_acquire_policy`, `resource::recover_resource` | `direct_call` |
| 6 | `terminal_states_irreversible` | `HL-FCORE-008`, `HL-FCORE-009`, `HL-FSM-002`, `HL-FSM-003` | `lease_fsm::step_lease`, `lease_fsm::step_request` | `model_only` (`seam_step_lease_matches_live_server_transitions`, `seam_step_request_matches_live_server_transitions`) |
| 7 | `monotonic_deadline_inclusive_expiry` | `HL-FCORE-010`, `HL-FCORE-011`, `HL-FCORE-030`, `HL-CORE-006` | `lease_fsm::is_deadline_reached`, `lease_fsm::can_promote_waiter`, `lease_fsm::is_deadline_or_boot_reached` | `direct_call` |
| 8 | `renewal_bounded_by_caps` | `HL-FCORE-012`, `HL-CORE-005` | `lease_fsm::evaluate_renew` | `direct_call` |
| 9 | `cancel_vs_grant_mutual_exclusion` | `HL-FCORE-013`, `HL-FSM-004` | `lease_fsm::evaluate_cancel_with_outcome` | `direct_call` |
| 10 | `pool_policy_bounds_sound` | `HL-FCORE-014`, `HL-CORE-003` | `policy::validate_pool_policy` | `direct_call` |
| 11 | `acquire_wait_strict_bounds_sound` | `HL-FCORE-015`, `HL-FCORE-021` | `policy::check_acquire_wait_strict`, `policy::check_acquire_duration` | `direct_call` |
| 12 | `waiter_outranks_strict_order` | `HL-FCORE-016`, `HL-CORE-004` | `policy::waiter_outranks` | `direct_call` |
| 13 | `queue_sequence_exhaustion_fail_closed` | `HL-FCORE-017`, `HL-CORE-010` | `policy::evaluate_acquire_policy` | `direct_call` |
| 14 | `rbac_default_deny_and_ownership_isolation` | `HL-FCORE-018`, `HL-RBAC-003`, `HL-RBAC-006`, `HL-SSO-005` | `rbac::evaluate_rbac` | `direct_call` |
| 15 | `rbac_admin_tier_isolation` | `HL-FCORE-019`, `HL-RBAC-001` | `rbac::evaluate_rbac` | `direct_call` |
| 16 | `last_global_admin_self_lockout_guard` | `HL-FCORE-020`, `HL-RBAC-004` | `rbac::evaluate_rbac_revoke_checked` | `direct_call` |
| 17 | `release_evict_and_renew_input_sound` | `HL-FCORE-022`, `HL-FCORE-023`, `HL-FCORE-024` | `lease_fsm::evaluate_release`, `lease_fsm::evaluate_evict`, `lease_fsm::check_renew_duration_positive` | `direct_call` |
| 18 | `parse_max_active_cap_iff` | `HL-FCORE-025` | `types::parse_max_active_cap` | `direct_call` |
| 19 | `parse_max_active_patch_iff` | `HL-FCORE-026` | `types::parse_max_active_patch` | `direct_call` |
| 20 | `PositiveI64_parse_iff` | `HL-FCORE-055`, `HL-FCORE-027` | `types::PositiveI64::parse`, `types::PositiveI64::value` | `direct_call` |
| 21 | `direct_acquire_and_class_promotion_sound` | `HL-FCORE-028`, `HL-FCORE-029` | `policy::can_grant_direct_acquire`, `policy::can_promote_class_head` | `direct_call` |
| 22 | `scope_validators_sound` | `HL-FCORE-031`, `HL-FCORE-032`, `HL-FCORE-033`, `HL-FCORE-034`, `HL-FCORE-035` | `scope::valid_tag_bytes`, `scope::valid_short_id_bytes`, `scope::valid_subject_bytes`, `scope::validate_scope_bytes`, `scope::validate_subject_pattern_bytes` | `direct_call` |
| 23 | `scope_matches_sound` | `HL-FCORE-036` | `scope::scope_matches_bytes` | `direct_call` |
| 24 | `subject_matches_sound` | `HL-FCORE-037` | `scope::subject_matches_bytes` | `direct_call` |
| 25 | `role_aggregation_and_seallink_level_sound` | `HL-FCORE-038`, `HL-FCORE-039`, `HL-RBAC-002` | `scope::effective_role_step`, `scope::translate_seallink_level_code`, `scope::scope_matches_bytes` | `direct_call` |
| 26 | `claim_times_skew_sound` | `HL-FCORE-040` | `scope::check_claim_times` | `direct_call` |
| 27 | `NonNegativeI64_parse_iff` | `HL-FCORE-041`, `HL-FCORE-053` | `types::NonNegativeI64::parse`, `types::NonNegativeI64::value` | `direct_call` |
| 28 | `FencingToken_parse_iff` | `HL-FCORE-042`, `HL-FCORE-054` | `types::FencingToken::parse`, `types::FencingToken::value` | `direct_call` |
| 29 | `LeaseFencingToken_parse_iff` | `HL-FCORE-043` | `types::LeaseFencingToken::parse` | `direct_call` |
| 30 | `parse_wait_spec_iff` | `HL-FCORE-044` | `types::parse_wait_spec` | `direct_call` |
| 31 | `evaluate_rbac_refines_spec` | `HL-FCORE-045` | `rbac::evaluate_rbac` | `direct_call` |
| 32 | `evaluate_acquire_policy_refines_spec` | `HL-FCORE-046` | `policy::evaluate_acquire_policy` | `direct_call` |
| 33 | `coupled_fsm_refines_spec` | `HL-FCORE-047` | `lease_fsm::step_lease` | `model_only` (`seam_coupled_fsm_matches_live_server_transitions`) |
| 34 | `acquire_policy_precedence_and_overlap_witnesses` | `HL-FCORE-048` | `policy::evaluate_acquire_policy` | `direct_call` |
| 35 | `eviction_prevents_renewal` | `HL-FCORE-049` | `lease_fsm::evaluate_evict` | `direct_call` |
| 36 | `watcher_mutation_isolation` | `HL-FCORE-050` | `rbac::evaluate_rbac` | `direct_call` |
| 37 | `pattern_bounds` | `HL-FCORE-051` | `scope::validate_scope_bytes` | `direct_call` |
| 38 | `prefix_boundary` | `HL-FCORE-052` | `scope::scope_matches_bytes` | `direct_call` |

## 3. Automated Fail-Closed Verification Gates (`rust-test 0.2.3`)

- **Spec Freshness (`SPEC_REV_DRIFT` / `MANIFEST_RULE_DRIFT`):** Validates live Axiloom `head_revision_id` and structured `props.rule_ids` for `FSPEC-001` and `SPEC-001..004`; refuses any `conformance_only` or `gap` loophole under `FSPEC-001` (`FSPEC_LOOPHOLE_REFUSED` / `FSPEC_GAP_REFUSED`).
- **Zero Extraction Drift (`AENEAS_DRIFT`):** Fresh Charon + Aeneas extraction MUST match committed `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean` byte-for-byte.
- **Theorem, Hygiene & Kernel MetaM Gate (`PROOF_HYGIENE_FAILED`, `CHECK_AXIOMS_MISSING`, `THEOREM_DEF_UNREFERENCED`):** Every proven theorem MUST be declared directly in `HaligwardLeaseCore.Proofs`, listed in `CheckAxioms.lean`, pass `lake build` with 0 warnings/errors, reference its target `haligward_lease_core.<aeneas_def>` in elaborated `ConstantInfo.type`, and use only `{propext, Classical.choice, Quot.sound}`.
- **Shell-Seam Gate (`MODEL_ONLY_UNMITIGATED`, `MODEL_ONLY_MISLABELED`, `UNPROVEN_CORE_CALLER`, `UNRESOLVED_SEAM_CALL`):** Every `direct_call` entry MUST have a non-test production caller in `shell_crates`; every `model_only` entry MUST pair with an executing seam-equivalence test; `unproven_called_core_fns`, unresolved macro calls, and waivers MUST all be empty (`[]`).
