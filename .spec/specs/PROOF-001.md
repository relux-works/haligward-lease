# PROOF-001: Lean 4 Formal Proof Suite for FSPEC-001 (17 Theorems, 0 Sorry, Strict Shell Seam)

<!-- axiloom-spec-sync: key=PROOF-001 type=proof state=accepted rev_no=1 rev_id=rev_7fy3ieoibrq7hu3qy3iirxpvb4 -->

> **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_7fy3ieoibrq7hu3qy3iirxpvb4`)
> **Grounded On:** [FSPEC-001](./FSPEC-001.md)

## 1. Purpose & Proof Engine Binding

Formal Verification Proof Suite (`PROOF-001`) machine-checking 100% of `FSPEC-001` (`HL-FCORE-001..024`) directly over Charon + Aeneas-extracted Rust MIR from `crates/haligward-lease-core` in Lean 4 (`v4.36.0`).

- **Governing Formal Core Spec:** `FSPEC-001`
- **Proof Engine Tool:** `TOOL-002` (`verification_kind=proof_engine`)
- **Core Crate:** `crates/haligward-lease-core` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external deps)
- **Extraction Pipeline:** `charon cargo --preset=aeneas --dest-file <tmp>/haligward_lease_core.llbc -- --no-default-features` -> `aeneas -backend lean` (`0` bytes drift against committed `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean`)
- **Manifest:** `lean/proof-manifest.json` (`schema_version: 2`, `strict_fspec: true`, `strict_shell_seam: true`)
- **Axiom Allowlist:** `{propext, Classical.choice, Quot.sound}` only (`0 sorry`, `0 admit`, `0 bv_decide`, `0 noncomputable`, `0 axiom`, `0 opaque`, `0 unsafe`, `0 extern`, `0 implemented_by`)

## 2. Theorem-to-Rule & Shell-Seam Matrix (17 Theorems, 24 `FSPEC-001` Rules)

| # | Lean 4 Theorem (`HaligwardLeaseCore.Proofs.*`) | `FSPEC-001` Rule(s) | Core Rust Symbol(s) | Binding Kind |
| --- | --- | --- | --- | --- |
| 1 | `fencing_strictly_monotonic` | `HL-FCORE-001` | `resource::grant_resource` | `direct_call` |
| 2 | `fencing_saturation_disables` | `HL-FCORE-002`, `HL-FCORE-003` | `resource::end_resource_lease`, `resource::enable_resource` | `direct_call` |
| 3 | `disable_if_saturated_sound` | `HL-FCORE-004` | `resource::disable_if_saturated` | `direct_call` |
| 4 | `manual_single_active_lease_exclusion` | `HL-FCORE-005` | `resource::disable_resource`, `resource::grant_resource` | `direct_call` |
| 5 | `command_pool_fail_closed` | `HL-FCORE-006`, `HL-FCORE-007` | `policy::evaluate_acquire_policy`, `resource::recover_resource` | `direct_call` |
| 6 | `terminal_states_irreversible` | `HL-FCORE-008`, `HL-FCORE-009` | `lease_fsm::step_lease`, `lease_fsm::step_request` | `model_only` (`CONF` seam-tested) |
| 7 | `monotonic_deadline_inclusive_expiry` | `HL-FCORE-010`, `HL-FCORE-011` | `lease_fsm::is_deadline_reached`, `lease_fsm::can_promote_waiter` | `direct_call` |
| 8 | `renewal_bounded_by_caps` | `HL-FCORE-012` | `lease_fsm::evaluate_renew` | `direct_call` |
| 9 | `cancel_vs_grant_mutual_exclusion` | `HL-FCORE-013` | `lease_fsm::evaluate_cancel_with_outcome` | `direct_call` |
| 10 | `pool_policy_bounds_sound` | `HL-FCORE-014` | `policy::validate_pool_policy` | `direct_call` |
| 11 | `acquire_wait_strict_bounds_sound` | `HL-FCORE-015`, `HL-FCORE-021` | `policy::check_acquire_wait_strict`, `policy::check_acquire_duration` | `direct_call` |
| 12 | `waiter_outranks_strict_order` | `HL-FCORE-016` | `policy::waiter_outranks` | `model_only` (`CONF` seam-tested) |
| 13 | `queue_sequence_exhaustion_fail_closed` | `HL-FCORE-017` | `policy::evaluate_acquire_policy`, `policy::check_queue_capacity` | `direct_call` |
| 14 | `rbac_default_deny_and_ownership_isolation` | `HL-FCORE-018` | `rbac::evaluate_rbac` | `direct_call` |
| 15 | `rbac_admin_tier_isolation` | `HL-FCORE-019` | `rbac::evaluate_rbac` | `direct_call` |
| 16 | `last_global_admin_self_lockout_guard` | `HL-FCORE-020` | `rbac::evaluate_rbac_revoke_checked` | `direct_call` |
| 17 | `release_evict_and_renew_input_sound` | `HL-FCORE-022`, `HL-FCORE-023`, `HL-FCORE-024` | `lease_fsm::evaluate_release`, `lease_fsm::evaluate_evict`, `lease_fsm::check_renew_duration_positive` | `direct_call` |

## 3. Automated Fail-Closed Verification Gates

- **Spec Freshness (`SPEC_REV_DRIFT` / `MANIFEST_RULE_DRIFT`):** Validates live Axiloom `head_revision_id` and structured `props.rule_ids` for `FSPEC-001` and `SPEC-001..004`; refuses any `conformance_only` or `gap` loophole under `FSPEC-001` (`FSPEC_LOOPHOLE_REFUSED` / `FSPEC_GAP_REFUSED`).
- **Zero Extraction Drift (`AENEAS_DRIFT`):** Fresh Charon + Aeneas extraction MUST match committed `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean` byte-for-byte.
- **Theorem, Hygiene & Kernel MetaM Gate (`PROOF_HYGIENE_FAILED`, `CHECK_AXIOMS_MISSING`, `THEOREM_DEF_UNREFERENCED`):** Every proven theorem MUST be listed in `CheckAxioms.lean`, pass `lake build` with 0 warnings/errors, reference its target `haligward_lease_core.<aeneas_def>` in elaborated `ConstantInfo.type`, and use only `{propext, Classical.choice, Quot.sound}`.
- **Shell-Seam Gate (`MODEL_ONLY_UNMITIGATED`, `MODEL_ONLY_MISLABELED`, `UNPROVEN_CORE_CALLER`):** Every `direct_call` entry MUST have a non-test production caller in `shell_crates`; every `model_only` entry MUST pair with an executing seam-equivalence test; `unproven_called_core_fns` MUST be empty (`[]`).
