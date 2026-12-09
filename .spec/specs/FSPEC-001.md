# FSPEC-001: Pure Zero-I/O Lease State Machine, Fencing, Policy & Scoped RBAC Formal Core

<!-- axiloom-spec-sync: key=FSPEC-001 type=fspec state=accepted rev_no=1 rev_id=rev_ihalsnpvkplu5tvy7vuky76y7m -->

> **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_ihalsnpvkplu5tvy7vuky76y7m`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [PROOF-001](./PROOF-001.md), [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md)

## 1. Abstract, Scope & Non-Goals

This Formal Core Specification (`FSPEC-001`) normatively defines the **pure, zero-I/O, `#![no_std]`, `#![forbid(unsafe_code)]` protocol kernel** of Haligward Lease (`crates/haligward-lease-core`), extracted via Charon + Aeneas into Lean 4 (`v4.36.0`) and 100% formally proven in `PROOF-001` (`0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only). Every normative rule in `FSPEC-001` (`HL-FCORE-001..024`) MUST be machine-checked by a Lean 4 theorem; zero `conformance_only` or `gap` loopholes are permitted under `FSPEC-001`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope (Zero-I/O Formal Core)
- Closed algebraic domain types (`CoreError`, `PoolMode`, `LeaseClass`, `ResourceState`, `RequestState`, `LeaseState`, `WaitMode`, `EffectiveRole`, `LeaseAction`) and integer bounds (`MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF`).
- Pure resource FSM transitions and monotonic fencing-token saturation (`resource::grant_resource`, `end_resource_lease`, `disable_resource`, `enable_resource`, `recover_resource`, `disable_if_saturated`).
- Pure pool policy validation, acquire input/policy admission, queue sequence exhaustion, and waiter priority/FIFO total ordering (`policy::validate_pool_policy`, `check_acquire_duration`, `check_acquire_wait_strict`, `evaluate_acquire_policy`, `check_queue_capacity`, `waiter_outranks`).
- Pure monotonic deadline checks, lease renewal cap bounds, cancellation mutual exclusion, release/evict transitions, and terminal state absorption (`lease_fsm::is_deadline_reached`, `can_promote_waiter`, `check_renew_duration_positive`, `evaluate_renew`, `evaluate_cancel_with_outcome`, `evaluate_release`, `evaluate_evict`, `step_lease`, `step_request`).
- Pure default-deny scoped RBAC authorization and final global admin self-lockout protection (`rbac::evaluate_rbac`, `evaluate_rbac_revoke_checked`).

### 1.2 Out of Scope (Middleware Track `SPEC-001..004` + `CONF-001..004`)
- SQLite WAL transactions, migrations, and `ORDER BY` query execution (governed by `SPEC-001` + `CONF-001`, including core-to-shell seam equivalence tests for `model_only` core specs).
- Unix domain sockets, HTTP/TLS 1.3 transport, strict JSON byte parsing, webhook/callback eviction delivery, and CLI/LaunchAgent UX (governed by `SPEC-001..004` + `CONF-001..004`).
- External cryptographic SSO/identity verifiers and UTF-8 scope-prefix string matching (governed by `SPEC-002` and `SPEC-003` as abstract out-of-scope boundary interfaces).

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Fencing Token**: Non-negative 64-bit signed integer (`0 <= token <= MAX_INT64`) incremented strictly by `1` on every accepted manual resource grant.
- **Saturated Resource**: A resource whose `fencing_token == MAX_INT64`; no further grant is mathematically representable without signed wrap.
- **Effective Role (`EffectiveRole`)**: Four-variant ordered authorization tier `None < Watcher < Consumer < Admin`.
- **Direct Call vs Model-Only Binding**: A `direct_call` rule binds a pure core function invoked directly by production shell crates; a `model_only` rule proves a pure specification model (`step_lease`, `step_request`, `waiter_outranks`) whose runtime enforcement across SQLite/handler boundaries MUST be paired with an executable `CONF-*` seam-equivalence test.

### 2.2 Numbered Normative Rule Inventory (`HL-FCORE-001..024`)

| Rule ID | Status | Rust Symbol | Binding | Normative Invariant & Required Theorem |
| --- | --- | --- | --- | --- |
| `HL-FCORE-001` | `decided` | `resource::grant_resource` | `direct_call` | Every accepted `grant_resource` MUST require `Manual` mode, `Available` state, and `0 <= fencing_token < MAX_INT64`, transition to `Leased`, and strictly increment `fencing_token` by `1` (`fencing_strictly_monotonic`). |
| `HL-FCORE-002` | `decided` | `resource::end_resource_lease` | `direct_call` | Ending a `Leased` `Manual` resource at `fencing_token == MAX_INT64` MUST transition to `Disabled` (never `Available`) (`fencing_saturation_disables`). |
| `HL-FCORE-003` | `decided` | `resource::enable_resource` | `direct_call` | `enable_resource` at `fencing_token == MAX_INT64` MUST unconditionally refuse `CoreError::InvalidTransition` (`fencing_saturation_disables`). |
| `HL-FCORE-004` | `decided` | `resource::disable_if_saturated` | `direct_call` | `disable_if_saturated` MUST transition any `Available` resource at `MAX_INT64` to `Disabled` and leave every non-`Available` or non-saturated resource unchanged (`disable_if_saturated_sound`). |
| `HL-FCORE-005` | `decided` | `resource::disable_resource` | `direct_call` | Any `Leased` manual resource MUST be refused `CoreError::InvalidTransition` by both `grant_resource` and `disable_resource`; consecutive grants on the resulting snapshot MUST fail (`manual_single_active_lease_exclusion`). |
| `HL-FCORE-006` | `decided` | `policy::evaluate_acquire_policy` | `direct_call` | `evaluate_acquire_policy` on a `Command`-mode pool MUST NEVER return `Ok` and MUST refuse exact `CoreError::AdapterRequired` once duration, wait, and tag checks pass; `grant_resource` on `Command` MUST refuse `CoreError::AdapterRequired` (`command_pool_fail_closed`). |
| `HL-FCORE-007` | `decided` | `resource::recover_resource` | `direct_call` | `recover_resource` MUST succeed ONLY when `confirm_stopped == true`, `mode == Command`, and `state == Quarantined`, transitioning to `Disabled` when `fencing_token == MAX_INT64` (`command_pool_fail_closed`). |
| `HL-FCORE-008` | `decided` | `lease_fsm::step_lease` | `model_only` | Once a `LeaseState` is terminal (`Released`, `Expired`, `Evicted`), no arbitrary sequence of `step_lease` operations MAY ever leave that state (`terminal_states_irreversible`). |
| `HL-FCORE-009` | `decided` | `lease_fsm::step_request` | `model_only` | Once a `RequestState` is terminal (`Released`, `Expired`, `Evicted`, `Cancelled`, `TimedOut`, `Refused`), no arbitrary sequence of `step_request` operations MAY ever leave that state (`terminal_states_irreversible`). |
| `HL-FCORE-010` | `decided` | `lease_fsm::is_deadline_reached` | `direct_call` | Monotonic deadline comparison MUST be inclusive: whenever `monotonic_now >= deadline`, `is_deadline_reached` MUST return `true` and `evaluate_renew` on an overdue active lease MUST refuse `CoreError::LeaseExpired` (`monotonic_deadline_inclusive_expiry`). |
| `HL-FCORE-011` | `decided` | `lease_fsm::can_promote_waiter` | `direct_call` | Whenever `monotonic_now >= wait_deadline_monotonic_ns`, `can_promote_waiter` MUST return `false` for every request state (`monotonic_deadline_inclusive_expiry`). |
| `HL-FCORE-012` | `decided` | `lease_fsm::evaluate_renew` | `direct_call` | Every accepted `evaluate_renew` MUST guarantee `0 < duration_ns <= max_lease_ns`, `Active` non-overdue lease, `new_hard_end >= current_hard_end`, and `new_duration_ns = new_hard_end - granted_monotonic_ns <= max_total_lease_ns` (`renewal_bounded_by_caps`). |
| `HL-FCORE-013` | `decided` | `lease_fsm::evaluate_cancel_with_outcome` | `direct_call` | Cancellation MUST succeed ONLY on non-overdue `Queued` requests -> `Cancelled` (unpromotable), MUST refuse `Leased`/`Released`/`Expired`/`Evicted` with `CoreError::RequestNotCancellable`, and MUST replay the exact stored error for `Refused` requests (`cancel_vs_grant_mutual_exclusion`). |
| `HL-FCORE-014` | `decided` | `policy::validate_pool_policy` | `direct_call` | Every accepted `validate_pool_policy` MUST satisfy `0 < max_lease_ns <= max_total_lease_ns`, `0 < max_wait_ns`, `0 <= priority`, and `has_max_active => 1 <= max_active` (`pool_policy_bounds_sound`). |
| `HL-FCORE-015` | `decided` | `policy::check_acquire_wait_strict` | `direct_call` | `check_acquire_wait_strict` MUST refuse `NoWait` with any supplied/non-zero timeout (`InvalidWaitTimeout`), refuse `Wait` with missing or `<= 0` timeout (`InvalidWaitTimeout`), and refuse `Wait` exceeding `max_wait_ns` (`WaitExceedsMax`) (`acquire_wait_strict_bounds_sound`). |
| `HL-FCORE-016` | `decided` | `policy::waiter_outranks` | `model_only` | `waiter_outranks` MUST define an irreflexive, asymmetric, transitive strict total order by priority descending then FIFO queue sequence ascending (`waiter_outranks_strict_order`). |
| `HL-FCORE-017` | `decided` | `policy::evaluate_acquire_policy` | `direct_call` | Saturation of tag or class `next_queue_sequence == MAX_INT64` MUST refuse `CoreError::QueueSequenceExhausted` in `check_queue_capacity` and MUST prevent `evaluate_acquire_policy` from returning `Ok(AcquireVerdict::Enqueue)` (`queue_sequence_exhaustion_fail_closed`). |
| `HL-FCORE-018` | `decided` | `rbac::evaluate_rbac` | `direct_call` | `evaluate_rbac` MUST default-deny (`CoreError::Forbidden`) any guest/disabled caller, requester mismatch, zero-role caller, `Watcher` on any mutation, non-owner `Consumer` on `LeaseRenew`/`LeaseCancel`/`LeaseRelease`, and zero-global-role caller on missing targets (`rbac_default_deny_and_ownership_isolation`). |
| `HL-FCORE-019` | `decided` | `rbac::evaluate_rbac` | `direct_call` | `evaluate_rbac` MUST refuse `CoreError::Forbidden` to any caller without `scoped_role == Admin` on pool/resource/evict administration mutations and without `global_role == Admin` on `RbacGrant`/`RbacRevoke`/`RbacList` (`rbac_admin_tier_isolation`). |
| `HL-FCORE-020` | `decided` | `rbac::evaluate_rbac_revoke_checked` | `direct_call` | Revoking an existing global `Admin` grant when `remaining_global_admins <= 1` MUST refuse `CoreError::InvalidTransition`, while revoking a nonexistent grant MUST return idempotent `Ok(false)` (`last_global_admin_self_lockout_guard`). |
| `HL-FCORE-021` | `decided` | `policy::check_acquire_duration` | `direct_call` | `check_acquire_duration` MUST accept ONLY `0 < duration_ns <= max_lease_ns`, refusing `<= 0` with `CoreError::InvalidDuration` and `> max_lease_ns` with `CoreError::DurationExceedsMax` (`acquire_wait_strict_bounds_sound`). |
| `HL-FCORE-022` | `decided` | `lease_fsm::evaluate_release` | `direct_call` | `evaluate_release` MUST preserve every terminal `LeaseState`, transition overdue `Active` leases (`now >= deadline`) to `Expired`, and transition non-overdue `Active` leases (`now < deadline`) to `Released` (`release_evict_and_renew_input_sound`). |
| `HL-FCORE-023` | `decided` | `lease_fsm::evaluate_evict` | `direct_call` | `evaluate_evict` MUST preserve every terminal `LeaseState`, transition overdue `Active` leases (`now >= deadline`) to `Expired`, and transition non-overdue `Active` leases (`now < deadline`) to `Evicted` (`release_evict_and_renew_input_sound`). |
| `HL-FCORE-024` | `decided` | `lease_fsm::check_renew_duration_positive` | `direct_call` | `check_renew_duration_positive` MUST accept ONLY `duration_ns > 0` and refuse `duration_ns <= 0` with `CoreError::InvalidRequest` (`release_evict_and_renew_input_sound`). |

## 3. State Machine, Verdict Semantics & Data Model

### 3.1 Algebraic Types (`crates/haligward-lease-core/src/types.rs`)
- `CoreError`: closed 22-variant deterministic refusal enum (`InvalidRequest`, `InvalidDuration`, `InvalidWaitMode`, `InvalidWaitTimeout`, `DurationExceedsMax`, `WaitExceedsMax`, `UnknownTag`, `AdapterRequired`, `PoolDisabled`, `NoWaitBusy`, `QueueSequenceExhausted`, `InvalidTransition`, `LeaseReleased`, `LeaseExpired`, `LeaseEvicted`, `RequestNotCancellable`, `RequestCancelled`, `RequestTimedOut`, `ClockUnavailable`, `Forbidden`, `Unauthorized`, `StorageUnavailable`).
- `PoolMode`: `Manual | Command`.
- `ResourceState`: `Available | Leased | Disabled | CleanupPending | Quarantined`.
- `RequestState`: `Queued | Leased | Released | Expired | Evicted | Cancelled | TimedOut | Refused`.
- `LeaseState`: `Active | Released | Expired | Evicted`.
- `WaitMode`: `Wait | NoWait`.
- `EffectiveRole`: `None | Watcher | Consumer | Admin`.
- `LeaseAction`: 19 closed authorization actions partitioned cleanly by `is_mutating_action`.
- `MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF` (`9_223_372_036_854_775_807`).

### 3.2 Pure Transition Semantics
All functions are total, panic-free, overflow-safe, and free of dynamic allocation or external crate dependencies. Multi-stage admission guards factor into small `Result<(), CoreError>` helpers composed with `?` for clean Charon -> Aeneas translation with zero opaque axioms.

## 4. Closed Extraction & Purity Contract

- `crates/haligward-lease-core` MUST declare `#![no_std]` and `#![forbid(unsafe_code)]`, inherit `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`, carry zero `[dependencies]`, gate `Debug`/`PartialEq`/`Eq` behind default-on `feature = "debug"`, and extract cleanly via `charon cargo --preset=aeneas --dest-file <tmp>/haligward_lease_core.llbc -- --no-default-features` + `aeneas -backend lean`.
- Generated `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean` MUST exhibit zero byte drift (`diff -u` empty) against fresh extraction and contain zero `sorry`, `admit`, `bv_decide`, `noncomputable`, `axiom`, `opaque`, `unsafe`, `extern`, or `implemented_by` declarations.

## 5. Honest Threat Model & TCB Boundary

- **Proven TCB**: Lean 4 kernel (`v4.36.0`), Charon (`nightly-2026-11-25`), Aeneas (`b434e6e8`), `rustc`, and the Lean 4 standard axiom allowlist `{propext, Classical.choice, Quot.sound}`.
- **Unproven Seam Boundaries**: SQLite query equivalence (`ORDER BY` vs `waiter_outranks`), SQLite transactional atomicity, monotonic OS clock sampling, HTTP/TLS transport, strict JSON parsing, and UTF-8 scope-prefix matching live outside `FSPEC-001` and MUST be continuously verified via `SPEC-001..004` + `CONF-001..004` + `--strict-shell-seam`.

## 6. Verification & Proof Pinning Gate

- Governed proof suite: `PROOF-001` executed by `TOOL-002` (`verification_kind=proof_engine`).
- Every rule `HL-FCORE-001..024` MUST map to a `proven` entry in `lean/proof-manifest.json` (`schema_version: 2`) verified under `--strict-fspec --strict-shell-seam` (`unproven_called_core_fns == []`, `aeneas_drift == 0`, `0 sorry`, 3 axioms only).
- Non-cyclic verified digests (`proof_tree_sha256`) MUST be recorded exclusively on `taskboard` `PATT-*` attestations, NEVER inside `FSPEC-001`.
