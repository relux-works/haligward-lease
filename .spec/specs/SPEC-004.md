# SPEC-004: Verified Rust + Lean 4 Core Architecture, Formal Safety Theorems & Dual-Implementation Parity

<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=3 rev_id=rev_wrv37zysckmemewfov24ecnleu -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r3` (`rev_wrv37zysckmemewfov24ecnleu`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md)
> **Supports:** [CONF-004](./CONF-004.md)

## 1. Abstract, Scope & Non-Goals

This specification normatively defines the **Verified Rust + Lean 4 architecture** for Haligward Lease (`haligward-lease`), isolating all pure protocol finite-state machines, monotonic deadline verdicts, fencing-token monotonicity, dynamic pool policy bounds, lease renewal/eviction/cancellation guards, and scoped RBAC authorization into a `#![no_std]` `#![forbid(unsafe_code)]` formal core (`crates/haligward-lease-core`) extracted via Charon + Aeneas into Lean 4 (`v4.36.0`), wrapped by panic-free thin shell crates preserving 100% wire, CLI, SQLite v4, and operational compatibility with `SPEC-001`, `SPEC-002`, and `SPEC-003`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope
- Workspace crate layout (`haligward-lease-core`, `haligward-lease-core-tests`, `haligward-lease-wire`, `haligward-lease-authstub`, `haligward-lease-server`, `haligward-lease-cli`, `haligward-lease-conformance`) under Rust Edition 2024 with `[workspace.lints.rust] unsafe_code = "forbid"` and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`.
- Formal Charon -> Aeneas -> Lean 4 extraction pipeline (`scripts/verify-lean.sh`), zero-axiom extraction hygiene, 10 mandatory Lean 4 safety theorems (`0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only, zero `bv_decide`), and kernel axiom gate (`CheckAxioms.lean`).
- Shared HTTP/Unix DTO pinning in `haligward-lease-wire`, panic-free Axum 0.8 + Tokio + SQLite v4 WAL shell, and Rust-vs-Go cross-implementation oracle and SQLite interop conformance (`CONF-004`).

### 1.2 Non-Goals & Out-of-Scope Sibling Subsystems
- **External Cryptographic SSO & RBAC SDK** (out of scope; non-normative reference: `crates/seallink-sdk` from `relux-works/seallink-sso`, pinned strictly by immutable Git revision — NEVER a local path dependency in committed `Cargo.toml`): Haligward Lease delegates all external SSO challenge/verify/session/invite/role-preset verification through the pinned SDK boundary rather than re-implementing cryptographic SSO internals.
- **Charon, Aeneas, and Lean 4 Toolchain Binaries** (out of scope): Verification runs against pinned toolchain bundles on the build host (`nightly-2026-11-25`, Aeneas commit `b434e6e8...`, Lean `v4.36.0`).
- **Live Host Daemon Cutover**: Building and verifying Rust binaries MUST NOT disrupt running host daemons (`:9110`, `:9106`, `:9107`) or operator Keychain custody without explicit operator cutover sign-off.

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Verified Core (`haligward-lease-core`)**: Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` Rust crate owning every protocol FSM transition, invariant check, and authorization verdict.
- **Thin Shell**: I/O, SQLite, Unix-socket, HTTP/TLS, crypto, notification, and CLI crates that perform side effects ONLY by branching strictly on `haligward-lease-core` verdicts.
- **Oracle Parity**: Automated dual-implementation conformance verifying identical wire responses, HTTP statuses, CLI exit codes, SQLite schema v4 state, and v1/v2/v3->v4 migrations between the Rust and reference Go implementations.

### 2.2 Numbered Rule Inventory

| Rule ID | Status | Normative Summary |
| --- | --- | --- |
| `HL-RUST-001` | `decided` | Root workspace MUST target Rust Edition 2024 with `[workspace.lints.rust] unsafe_code = "forbid"` and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"` inherited by every crate. |
| `HL-RUST-002` | `decided` | `haligward-lease-core` MUST be `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crate dependencies, gate `Debug`/`PartialEq`/`Eq` behind `#[cfg_attr(feature = "debug", derive(...))]` (default `["debug"]`), avoid `1 << k` shifts in `pub const` (use precomputed hex literals), and factor multi-stage checks into small `Result<(), LeaseCoreError>` helpers composed with `?`. |
| `HL-RUST-003` | `decided` | Charon extraction MUST run with `--preset=aeneas -- --no-default-features`; generated Lean (`lean/HaligwardLeaseCore/HaligwardLeaseCore.lean`) MUST contain zero `axiom` declarations, zero `noncomputable` sections, and zero `sorry`/`admit`. |
| `HL-RUST-004` | `decided` | `lean/HaligwardLeaseCore/Proofs.lean` MUST prove all 10 mandatory safety theorems (`HL-THM-001..010`) with `0 sorry`, `0 admit`, `0 bv_decide`, explicitly unfolding Aeneas `@[global_simps, irreducible]` constants where needed. |
| `HL-RUST-005` | `decided` | `lean/HaligwardLeaseCore/CheckAxioms.lean` MUST audit every required theorem via Lean's `collectAxioms` and fail compilation if any axiom outside `{propext, Classical.choice, Quot.sound}` is referenced. |
| `HL-RUST-006` | `decided` | Every shared Unix-socket and HTTP/JSON DTO, identifier/duration grammar validator, strict JSON checker (`<= 65,536` bytes, unique keys, strict ints), and refusal-code <-> HTTP-status <-> CLI-exit mapping MUST live in `haligward-lease-wire` before server/CLI fan-out. |
| `HL-RUST-007` | `decided` | `haligward-lease-server` MUST delegate every resource, request, lease, policy, renewal, eviction, cancellation, RBAC, and self-lockout decision to `haligward-lease-core` inside SQLite `BEGIN IMMEDIATE` transactions (`WAL`, `synchronous=FULL`, `foreign_keys=ON`), offloading blocking DB/crypto work via `spawn_blocking` and never holding `std::sync::Mutex` across `.await`. |
| `HL-RUST-008` | `decided` | `haligward-lease-server` MUST consume external SSO/RBAC verification (`SPEC-003`) strictly via `crates/seallink-sdk` pinned to an exact Git `rev` in `Cargo.toml` (zero local `path` dependencies committed to `main`), preserving opt-in `haligward-lease-authstub` (`EdDSA` strict `verify_strict` + constant-time `HS256` + `zeroize`) for `stub`/`dual` modes. |
| `HL-RUST-009` | `decided` | `haligward-lease-cli` MUST expose `haligward-lease` (plus legacy compatibility binaries `archon-lease` and `swarma-lease`) preserving 100% of `SPEC-001..003` flags, env precedence (`HALIGWARD_LEASE_*` > `ARCHON_LEASE_*` > `SWARMA_LEASE_*`), state-dir migration, JSON output, stderr break-glass banner, and macOS `Aqua` LaunchAgent validation. |
| `HL-RUST-010` | `decided` | `haligward-lease-conformance` MUST verify 100% of `CONF-001`, `CONF-002`, `CONF-003`, and `CONF-004`, including live Rust-vs-Go protocol/HTTP/CLI oracle comparisons and cross-implementation SQLite v1/v2/v3->v4 database interoperability, before Go binaries are retired. |

## 3. State Machine, Verdict Semantics & Formal Theorem Inventory

### 3.1 Verified Core Modules (`crates/haligward-lease-core/src/`)
- `types.rs`: Closed `CoreError` enum (all deterministic refusal codes), `PoolMode` (`Manual`, `Command`), `LeaseClass` (`None`, `GoTest`, `JvmBuild`), `ResourceState` (`Available`, `Leased`, `Disabled`, `CleanupPending`, `Quarantined`), `RequestState` (`Queued`, `Leased`, `Released`, `Expired`, `Evicted`, `Cancelled`, `TimedOut`, `Refused`), `LeaseState` (`Active`, `Released`, `Expired`, `Evicted`), `WaitMode` (`Wait`, `NoWait`), `RbacRole` (`Watcher`, `Consumer`, `Admin`), `LeaseAction`, and `MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF` (`i64::MAX`).
- `resource.rs`: Pure transitions `grant_resource`, `end_resource_lease`, `disable_resource`, `enable_resource`, `recover_resource` enforcing `MAX_INT64` fencing monotonicity and saturation-to-disabled.
- `policy.rs`: Pure `validate_pool_policy`, `evaluate_acquire_policy` (fixed refusal precedence: `DurationExceedsMax` > `WaitExceedsMax` > `UnknownTag` > `AdapterRequired` > `PoolDisabled` > `NoWaitBusy` / `QueueSequenceExhausted`), and class/priority comparison `outranks_waiter`.
- `lease_fsm.rs`: Pure `is_deadline_reached` (inclusive `now >= deadline`), `evaluate_renew` (overflow-safe `max(current_hard_end, now + duration)` bounded by `max_lease_ns` and `max_total_lease_ns`), `evaluate_cancel` (mutual exclusion with `Leased`/terminal), `evaluate_release`, `evaluate_evict`, and terminal state predicates (`is_request_terminal`, `is_lease_terminal`).
- `rbac.rs`: Pure `evaluate_rbac` (default-deny, `guest`/`disabled` fail-closed, role ordering `Admin > Consumer > Watcher`, consumer ownership isolation, anti-enumeration missing-target guard) and `evaluate_rbac_revoke` (final global `Admin` self-lockout guard).

### 3.2 Mandatory Lean 4 Safety Theorems (`HL-THM-001..010`)

| Theorem ID | Lean Symbol (`HaligwardLeaseCore.Proofs.*`) | Formal Property Proven |
| --- | --- | --- |
| `HL-THM-001` | `fencing_strictly_monotonic` | Every accepted `grant_resource` produces `next_token > token`, `next_state = Leased`, and requires `token < MAX_INT64`. |
| `HL-THM-002` | `fencing_saturation_disables` | Ending a lease at `token == MAX_INT64` transitions the resource to `Disabled` (never `Available`), and `enable_resource` at `MAX_INT64` ALWAYS refuses `InvalidTransition`. |
| `HL-THM-003` | `manual_single_active_lease_exclusion` | A `Leased` resource is ALWAYS refused by `grant_resource` AND `disable_resource` (`InvalidTransition`). |
| `HL-THM-004` | `command_pool_fail_closed` | `evaluate_acquire_policy` on a `Command`-mode pool (after duration/wait/tag checks) ALWAYS refuses `AdapterRequired`; `recover_resource` accepts ONLY `Command` + `Quarantined` + `confirm_stopped = true`. |
| `HL-THM-005` | `terminal_states_irreversible` | Any terminal `RequestState` or `LeaseState` can never transition back to `Queued`, `Leased`, or `Active` across any trace of `step_lease` / `evaluate_renew` / `evaluate_cancel`. |
| `HL-THM-006` | `monotonic_deadline_inclusive_expiry` | When `monotonic_now >= hard_end_monotonic_ns`, `is_deadline_reached` is `true` and `evaluate_renew` ALWAYS refuses `LeaseExpired`; when `monotonic_now >= wait_deadline_monotonic_ns`, `can_promote_waiter` is `false`. |
| `HL-THM-007` | `renewal_bounded_by_caps` | Every accepted `evaluate_renew` guarantees `0 < duration_ns <= max_lease_ns`, `new_hard_end >= current_hard_end`, and `new_hard_end - granted_monotonic_ns <= max_total_lease_ns`. |
| `HL-THM-008` | `cancel_vs_grant_mutual_exclusion` | `evaluate_cancel` succeeds ONLY on non-overdue `Queued` requests; any `Leased`, `Released`, `Expired`, or `Evicted` request ALWAYS refuses `RequestNotCancellable`. |
| `HL-THM-009` | `rbac_default_deny_and_ownership_isolation` | `evaluate_rbac` ALWAYS refuses `Guest`/disabled or `None`-role callers, ALWAYS refuses `Watcher` on any mutation, and allows `Consumer` on `Renew`/`Cancel`/`Release` ONLY when `is_owner == true`. |
| `HL-THM-010` | `last_global_admin_self_lockout_guard` | `evaluate_rbac_revoke` ALWAYS refuses `InvalidTransition` when revoking a global `Admin` grant with `remaining_global_admins <= 1`. |

## 4. Closed Build, Verification & Packaging Contract

- **Workspace Configuration**: Root `Cargo.toml` defines all 7 crates, `edition = "2024"`, `license = "Apache-2.0"`, `unsafe_code = "forbid"`, and Clippy `unwrap_used`/`expect_used`/`panic = "deny"`.
- **Lean Gate Config**: `rust-testing.toml` sets `proof_dir = "lean"`, `proof_source = "lean/HaligwardLeaseCore"`, `proof_modules = ["HaligwardLeaseCore.Proofs", "HaligwardLeaseCore.CheckAxioms"]`.
- **Makefile Targets**: Uniform root `Makefile` exposes `spec-sync`, `verify-lean`, `vet` (`go vet` + `cargo clippy --workspace --all-targets -- -D warnings`), `go-test`, `test` (Go `-race` + Rust workspace tests + doctests), `conformance`, and `build`.
- **Staged Binaries**: `cargo build --release --bins` builds standalone `haligward-lease`, `archon-lease`, and `swarma-lease` binaries without modifying live running `~/.local/bin/haligward-lease` or LaunchAgent `:9110` until explicit operator cutover.

## 5. Honest Threat Model & Security Invariants

- **TCB Minimization**: All security-critical FSM, monotonicity, fencing, deadline, and RBAC invariants are machine-checked in Lean 4 directly over Aeneas-extracted Rust MIR (`0` opaque extraction axioms, `0 sorry`, standard axioms only).
- **Zero `unsafe` & Zero Panics**: `#![forbid(unsafe_code)]` eliminates memory-safety UB across all crates; `unwrap_used`/`expect_used`/`panic = "deny"` prevents DoS panics on malformed wire frames, SQLite errors, or hostile HTTP inputs.
- **Cryptographic Strictness**: Local `authstub` uses `ed25519-dalek` `verify_strict` (cofactorless, rejecting malleable/small-order keys), constant-time HMAC (`subtle`), `zeroize` on secret buffers, and strict `0600`/`0700` file permissions. External SSO delegates exclusively to the pinned `seallink-sdk` Git revision.
- **No Silent Drift**: Pinning DTOs in `haligward-lease-wire` and running Rust-vs-Go oracle tests eliminates silent JSON, exit-code, or SQLite schema regressions.

## 6. Conformance Matrix & Verification Gates

| Gate | Artifact / Tool | Verification Command | Required Verdict |
| --- | --- | --- | --- |
| Formal Proof & Axiom Gate | `CONF-004` (`C4-01`, `C4-02`) | `./scripts/verify-lean.sh` & `rust-test proof` on build host | 10/10 theorems, `0 sorry`, `{propext, Classical.choice, Quot.sound}` only |
| Lint & Static Gate | `TOOL-002` | `cargo clippy --workspace --all-targets -- -D warnings` | EXIT `0` (`unsafe_code=forbid`, `unwrap/expect/panic=deny`) |
| Workspace & Oracle Conformance | `CONF-001..004` (`C4-03..C4-06`) | `cargo test --workspace --all-targets && cargo test --workspace --doc && CGO_ENABLED=1 go test -race -count=1 ./...` | 100% PASS |
| Epistemic Graph Gate | Board Validation | `axiloom validate --strict` | `0 error(s), 0 warning(s)` |
