# SPEC-004: Verified Rust Workspace Architecture, Thin-Shell Integration & Dual-Implementation Parity

<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=4 rev_id=rev_3hsm2nxc5wmrlkw7puze5lzkru -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_3hsm2nxc5wmrlkw7puze5lzkru`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [FSPEC-001](./FSPEC-001.md), [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md)
> **Supports:** [CONF-004](./CONF-004.md)

## 1. Abstract, Scope & Non-Goals

This specification normatively defines the **Verified Rust Workspace Architecture, Thin-Shell Integration & Dual-Implementation Parity** contract for Haligward Lease (`haligward-lease`), pairing the pure zero-I/O formal core governed by `FSPEC-001` (`crates/haligward-lease-core`, 100% proven in Lean 4 via `PROOF-001`) with panic-free thin shell crates preserving 100% wire, CLI, SQLite v4, and operational compatibility with `SPEC-001`, `SPEC-002`, and `SPEC-003`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope
- Workspace crate layout (`haligward-lease-core`, `haligward-lease-core-tests`, `haligward-lease-wire`, `haligward-lease-authstub`, `haligward-lease-server`, `haligward-lease-cli`, `haligward-lease-conformance`) under Rust Edition 2024 with committed `Cargo.lock`, `[workspace.lints.rust] unsafe_code = "forbid"`, and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`.
- Formal Charon -> Aeneas -> Lean 4 extraction pipeline (`scripts/verify-lean.sh` and `scripts/verify-proof-tree.sh` backed by `TOOL-002`), zero-drift extraction hygiene, and strict shell-seam binding to all 17 Lean 4 safety theorems in `PROOF-001` (`0 sorry`, `{propext, Classical.choice, Quot.sound}` only).
- Shared HTTP/Unix DTO pinning in `haligward-lease-wire`, panic-free Axum 0.8 + Tokio + SQLite v4 WAL shell, core-to-shell seam equivalence tests for `model_only` core specs, and Rust-vs-Go cross-implementation oracle and SQLite interop conformance (`CONF-004`).

### 1.2 Non-Goals & Out-of-Scope Sibling Subsystems
- **Pure Zero-I/O Formal Core Invariants**: Normatively governed by `FSPEC-001` (`HL-FCORE-001..024`) and proven in `PROOF-001` so edits to middleware/CLI/parity rules in `SPEC-004` never falsely invalidate Lean 4 proofs.
- **External Cryptographic SSO & RBAC SDK** (out of scope; non-normative reference: `crates/seallink-sdk` from `relux-works/seallink-sso`, pinned strictly by immutable Git revision — NEVER a local path dependency in committed `Cargo.toml`): Haligward Lease delegates all external SSO challenge/verify/session/invite/role-preset verification through the pinned SDK boundary rather than re-implementing cryptographic SSO internals.
- **Charon, Aeneas, and Lean 4 Toolchain Binaries** (out of scope): Verification runs against pinned toolchain bundles on the build host (`nightly-2026-11-25`, Aeneas commit `b434e6e8...`, Lean `v4.36.0`).
- **Live Host Daemon Cutover**: Building and verifying Rust binaries MUST NOT disrupt running host daemons or operator Keychain custody without explicit operator cutover sign-off.

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Verified Core (`haligward-lease-core`)**: Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` Rust crate governed by `FSPEC-001` and verified by `PROOF-001`.
- **Thin Shell**: I/O, SQLite, Unix-socket, HTTP/TLS, crypto, notification, and CLI crates that perform side effects ONLY by branching strictly on `haligward-lease-core` verdicts.
- **Oracle Parity**: Automated dual-implementation conformance verifying identical wire responses, HTTP statuses, CLI exit codes, SQLite schema v4 state, and v1/v2/v3->v4 migrations between the Rust and reference Go implementations.

### 2.2 Numbered Rule Inventory (`HL-RUST-001..010`)

| Rule ID | Status | Normative Summary |
| --- | --- | --- |
| `HL-RUST-001` | `decided` | Root workspace MUST target Rust Edition 2024 with committed `Cargo.lock`, `[workspace.lints.rust] unsafe_code = "forbid"`, and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"` inherited by every crate. |
| `HL-RUST-002` | `decided` | `haligward-lease-core` MUST be `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crate dependencies, gate `Debug`/`PartialEq`/`Eq` behind `#[cfg_attr(feature = "debug", derive(...))]` (default `["debug"]`), avoid `1 << k` shifts in `pub const` (use precomputed hex literals), and factor multi-stage checks into small `Result<(), CoreError>` helpers composed with `?`. |
| `HL-RUST-003` | `decided` | Charon extraction MUST run with `--preset=aeneas -- --no-default-features`; generated Lean (`lean/HaligwardLeaseCore/HaligwardLeaseCore.lean`) MUST have zero byte drift and contain zero `axiom`, `noncomputable`, `opaque`, `unsafe`, `extern`, `implemented_by`, `sorry`, or `admit` declarations. |
| `HL-RUST-004` | `decided` | `lean/HaligwardLeaseCore/Proofs.lean` MUST prove all 17 safety theorems governed by `FSPEC-001` / `PROOF-001` (`HL-FCORE-001..024`) with `0 sorry`, `0 admit`, `0 bv_decide`, explicitly unfolding Aeneas `@[global_simps, irreducible]` constants where needed. |
| `HL-RUST-005` | `decided` | `lean/HaligwardLeaseCore/CheckAxioms.lean` MUST audit every required theorem via Lean's `collectAxioms` and fail compilation if any axiom outside `{propext, Classical.choice, Quot.sound}` is referenced. |
| `HL-RUST-006` | `decided` | Every shared Unix-socket and HTTP/JSON DTO, identifier/duration grammar validator, strict JSON checker (`<= 65,536` bytes, unique keys, strict ints), and refusal-code <-> HTTP-status <-> CLI-exit mapping MUST live in `haligward-lease-wire` before server/CLI fan-out. |
| `HL-RUST-007` | `decided` | `haligward-lease-server` MUST delegate every resource, request, lease, policy, renewal, eviction, cancellation, RBAC, and self-lockout decision to `haligward-lease-core` inside SQLite `BEGIN IMMEDIATE` transactions (`WAL`, `synchronous=FULL`, `foreign_keys=ON`), offloading blocking DB/crypto work via `spawn_blocking` and never holding `std::sync::Mutex` across `.await`. |
| `HL-RUST-008` | `decided` | `haligward-lease-server` MUST consume external SSO/RBAC verification (`SPEC-003`) strictly via `crates/seallink-sdk` pinned to an exact Git `rev` in `Cargo.toml` (zero local `path` dependencies committed to `main`), preserving opt-in `haligward-lease-authstub` (`EdDSA` strict `verify_strict` + constant-time `HS256` + `zeroize`) for `stub`/`dual` modes. |
| `HL-RUST-009` | `decided` | `haligward-lease-cli` MUST expose `haligward-lease` (plus legacy compatibility binaries `archon-lease` and `swarma-lease`) preserving 100% of `SPEC-001..003` flags, env precedence (`HALIGWARD_LEASE_*` > `ARCHON_LEASE_*` > `SWARMA_LEASE_*`), state-dir migration, JSON output, stderr break-glass banner, and macOS `Aqua` LaunchAgent validation. |
| `HL-RUST-010` | `decided` | `haligward-lease-conformance` MUST verify 100% of `CONF-001`, `CONF-002`, `CONF-003`, and `CONF-004`, including core-to-shell seam-equivalence tests for all `model_only` core specs, live Rust-vs-Go protocol/HTTP/CLI oracle comparisons, and cross-implementation SQLite v1/v2/v3->v4 database interoperability, before Go binaries are retired. |

## 3. Verified Core Interface & Formal Proof Separation

### 3.1 Verified Core Modules (`crates/haligward-lease-core/src/`, Governed by `FSPEC-001`)
- `types.rs`: Closed `CoreError` enum (all deterministic refusal codes), `PoolMode` (`Manual`, `Command`), `LeaseClass` (`None`, `GoTest`, `JvmBuild`), `ResourceState` (`Available`, `Leased`, `Disabled`, `CleanupPending`, `Quarantined`), `RequestState` (`Queued`, `Leased`, `Released`, `Expired`, `Evicted`, `Cancelled`, `TimedOut`, `Refused`), `LeaseState` (`Active`, `Released`, `Expired`, `Evicted`), `WaitMode` (`Wait`, `NoWait`), `EffectiveRole` (`None`, `Watcher`, `Consumer`, `Admin`), `LeaseAction`, and `MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF` (`i64::MAX`).
- `resource.rs`: Pure transitions `grant_resource`, `end_resource_lease`, `disable_resource`, `enable_resource`, `recover_resource`, and `disable_if_saturated`.
- `policy.rs`: Pure `validate_pool_policy`, `check_acquire_duration`, `check_acquire_wait_strict`, `evaluate_acquire_policy`, `check_queue_capacity`, and `waiter_outranks`.
- `lease_fsm.rs`: Pure `is_deadline_reached`, `can_promote_waiter`, `check_renew_duration_positive`, `evaluate_renew`, `evaluate_cancel_with_outcome`, `evaluate_release`, `evaluate_evict`, `step_lease`, `step_request`, and terminal state predicates (`is_request_terminal`, `is_lease_terminal`).
- `rbac.rs`: Pure `evaluate_rbac` and `evaluate_rbac_revoke_checked`.

### 3.2 Authoritative Formal Safety Theorems (`FSPEC-001` -> `PROOF-001`)
All 17 machine-checked Lean 4 safety theorems (`HL-FCORE-001..024`, `0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only, strict shell-seam audit with `unproven_called_core_fns == []`) are authoritatively specified in `FSPEC-001` and tracked in `PROOF-001` (`lean/proof-manifest.json`, `schema_version: 2`).

## 4. Closed Build, Verification & Packaging Contract

- **Workspace Configuration**: Root `Cargo.toml` defines all 7 crates, `edition = "2024"`, `license = "Apache-2.0"`, committed `Cargo.lock`, `unsafe_code = "forbid"`, and Clippy `unwrap_used`/`expect_used`/`panic = "deny"`.
- **Lean Gate Config**: `rust-testing.toml` sets `proof_dir = "lean"`, `proof_source = "lean/HaligwardLeaseCore"`, `proof_modules = ["HaligwardLeaseCore.Proofs", "HaligwardLeaseCore.CheckAxioms"]`.
- **Makefile Targets**: Uniform root `Makefile` exposes `spec-sync`, `verify-lean`, `verify-proof-tree` (`--strict-fspec --strict-shell-seam`), `vet` (`go vet` + `cargo clippy --workspace --all-targets -- -D warnings`), `go-test`, `test`, `conformance`, and `build`.
- **Staged Binaries**: `cargo build --release --bins` builds standalone `haligward-lease`, `archon-lease`, and `swarma-lease` binaries without modifying live running host daemons until explicit operator cutover.

## 5. Honest Threat Model & Security Invariants

- **TCB Minimization**: All security-critical FSM, monotonicity, fencing, deadline, policy, and RBAC invariants are machine-checked in Lean 4 directly over Aeneas-extracted Rust MIR (`0` opaque extraction axioms, `0 sorry`, standard axioms only).
- **Zero `unsafe` & Zero Panics**: `#![forbid(unsafe_code)]` eliminates memory-safety UB across all crates; `unwrap_used`/`expect_used`/`panic = "deny"` prevents DoS panics on malformed wire frames, SQLite errors, or hostile HTTP inputs.
- **Cryptographic Strictness**: Local `authstub` uses `ed25519-dalek` `verify_strict` (cofactorless, rejecting malleable/small-order keys), constant-time HMAC (`subtle`), `zeroize` on secret buffers, and strict `0600`/`0700` file permissions. TLS 1.3 uses post-quantum-capable `aws-lc-rs` crypto provider (`rustls 0.23.48+`). External SSO delegates exclusively to the pinned `seallink-sdk` Git revision.
- **No Silent Drift**: Pinning DTOs in `haligward-lease-wire`, running core-to-shell seam equivalence tests for `model_only` core specs, and running Rust-vs-Go oracle tests eliminates silent JSON, exit-code, or SQLite schema regressions.

## 6. Conformance Matrix & Verification Gates

| Gate | Artifact / Tool | Verification Command | Required Verdict |
| --- | --- | --- | --- |
| Formal Proof & Shell-Seam Gate | `PROOF-001` / `TOOL-002` | `./scripts/verify-proof-tree.sh --strict-fspec --strict-shell-seam` on build host | 17/17 theorems, `aeneas_drift=0`, `unproven_called_core_fns=[]`, `0 sorry`, 3 axioms |
| Lint & Static Gate | `TOOL-002` | `cargo clippy --workspace --all-targets -- -D warnings` | EXIT `0` (`unsafe_code=forbid`, `unwrap/expect/panic=deny`) |
| Workspace, Seam & Oracle Conformance | `CONF-001..004` (`C4-03..C4-06`) | `cargo test --workspace --all-targets && cargo test --workspace --doc && CGO_ENABLED=1 go test -race -count=1 ./...` | 100% PASS |
| Epistemic Graph Gate | Board Validation | `axiloom validate --strict` | `0 error(s), 0 warning(s)` |
