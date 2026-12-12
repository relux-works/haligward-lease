# CONF-004: Executable Conformance & Formal Proof Gate for SPEC-004 (Lean 4 Theorems, Axiom Audit & Rust-vs-Go Oracle Interop)

<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=8 rev_id=rev_dlrql6mtvfwwrqm7qo64murtee -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r8` (`rev_dlrql6mtvfwwrqm7qo64murtee`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

## 1. Purpose & Runner Binding

Executable conformance and formal verification suite verifying every normative requirement of `SPEC-004` (`HL-RUST-001..010`, referencing `FSPEC-001` / `PROOF-001` `HL-FCORE-001..055` and `SPEC-002` `HL-RBAC-002`) alongside full regression and Rust-vs-Go oracle parity for `SPEC-001..003`.

- **Governing Specification:** `SPEC-004`
- **Runner Tool:** `TOOL-002` (`rust-test 0.2.3`)
- **Vector Paths:**
  - `lean/HaligwardLeaseCore/Proofs.lean`
  - `lean/HaligwardLeaseCore/Proofs/{Common,SpecModel,Resource,Policy,LeaseFsm,Rbac,Scope}.lean`
  - `lean/HaligwardLeaseCore/CheckAxioms.lean`
  - `crates/haligward-lease-core-tests/src/lib.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec001.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec002.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec003.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec004.rs`
  - `crates/haligward-lease-conformance/tests/oracle_go_interop.rs`

## 2. Positive & Negative Conformance Vector Matrix

| Vector ID | Rule / Theorem IDs | Positive Vector | Negative / Refusal Vector |
| --- | --- | --- | --- |
| `C4-01` | `HL-RUST-002`, `HL-RUST-003` | `charon cargo --preset=aeneas -- --no-default-features` + `aeneas -backend lean` extracts `crates/haligward-lease-core` cleanly to `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean` with 0 bytes drift. | Generated Lean grep for `^\s*(noncomputable|axiom)\b` or `\b(sorry|admit|bv_decide)\b` MUST find 0 matches; `const .*=.*<<` in core MUST find 0 matches. |
| `C4-02` | `HL-RUST-004`, `HL-RUST-005` | `rust-test proof` and `rust-test proof-tree --strict-fspec --strict-shell-seam` verify all 38 gated formal safety theorems (`PROOF-001`, `HL-FCORE-001..055` + `HL-RBAC-002`) declared directly in `HaligwardLeaseCore.Proofs` and audited by `HaligwardLeaseCore.CheckAxioms` (`{propext, Classical.choice, Quot.sound}` only, 0 waivers, 0 seam gaps). | Introducing any custom axiom, `sorry`, `admit`, `bv_decide`, unproven core caller, or stale spec rev causes `rust-test proof` / `proof-tree` to fail closed non-zero. |
| `C4-03` | `HL-RUST-001`, `HL-RUST-006` | `rust-test` lanes `lint`, `security`, `prop`, and `miri` pass with `#![forbid(unsafe_code)]` and `unwrap_used`/`expect_used`/`panic` denied; `haligward-lease-wire` matches all 19 ops, grammars, 48 error codes, HTTP statuses, and exit codes. | Any `unsafe` block, `.unwrap()`, `.expect()`, `panic!()`, duplicate JSON key, >65,536B frame, float-for-integer, or malformed identifier fails compilation or fails closed with exact refusal code. |
| `C4-04` | `HL-RUST-007`, `HL-RUST-008` | `haligward-lease-server` passes all `CONF-001`, `CONF-002`, and `CONF-003` vectors over live loopback HTTP/TLS and local Unix socket, including SQLite v1/v2/v3->v4 migration, eviction hooks, bounded `OwnedSemaphorePermit` blocking isolation, HTTP/2 limits, opt-in `authstub`, and pinned Git-rev `seallink-sdk` SSO/RBAC (`20m` break-glass vs `8h` daily, `SUPERADMIN_REQUIRED`, `PRIVILEGE_ESCALATION_DENIED`). | `Cargo.toml` grep for local `path = .*seallink-sso` MUST return 0; non-allowlisted `authstub` token in `seallink` mode fails `401`; `guest`/disabled caller fails `403`; symlink/bad-mode state paths fail closed; `Server::close` drains eviction tasks cleanly. |
| `C4-05` | `HL-RUST-009` | `haligward-lease-cli` binaries (`haligward-lease`, `archon-lease`, `swarma-lease`) pass env precedence, Unix + HTTP transport, `token keygen|issue|verify`, `auth login-sso|status|logout`, `sso *`, `WARNING [BREAK-GLASS SUPERADMIN]` on stderr, and `service install --dry-run` Aqua LaunchAgent tests with typed `BootoutOutcome`. | Non-loopback `--listen`, symlinked/git-repo/temp/writable binaries, hardlinked/non-`0600` session caches, and non-`0700` cache directories fail closed without leaking secrets to stdout/stderr. |
| `C4-06` | `HL-RUST-010` | Core-to-shell seam equivalence tests (`waiter_outranks`, `step_lease`, `step_request`, `same_class_waiting`, missing-target RBAC tiers) and Rust-vs-Go oracle tests execute identical command/RPC/REST sequences against both Rust and Go daemons and verify byte-compatible JSON schemas, HTTP statuses, CLI exit codes, and bidirectional SQLite v1/v2/v3->v4 database interoperability. | Any schema mismatch, divergent refusal code/exit code, missing 17-field audit column, or leaked internal monotonic/boot-session metadata fails the oracle suite. |
