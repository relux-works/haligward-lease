# CONF-004: Executable Conformance & Formal Proof Gate for SPEC-004 (Lean 4 Theorems, Axiom Audit & Rust-vs-Go Oracle Interop)

<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=3 rev_id=rev_avgoseb2k3b62cn57adsj3c53i -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_avgoseb2k3b62cn57adsj3c53i`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

## 1. Purpose & Runner Binding

Executable conformance and formal verification suite verifying every normative requirement of `SPEC-004` (`HL-RUST-001..010`, referencing `FSPEC-001` / `PROOF-001` `HL-FCORE-001..024`) alongside full regression and Rust-vs-Go oracle parity for `SPEC-001..003`.

- **Governing Specification:** `SPEC-004`
- **Runner Tool:** `TOOL-002`
- **Vector Paths:**
  - `lean/HaligwardLeaseCore/Proofs.lean`
  - `lean/HaligwardLeaseCore/CheckAxioms.lean`
  - `crates/haligward-lease-core-tests/src/lib.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec001.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec002.rs`
  - `crates/haligward-lease-conformance/tests/conformance_spec003.rs`
  - `crates/haligward-lease-conformance/tests/oracle_go_interop.rs`

## 2. Positive & Negative Conformance Vector Matrix

| Vector ID | Rule / Theorem IDs | Positive Vector | Negative / Refusal Vector |
| --- | --- | --- | --- |
| `C4-01` | `HL-RUST-002`, `HL-RUST-003` | `charon cargo --preset=aeneas -- --no-default-features` + `aeneas -backend lean` extracts `crates/haligward-lease-core` cleanly to `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean`. | Generated Lean grep for `^\s*(noncomputable|axiom)\b` or `\b(sorry|admit|bv_decide)\b` MUST find 0 matches; `const .*=.*<<` in core MUST find 0 matches. |
| `C4-02` | `HL-RUST-004`, `HL-RUST-005` | `lake build`, `rust-test proof`, and `verify-proof-tree.sh --strict-fspec --strict-shell-seam` verify all 17 formal safety theorems (`PROOF-001`) in `HaligwardLeaseCore.Proofs` and pass `HaligwardLeaseCore.CheckAxioms` (`{propext, Classical.choice, Quot.sound}` only). | Introducing any custom axiom, `sorry`, `admit`, or `bv_decide` causes `scripts/verify-lean.sh` / `rust-test proof` to fail non-zero. |
| `C4-03` | `HL-RUST-001`, `HL-RUST-006` | `cargo clippy --workspace --all-targets -- -D warnings` and `haligward-lease-core-tests` (`proptest` + boundary tests) pass with `#![forbid(unsafe_code)]` and `unwrap_used`/`expect_used`/`panic` denied; `haligward-lease-wire` matches all 19 ops, grammars, HTTP statuses, and exit codes. | Any `unsafe` block, `.unwrap()`, `.expect()`, `panic!()`, duplicate JSON key, >65,536B frame, float-for-integer, or malformed identifier fails compilation or fails closed with exact refusal code. |
| `C4-04` | `HL-RUST-007`, `HL-RUST-008` | `haligward-lease-server` passes all `CONF-001`, `CONF-002`, and `CONF-003` vectors over live loopback HTTP/TLS and local Unix socket, including SQLite v1/v2/v3->v4 migration, eviction hooks, opt-in `authstub`, and pinned Git-rev `seallink-sdk` SSO/RBAC (`20m` break-glass vs `8h` daily, `SUPERADMIN_REQUIRED`, `PRIVILEGE_ESCALATION_DENIED`). | `Cargo.toml` grep for local `path = .*seallink-sso` MUST return 0; non-allowlisted `authstub` token in `seallink` mode fails `401`; `guest`/disabled caller fails `403`; symlink/bad-mode state paths fail closed; `Server::close` drains eviction tasks cleanly. |
| `C4-05` | `HL-RUST-009` | `haligward-lease-cli` binaries (`haligward-lease`, `archon-lease`, `swarma-lease`) pass env precedence, Unix + HTTP transport, `token keygen|issue|verify`, `auth login-sso|status|logout`, `sso *`, `WARNING [BREAK-GLASS SUPERADMIN]` on stderr, and `service install --dry-run` Aqua LaunchAgent tests. | Non-loopback `--listen`, symlinked/git-repo/temp/writable binaries, and non-`0600` session caches fail closed without leaking secrets to stdout/stderr. |
| `C4-06` | `HL-RUST-010` | Core-to-shell seam equivalence tests (`waiter_outranks`, `step_lease`, `step_request`) and Rust-vs-Go oracle tests execute identical command/RPC/REST sequences against both Rust and Go daemons and verify byte-compatible JSON schemas, HTTP statuses, CLI exit codes, and bidirectional SQLite v1/v2/v3->v4 database interoperability (Go DB opened by Rust and Rust DB opened by Go). | Any schema mismatch, divergent refusal code/exit code, missing 17-field audit column, or leaked internal monotonic/boot-session metadata fails the oracle suite. |
