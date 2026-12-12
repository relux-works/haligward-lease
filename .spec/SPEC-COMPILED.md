# Haligward Lease — Unified Compiled Specification

- **Project ID:** `proj_vhn5gb3gn26pdyucfb4bwyilxm`
- **Board Sequence (`board_seq`):** `556`
- **Published Nodes:** `11` (`19` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: Haligward Lease Foundational Invariants — Cross-Machine Resource Leasing, Active Expiry Reclamation & Fail-Closed RBAC](./specs/AXIOM-001.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Haligward Lease v4 Core Pool/Lease FSM, SQLite v4 Store, Dual HTTP/Unix Transport & Active Expiry Eviction Hooks](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-002` — SPEC-002: Pluggable Identity Verifier Contract, Opt-In Local JWS Auth Stub & Scoped Pool RBAC (admin, consumer, watcher)](./specs/SPEC-002.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: External Cryptographic SSO & Canonical RBAC Administration Boundary, CLI Auth UX & macOS Aqua LaunchAgent Lifecycle](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Verified Rust Workspace Architecture, Thin-Shell Integration & Dual-Implementation Parity](./specs/SPEC-004.md) (`accepted`)
- **7. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: Executable Conformance Vector Suite for SPEC-001 (Pool/Lease FSM, Schema v4 Migration, Dual Transport & Eviction Hooks)](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: Executable Conformance Vector Suite for SPEC-002 (IdentityVerifier JWS Stub & Scoped Pool RBAC: admin, consumer, watcher)](./specs/CONF-002.md) (`accepted`)
  - [`CONF-003` — CONF-003: Executable Conformance Vector Suite for SPEC-003 (External SSO Boundary, Capability Catalog, CLI Auth UX & Aqua LaunchAgent)](./specs/CONF-003.md) (`accepted`)
  - [`CONF-004` — CONF-004: Executable Conformance & Formal Proof Gate for SPEC-004 (Lean 4 Theorems, Axiom Audit & Rust-vs-Go Oracle Interop)](./specs/CONF-004.md) (`accepted`)
- **8. Additional Published Knowledge**
  - [`FSPEC-001` — FSPEC-001: Pure Zero-I/O Lease State Machine, Fencing, Policy & Scoped RBAC Formal Core](./specs/FSPEC-001.md) (`accepted`)
  - [`PROOF-001` — PROOF-001: Lean 4 Formal Proof Suite for FSPEC-001 (38 Gated Theorems, SpecModel+Refinement, 0 Sorry, Strict Shell Seam)](./specs/PROOF-001.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: Haligward Lease Foundational Invariants — Cross-Machine Resource Leasing, Active Expiry Reclamation & Fail-Closed RBAC

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r4` (`rev_owsmzcpero5fmw5rlvnazmjst4`)
- **Supports:** `FSPEC-001`, `SPEC-001`, `SPEC-002`, `SPEC-003`, `SPEC-004`

## 1. Purpose, Scope & System Mandate

Haligward Lease (`haligward-lease`) is a durable, cross-machine, agent-first resource and slot leasing service. It arbitrates contended exclusive hardware locks (for example, attached USB test devices) and shared compute/test/VM runner slots (for example, secondary build-host Go, JVM, or Swift test suites) across local and remote operators, automated agents, and developer workstations.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 Out-of-Scope Sibling Subsystems
Haligward Lease defines strict abstract boundary interfaces for external or sibling subsystems and MUST NOT hard-couple its core leasing invariants to any concrete external implementation:
- **Supervised Session Host** (out of scope; non-normative example: Haligward Sanctuary): receives sanitized eviction/expiry notices via an abstract `SessionNotifier` interface or configured executable invocation without shell interpretation.
- **External Identity, SSO & RBAC Administration Provider** (out of scope; non-normative example: SealLink SSO with `pkg/rbacadmin`): verifies cryptographic login proofs, resolves registry identities, and administers SSO sessions/presets behind abstract `IdentityResolver`, `SessionAuthenticator`, and `RoleCatalog` boundaries.
- **Process Containment / Command Execution Adapter** (out of scope): full-tree process stop proof and cleanup for `command`-mode pools remain disabled (`adapter_required`) until an independently verified containment mechanism is accepted.
- **Platform Service Supervisor & Secret Vault** (out of scope; non-normative examples: macOS `launchd`, hardware-backed signers): external lifecycle and signing facilities invoked only via closed interface contracts.

## 2. Inviolable Foundational Axioms (`HL-AX-001..007`)

- **`HL-AX-001` [decided] (Single Durable Source of Truth):** All pool registrations, dynamic pool policies, resource states, fencing tokens, lease lifetimes, FIFO/priority queues, eviction delivery logs, RBAC role grants, and audit trails MUST persist transactionally in SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) inside `BEGIN IMMEDIATE` write transactions before any success response or terminal event is emitted.
- **`HL-AX-002` [decided] (Monotonic Safety & Fencing Monotonicity):** Lease hard-end deadlines and queue wait deadlines MUST be enforced by continuous OS monotonic clocks bound to the active boot-session UUID; every grant MUST strictly increment a resource's 64-bit signed fencing token (`+1`, saturating to `disabled` at `MAX_INT64`) so stale leaseholders can never clobber subsequent holders.
- **`HL-AX-003` [decided] (Dual Local & Cross-Machine Reachability):** The service MUST support both a local same-UID permission-checked Unix domain socket and an optional cross-machine HTTP/JSON listener (`--listen` / `--url`, optional TLS/mTLS) routing through one validated operation dispatcher and deterministic refusal contract.
- **`HL-AX-004` [decided] (Active Expiry Reclamation & Eviction Notification):** Active leases MUST never silently linger past their monotonic hard end or administrative preemption. Upon TTL expiry or force-eviction, the committing transaction MUST atomically reclaim the resource, promote eligible waiters, and enqueue active notifications (webhook, session-host notice, or server-allowlisted callback) dispatched asynchronously outside the SQLite transaction.
- **`HL-AX-005` [decided] (Fail-Closed Identity Binding & Scoped RBAC):** Every HTTP operation (except explicit non-secret public discovery and authentication endpoints) and every RBAC-enforced Unix socket operation MUST verify an immutable caller identity behind an abstract verifier contract and evaluate authorization strictly default-deny across global (`*`) and pool-scoped (`tag:<tag>`, `prefix:<prefix>`) roles.
- **`HL-AX-006` [decided] (Privacy & Zero-Injection Surface):** Rejected payloads, bearer tokens, signing secrets, webhook secrets, command arguments, inherited environment variables, boot-session UUIDs, and raw monotonic counter values MUST NEVER be echoed in error responses, stdout/stderr logs, or SQLite audit rows; consumer-supplied notification fields MUST NEVER invoke a shell or execute arbitrary binaries.
- **`HL-AX-007` [decided] (Transactional Schema Evolution & Fail-Closed Compatibility):** Existing canonical schema v1, v2, and v3 SQLite databases MUST migrate transactionally to schema v4 without losing pools, resources, requests, queue sequences, monotonic deadlines, leases, fencing tokens, or legacy audit attribution. Unknown future schema versions (v5+) and corrupt databases MUST fail closed without mutating durable state.

---

## 3. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-001: Haligward Lease v4 Core Pool/Lease FSM, SQLite v4 Store, Dual HTTP/Unix Transport & Active Expiry Eviction Hooks

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r11` (`rev_pfwo7wg4hopqj4xbu6aezsptrm`)
- **Grounded On:** `AXIOM-001`, `FSPEC-001`
- **Supports:** `CONF-001`, `SPEC-003`, `SPEC-004`

## 1. Abstract, Scope & Non-Goals

This specification normatively defines the **Haligward Lease v4** core resource and slot leasing protocol, state machines, SQLite schema v4 persistence and transactional migration, monotonic deadline scheduling, dual local Unix-domain socket and cross-machine HTTP/JSON transport, dynamic per-pool policies, lease renewal, administrative force-eviction, active expiry/eviction notification hooks, and deterministic refusal contracts.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope
- Single-host durable SQLite v4 lease coordinator serving concurrent local Unix-socket and cross-machine HTTP/JSON (optional TLS/mTLS) clients.
- Pool registration (`manual` and `command` modes), dynamic per-pool policy overrides (`pool_policies`), fixed lease classes (`go-test`, `jvm-build`), FIFO/priority scheduling, monotonic hard ends, fencing tokens, lease renewal, and admin force-eviction.
- Active out-of-transaction expiry/eviction dispatch via HTTP webhooks, abstract session-host notices, and server-allowlisted executable callbacks.
- Deterministic JSON-Lines / HTTP wire envelopes, 17-field audit allowlist, CLI exit statuses, and legacy migration aliases.

### 1.2 Non-Goals & Out-of-Scope Sibling Subsystems
- **External Identity, SSO & RBAC Policy Verification** (`SPEC-002`, `SPEC-003`): Authentication and authorization run through abstract verifier/authorizer boundaries; external SSO registries and hardware signers (for example, SealLink SSO) are out of scope for this document.
- **Supervised Session Host** (out of scope; non-normative example: Haligward Sanctuary): Haligward Lease interacts only through the abstract `SessionNotifier` port `Notify(ctx, executionID, noticeID, ref, prompt) error` or an allowlisted/resolved CLI invocation `enqueue --execution <exec> --id <id> --ref <ref> --prompt <json>` with zero shell interpretation.
- **Process Containment / Command Execution Adapter** (out of scope, `HL-FSM-006 [open]`): Full-tree process stop proof and `lease run` execution for `command`-mode pools are out of scope; raw acquisition of any `command`-mode pool MUST fail closed with `adapter_required`.
- **Multi-Master Distributed Consensus / Network Filesystems**: State MUST reside on local POSIX storage owned by one non-root OS UID; multi-resource atomic bundles, recurring calendars, and automatic hardware power-cycling are excluded.

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Pool (`tag`)**: Named collection of homogeneous resources sharing an immutable `mode` (`manual` or `command`), optional fixed `class`, and optional dynamic `pool_policies` row.
- **Resource (`resource_id`)**: Globally unique unit inside one pool, tracking lifecycle `state` and a monotonically increasing 64-bit signed `fencing_token`.
- **Request (`request_id`)**: Idempotent acquisition attempt carrying canonical inputs (`tag`, `duration_ns`, `wait_mode`, `wait_timeout_ns`) and `requester_id`.
- **Lease (`lease_id`)**: 128-bit lowercase-hex grant binding one `request_id` to one `resource_id`, one `fencing_token`, and a boot-scoped monotonic hard end.
- **Due-Work Pass**: Mandatory in-transaction expiry and scheduling step executed before applying or replaying any state-changing operation.

### 2.2 Numbered Rule Inventory
Implementations MUST fail closed on any rule tagged `[open]`.

| Rule ID | Status | Normative Summary |
| --- | --- | --- |
| `HL-NET-001` | `decided` | `serve` MUST expose the local Unix socket and MAY concurrently expose `--listen <host:port>` with optional TLS 1.2+ / mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`). |
| `HL-NET-002` | `decided` | HTTP listener MUST expose public `GET /healthz`, `POST /v1/rpc`, and the closed `/v1/*` REST routes dispatching through the exact same validated core and RBAC gate. |
| `HL-NET-003` | `decided` | CLI MUST route over HTTP/JSON when `--url` or `HALIGWARD_LEASE_URL` (with compat fallbacks) is set and over the local Unix socket otherwise, with identical JSON schemas and exit codes. |
| `HL-NET-004` | `decided` | Disconnecting a waiting Unix or HTTP client MUST NOT cancel durable queued requests or release committed leases; CLI interruption MUST emit `client_interrupted` (exit `130`). |
| `HL-NET-005` | `decided` | Both Unix socket frames and HTTP JSON bodies MUST enforce valid UTF-8, `<= 65,536` bytes, unique JSON object keys, strict integer fields, and zero unknown fields. |
| `HL-CORE-001` | `decided` | New DBs MUST bootstrap atomically via `.leases.sqlite.init-<32hex>` at schema v4 (`PRAGMA user_version=4`, `settings.schema_version=4`); canonical v1/v2/v3 DBs MUST migrate transactionally; v5+ or corrupt DBs MUST fail closed. |
| `HL-CORE-002` | `decided` | State dir (`0700`) and DB/lock/WAL/SHM/socket files (`0600`) MUST be verified without following symlinks, owned by the non-root effective UID, with platform `sun_path` bounds checked before creation. |
| `HL-CORE-003` | `decided` | `pool.configure` MUST upsert validated overrides in `pool_policies` (`max_lease_ns > 0`, `max_total_lease_ns >= max_lease_ns`, `max_wait_ns > 0`, `priority >= 0`, `max_active >= 1` or null) and run the scheduler in the same transaction. |
| `HL-CORE-004` | `decided` | Scheduler MUST enforce per-pool `max_active`, fixed class limits (`jvm-build` outranks `go-test`; one active lease per class), and custom pool `priority` ordering in FIFO order without preempting active leases. |
| `HL-CORE-005` | `decided` | `lease.renew` MUST extend an active lease's monotonic hard end to `max(current_hard_end, monotonic_now + duration_ns)` bounded by effective `max_lease_ns` and `max_total_lease_ns`, writing a `lease.renew` audit row. |
| `HL-CORE-006` | `decided` | Deadlines MUST use continuous monotonic time (`mach_continuous_time()` on Darwin / `CLOCK_BOOTTIME` equivalent) bound to `boot_session_id`; comparisons MUST be inclusive (`monotonic_now >= deadline`); reboot MUST expire prior-boot live rows before granting. |
| `HL-CORE-007` | `decided` | `lease.evict` MUST require `admin` role, transition active lease/request to `evicted` (`lease_evicted`), reclaim the resource, promote waiters, audit caller+system rows, and enqueue deliveries atomically; evicting a terminal lease returns its immutable snapshot. |
| `HL-CORE-008` | `decided` | `lease.acquire` MUST enforce lifetime `request_id` idempotency on canonical inputs (`tag`, `duration_ns`, `wait_mode`, `wait_timeout_ns`, `requester_id`); mismatches refuse as `request_id_conflict`; policy refusals reserve a terminal `refused` key. |
| `HL-CORE-009` | `decided` | Every committed state transition and key-reserving refusal MUST write an allowlisted 17-field `audit` row distinguishing `actor_kind` (`caller`, `system`, `legacy`), `actor_component` (`scheduler`, `evictor`), and typed `cause`. |
| `HL-CORE-010` | `decided` | Fencing tokens MUST increment by 1 on every grant; reaching `MAX_INT64` (`9223372036854775807`) MUST transition the resource to `disabled` on lease end; `next_queue_sequence == MAX_INT64` MUST refuse new waiters with `queue_sequence_exhausted`. |
| `HL-FSM-001` | `decided` | Resource states MUST follow the closed `manual` (`available`, `leased`, `disabled`) and `command` (`available`, `leased`, `disabled`, `cleanup_pending`, `quarantined`) transition table. |
| `HL-FSM-002` | `decided` | Request states MUST follow the closed transition graph (`queued`, `leased`, `released`, `expired`, `evicted`, `cancelled`, `timed_out`, `refused`); terminal states are immutable forever. |
| `HL-FSM-003` | `decided` | Lease states MUST follow `active -> released | expired | evicted`, writing immutable `ended_at`, `ended_resource_state`, and `ended_fencing_token` in the terminal transaction. |
| `HL-FSM-004` | `decided` | `lease.cancel` and scheduler grant MUST serialize inside SQLite: whichever commits first wins; cancelling a granted lease MUST fail with `request_not_cancellable`. |
| `HL-FSM-005` | `decided` | `resource.recover` MUST require a `quarantined` command resource and explicit `confirm_stopped: true`, transitioning to `available` (or `disabled` at `MAX_INT64`). |
| `HL-FSM-006` | `open` | Command-mode full-tree process containment/stop-proof adapter is NOT yet accepted; raw `lease.acquire` on any `command`-mode pool MUST fail closed with `adapter_required`. |
| `HL-HOOK-001` | `decided` | `lease.acquire` MAY bind optional `notify_webhook`, `notify_sanctuary_holder`, `notify_sanctuary_supervisor`, and `notify_callback` rows in `lease_hooks`, auto-filling unset holder/supervisor targets from verified identity claims and pool defaults. |
| `HL-HOOK-002` | `decided` | Every transition of an active lease to `expired` or `evicted` MUST transactionally insert `pending` rows in `eviction_deliveries` for each resolved notification channel. |
| `HL-HOOK-003` | `decided` | Eviction deliveries MUST execute asynchronously post-commit with bounded worker concurrency (`8`), per-attempt timeout (default `5s`), and bounded retries (`2` attempts on HTTP 5xx/connect error) without delaying reclamation. |
| `HL-HOOK-004` | `decided` | Webhook targets MUST be `http://` or `https://` (`<= 512` bytes, no control chars) with optional HMAC-SHA256 signature; session-host IDs MUST match `^[a-z0-9][a-z0-9._-]{0,63}$`; callbacks MUST reference server-registered `--callback name=/abs/path` entries only (zero shell). |
| `HL-HOOK-005` | `decided` | `eviction.list` MUST return durable delivery rows with sanitized fixed `last_error_code` values (`http_status`, `connect_failed`, `timeout`, `exec_failed`, `unconfigured`) and zero secrets or raw HTTP bodies. |
| `HL-HOOK-006` | `decided` | `Server.Close` MUST cancel and join all in-flight eviction dispatch goroutines cleanly with zero leaks under `-race`. |
| `HL-COMPAT-001` | `decided` | CLI/server environment lookup MUST honor precedence `HALIGWARD_LEASE_*` > `ARCHON_LEASE_*` > `SWARMA_LEASE_*`. |
| `HL-COMPAT-002` | `decided` | Default state directory resolution (from effective UID account home, never `$HOME`) MUST prefer `~/.haligward-lease`, reusing existing `~/.archon-lease` then `~/.swarma-lease` if absent. |
| `HL-COMPAT-003` | `decided` | Webhook deliveries MUST emit `X-Haligward-Lease-Event` / `X-Haligward-Lease-Signature` and dual-emit identical legacy migration headers `X-Archon-Lease-Event` / `X-Archon-Lease-Signature`. |
| `HL-COMPAT-004` | `decided` | Default session-host CLI lookup MUST resolve `haligward-sanctuary` before legacy `archon-sanctuary`; `cmd/archon-lease` and `cmd/swarma-lease` entry points MUST invoke the identical CLI. |

## 3. State Machine, Verdict Semantics & Data Model

### 3.1 Resource State Machine (`resources.state`)

| Current State | Trigger / Operation | Guard | Next State | Refusal / Notes |
| --- | --- | --- | --- | --- |
| `(none)` | `resource.add` | Unique `resource_id`; if pool exists, `mode` and `class` match | `available` (or `leased` if scheduler immediately promotes an older waiter) | `duplicate_resource_id`, `pool_mode_mismatch` |
| `available` | Scheduler grant | `fencing_token < MAX_INT64` | `leased` (`fencing_token += 1`) | If `fencing_token == MAX_INT64`, scheduler disables resource instead of granting |
| `available` | `resource.disable` | Valid caller | `disabled` | Idempotent if already `disabled` |
| `disabled` | `resource.enable` | `fencing_token < MAX_INT64` | `available` (then scheduler runs in same tx) | `invalid_transition` if `fencing_token == MAX_INT64`; idempotent if already `available` |
| `leased` | `lease.release` / TTL expiry / `lease.evict` (manual pool) | `fencing_token < MAX_INT64` | `available` (then scheduler runs in same tx) | If `fencing_token == MAX_INT64`, next state is `disabled` |
| `leased` | Release / expiry / evict (command pool) | Adapter active (currently `[open]`) | `cleanup_pending` | Raw command acquire fails `adapter_required` |
| `quarantined` | `resource.recover` | `mode == command` AND `confirm_stopped == true` | `available` (or `disabled` at `MAX_INT64`), then scheduler runs | `invalid_transition` for non-quarantined or manual resources |
| `leased` / `cleanup_pending` / `quarantined` | `resource.disable` | Always refused | Unchanged | `invalid_transition` |

### 3.2 Request & Lease State Machines (`requests.state`, `leases.state`)

| Object | State | Allowed Next States | Terminal? | `outcome_code` / Terminal Invariant |
| --- | --- | --- | --- | --- |
| `request` | `queued` | `leased`, `timed_out`, `cancelled` | No | `outcome_code = NULL`; holds `queue_sequence`, `queued_at`, `wait_deadline_monotonic_ns` |
| `request` | `leased` | `released`, `expired`, `evicted` | No | `outcome_code = NULL`; 1:1 with `leases.state = 'active'` |
| `request` | `released` / `expired` / `evicted` | `(none)` | Yes | `lease_released` / `lease_expired` / `lease_evicted`; committed in same tx as lease |
| `request` | `timed_out` / `cancelled` | `(none)` | Yes | `request_timed_out` / `request_cancelled`; `lease = null`, `resource = null` |
| `request` | `refused` | `(none)` | Yes | Non-null policy refusal code; key reserved forever |
| `lease` | `active` | `released`, `expired`, `evicted` | No | `ended_at`, `ended_resource_state`, `ended_fencing_token` ALL NULL; unique active lease per `resource_id` |
| `lease` | `released` / `expired` / `evicted` | `(none)` | Yes | `ended_at`, `ended_resource_state`, `ended_fencing_token` ALL NOT NULL and immutable |

### 3.3 Eviction Delivery State Machine (`eviction_deliveries.status`)
- `pending` (inserted in the lease-ending transaction with `attempts = 0`, `last_error_code = NULL`) -> `delivered` (HTTP 2xx, `SessionNotifier` nil error, or exit 0 callback) OR `failed` (with sanitized `last_error_code` in `{http_status, connect_failed, timeout, exec_failed, unconfigured}` and `attempts` in `{1, 2}`).

### 3.4 Scheduling, Priority, Policy & Monotonic Verdict Semantics
1. **Clock Sampling**: Every state-changing `BEGIN IMMEDIATE` transaction samples `CLOCK_REALTIME` (for UTC display/audit `YYYY-MM-DDTHH:MM:SS.NNNNNNNNNZ`), continuous OS monotonic time (signed int64 nanoseconds), and current OS `boot_session_id` (36-char lowercase hyphenated UUID). Failure rolls back and returns `clock_unavailable`.
2. **Due-Work Pass (Fixed Order)**:
   - Expire active leases where `monotonic_now >= hard_end_monotonic_ns` (inclusive) -> `lease.state='expired'`, `request.state='expired'`, `outcome_code='lease_expired'`, transition resource (`available` or `disabled` at `MAX_INT64`, `cleanup_pending` for command), enqueue eviction deliveries (`trigger='expiry'`).
   - Expire queued requests where `monotonic_now >= wait_deadline_monotonic_ns` (inclusive) -> `request.state='timed_out'`, `outcome_code='request_timed_out'`.
   - Disable any `available` resource whose `fencing_token == MAX_INT64`.
   - Promote eligible queued requests while respecting contention constraints:
     - **Fixed Lease Classes**: `mac.go-test-manual -> go-test` (`priority=1`, `max_active=1`, default `max_lease=20m`); `mac.jvm-build -> jvm-build` (`priority=2`, `max_active=1`, default `max_lease=30m`). A queued `jvm-build` request blocks `go-test` promotions (no preemption of running leases). Within each class, promote by ascending `class_queue_sequence`.
     - **Unclassified Pools & Pool Policies**: Resolve effective policy by overlaying `pool_policies` onto class/global defaults (`max_lease=20m`, `max_total_lease=4*max_lease`, `max_wait=4h`, `priority=0`, `max_active=NULL`). Enforce active lease count `< max_active` when set. Order eligible pools by descending `priority`, then ascending `queue_sequence` FIFO, selecting the lowest lexical `resource_id` (`COLLATE BINARY`) with `state='available'`.
3. **Renewal Verdict (`lease.renew`)**: After due-work pass, if lease is still `active`, require `0 < duration_ns <= effective.max_lease_ns` and no int64 overflow; compute `new_hard_end = max(current_hard_end_monotonic_ns, monotonic_now + duration_ns)`; require `new_hard_end - granted_monotonic_ns <= effective.max_total_lease_ns` (else `duration_exceeds_max`); update `duration_ns`, `hard_end_at`, `hard_end_monotonic_ns` and write caller audit row.
4. **Boot-Change Startup Recovery**: When `settings.boot_session_id != current_boot_session_id`, startup MUST execute one atomic transaction expiring all live queued requests (`request_timed_out`, `cause='boot_change'`) and all active leases (`lease_expired`, `cause='boot_change'`), applying resource transitions, and updating `settings.boot_session_id` before opening any listener.

### 3.5 SQLite Schema v4 Data Model
SQLite MUST run with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, `PRAGMA user_version=4`. Fresh bootstrap initializes in `DELETE` journal mode in `.leases.sqlite.init-<32hex>`, seeds `settings`, `lease_classes` (`go-test`, `jvm-build`), and default command pools `mac.go-test` (`go-test-01`) and `mac.swift-test` (`swift-test-01`), fsyncs, atomically renames to `leases.sqlite`, and switches to WAL.

| Table | Primary Key & Key Constraints |
| --- | --- |
| `settings` | `singleton_id=1`, `schema_version=4`, `owner_uid`, `max_lease_ns=1200000000000`, `max_wait_ns=14400000000000`, `boot_session_id` (36 chars), `created_at` |
| `lease_classes` | `class` PK (`go-test`, `jvm-build`), `priority>=0`, `max_active>=1`, `max_lease_ns>0`, `next_queue_sequence>=1`, `created_at` |
| `pools` | `tag` PK, nullable `class` FK, immutable `mode IN ('manual','command')`, `next_queue_sequence>=1`, `created_at` |
| `resources` | `id` PK, `tag` FK, `state IN ('available','leased','disabled','cleanup_pending','quarantined')`, `fencing_token>=0`, `created_at`, `updated_at` |
| `requests` | `request_id` PK, `requester_id` (1..128 bytes or legacy NULL with `legacy_unattributed=1`), `tag`, `class`, `duration_ns>0`, `wait_mode`, `wait_timeout_ns`, `queue_sequence`, `class_queue_sequence`, queue UTC/monotonic/boot columns (all-null or all-non-null), `state IN ('queued','leased','released','expired','evicted','cancelled','timed_out','refused')`, `outcome_code`; unique indexes `(tag, queue_sequence)` and partial `(class, class_queue_sequence)` |
| `leases` | `id` PK (32 hex), `request_id` UNIQUE FK, `holder_id` (or legacy), `resource_id` FK, `state IN ('active','released','expired','evicted')`, `duration_ns>0`, `granted_at`, `hard_end_at`, `boot_session_id`, `granted_monotonic_ns>=0`, `hard_end_monotonic_ns>0`, `fencing_token>=1`, terminal snapshot columns (`ended_at`, `ended_resource_state`, `ended_fencing_token`); unique partial index `(resource_id) WHERE state='active'` |
| `audit` | `sequence` AUTOINCREMENT PK, `at`, `operation`, `actor_kind IN ('caller','system','legacy')`, `actor_component IN (NULL,'scheduler','evictor')`, `cause IN (NULL,'grant','promotion','expiry','timeout','exhaustion','boot_change','eviction')`, `cause_ref_kind IN (NULL,'request','lease','resource','pool','rbac')`, `cause_ref_id`, `origin IN (NULL,'pre_v3')`, `request_id`, `requester_id`, `holder_id`, `legacy_unattributed`, `target_id`, `result_code`, `from_state`, `to_state` (17 allowlisted fields) |
| `pool_policies` | `tag` PK FK, `max_lease_ns>0`, `max_total_lease_ns>=max_lease_ns`, `max_wait_ns>0`, `priority>=0`, `max_active` (NULL or `>=1`), `default_webhook_url`, `default_sanctuary_supervisor`, `default_callback_name`, `updated_by`, `updated_at` |
| `lease_hooks` | `request_id` PK FK, `webhook_url`, `sanctuary_holder`, `sanctuary_supervisor`, `callback_name`, `created_at` |
| `eviction_deliveries` | `id` AUTOINCREMENT PK, `lease_id` FK, `request_id` FK, `trigger IN ('expiry','eviction')`, `channel IN ('webhook','sanctuary_holder','sanctuary_supervisor','callback')`, `target`, `status IN ('pending','delivered','failed')`, `attempts>=0`, `last_error_code`, `created_at`, `updated_at`; index `(lease_id)` |
| `rbac_grants` | Composite PK `(subject, role, scope)`, `role IN ('admin','consumer','watcher')`, `granted_by`, `created_at` (governed by `SPEC-002`) |

## 4. Closed Wire, CLI & Config Contract and Deterministic Refusal Codes

### 4.1 Identifier & Value Grammars
- **`tag` & `resource_id`**: 1..128 ASCII bytes matching `^[a-z0-9]+([._-][a-z0-9]+)*$` (case-sensitive, byte-exact).
- **`request_id`**: 1..128 ASCII bytes matching `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$` (CLI auto-generates 128-bit lowercase hex when omitted on `lease request`).
- **`lease_id`**: exactly 32 lowercase hex characters (`^[0-9a-f]{32}$`).
- **`requester_id` & `reason`**: 1..128 bytes valid printable UTF-8 (`unicode.IsPrint`).
- **CLI Duration (`--duration`, `--wait-timeout`, `--max-lease`, `--max-total-lease`, `--max-wait`)**: positive base-10 integer + suffix in `{ns, us, ms, s, m, h}`, no signs/decimals/whitespace, no signed 64-bit nanosecond overflow.
- **UTC Timestamps**: fixed `YYYY-MM-DDTHH:MM:SS.NNNNNNNNNZ` (never exposes monotonic counters or `boot_session_id`).
- **Webhook URL**: `<= 512` bytes, zero control/NUL/CR/LF bytes, valid `http://` or `https://` URI with non-empty host.
- **Session-Host Execution ID & Callback Name**: `<= 64` bytes matching `^[a-z0-9][a-z0-9._-]{0,63}$`.

### 4.2 Unix Socket & HTTP/JSON Wire Envelopes
- **Unix Socket (`service.sock`)**: UTF-8 JSON Lines (LF or CRLF), max `65,536` bytes excluding line ending, unique JSON keys, strict integer fields. Socket path (including NUL terminator) MUST fit `sun_path` (`<= 104` bytes Darwin, `<= 108` bytes Linux) checked before state dir creation (`socket_path_too_long`). Stale socket unlinking requires holding `service.lock`, verifying same-owner `0600` socket, receiving `ECONNREFUSED` on connect, AND confirming identical device/inode on a second `lstat`; on subsequent DB open/recovery failure, the original socket inode MUST be restored.
- **Request Envelope**: `{"version":1,"type":"request","op":"<op>","request_id":"<key-ops-only>","auth_token":"<optional-unix>","data":{...}}` (no unknown keys).
- **Response Envelope**: `{"version":1,"type":"response","op":"<op|protocol|cli>","request_id":"<omitted-unless-valid-key-op>","state":"<state|error>","data":{...},"code":"<omitted-on-success>"}` (zero free-text `message` field).
- **Terminal Event Envelope (Unix Socket Blocking Ops)**: `{"version":1,"type":"event","name":"lease.granted|request.timed_out|request.cancelled","request_id":"<id>","sequence":<audit_seq>,"data":{"request":...,"lease":...,"resource":...}}`. Over HTTP, blocking `POST /v1/rpc` and REST acquire/wait hold the connection and emit the terminal `Response` JSON (`granted`, or error with `request_timed_out`/`request_cancelled`/`lease_*`).

### 4.3 Complete Operation & HTTP REST Surface (19 Operations)

| Operation (`op`) | HTTP REST Route | Required `data` Fields (Plus Top-Level `request_id` Where Noted) | Success `state` & `data` |
| --- | --- | --- | --- |
| `lease.acquire` | `POST /v1/leases/acquire` | Top `request_id`; `requester_id` (optional when authed), `tag`, `duration_ns`, `wait_mode` (`wait`\|`no_wait`), `wait_timeout_ns` (iff `wait`), optional `notify_webhook`, `notify_sanctuary_holder`, `notify_sanctuary_supervisor`, `notify_callback` | `granted` \| `queued`; `{request, lease, resource}` |
| `lease.wait` | `POST /v1/requests/{id}/wait` | Top `request_id`; `{}` | `granted` \| `queued`; `{request, lease, resource}` |
| `lease.cancel` | `POST /v1/requests/{id}/cancel` | Top `request_id`; `{}` | `cancelled`; `{request, lease, resource}` |
| `lease.renew` | `POST /v1/leases/{id}/renew` | `lease_id`, `duration_ns`, optional `requester_id` | `renewed`; `{request, lease, resource}` |
| `lease.release` | `POST /v1/leases/{id}/release` | `lease_id` | `released` \| `expired` \| `evicted`; `{request, lease, resource}` |
| `lease.evict` | `POST /v1/leases/{id}/evict` | `lease_id`, `requester_id`, optional `reason` | `evicted` \| `released` \| `expired`; `{request, lease, resource}` |
| `lease.status` | `GET /v1/leases/{id}` or `/v1/requests/{id}` | Exactly one of `lease_id` or `request_id` | Current request/lease state; `{request, lease, resource}` |
| `resource.add` | `POST /v1/resources` | `requester_id`, `tag`, `resource_id`, `mode`, optional `class` (`go-test`\|`jvm-build`, manual only) | `added`; `{pool, resource}` |
| `resource.disable` | `POST /v1/resources/{id}/disable` | `requester_id`, `resource_id` | `disabled`; `{resource}` |
| `resource.enable` | `POST /v1/resources/{id}/enable` | `requester_id`, `resource_id` | `enabled`; `{resource}` |
| `resource.recover` | `POST /v1/resources/{id}/recover` | `requester_id`, `resource_id`, `confirm_stopped: true` | `recovered`; `{resource}` |
| `pool.configure` | `POST /v1/pools/{tag}/policy` | `requester_id`, `tag`, optional `max_lease_ns`, `max_total_lease_ns`, `max_wait_ns`, `priority`, `max_active`, `default_webhook_url`, `default_sanctuary_supervisor`, `default_callback_name` | `configured`; `{policy}` |
| `service.status` | `GET /v1/status` | `{}` | `ok`; `{schema_version, owner_uid, max_lease_duration_ns, max_wait_timeout_ns, pools, counts}` |
| `queue.status` | `GET /v1/queues?tag=...\|class=...` | Exactly one of `tag` or `class` | `ok`; tag summary or class snapshot (pure read, zero writes/scheduling) |
| `audit.list` | `GET /v1/audit?limit=...&before_sequence=...` | `limit` (1..100), optional positive `before_sequence` | `ok`; `{entries}` (17 allowlisted fields, ascending sequence) |
| `eviction.list` | `GET /v1/evictions?lease_id=...&limit=...` | `limit` (1..100), optional `lease_id` | `ok`; `{deliveries}` (descending id) |
| `rbac.grant` / `rbac.revoke` / `rbac.list` | `POST` / `DELETE` / `GET /v1/rbac/grants` | Governed by `SPEC-002` | `granted` / `revoked` / `ok` |

### 4.4 Eviction Notice Payload & Hook Delivery Contract
- **JSON Payload**: `{"event":"lease.expired|lease.evicted","trigger":"expiry|eviction","lease_id":"...","request_id":"...","tag":"...","resource_id":"...","holder_id":"...|null","fencing_token":N,"evicted_by":"...(omit on expiry)","ended_at":"...","ended_resource_state":"..."}`.
- **Webhook**: `HTTP POST`, `Content-Type: application/json`, `X-Haligward-Lease-Event` (and compat `X-Archon-Lease-Event`), optional HMAC-SHA256 hex `sha256=<hex>` in `X-Haligward-Lease-Signature` (and compat `X-Archon-Lease-Signature`). Retries once (max 2 attempts) on 5xx or non-timeout connect error; reads at most 4096 bytes of response body and discards.
- **Session-Host (`sanctuary_holder`, `sanctuary_supervisor`)**: Calls injected `SessionNotifier.Notify` or runs resolved binary directly (`exec.CommandContext`, zero shell) with `enqueue --execution <target> --id <lease_id>-<channel> --ref <lease_id> --prompt <payload>`.
- **Callback (`callback`)**: Looks up registered `--callback name=/abs/path/bin` and invokes `argv[0] argv[1:]` directly (zero shell) with `<payload>` on `stdin`.

### 4.5 Deterministic Refusal Codes, HTTP Status, CLI Exit & Precedence

| Refusal Code(s) | HTTP Status | CLI Exit | `request_id` Echo | `data` Shape | Durable Side Effect |
| --- | ---: | ---: | --- | --- | --- |
| `invalid_json`, `unsupported_version`, `unknown_operation`, `invalid_request`, `invalid_tag`, `invalid_resource_id`, `invalid_lease_id`, `invalid_request_id`, `invalid_requester_id`, `invalid_duration`, `invalid_wait_mode`, `invalid_wait_timeout`, `invalid_pool_mode` | `400` | `2` | Valid key-op ID only; never echoes invalid IDs | `{}` | None (no key reserved, no audit row). |
| `frame_too_large` | `413` | `2` | Absent | `{}` | None; Unix connection closed. |
| `unauthenticated` / `forbidden` | `401` / `403` | `6` | Valid key-op ID only | `{}` | None (see `SPEC-002` / `SPEC-003`). |
| `unknown_tag` | `404` | `3` | Included (acquire) / absent (`pool.configure`) | `request-result` (acquire) / `{}` (`pool.configure`) | Acquire records terminal `refused` request + audit row. |
| `unknown_resource`, `unknown_lease`, `unknown_request` | `404` | `3` | Included for valid `unknown_request` only | `{}` | None. |
| `request_timed_out`, `request_cancelled`, `lease_released`, `lease_expired`, `lease_evicted` | `409` | `4` | Included | `request-result` (terminal snapshot) | Persisted terminal replay (`lease.status` and idempotent `lease.release` succeed exit `0`). |
| `duration_exceeds_max`, `wait_exceeds_max`, `adapter_required`, `pool_disabled`, `queue_sequence_exhausted` | `409` | `5` | Included (acquire) | `request-result` | Acquire reserves terminal `refused` request + audit row. |
| `request_id_conflict`, `request_not_cancellable` | `409` | `5` | Included | Existing `request-result` only | None (conflicting input discarded). |
| `duplicate_resource_id`, `pool_mode_mismatch`, `invalid_transition` | `409` | `5` | Absent | `{}` | None. |
| `no_wait_busy` | `409` | `75` | Included | `request-result` | Reserves terminal `refused` request + audit row. |
| `daemon_unavailable`, `clock_unavailable`, `result_unknown`, `storage_unavailable`, `state_corrupt`, `state_incompatible`, `permissions_invalid`, `unsafe_state_path`, `socket_path_too_long`, `instance_running`, `socket_stale_uncertain` | `503` | `69` | Valid ID if known | `{}` | Preserves durable DB/WAL; rollback confirmed for `storage_unavailable`, uncertain for `result_unknown`. |
| `client_interrupted` (CLI only) | n/a | `130` | Valid/generated key | `{"attempt_state":"not_sent"|"unknown"}` | Zero implicit cancel/release/retry. |

**Transport-Specific Refusal Precedence**:
- **HTTP RPC/REST (`POST /v1/rpc`, `/v1/*`)**: (1) TLS 1.3 + HTTP/2 connection/header/body-size limits (`413`) -> (2) `Authorization: Bearer` authentication (`401`/`403`) BEFORE reading/parsing protected POST bodies -> (3) Strict JSON UTF-8/depth/unique-keys + envelope version/op/field grammar (`400`) -> (4) RBAC authorization (`403`) -> (5) Clock sample + due-work pass (`503`) -> (6) Existing `request_id` idempotency check (`request_id_conflict`) -> (7) Core `lease.acquire` policy order.
- **Unix Socket (`service.sock`)**: (1) OS peer UID/path/permission checks -> (2) Line frame UTF-8/size (`frame_too_large`)/strict JSON unique-keys (`invalid_json`) -> (3) Optional `auth_token` or `--rbac-enforce` authentication (`unauthenticated`/`forbidden`) -> (4) Envelope version/op/field grammar -> (5) RBAC authorization (`forbidden`) -> (6) Clock sample + due-work pass -> (7) Existing `request_id` idempotency check -> (8) Core `lease.acquire` policy order.
- **HTTP SSO/Auth Routes (`/auth/*`, `/v1/sso/*`)**: Governed by `SPEC-003` (protected routes authenticate Bearer session before reading POST bodies; public challenge/verify endpoints enforce strict JSON size/depth bounds before SDK dispatch).
- **Core `lease.acquire` Policy Order (Identical Across Transports, Proven in `FSPEC-001`)**: `duration_exceeds_max` > `wait_exceeds_max` > `unknown_tag` > `adapter_required` > `pool_disabled` > `GrantNow` | `no_wait_busy` | `queue_sequence_exhausted` | `Enqueue`.

### 4.6 Legacy Migration Compatibility Aliases (`HL-COMPAT-001..004`)
- **Env Precedence**: `HALIGWARD_LEASE_URL` > `ARCHON_LEASE_URL` > `SWARMA_LEASE_URL`; `HALIGWARD_LEASE_TOKEN` > `ARCHON_LEASE_TOKEN` > `SWARMA_LEASE_TOKEN`; `HALIGWARD_LEASE_BOOTSTRAP_ADMIN` > `ARCHON_LEASE_BOOTSTRAP_ADMIN` > `SWARMA_LEASE_BOOTSTRAP_ADMIN`.
- **State Directory**: `~/.haligward-lease` > existing `~/.archon-lease` > existing `~/.swarma-lease` (account home resolved from OS passwd entry for effective UID, never `$HOME`).
- **Dual Webhook Headers**: Primary `X-Haligward-Lease-Event` & `X-Haligward-Lease-Signature`, duplicated in legacy `X-Archon-Lease-Event` & `X-Archon-Lease-Signature`.
- **CLI & Session-Host Fallbacks**: Entry points `cmd/haligward-lease`, `cmd/archon-lease`, `cmd/swarma-lease`; default session-host binary resolution `haligward-sanctuary` before `archon-sanctuary`.

## 5. Honest Threat Model & Security Invariants

- **Local Unix Socket Trust Boundary**: One non-root OS user owns the service, DB, lock, and socket (`0700` dir, `0600` files, verified peer UID). Without `--rbac-enforce` and without `auth_token`, all processes running as that same OS UID share owner authority; per-agent isolation requires `--rbac-enforce` or HTTP transport with verified credentials (`SPEC-002`/`SPEC-003`).
- **Filesystem & Symlink Hardening**: Every path component from `/` to the state directory and custom socket parent is checked via `lstat` with zero symlink traversal, zero automatic `chmod`, and atomic DB bootstrap.
- **Zero Command/Shell Injection**: Webhooks validate scheme/host/control chars; session-host and callback invocations pass explicit argv vectors via `exec.CommandContext` with zero shell interpretation; callbacks must be pre-registered by the server administrator with absolute paths.
- **Privacy & Non-Reflection**: Service logs emit only `{timestamp, level, event|code}`. Error responses never interpolate raw JSON, invalid inputs, tokens, secrets, paths, `boot_session_id`, or monotonic clock counters.
- **Fail-Closed Containment**: `command`-mode pools stay closed (`adapter_required`) until an independently reviewed process containment proof is accepted.

## 6. Conformance Matrix & Verification Gates

| Gate | Artifact / Tool | Verification Command | Required Verdict |
| --- | --- | --- | --- |
| Conformance Vector Suite | `CONF-001` (`C1-01..C1-08`) | `CGO_ENABLED=1 go test -race -count=1 ./...` via `TOOL-001` | 100% PASS, 0 data races, 0 goroutine leaks |
| Static & Format Checks | `TOOL-001` | `test -z "$(gofmt -l cmd internal)" && go vet ./...` | EXIT `0` |
| Epistemic Graph Integrity | Board Validation | `axiloom validate --strict` | `0 error(s), 0 warning(s)` |

---

### SPEC-002: Pluggable Identity Verifier Contract, Opt-In Local JWS Auth Stub & Scoped Pool RBAC (admin, consumer, watcher)

- **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r9` (`rev_6jynwalngmoqa3jcqegx5z6ikq`)
- **Grounded On:** `AXIOM-001`, `FSPEC-001`
- **Supports:** `CONF-002`, `SPEC-003`, `SPEC-004`

## 1. Abstract, Scope & Non-Goals

This specification normatively defines the **pluggable caller identity verifier abstraction** (`IdentityVerifier`), the **opt-in local compact JWS identity stub** (`internal/authstub`, `typ: "lease-auth-stub+jwt"`), and the **three-role scoped pool RBAC policy engine** (`admin`, `consumer`, `watcher`) enforced by Haligward Lease across HTTP/JSON and Unix-domain socket transports.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope
- The abstract `IdentityVerifier` boundary (`Verify(ctx, rawToken) (Identity, error)`) and normalized `Identity` claim schema.
- The opt-in local JWS stub (`EdDSA` Ed25519 with `kid` key rotation and `HS256` HMAC-SHA256) used in `--auth-provider stub` and `--auth-provider dual` modes and isolated unit/conformance tests.
- The SQLite `rbac_grants` store, global (`*`) and pool-scoped (`tag:<tag>`, `prefix:<prefix>`) authorization evaluator, `role:<profile>` subject matching, consumer ownership isolation, anti-enumeration on unknown targets, self-lockout protection, and `token` / `rbac` CLI + HTTP surfaces.

### 1.2 Non-Goals & Out-of-Scope Sibling Subsystems
- **External Identity Registry, Interactive SSO & Role-Preset Administration** (out of scope here; governed by `SPEC-003`; non-normative example: SealLink SSO with `pkg/rbacadmin`): Production deployments with an external SSO provider plug in above/beside `IdentityVerifier` and project their verified principals onto the RBAC engine defined here without modifying core SQLite lease storage.
- **External Key Custody / Hardware Signers** (out of scope; non-normative example: VaultWard or OS Keychain): The local stub reads PEM/secret files solely when explicitly configured by operator flags; it never manages hardware keys or remote KMS vaults.
- **Supervised Session Host Routing** (out of scope; non-normative example: Haligward Sanctuary): Optional `execution` and `supervisor` claims are opaque validated routing identifiers passed to `SPEC-001`'s abstract `SessionNotifier`.

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Verified Identity (`Identity`)**: Normalized authentication result carrying `iss`, `sub`, `kind`, optional `role_profile`, `execution`, `supervisor`, `host`, `jti`, and epoch bounds `iat`, `exp`.
- **RBAC Role (`Role`)**: Totally ordered authority tier `admin (3) > consumer (2) > watcher (1)`.
- **Grant (`Grant`)**: Durable binding `(subject, role, scope, granted_by, created_at)` persisted in SQLite `rbac_grants`.
- **Scope (`scope`)**: Target selector in `{"*", "tag:<tag>", "prefix:<prefix>"}`.

### 2.2 Numbered Rule Inventory

| Rule ID | Status | Normative Summary |
| --- | --- | --- |
| `HL-ID-001` | `decided` | Verified `Identity` claims MUST validate strict ASCII/length grammars (`sub` 1..128 bytes matching `^[a-z0-9][a-z0-9._:/-]{0,127}$` with zero `..` path segments; `kind` in `{agent, human, service}`; optional short IDs `<= 64` bytes; `iat > 0`, `exp > iat`, `±30s` clock skew). |
| `HL-ID-002` | `decided` | Opt-in local stub tokens MUST use RFC 7515/7519 compact JWS with mandatory header `typ="lease-auth-stub+jwt"`, default issuer `haligward-lease-auth-stub`, supporting ONLY `EdDSA` (Ed25519 + optional `kid`) and `HS256` (constant-time `hmac.Equal`); `alg="none"`, unknown algs, wrong `typ`, non-canonical base64url, unknown `kid`, or unallowlisted `iss` MUST fail closed as `unauthenticated`. |
| `HL-ID-003` | `decided` | Server authentication MUST depend strictly on the abstract `IdentityVerifier` interface; `MultiKeyJWSVerifier` MUST defensively copy key maps/secrets at construction and reject empty/invalid verifier configurations (`invalid_key`). |
| `HL-ID-004` | `decided` | CLI MUST expose `token keygen`, `token issue`, and `token verify` operating strictly out-of-band without persisting keys or tokens in SQLite, audit logs, or error output. |
| `HL-ID-005` | `decided` | HTTP requests (except public discovery/auth routes) MUST require `Authorization: Bearer <token>` (`401 unauthenticated` on failure). Unix socket MUST preserve local same-UID compat when `--rbac-enforce` is false and `auth_token` is omitted, MUST enforce when `--rbac-enforce` is true OR whenever `auth_token` is supplied, and MUST bind `requester_id` to verified `sub` (refusing mismatched caller-supplied `requester_id` as `403 forbidden`). |
| `HL-RBAC-001` | `decided` | Policy engine MUST enforce exactly three ordered roles (`admin > consumer > watcher`) over all 19 lease/resource/pool/rbac operations. |
| `HL-RBAC-002` | `decided` | Grants MUST match exact `sub` or `role:<role_profile>` across global `*`, exact `tag:<tag>`, and separator-bounded `prefix:<prefix>`; effective role is the highest matching grant rank. |
| `HL-RBAC-003` | `decided` | `consumer` callers MUST only `lease.renew`, `lease.cancel`, or `lease.release` objects whose persisted `requester_id`/`holder_id` equals verified `sub`; cross-holder mutations MUST fail closed with `forbidden` unless the caller holds `admin` for the target tag. |
| `HL-RBAC-004` | `decided` | `--bootstrap-admin` (and `HALIGWARD_LEASE_BOOTSTRAP_ADMIN` with compat fallbacks) MUST idempotently seed global `admin` grants; `rbac.grant`/`rbac.revoke`/`rbac.list` MUST require global `admin` (`*`); revoking the final global `admin` grant MUST fail closed with `invalid_transition` (self-lockout guard). |
| `HL-RBAC-005` | `decided` | Auth errors MUST return `unauthenticated` (HTTP `401`, CLI exit `6`) and `forbidden` (HTTP `403`, CLI exit `6`) with empty `data: {}`, zero application-state mutations, and zero token/secret reflection. |
| `HL-RBAC-006` | `decided` | Evaluation MUST be strictly default-deny; malformed grants are ignored; operations targeting non-existent objects MUST NOT leak object existence to callers lacking authority for the action's role tier. |

## 3. State Machine, Verdict Semantics & Data Model

### 3.1 `Identity` & `Grant` Data Model

```go
type IdentityVerifier interface {
    Verify(ctx context.Context, rawToken string) (Identity, error)
}
```

- **Claim Grammars**:
  - `iss`: 1..128 bytes printable ASCII without whitespace (`0x21..0x7e`); default allowlist `["haligward-lease-auth-stub"]` unless `--issuer` is explicitly configured.
  - `sub`: 1..128 bytes matching `^[a-z0-9][a-z0-9._:/-]{0,127}$` AND no `/`-delimited segment equal to `..`.
  - `kind`: `"agent" | "human" | "service"`.
  - `role_profile`, `execution`, `host`: optional, `<= 64` bytes matching `^[a-z0-9][a-z0-9._-]{0,63}$`.
  - `supervisor`: optional, must satisfy `ValidateSubject`.
  - `jti`: optional, `<= 128` bytes matching `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`.
  - `iat`, `exp`: integer Unix seconds with `iat > 0`, `exp > iat`, `exp >= now - 30`, and `iat <= now + 30` (using overflow-safe subtraction against `now`).
- **SQLite Table (`rbac_grants`)**:
  - `(subject TEXT NOT NULL COLLATE BINARY, role TEXT NOT NULL CHECK(role IN ('admin','consumer','watcher')), scope TEXT NOT NULL COLLATE BINARY, granted_by TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(subject, role, scope))`.

### 3.2 Scope & Subject Matching Semantics
- **Subject Pattern (`grant.subject`)**: Either a valid exact `sub` OR `role:<role_profile>` (non-empty valid `role_profile`).
- **Scope Pattern (`grant.scope`)**:
  - `*`: matches global (`targetTag == ""`) AND any valid canonical `targetTag`.
  - `tag:<tag>`: matches iff `targetTag == <tag>` (never matches global `""`).
  - `prefix:<p>` (`^[a-z0-9][a-z0-9._-]{0,127}$`):
    - If `<p>` ends with a separator (`.`, `-`, or `_`): matches iff `strings.HasPrefix(targetTag, p)`.
    - Otherwise: matches iff `targetTag == p` OR `targetTag` starts with `p` followed immediately by a separator (`.`, `-`, `_`). Thus `prefix:build-host` covers `build-host`, `build-host.go-test`, `build-host-01`, `build-host_vm`, and MUST NOT match `build-host2.go-test`.

### 3.3 Action Authorization Verdict Table (Default-Deny)

| Operation(s) | Target Scope | Minimum Role | Additional Ownership / Special Guard |
| --- | --- | --- | --- |
| `rbac.grant`, `rbac.revoke`, `rbac.list` | Global (`*`) | `admin` | `rbac.revoke` refuses deleting the final `(role='admin', scope='*')` row (`invalid_transition`). |
| `resource.add`, `resource.disable`, `resource.enable`, `resource.recover`, `pool.configure`, `lease.evict` | Target pool `tag` | `admin` | Found targets require `scoped_role == admin`. On missing target (`target_found == false`), caller MUST hold `global_role == admin` to reach `unknown_*` / syntax refusal; `watcher`/`consumer`/`none` receive `403 forbidden` (anti-enumeration). |
| `lease.acquire`, `lease.wait` | Target pool `tag` | `consumer` (`admin` also allowed) | Missing `requester_id` auto-binds to `identity.sub`; mismatched `requester_id` fails `forbidden`; missing `notify_sanctuary_holder`/`supervisor` auto-populates from `identity.execution`/`supervisor`. On missing `lease.wait` target, requires `global_role in {admin, consumer}`. |
| `lease.renew`, `lease.cancel`, `lease.release` | Target pool `tag` | `consumer` or `admin` | Found targets allow `admin` across holders or `consumer` iff `ownerSub != "" && identity.sub == ownerSub`. On missing target (`target_found == false`), requires `global_role in {admin, consumer}`; `watcher` or zero-global-role callers receive `403 forbidden`. |
| `service.status`, `audit.list` | Global (`*`) | `watcher` | Any valid global role (`watcher`, `consumer`, `admin`) allowed. |
| `queue.status`, `lease.status`, `eviction.list` | Target `tag` (if tag-scoped) or Global (`*`) | `watcher` | Class/unfiltered queries require global role; found tag/lease/request lookups allow global OR tag-scoped role; missing `lease.status`/`eviction.list` target requires any non-`none` `global_role` (`admin`/`consumer`/`watcher`), else `403 forbidden`. |

Pure scope/subject matching (`HL-RBAC-002`: `scope_matches_bytes`, `subject_matches_bytes`, `effective_role_step`) and role-tier missing-target authorization (`evaluate_rbac`) are implemented in `crates/haligward-lease-core` and formally proven in `FSPEC-001` / `PROOF-001`.

## 4. Closed Wire, CLI & Config Contract and Deterministic Refusal Codes

### 4.1 Server Configuration Flags & Environment
- `--auth-provider stub|dual|seallink`: `stub` is selected automatically when `--seallink-service-id` is unset; `dual` combines external SSO (`SPEC-003`) with `authstub` fallback for non-`slsso_` tokens.
- `--hmac-secret-file <path>`: loads shared secret bytes for `HS256` verification.
- `--ed25519-pub [kid=]/path/pub.pem` (repeatable): registers Ed25519 verification keys (`kid`-addressed or default kidless key).
- `--issuer <iss>` (repeatable): overrides default issuer allowlist (`["haligward-lease-auth-stub"]`).
- `--rbac-enforce`: requires valid authentication token on Unix-socket frames in addition to HTTP routes.
- `--bootstrap-admin <subject>` (repeatable/comma-separated; env precedence `HALIGWARD_LEASE_BOOTSTRAP_ADMIN` > `ARCHON_LEASE_BOOTSTRAP_ADMIN` > `SWARMA_LEASE_BOOTSTRAP_ADMIN`): idempotently seeds `(subject, "admin", "*")` in `rbac_grants` during startup.

### 4.2 Wire, HTTP REST & CLI Surfaces
- **HTTP Transport**: `Authorization: Bearer <token>` (case-insensitive `Bearer` scheme, non-empty token with zero whitespace/CR/LF). Missing or invalid token returns HTTP `401`, `{"version":1,"type":"response","op":"protocol","state":"error","data":{},"code":"unauthenticated"}`.
- **Unix Socket Transport**: Optional top-level `auth_token` string in `WireRequest`. If present and empty/invalid, fails closed with `unauthenticated`. If absent and `--rbac-enforce` is true, fails closed with `unauthenticated`.
- **RBAC Management Operations**:
  - `rbac.grant` (`POST /v1/rbac/grants`, CLI `haligward-lease rbac grant --subject S --role admin|consumer|watcher --scope SCOPE [--requester-id CALLER] --json`): idempotently inserts grant; writes caller audit row (`operation="rbac.grant"`, `to_state=role`) on new insert; returns `state: "granted"`, `data: {"grant": ...}`.
  - `rbac.revoke` (`DELETE /v1/rbac/grants`, CLI `haligward-lease rbac revoke --subject S --role R --scope SCOPE [--requester-id CALLER] --json`): deletes grant; refuses deleting the last global `admin` grant with `invalid_transition` (HTTP `409`, CLI exit `5`); writes caller audit row (`operation="rbac.revoke"`, `from_state=role`) when a row was deleted; returns `state: "revoked"`, `data: {"subject", "role", "scope", "revoked": bool}`.
  - `rbac.list` (`GET /v1/rbac/grants[?subject=...&scope=...]`, CLI `haligward-lease rbac list [--subject S] [--scope SCOPE] --json`): returns `state: "ok"`, `data: {"grants": [...]}` sorted by `(subject, scope, role)` `COLLATE BINARY`.
- **Out-of-Band Local Stub Token CLI**:
  - `haligward-lease token keygen --priv-out <path> --pub-out <path> --json`: generates Ed25519 PEM keypair (`0600` private key, `0644` public key).
  - `haligward-lease token issue --sub S [--kind agent|human|service] [--role-profile P] [--execution E] [--supervisor S] [--host H] [--iss I] [--jti ID] [--ttl D] (--hmac-secret-file F | --ed25519-key F [--kid K]) --json`: mints compact JWS with `typ: "lease-auth-stub+jwt"`.
  - `haligward-lease token verify --token T [--hmac-secret-file F] [--ed25519-pub [kid=]F] [--issuer I] --json`: verifies compact JWS and prints normalized `Identity` JSON without writing state.

### 4.3 Deterministic Refusal Codes

| Code | HTTP Status | CLI Exit | `data` | Trigger Condition |
| --- | ---: | ---: | --- | --- |
| `unauthenticated` | `401` | `6` | `{}` | Missing/malformed Bearer or `auth_token`; `alg=none`/unknown alg; wrong `typ`; bad signature; unknown `kid`; expired `exp` or future `iat` beyond `30s`; unallowlisted `iss`; malformed claims; missing verifier. |
| `forbidden` | `403` | `6` | `{}` | Authenticated caller lacks required role on target scope; `consumer` targets another holder's request/lease; caller supplies `requester_id != identity.sub`; non-existent target anti-enumeration denial. |
| `invalid_transition` | `409` | `5` | `{}` | `rbac.revoke` attempts to remove the final remaining `(role="admin", scope="*")` grant. |
| `invalid_request` | `400` | `2` | `{}` | Malformed `subject`, `role`, or `scope` on `rbac.*` or invalid `--bootstrap-admin` at startup. |

## 5. Honest Threat Model & Security Invariants

- **Signature & Algorithm Confusion Defense**: `alg="none"`, unexpected `typ`, non-canonical base64url padding, extra JWS segments, and algorithms lacking a configured key fail closed before claim evaluation. `HS256` uses constant-time `hmac.Equal`.
- **Clock Skew & Integer Overflow Defense**: `exp` and `iat` checks use subtraction against `nowUnix` (`exp < now - 30`, `iat > now + 30`) so attacker-supplied extreme `int64` values cannot overflow.
- **Anti-Spoofing & Anti-Enumeration**: Verified `identity.sub` is authoritative for `requester_id`/`holder_id` attribution; callers cannot forge another principal's `requester_id`. Unauthorized callers targeting unknown lease/resource IDs receive `403 forbidden` rather than `404 unknown_*`, preventing object-ID enumeration.
- **Prefix Boundary Safety**: `prefix:foo` matches only `foo` or `foo[._-]*`, preventing `prefix:team` from matching `team2.pool`.
- **Zero Secret Leakage**: Raw bearer tokens, HMAC secrets, and private keys are never logged, stored in SQLite, written to audit rows, or reflected in error messages.
- **Opt-In Stub Scope**: `internal/authstub` is intentionally a lightweight local/test verifier without interactive login, revocation lists, or hardware key custody; multi-operator deployments SHOULD use an external SSO provider (`SPEC-003`).

## 6. Conformance Matrix & Verification Gates

| Gate | Artifact / Tool | Verification Command | Required Verdict |
| --- | --- | --- | --- |
| Conformance Vector Suite | `CONF-002` (`C2-01..C2-07`) | `CGO_ENABLED=1 go test -race -count=1 ./internal/authstub ./internal/lease ./internal/cli` via `TOOL-001` | 100% PASS, 0 data races |
| Static & Format Checks | `TOOL-001` | `test -z "$(gofmt -l cmd internal)" && go vet ./...` | EXIT `0` |
| Epistemic Graph Integrity | Board Validation | `axiloom validate --strict` | `0 error(s), 0 warning(s)` |

---

### SPEC-003: External Cryptographic SSO & Canonical RBAC Administration Boundary, CLI Auth UX & macOS Aqua LaunchAgent Lifecycle

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r6` (`rev_x4bgsynnpsxpkx4ldoh4zpolri`)
- **Grounded On:** `AXIOM-001`, `FSPEC-001`, `SPEC-001`, `SPEC-002`
- **Supports:** `CONF-003`, `SPEC-004`

## 1. Abstract, Scope & Non-Goals

This specification normatively defines **Haligward Lease's external cryptographic SSO and canonical RBAC administration integration boundary**, break-glass vs. daily session TTL separation, closed capability catalog, HTTP discovery/SSO/role endpoints, CLI authentication and SSO administration UX, and the macOS GUI `Aqua` LaunchAgent service lifecycle (`haligward-lease service install|uninstall|status`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope
- Auth provider mode selection (`seallink` | `dual` | `stub`), opaque session bearer isolation, and deterministic immutable actor-ID projection onto `SPEC-001` / `SPEC-002` lease tables.
- Break-glass `superadmin` (`20m` default) vs. daily session (`8h` default) TTL separation and fail-closed `guest`/`disabled` enforcement.
- Haligward Lease's closed 11-capability catalog, 7 immutable built-in role presets, and capability-to-lease-RBAC projection matrix.
- Public discovery (`/healthz`, `/v1/auth/methods`), session lifecycle (`/auth/*`, `/v1/auth/session`), SSO administration (`/v1/sso/*`), and role-preset (`/v1/roles/*`) HTTP routes.
- Zero-friction CLI auth & SSO admin commands (`auth login-sso|status|logout|redeem-invite`, `sso status|list|approve|invite|revoke`), `0600` host-scoped session cache, loud `stderr` break-glass warning, and `service install|uninstall|status` LaunchAgent lifecycle.

### 1.2 Non-Goals & Out-of-Scope Sibling Subsystems
Haligward Lease interacts with external identity, signing, and OS service-supervision subsystems strictly through abstract interface boundaries; their internal protocols, registries, cryptographic key stores, and daemons are **out of scope** for this project:
- **External Identity Registry & Cryptographic SSO SDK** (out of scope; non-normative reference implementation: SealLink SSO `pkg/seallinksso` + `pkg/rbacadmin`): Haligward Lease consumes abstract ports:
  - `IdentityResolver`: resolves a registry identity name (`id/<name>`) to an immutable cryptographic subject `sub` and public card digest.
  - `SessionAuthenticator`: issues login challenges, verifies signed login challenges with optional auth entry proofs and invite tokens, enforces per-principal session TTLs, authenticates opaque bearer session tokens (`slsso_<64hex>`), and durably revokes sessions on logout.
  - `RoleCatalog & SSOAdminPort`: materializes Haligward Lease's closed capability catalog and built-in presets, enforces `SUPERADMIN_REQUIRED` and `PRIVILEGE_ESCALATION_DENIED` guards, lists/approves/revokes identities and guests, and drafts/revokes invites without ever storing signing private keys on the lease server.
- **Client-Side Cryptographic Signer & Secret Vault** (out of scope; non-normative examples: `seallink-sso` CLI, hardware/biometric key vault): Invoked strictly by the client CLI during `auth login-sso` via explicit `--bin`, `--signer`, `--signer-bin`, or `--key-dir` arguments; private keys MUST NEVER transit to or reside on the Haligward Lease server.
- **Platform Service Supervisor** (out of scope; non-normative example: macOS `launchd` `Aqua` GUI domain): Managed via declarative plist generation and OS supervisor commands with fail-closed validation on unsupported platforms.

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Auth Provider Mode**: `seallink` (external SSO only), `dual` (external SSO for `slsso_` tokens + `SPEC-002` local stub fallback), or `stub` (`SPEC-002` local stub only).
- **Immutable Actor ID**: Deterministic 67-byte ASCII identifier `"sl:" + hex(sha256(sub))` derived from the external provider's immutable `sub`, binding all requests, leases, and SQLite `rbac_grants` without relying on mutable display names.
- **Break-Glass `superadmin`**: Bootstrap root role holding `["*"]` capabilities with short TTL (`20m` default) and mandatory `stderr` warning banner; intended strictly for initial onboarding, role-preset management, and emergency recovery.
- **Daily `admin`**: Day-to-day operator role (`8h` default TTL) authorized for full lease/pool/resource/RBAC/user onboarding operations while denied `roles.manage` and `superadmin.manage`.

### 2.2 Numbered Rule Inventory

| Rule ID | Status | Normative Summary |
| --- | --- | --- |
| `HL-SSO-001` | `decided` | `serve` MUST support `--auth-provider seallink\|dual\|stub` (default `seallink` iff `--seallink-service-id` is set, else `stub`), `--seallink-service-id`, `--seallink-registry` (default `http://127.0.0.1:9106`), `--seallink-network` (default `regtest`), `--seallink-genesis`, repeatable `--seallink-bootstrap-superadmin`, `--seallink-state-file` (`<state-dir>/seallink-auth.json`, `0600`), `--superadmin-ttl` (`20m`), `--session-ttl` (`8h`). Startup in `seallink`/`dual` MUST fail closed on missing service ID, invalid registry URL, TTL `< 1s`, invalid bootstrap name, or unreadable state file. |
| `HL-SSO-002` | `decided` | In `seallink` mode, ONLY opaque `slsso_<64hex>` session bearers authenticated by `SessionAuthenticator` MUST be accepted; `SPEC-002` stub JWS tokens MUST fail `401 unauthenticated`. In `dual` mode, `slsso_` tokens route to external SSO and non-`slsso_` tokens route to `SPEC-002` `IdentityVerifier`. Every lease/request/audit row MUST bind to immutable actor ID `"sl:" + hex(sha256(sub))`. |
| `HL-SSO-003` | `decided` | Session issuance MUST apply `--superadmin-ttl` (`20m` default) whenever effective global role resolves to `superadmin`, and `--session-ttl` (`8h` default) for all other roles (`admin`, `user`, `guest`). `POST /auth/logout` and `DELETE /v1/auth/session` MUST durably revoke the session. |
| `HL-SSO-004` | `decided` | Service MUST register its closed 11-capability catalog and 7 immutable built-in presets; daily `admin` attempting `superadmin`-only mutations (`POST/DELETE /v1/roles`, revoking/modifying a `superadmin`) MUST fail `403 SUPERADMIN_REQUIRED`; privilege-widening grants/invites/presets MUST fail `403 PRIVILEGE_ESCALATION_DENIED`. |
| `HL-SSO-005` | `decided` | `superadmin` and `admin` project to global lease `admin` (`*`); `user` is default-deny and authorized strictly by explicit SQLite `rbac_grants` (keyed by immutable actor ID) plus external scoped grants (`admin->admin`, `write->consumer`, `read->watcher`); `guest` and `disabled==true` MUST fail `403 forbidden` on ALL lease, pool, resource, `rbac.*`, `/v1/sso/*`, and `/v1/roles/*` endpoints. |
| `HL-SSO-006` | `decided` | `GET /healthz` and `GET /v1/auth/methods` MUST be public (`Cache-Control: no-store`) and emit ONLY non-secret discovery metadata (zero bootstrap admin lists, registry URLs, filesystem paths, or tokens). |
| `HL-SSO-007` | `decided` | Service MUST expose `/auth/challenge`, `/auth/verify`, `/auth/me`, `/auth/logout`, `DELETE /v1/auth/session`, `/auth/invites/redeem`, `/v1/sso/{status,identities,guests,approve,revoke,invites,invites/revoke}`, `/auth/admin/{guests,approve}`, and `/v1/roles[/{slug}]` with strict unknown-field JSON rejection and pre-approval by registry name (`IdentityResolver`) before first login. |
| `HL-SSO-008` | `decided` | CLI MUST provide `auth login-sso`, `auth status`, `auth logout`, and `auth redeem-invite`, persisting host-scoped sessions atomically in a non-symlink `0600` cache (`~/.config/haligward-lease/sessions.json` or `HALIGWARD_LEASE_SESSION_FILE`) and auto-reusing the cached bearer on HTTP commands when `--token` is omitted. |
| `HL-SSO-009` | `decided` | Whenever operating under a `superadmin` session, CLI MUST print a visible `WARNING [BREAK-GLASS SUPERADMIN]` banner to `stderr` (never contaminating JSON `stdout`) with remaining TTL and daily-admin guidance; CLI MUST expose `sso status\|list\|approve\|invite\|revoke`. |
| `HL-SSO-010` | `decided` | CLI MUST provide `service install\|uninstall\|status` managing `~/Library/LaunchAgents/works.relux.haligward-lease.plist` (`LimitLoadToSessionType: Aqua`, loopback-only `--listen` default `127.0.0.1:9110`), refusing symlinked, git-repo, temp, or group/world-writable binaries unless `--allow-dev-path` is passed, while preserving `service status --json` v3/v4 RPC compatibility. |

## 3. State Machine, Verdict Semantics & Data Model

### 3.1 Auth Provider & Principal Resolution Flow
1. **Provider Selection**: If `--auth-provider` is omitted, select `seallink` when `--seallink-service-id` is non-empty, else `stub`. Any value outside `{seallink, dual, stub}` fails startup closed.
2. **Bearer Routing**:
   - `seallink`: Call `SessionAuthenticator.AuthenticateBearer(ctx, token)`. Disabled record -> `403 forbidden`; invalid/expired/revoked -> `401 unauthenticated`.
   - `dual`: If `strings.HasPrefix(token, "slsso_")`, authenticate via external SSO; else verify via `SPEC-002` `IdentityVerifier`.
   - `stub`: Verify strictly via `SPEC-002` `IdentityVerifier`.
3. **Actor ID Binding**: Compute `actor_id = "sl:" + hex(sha256(record.sub))` (67 ASCII bytes, satisfying `SPEC-002` `ValidateSubject` and `SPEC-001` 1..128 byte `requester_id`/`holder_id` constraints).

### 3.2 Closed Capability Catalog & Role-to-Lease Projection

**Atomic Capabilities (11 total)**:
`leases.read`, `leases.acquire`, `leases.evict`, `resources.manage`, `pools.configure`, `rbac.manage`, `users.manage`, `sso.approve`, `sso.invite`, `roles.manage`, `superadmin.manage`.

| Built-In Preset | Scope | Capabilities | Lease RBAC Projection (`SPEC-002`) | Session TTL |
| --- | --- | --- | --- | --- |
| `superadmin` | `global` | `["*"]` | Global `admin` (`*`) + break-glass SSO/roles | `--superadmin-ttl` (`20m`) |
| `admin` | `global` | All except `roles.manage`, `superadmin.manage` | Global `admin` (`*`) + daily SSO onboarding | `--session-ttl` (`8h`) |
| `pool_admin` | `project` | `leases.read`, `leases.acquire`, `leases.evict`, `resources.manage`, `pools.configure`, `sso.invite` | External scope level `admin` -> pool `admin` | `--session-ttl` (`8h`) |
| `consumer` | `project` | `leases.read`, `leases.acquire` | External scope level `write` -> pool `consumer` | `--session-ttl` (`8h`) |
| `watcher` | `project` | `leases.read` | External scope level `read` -> pool `watcher` | `--session-ttl` (`8h`) |
| `user` | `global` | `[]` | Default-deny; union of SQLite `rbac_grants` (by `actor_id`) and translated external scopes | `--session-ttl` (`8h`) |
| `guest` | `global` | `[]` | Strictly `403 forbidden` on ALL lease, `rbac.*`, `/v1/sso/*`, `/v1/roles/*` routes (ONLY `/auth/me`, logout, `/auth/invites/redeem` permitted) | `--session-ttl` (`8h`) |

External scope translation maps `ProjectScope.ProjectID` (`*`, `tag:<t>`, `prefix:<p>`, or bare `<tag>` normalized to `tag:<tag>`) with `Level` (`admin -> admin`, `write -> consumer`, `read -> watcher`); malformed scopes are ignored fail-closed.

### 3.3 Persistence Files (`state-dir`, `0700` dir / `0600` files)
- `<state-dir>/seallink-auth.json`: External SSO auth records, sessions, and revoked invite JTIs (`0600`).
- `<state-dir>/rbac-admin-state.json`: Atomic temp-write + fsync + rename `0600` JSON KV store holding custom role presets (`role_presets_v1`) and durable invite audit state.
- `~/.config/haligward-lease/sessions.json` (or `HALIGWARD_LEASE_SESSION_FILE` / `--session-file`): Client-side non-symlink `0600` host-scoped session cache keyed by normalized server base URL.

## 4. Closed Wire, CLI & Config Contract and Deterministic Refusal Codes

### 4.1 Public, Session, SSO Admin & Role-Preset HTTP Surface
All routes in this section MUST emit `Content-Type: application/json` and `Cache-Control: no-store`. Request bodies MUST enforce strict JSON decoding (`DisallowUnknownFields`, zero trailing tokens, `<= 65,536` bytes except `POST /auth/verify` which caps at `262,144` bytes).

| Method & Route | Auth Requirement | Exact Contract |
| --- | --- | --- |
| `GET /healthz` | Public | Returns `200` `{"status":"ok","ok":true,"auth":{"provider":"...","seallink_enabled":bool,"service_id":"..."}}`. |
| `GET /v1/auth/methods` | Public | Returns `200` `{"provider":"...","token_enabled":bool,"seallink_enabled":bool}` plus `service_id`, `network`, `genesis` when external SSO is active. |
| `POST /auth/challenge` | Public | Issues signed login challenge via `SessionAuthenticator.IssueChallenge`. |
| `POST /auth/verify` | Public | Accepts raw signed challenge JSON or `{"challenge":<obj\|json\|b64>,"auth_proof":...,"invite_token":...}`; returns `200` with `token`, `token_type: "Bearer"`, `session_id`, `expires_at`, `session_expires_at`, `sub`, `name`, `role`, `record_role`, `is_superadmin`, `capabilities`, `record`. |
| `GET /auth/me` | Any active bearer (incl. `guest`) | Returns `200` with `sub`, `actor_id`, `name`, `role`, `record_role`, `is_superadmin`, `scopes`, `capabilities`, `card_digest`, `session_id`, `expires_at`, `session_expires_at`, `record`. |
| `POST /auth/logout`, `DELETE /v1/auth/session` | Active bearer (incl. `guest`) | Durably revokes session token; returns `200` `{"status":"logged_out"}`. |
| `POST /auth/invites/redeem` | Active bearer (incl. `guest`) | Body `{"invite_token":"..."}`; redeems signed invite for caller's record; returns `200` `{"record":...,"invite":...}`. |
| `GET /v1/sso/status` | Non-guest bearer | Returns SSO status summary via `SSOAdminPort.Status`. |
| `GET /v1/sso/identities[?role=...]` | Admin capability | Returns `{"identities":[...]}`. |
| `GET /v1/sso/guests`, `/auth/admin/guests` | Admin capability | Returns `{"guests":[...],"records":[...]}`. |
| `POST /v1/sso/approve`, `/auth/admin/approve` | `sso.approve` | Body `{"name","sub","role","project_id"\|"scope","level","dimensions"}`; supports direct registry pre-approval by `name` via `IdentityResolver` prior to first login (`last_login_at == 0`). |
| `POST /v1/sso/revoke` | `users.manage` (`superadmin` target requires `superadmin`) | Body `{"name","sub","project_id"\|"scope"}`; revokes identity or scoped grant. |
| `GET /v1/sso/invites[?project_id=...]` | `sso.invite` | Returns `{"invites":[...]}`. |
| `POST /v1/sso/invites` | `sso.invite` (subset check) | Body `{"project_id"\|"scope","level","role_preset","role","target_name","dimensions","ttl","invite_token"}`; drafts client-signing command or records client-signed invite (zero private keys on server). |
| `POST /v1/sso/invites/revoke`, `/auth/invites/revoke` | `sso.invite` | Body `{"jti":"..."}`; durably revokes invite JTI. |
| `GET /v1/roles`, `GET /v1/roles/{slug}` | Any admin grant | Lists catalog capabilities + presets or fetches one preset. |
| `POST /v1/roles`, `DELETE /v1/roles/{slug}` | `roles.manage` (`superadmin` only) | Creates/updates/deletes custom role presets (cannot mutate built-in presets or exceed caller's capabilities). |

### 4.2 Deterministic SSO & RBAC Admin Refusal Codes

| Code | HTTP Status | Trigger Condition |
| --- | ---: | --- |
| `UNAUTHENTICATED` (`unauthenticated`) | `401` | Missing/invalid/expired/revoked bearer (`WWW-Authenticate: Bearer realm="seallink-sso"` on SSO routes); stub token presented in `seallink`-only mode. |
| `FORBIDDEN` (`forbidden`) | `403` | `guest` accessing lease/SSO-admin/roles routes; `disabled` auth record; insufficient capability. |
| `SUPERADMIN_REQUIRED` | `403` | Daily `admin` attempts `POST/DELETE /v1/roles` or modifies/revokes a `superadmin` record. |
| `PRIVILEGE_ESCALATION_DENIED` | `403` | Caller attempts to grant, approve, invite, or save capabilities exceeding caller's own authority. |
| `NOT_FOUND` | `404` | Unknown registry name on pre-approval, unknown identity, or unknown role preset slug. |
| `CONFLICT` | `409` | Replayed/revoked invite `jti` or built-in preset modification conflict. |
| `INVALID_REQUEST` | `400` | Oversized/malformed JSON, unknown field, trailing tokens, missing required field, or invalid name/role. |
| `SSO_UNAVAILABLE` / `STORAGE_ERROR` | `503` | External SSO route called while running in `stub`-only mode, or state persistence failure. |

### 4.3 CLI Auth, SSO Admin & macOS Aqua LaunchAgent Surface
- **Server Env Overrides**: `HALIGWARD_LEASE_AUTH_PROVIDER`, `HALIGWARD_LEASE_SEALLINK_SERVICE_ID`, `HALIGWARD_LEASE_SEALLINK_REGISTRY`, `HALIGWARD_LEASE_SEALLINK_NETWORK`, `HALIGWARD_LEASE_SEALLINK_GENESIS`, `HALIGWARD_LEASE_SEALLINK_BOOTSTRAP_SUPERADMIN`, `HALIGWARD_LEASE_SEALLINK_STATE_FILE`, `HALIGWARD_LEASE_SUPERADMIN_TTL`, `HALIGWARD_LEASE_SESSION_TTL` (CLI flags override env).
- **CLI Auth**: `haligward-lease auth login-sso --name <id/...> [--url ...] [--service-id ...] [--registry ...] [--signer ...] [--signer-bin ...] [--key-dir ...] [--bin ...] [--invite ...] [--session-file ...] [--json]`; `auth status`; `auth logout`; `auth redeem-invite`.
- **CLI SSO Admin**: `haligward-lease sso status|list|approve --name <id/...> --role <admin|user>|invite|revoke`.
- **Break-Glass Warning**: Any `superadmin` session emits `WARNING [BREAK-GLASS SUPERADMIN]` strictly to `stderr` (never `stdout`).
- **LaunchAgent Lifecycle**:
  - `haligward-lease service install [--listen 127.0.0.1:9110] [--service-id haligward-lease.local] [--registry http://127.0.0.1:9106] [--bootstrap-superadmin id/...] [--superadmin-ttl 20m] [--session-ttl 8h] [--bin PATH] [--allow-dev-path] [--dry-run]`: writes `~/Library/LaunchAgents/works.relux.haligward-lease.plist` with `LimitLoadToSessionType: Aqua`, `RunAtLoad: true`, `KeepAlive: true`. Listen host MUST be loopback (`127.0.0.1`, `::1`, or `localhost`). Binary MUST be a regular executable file without group/other write bits (`mode & 0022 == 0`); unless `--allow-dev-path` is set, symlinks, paths inside any `.git` ancestor, and temp paths (`/tmp/`, `/var/tmp/`, `/var/folders/`, `/private/...`) MUST be refused.
  - `haligward-lease service uninstall`: unloads and removes the LaunchAgent plist.
  - `haligward-lease service status`: reports LaunchAgent + live `/healthz` state; `haligward-lease service status --json` preserves the `SPEC-001` `service.status` RPC JSON contract.

## 5. Honest Threat Model & Security Invariants

- **Zero Server-Side Private Keys**: The Haligward Lease daemon NEVER holds identity signing private keys; logins verify client-signed challenges against resolved public keys, and invites are either client-signed or drafted as CLI commands.
- **Break-Glass Blast-Radius Containment**: Short `20m` `superadmin` TTL + loud `stderr` banners minimize accidental daily root usage; daily operators run as `admin` (`8h` TTL) barred from mutating custom role presets or revoking `superadmin`.
- **Fail-Closed Guests & Disabled Accounts**: Newly authenticated unknown accounts default to `guest` and receive `403 forbidden` on all lease and admin routes until approved or invited; disabling a record immediately blocks even unexpired sessions.
- **Public Discovery Non-Leakage**: `/healthz` and `/v1/auth/methods` never expose bootstrap superadmin lists, filesystem paths, internal registry URLs, or secrets, and always set `Cache-Control: no-store`.
- **Client Cache & Binary Integrity**: Client session caches refuse symlinks and non-`0600` permissions; LaunchAgent installation refuses non-loopback bindings, symlinks, mutable git repo binaries, temp binaries, and world/group-writable binaries by default.

## 6. Conformance Matrix & Verification Gates

| Gate | Artifact / Tool | Verification Command | Required Verdict |
| --- | --- | --- | --- |
| Conformance Vector Suite | `CONF-003` (`C3-01..C3-06`) | `CGO_ENABLED=1 go test -race -count=1 ./internal/lease ./internal/cli` via `TOOL-001` | 100% PASS, 0 data races |
| Static & Format Checks | `TOOL-001` | `test -z "$(gofmt -l cmd internal)" && go vet ./...` | EXIT `0` |
| Epistemic Graph Integrity | Board Validation | `axiloom validate --strict` | `0 error(s), 0 warning(s)` |

---

### SPEC-004: Verified Rust Workspace Architecture, Thin-Shell Integration & Dual-Implementation Parity

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r10` (`rev_ggrcr3qpn6dsxnie34qxdovuoq`)
- **Grounded On:** `AXIOM-001`, `FSPEC-001`, `SPEC-001`, `SPEC-002`, `SPEC-003`
- **Supports:** `CONF-004`

## 1. Abstract, Scope & Non-Goals

This specification normatively defines the **Verified Rust Workspace Architecture, Thin-Shell Integration & Dual-Implementation Parity** contract for Haligward Lease (`haligward-lease`), pairing the pure zero-I/O formal core governed by `FSPEC-001` (`crates/haligward-lease-core`, 100% proven in Lean 4 via `PROOF-001`) with panic-free thin shell crates preserving 100% wire, CLI, SQLite v4, and operational compatibility with `SPEC-001`, `SPEC-002`, and `SPEC-003`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope
- Workspace crate layout (`haligward-lease-core`, `haligward-lease-core-tests`, `haligward-lease-wire`, `haligward-lease-authstub`, `haligward-lease-server`, `haligward-lease-cli`, `haligward-lease-conformance`) under Rust Edition 2024 with committed `Cargo.lock`, `[workspace.lints.rust] unsafe_code = "forbid"`, and `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`.
- Formal Charon -> Aeneas -> Lean 4 extraction and verification pipeline driven exclusively by pure-Rust `rust-test 0.2.3` (`TOOL-002`, `make verify-lean` / `make verify-proof-tree` / `make verify-all`, retiring legacy shell verifier scripts), zero-drift extraction hygiene, zero waivers, and strict shell-seam binding to all 38 gated Lean 4 safety theorems in `PROOF-001` (`HL-FCORE-001..055`, `0 sorry`, `{propext, Classical.choice, Quot.sound}` only).
- Shared HTTP/Unix DTO pinning, exhaustive refusal-code/HTTP/CLI tables, and refined boundary types (`Tag`, `ResourceId`, `LeaseId`, `RequestId`, `RequesterId`, `WebhookUrl`, `HookName`, `ShortId`, `ScopePattern`, `SubjectPattern`, `VerifiedIdentity`) in `haligward-lease-wire`; panic-free Axum 0.8 + Tokio + SQLite v4 WAL shell with bounded blocking permits and HTTP/2 resource limits; core-to-shell seam equivalence tests for `model_only` core specs; and Rust-vs-Go cross-implementation oracle and SQLite interop conformance (`CONF-004`).

### 1.2 Non-Goals & Out-of-Scope Sibling Subsystems
- **Pure Zero-I/O Formal Core Invariants**: Normatively governed by `FSPEC-001` (`HL-FCORE-001..055`) and proven in `PROOF-001` so edits to middleware/CLI/parity rules in `SPEC-004` never falsely invalidate Lean 4 proofs.
- **External Cryptographic SSO & RBAC SDK** (out of scope; non-normative reference: `crates/seallink-sdk` from `relux-works/seallink-sso`, pinned strictly by immutable Git revision — NEVER a local path dependency in committed `Cargo.toml`): Haligward Lease delegates all external SSO challenge/verify/session/invite/role-preset verification through the pinned SDK boundary rather than re-implementing cryptographic SSO internals.
- **Charon, Aeneas, and Lean 4 Toolchain Binaries** (out of scope): Verification runs against pinned toolchain bundles on the configured build host (`nightly-2026-11-25`, Aeneas commit `b434e6e8...`, Lean `v4.36.0`).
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
| `HL-RUST-002` | `decided` | `haligward-lease-core` MUST be `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crate dependencies, gate ONLY `Debug`/`PartialEq`/`Eq` derives behind `#[cfg_attr(feature = "debug", derive(...))]` (default `["debug"]`, zero `feature = "debug"` methods), avoid `1 << k` shifts in `pub const` (use precomputed hex literals), and factor multi-stage checks into small `Result<(), CoreError>` helpers composed with `?`. |
| `HL-RUST-003` | `decided` | Charon extraction MUST run with `--preset=aeneas -- --no-default-features`; generated Lean (`lean/HaligwardLeaseCore/HaligwardLeaseCore.lean`) MUST have zero byte drift and contain zero `axiom`, `noncomputable`, `opaque`, `unsafe`, `extern`, `implemented_by`, `sorry`, or `admit` declarations. |
| `HL-RUST-004` | `decided` | `lean/HaligwardLeaseCore/Proofs.lean` (backed by modular subordinate modules `Proofs/{Common,SpecModel,Resource,Policy,LeaseFsm,Rbac,Scope}.lean`, each `<= 500` LOC) MUST declare and prove all 38 gated safety theorems governed by `FSPEC-001` / `PROOF-001` (`HL-FCORE-001..055` + `HL-RBAC-002`) with `0 sorry`, `0 admit`, `0 bv_decide`, explicitly unfolding Aeneas `@[global_simps, irreducible]` constants where needed. |
| `HL-RUST-005` | `decided` | `lean/HaligwardLeaseCore/CheckAxioms.lean` MUST audit every required theorem via Lean's `collectAxioms` and fail compilation if any axiom outside `{propext, Classical.choice, Quot.sound}` is referenced. |
| `HL-RUST-006` | `decided` | Every shared Unix-socket and HTTP/JSON DTO, refined identifier/pattern type, `VerifiedIdentity` token, strict JSON checker (`<= 65,536` bytes, unique keys, strict ints), and exhaustive 48-variant `CoreError` <-> wire code <-> HTTP status <-> CLI exit mapping MUST live in `haligward-lease-wire`. |
| `HL-RUST-007` | `decided` | `haligward-lease-server` MUST delegate every resource, request, lease, policy, renewal, eviction, cancellation, RBAC, and self-lockout decision to `haligward-lease-core` inside SQLite `BEGIN IMMEDIATE` transactions (`WAL`, `synchronous=FULL`, `foreign_keys=ON`), holding bounded `OwnedSemaphorePermit`s inside `spawn_blocking` across cancellation and never holding `std::sync::Mutex` across `.await`. |
| `HL-RUST-008` | `decided` | `haligward-lease-server` MUST consume external SSO/RBAC verification (`SPEC-003`) strictly via `crates/seallink-sdk` pinned to an exact Git `rev` in `Cargo.toml` (zero local `path` dependencies committed to `main`), synchronizing SDK persistence with a single `RwLock` publication barrier, and preserving opt-in `haligward-lease-authstub` (`EdDSA` strict `verify_strict` + constant-time `HS256` + `zeroize`) for `stub`/`dual` modes. |
| `HL-RUST-009` | `decided` | `haligward-lease-cli` MUST expose `haligward-lease` (plus legacy compatibility binaries `archon-lease` and `swarma-lease`) preserving 100% of `SPEC-001..003` flags, env precedence (`HALIGWARD_LEASE_*` > `ARCHON_LEASE_*` > `SWARMA_LEASE_*`), state-dir migration, dirfd-anchored private session cache, JSON output, stderr break-glass banner, and macOS `Aqua` LaunchAgent validation with typed `BootoutOutcome`. |
| `HL-RUST-010` | `decided` | `haligward-lease-conformance` MUST verify 100% of `CONF-001`, `CONF-002`, `CONF-003`, and `CONF-004`, including core-to-shell seam-equivalence tests for all `model_only` core specs, live Rust-vs-Go protocol/HTTP/CLI oracle comparisons, and cross-implementation SQLite v1/v2/v3->v4 database interoperability, before Go binaries are retired. |

## 3. Verified Core Interface & Formal Proof Separation

### 3.1 Verified Core Modules (`crates/haligward-lease-core/src/`, Governed by `FSPEC-001`)
- `types.rs`: Closed 48-variant `CoreError` enum, `PoolMode` (`Manual`, `Command`), `LeaseClass` (`Unclassified`, `GoTest`, `JvmBuild`), `ResourceState` (`Available`, `Leased`, `Disabled`, `CleanupPending`, `Quarantined`), `RequestState` (`Queued`, `Leased`, `Released`, `Expired`, `Evicted`, `Cancelled`, `TimedOut`, `Refused`), `LeaseState` (`Active`, `Released`, `Expired`, `Evicted`), `WaitMode` (`Wait`, `NoWait`), `EffectiveRole` (`None`, `Watcher`, `Consumer`, `Admin`), `LeaseAction`, refined types (`NonNegativeI64`, `PositiveI64`, `FencingToken`, `LeaseFencingToken`, `StopConfirmation`, `BootEpochMatch`, `WaitSpec`, `MaxActiveCap`, `MaxActivePatch`, `parse_wait_spec`, `parse_max_active_cap`, `parse_max_active_patch`), and `MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF` (`i64::MAX`).
- `resource.rs`: Pure transitions `grant_resource`, `end_resource_lease`, `disable_resource`, `enable_resource`, `recover_resource`, and `disable_if_saturated`.
- `policy.rs`: Pure `validate_pool_policy`, `check_acquire_duration`, `check_acquire_wait_strict`, `can_grant_direct_acquire`, `can_promote_class_head`, `evaluate_acquire_policy`, `check_queue_capacity`, and `waiter_outranks`.
- `lease_fsm.rs`: Pure `is_deadline_reached`, `is_deadline_or_boot_reached`, `can_promote_waiter`, `check_renew_duration_positive`, `evaluate_renew`, `evaluate_cancel_with_outcome`, `evaluate_release`, `evaluate_evict`, `step_lease`, `step_request`, and terminal state predicates (`is_request_terminal`, `is_lease_terminal`).
- `rbac.rs`: Pure `evaluate_rbac` and `evaluate_rbac_revoke_checked`.
- `scope.rs`: Pure UTF-8 byte-slice grammar validators, separator-bounded `scope_matches_bytes`, `subject_matches_bytes`, `role_max`, `effective_role_step`, `translate_seallink_level_code`, and `check_claim_times`.

### 3.2 Authoritative Formal Safety Theorems (`FSPEC-001` -> `PROOF-001`)
All 38 gated machine-checked Lean 4 safety theorems (`HL-FCORE-001..055` + `HL-RBAC-002`, `0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only, strict shell-seam audit with `unproven_called_core_fns == []`, `0` unresolved seam calls, `0` waivers) are authoritatively specified in `FSPEC-001` and tracked in `PROOF-001` (`lean/proof-manifest.json`, `schema_version: 2`, `schema_version: 3` attestation).

## 4. Closed Build, Verification & Packaging Contract

- **Workspace Configuration**: Root `Cargo.toml` defines all 7 crates, `edition = "2024"`, `license = "Apache-2.0"`, committed `Cargo.lock`, `unsafe_code = "forbid"`, and Clippy `unwrap_used`/`expect_used`/`panic = "deny"`.
- **Unified Pure-Rust Verifier Config**: `rust-testing.toml` binds `proof_dir = "lean"`, `proof_source = "lean/HaligwardLeaseCore"`, `proof_modules = ["HaligwardLeaseCore.Proofs", "HaligwardLeaseCore.CheckAxioms"]`, and `timeout_seconds = 600` for pure-Rust `rust-test 0.2.3` (`TOOL-002`). Legacy shell verifier scripts (`scripts/verify-lean.sh`, `scripts/verify-proof-tree.sh`, `scripts/test-verify-proof-tree.sh`) are retired.
- **Makefile Targets**: Uniform root `Makefile` exposes `spec-sync`, `verify-lean`, `verify-proof-tree` (`rust-test proof-tree --strict-fspec --strict-shell-seam`), `verify-all` (`lint`, `security`, `prop`, `miri`, `test`, `proof`, `proof-tree`), `vet`, `go-test`, `test`, `conformance`, and `build`.
- **Staged Binaries**: `make build` builds Go packages and standalone Rust release binaries (`haligward-lease`, `archon-lease`, `swarma-lease`) without modifying live running host daemons until explicit operator cutover.

## 5. Honest Threat Model & Security Invariants

- **TCB Minimization**: All security-critical FSM, monotonicity, fencing, deadline, boot-epoch, policy, scope-matching, and RBAC invariants are machine-checked in Lean 4 directly over Aeneas-extracted Rust MIR (`0` opaque extraction axioms, `0 sorry`, standard axioms only).
- **Zero `unsafe` & Zero Panics**: `#![forbid(unsafe_code)]` eliminates memory-safety UB across all crates; `unwrap_used`/`expect_used`/`panic = "deny"` prevents DoS panics on malformed wire frames, SQLite errors, or hostile HTTP inputs.
- **Cryptographic & Filesystem Strictness**: Local `authstub` uses `ed25519-dalek` `verify_strict` (cofactorless, rejecting malleable/small-order keys), constant-time HMAC (`subtle`), `zeroize` on secret buffers, and dirfd-anchored `O_NOFOLLOW` `0600`/`0700` file operations with `nlink == 1` verification. TLS 1.3 uses post-quantum-capable `aws-lc-rs` crypto provider (`rustls 0.23.48+`) installed explicitly before TLS/SDK use. External SSO delegates exclusively to the pinned `seallink-sdk` Git revision.
- **No Silent Drift**: Pinning DTOs in `haligward-lease-wire`, running core-to-shell seam equivalence tests for `model_only` core specs, and running Rust-vs-Go oracle tests eliminates silent JSON, exit-code, or SQLite schema regressions.

## 6. Conformance Matrix & Verification Gates

| Gate | Artifact / Tool | Verification Command | Required Verdict |
| --- | --- | --- | --- |
| Formal Proof & Shell-Seam Gate | `PROOF-001` / `TOOL-002` | `rust-test --project . --remote <build-host> --rev <oid> --worker-sha256 <sha256> proof-tree --strict-fspec --strict-shell-seam` | 38/38 gated theorems, `aeneas_drift=0`, `unproven_called_core_fns=[]`, `0` waivers, `0 sorry`, 3 axioms |
| Lint, Security, Prop & Miri Gates | `TOOL-002` | `rust-test` lanes `lint`, `security`, `prop`, `miri`, `proof` on build host | EXIT `0` (`unsafe_code=forbid`, `unwrap/expect/panic=deny`, `0` Miri UB) |
| Workspace, Seam & Oracle Conformance | `CONF-001..004` (`C4-03..C4-06`) | `rust-test` lane `test` + `CGO_ENABLED=1 go test -race -count=1 ./...` on build host | 100% PASS |
| Epistemic Graph Gate | Board Validation | `axiloom validate --strict` | `0 error(s), 0 warning(s)` |

---

## 7. Executable Conformance Suites

### CONF-001: Executable Conformance Vector Suite for SPEC-001 (Pool/Lease FSM, Schema v4 Migration, Dual Transport & Eviction Hooks)

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r8` (`rev_evndb6ns5fwi2g5qgm73n75cm4`)
- **Grounded On:** `SPEC-001`

## 1. Purpose & Runner Binding

Executable conformance vector suite verifying every normative requirement of `SPEC-001` (`HL-NET-001..005`, `HL-CORE-001..010`, `HL-FSM-001..006`, `HL-HOOK-001..006`, `HL-COMPAT-001..004`) under `CGO_ENABLED=1 go test -race -count=1 ./...`.

- **Governing Specification:** `SPEC-001`
- **Runner Tool:** `TOOL-001`
- **Vector Paths:**
  - `internal/lease/conformance_spec001_test.go`
  - `internal/cli/conformance_spec001_cli_test.go`
  - `internal/lease/acceptance_test.go`
  - `internal/lease/refusal_acceptance_test.go`
  - `internal/lease/class_policy_test.go`
  - `internal/lease/clock_test.go`
  - `internal/lease/path_test.go`
  - `internal/lease/privacy_process_test.go`
  - `internal/lease/protocol_test.go`
  - `internal/lease/startup_refusal_test.go`
  - `internal/lease/startup_stale_unlink_test.go`

## 2. Positive & Negative Conformance Vector Matrix

| Vector ID | Rule IDs | Positive Vector | Negative / Refusal Vector |
| --- | --- | --- | --- |
| `C1-01` | `HL-CORE-001`, `HL-CORE-002` | Canonical v1, v2, and v3 SQLite fixtures migrate transactionally to v4 preserving pools, resources, requests, queue order, boot-session ID, monotonic deadlines, leases, fencing tokens, and legacy audit attribution. | `PRAGMA user_version=5`, missing/extra schema objects, failed `PRAGMA integrity_check`, or orphan `-wal`/`-shm`/`-journal` sidecars refuse startup as `state_incompatible`/`state_corrupt` without mutating DB files. |
| `C1-02` | `HL-FSM-001..003`, `HL-CORE-003..004` | Manual pool resources cycle `available -> leased -> available`, incrementing fencing token per grant; fixed classes (`jvm-build` > `go-test`) and custom pool `priority`/`max_active` enforce FIFO within scope without preempting running leases; `pool.configure` updates caps and wakes waiters in the same transaction. | Command-mode pools refuse raw acquisition as `adapter_required`; all-disabled pool refuses as `pool_disabled`; invalid policy bounds (`max_lease<=0`, `max_total_lease<max_lease`, unknown tag) refuse as `invalid_request`/`unknown_tag`; disabling a leased resource or re-enabling a `MAX_INT64` resource refuses as `invalid_transition`. |
| `C1-03` | `HL-FSM-004`, `HL-CORE-005..006` | Active lease renewal (`lease.renew`) extends monotonic hard end to `max(current_hard_end, now + duration)` within single-lease and cumulative `max_total_lease_ns` caps, writes caller audit row, and resets scheduler timer. | Renewal after hard end returns `lease_expired` (exit 4); renewal exceeding single or cumulative cap returns `duration_exceeds_max` (exit 5); non-positive duration returns `invalid_duration` (exit 2). |
| `C1-04` | `HL-FSM-005`, `HL-CORE-007` | Admin force-eviction (`lease.evict`) atomically moves active lease/request to `evicted` (`lease_evicted`), reclaims manual resource to `available` (or `disabled` at `MAX_INT64`) and command resource to `cleanup_pending`, promotes oldest eligible waiter in the same tx, and enqueues eviction deliveries. | Unknown lease refuses `unknown_lease` (exit 3); repeated evict returns idempotent `evicted` terminal snapshot; evicting already `released`/`expired` lease returns its immutable terminal snapshot without mutating a reused resource. |
| `C1-05` | `HL-HOOK-001..006` | On both TTL expiry and admin force-eviction, asynchronous dispatcher delivers HMAC-signed HTTP webhook POST (`X-Haligward-Lease-*` + compat `X-Archon-Lease-*`), `SessionNotifier` / session-host CLI args for holder and supervisor, and allowlisted callback stdin JSON; `eviction_deliveries` records `delivered`. | Unreachable/5xx/timeout webhook records `failed` with sanitized fixed error code (`connect_failed`, `timeout`, `http_status`) without delaying slot reclamation; shell metacharacters, invalid URLs, or unregistered callback names refuse as `invalid_request`. |
| `C1-06` | `HL-NET-001..005` | Single daemon serves local Unix socket and `--listen` HTTP/JSON (including TLS/mTLS) simultaneously; CLI with `--url` / `HALIGWARD_LEASE_URL` executes all 19 operations with identical JSON and exit codes; REST routes match `/v1/rpc`. | Body `> 65,536` bytes returns `frame_too_large` (HTTP 413 / exit 2); duplicate JSON keys or invalid UTF-8 return `invalid_json`; disconnecting an HTTP or Unix waiter leaves the durable queued request intact (`client_interrupted`, exit 130, `attempt_state: "unknown"`). |
| `C1-07` | `HL-FSM-006`, `HL-CORE-008..010` | Same-boot restart enforces original monotonic deadlines across sleep/downtime; reboot (`boot_session_id` change) expires old queued requests and active leases before granting; `lease.acquire` idempotency replays exact active/queued state; `lease.cancel` vs grant serializes transactionally. | Exact-deadline tie expires before grant/release/cancel; wall-clock jumps do not alter monotonic comparisons; conflicting reuse of `request_id` returns `request_id_conflict` (exit 5); cancelling granted lease returns `request_not_cancellable` (exit 5); `next_queue_sequence == MAX_INT64` refuses as `queue_sequence_exhausted` (exit 5). |
| `C1-08` | `HL-CORE-010`, `HL-COMPAT-001..004`, `HL-HOOK-006` | Privacy tests confirm 17-field audit allowlist, symlink/permission checks (`0700`/`0600`), proven stale-socket recovery, env/state-dir/binary/header backwards-compatibility precedence, and zero goroutine leaks on `Server.Close` under `-race`. | Wrong-owner/symlink/non-socket state paths fail closed (`unsafe_state_path`); mode `0660`/`0755` fails closed (`permissions_invalid`); secret-like rejected inputs, boot-session UUIDs, and monotonic values never appear in SQLite, audit, stdout, or stderr. |

---

### CONF-002: Executable Conformance Vector Suite for SPEC-002 (IdentityVerifier JWS Stub & Scoped Pool RBAC: admin, consumer, watcher)

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r8` (`rev_2ttapoiuo7mzz6tnbdjk4k25vq`)
- **Grounded On:** `SPEC-002`

## 1. Purpose & Runner Binding

Executable conformance vector suite verifying every normative requirement of `SPEC-002` (`HL-ID-001..005`, `HL-RBAC-001..006`) under `CGO_ENABLED=1 go test -race -count=1 ./...`.

- **Governing Specification:** `SPEC-002`
- **Runner Tool:** `TOOL-001`
- **Vector Paths:**
  - `internal/authstub/conformance_spec002_test.go`
  - `internal/lease/conformance_spec002_rbac_test.go`
  - `internal/cli/conformance_spec002_cli_test.go`

## 2. Positive & Negative Conformance Vector Matrix

| Vector ID | Rule IDs | Positive Vector | Negative / Refusal Vector |
| --- | --- | --- | --- |
| `C2-01` | `HL-ID-001`, `HL-ID-002` | Valid `EdDSA` (Ed25519 + `kid`) and `HS256` compact JWS tokens (`typ: "lease-auth-stub+jwt"`, default issuer `haligward-lease-auth-stub`) verify cleanly, returning normalized `sub`, `kind`, `role_profile`, `execution`, `supervisor`, `host`, `iat`, `exp`, `jti` within `±30s` skew. | `alg=none`, wrong `typ`, tampered payload/signature, expired `exp`, future `iat > now+30s`, unknown `kid`, `..` traversal in `sub`, malformed `sub`/`kind`, unconfigured alg, or non-allowlisted `iss` fail closed with `unauthenticated` (HTTP 401, CLI exit 6). |
| `C2-02` | `HL-ID-003`, `HL-ID-004` | `MultiKeyJWSVerifier` rotates Ed25519 keys by `kid` (copying key material defensively) behind `IdentityVerifier`; CLI `token keygen`, `token issue`, and `token verify` round-trip cleanly without writing secrets to SQLite or audit logs. | Wrong key, empty/symlinked/unreadable key file, or wrong issuer fails closed; verifier and CLI errors never reflect raw signing secrets or bearer token values. |
| `C2-03` | `HL-ID-005` | HTTP accepts `Authorization: Bearer <token>` and binds `requester_id` to verified `sub` (auto-populating missing `requester_id` and `execution`/`supervisor` hooks); Unix socket supports default same-UID local compat mode AND `--rbac-enforce` token-required mode. | Missing/malformed HTTP Bearer returns `401 unauthenticated`; supplied `requester_id != sub` returns `403 forbidden`; invalid/empty `auth_token` on Unix socket or missing token under `--rbac-enforce` fails closed with `unauthenticated`. |
| `C2-04` | `HL-RBAC-001` | `admin` manages resources, pool policies, RBAC grants, and force-evictions; `consumer` acquires, waits, renews, cancels, and releases own leases; `watcher` inspects `service.status`, `queue.status`, `lease.status`, `audit.list`, and `eviction.list`. | `watcher` attempting any mutation (`lease.acquire`, `renew`, `cancel`, `release`, `evict`, `resource.*`, `pool.configure`, `rbac.*`) fails `403 forbidden` (CLI exit 6); `consumer` attempting `resource.*`, `pool.configure`, `lease.evict`, or `rbac.*` fails `403 forbidden`. |
| `C2-05` | `HL-RBAC-002`, `HL-RBAC-006` | Grants match exact `sub` and `role:<role_profile>` across global `*`, exact `tag:<tag>`, and separator-bounded `prefix:<prefix>` (e.g. `prefix:build-host` covers `build-host.go-test` but NOT `build-host2.go-test`); highest matching role wins (`admin > consumer > watcher`). | Consumer granted only `tag:build-host.go-test` fails `403 forbidden` on `tag:primary.usb-device-01`; authenticated caller with zero matching grants is strictly default-denied; unauthorized caller targeting non-existent lease/resource receives `403 forbidden` (anti-enumeration). |
| `C2-06` | `HL-RBAC-003` | Consumer renews, cancels, and releases own requests/leases (`ownerSub == sub`); scoped or global `admin` cancels/releases/evicts across holders. | Consumer A attempting `lease.renew`, `lease.cancel`, or `lease.release` on Consumer B's request/lease fails `403 forbidden` without mutating state. |
| `C2-07` | `HL-RBAC-004`, `HL-RBAC-005` | `--bootstrap-admin` (and `HALIGWARD_LEASE_BOOTSTRAP_ADMIN` precedence) idempotently seeds global `admin` grants; `rbac.grant`/`rbac.revoke`/`rbac.list` and `/v1/rbac/grants` require global `admin` and write caller audit rows; revoking one of two global admins succeeds. | Revoking the final remaining global `admin` grant refuses with `invalid_transition` (HTTP 409, CLI exit 5, self-lockout guard); raw tokens never appear in SQLite, audit rows, stdout, or stderr. |

---

### CONF-003: Executable Conformance Vector Suite for SPEC-003 (External SSO Boundary, Capability Catalog, CLI Auth UX & Aqua LaunchAgent)

- **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r6` (`rev_clgwvjwsgjznmqniaonkoeh23q`)
- **Grounded On:** `SPEC-003`

## 1. Purpose & Runner Binding

Executable conformance vector suite verifying every normative requirement of `SPEC-003` (`HL-SSO-001..010`) under `CGO_ENABLED=1 go test -race -count=1 ./...`.

- **Governing Specification:** `SPEC-003`
- **Runner Tool:** `TOOL-001`
- **Vector Paths:**
  - `internal/lease/conformance_spec003_sso_test.go`
  - `internal/cli/conformance_spec003_cli_test.go`
  - `internal/cli/launch_agent_test.go`
  - `internal/cli/launchd_darwin_test.go`

## 2. Positive & Negative Conformance Vector Matrix

| Vector ID | Rule IDs | Positive Vector | Negative / Refusal Vector |
| --- | --- | --- | --- |
| `C3-01` | `HL-SSO-001`, `HL-SSO-002` | Server starts in `seallink` mode with mock `IdentityResolver`, authenticates opaque `slsso_<64hex>` bearer across `/v1/rpc` and REST routes, and binds immutable 67-byte actor ID `"sl:" + hex(sha256(sub))` to requests, leases, and audit rows. | Missing `--seallink-service-id`, invalid registry URL, TTL `< 1s`, invalid bootstrap name, or unreadable `0600` state file fails startup closed; legacy `lease-auth-stub+jwt` token fails `401 unauthenticated` in `seallink` mode; `dual` mode routes `slsso_` vs stub cleanly. |
| `C3-02` | `HL-SSO-003` | Bootstrap `superadmin` login mints session with `--superadmin-ttl` (`20m` default); daily `admin` and `user` login mints session with `--session-ttl` (`8h` default); `GET /auth/me` reports effective `role`, `is_superadmin`, `actor_id`, `capabilities`, and `session_expires_at`. | Expired `superadmin` session fails closed with `401 unauthenticated`; `POST /auth/logout` and `DELETE /v1/auth/session` durably revoke the bearer so subsequent calls return `401`. |
| `C3-03` | `HL-SSO-004`, `HL-SSO-005` | Closed 11-capability catalog and 7 immutable built-in presets materialize cleanly; `superadmin` and daily `admin` manage pools/resources/leases/rbac; `user` with scoped `tag:`/`prefix:` SQLite grants or external `ProjectScope` levels (`admin->admin`, `write->consumer`, `read->watcher`) operates strictly within scope. | Unapproved `guest` fails `403 forbidden` on `/v1/status`, `/v1/rpc`, `/v1/sso/*`, and `/v1/roles` (permitted only `/auth/me`, logout, invite redeem); `disabled` record fails `403 forbidden` even with unexpired session; daily `admin` attempting custom role mutation (`POST/DELETE /v1/roles`) or revoking a `superadmin` fails `403 SUPERADMIN_REQUIRED`; privilege widening fails `403 PRIVILEGE_ESCALATION_DENIED`. |
| `C3-04` | `HL-SSO-006`, `HL-SSO-007` | `GET /healthz` and `GET /v1/auth/methods` return non-secret discovery JSON with `Cache-Control: no-store` without auth; `POST /v1/sso/approve` pre-approves an identity by registry name before first login via `IdentityResolver`; `GET|POST /v1/sso/invites` and `/v1/sso/invites/revoke` manage invite lifecycle without server-held private keys. | Public endpoints never leak bootstrap lists, state paths, registry URLs, or secrets; pre-approving an unknown registry name returns `404`; malformed JSON or trailing tokens return `400`; replayed or revoked invite `jti` is refused. |
| `C3-05` | `HL-SSO-008`, `HL-SSO-009` | CLI `auth login-sso` forwards `--signer`/`--signer-bin`/`--key-dir` to external SSO signer CLI, stores bearer atomically in `0600` non-symlink host-scoped cache (`sessions.json`), emits `WARNING [BREAK-GLASS SUPERADMIN]` to `stderr` for `superadmin` (silent for daily `admin`), and reuses cached bearer on `sso *` and HTTP lease commands. | Symlinked or group/world-readable (`0644`) session cache fails closed; JSON `stdout` stays uncontaminated by warning banners; missing `--name` or unreachable daemon fails cleanly without echoing tokens. |
| `C3-06` | `HL-SSO-010` | `service install --dry-run` renders `Aqua` LaunchAgent plist (`works.relux.haligward-lease`) targeting loopback `127.0.0.1:9110` and a standalone executable binary; `service status` reports LaunchAgent + live health; `service status --json` preserves the v3/v4 RPC contract; isolated Darwin launchd crash-restart test passes. | `service install` refuses symlinked binaries, binaries inside git repos, temp-directory paths (unless `--allow-dev-path`), group/other-writable binaries, and non-loopback `--listen` addresses; non-macOS fails closed cleanly. |

---

### CONF-004: Executable Conformance & Formal Proof Gate for SPEC-004 (Lean 4 Theorems, Axiom Audit & Rust-vs-Go Oracle Interop)

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r8` (`rev_dlrql6mtvfwwrqm7qo64murtee`)
- **Grounded On:** `SPEC-004`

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

---

## 8. Additional Published Knowledge

### FSPEC-001: Pure Zero-I/O Lease State Machine, Fencing, Policy & Scoped RBAC Formal Core

- **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r6` (`rev_xuhiknsnnghwvb5uo2i7xc35o4`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `PROOF-001`, `SPEC-001`, `SPEC-002`, `SPEC-003`, `SPEC-004`

## 1. Abstract, Scope & Non-Goals

This Formal Core Specification (`FSPEC-001`) normatively defines the **pure, zero-I/O, `#![no_std]`, `#![forbid(unsafe_code)]` protocol kernel** of Haligward Lease (`crates/haligward-lease-core`), extracted via Charon + Aeneas into Lean 4 (`v4.36.0`) and 100% formally proven in `PROOF-001` (`0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only). Every normative rule in `FSPEC-001` (`HL-FCORE-001..055`) MUST be machine-checked by a Lean 4 theorem; zero `conformance_only` or `gap` loopholes are permitted under `FSPEC-001`.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

### 1.1 In Scope (Zero-I/O Formal Core)
- Closed algebraic domain types (`CoreError` 48 variants, `PoolMode`, `LeaseClass`, `ResourceState`, `RequestState`, `LeaseState`, `WaitMode`, `EffectiveRole`, `LeaseAction`), refined smart constructors (`NonNegativeI64`, `PositiveI64`, `FencingToken`, `LeaseFencingToken`, `StopConfirmation`, `BootEpochMatch`, `WaitSpec`, `MaxActiveCap`, `MaxActivePatch`, `parse_wait_spec`, `parse_max_active_cap`, `parse_max_active_patch`), and integer bounds (`MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF`).
- Pure resource FSM transitions and monotonic fencing-token saturation (`resource::grant_resource`, `end_resource_lease`, `disable_resource`, `enable_resource`, `recover_resource`, `disable_if_saturated`).
- Pure pool policy validation, acquire input/policy admission, class/pool concurrency capacity gating (`can_grant_direct_acquire`, `can_promote_class_head`), queue sequence exhaustion, and waiter priority/FIFO total ordering (`policy::validate_pool_policy`, `check_acquire_duration`, `check_acquire_wait_strict`, `evaluate_acquire_policy`, `check_queue_capacity`, `waiter_outranks`).
- Pure monotonic and boot-epoch deadline checks (`lease_fsm::is_deadline_reached`, `is_deadline_or_boot_reached`, `can_promote_waiter`), lease renewal cap bounds (`check_renew_duration_positive`, `evaluate_renew`), cancellation mutual exclusion (`evaluate_cancel_with_outcome`), release/evict transitions (`evaluate_release`, `evaluate_evict`), and terminal state absorption (`step_lease`, `step_request`).
- Pure default-deny scoped RBAC authorization with role-tier missing-target anti-enumeration and final global admin self-lockout protection (`rbac::evaluate_rbac`, `evaluate_rbac_revoke_checked`).
- Pure UTF-8 byte-slice identifier/scope/subject grammar validation, separator-bounded prefix/scope/subject matching, grant-role lattice aggregation, SealLink level translation, and overflow-safe claim-time skew checks (`scope::valid_tag_bytes`, `valid_scope_prefix_bytes`, `valid_short_id_bytes`, `valid_subject_bytes`, `validate_scope_bytes`, `validate_subject_pattern_bytes`, `scope_matches_bytes`, `subject_matches_bytes`, `role_max`, `effective_role_step`, `translate_seallink_level_code`, `check_claim_times`).

### 1.2 Out of Scope (Middleware Track `SPEC-001..004` + `CONF-001..004`)
- SQLite WAL transactions, migrations, and `ORDER BY` query execution (governed by `SPEC-001` + `CONF-001`, including core-to-shell seam equivalence tests for `model_only` core specs).
- Unix domain sockets, HTTP/TLS 1.3 transport, strict JSON byte parsing, wire refusal code strings/HTTP statuses/CLI exit mappings (`haligward-lease-wire::errors`), webhook/callback eviction delivery, and CLI/LaunchAgent UX (governed by `SPEC-001..004` + `CONF-001..004`).
- External cryptographic SSO/identity signature verification (`SPEC-002` and `SPEC-003` as abstract out-of-scope boundary interfaces).

## 2. Terminology & Numbered Rule Inventory

### 2.1 Core Terms
- **Fencing Token (`FencingToken` / `LeaseFencingToken`)**: Non-negative (`>= 0`) resource token and positive (`>= 1`) active-lease token bounded by `MAX_INT64`, incremented strictly by `1` on every accepted manual resource grant.
- **Boot Epoch (`BootEpochMatch`)**: Closed two-variant lineage tag (`SameBoot | BootChanged`); any `BootChanged` mismatch invalidates prior-boot monotonic deadlines regardless of numeric clock comparison.
- **Effective Role (`EffectiveRole`)**: Four-variant ordered authorization tier `None < Watcher < Consumer < Admin`.
- **Direct Call vs Model-Only Binding**: A `direct_call` rule binds a pure core function invoked directly by production shell crates; a `model_only` rule proves a pure specification model (`step_lease`, `step_request`) whose runtime enforcement across SQLite/handler boundaries MUST be paired with an executable `CONF-*` seam-equivalence test.

### 2.2 Numbered Normative Rule Inventory (`HL-FCORE-001..055`)

| Rule ID | Status | Rust Symbol | Binding | Normative Invariant & Required Theorem |
| --- | --- | --- | --- | --- |
| `HL-FCORE-001` | `decided` | `resource::grant_resource` | `direct_call` | Every accepted `grant_resource` MUST require `Manual` mode, `Available` state, and `0 <= fencing_token < MAX_INT64`, transition to `Leased`, and strictly increment `fencing_token` by `1` (`fencing_strictly_monotonic`). |
| `HL-FCORE-002` | `decided` | `resource::end_resource_lease` | `direct_call` | Ending a `Leased` `Manual` resource requires `LeaseFencingToken >= 1` and at `fencing_token == MAX_INT64` MUST transition to `Disabled` (never `Available`) (`fencing_saturation_disables`). |
| `HL-FCORE-003` | `decided` | `resource::enable_resource` | `direct_call` | `enable_resource` at `fencing_token == MAX_INT64` or negative token MUST unconditionally refuse `CoreError::InvalidTransition` (`fencing_saturation_disables`). |
| `HL-FCORE-004` | `decided` | `resource::disable_if_saturated` | `direct_call` | `disable_if_saturated` MUST transition any `Available` resource at `MAX_INT64` to `Disabled` and leave every non-`Available` or non-saturated resource unchanged (`disable_if_saturated_sound`). |
| `HL-FCORE-005` | `decided` | `resource::disable_resource` | `direct_call` | Any `Leased` manual resource MUST be refused `CoreError::InvalidTransition` by both `grant_resource` and `disable_resource`; consecutive grants on the resulting snapshot MUST fail (`manual_single_active_lease_exclusion`). |
| `HL-FCORE-006` | `decided` | `policy::evaluate_acquire_policy` | `direct_call` | `evaluate_acquire_policy` on a `Command`-mode pool MUST NEVER return `Ok` and MUST refuse exact `CoreError::AdapterRequired` once duration, wait, and tag checks pass; `grant_resource` on `Command` MUST refuse `CoreError::AdapterRequired` (`command_pool_fail_closed`). |
| `HL-FCORE-007` | `decided` | `resource::recover_resource` | `direct_call` | `recover_resource` MUST succeed ONLY when `confirm_stopped == StopConfirmation::Confirmed`, `mode == Command`, `state == Quarantined`, and `fencing_token >= 0`, transitioning to `Disabled` when `fencing_token == MAX_INT64` and `Available` otherwise (`command_pool_fail_closed`). |
| `HL-FCORE-008` | `decided` | `lease_fsm::step_lease` | `model_only` | Once a `LeaseState` is terminal (`Released`, `Expired`, `Evicted`), no arbitrary sequence of `step_lease` operations MAY ever leave that state (`terminal_states_irreversible`). |
| `HL-FCORE-009` | `decided` | `lease_fsm::step_request` | `model_only` | Once a `RequestState` is terminal (`Released`, `Expired`, `Evicted`, `Cancelled`, `TimedOut`, `Refused`), no arbitrary sequence of `step_request` operations MAY ever leave that state (`terminal_states_irreversible`). |
| `HL-FCORE-010` | `decided` | `lease_fsm::is_deadline_reached` | `direct_call` | Monotonic deadline comparison MUST be inclusive: whenever `monotonic_now >= deadline`, `is_deadline_reached` MUST return `true`; in `evaluate_renew`, overlapping faults resolve strictly in order `duration_ns <= 0 -> InvalidRequest`, negative clocks -> `ClockUnavailable`, non-active lease -> terminal error, then overdue/boot-changed active lease -> `LeaseExpired` (`monotonic_deadline_inclusive_expiry`). |
| `HL-FCORE-011` | `decided` | `lease_fsm::can_promote_waiter` | `direct_call` | Whenever `epoch == BootChanged` or `monotonic_now >= wait_deadline_monotonic_ns`, `can_promote_waiter` MUST return `false` for every request state (`monotonic_deadline_inclusive_expiry`). |
| `HL-FCORE-012` | `decided` | `lease_fsm::evaluate_renew` | `direct_call` | Every accepted `evaluate_renew` MUST guarantee `0 < duration_ns <= max_lease_ns`, `Active` same-boot non-overdue lease, `new_hard_end = max(current_hard_end, now + duration_ns)`, `new_duration_ns = new_hard_end - granted_monotonic_ns <= max_total_lease_ns`, and multi-step Prefix Stability (`renewal_bounded_by_caps`). |
| `HL-FCORE-013` | `decided` | `lease_fsm::evaluate_cancel_with_outcome` | `direct_call` | Cancellation MUST succeed ONLY on same-boot non-overdue `Queued` requests -> `Cancelled` (unpromotable), MUST refuse `Leased`/`Released`/`Expired`/`Evicted` with `CoreError::RequestNotCancellable`, and MUST replay the exact stored error for `Refused` requests (`cancel_vs_grant_mutual_exclusion`). |
| `HL-FCORE-014` | `decided` | `policy::validate_pool_policy` | `direct_call` | Every accepted `validate_pool_policy` MUST satisfy `0 < max_lease_ns <= max_total_lease_ns`, `0 < max_wait_ns`, `0 <= priority`, and `has_max_active => 1 <= max_active` (`pool_policy_bounds_sound`). |
| `HL-FCORE-015` | `decided` | `policy::check_acquire_wait_strict` | `direct_call` | `check_acquire_wait_strict` MUST refuse `NoWait` with any supplied or non-zero timeout (`InvalidWaitTimeout`), refuse `Wait` with missing or `<= 0` timeout (`InvalidWaitTimeout`), and refuse `Wait` exceeding `max_wait_ns` (`WaitExceedsMax`) (`acquire_wait_strict_bounds_sound`). |
| `HL-FCORE-016` | `decided` | `policy::waiter_outranks` | `direct_call` | `waiter_outranks` MUST define an irreflexive, asymmetric, transitive strict weak order by priority descending then FIFO queue sequence ascending (`waiter_outranks_strict_order`). |
| `HL-FCORE-017` | `decided` | `policy::evaluate_acquire_policy` | `direct_call` | Saturation of tag or class `next_queue_sequence == MAX_INT64` MUST refuse `CoreError::QueueSequenceExhausted` in `check_queue_capacity` and MUST prevent `evaluate_acquire_policy` from returning `Ok(AcquireVerdict::Enqueue)` (`queue_sequence_exhaustion_fail_closed`, `evaluate_acquire_policy_refines_spec`, `acquire_policy_precedence_and_overlap_witnesses`). |
| `HL-FCORE-018` | `decided` | `rbac::evaluate_rbac` | `direct_call` | `evaluate_rbac` MUST default-deny (`CoreError::Forbidden`) any guest/disabled caller, requester mismatch, zero-role caller, `Watcher` on any mutation, non-owner `Consumer` on `LeaseRenew`/`LeaseCancel`/`LeaseRelease`, and any caller lacking required role tier on missing targets (`rbac_default_deny_and_ownership_isolation`, `evaluate_rbac_refines_spec`). |
| `HL-FCORE-019` | `decided` | `rbac::evaluate_rbac` | `direct_call` | `evaluate_rbac` MUST refuse `CoreError::Forbidden` to any caller without `scoped_role == Admin` on found admin targets, without `global_role == Admin` on missing admin targets, and without `global_role == Admin` on `RbacGrant`/`RbacRevoke`/`RbacList` (`rbac_admin_tier_isolation`). |
| `HL-FCORE-020` | `decided` | `rbac::evaluate_rbac_revoke_checked` | `direct_call` | Revoking an existing global `Admin` grant when `remaining_global_admins <= 1` MUST refuse `CoreError::InvalidTransition` (preserving `global_admins >= 1` inductively), while revoking a nonexistent grant MUST return idempotent `Ok(false)` (`last_global_admin_self_lockout_guard`). |
| `HL-FCORE-021` | `decided` | `policy::check_acquire_duration` | `direct_call` | `check_acquire_duration` MUST accept ONLY `0 < duration_ns <= max_lease_ns`, refusing `<= 0` with `CoreError::InvalidDuration` and `> max_lease_ns` with `CoreError::DurationExceedsMax` (`acquire_wait_strict_bounds_sound`). |
| `HL-FCORE-022` | `decided` | `lease_fsm::evaluate_release` | `direct_call` | `evaluate_release` MUST preserve every terminal `LeaseState`, transition boot-changed or overdue `Active` leases (`BootChanged || now >= deadline`) to `Expired`, and transition same-boot non-overdue `Active` leases to `Released` (`release_evict_and_renew_input_sound`). |
| `HL-FCORE-023` | `decided` | `lease_fsm::evaluate_evict` | `direct_call` | `evaluate_evict` MUST preserve every terminal `LeaseState`, transition boot-changed or overdue `Active` leases to `Expired`, and transition same-boot non-overdue `Active` leases to `Evicted` (`release_evict_and_renew_input_sound`, `eviction_prevents_renewal`). |
| `HL-FCORE-024` | `decided` | `lease_fsm::check_renew_duration_positive` | `direct_call` | `check_renew_duration_positive` MUST accept ONLY `duration_ns > 0` and refuse `duration_ns <= 0` with `CoreError::InvalidRequest` (`release_evict_and_renew_input_sound`). |
| `HL-FCORE-025` | `decided` | `types::parse_max_active_cap` | `direct_call` | `parse_max_active_cap` MUST return `Ok(Unlimited)` when `has_max == false`, `Ok(Bounded(PositiveI64))` iff `has_max && max_active >= 1`, and `Err(InvalidRequest)` otherwise (`parse_max_active_cap_iff`). |
| `HL-FCORE-026` | `decided` | `types::parse_max_active_patch` | `direct_call` | `parse_max_active_patch` MUST refuse simultaneous `clear && has_value`, return `Clear` when `clear`, `Set(PositiveI64)` iff `has_value && value >= 1`, and `Unchanged` otherwise (`parse_max_active_patch_iff`). |
| `HL-FCORE-027` | `decided` | `types::PositiveI64::value` | `direct_call` | `PositiveI64::parse` and `PositiveI64::value` MUST form a strict `>= 1` refined round-trip (`PositiveI64_parse_iff`). |
| `HL-FCORE-028` | `decided` | `policy::can_grant_direct_acquire` | `direct_call` | `can_grant_direct_acquire` MUST return `true` iff a free resource exists, pool and class (when classified) active counts are non-negative and strictly below their `MaxActiveCap`, and neither `same_class_waiting` nor `higher_class_waiting` holds (`direct_acquire_and_class_promotion_sound`). |
| `HL-FCORE-029` | `decided` | `policy::can_promote_class_head` | `direct_call` | `can_promote_class_head` MUST return `true` iff `is_class_head`, `has_available_resource`, pool and class active counts are non-negative and strictly below their `MaxActiveCap`, and `!higher_class_waiting` (`direct_acquire_and_class_promotion_sound`). |
| `HL-FCORE-030` | `decided` | `lease_fsm::is_deadline_or_boot_reached` | `direct_call` | `is_deadline_or_boot_reached` MUST return `true` unconditionally on `BootEpochMatch::BootChanged` and equal `monotonic_now >= deadline_monotonic_ns` on `SameBoot` (`monotonic_deadline_inclusive_expiry`). |
| `HL-FCORE-031` | `decided` | `scope::valid_tag_bytes` | `direct_call` | `valid_tag_bytes` MUST accept ONLY `1..=128` lowercase ASCII alphanumeric segments separated by single `.`, `_`, or `-` (`scope_validators_sound`). |
| `HL-FCORE-032` | `decided` | `scope::valid_short_id_bytes` | `direct_call` | `valid_short_id_bytes` MUST accept ONLY `1..=64` ASCII bytes starting with `[a-z0-9]` followed by `[a-z0-9._-]*` (`scope_validators_sound`). |
| `HL-FCORE-033` | `decided` | `scope::valid_subject_bytes` | `direct_call` | `valid_subject_bytes` MUST accept ONLY `1..=128` ASCII bytes starting with `[a-z0-9]`, containing only `[a-z0-9._:/-]`, with zero `/..` path-traversal segments (`scope_validators_sound`). |
| `HL-FCORE-034` | `decided` | `scope::validate_scope_bytes` | `direct_call` | `validate_scope_bytes` MUST accept ONLY `*`, `tag:<valid_tag>`, or `prefix:<valid_scope_prefix>` (`scope_validators_sound`, `pattern_bounds`). |
| `HL-FCORE-035` | `decided` | `scope::validate_subject_pattern_bytes` | `direct_call` | `validate_subject_pattern_bytes` MUST accept ONLY `role:<valid_short_id>` or `<valid_subject>` (`scope_validators_sound`, `pattern_bounds`). |
| `HL-FCORE-036` | `decided` | `scope::scope_matches_bytes` | `direct_call` | `scope_matches_bytes` MUST reject invalid patterns or invalid non-empty tags, match empty target iff `*`, match `tag:<t>` by exact equality, and enforce separator-bounded `prefix:<p>` matching (`scope_matches_sound`, `prefix_boundary`). |
| `HL-FCORE-037` | `decided` | `scope::subject_matches_bytes` | `direct_call` | `subject_matches_bytes` MUST reject invalid subjects/patterns, match `role:<r>` against `caller_role_profile` by exact equality, and match direct subjects against `caller_sub` by exact equality (`subject_matches_sound`). |
| `HL-FCORE-038` | `decided` | `scope::effective_role_step` | `direct_call` | `effective_role_step` over `role_max` MUST form an associative, commutative, idempotent monotonic lattice join selecting the highest matching grant role (`role_aggregation_and_seallink_level_sound`). |
| `HL-FCORE-039` | `decided` | `scope::translate_seallink_level_code` | `direct_call` | `translate_seallink_level_code` MUST map `1 -> Watcher`, `2 -> Consumer`, `3 -> Admin`, and every other `u8` fail-closed to `EffectiveRole::None` (`role_aggregation_and_seallink_level_sound`). |
| `HL-FCORE-040` | `decided` | `scope::check_claim_times` | `direct_call` | `check_claim_times` MUST accept iff `iat > 0`, `exp > iat`, `max_skew_secs >= 0`, `now_unix >= iat - max_skew_secs`, and `(now_unix <= exp || now_unix - exp <= max_skew_secs)` without signed overflow, refusing `CoreError::Unauthenticated` otherwise (`claim_times_skew_sound`). |
| `HL-FCORE-041` | `decided` | `types::NonNegativeI64::parse` | `direct_call` | `NonNegativeI64::parse` MUST accept iff `x >= 0` and refuse `x < 0` with `CoreError::InvalidRequest` (`NonNegativeI64_parse_iff`). |
| `HL-FCORE-042` | `decided` | `types::FencingToken::parse` | `direct_call` | `FencingToken::parse` MUST accept iff `x >= 0` and refuse `x < 0` with `CoreError::InvalidTransition` (`FencingToken_parse_iff`). |
| `HL-FCORE-043` | `decided` | `types::LeaseFencingToken::parse` | `direct_call` | `LeaseFencingToken::parse` MUST accept iff `x >= 1` and refuse `x < 1` with `CoreError::InvalidTransition` (`LeaseFencingToken_parse_iff`). |
| `HL-FCORE-044` | `decided` | `types::parse_wait_spec` | `direct_call` | `parse_wait_spec` MUST reject any supplied/non-zero `NoWait` timeout (including `has_timeout=true, timeout=0`) and any missing or `<= 0` `Wait` timeout with `CoreError::InvalidWaitTimeout` (`parse_wait_spec_iff`). |
| `HL-FCORE-045` | `decided` | `rbac::evaluate_rbac` | `direct_call` | Extracted `rbac::evaluate_rbac` MUST refine the pure `SpecModel.evalRbac` specification across every input (`evaluate_rbac_refines_spec`). |
| `HL-FCORE-046` | `decided` | `policy::evaluate_acquire_policy` | `direct_call` | Extracted `policy::evaluate_acquire_policy` MUST refine the pure `SpecModel.evalAcquire` specification across every input (`evaluate_acquire_policy_refines_spec`). |
| `HL-FCORE-047` | `decided` | `lease_fsm::step_lease` | `model_only` | Coupled `(ResourceSnapshot, LeaseState, lease_token, BootEpochMatch, RequestState)` transitions MUST preserve `CoupledValid` generation ownership and terminal immutability (`coupled_fsm_refines_spec`). |
| `HL-FCORE-048` | `decided` | `policy::evaluate_acquire_policy` | `direct_call` | `evaluate_acquire_policy` MUST obey the strict §4.5 precedence chain with attainable positive-limit overlapping-fault witnesses (`acquire_policy_precedence_and_overlap_witnesses`). |
| `HL-FCORE-049` | `decided` | `lease_fsm::evaluate_evict` | `direct_call` | Evicting an active lease MUST prevent any subsequent `evaluate_renew` from succeeding (`eviction_prevents_renewal`). |
| `HL-FCORE-050` | `decided` | `rbac::evaluate_rbac` | `direct_call` | Callers whose maximum effective role is `Watcher` (global or scoped) MUST be refused `CoreError::Forbidden` on every mutating `LeaseAction` (`watcher_mutation_isolation`). |
| `HL-FCORE-051` | `decided` | `scope::validate_scope_bytes` | `direct_call` | Valid scope and subject patterns MUST satisfy exact byte-length bounds (`<= 128` tag/prefix/subject, `<= 64` role profile) (`pattern_bounds`). |
| `HL-FCORE-052` | `decided` | `scope::scope_matches_bytes` | `direct_call` | `prefix:<p>` scope matching MUST enforce strict separator-boundary isolation (`prefix:gpu` rejects `gpu2` and accepts `gpu.a`) (`prefix_boundary`). |
| `HL-FCORE-053` | `decided` | `types::NonNegativeI64::value` | `direct_call` | `NonNegativeI64::value` MUST return the exact validated inner `i64` (`NonNegativeI64_parse_iff`). |
| `HL-FCORE-054` | `decided` | `types::FencingToken::value` | `direct_call` | `FencingToken::value` MUST return the exact validated inner `i64` (`FencingToken_parse_iff`). |
| `HL-FCORE-055` | `decided` | `types::PositiveI64::parse` | `direct_call` | `PositiveI64::parse` MUST accept iff `x >= 1` and refuse `x < 1` with `CoreError::InvalidRequest` (`PositiveI64_parse_iff`). |

## 3. State Machine, Verdict Semantics & Data Model

### 3.1 Algebraic Types (`crates/haligward-lease-core/src/types.rs`)
- `CoreError`: closed 48-variant deterministic refusal enum covering every `SPEC-001` §4.5 and `SPEC-002` §4.3 refusal code (`InvalidJson`, `FrameTooLarge`, `UnsupportedVersion`, `UnknownOperation`, `InvalidRequest`, `InvalidTag`, `InvalidResourceId`, `InvalidLeaseId`, `InvalidRequestId`, `InvalidRequesterId`, `InvalidDuration`, `InvalidWaitMode`, `InvalidWaitTimeout`, `InvalidPoolMode`, `UnknownTag`, `UnknownResource`, `UnknownLease`, `UnknownRequest`, `RequestTimedOut`, `RequestCancelled`, `LeaseReleased`, `LeaseExpired`, `LeaseEvicted`, `DurationExceedsMax`, `WaitExceedsMax`, `AdapterRequired`, `PoolDisabled`, `QueueSequenceExhausted`, `RequestIdConflict`, `DuplicateResourceId`, `PoolModeMismatch`, `InvalidTransition`, `RequestNotCancellable`, `NoWaitBusy`, `Unauthenticated`, `Forbidden`, `DaemonUnavailable`, `ClockUnavailable`, `ResultUnknown`, `StorageUnavailable`, `StateCorrupt`, `StateIncompatible`, `PermissionsInvalid`, `UnsafeStatePath`, `SocketPathTooLong`, `InstanceRunning`, `SocketStaleUncertain`, `ClientInterrupted`). Wire serialization strings, HTTP status codes, and CLI exit codes live exclusively in `haligward-lease-wire::errors` (zero `feature = "debug"` methods in core).
- `PoolMode`: `Manual | Command`.
- `LeaseClass`: `Unclassified | GoTest | JvmBuild`.
- `ResourceState`: `Available | Leased | Disabled | CleanupPending | Quarantined`.
- `RequestState`: `Queued | Leased | Released | Expired | Evicted | Cancelled | TimedOut | Refused`.
- `LeaseState`: `Active | Released | Expired | Evicted`.
- `WaitMode`: `Wait | NoWait`.
- `EffectiveRole`: `None | Watcher | Consumer | Admin`.
- `LeaseAction`: 19 closed authorization actions partitioned cleanly by `is_mutating_action`.
- Refined types & boundary ADTs: `NonNegativeI64`, `PositiveI64`, `FencingToken`, `LeaseFencingToken`, `StopConfirmation` (`Confirmed | Unconfirmed`), `BootEpochMatch` (`SameBoot | BootChanged`), `WaitSpec` (`NoWait | Wait(PositiveI64)`), `MaxActiveCap` (`Unlimited | Bounded(PositiveI64)`), `MaxActivePatch` (`Unchanged | Clear | Set(PositiveI64)`).
- `MAX_INT64 = 0x7FFF_FFFF_FFFF_FFFF` (`9_223_372_036_854_775_807`).

### 3.2 Pure Transition Semantics
All functions are total, panic-free, overflow-safe, and free of dynamic allocation or external crate dependencies. Multi-stage admission guards factor into small `Result<(), CoreError>` helpers composed with `?` for clean Charon -> Aeneas translation with zero opaque axioms.

## 4. Closed Extraction & Purity Contract

- `crates/haligward-lease-core` MUST declare `#![no_std]` and `#![forbid(unsafe_code)]`, inherit `[workspace.lints.clippy] unwrap_used = "deny", expect_used = "deny", panic = "deny"`, carry zero `[dependencies]`, gate ONLY `Debug`/`PartialEq`/`Eq` derives behind default-on `feature = "debug"`, and extract cleanly via `charon cargo --preset=aeneas --dest-file <tmp>/haligward_lease_core.llbc -- --no-default-features` + `aeneas -backend lean`.
- Generated `lean/HaligwardLeaseCore/HaligwardLeaseCore.lean` MUST exhibit zero byte drift (`diff -u` empty) against fresh extraction and contain zero `sorry`, `admit`, `bv_decide`, `noncomputable`, `axiom`, `opaque`, `unsafe`, `extern`, or `implemented_by` declarations.

## 5. Honest Threat Model & TCB Boundary

- **Proven TCB**: Lean 4 kernel (`v4.36.0`), Charon (`nightly-2026-11-25`), Aeneas (`b434e6e8`), `rustc`, and the Lean 4 standard axiom allowlist `{propext, Classical.choice, Quot.sound}`.
- **Unproven Seam Boundaries**: SQLite query equivalence (`ORDER BY` vs `waiter_outranks`), SQLite transactional atomicity, monotonic OS clock sampling, HTTP/TLS transport, strict JSON parsing (`HL-NET-005`), and cryptographic signature verification live outside `FSPEC-001` and MUST be continuously verified via `SPEC-001..004` + `CONF-001..004` + `rust-test proof-tree --strict-fspec --strict-shell-seam`.

## 6. Verification & Proof Pinning Gate

- Governed proof suite: `PROOF-001` executed by `TOOL-002` (`verification_kind=proof_engine`, `rust-test 0.2.3`).
- Every rule `HL-FCORE-001..055` MUST map to a `proven` entry in `lean/proof-manifest.json` (`schema_version: 2`) verified under `--strict-fspec --strict-shell-seam` (`unproven_called_core_fns == []`, `aeneas_drift == 0`, `0` waivers, `0 sorry`, 3 axioms only).
- Non-cyclic verified digests (`proof_tree_sha256`, `schema_version: 3` attestation) MUST be recorded exclusively on `taskboard` `PATT-*` attestations, NEVER inside `FSPEC-001`.

---

### PROOF-001: Lean 4 Formal Proof Suite for FSPEC-001 (38 Gated Theorems, SpecModel+Refinement, 0 Sorry, Strict Shell Seam)

- **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r8` (`rev_gucwht36cayhwoffm7cz7nyjly`)
- **Grounded On:** `FSPEC-001`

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

---

