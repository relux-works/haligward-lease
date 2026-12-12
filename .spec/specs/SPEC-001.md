# SPEC-001: Haligward Lease v4 Core Pool/Lease FSM, SQLite v4 Store, Dual HTTP/Unix Transport & Active Expiry Eviction Hooks

<!-- axiloom-spec-sync: key=SPEC-001 type=spec state=accepted rev_no=11 rev_id=rev_pfwo7wg4hopqj4xbu6aezsptrm -->

> **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r11` (`rev_pfwo7wg4hopqj4xbu6aezsptrm`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [FSPEC-001](./FSPEC-001.md)
> **Supports:** [CONF-001](./CONF-001.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md)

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
