# CONF-001: Executable Conformance Vector Suite for SPEC-001 (Pool/Lease FSM, Schema v4 Migration, Dual Transport & Eviction Hooks)

<!-- axiloom-spec-sync: key=CONF-001 type=conformance state=accepted rev_no=4 rev_id=rev_rs7tjyhbqqfowrojbxb4v7nari -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r4` (`rev_rs7tjyhbqqfowrojbxb4v7nari`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)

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
