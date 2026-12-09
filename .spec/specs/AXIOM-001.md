# AXIOM-001: Haligward Lease Foundational Invariants — Cross-Machine Resource Leasing, Active Expiry Reclamation & Fail-Closed RBAC

<!-- axiloom-spec-sync: key=AXIOM-001 type=axiom state=accepted rev_no=4 rev_id=rev_owsmzcpero5fmw5rlvnazmjst4 -->

> **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_owsmzcpero5fmw5rlvnazmjst4`)
> **Supports:** [FSPEC-001](./FSPEC-001.md), [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md)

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
