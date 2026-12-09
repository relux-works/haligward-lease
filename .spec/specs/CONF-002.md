# CONF-002: Executable Conformance Vector Suite for SPEC-002 (IdentityVerifier JWS Stub & Scoped Pool RBAC: admin, consumer, watcher)

<!-- axiloom-spec-sync: key=CONF-002 type=conformance state=accepted rev_no=4 rev_id=rev_q76ymzjc6n32ziy5osf2jjhly4 -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r4` (`rev_q76ymzjc6n32ziy5osf2jjhly4`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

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
