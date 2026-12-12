# SPEC-002: Pluggable Identity Verifier Contract, Opt-In Local JWS Auth Stub & Scoped Pool RBAC (admin, consumer, watcher)

<!-- axiloom-spec-sync: key=SPEC-002 type=spec state=accepted rev_no=9 rev_id=rev_6jynwalngmoqa3jcqegx5z6ikq -->

> **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r9` (`rev_6jynwalngmoqa3jcqegx5z6ikq`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [FSPEC-001](./FSPEC-001.md)
> **Supports:** [CONF-002](./CONF-002.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md)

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
