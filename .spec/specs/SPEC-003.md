# SPEC-003: External Cryptographic SSO & Canonical RBAC Administration Boundary, CLI Auth UX & macOS Aqua LaunchAgent Lifecycle

<!-- axiloom-spec-sync: key=SPEC-003 type=spec state=accepted rev_no=3 rev_id=rev_dnn6qhaaqaysrycviwtadynb5q -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_dnn6qhaaqaysrycviwtadynb5q`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [FSPEC-001](./FSPEC-001.md), [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md)
> **Supports:** [CONF-003](./CONF-003.md), [SPEC-004](./SPEC-004.md)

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
