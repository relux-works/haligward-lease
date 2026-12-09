# CONF-003: Executable Conformance Vector Suite for SPEC-003 (External SSO Boundary, Capability Catalog, CLI Auth UX & Aqua LaunchAgent)

<!-- axiloom-spec-sync: key=CONF-003 type=conformance state=accepted rev_no=2 rev_id=rev_dvwzdmbwip4geyjmk7e6wum53e -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r2` (`rev_dvwzdmbwip4geyjmk7e6wum53e`)
> **Grounded On:** [SPEC-003](./SPEC-003.md)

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
