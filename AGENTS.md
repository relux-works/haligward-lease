# Haligward Lease

This is the public repository for [Haligward Lease](https://github.com/relux-works/haligward-lease). Keep all committed content public-safe: do not include personal paths, internal hostnames, personal names, hardware or SIM identifiers, internal board IDs, credentials, or private operational details.

## Workflow

- Start work with `axiloom guide --with-status` and validate with `axiloom validate --strict`.
- Keep machine-local Axiloom configuration in `.axiloom.json`; it is gitignored and must not be committed.
- Follow the four-stage `SPEC -> CONF -> TOOL -> STORY` chain for tracked work.
- Format Go code with `gofmt -w cmd internal`.
- Verify changes with `go test -race -count=1 ./...`.

## Architecture mandate

Haligward Lease is a cross-machine resource leasing service. It exposes a local Unix socket and an HTTP/JSON API for clients on other machines. Pool policies must remain dynamic and support per-pool lease, wait, priority, and concurrency limits. Expiry and preemption actively trigger eviction hooks, including webhooks, Sanctuary notifications, and allowlisted callbacks.

Every authenticated mutation and lease reservation is bound to an identity verified through SealLink SSO (`github.com/relux-works/seallink-sso/pkg/seallinksso` + `pkg/rbacadmin`, default when `--seallink-service-id` is configured) or the opt-in local JWS stub in `internal/authstub` (`authstub.IdentityVerifier`, `typ: "lease-auth-stub+jwt"`, default issuer `haligward-lease-auth-stub`). Enforce `superadmin`/`admin`/`user`/`guest` SSO roles alongside the `admin`, `consumer`, and `watcher` pool RBAC roles.

## Backwards-compatibility invariants

Preserve environment-variable precedence `HALIGWARD_LEASE_*` > `ARCHON_LEASE_*` > `SWARMA_LEASE_*`; state-directory migration `~/.haligward-lease` > `~/.archon-lease` > `~/.swarma-lease`; the `cmd/archon-lease` and `cmd/swarma-lease` CLI entry points; webhook headers `X-Haligward-Lease-*` and `X-Archon-Lease-*`; and Sanctuary lookup `haligward-sanctuary` > `archon-sanctuary`. Changes to these behaviors require corresponding tests and documentation.
