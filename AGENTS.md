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

Every authenticated mutation and lease reservation is bound to a Haligward Pantheon identity. Enforce the `admin`, `consumer`, and `watcher` RBAC roles. Newly issued identity tokens use the Haligward Pantheon issuer; documented legacy compatibility remains supported during migration.

## Backwards-compatibility invariants

Preserve the documented precedence of `HALIGWARD_LEASE_*`, `ARCHON_LEASE_*`, and `SWARMA_LEASE_*` environment variables; state-directory migration from `.haligward-lease` through `.archon-lease` to `.swarma-lease`; legacy CLI entry points; accepted legacy Pantheon issuer behavior; and compatibility webhook headers. Changes to these behaviors require corresponding tests and documentation.
