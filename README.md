# Haligward Lease

Haligward Lease (`haligward-lease`) is a durable lease service for shared resources. It grants one resource per lease, supports FIFO wait queues, enforces monotonic hard deadlines and fencing tokens, and records caller and scheduler actions in an append-only audit log. Pools can set their own lease, wait, priority, and concurrency limits. Active leases can be renewed or force-evicted, with asynchronous webhook, Sanctuary, and allowlisted callback notifications.

The local service uses a permission-checked Unix socket. An optional HTTP/JSON listener exposes the same dispatcher for cross-machine clients and supports TLS and mutual TLS. SQLite is the source of truth. The schema migrates transactionally from versions 1, 2, and 3 to version 4; unknown future versions fail closed.

## Build, verify, and run

The repository requires Go 1.25.5 or newer and CGO with the system SQLite library available.

```sh
gofmt -w cmd internal
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...
go build -o .temp/bin/haligward-lease ./cmd/haligward-lease
```

Start the local Unix-socket service:

```sh
.temp/bin/haligward-lease serve
```

The service prefers `~/.haligward-lease/`. If it does not exist, it reuses `~/.archon-lease/` when present, then `~/.swarma-lease/`, and otherwise selects the Haligward directory. The account home is resolved from the system account record. The socket is `service.sock` inside the selected state directory.

## CLI

Management commands print one JSON response to stdout. Use `--json` on commands that take flags.

```sh
.temp/bin/haligward-lease resource add --tag qa.pool --id qa-01 --mode manual --requester-id example-caller --json
.temp/bin/haligward-lease lease request --tag qa.pool --duration 20m --no-wait --requester-id example-caller --json
.temp/bin/haligward-lease lease request --tag qa.pool --duration 20m --wait --wait-timeout 4h --requester-id example-caller --json
.temp/bin/haligward-lease lease renew --id <lease-id> --duration 10m --requester-id example-caller --json
.temp/bin/haligward-lease lease evict --id <lease-id> --requester-id administrator --reason preemption --json
.temp/bin/haligward-lease pool configure --tag qa.pool --requester-id administrator --max-lease 30m --max-total-lease 2h --max-wait 4h --priority 1 --max-active 2 --json
.temp/bin/haligward-lease eviction list --limit 20 --json
.temp/bin/haligward-lease queue status --tag qa.pool --json
.temp/bin/haligward-lease service status --json
.temp/bin/haligward-lease history --limit 20 --json
```

Use `--url https://lease.example:8443` and optional `--token <token>` to select HTTP transport. Environment defaults use `HALIGWARD_LEASE_URL` and `HALIGWARD_LEASE_TOKEN`, falling back in order to `ARCHON_LEASE_*` and then `SWARMA_LEASE_*`. Explicit `--url` and `--token` flags take precedence. `lease request` accepts `--notify-webhook`, `--notify-sanctuary-holder`, `--notify-sanctuary-supervisor`, and `--notify-callback` to configure active-lease notifications.

`serve` accepts `--listen`, `--state-dir`, `--socket`, `--tls-cert`, `--tls-key`, `--tls-client-ca`, `--webhook-secret-file`, `--sanctuary-bin`, repeatable `--callback name=/absolute/path`, `--hmac-secret-file`, repeatable `--ed25519-pub [kid=]/path/pub.pem`, repeatable `--issuer`, `--rbac-enforce`, and repeatable `--bootstrap-admin <subject>` (environment precedence: `HALIGWARD_LEASE_BOOTSTRAP_ADMIN`, then `ARCHON_LEASE_BOOTSTRAP_ADMIN`, then `SWARMA_LEASE_BOOTSTRAP_ADMIN`; explicit flags add subjects). With no flags, it remains a local Unix-socket service.

## Identity Binding & Per-Identity RBAC

Cross-machine HTTP endpoints (except `GET /healthz`) fail closed (`401 unauthenticated`) unless authenticated with a signed compact JWS (`Authorization: Bearer <token>`, `typ: "lease-auth-stub+jwt"`, supporting `EdDSA` Ed25519 key rotation via `kid` and `HS256` HMAC-SHA256). The temporary local identity stub lives in `internal/authstub` behind the pluggable `authstub.IdentityVerifier` interface and is ready for future `seallink-sso` integration. Its default issuer is `haligward-lease-auth-stub`; repeat `--issuer` to configure a custom issuer. Unix sockets support local same-UID compatibility by default, and enforce identity tokens when `--rbac-enforce` is passed or when `auth_token` is supplied.

Three RBAC roles are enforced globally (`*`) or per resource scope (`tag:<tag>`, `prefix:<prefix>`, or role-profile subject matchers `role:<profile>`):

- **`admin`** (e.g. `sysadmin-lead`): register/configure/disable/enable/recover resource pools, manage RBAC grants (`rbac grant|revoke|list`), force-evict stuck leases (`lease evict`), and release/cancel/renew across holders.
- **`consumer`** (agents & human developers): request, wait, heartbeat/renew, cancel, and release own leases (ownership isolated per verified `sub`).
- **`watcher`** (read-only observers): inspect `service status`, `queue status`, `lease status`, `history`, and `eviction list`; denied (`403 forbidden`, CLI exit `6`) on all mutations.

```sh
haligward-lease token keygen --priv-out /etc/haligward-lease/authstub.key.pem --pub-out /etc/haligward-lease/authstub.pub.pem --json
haligward-lease token issue --sub sysadmin-lead --kind agent --role-profile ap-role-sysadmin --execution sysadmin-lead --supervisor cto --kid k1 --ed25519-key /etc/haligward-lease/authstub.key.pem --ttl 12h --json
haligward-lease token verify --token "$HALIGWARD_LEASE_TOKEN" --ed25519-pub k1=/etc/haligward-lease/authstub.pub.pem --json
haligward-lease rbac grant --subject build-runner-agent --role consumer --scope prefix:build-host. --url https://lease.example:8443 --token "$ADMIN_TOKEN" --json
haligward-lease rbac grant --subject haligward-pulse --role watcher --scope '*' --url https://lease.example:8443 --token "$ADMIN_TOKEN" --json
haligward-lease rbac list --url https://lease.example:8443 --token "$ADMIN_TOKEN" --json
```

For example, enable HTTPS with mutual TLS, Ed25519 identity verification, bootstrap admin, and a callback allowlist:

```sh
.temp/bin/haligward-lease serve \
  --listen 127.0.0.1:8443 \
  --tls-cert /etc/haligward-lease/server.crt \
  --tls-key /etc/haligward-lease/server.key \
  --tls-client-ca /etc/haligward-lease/clients.pem \
  --ed25519-pub k1=/etc/haligward-lease/authstub.pub.pem \
  --bootstrap-admin sysadmin-lead \
  --rbac-enforce \
  --callback cleanup=/usr/local/bin/cleanup-hook
```

## HTTP API

`GET /healthz` returns service health. `POST /v1/rpc` accepts the same version 1 JSON request envelope as the Unix socket. The REST routes include `/v1/status`, `/v1/queues`, `/v1/audit`, `/v1/evictions`, `/v1/leases/acquire`, lease renew/release/evict/status, request wait/cancel/status, resource add/enable/disable/recover, and pool policy configuration. Queued HTTP requests wait for a terminal result; disconnecting the client leaves the durable queued request intact.

Webhook notices are JSON POSTs signed with HMAC-SHA256 when a webhook secret file is configured. The service sends `X-Haligward-Lease-Event` and `X-Haligward-Lease-Signature` and duplicates those values in `X-Archon-Lease-Event` and `X-Archon-Lease-Signature` during migration. Sanctuary notifications use `haligward-sanctuary` when available, falling back to `archon-sanctuary`, and run without a shell. Callback commands are selected only from the server's absolute-path allowlist.

The temporary local JWS identity stub in `internal/authstub` uses `typ: "lease-auth-stub+jwt"` and defaults to issuer `haligward-lease-auth-stub`. It sits behind `authstub.IdentityVerifier` for future `seallink-sso` integration. Explicit `--issuer` values allow custom identity providers. The service enforces the `admin`, `consumer`, and `watcher` RBAC roles.

## macOS LaunchAgent

The LaunchAgent label is `works.relux.haligward-lease`. Install the new binary at `~/Library/Application Support/haligward-lease/bin/haligward-lease`, then write the generated plist to `~/Library/LaunchAgents/works.relux.haligward-lease.plist`:

```sh
mkdir -p "$HOME/Library/Application Support/haligward-lease/bin" "$HOME/Library/LaunchAgents"
install -m 0755 .temp/bin/haligward-lease "$HOME/Library/Application Support/haligward-lease/bin/haligward-lease"
.temp/bin/haligward-lease launch-agent > "$HOME/Library/LaunchAgents/works.relux.haligward-lease.plist"
plutil -lint "$HOME/Library/LaunchAgents/works.relux.haligward-lease.plist"
```

The `cmd/archon-lease` and `cmd/swarma-lease` executables remain as compatibility entry points. Both binaries use the same service state and protocol.

## Tools and outputs

| Tool or entry point | Use | Exact commands / entry point | Output |
| --- | --- | --- | --- |
| Go toolchain and CGO SQLite library | Format, vet, test, and build | `gofmt -w cmd internal`; `go vet ./...`; `CGO_ENABLED=1 go test -race -count=1 ./...`; `go build -o .temp/bin/haligward-lease ./cmd/haligward-lease` | Diagnostics go to the terminal; the binary is `.temp/bin/haligward-lease`; scratch artifacts belong in ignored `.temp/`. |
| Haligward Lease CLI | Run the service and manage resources, leases, policies, queues, and delivery records | `.temp/bin/haligward-lease serve`; command examples above | JSON responses go to stdout; service logs go to stderr; persistent state is in the selected state directory. |
| HTTP/JSON API | Use the service from another machine or application | Configure with `serve --listen`; call `/healthz`, `/v1/rpc`, or the REST routes above | JSON responses are returned over HTTP; TLS keys and webhook secrets are read from configured files. |
| SQLite | Persist lease state, pool policies, hooks, delivery attempts, RBAC grant records, and audit history | Managed by the service; database path is `<state-dir>/leases.sqlite` | SQLite database and its lock/socket files stay in the state directory. |
| macOS `install`, `plutil`, and `launchctl` | Install, validate, and manage the per-user LaunchAgent | Commands in the LaunchAgent section | Binary under Application Support; plist under `~/Library/LaunchAgents/`; `plutil` reports plist validity. |
| GitHub Actions | Check pushes and pull requests | `.github/workflows/ci.yml` | Hosted formatting, vet, and race-test results stay in the workflow run. |

## State and durability

The service checks state-directory and custom socket-parent components without following symlinks. Socket paths that exceed the platform limit are rejected before state creation. Lease deadlines use a boot-scoped monotonic clock; wall timestamps are descriptive. Fencing tokens increase on each grant and resources at the signed integer limit are disabled. Audit entries keep the existing 17-field JSON allowlist.

Schema v4 adds pool policies, per-request notification hooks, delivery records, and the `rbac_grants` integration table. Existing `.archon-lease` and `.swarma-lease` state directories are reused in that migration order when `.haligward-lease` is absent.

## License

Apache License 2.0. See [LICENSE](LICENSE).
