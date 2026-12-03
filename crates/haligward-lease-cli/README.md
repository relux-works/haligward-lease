# Haligward Lease CLI

CLI implementation for SPEC-001–004, using the shared `haligward-lease-wire`
DTOs and validators. All three binaries call `haligward_lease_cli::run_env()`.

RPC commands require `--json`. HTTP uses `--url` or the URL environment setting;
otherwise the client uses the account's Unix socket. URL, token, bootstrap
administrator, and session-file settings preserve `HALIGWARD_LEASE_*`,
`ARCHON_LEASE_*`, then `SWARMA_LEASE_*` precedence. Explicit flags take priority.
Unix socket and LaunchAgent paths resolve the account record through
`nix::unistd::User::from_uid`, independently of `HOME`.

HTTP requests never put bearer credentials in the JSON body. Interrupting a
request emits one `client_interrupted` response and exits 130. `attempt_state`
is `not_sent` before any request bytes are supplied to the transport, or
`unknown` afterward. The client never retries, cancels, or releases a lease
implicitly. Unix queued acknowledgements are consumed internally; only the
terminal response reaches stdout.

Sessions use an owned, non-symlink `0600` file, an atomic temporary-file write,
file fsync, rename, and directory fsync. Cache keys are normalized server URLs.
Superadmin warnings go exclusively to stderr, including logout and explicitly
supplied SSO session bearers. The latter are inspected through `/auth/me` to
learn their role. Invalid caches fail closed. HTTP redirects are disabled.

`launch-agent` renders the compatibility plist. `service install` renders and
installs the Aqua plist, with loopback-only binding and executable-path checks.
`--allow-dev-path` permits development locations and symlinks; it does not
permit group/other-writable binaries. Plain `service status --json` stays an
RPC command; explicit lifecycle flags select LaunchAgent status.

## Integration ports

This crate intentionally does not depend on the server or authstub crates.
Valid `serve` and `token` commands return `daemon_unavailable` (exit 69) with
the default hooks. Parsing and validation run before either hook is called.

An integration entrypoint calls `run_env_with_hooks(&server_hook, &token_hook)`:

- `ServeHook::serve` receives `ServeConfig`, a cancellation token, and stderr.
  `ServeHandler` adapts a closure. Configuration keys are canonical flag names
  without `--`; `get` retrieves a scalar and `all` retrieves repeatable values.
  Secret and verification-key loading belongs to the server adapter.
- `TokenHook::execute` receives a validated `TokenCommand` and returns a
  `WireResponse`. The authstub adapter performs key generation, file handling,
  signing, and verification. Secret-bearing configuration types do not derive
  `Debug`.
- `TransportClient`, `LoginExecutor`, and `ServicePlatform` support independent
  transport, signer, and lifecycle integration tests without live services.

These are synchronous process entrypoints; call them outside an existing Tokio
runtime, or from that runtime's blocking executor.

## Verification

The tests port the Go CLI contract vectors: syntax/refusal precedence, request
keys, all 19 RPC operations, both transports, signals, compatibility binaries,
SSO sessions and administration, and LaunchAgent rendering and guards. Lifecycle
operations use a fake `ServicePlatform`; HTTP and Unix fixtures are ephemeral.

```sh
cargo clippy -p haligward-lease-cli --all-targets -- -D warnings
cargo test -p haligward-lease-cli --all-targets
```

Two additional oracle tests require the Go binary. They compare command JSON
and exit codes, and exercise the Rust client against an isolated Go daemon:

```sh
go build -o target/go-lease ./cmd/haligward-lease
HALIGWARD_LEASE_GO_ORACLE="$PWD/target/go-lease" \
  cargo test -p haligward-lease-cli --test oracle_go_interop -- --ignored --test-threads=1
```

The tracking chain is SPEC-001–004 → CONF-001–004 → TOOL-002 → STORY-005.
