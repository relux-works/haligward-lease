#![cfg(not(miri))]
#![forbid(unsafe_code)]
//! Optional oracle lane: build the Go CLI, set HALIGWARD_LEASE_GO_ORACLE, then run ignored tests.
mod common;
use common::{HttpFixture, TestResult, args};
use haligward_lease_cli::Cancellation;
use haligward_lease_cli::cli::run_at_socket;
use serde_json::{Value, json};
use std::{
    fs, io,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
fn command(
    binary: &Path,
    argv: &[String],
    url: &str,
    token: &str,
    session: &Path,
) -> io::Result<Output> {
    let mut cmd = Command::new(binary);
    cmd.args(argv);
    for prefix in ["HALIGWARD", "ARCHON", "SWARMA"] {
        for suffix in [
            "URL",
            "TOKEN",
            "SESSION_FILE",
            "BOOTSTRAP_ADMIN",
            "AUTH_PROVIDER",
            "SEALLINK_SERVICE_ID",
            "SEALLINK_BOOTSTRAP_SUPERADMIN",
            "SUPERADMIN_TTL",
            "SESSION_TTL",
        ] {
            cmd.env_remove(format!("{prefix}_LEASE_{suffix}"));
        }
    }
    cmd.env("HALIGWARD_LEASE_URL", url)
        .env("HALIGWARD_LEASE_TOKEN", token)
        .env("HALIGWARD_LEASE_SESSION_FILE", session)
        .output()
}
fn compare(go: &Path, rust: &Path, argv: &[String], url: &str, session: &Path) -> TestResult {
    let expected = command(go, argv, url, "fixture-token", session)?;
    let actual = command(rust, argv, url, "fixture-token", session)?;
    assert_eq!(
        actual.status.code(),
        expected.status.code(),
        "{argv:?}: Rust={} Go={}",
        String::from_utf8_lossy(&actual.stdout),
        String::from_utf8_lossy(&expected.stdout)
    );
    assert_eq!(actual.stderr, expected.stderr, "stderr for {argv:?}");
    assert_eq!(actual.stdout, expected.stdout, "JSON bytes for {argv:?}");
    let expected: Value = serde_json::from_slice(&expected.stdout)?;
    let actual: Value = serde_json::from_slice(&actual.stdout)?;
    assert_eq!(actual, expected, "{argv:?}");
    Ok(())
}
#[test]
#[ignore = "requires HALIGWARD_LEASE_GO_ORACLE pointing to the built Go CLI"]
fn cli_flag_and_wire_oracle() -> TestResult {
    let go = std::env::var("HALIGWARD_LEASE_GO_ORACLE")?;
    let go = Path::new(&go);
    let rust = Path::new(env!("CARGO_BIN_EXE_haligward-lease"));
    let fixture = HttpFixture::new(|r| {
        let mut value = json!({"version":1,"type":"response","op":r.body["op"],"state":"ok","data":r.body["data"]});
        if let Some(id) = r
            .body
            .get("request_id")
            .or_else(|| r.body["data"].get("request_id"))
        {
            value["request_id"] = id.clone();
        }
        (200, value)
    })?;
    let root = tempfile::tempdir()?;
    let session = root.path().join("sessions.json");
    let cases = [
        args(&[
            "resource",
            "add",
            "--tag",
            "qa.pool",
            "--id",
            "qa-01",
            "--mode",
            "manual",
            "--requester-id",
            "opaque caller:<&> λ",
            "--json",
        ]),
        args(&["resource", "disable", "--id", "qa-01", "--json"]),
        args(&["resource", "enable", "--id", "qa-01", "--json"]),
        args(&[
            "resource",
            "recover",
            "--id",
            "qa-01",
            "--confirm-stopped",
            "--json",
        ]),
        args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--wait",
            "--wait-timeout",
            "1m",
            "--request-id",
            "oracle",
            "--json",
        ]),
        args(&["lease", "wait", "--request-id", "oracle", "--json"]),
        args(&["lease", "cancel", "--request-id", "oracle", "--json"]),
        args(&["lease", "status", "--request-id", "oracle", "--json"]),
        args(&[
            "lease",
            "release",
            "--id",
            "00000000000000000000000000000001",
            "--json",
        ]),
        args(&[
            "lease",
            "renew",
            "--id",
            "00000000000000000000000000000001",
            "--duration",
            "1s",
            "--json",
        ]),
        args(&[
            "lease",
            "evict",
            "--id",
            "00000000000000000000000000000001",
            "--reason",
            "preempt",
            "--json",
        ]),
        args(&[
            "pool",
            "configure",
            "--tag",
            "qa.pool",
            "--max-lease",
            "1m",
            "--max-total-lease",
            "4m",
            "--max-wait",
            "4h",
            "--priority",
            "2",
            "--max-active",
            "1",
            "--json",
        ]),
        args(&["eviction", "list", "--limit", "20", "--json"]),
        args(&[
            "rbac",
            "grant",
            "--subject",
            "oracle-user",
            "--role",
            "consumer",
            "--scope",
            "tag:qa.pool",
            "--json",
        ]),
        args(&[
            "rbac",
            "revoke",
            "--subject",
            "oracle-user",
            "--role",
            "consumer",
            "--scope",
            "tag:qa.pool",
            "--json",
        ]),
        args(&["rbac", "list", "--json"]),
        args(&["service", "status", "--json"]),
        args(&["queue", "status", "--tag", "qa.pool", "--json"]),
        args(&["history", "--limit", "20", "--json"]),
    ];
    for argv in cases {
        compare(go, rust, &argv, &fixture.url, &session)?;
        let mut missing = argv.clone();
        missing.retain(|s| s != "--json");
        // Plain service status selects the separate LaunchAgent lifecycle and is not an RPC refusal.
        if argv.first().map(String::as_str) != Some("service") {
            compare(go, rust, &missing, &fixture.url, &session)?;
        }
        for extra in [
            &["--json"][..],
            &["--unknown=private-value"],
            &["--unknown", "--request-id", "private-value"],
        ] {
            let mut a = argv.clone();
            a.extend(args(extra));
            compare(go, rust, &a, &fixture.url, &session)?;
        }
    }
    for argv in [
        args(&[
            "lease",
            "wait",
            "--request-id",
            "first",
            "--request-id",
            "second",
            "--json",
        ]),
        args(&[
            "lease",
            "status",
            "--request-id",
            "first",
            "--id",
            "00000000000000000000000000000001",
            "--json",
        ]),
        args(&["token", "issue", "--json"]),
        args(&["token", "verify", "--json"]),
        args(&["token", "keygen", "--json"]),
        args(&["serve", "--unknown=private-value"]),
    ] {
        compare(go, rust, &argv, &fixture.url, &session)?;
    }
    fixture.finish()
}
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn rust_cli(
    words: &[String],
    url: &str,
    token: &str,
    session: &Path,
) -> Result<(i32, Value), Box<dyn std::error::Error>> {
    let output = command(
        Path::new(env!("CARGO_BIN_EXE_haligward-lease")),
        words,
        url,
        token,
        session,
    )?;
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok((
        output.status.code().ok_or("signal termination")?,
        serde_json::from_slice(&output.stdout)?,
    ))
}
#[test]
#[ignore = "requires HALIGWARD_LEASE_GO_ORACLE; starts only an isolated ephemeral Go daemon"]
fn c1_http_and_unix_against_go_daemon() -> TestResult {
    let go = std::env::var("HALIGWARD_LEASE_GO_ORACLE")?;
    let go = Path::new(&go);
    let root = tempfile::Builder::new()
        .prefix("hl-oracle-")
        .tempdir_in("/tmp")?;
    let canonical = fs::canonicalize(root.path())?;
    let secret = canonical.join("hmac.secret");
    fs::write(&secret, b"conformance-fixture-secret-32bytes")?;
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
    let session = canonical.join("sessions.json");
    let mut tokens = Vec::new();
    for name in ["oracle-admin", "oracle-user"] {
        let output = command(
            go,
            &args(&[
                "token",
                "issue",
                "--sub",
                name,
                "--kind",
                "human",
                "--ttl",
                "1h",
                "--hmac-secret-file",
                secret.to_str().ok_or("path")?,
                "--json",
            ]),
            "",
            "",
            &session,
        )?;
        assert!(output.status.success());
        let value: Value = serde_json::from_slice(&output.stdout)?;
        tokens.push(
            value["data"]["token"]
                .as_str()
                .ok_or("token missing")?
                .to_owned(),
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    drop(listener);
    let url = format!("http://{addr}");
    let socket = canonical.join("service.sock");
    let mut cmd = Command::new(go);
    cmd.args([
        "serve",
        "--listen",
        &addr.to_string(),
        "--state-dir",
        canonical.join("state").to_str().ok_or("state")?,
        "--socket",
        socket.to_str().ok_or("socket")?,
        "--hmac-secret-file",
        secret.to_str().ok_or("secret")?,
        "--bootstrap-admin",
        "oracle-admin",
        "--auth-provider",
        "stub",
    ]);
    for suffix in [
        "AUTH_PROVIDER",
        "SEALLINK_SERVICE_ID",
        "SEALLINK_BOOTSTRAP_SUPERADMIN",
        "SEALLINK_STATE_FILE",
        "SUPERADMIN_TTL",
        "SESSION_TTL",
    ] {
        cmd.env_remove(format!("HALIGWARD_LEASE_{suffix}"));
    }
    let mut server = Server(cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if socket.exists() {
            break;
        }
        if server.0.try_wait()?.is_some() {
            return Err("isolated Go daemon failed".into());
        }
        if Instant::now() >= deadline {
            return Err("isolated Go daemon startup timeout".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let admin = tokens.first().ok_or("admin token")?;
    let user = tokens.get(1).ok_or("user token")?;
    let (code, unauth) = rust_cli(&args(&["service", "status", "--json"]), &url, "", &session)?;
    assert_eq!(code, 6);
    assert_eq!(unauth["code"], "unauthenticated");
    for words in [
        &[
            "rbac",
            "grant",
            "--subject",
            "oracle-user",
            "--role",
            "consumer",
            "--scope",
            "tag:qa.pool",
            "--json",
        ][..],
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual", "--json",
        ],
        &[
            "pool",
            "configure",
            "--tag",
            "qa.pool",
            "--max-lease",
            "1m",
            "--max-total-lease",
            "4m",
            "--max-active",
            "1",
            "--json",
        ],
    ] {
        let (code, r) = rust_cli(&args(words), &url, admin, &session)?;
        assert_eq!(code, 0, "{r}");
    }
    let (code, grant) = rust_cli(
        &args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--wait",
            "--wait-timeout",
            "1m",
            "--request-id",
            "oracle-acquire",
            "--json",
        ]),
        &url,
        user,
        &session,
    )?;
    assert_eq!(code, 0);
    assert_eq!(grant["state"], "granted");
    let lease = grant["data"]["lease"]["id"].as_str().ok_or("lease id")?;
    for (words, token, state) in [
        (
            args(&[
                "lease",
                "renew",
                "--id",
                lease,
                "--duration",
                "20s",
                "--json",
            ]),
            user,
            "renewed",
        ),
        (
            args(&[
                "lease", "evict", "--id", lease, "--reason", "preempt", "--json",
            ]),
            admin,
            "evicted",
        ),
        (
            args(&["eviction", "list", "--lease-id", lease, "--json"]),
            admin,
            "ok",
        ),
        (
            args(&["queue", "status", "--tag", "qa.pool", "--json"]),
            admin,
            "ok",
        ),
        (args(&["history", "--limit", "20", "--json"]), admin, "ok"),
    ] {
        let (code, r) = rust_cli(&words, &url, token, &session)?;
        assert_eq!(code, 0, "{r}");
        assert_eq!(r["state"], state);
    }
    let mut out = Vec::new();
    assert_eq!(
        run_at_socket(
            &args(&["service", "status", "--json"]),
            &mut out,
            &socket,
            admin,
            &Cancellation::new()
        ),
        0
    );
    let unix: Value = serde_json::from_slice(&out)?;
    let (code, http) = rust_cli(
        &args(&["service", "status", "--json"]),
        &url,
        admin,
        &session,
    )?;
    assert_eq!(code, 0);
    assert_eq!(unix, http);
    let (code, forbidden) = rust_cli(
        &args(&[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-02", "--mode", "manual", "--json",
        ]),
        &url,
        user,
        &session,
    )?;
    assert_eq!(code, 6);
    assert_eq!(forbidden["code"], "forbidden");
    Ok(())
}
