#![cfg(not(miri))]
#![forbid(unsafe_code)]
mod common;
use common::{HttpFixture, TestResult, args};
use haligward_lease_cli::{
    cli::{build_request, extract_transport_flags, run_with_hooks},
    hooks::{ServeConfig, ServeHook, UnavailableHooks, parse_serve_config},
    service_lifecycle::{parse_install, validate_loopback_listen},
    service_ops::{self, BootoutOutcome, ServicePlatform},
    session_cache::{self, CachedSession},
    sso_admin_cmd, sso_auth_cmd,
    sso_auth_cmd::{LoginExecutor, SystemLogin},
    transport::{Cancellation, TransportClient, UnixClient, decode_response},
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixListener,
    },
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
fn run(a: &[String], url: &str, token: &str, cancel: &Cancellation) -> (i32, Vec<u8>, Vec<u8>) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with_hooks(
        a,
        &mut out,
        &mut err,
        url,
        token,
        cancel,
        &UnavailableHooks,
        &UnavailableHooks,
    );
    (code, out, err)
}
#[test]
fn rpc_validation_and_cancellation_precede_identity_io() -> TestResult {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let capture = seen.clone();
    let fixture = HttpFixture::new(move |r| {
        if let Ok(mut seen) = capture.lock() {
            seen.push(r.path.clone());
        }
        if r.path == "/auth/me" {
            (200, json!({"role":"superadmin"}))
        } else {
            (
                200,
                json!({"version":1,"type":"response","op":"service.status","state":"ok","data":{}}),
            )
        }
    })?;
    let cancel = Cancellation::new();
    let invalid = run(
        &args(&["lease", "request", "--json"]),
        &fixture.url,
        "slsso_fixture",
        &cancel,
    );
    assert_eq!(invalid.0, 2);
    assert!(seen.lock().map_err(|_| "poisoned")?.is_empty());
    cancel.cancel();
    let cancelled = run(
        &args(&["service", "status", "--json"]),
        &fixture.url,
        "slsso_fixture",
        &cancel,
    );
    assert_eq!(cancelled.0, 130);
    assert_eq!(
        serde_json::from_slice::<Value>(&cancelled.1)?["data"]["attempt_state"],
        "not_sent"
    );
    assert!(seen.lock().map_err(|_| "poisoned")?.is_empty());
    let valid = run(
        &args(&["service", "status", "--json"]),
        &fixture.url,
        "slsso_fixture",
        &Cancellation::new(),
    );
    assert_eq!(valid.0, 0);
    assert!(String::from_utf8_lossy(&valid.2).contains("SUPERADMIN"));
    assert_eq!(
        *seen.lock().map_err(|_| "poisoned")?,
        ["/auth/me", "/v1/rpc"]
    );
    fixture.finish()
}
#[test]
fn identity_probe_cancels_during_headers_and_body_without_rpc() -> TestResult {
    for headers in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", listener.local_addr()?);
        let cancel = Cancellation::new();
        let client_cancel = cancel.clone();
        let worker = thread::spawn(move || {
            run(
                &args(&["service", "status", "--json"]),
                &url,
                "slsso_fixture",
                &client_cancel,
            )
        });
        let (mut stream, _) = listener.accept()?;
        assert_eq!(common::read_request(&mut stream)?.path, "/auth/me");
        if headers {
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")?;
        }
        let start = Instant::now();
        cancel.cancel();
        let result = worker.join().map_err(|_| "client failed")?;
        assert_eq!(result.0, 130);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(
            serde_json::from_slice::<Value>(&result.1)?["data"]["attempt_state"],
            "not_sent"
        );
        listener.set_nonblocking(true)?;
        assert!(listener.accept().is_err());
    }
    Ok(())
}
#[test]
fn loopback_ports_and_install_ttls_are_strict() -> TestResult {
    for addr in ["127.0.0.1:0", "localhost:9110", "[::1]:65535"] {
        assert!(validate_loopback_listen(addr).is_ok());
    }
    for addr in [
        "127.0.0.1:9110@evil.test",
        "127.0.0.1:9110/admin",
        "localhost:notaport",
        "localhost:+1",
        "localhost:65536",
        "localhost:",
        "localhost:１２",
        "0.0.0.0:9110",
    ] {
        assert!(validate_loopback_listen(addr).is_err(), "{addr}");
    }
    let dir = tempfile::tempdir_in("/tmp")?;
    let home = dir.path().canonicalize()?;
    let bin = home.join("lease");
    fs::write(&bin, b"fixture")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    for flag in ["--superadmin-ttl", "--session-ttl"] {
        for (ttl, valid) in [
            ("1s", true),
            ("1.5s", true),
            ("999999999ns", false),
            ("0", false),
            ("-1s", false),
        ] {
            let a = args(&["--bin", bin.to_str().ok_or("path")?, flag, ttl]);
            assert_eq!(
                parse_install(&a, &home, |_| false).is_ok(),
                valid,
                "{flag} {ttl}"
            );
        }
    }
    Ok(())
}
#[test]
fn http_status_is_mapped_before_parsing_and_logout_accepts_empty_success() -> TestResult {
    for (status, expected) in [
        (400, 2),
        (401, 6),
        (403, 6),
        (404, 3),
        (409, 5),
        (500, 1),
        (200, 69),
    ] {
        let fixture = HttpFixture::raw(move |_| (status, b"not JSON".to_vec()))?;
        for sub in ["status", "redeem-invite", "logout"] {
            if sub == "logout" && status == 200 {
                continue;
            }
            let dir = tempfile::tempdir()?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
            let file = dir.path().join("sessions.json");
            let mut a = args(&[sub, "--session-file", file.to_str().ok_or("path")?]);
            if sub == "redeem-invite" {
                a.extend(args(&["--token", "invite"]));
            }
            let code = sso_auth_cmd::run(
                &a,
                &fixture.url,
                "fixture",
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(
                code,
                if sub == "logout" && status == 401 {
                    0
                } else {
                    expected
                },
                "{sub} {status}"
            );
        }
        assert_eq!(
            sso_admin_cmd::run(
                &args(&["status"]),
                &fixture.url,
                "fixture",
                &mut Vec::new(),
                &mut Vec::new()
            ),
            expected
        );
        fixture.finish()?;
    }
    for status in [200, 204] {
        let fixture = HttpFixture::raw(move |_| (status, Vec::new()))?;
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let file = dir.path().join("sessions.json");
        let path = file.to_str().ok_or("path")?;
        session_cache::save_cached_session(
            path,
            &fixture.url,
            CachedSession {
                token: "fixture".into(),
                ..Default::default()
            },
        )?;
        assert_eq!(
            sso_auth_cmd::run(
                &args(&["logout", "--json", "--session-file", path]),
                &fixture.url,
                "",
                &mut Vec::new(),
                &mut Vec::new()
            ),
            0
        );
        assert!(
            session_cache::load_cached_session(path, &fixture.url, session_cache::now_unix())?
                .is_none()
        );
        fixture.finish()?;
    }
    let fixture = HttpFixture::new(|_| (200, json!({"role":"user"})))?;
    assert_eq!(
        sso_auth_cmd::run(
            &args(&["status", "--json"]),
            &fixture.url,
            "fixture",
            &mut Vec::new(),
            &mut Vec::new()
        ),
        0
    );
    fixture.finish()
}
#[test]
fn leading_transport_flags_preserve_invite_tokens_and_socket_cache_is_rejected() -> TestResult {
    let fixture = HttpFixture::new(|r| {
        assert_eq!(
            r.headers.get("authorization").map(String::as_str),
            Some("Bearer session")
        );
        assert_eq!(r.body["invite_token"], "invitation");
        assert!(matches!(
            r.path.as_str(),
            "/v1/sso/invites" | "/auth/invites/redeem"
        ));
        (200, json!({"ok":true}))
    })?;
    for (family, sub) in [("sso", "invite"), ("auth", "redeem-invite")] {
        let a = args(&[
            "--url",
            &fixture.url,
            "--token",
            "session",
            family,
            sub,
            "--token",
            "invitation",
        ]);
        let (rest, _, token, _) = extract_transport_flags(&a, "", "")?;
        assert_eq!(token, "session");
        assert_eq!(rest, args(&[family, sub, "--token", "invitation"]));
        assert_eq!(run(&a, "", "", &Cancellation::new()).0, 0);
    }
    assert!(
        extract_transport_flags(
            &args(&["--token", "one", "--token", "two", "auth", "status"]),
            "",
            ""
        )
        .is_err()
    );
    let r = run(
        &args(&["rbac", "list", "--json", "--session-file", "fixture.json"]),
        "",
        "",
        &Cancellation::new(),
    );
    assert_eq!(r.0, 2);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.1)?["code"],
        "invalid_request"
    );
    fixture.finish()
}
struct Platform {
    healthy: bool,
    home: PathBuf,
}
impl ServicePlatform for Platform {
    fn os(&self) -> &str {
        "fixture"
    }
    fn uid(&self) -> u32 {
        1
    }
    fn home(&self) -> Result<PathBuf, &'static str> {
        Ok(self.home.clone())
    }
    fn launchctl(&self, _: &[&str]) -> Result<String, &'static str> {
        Err("must not launch")
    }
    fn bootout(&self, _: &str) -> BootoutOutcome {
        BootoutOutcome::Failed("must not launch".into())
    }
    fn health(&self, _: &str) -> Result<Value, &'static str> {
        if self.healthy {
            Ok(json!({"status":"ok"}))
        } else {
            Err("unhealthy")
        }
    }
}
#[test]
fn service_health_gates_credentials_and_identity_is_fetched_once() -> TestResult {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let capture = seen.clone();
    let fixture = HttpFixture::new(move |r| {
        if let Ok(mut seen) = capture.lock() {
            seen.push(r.path);
        }
        (200, json!({"role":"superadmin"}))
    })?;
    let dir = tempfile::tempdir()?;
    let mut p = Platform {
        healthy: false,
        home: dir.path().into(),
    };
    let mut err = Vec::new();
    assert_eq!(
        service_ops::run(
            &args(&["status", "--json"]),
            &fixture.url,
            "slsso_fixture",
            &mut Vec::new(),
            &mut err,
            &p
        ),
        69
    );
    assert!(seen.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(err.is_empty());
    p.healthy = true;
    assert_eq!(
        service_ops::run(
            &args(&["status", "--json"]),
            &fixture.url,
            "slsso_fixture",
            &mut Vec::new(),
            &mut err,
            &p
        ),
        0
    );
    assert_eq!(
        *seen.lock().map_err(|_| "poisoned")?,
        ["/auth/me", "/v1/status"]
    );
    assert!(String::from_utf8_lossy(&err).contains("SUPERADMIN"));
    fixture.finish()
}
struct ValidatingServe {
    accept: bool,
    validated: Cell<bool>,
    served: Cell<bool>,
}
impl ServeHook for ValidatingServe {
    fn validate(&self, c: &ServeConfig) -> Result<(), &'static str> {
        assert_eq!(c.get("hmac-secret-file"), "/fixture/missing-key");
        self.validated.set(true);
        if self.accept {
            Ok(())
        } else {
            Err("private adapter error")
        }
    }
    fn serve(&self, _: &ServeConfig, _: &Cancellation, _: &mut dyn Write) -> i32 {
        assert!(self.validated.get());
        self.served.set(true);
        0
    }
}
#[test]
fn serve_retains_paths_and_validates_before_startup() -> TestResult {
    // Missing files and FIFOs must not be opened while parsing flags.
    let dir = tempfile::tempdir()?;
    let fifo = dir.path().join("key");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR)?;
    let config = parse_serve_config(&args(&[
        "--webhook-secret-file",
        fifo.to_str().ok_or("path")?,
    ]))?;
    assert_eq!(
        config.get("webhook-secret-file"),
        fifo.to_str().ok_or("path")?
    );
    for accept in [false, true] {
        let hook = ValidatingServe {
            accept,
            validated: Cell::new(false),
            served: Cell::new(false),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with_hooks(
            &args(&["serve", "--hmac-secret-file", "/fixture/missing-key"]),
            &mut out,
            &mut err,
            "",
            "",
            &Cancellation::new(),
            &hook,
            &UnavailableHooks,
        );
        assert!(hook.validated.get());
        assert_eq!(hook.served.get(), accept);
        assert_eq!(code, if accept { 0 } else { 2 });
        assert!(err.is_empty());
        if !accept {
            assert_eq!(
                serde_json::from_slice::<Value>(&out)?["code"],
                "invalid_request"
            );
            assert!(!String::from_utf8_lossy(&out).contains("private"));
        }
    }
    Ok(())
}
#[test]
fn unix_frame_boundaries_include_optional_cr_and_preserve_buffered_events() -> TestResult {
    for (size, ending, valid) in [
        (65536, "\r\n", true),
        (65536, "\n", true),
        (65537, "\r\n", false),
        (65537, "\n", false),
        (65536, "", false),
    ] {
        let dir = tempfile::Builder::new().prefix("hl-").tempdir_in("/tmp")?;
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket)?;
        let request =
            build_request(&args(&["service", "status", "--json"]), false).map_err(|_| "request")?;
        let worker =
            thread::spawn(move || UnixClient::new(socket).exchange(&request, &Cancellation::new()));
        let (mut stream, _) = listener.accept()?;
        BufReader::new(stream.try_clone()?).read_line(&mut String::new())?;
        let mut frame =
            br#"{"version":1,"type":"response","op":"service.status","state":"ok","data":{}}"#
                .to_vec();
        frame.resize(size, b' ');
        frame.extend_from_slice(ending.as_bytes());
        stream.write_all(&frame)?;
        drop(stream);
        let response = worker.join().map_err(|_| "worker")?;
        assert_eq!(response.code.is_none(), valid, "{size} {ending:?}");
    }
    Ok(())
}
#[test]
fn invalid_sso_urls_fail_before_cache_resolution() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("bad-cache");
    fs::write(&file, b"invalid")?;
    let a = args(&["status", "--session-file", file.to_str().ok_or("path")?]);
    for url in [
        "file:///fixture",
        "https://user:secret@example.test",
        "http://example.test/#fragment",
        "://",
    ] {
        let mut err = Vec::new();
        assert_eq!(
            sso_admin_cmd::run(&a, url, "", &mut Vec::new(), &mut err),
            2
        );
        assert!(String::from_utf8_lossy(&err).contains("invalid URL"));
    }
    // A valid URL progresses to the (intentionally invalid) cache.
    assert_eq!(
        sso_admin_cmd::run(
            &a,
            "http://127.0.0.1:1",
            "",
            &mut Vec::new(),
            &mut Vec::new()
        ),
        1
    );
    Ok(())
}
#[test]
fn piped_login_is_bounded_status_fetches_once_and_redeem_validates_first() -> TestResult {
    assert_eq!(
        SystemLogin.login(
            "/bin/sh",
            &args(&["-c", "test -p /dev/fd/1 && printf slsso_fixture"])
        )?,
        b"slsso_fixture"
    );
    assert_eq!(
        SystemLogin
            .login("/bin/sh", &args(&["-c", "head -c 1048576 /dev/zero"]))?
            .len(),
        1 << 20
    );
    assert!(
        SystemLogin
            .login("/bin/sh", &args(&["-c", "head -c 1048577 /dev/zero"]))
            .is_err()
    );
    assert!(
        SystemLogin
            .login("/bin/sh", &args(&["-c", "printf secret; exit 1"]))
            .is_err()
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let capture = seen.clone();
    let fixture = HttpFixture::new(move |r| {
        if let Ok(mut seen) = capture.lock() {
            seen.push(r.path);
        }
        (200, json!({"role":"user"}))
    })?;
    for a in [
        args(&["redeem-invite"]),
        args(&["redeem-invite", "--token", "invite", "--token-stdin"]),
    ] {
        assert_eq!(
            sso_auth_cmd::run(
                &a,
                &fixture.url,
                "slsso_fixture",
                &mut Vec::new(),
                &mut Vec::new()
            ),
            2
        );
    }
    assert!(seen.lock().map_err(|_| "poisoned")?.is_empty());
    assert_eq!(
        sso_auth_cmd::run(
            &args(&["status", "--json"]),
            &fixture.url,
            "slsso_fixture",
            &mut Vec::new(),
            &mut Vec::new()
        ),
        0
    );
    assert_eq!(*seen.lock().map_err(|_| "poisoned")?, ["/auth/me"]);
    assert_eq!(
        sso_auth_cmd::run(
            &args(&["redeem-invite", "--token", "invite"]),
            &fixture.url,
            "slsso_fixture",
            &mut Vec::new(),
            &mut Vec::new()
        ),
        0
    );
    assert_eq!(
        *seen.lock().map_err(|_| "poisoned")?,
        ["/auth/me", "/auth/me", "/auth/invites/redeem"]
    );
    fixture.finish()
}
#[test]
fn empty_response_fields_and_special_cache_modes_are_rejected() -> TestResult {
    let request =
        build_request(&args(&["service", "status", "--json"]), false).map_err(|_| "request")?;
    let valid = json!({"version":1,"type":"response","op":"service.status","state":"ok","data":{}});
    assert!(decode_response(&serde_json::to_vec(&valid)?, &request, true).is_some());
    for field in ["request_id", "code"] {
        let mut value = valid.clone();
        value[field] = "".into();
        assert!(decode_response(&serde_json::to_vec(&value)?, &request, true).is_none());
        value[field] = "nonempty".into();
        assert!(decode_response(&serde_json::to_vec(&value)?, &request, true).is_some());
    }
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let file = dir.path().join("cache");
    fs::write(&file, b"{}")?;
    for (mode, valid) in [
        (0o600, true),
        (0o4600, false),
        (0o2600, false),
        (0o1600, false),
        (0o644, false),
    ] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode))?;
        assert_eq!(
            session_cache::check_session_file(&file).is_ok(),
            valid,
            "{mode:o}"
        );
    }
    let link = dir.path().join("link");
    symlink(&file, &link)?;
    assert!(session_cache::check_session_file(&link).is_err());
    Ok(())
}
#[test]
fn public_crate_artifacts_exclude_private_review_markers_and_core_dependency() -> TestResult {
    let root = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    assert!(root.join("src/lib.rs").is_file());
    assert!(!root.join("README.md").exists());
    for file in ["src/transport.rs", "tests/transport_contract.rs"] {
        let source = fs::read_to_string(root.join(file))?;
        for marker in [["LRL", "-08"].concat(), ["lrl", "08_"].concat()] {
            assert!(!source.contains(&marker));
        }
    }
    let manifest = fs::read_to_string(root.join("Cargo.toml"))?;
    assert!(manifest.contains("haligward-lease-wire"));
    assert!(!manifest.contains("haligward-lease-core"));
    Ok(())
}

#[test]
fn queued_and_terminal_frames_can_share_one_write() -> TestResult {
    let dir = tempfile::Builder::new().prefix("hl-").tempdir_in("/tmp")?;
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket)?;
    let request = build_request(
        &args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "10s",
            "--wait",
            "--wait-timeout",
            "30s",
            "--requester-id",
            "fixture",
            "--json",
        ]),
        false,
    )
    .map_err(|_| "request")?;
    let id = request.request_id.clone().ok_or("id")?;
    let worker =
        thread::spawn(move || UnixClient::new(socket).exchange(&request, &Cancellation::new()));
    let (mut stream, _) = listener.accept()?;
    BufReader::new(stream.try_clone()?).read_line(&mut String::new())?;
    let queued = json!({"version":1,"type":"response","op":"lease.acquire","request_id":id,"state":"queued","data":{}});
    let terminal = json!({"version":1,"type":"event","name":"request.timed_out","request_id":id,"sequence":1,"data":{"request":{"request_id":id,"state":"timed_out"},"lease":null,"resource":null}});
    stream.write_all(format!("{queued}\r\n{terminal}\r\n").as_bytes())?;
    let response = worker.join().map_err(|_| "worker")?;
    assert_eq!(response.code.as_deref(), Some("request_timed_out"));
    Ok(())
}
