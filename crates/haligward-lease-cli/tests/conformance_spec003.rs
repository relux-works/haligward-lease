#![cfg(not(miri))]
#![forbid(unsafe_code)]
mod common;
use common::{HttpFixture, TestResult, args};
use haligward_lease_cli::{
    service_lifecycle::*,
    service_ops::{self, BootoutOutcome, ServicePlatform},
    session_cache::*,
    sso_admin_cmd,
    sso_auth_cmd::{self, LoginExecutor},
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
struct Signer {
    token: RefCell<String>,
    calls: RefCell<Vec<Vec<String>>>,
}
impl LoginExecutor for Signer {
    fn login(&self, _: &str, a: &[String]) -> Result<Vec<u8>, &'static str> {
        self.calls.borrow_mut().push(a.to_vec());
        serde_json::to_vec(&json!({"token":*self.token.borrow()})).map_err(|_| "fixture error")
    }
}
#[test]
fn c3_05_login_cached_superadmin_daily_admin_logout() -> TestResult {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let capture = observed.clone();
    let expires = now_unix() + 1200;
    let fixture = HttpFixture::new(move |r| {
        let token = r.headers.get("authorization").cloned().unwrap_or_default();
        if let Ok(mut seen) = capture.lock() {
            seen.push(json!({"method":r.method,"path":r.path,"token":token,"body":r.body}));
        }
        match r.path.as_str() {
            "/healthz" => (
                200,
                json!({"status":"ok","auth":{"service_id":"haligward-lease.local"}}),
            ),
            "/auth/me" => {
                let (name, role) = if token == "Bearer slsso_super_fixture" {
                    ("id/owner", "superadmin")
                } else if token == "Bearer slsso_admin_fixture" {
                    ("id/owner.admin", "admin")
                } else {
                    return (401, json!({"code":"unauthenticated"}));
                };
                (
                    200,
                    json!({"sub":"fixture-subject","name":name,"role":role,"is_superadmin":role=="superadmin","session_expires_at":expires}),
                )
            }
            "/v1/sso/approve" => (
                200,
                json!({"identity":{"name":r.body["name"],"role":r.body["role"],"sub":"fixture-subject"}}),
            ),
            "/v1/sso/status" => (
                200,
                json!({"provider":"seallink","caller_role":"superadmin"}),
            ),
            "/v1/rpc" => (
                200,
                json!({"version":1,"type":"response","op":"service.status","state":"ok","data":{"pools":[],"counts":{"active_leases":0}}}),
            ),
            "/v1/auth/session" => (200, json!({"status":"logged_out"})),
            _ => (404, json!({"code":"not_found"})),
        }
    })?;
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let file = dir.path().join("sessions.json");
    let path = file.to_str().ok_or("invalid test path")?;
    let signer = Signer {
        token: RefCell::new("slsso_super_fixture".into()),
        calls: RefCell::new(vec![]),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let a = args(&[
        "login-sso",
        "--name",
        "id/owner",
        "--signer",
        "vaultward:owner/seallink-auth",
        "--signer-bin",
        "/fixture/bin/signer",
        "--registry",
        "http://127.0.0.1:1",
        "--key-dir",
        "/fixture/keys",
        "--session-file",
        path,
        "--json",
    ]);
    assert_eq!(
        sso_auth_cmd::run_with_executor(&a, &fixture.url, "", &mut out, &mut err, &signer),
        0
    );
    let login: Value = serde_json::from_slice(&out)?;
    assert_eq!(login["role"], "superadmin");
    assert!(login.get("token").is_none());
    assert!(String::from_utf8_lossy(&err).contains("WARNING [BREAK-GLASS SUPERADMIN]"));
    assert!(String::from_utf8_lossy(&err).contains("id/owner.admin"));
    assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
    let calls = signer.calls.borrow();
    let call = calls.first().ok_or("no signer call")?;
    for pair in [
        ["--signer", "vaultward:owner/seallink-auth"],
        ["--signer-bin", "/fixture/bin/signer"],
        ["--service-id", "haligward-lease.local"],
        ["--home", "/fixture/keys"],
    ] {
        assert!(call.windows(2).any(|w| w == pair));
    }
    assert!(call.contains(&"--print-token".into()));
    drop(calls);
    out.clear();
    err.clear();
    assert_eq!(
        sso_admin_cmd::run(
            &args(&[
                "approve",
                "--name",
                "id/owner.admin",
                "--role",
                "admin",
                "--session-file",
                path
            ]),
            &fixture.url,
            "",
            &mut out,
            &mut err
        ),
        0
    );
    assert!(String::from_utf8_lossy(&out).contains("approved id/owner.admin"));
    assert!(String::from_utf8_lossy(&err).contains("BREAK-GLASS SUPERADMIN"));
    // Plain service status --json must remain RPC, using the host-scoped cache.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_haligward-lease"))
        .args(["service", "status", "--json", "--url", &fixture.url])
        .env("HALIGWARD_LEASE_SESSION_FILE", path)
        .env("HALIGWARD_LEASE_TOKEN", "")
        .env("ARCHON_LEASE_TOKEN", "")
        .env("SWARMA_LEASE_TOKEN", "")
        .output()?;
    assert!(output.status.success());
    let rpc: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(rpc["op"], "service.status");
    assert!(String::from_utf8_lossy(&output.stderr).contains("BREAK-GLASS SUPERADMIN"));
    out.clear();
    err.clear();
    assert_eq!(
        sso_auth_cmd::run(
            &args(&["status", "--session-file", path, "--json"]),
            &fixture.url,
            "",
            &mut out,
            &mut err
        ),
        0
    );
    let status: Value = serde_json::from_slice(&out)?;
    assert_eq!(status["authenticated"], true);
    *signer.token.borrow_mut() = "slsso_admin_fixture".into();
    out.clear();
    err.clear();
    assert_eq!(
        sso_auth_cmd::run_with_executor(
            &args(&[
                "login-sso",
                "--name",
                "id/owner.admin",
                "--session-file",
                path
            ]),
            &fixture.url,
            "",
            &mut out,
            &mut err,
            &signer
        ),
        0
    );
    assert!(err.is_empty());
    out.clear();
    err.clear();
    assert_eq!(
        sso_auth_cmd::run(
            &args(&["logout", "--session-file", path, "--json"]),
            &fixture.url,
            "",
            &mut out,
            &mut err
        ),
        0
    );
    assert!(load_cached_session(path, &fixture.url, now_unix())?.is_none());
    let logout: Value = serde_json::from_slice(&out)?;
    assert_eq!(logout["revoked"], true);
    let seen = observed.lock().map_err(|_| "fixture poisoned")?;
    assert!(seen.iter().any(|r| r["path"] == "/v1/sso/approve"
        && r["body"]["name"] == "id/owner.admin"
        && r["body"]["role"] == "admin"
        && r["token"] == "Bearer slsso_super_fixture"));
    assert!(
        seen.iter()
            .any(|r| r["path"] == "/v1/auth/session" && r["method"] == "DELETE")
    );
    drop(seen);
    fixture.finish()
}
#[test]
fn cache_is_host_scoped_expiring_atomic_and_private() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("nested/sessions.json");
    let path = file.to_str().ok_or("path")?;
    let session = CachedSession {
        token: "fixture-token".into(),
        expires_at: 200,
        role: "admin".into(),
        ..CachedSession::default()
    };
    save_cached_session(path, " HTTPS://EXAMPLE.TEST/ ", session.clone())?;
    assert!(load_cached_session(path, "https://example.test", 199)?.is_some());
    assert!(load_cached_session(path, "https://example.test", 200)?.is_none());
    assert!(load_cached_session(path, "https://other.test", 199)?.is_none());
    save_cached_session(path, "https://other.test", session)?;
    assert_eq!(load_session_cache(&file)?.sessions.len(), 2);
    delete_cached_session(path, "https://example.test")?;
    assert_eq!(load_session_cache(&file)?.sessions.len(), 1);
    assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_dir(file.parent().ok_or("parent")?)?.count(), 1);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
    assert!(load_session_cache(&file).is_err());
    assert!(save_session_cache(&file, &SessionCache::default()).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    let link = dir.path().join("link.json");
    symlink(&file, &link)?;
    assert!(load_session_cache(&link).is_err());
    assert!(save_session_cache(&link, &SessionCache::default()).is_err());
    fs::write(&file, b"{\"schema\":\"unsupported\",\"sessions\":{}}")?;
    assert!(load_session_cache(&file).is_err());
    fs::write(
        &file,
        b"{\"schema\":\"haligward-lease-sessions/v1\",\"sessions\":{\"secret\":",
    )?;
    let error = load_session_cache(&file)
        .err()
        .ok_or("accepted invalid JSON")?;
    assert!(!error.to_string().contains("secret"));
    Ok(())
}
#[test]
fn warnings_have_ttl_and_daily_admin_guidance() {
    let mut s = CachedSession {
        role: " SUPERADMIN ".into(),
        name: "id/owner".into(),
        service_id: "fixture-service".into(),
        expires_at: 161,
        ..CachedSession::default()
    };
    assert_eq!(
        format_superadmin_warning(&s, 100),
        "WARNING [BREAK-GLASS SUPERADMIN]: acting as id/owner on fixture-service (expires in 2m). Switch to daily admin: haligward-lease auth login-sso --name id/owner.admin"
    );
    assert!(format_superadmin_warning(&s, 150).contains("expires in 11s"));
    assert!(format_superadmin_warning(&s, 161).contains("EXPIRED"));
    s.name = "id/owner.admin".into();
    assert!(format_superadmin_warning(&s, 100).ends_with("id/<owner>.admin"));
    s.role = "admin".into();
    assert!(format_superadmin_warning(&s, 100).is_empty());
}
#[test]
fn sso_administration_and_invite_routes() -> TestResult {
    let seen = Arc::new(Mutex::new(vec![]));
    let capture = seen.clone();
    let fixture = HttpFixture::new(move |r| {
        if let Ok(mut seen) = capture.lock() {
            seen.push(json!({"path":r.path,"method":r.method,"body":r.body}));
        }
        (200, json!({"ok":true,"identities":[]}))
    })?;
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let file = dir.path().join("sessions.json");
    let path = file.to_str().ok_or("path")?;
    save_cached_session(
        path,
        &fixture.url,
        CachedSession {
            token: "fixture-bearer".into(),
            role: "admin".into(),
            ..CachedSession::default()
        },
    )?;
    for words in [
        &["status"][..],
        &["list", "--role", "admin"],
        &["guests"],
        &[
            "approve",
            "id/owner.admin",
            "--role",
            "admin",
            "--scope",
            "tag:qa",
            "--level",
            "write",
            "--dims",
            "a, b,,",
        ],
        &["revoke", "--name", "id/owner.admin", "--project", "tag:qa"],
        &[
            "invite",
            "--scope",
            "tag:qa",
            "--role-preset",
            "consumer",
            "--target",
            "id/guest",
            "--ttl",
            "1h",
            "--token",
            "fixture-invite",
        ],
        &["invite", "list", "--project", "tag:qa"],
        &["invite", "revoke", "--jti", "fixture-jti"],
    ] {
        let mut a = args(words);
        a.extend(args(&["--session-file", path, "--json"]));
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            sso_admin_cmd::run(&a, &fixture.url, "", &mut out, &mut err),
            0,
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert!(err.is_empty());
        serde_json::from_slice::<Value>(&out)?;
    }
    let observed = seen.lock().map_err(|_| "poisoned")?;
    assert_eq!(observed.len(), 8);
    assert_eq!(observed[1]["path"], "/v1/sso/identities?role=admin");
    assert_eq!(observed[2]["path"], "/v1/sso/identities?role=guest");
    assert_eq!(
        observed[3]["body"],
        json!({"name":"id/owner.admin","role":"admin","project_id":"tag:qa","level":"write","dimensions":["a","b"]})
    );
    assert_eq!(observed[5]["body"]["invite_token"], "fixture-invite");
    assert_eq!(observed[6]["path"], "/v1/sso/invites?project_id=tag%3Aqa");
    assert_eq!(observed[7]["body"], json!({"jti":"fixture-jti"}));
    drop(observed);
    fixture.finish()
}
#[test]
fn explicit_superadmin_and_redeem_invite_warn_only_on_stderr() -> TestResult {
    let fixture = HttpFixture::new(|r| match r.path.as_str() {
        "/auth/me" => (200, json!({"name":"id/owner","role":"superadmin"})),
        "/auth/invites/redeem" if r.body == json!({"invite_token":"fixture-invite"}) => {
            (200, json!({"record":{"role":"user"}}))
        }
        _ => (404, json!({"code":"not_found"})),
    })?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        sso_auth_cmd::run(
            &args(&["redeem-invite", "--token", "fixture-invite", "--json"]),
            &fixture.url,
            "slsso_super_fixture",
            &mut out,
            &mut err
        ),
        0
    );
    serde_json::from_slice::<Value>(&out)?;
    assert!(String::from_utf8_lossy(&err).contains("BREAK-GLASS SUPERADMIN"));
    assert!(!String::from_utf8_lossy(&out).contains("WARNING"));
    fixture.finish()
}
struct Platform {
    root: PathBuf,
    os: &'static str,
    calls: RefCell<Vec<Vec<String>>>,
}
impl ServicePlatform for Platform {
    fn os(&self) -> &str {
        self.os
    }
    fn uid(&self) -> u32 {
        501
    }
    fn home(&self) -> Result<PathBuf, &'static str> {
        Ok(self.root.clone())
    }
    fn is_temp(&self, _: &Path) -> bool {
        false
    }
    fn launchctl(&self, a: &[&str]) -> Result<String, &'static str> {
        self.calls.borrow_mut().push(args(a));
        Ok("state = running\npid = 4242\n".into())
    }
    fn bootout(&self, target: &str) -> BootoutOutcome {
        self.calls.borrow_mut().push(args(&["bootout", target]));
        BootoutOutcome::Unloaded
    }
    fn health(&self, _: &str) -> Result<Value, &'static str> {
        Ok(
            json!({"status":"ok","ok":true,"auth":{"provider":"seallink","service_id":"haligward-lease.local"}}),
        )
    }
    fn probe_wait(&self) -> Duration {
        Duration::ZERO
    }
}
#[test]
fn c3_06_mocked_aqua_install_status_uninstall() -> TestResult {
    let root = tempfile::tempdir_in("/tmp")?;
    let bin = root.path().join(".local/bin/haligward-lease");
    fs::create_dir_all(bin.parent().ok_or("parent")?)?;
    fs::write(&bin, b"fixture executable")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    let p = Platform {
        root: root.path().canonicalize()?,
        os: "darwin",
        calls: RefCell::new(vec![]),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        service_ops::run(
            &args(&["install", "--dry-run", "--bootstrap-superadmin", "id/owner"]),
            "",
            "",
            &mut out,
            &mut err,
            &p
        ),
        0
    );
    assert!(p.calls.borrow().is_empty());
    let xml = String::from_utf8(out)?;
    for want in [
        "<string>works.relux.haligward-lease</string>",
        "<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>",
        "<string>127.0.0.1:9110</string>",
        "<string>--seallink-service-id</string>",
        "<string>id/owner</string>",
        "<string>20m</string>",
        "<string>8h</string>",
    ] {
        assert!(xml.contains(want), "missing {want}");
    }
    out = vec![];
    assert_eq!(
        service_ops::run(
            &args(&["install", "--json"]),
            "",
            "",
            &mut out,
            &mut err,
            &p
        ),
        0
    );
    let installed: Value = serde_json::from_slice(&out)?;
    assert_eq!(installed["healthy"], true);
    let plist = root.path().join("Library/LaunchAgents").join(PLIST_NAME);
    assert!(plist.is_file());
    assert_eq!(fs::metadata(&plist)?.permissions().mode() & 0o777, 0o644);
    let calls = p.calls.borrow();
    assert_eq!(
        calls[0],
        args(&["bootout", "gui/501/works.relux.haligward-lease"])
    );
    assert_eq!(calls[1][0], "bootstrap");
    assert_eq!(
        calls[2],
        args(&["kickstart", "-k", "gui/501/works.relux.haligward-lease"])
    );
    drop(calls);
    out.clear();
    assert_eq!(
        service_ops::run(
            &args(&["status", "--launchd", "--json"]),
            "http://127.0.0.1:1",
            "fixture-bearer",
            &mut out,
            &mut err,
            &p
        ),
        0
    );
    let status: Value = serde_json::from_slice(&out)?;
    assert_eq!(status["installed"], true);
    assert_eq!(status["launchctl"]["pid"], 4242);
    out.clear();
    assert_eq!(
        service_ops::run(
            &args(&["uninstall", "--json"]),
            "",
            "",
            &mut out,
            &mut err,
            &p
        ),
        0
    );
    assert!(!plist.exists());
    assert_eq!(serde_json::from_slice::<Value>(&out)?["removed"], true);
    let p = Platform { os: "linux", ..p };
    assert_eq!(
        service_ops::run(&args(&["install"]), "", "", &mut out, &mut err, &p),
        1
    );
    assert_eq!(
        service_ops::run(&args(&["uninstall"]), "", "", &mut out, &mut err, &p),
        1
    );
    Ok(())
}
#[test]
fn unsafe_binary_paths_and_nonloopback_listen_refuse() -> TestResult {
    let root = tempfile::tempdir()?;
    let bin = root.path().join("lease");
    fs::write(&bin, b"fixture")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    assert!(validate_installed_binary(&bin, false, |_| false).is_ok());
    assert!(validate_installed_binary(&bin, false, |_| true).is_err());
    assert!(validate_installed_binary(&bin, true, |_| true).is_ok());
    let link = root.path().join("link");
    symlink(&bin, &link)?;
    assert!(validate_installed_binary(&link, false, |_| false).is_err());
    assert!(validate_installed_binary(&link, true, |_| false).is_ok());
    fs::create_dir(root.path().join(".git"))?;
    assert!(validate_installed_binary(&bin, false, |_| false).is_err());
    assert!(validate_installed_binary(&bin, true, |_| false).is_ok());
    for mode in [0o644, 0o775, 0o757, 0o777] {
        fs::set_permissions(&bin, fs::Permissions::from_mode(mode))?;
        assert!(validate_installed_binary(&bin, true, |_| false).is_err());
    }
    for listen in [
        "127.0.0.1:9110",
        "localhost:9110",
        "[::1]:9110",
        "127.1.2.3:0",
    ] {
        assert!(validate_loopback_listen(listen).is_ok());
    }
    for listen in [
        "0.0.0.0:9110",
        "[::]:9110",
        "example.test:9110",
        ":9110",
        "127.0.0.1",
        "127.0.0.1:",
    ] {
        assert!(validate_loopback_listen(listen).is_err());
    }
    for path in [
        "/tmp/a",
        "/private/tmp/a",
        "/var/tmp/a",
        "/private/var/folders/a",
    ] {
        assert!(is_temp_path(Path::new(path)));
    }
    Ok(())
}
#[test]
fn service_status_rpc_compatibility_is_explicit() {
    assert!(!service_ops::is_lifecycle(&args(&[
        "service", "status", "--json"
    ])));
    for flags in [
        &[][..],
        &["--json", "--launchd"],
        &["--json", "--plist=test"],
        &["--json", "--listen", "127.0.0.1:0"],
        &["--json", "--session-file", "test"],
    ] {
        let mut a = args(&["service", "status"]);
        a.extend(args(flags));
        assert!(service_ops::is_lifecycle(&a));
    }
}
