use crate::{
    flags::{Flags, parse_flags},
    session_cache::{self, CachedSession},
    transport::{endpoint_url, valid_http_base_url},
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn resolve_sso_url(base: &str) -> String {
    let base = if base.trim().is_empty() {
        crate::cli::env_value("URL")
    } else {
        base.trim().into()
    };
    if base.is_empty() {
        "http://127.0.0.1:9110".into()
    } else {
        base.trim_end_matches('/').into()
    }
}
pub struct SsoHttpClient {
    base: String,
    token: String,
    client: reqwest::blocking::Client,
}
impl SsoHttpClient {
    pub fn new(base: &str, token: &str) -> Result<Self, &'static str> {
        Self::with_timeout(base, token, Duration::from_secs(30))
    }
    pub fn with_timeout(base: &str, token: &str, timeout: Duration) -> Result<Self, &'static str> {
        if !valid_http_base_url(base) {
            return Err("invalid URL");
        }
        haligward_lease_server::tls::ensure_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .build()
            .map_err(|_| "HTTP client unavailable")?;
        Ok(Self {
            base: base.trim().trim_end_matches('/').into(),
            token: token.trim().into(),
            client,
        })
    }
    pub fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        input: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), &'static str> {
        let mut url = endpoint_url(&self.base, path).map_err(|_| "invalid URL")?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let method =
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| "invalid HTTP method")?;
        let mut request = self.client.request(method, url);
        if !self.token.is_empty() {
            request = request.bearer_auth(&self.token);
        }
        if let Some(input) = input {
            request = request.json(input);
        }
        let response = request.send().map_err(|_| "HTTP request failed")?;
        let status = response.status().as_u16();
        let mut raw = Vec::new();
        response
            .take((4 << 20) + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "HTTP response failed")?;
        if raw.len() > 4 << 20 {
            return Err("HTTP response too large");
        }
        Ok((status, raw))
    }
}
pub(crate) fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").into()
}
pub fn session_from_me(url: &str, token: &str, me: &Value) -> CachedSession {
    let role = if me.get("is_superadmin").and_then(Value::as_bool) == Some(true)
        && text(me, "role").is_empty()
    {
        "superadmin".into()
    } else {
        text(me, "role")
    };
    CachedSession {
        host_url: url.into(),
        token: token.into(),
        sub: text(me, "sub"),
        name: text(me, "name"),
        role,
        expires_at: me
            .get("session_expires_at")
            .and_then(Value::as_i64)
            .filter(|n| *n != 0)
            .or_else(|| me.get("expires_at").and_then(Value::as_i64))
            .unwrap_or(0),
        ..CachedSession::default()
    }
}
pub fn resolve_bearer(
    url: &str,
    explicit: &str,
    file: &str,
    stderr: &mut dyn Write,
) -> Result<(String, Option<CachedSession>), &'static str> {
    if !explicit.trim().is_empty() {
        let token = explicit.trim().to_owned();
        return Ok((token, None));
    }
    let cached = session_cache::load_cached_session(file, url, session_cache::now_unix())
        .map_err(|_| "unsafe or invalid session cache")?;
    if let Some(ref s) = cached {
        session_cache::warn(s, stderr);
    }
    Ok((
        cached.as_ref().map(|s| s.token.clone()).unwrap_or_default(),
        cached,
    ))
}
/// Role inspection is separate from local credential resolution so callers can
/// validate the complete operation and check cancellation before network I/O.
pub(crate) fn inspect_bearer(
    url: &str,
    token: &str,
    cached: Option<&CachedSession>,
    cancellation: &crate::transport::Cancellation,
    stderr: &mut dyn Write,
) {
    if cached.is_none()
        && token.starts_with("slsso_")
        && let Some(me) = crate::transport::inspect_identity(url, token, cancellation)
    {
        session_cache::warn(&session_from_me(url, token, &me), stderr);
    }
}
pub trait LoginExecutor {
    fn login(&self, bin: &str, args: &[String]) -> Result<Vec<u8>, &'static str>;
}
pub struct SystemLogin;
impl LoginExecutor for SystemLogin {
    fn login(&self, bin: &str, args: &[String]) -> Result<Vec<u8>, &'static str> {
        let mut child = Command::new(bin)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "seallink-sso login failed")?;
        let result = (|| {
            let mut output = child.stdout.take().ok_or("seallink-sso login failed")?;
            use nix::fcntl::{FcntlArg, OFlag, fcntl};
            fcntl(&output, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
                .map_err(|_| "seallink-sso login failed")?;
            let deadline = Instant::now() + Duration::from_secs(120);
            let mut raw = Vec::new();
            let mut eof = false;
            loop {
                let mut chunk = [0; 8192];
                match output.read(&mut chunk) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if raw.len() + n > 1 << 20 {
                            return Err("seallink-sso returned invalid session token");
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err("seallink-sso login failed"),
                }
                match child.try_wait() {
                    Ok(Some(status)) if !status.success() => {
                        return Err("seallink-sso login failed");
                    }
                    Ok(Some(_)) if eof => return Ok(raw),
                    Err(_) => return Err("seallink-sso login failed"),
                    _ => {}
                }
                if Instant::now() >= deadline {
                    return Err("seallink-sso login failed");
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        })();
        if result.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        result
    }
}
pub fn run(
    args: &[String],
    base: &str,
    token: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    run_with_executor(args, base, token, out, err, &SystemLogin)
}
pub fn run_with_executor(
    args: &[String],
    base: &str,
    token: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
    executor: &dyn LoginExecutor,
) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (values, bools): (&[&str], &[&str]) = match sub {
        "login-sso" | "sso-login" => (
            &[
                "--name",
                "--service-id",
                "--invite",
                "--bin",
                "--key-dir",
                "--registry",
                "--signer",
                "--signer-bin",
                "--session-file",
                "--url",
            ],
            &["--json"],
        ),
        "status" | "logout" => (&["--url", "--session-file"], &["--json"]),
        "redeem-invite" => (
            &["--token", "--url", "--session-file"],
            &["--token-stdin", "--json"],
        ),
        _ => {
            let _ = writeln!(
                err,
                "usage: haligward-lease auth <login-sso|status|logout|redeem-invite> [flags]"
            );
            return 2;
        }
    };
    let flags = parse_flags(&args[1..], values, bools);
    if flags.invalid {
        return diagnostic(err, sub, "invalid flags", 2);
    }
    let url = resolve_sso_url(if flags.has("--url") {
        flags.get("--url")
    } else {
        base
    });
    if !valid_http_base_url(&url) {
        return diagnostic(err, sub, "invalid URL", 2);
    }
    if matches!(sub, "login-sso" | "sso-login") {
        return login_sso(&flags, &url, out, err, executor);
    }
    let mut invite = String::new();
    if sub == "redeem-invite" {
        invite = flags.get("--token").trim().to_owned();
        if flags.has("--token-stdin") {
            if !invite.is_empty() {
                return diagnostic(
                    err,
                    sub,
                    "pass either --token or --token-stdin, not both",
                    2,
                );
            }
            let mut raw = String::new();
            if std::io::stdin()
                .take(1 << 20)
                .read_to_string(&mut raw)
                .is_err()
            {
                return diagnostic(err, sub, "read stdin failed", 1);
            }
            invite = raw.trim().into();
        }
        if invite.is_empty() {
            return diagnostic(err, sub, "--token or --token-stdin is required", 2);
        }
    }
    let file = flags.get("--session-file");
    let (bearer, cached) = match resolve_bearer(&url, token, file, err) {
        Ok(r) => r,
        Err(e) => return diagnostic(err, sub, e, 1),
    };
    if sub == "status" && bearer.is_empty() {
        if flags.has("--json") {
            crate::cli::write_json(out, &json!({"authenticated":false,"url":url}));
        } else {
            let _ = writeln!(
                out,
                "not authenticated on {url} (run: haligward-lease auth login-sso --name <id/...>)"
            );
        }
        return 6;
    }
    if sub == "logout" && bearer.is_empty() {
        return logout_local(file, &url, false, flags.has("--json"), out, err);
    }
    let client = match SsoHttpClient::new(&url, &bearer) {
        Ok(c) => c,
        Err(e) => return diagnostic(err, sub, e, 69),
    };
    let (method, path, body) = match sub {
        "status" => ("GET", "/auth/me", None),
        "logout" => ("DELETE", "/v1/auth/session", None),
        _ => {
            if bearer.is_empty() {
                return diagnostic(
                    err,
                    sub,
                    "session bearer required; run haligward-lease auth login-sso first",
                    6,
                );
            }
            (
                "POST",
                "/auth/invites/redeem",
                Some(json!({"invite_token":invite})),
            )
        }
    };
    if sub != "status" {
        inspect_bearer(
            &url,
            &bearer,
            cached.as_ref(),
            &crate::transport::Cancellation::new(),
            err,
        );
    }
    let (status, raw) = match client.request(method, path, &[], body.as_ref()) {
        Ok(v) => v,
        Err(e) => return diagnostic(err, sub, e, 69),
    };
    if sub == "logout" {
        if !(200..300).contains(&status) && status != 401 {
            return diagnostic(
                err,
                sub,
                "session revocation failed",
                crate::sso_admin_cmd::http_exit_code(status),
            );
        }
        return logout_local(
            file,
            &url,
            (200..300).contains(&status),
            flags.has("--json"),
            out,
            err,
        );
    }
    if !(200..300).contains(&status) {
        return diagnostic(
            err,
            sub,
            "authentication request refused",
            crate::sso_admin_cmd::http_exit_code(status),
        );
    }
    let mut value: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return diagnostic(err, sub, "invalid HTTP JSON", 69),
    };
    if sub == "status" {
        if cached.is_none() {
            session_cache::warn(&session_from_me(&url, &bearer, &value), err);
        }
        if flags.has("--json") {
            let Some(obj) = value.as_object_mut() else {
                return diagnostic(err, sub, "invalid identity JSON", 1);
            };
            obj.insert("authenticated".into(), true.into());
            obj.insert("url".into(), url.into());
        } else {
            let _ = writeln!(
                out,
                "authenticated as {} (role={}, sub={}, url={url})",
                text(&value, "name"),
                text(&value, "role"),
                text(&value, "sub")
            );
            return 0;
        }
    }
    crate::cli::write_json(out, &value)
}
pub(crate) fn diagnostic(err: &mut dyn Write, sub: &str, message: &str, code: i32) -> i32 {
    let _ = writeln!(err, "auth {sub}: {message}");
    code
}
fn logout_local(
    file: &str,
    url: &str,
    revoked: bool,
    json_out: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if session_cache::delete_cached_session(file, url).is_err() {
        return diagnostic(err, "logout", "clear session cache failed", 1);
    }
    if json_out {
        crate::cli::write_json(
            out,
            &json!({"ok":true,"status":"logged_out","revoked":revoked,"url":url}),
        )
    } else {
        let _ = writeln!(out, "logged out from {url}");
        0
    }
}
fn login_sso(
    f: &Flags,
    url: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
    executor: &dyn LoginExecutor,
) -> i32 {
    if f.get("--name").trim().is_empty() {
        return diagnostic(err, "login-sso", "--name is required", 1);
    }
    let mut service_id = f.get("--service-id").trim().to_owned();
    if service_id.is_empty() {
        let result =
            SsoHttpClient::new(url, "").and_then(|c| c.request("GET", "/healthz", &[], None));
        let Ok((status, raw)) = result else {
            return diagnostic(err, "login-sso", "healthz probe failed", 1);
        };
        if !(200..300).contains(&status) {
            return diagnostic(
                err,
                "login-sso",
                "healthz probe refused",
                crate::sso_admin_cmd::http_exit_code(status),
            );
        }
        let Ok(health) = serde_json::from_slice::<Value>(&raw) else {
            return diagnostic(err, "login-sso", "invalid HTTP JSON", 69);
        };
        service_id = health
            .get("auth")
            .map(|v| text(v, "service_id"))
            .unwrap_or_default();
        if service_id.trim().is_empty() {
            return diagnostic(
                err,
                "login-sso",
                "healthz auth.service_id is empty; pass --service-id explicitly",
                1,
            );
        }
    }
    let mut bin = f.get("--bin").trim().to_owned();
    if bin.is_empty() {
        bin = haligward_lease_wire::first_non_empty_env(&[
            "HALIGWARD_LEASE_SEALLINK_BIN",
            "SEALLINK_SSO_BIN",
        ])
        .unwrap_or_else(|| "seallink-sso".into());
    }
    let mut args = vec![
        "login".into(),
        "--name".into(),
        f.get("--name").into(),
        "--service".into(),
        url.into(),
        "--service-id".into(),
        service_id.clone(),
        "--print-token".into(),
    ];
    for (source, dest) in [
        ("--invite", "--invite"),
        ("--key-dir", "--home"),
        ("--registry", "--registry"),
        ("--signer", "--signer"),
        ("--signer-bin", "--signer-bin"),
    ] {
        if f.has(source) {
            args.extend([dest.into(), f.get(source).into()]);
        }
    }
    let raw = match executor.login(&bin, &args) {
        Ok(r) => r,
        Err(e) => return diagnostic(err, "login-sso", e, 1),
    };
    let Ok(raw) = String::from_utf8(raw) else {
        return diagnostic(err, "login-sso", "invalid session token", 1);
    };
    let token = if raw.trim().starts_with('{') {
        serde_json::from_str::<Value>(&raw)
            .map(|v| text(&v, "token"))
            .unwrap_or_default()
    } else {
        raw.trim().to_owned()
    };
    let token = token.trim();
    if token.is_empty()
        || token
            .chars()
            .any(|c| c.is_whitespace() || "{}[]\"".contains(c))
    {
        return diagnostic(err, "login-sso", "invalid session token", 1);
    }
    let result =
        SsoHttpClient::new(url, token).and_then(|c| c.request("GET", "/auth/me", &[], None));
    let (status, raw) = match result {
        Ok(r) => r,
        Err(e) => return diagnostic(err, "login-sso", e, 1),
    };
    if !(200..300).contains(&status) {
        return diagnostic(
            err,
            "login-sso",
            "session verification refused",
            crate::sso_admin_cmd::http_exit_code(status),
        );
    }
    let Ok(me) = serde_json::from_slice::<Value>(&raw) else {
        return diagnostic(err, "login-sso", "invalid HTTP JSON", 69);
    };
    if !me.is_object() {
        return diagnostic(err, "login-sso", "invalid identity JSON", 1);
    }
    let mut cached = session_from_me(url, token, &me);
    cached.service_id = service_id.clone();
    if cached.name.is_empty() {
        cached.name = f.get("--name").into();
    }
    if session_cache::save_cached_session(f.get("--session-file"), url, cached.clone()).is_err() {
        return diagnostic(err, "login-sso", "save session cache failed", 1);
    }
    session_cache::warn(&cached, err);
    if f.has("--json") {
        let mut value = json!({"ok":true,"name":cached.name,"sub":cached.sub,"role":cached.role,"service_id":service_id,"url":url});
        if cached.expires_at > 0 {
            value["expires_at"] = cached.expires_at.into();
        }
        crate::cli::write_json(out, &value)
    } else {
        let _ = writeln!(
            out,
            "logged in as {} (role={}, service_id={service_id}, url={url})",
            cached.name, cached.role
        );
        0
    }
}
