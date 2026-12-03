use crate::{
    flags::parse_flags,
    sso_auth_cmd::{SsoHttpClient, resolve_bearer, resolve_sso_url, text},
};
use serde_json::{Value, json};
use std::io::Write;
pub fn http_exit_code(status: u16) -> i32 {
    match status {
        401 | 403 => 6,
        404 => 3,
        400 => 2,
        409 => 5,
        _ => 1,
    }
}
fn diagnostic(err: &mut dyn Write, sub: &str, message: &str, code: i32) -> i32 {
    let _ = writeln!(err, "sso {sub}: {message}");
    code
}
pub fn run(
    args: &[String],
    base: &str,
    token: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("");
    if sub == "login" {
        let mut auth = vec!["login-sso".into()];
        auth.extend_from_slice(&args[1..]);
        return crate::sso_auth_cmd::run(&auth, base, token, out, err);
    }
    let mut rest = args.get(1..).unwrap_or(&[]);
    let mut positional = "";
    if matches!(sub, "approve" | "revoke") && rest.first().is_some_and(|v| !v.starts_with("--")) {
        positional = &rest[0];
        rest = &rest[1..];
    }
    let mut action = sub;
    if sub == "invite" {
        match rest.first().map(String::as_str).unwrap_or("") {
            "list" => {
                action = "invite list";
                rest = &rest[1..];
            }
            "revoke" => {
                action = "invite revoke";
                rest = &rest[1..];
            }
            "mint" => rest = &rest[1..],
            _ => {}
        }
    }
    let allowed: &[&str] = match action {
        "status" => &[],
        "list" | "identities" | "guests" => &["--role"],
        "approve" => &[
            "--name",
            "--sub",
            "--role",
            "--scope",
            "--project",
            "--level",
            "--dims",
        ],
        "revoke" => &["--name", "--sub", "--scope", "--project"],
        "invite list" => &["--scope", "--project"],
        "invite revoke" => &["--jti"],
        "invite" => &[
            "--scope",
            "--project",
            "--level",
            "--role-preset",
            "--role",
            "--target",
            "--ttl",
            "--dims",
            "--token",
        ],
        _ => {
            let _ = writeln!(
                err,
                "usage: haligward-lease sso <status|list|identities|guests|approve|invite|revoke|login> [flags]"
            );
            return 2;
        }
    };
    let mut allowed = allowed.to_vec();
    allowed.extend(["--url", "--session-file"]);
    let f = parse_flags(rest, &allowed, &["--json"]);
    if f.invalid {
        return diagnostic(err, action, "invalid flags", 2);
    }
    let url = resolve_sso_url(if f.has("--url") { f.get("--url") } else { base });
    if !crate::transport::valid_http_base_url(&url) {
        return diagnostic(err, action, "invalid URL", 2);
    }
    let mut body = json!({});
    let mut query = Vec::new();
    let scope = if f.has("--scope") {
        f.get("--scope")
    } else {
        f.get("--project")
    };
    if !scope.is_empty() {
        body["project_id"] = scope.into();
    }
    let (method, path) = match action {
        "status" => ("GET", "/v1/sso/status"),
        "list" | "identities" | "guests" => {
            let role = if f.has("--role") {
                f.get("--role")
            } else if action == "guests" {
                "guest"
            } else {
                ""
            };
            if !role.is_empty() {
                query.push(("role", role));
            }
            ("GET", "/v1/sso/identities")
        }
        "approve" | "revoke" => {
            let name = if f.has("--name") {
                f.get("--name")
            } else {
                positional
            };
            let subject = f.get("--sub");
            if name.is_empty() && subject.is_empty() {
                return diagnostic(err, action, "--name or --sub is required", 2);
            }
            if !name.is_empty() {
                body["name"] = name.into();
            }
            if !subject.is_empty() {
                body["sub"] = subject.into();
            }
            if action == "approve" {
                body["role"] = if f.has("--role") {
                    f.get("--role")
                } else {
                    "user"
                }
                .into();
                ("POST", "/v1/sso/approve")
            } else {
                ("POST", "/v1/sso/revoke")
            }
        }
        "invite list" => {
            if !scope.is_empty() {
                query.push(("project_id", scope));
            }
            ("GET", "/v1/sso/invites")
        }
        "invite revoke" => {
            let jti = f.get("--jti").trim();
            if jti.is_empty() {
                return diagnostic(err, action, "--jti is required", 2);
            }
            body["jti"] = jti.into();
            ("POST", "/v1/sso/invites/revoke")
        }
        _ => {
            for (flag, key) in [
                ("--role-preset", "role_preset"),
                ("--role", "role"),
                ("--target", "target_name"),
                ("--ttl", "ttl"),
                ("--token", "invite_token"),
            ] {
                if f.has(flag) {
                    body[key] = f.get(flag).into();
                }
            }
            ("POST", "/v1/sso/invites")
        }
    };
    if f.has("--level") {
        body["level"] = f.get("--level").into();
    }
    if f.has("--dims") {
        let dims = f
            .get("--dims")
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>();
        if !dims.is_empty() {
            body["dimensions"] = json!(dims);
        }
    }
    let (bearer, cached) = match resolve_bearer(&url, token, f.get("--session-file"), err) {
        Ok(pair) => pair,
        Err(e) => return diagnostic(err, action, e, 1),
    };
    if bearer.is_empty() {
        return diagnostic(
            err,
            action,
            "not authenticated (run: haligward-lease auth login-sso --name <id/...>)",
            6,
        );
    }
    crate::sso_auth_cmd::inspect_bearer(
        &url,
        &bearer,
        cached.as_ref(),
        &crate::transport::Cancellation::new(),
        err,
    );
    let result = SsoHttpClient::new(&url, &bearer).and_then(|c| {
        c.request(
            method,
            path,
            &query,
            if method == "GET" { None } else { Some(&body) },
        )
    });
    let (status, raw) = match result {
        Ok(r) => r,
        Err(e) => return diagnostic(err, action, e, 69),
    };
    if !(200..300).contains(&status) {
        return diagnostic(
            err,
            action,
            &format!("HTTP {status}"),
            http_exit_code(status),
        );
    }
    let value: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return diagnostic(err, action, "invalid HTTP JSON", 69),
    };
    if f.has("--json") || action.starts_with("invite") {
        return crate::cli::write_json(out, &value);
    }
    match action {
        "status" => {
            let _ = writeln!(
                out,
                "provider={} seallink={} service_id={} network={} caller_role={} identities={} guests={} invites={}",
                text(&value, "provider"),
                value["seallink_enabled"].as_bool().unwrap_or(false),
                text(&value, "service_id"),
                text(&value, "network"),
                text(&value, "caller_role"),
                value["identity_count"].as_i64().unwrap_or(0),
                value["guest_count"].as_i64().unwrap_or(0),
                value["invite_count"].as_i64().unwrap_or(0)
            );
        }
        "list" | "identities" | "guests" => {
            if let Some(ids) = value.get("identities").and_then(Value::as_array) {
                if ids.is_empty() {
                    let _ = writeln!(out, "no identities");
                }
                for id in ids {
                    let _ = writeln!(
                        out,
                        "{}\trole={}\tstate={}\tsub={}",
                        text(id, "name"),
                        text(id, "role"),
                        if id["disabled"].as_bool() == Some(true) {
                            "disabled"
                        } else {
                            "active"
                        },
                        text(id, "sub")
                    );
                }
            } else {
                return crate::cli::write_json(out, &value);
            }
        }
        "approve" if !text(&value["identity"], "name").is_empty() => {
            let id = &value["identity"];
            let _ = writeln!(
                out,
                "approved {} (role={}, sub={})",
                text(id, "name"),
                text(id, "role"),
                text(id, "sub")
            );
        }
        "revoke" if !text(&value, "action").is_empty() => {
            let id = &value["identity"];
            let _ = writeln!(
                out,
                "revoked {} (action={}, sub={})",
                text(id, "name"),
                text(&value, "action"),
                text(id, "sub")
            );
        }
        _ => return crate::cli::write_json(out, &value),
    }
    0
}
