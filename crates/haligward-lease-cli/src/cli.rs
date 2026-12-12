use crate::{
    flags::{Flags, parse_flags},
    hooks::{ServeHook, TokenHook},
    transport::{Cancellation, HttpClient, TransportClient, UnixClient},
};
use haligward_lease_wire::*;
use serde_json::{Map, Value};
use std::{io::Write, path::Path};

pub fn env_value(suffix: &str) -> String {
    let keys = [
        format!("HALIGWARD_LEASE_{suffix}"),
        format!("ARCHON_LEASE_{suffix}"),
        format!("SWARMA_LEASE_{suffix}"),
    ];
    first_non_empty_env(&keys.iter().map(String::as_str).collect::<Vec<_>>()).unwrap_or_default()
}
pub fn new_request_id() -> Result<String, &'static str> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "storage_unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn error(op: &str, id: Option<String>, code: &str) -> WireResponse {
    WireResponse::err(op, id, code, Map::new())
}
// Go's encoding/json escapes HTML characters and Unicode line separators in JSON strings.
// Preserve those bytes as well as the shared WireResponse field order.
fn json_line(value: &impl serde::Serialize) -> Result<Vec<u8>, serde_json::Error> {
    let encoded = serde_json::to_string(value)?;
    let escaped = encoded
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let mut raw = escaped.into_bytes();
    raw.push(b'\n');
    Ok(raw)
}
pub fn write_response(out: &mut dyn Write, response: &WireResponse) -> i32 {
    let Ok(raw) = json_line(response) else {
        return 69;
    };
    if out.write_all(&raw).is_err() {
        return 69;
    }
    cli_exit_status_for_code(response.code.as_deref().unwrap_or(""))
}
pub(crate) fn write_json(out: &mut dyn Write, value: &Value) -> i32 {
    match json_line(value) {
        Ok(raw) if out.write_all(&raw).is_ok() => 0,
        _ => 69,
    }
}
fn requester(
    f: &Flags,
    data: &mut Map<String, Value>,
    has_token: bool,
) -> Result<(), &'static str> {
    if f.has("--requester-id") {
        if !valid_requester_id(f.get("--requester-id")) {
            return Err("invalid_requester_id");
        }
        data.insert("requester_id".into(), f.get("--requester-id").into());
    } else if !has_token {
        return Err("invalid_requester_id");
    }
    Ok(())
}
fn require(
    value: &str,
    valid: fn(&str) -> bool,
    code: &'static str,
) -> Result<Value, &'static str> {
    if valid(value) {
        Ok(value.into())
    } else {
        Err(code)
    }
}
fn duration(value: &str, code: &'static str) -> Result<Value, &'static str> {
    parse_cli_duration(value).map(Value::from).map_err(|_| code)
}
fn integer(value: &str, min: i64, max: i64) -> Result<Value, &'static str> {
    let n = value.parse::<i64>().map_err(|_| "invalid_request")?;
    if n < min || n > max {
        return Err("invalid_request");
    }
    Ok(n.into())
}
/// Builds a validated native RPC request without opening a transport or reflecting rejected values.
pub fn build_request(args: &[String], has_token: bool) -> Result<WireRequest, Box<WireResponse>> {
    let a = args.first().map(String::as_str).unwrap_or("");
    let b = args.get(1).map(String::as_str).unwrap_or("");
    let (op, values, bools): (&str, &[&str], &[&str]) = match (a, b) {
        ("resource", "add") => (
            "resource.add",
            &["--tag", "--id", "--mode", "--requester-id", "--class"],
            &["--json"],
        ),
        ("resource", "disable" | "enable") => (
            if b == "disable" {
                "resource.disable"
            } else {
                "resource.enable"
            },
            &["--id", "--requester-id"],
            &["--json"],
        ),
        ("resource", "recover") => (
            "resource.recover",
            &["--id", "--requester-id"],
            &["--confirm-stopped", "--json"],
        ),
        ("lease", "request") => (
            "lease.acquire",
            &[
                "--tag",
                "--duration",
                "--wait-timeout",
                "--request-id",
                "--requester-id",
                "--notify-webhook",
                "--notify-sanctuary-holder",
                "--notify-sanctuary-supervisor",
                "--notify-callback",
            ],
            &["--wait", "--no-wait", "--json"],
        ),
        ("lease", "wait" | "cancel") => (
            if b == "wait" {
                "lease.wait"
            } else {
                "lease.cancel"
            },
            &["--request-id"],
            &["--json"],
        ),
        ("lease", "release") => ("lease.release", &["--id"], &["--json"]),
        ("lease", "renew") => (
            "lease.renew",
            &["--id", "--duration", "--requester-id"],
            &["--json"],
        ),
        ("lease", "evict") => (
            "lease.evict",
            &["--id", "--requester-id", "--reason"],
            &["--json"],
        ),
        ("pool", "configure") => (
            "pool.configure",
            &[
                "--tag",
                "--requester-id",
                "--max-lease",
                "--max-total-lease",
                "--max-wait",
                "--priority",
                "--max-active",
                "--default-webhook",
                "--default-supervisor",
                "--default-callback",
            ],
            &["--json"],
        ),
        ("eviction", "list") => ("eviction.list", &["--lease-id", "--limit"], &["--json"]),
        ("rbac", "grant" | "revoke") => (
            if b == "grant" {
                "rbac.grant"
            } else {
                "rbac.revoke"
            },
            &["--subject", "--role", "--scope", "--requester-id"],
            &["--json"],
        ),
        ("rbac", "list") => ("rbac.list", &["--subject", "--scope"], &["--json"]),
        ("lease", "status") => ("lease.status", &["--request-id", "--id"], &["--json"]),
        ("service", "status") => ("service.status", &[], &["--json"]),
        ("queue", "status") => ("queue.status", &["--tag", "--class"], &["--json"]),
        ("history", _) if args.len() >= 2 => {
            ("audit.list", &["--limit", "--before-sequence"], &["--json"])
        }
        _ => return Err(Box::new(error("cli", None, "invalid_request"))),
    };
    let f = parse_flags(&args[if a == "history" { 1 } else { 2 }..], values, bools);
    let safe_id = if (is_key_operation(op) || (op == "lease.status" && !f.has("--id")))
        && !f.ambiguous.contains("--request-id")
        && valid_request_id(f.get("--request-id"))
    {
        Some(f.get("--request-id").into())
    } else {
        None
    };
    let needs_caller = op_accepts_requester_id(op) && op != "lease.renew";
    if f.invalid && needs_caller && f.has("--requester-id") && f.get("--requester-id").is_empty() {
        return Err(Box::new(error(op, safe_id, "invalid_requester_id")));
    }
    if f.invalid || !f.has("--json") {
        return Err(Box::new(error(op, safe_id, "invalid_request")));
    }
    let mut request = WireRequest {
        version: 1,
        msg_type: "request".into(),
        op: op.into(),
        request_id: None,
        auth_token: None,
        data: Map::new(),
    };
    let result = (|| -> Result<(), &'static str> {
        let d = &mut request.data;
        match op {
            "resource.add" | "resource.disable" | "resource.enable" | "resource.recover" => {
                requester(&f, d, has_token)?;
                if op == "resource.add" {
                    d.insert(
                        "tag".into(),
                        require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                    );
                }
                d.insert(
                    "resource_id".into(),
                    require(
                        f.get("--id"),
                        valid_tag_or_resource_id,
                        "invalid_resource_id",
                    )?,
                );
                if op == "resource.add" {
                    if !matches!(f.get("--mode"), "manual" | "command") {
                        return Err("invalid_pool_mode");
                    }
                    d.insert("mode".into(), f.get("--mode").into());
                    if f.has("--class") {
                        if !valid_lease_class(f.get("--class")) || f.get("--mode") != "manual" {
                            return Err("invalid_request");
                        }
                        d.insert("class".into(), f.get("--class").into());
                    }
                }
                if op == "resource.recover" {
                    if !f.has("--confirm-stopped") {
                        return Err("invalid_request");
                    }
                    d.insert("confirm_stopped".into(), true.into());
                }
            }
            "lease.acquire" => {
                d.insert(
                    "tag".into(),
                    require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                );
                d.insert(
                    "duration_ns".into(),
                    duration(f.get("--duration"), "invalid_duration")?,
                );
                if f.has("--wait") == f.has("--no-wait") {
                    return Err("invalid_wait_mode");
                }
                if f.has("--wait") {
                    d.insert("wait_mode".into(), "wait".into());
                    d.insert(
                        "wait_timeout_ns".into(),
                        duration(f.get("--wait-timeout"), "invalid_wait_timeout")?,
                    );
                } else {
                    if f.has("--wait-timeout") {
                        return Err("invalid_wait_timeout");
                    }
                    d.insert("wait_mode".into(), "no_wait".into());
                }
                request.request_id = Some(if f.get("--request-id").is_empty() {
                    new_request_id()?
                } else {
                    if !valid_request_id(f.get("--request-id")) {
                        return Err("invalid_request_id");
                    }
                    f.get("--request-id").into()
                });
                requester(&f, d, has_token)?;
                for (flag, key) in [
                    ("--notify-webhook", "notify_webhook"),
                    ("--notify-sanctuary-holder", "notify_sanctuary_holder"),
                    (
                        "--notify-sanctuary-supervisor",
                        "notify_sanctuary_supervisor",
                    ),
                    ("--notify-callback", "notify_callback"),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), f.get(flag).into());
                    }
                }
            }
            "lease.wait" | "lease.cancel" => {
                require(
                    f.get("--request-id"),
                    valid_request_id,
                    "invalid_request_id",
                )?;
                request.request_id = Some(f.get("--request-id").into());
            }
            "lease.release" | "lease.renew" | "lease.evict" => {
                d.insert(
                    "lease_id".into(),
                    require(f.get("--id"), valid_lease_id, "invalid_lease_id")?,
                );
                if op == "lease.renew" {
                    d.insert(
                        "duration_ns".into(),
                        duration(f.get("--duration"), "invalid_duration")?,
                    );
                    requester(&f, d, true)?;
                }
                if op == "lease.evict" {
                    requester(&f, d, has_token)?;
                    if f.has("--reason") {
                        if f.get("--reason").is_empty() || f.get("--reason").len() > 128 {
                            return Err("invalid_request");
                        }
                        d.insert("reason".into(), f.get("--reason").into());
                    }
                }
            }
            "pool.configure" => {
                d.insert(
                    "tag".into(),
                    require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                );
                requester(&f, d, has_token)?;
                for (flag, key) in [
                    ("--max-lease", "max_lease_ns"),
                    ("--max-total-lease", "max_total_lease_ns"),
                    ("--max-wait", "max_wait_ns"),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), duration(f.get(flag), "invalid_request")?);
                    }
                }
                for (flag, key, min) in [
                    ("--priority", "priority", 0),
                    ("--max-active", "max_active", 1),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), integer(f.get(flag), min, i64::MAX)?);
                    }
                }
                for (flag, key) in [
                    ("--default-webhook", "default_webhook_url"),
                    ("--default-supervisor", "default_sanctuary_supervisor"),
                    ("--default-callback", "default_callback_name"),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), f.get(flag).into());
                    }
                }
            }
            "eviction.list" | "audit.list" => {
                d.insert(
                    "limit".into(),
                    if f.has("--limit") {
                        integer(f.get("--limit"), 1, 100)?
                    } else {
                        20.into()
                    },
                );
                if f.has("--before-sequence") {
                    d.insert(
                        "before_sequence".into(),
                        integer(f.get("--before-sequence"), 1, i64::MAX)?,
                    );
                }
                if f.has("--lease-id") {
                    d.insert(
                        "lease_id".into(),
                        require(f.get("--lease-id"), valid_lease_id, "invalid_lease_id")?,
                    );
                }
            }
            "rbac.grant" | "rbac.revoke" | "rbac.list" => {
                if op != "rbac.list" {
                    requester(&f, d, has_token)?;
                }
                for (flag, key, valid) in [
                    (
                        "--subject",
                        "subject",
                        validate_subject_pattern as fn(&str) -> bool,
                    ),
                    ("--scope", "scope", validate_scope),
                ] {
                    if f.has(flag) || op != "rbac.list" {
                        d.insert(key.into(), require(f.get(flag), valid, "invalid_request")?);
                    }
                }
                if op != "rbac.list" {
                    if AuthRole::parse(f.get("--role")).is_none() {
                        return Err("invalid_request");
                    }
                    d.insert("role".into(), f.get("--role").into());
                }
            }
            "lease.status" => {
                if f.has("--request-id") == f.has("--id") {
                    return Err("invalid_request");
                }
                if f.has("--request-id") {
                    d.insert(
                        "request_id".into(),
                        require(
                            f.get("--request-id"),
                            valid_request_id,
                            "invalid_request_id",
                        )?,
                    );
                } else {
                    d.insert(
                        "lease_id".into(),
                        require(f.get("--id"), valid_lease_id, "invalid_lease_id")?,
                    );
                }
            }
            "queue.status" => {
                if f.has("--tag") == f.has("--class") {
                    return Err("invalid_request");
                }
                if f.has("--tag") {
                    d.insert(
                        "tag".into(),
                        require(f.get("--tag"), valid_tag_or_resource_id, "invalid_request")?,
                    );
                } else {
                    d.insert(
                        "class".into(),
                        require(f.get("--class"), valid_lease_class, "invalid_request")?,
                    );
                }
            }
            _ => {}
        }
        Ok(())
    })();
    result.map_err(|code| Box::new(error(op, safe_id, code)))?;
    Ok(request)
}

pub fn run_env() -> i32 {
    run_env_with_hooks(
        &crate::server_hook::ServerServeHook,
        &crate::authstub_hook::AuthstubTokenHook,
    )
}

/// Process entrypoint for the integration crate; installs SIGINT/SIGTERM cancellation once.
pub fn run_env_with_hooks(serve: &dyn ServeHook, token: &dyn TokenHook) -> i32 {
    let cancellation = Cancellation::new();
    let signal = cancellation.clone();
    if ctrlc::set_handler(move || signal.cancel()).is_err() {
        return write_response(
            &mut std::io::stdout(),
            &error("cli", None, "storage_unavailable"),
        );
    }
    run_with_hooks(
        &std::env::args().skip(1).collect::<Vec<_>>(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &env_value("URL"),
        &env_value("TOKEN"),
        &cancellation,
        serve,
        token,
    )
}
pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    run_at_url(args, stdout, stderr, &env_value("URL"), &env_value("TOKEN"))
}
pub fn run_at_url(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    url: &str,
    token: &str,
) -> i32 {
    run_with_hooks(
        args,
        stdout,
        stderr,
        url,
        token,
        &Cancellation::new(),
        &crate::server_hook::ServerServeHook,
        &crate::authstub_hook::AuthstubTokenHook,
    )
}
pub fn run_at_socket(
    args: &[String],
    stdout: &mut dyn Write,
    socket: &Path,
    token: &str,
    cancellation: &Cancellation,
) -> i32 {
    run_rpc(args, stdout, token, cancellation, &UnixClient::new(socket))
}
pub fn run_rpc(
    args: &[String],
    stdout: &mut dyn Write,
    token: &str,
    cancellation: &Cancellation,
    transport: &dyn TransportClient,
) -> i32 {
    let response = match build_request(args, !token.is_empty()) {
        Ok(mut request) => {
            if !token.is_empty() {
                request.auth_token = Some(token.into());
            }
            transport.exchange(&request, cancellation)
        }
        Err(response) => *response,
    };
    write_response(stdout, &response)
}
#[allow(clippy::too_many_arguments)]
pub fn run_with_hooks(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    base_url: &str,
    token: &str,
    cancellation: &Cancellation,
    serve: &dyn ServeHook,
    token_hook: &dyn TokenHook,
) -> i32 {
    haligward_lease_server::tls::ensure_crypto_provider();
    let first = args.first().map(String::as_str).unwrap_or("");
    match first {
        "launch-agent" => return crate::launch_agent::run(args, stdout, stderr),
        "serve" => {
            return match crate::hooks::parse_serve_config(&args[1..]) {
                Ok(config) => match serve.validate(&config) {
                    Ok(()) => serve.serve(&config, cancellation, stderr),
                    Err(_) => write_response(stdout, &error("cli", None, "invalid_request")),
                },
                Err(code) => write_response(stdout, &error("cli", None, code)),
            };
        }
        "token" => return crate::hooks::run_token(&args[1..], stdout, token_hook),
        "auth" => return crate::sso_auth_cmd::run(&args[1..], base_url, token, stdout, stderr),
        "sso" => return crate::sso_admin_cmd::run(&args[1..], base_url, token, stdout, stderr),
        _ => {}
    }
    if crate::service_ops::is_lifecycle(args) {
        return crate::service_ops::run(
            &args[1..],
            base_url,
            token,
            stdout,
            stderr,
            &crate::service_ops::SystemService,
        );
    }
    let Ok((args, url, mut token, session_file)) = extract_transport_flags(args, base_url, token)
    else {
        return write_response(stdout, &error("cli", None, "invalid_request"));
    };
    match args.first().map(String::as_str).unwrap_or("") {
        "auth" => return crate::sso_auth_cmd::run(&args[1..], &url, &token, stdout, stderr),
        "sso" => return crate::sso_admin_cmd::run(&args[1..], &url, &token, stdout, stderr),
        _ => {}
    }
    if crate::service_ops::is_lifecycle(&args) {
        return crate::service_ops::run(
            &args[1..],
            &url,
            &token,
            stdout,
            stderr,
            &crate::service_ops::SystemService,
        );
    }
    if !url.is_empty() {
        if !crate::transport::valid_http_base_url(&url) {
            return write_response(stdout, &error("cli", None, "invalid_request"));
        }
        let cached = match crate::sso_auth_cmd::resolve_bearer(&url, &token, &session_file, stderr)
        {
            Ok((resolved, cached)) => {
                token = resolved;
                cached
            }
            Err(_) => return write_response(stdout, &error("cli", None, "permissions_invalid")),
        };
        let mut request = match build_request(&args, !token.is_empty()) {
            Ok(request) => request,
            Err(response) => return write_response(stdout, &response),
        };
        if cancellation.is_cancelled() {
            return write_response(stdout, &crate::transport::interrupted(&request, false));
        }
        crate::sso_auth_cmd::inspect_bearer(&url, &token, cached.as_ref(), cancellation, stderr);
        if cancellation.is_cancelled() {
            return write_response(stdout, &crate::transport::interrupted(&request, false));
        }
        if !token.is_empty() {
            request.auth_token = Some(token.clone());
        }
        write_response(
            stdout,
            &HttpClient::new(&url, &token).exchange(&request, cancellation),
        )
    } else {
        if !session_file.is_empty() {
            return write_response(stdout, &error("cli", None, "invalid_request"));
        }
        match crate::launch_agent::default_socket_path() {
            Ok(socket) => run_at_socket(&args, stdout, &socket, &token, cancellation),
            Err(code) => write_response(stdout, &error("cli", None, code)),
        }
    }
}
pub fn extract_transport_flags(
    args: &[String],
    base_url: &str,
    token: &str,
) -> Result<(Vec<String>, String, String, String), &'static str> {
    let mut remaining = Vec::new();
    let mut url = base_url.to_owned();
    let mut tok = token.to_owned();
    let mut session = String::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if remaining.is_empty() && matches!(arg.as_str(), "auth" | "sso") {
            remaining.extend_from_slice(&args[i..]);
            break;
        }
        i += 1;
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if !matches!(name, "--url" | "--token" | "--session-file") {
            remaining.push(arg.clone());
            continue;
        }
        if !seen.insert(name) {
            return Err("invalid_request");
        }
        let value = if let Some(v) = inline {
            v
        } else {
            let v = args.get(i).ok_or("invalid_request")?;
            i += 1;
            if v.starts_with("--") {
                return Err("invalid_request");
            }
            v
        };
        if value.is_empty() {
            return Err("invalid_request");
        }
        match name {
            "--url" => url = value.into(),
            "--token" => tok = value.into(),
            _ => session = value.into(),
        }
    }
    if !session.is_empty()
        && (matches!(remaining.first().map(String::as_str), Some("auth" | "sso"))
            || (remaining.first().map(String::as_str) == Some("service")
                && remaining.get(1).map(String::as_str) == Some("status")))
    {
        remaining.extend(["--session-file".into(), std::mem::take(&mut session)]);
    }
    Ok((remaining, url, tok, session))
}
