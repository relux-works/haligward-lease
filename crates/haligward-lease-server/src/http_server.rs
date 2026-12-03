//! Axum HTTP/JSON, discovery, external SSO and role administration routes.
#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use haligward_lease_wire::{
    MAX_FRAME_BYTES, MAX_SSO_VERIFY_BODY, WireResponse, http_status_for_code, is_key_operation,
    validate_strict_json_object,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::AuthProviderMode;
use crate::protocol::{Protocol, auth_provider, parse_bearer_token, refusal};
use crate::sso_api::{SsoGlobalRole, SsoHttpError};
use crate::store_api::LeaseStore;

pub const SESSION_COOKIE: &str = "haligward_lease_session";

struct HttpState<S: LeaseStore> {
    protocol: Arc<Protocol<S>>,
    cancel: CancellationToken,
}

pub fn router<S: LeaseStore>(protocol: Arc<Protocol<S>>, cancel: CancellationToken) -> Router {
    Router::new()
        .fallback(handle::<S>)
        .with_state(Arc::new(HttpState { protocol, cancel }))
}

fn json_response(status: u16, body: Value) -> Response {
    let mut response = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(body),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == 401 {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"haligward-lease\""),
        );
    }
    response
}

pub fn wire_response(body: WireResponse) -> Response {
    let status = http_status_for_code(body.code.as_deref().unwrap_or(""));
    let mut response = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(body),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == 401 {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"haligward-lease\""),
        );
    }
    response
}

fn sso_error(error: SsoHttpError) -> Response {
    json_response(
        error.status,
        json!({"code":error.code,"error":error.error,"message":error.error}),
    )
}
fn sso_failure(status: u16, code: &str, message: &str) -> Response {
    sso_error(SsoHttpError::new(status, code, message))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn same_origin(headers: &HeaderMap, tls: bool) -> bool {
    if let Some(site) = header_str(headers, "sec-fetch-site")
        && site != "same-origin"
        && site != "none"
    {
        return false;
    }
    let Some(origin) = header_str(headers, "origin") else {
        return true;
    };
    let Some(host) = header_str(headers, "host") else {
        return false;
    };
    let scheme = if tls { "https" } else { "http" };
    let Ok(actual) = url::Url::parse(origin) else {
        return false;
    };
    let Ok(expected) = url::Url::parse(&format!("{scheme}://{host}")) else {
        return false;
    };
    actual.origin() == expected.origin()
        && actual.path() == "/"
        && actual.query().is_none()
        && actual.fragment().is_none()
        && actual.username().is_empty()
        && actual.password().is_none()
}

fn session_token(headers: &HeaderMap, tls: bool) -> Result<String, SsoHttpError> {
    if let Some(header) = headers.get(header::AUTHORIZATION) {
        return header
            .to_str()
            .ok()
            .and_then(|s| parse_bearer_token(s).ok())
            .map(str::to_owned)
            .ok_or_else(|| {
                SsoHttpError::new(
                    401,
                    "UNAUTHENTICATED",
                    "Authorization: Bearer <session token> required",
                )
            });
    }
    for header in headers.get_all(header::COOKIE) {
        if let Ok(header) = header.to_str() {
            for part in header.split(';') {
                if let Some((key, value)) = part.trim().split_once('=')
                    && key == SESSION_COOKIE
                    && !value.is_empty()
                {
                    if !same_origin(headers, tls) {
                        return Err(SsoHttpError::new(
                            403,
                            "ORIGIN_FORBIDDEN",
                            "cookie authentication requires same origin",
                        ));
                    }
                    return Ok(value.to_owned());
                }
            }
        }
    }
    Err(SsoHttpError::new(
        401,
        "UNAUTHENTICATED",
        "Authorization: Bearer <session token> required",
    ))
}

fn set_session_cookie(
    response: &mut Response,
    token: &str,
    tls: bool,
    clear: bool,
) -> Result<(), SsoHttpError> {
    // Restrict to cookie-octets to prevent response splitting and delimiter injection.
    if !token
        .bytes()
        .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
    {
        return Err(SsoHttpError::new(
            503,
            "SSO_UNAVAILABLE",
            "invalid session cookie",
        ));
    }
    let secure = if tls { "; Secure" } else { "" };
    let expiry = if clear { "; Max-Age=0" } else { "" };
    let value = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}{expiry}"
    ))
    .map_err(|_| SsoHttpError::new(503, "SSO_UNAVAILABLE", "invalid session cookie"))?;
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(())
}

fn canonical_auth_path(path: &str) -> &str {
    match path {
        "/auth/challenge" => "/v1/auth/challenge",
        "/auth/verify" => "/v1/auth/verify",
        "/auth/me" => "/v1/auth/me",
        "/auth/logout" => "/v1/auth/logout",
        "/auth/invites/redeem" => "/v1/auth/invites/redeem",
        "/auth/invites/revoke" => "/v1/sso/invites/revoke",
        "/auth/admin/guests" => "/v1/sso/guests",
        "/auth/admin/approve" => "/v1/sso/approve",
        _ => path,
    }
}

async fn read_sso_body(body: Body, limit: usize, allow_empty: bool) -> Result<Value, SsoHttpError> {
    let bytes = to_bytes(body, limit).await.map_err(|_| {
        SsoHttpError::new(
            400,
            "INVALID_REQUEST",
            "request body unreadable or too large",
        )
    })?;
    if allow_empty && bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    if limit == MAX_FRAME_BYTES && validate_strict_json_object(&bytes).is_err() {
        return Err(SsoHttpError::new(
            400,
            "INVALID_REQUEST",
            "malformed JSON body",
        ));
    }
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| SsoHttpError::new(400, "INVALID_REQUEST", "malformed JSON body"))
}

async fn handle<S: LeaseStore>(
    State(state): State<Arc<HttpState<S>>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let path = canonical_auth_path(parts.uri.path());
    let protocol = &state.protocol;
    let config = &protocol.config;
    let provider = match auth_provider(config) {
        Ok(provider) => provider,
        Err(_) => return wire_response(refusal("protocol", "", "daemon_unavailable")),
    };
    let runtime = config.seallink_runtime.as_deref();
    if parts.method == Method::GET && matches!(path, "/healthz" | "/v1/health") {
        return json_response(
            200,
            json!({"status":"ok","ok":true,"auth":{"provider":provider.as_str(),"seallink_enabled":runtime.is_some(),"service_id":runtime.map_or("", |r| r.service_id())}}),
        );
    }
    if parts.method == Method::GET && path == "/v1/auth/methods" {
        let token_enabled = provider == AuthProviderMode::Dual
            || (provider == AuthProviderMode::Stub && config.identity_verifier.is_some());
        let mut out = json!({"provider":provider.as_str(),"token_enabled":token_enabled,"seallink_enabled":runtime.is_some(),"seallink":runtime.is_some(),"stub":token_enabled});
        if let Some(runtime) = runtime {
            out["service_id"] = json!(runtime.service_id());
            out["registry"] = json!(runtime.registry_url());
            out["network"] = json!(runtime.network());
            out["genesis"] = json!(config.seallink_genesis.as_deref().unwrap_or(""));
        }
        return json_response(200, out);
    }
    if path.starts_with("/v1/auth/")
        || path.starts_with("/v1/sso/")
        || path == "/v1/roles"
        || path.starts_with("/v1/roles/")
    {
        let Some(runtime) = runtime else {
            return sso_failure(503, "SSO_UNAVAILABLE", "SealLink SSO unavailable");
        };
        let tls = config.tls_cert_file.is_some();
        let public = parts.method == Method::POST
            && matches!(path, "/v1/auth/challenge" | "/v1/auth/verify");
        let token = if public {
            String::new()
        } else {
            match session_token(&parts.headers, tls) {
                Ok(token) => token,
                Err(e) => return sso_error(e),
            }
        };
        let caller = if public {
            None
        } else {
            match runtime.authenticate_session(&token) {
                Ok(caller) if !caller.disabled => Some(caller),
                Ok(_) => return sso_failure(403, "FORBIDDEN", "auth record disabled"),
                Err(error) => return sso_error(error),
            }
        };
        let method = &parts.method;
        if path == "/v1/auth/challenge" && method == Method::POST {
            let body = match read_sso_body(body, MAX_FRAME_BYTES, true).await {
                Ok(body) => body,
                Err(e) => return sso_error(e),
            };
            if body.as_object().is_some_and(|object| {
                object.iter().any(|(key, value)| match key.as_str() {
                    "audience" | "channel_binding" => !value.is_null() && !value.is_string(),
                    "ttl_seconds" => !value.is_null() && value.as_i64().is_none(),
                    _ => true,
                })
            }) {
                return sso_failure(400, "INVALID_REQUEST", "malformed JSON body");
            }
            return match runtime.create_challenge(body) {
                Ok(value) => json_response(200, value),
                Err(e) => sso_error(e),
            };
        }
        if path == "/v1/auth/verify" && method == Method::POST {
            let mut body = match read_sso_body(body, MAX_SSO_VERIFY_BODY, false).await {
                Ok(body) => body,
                Err(e) => return sso_error(e),
            };
            let cookie = body
                .get("set_cookie")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(object) = body.as_object_mut() {
                object.remove("set_cookie");
            }
            return match runtime.verify_challenge(body) {
                Ok((value, cookie_token)) => {
                    let mut response = json_response(200, value);
                    if cookie
                        && let Some(token) = cookie_token
                        && let Err(e) = set_session_cookie(&mut response, &token, tls, false)
                    {
                        return sso_error(e);
                    }
                    response
                }
                Err(e) => sso_error(e),
            };
        }
        let Some(caller) = caller else {
            return sso_failure(401, "UNAUTHENTICATED", "session required");
        };
        if path == "/v1/auth/me" && method == Method::GET {
            return json_response(
                200,
                json!({"sub":caller.sub,"actor_id":caller.identity.sub,"name":caller.name,"role":caller.global_role.as_str(),"record_role":caller.global_role.as_str(),"is_superadmin":caller.global_role == SsoGlobalRole::Superadmin,"scopes":caller.scopes,"capabilities":caller.capabilities,"session_id":caller.session_id,"expires_at":caller.expires_at,"session_expires_at":caller.expires_at}),
            );
        }
        if (path == "/v1/auth/logout" && method == Method::POST)
            || (path == "/v1/auth/session" && method == Method::DELETE)
        {
            return match runtime.logout(&token) {
                Ok(value) => {
                    let mut response = json_response(200, value);
                    if let Err(e) = set_session_cookie(&mut response, "", tls, true) {
                        return sso_error(e);
                    }
                    response
                }
                Err(e) => sso_error(e),
            };
        }
        // Guests can inspect their session and redeem an invitation, but cannot administer.
        if caller.global_role == SsoGlobalRole::Guest && path != "/v1/auth/invites/redeem" {
            return sso_failure(
                403,
                "FORBIDDEN",
                "guest role pending admin approval or invite redemption",
            );
        }
        let slug = path
            .strip_prefix("/v1/roles/")
            .filter(|s| !s.is_empty() && !s.contains('/'));
        let result = if method == Method::GET {
            match path {
                "/v1/sso/status" => runtime.status(&caller),
                "/v1/sso/identities" => runtime.list_identities(&caller),
                "/v1/sso/guests" => runtime.list_guests(&caller),
                "/v1/sso/invites" => runtime.list_invites(&caller),
                "/v1/roles" => runtime.list_roles(&caller),
                _ if slug.is_some() => runtime.get_role(&caller, slug.unwrap_or("")),
                _ => return sso_failure(405, "INVALID_REQUEST", "unsupported route or method"),
            }
        } else if method == Method::DELETE && slug.is_some() {
            runtime.delete_role(&caller, slug.unwrap_or(""))
        } else if method == Method::POST {
            let body = match read_sso_body(body, MAX_FRAME_BYTES, false).await {
                Ok(body) => body,
                Err(e) => return sso_error(e),
            };
            let allowed: Option<&[&str]> = match path {
                "/v1/auth/invites/redeem" => Some(&["invite_token"]),
                "/v1/sso/approve" => Some(&[
                    "name",
                    "sub",
                    "role",
                    "project_id",
                    "scope",
                    "level",
                    "dimensions",
                ]),
                "/v1/sso/revoke" => Some(&["name", "sub", "project_id", "scope"]),
                "/v1/sso/invites" => Some(&[
                    "project_id",
                    "scope",
                    "level",
                    "role_preset",
                    "role",
                    "target_name",
                    "dimensions",
                    "ttl",
                    "invite_token",
                ]),
                "/v1/sso/invites/revoke" => Some(&["jti"]),
                "/v1/roles" => Some(&["slug", "scope", "description", "capabilities", "builtin"]),
                _ => None,
            };
            if let Some(keys) = allowed
                && body
                    .as_object()
                    .is_some_and(|o| o.keys().any(|key| !keys.contains(&key.as_str())))
            {
                return sso_failure(400, "INVALID_REQUEST", "malformed JSON body");
            }
            match path {
                "/v1/auth/invites/redeem" => {
                    if !body
                        .get("invite_token")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                    {
                        return sso_failure(400, "INVALID_REQUEST", "invite_token required");
                    }
                    runtime.redeem_invite(&caller, body)
                }
                "/v1/sso/approve" => runtime.approve_identity(&caller, body),
                "/v1/sso/revoke" => runtime.revoke_identity(&caller, body),
                "/v1/sso/invites" => runtime.mint_invite(&caller, body),
                "/v1/sso/invites/revoke" => runtime.revoke_invite(&caller, body),
                "/v1/roles" => runtime.save_role(&caller, body),
                _ => return sso_failure(405, "INVALID_REQUEST", "unsupported route or method"),
            }
        } else {
            return sso_failure(405, "INVALID_REQUEST", "unsupported route or method");
        };
        return match result {
            Ok(value) => json_response(200, value),
            Err(e) => sso_error(e),
        };
    }
    // The RPC boundary accepts Bearer credentials only, even with a session cookie.
    let token = match header_str(&parts.headers, "authorization")
        .and_then(|header| parse_bearer_token(header).ok())
    {
        Some(token) => token,
        None => return wire_response(refusal("protocol", "", "unauthenticated")),
    };
    if let Err(code) = protocol.authenticate(token) {
        return wire_response(refusal("protocol", "", code));
    }
    let bytes = match to_bytes(body, MAX_FRAME_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return wire_response(refusal("protocol", "", "frame_too_large")),
    };
    let encoded;
    let bytes = if path == "/v1/rpc" && parts.method == Method::POST {
        bytes.as_ref()
    } else {
        let request = match rest_request(&parts.method, &parts.uri, &bytes) {
            Ok(request) => request,
            Err(code) => return wire_response(refusal("protocol", "", code)),
        };
        encoded = match serde_json::to_vec(&request) {
            Ok(bytes) => bytes,
            Err(_) => return wire_response(refusal("protocol", "", "invalid_request")),
        };
        &encoded
    };
    let (response, _) = protocol.handle_authenticated_json(bytes, token, true);
    wire_response(protocol.complete_wait(response, &state.cancel).await)
}

fn rest_request(
    method: &Method,
    uri: &axum::http::Uri,
    bytes: &[u8],
) -> Result<Value, &'static str> {
    let parts: Vec<_> = uri.path().trim_matches('/').split('/').collect();
    let query: std::collections::BTreeMap<String, String> =
        url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let mut data = json!({});
    let mut id = String::new();
    let mut read_body = |empty: bool| -> Result<(), &'static str> {
        if empty && bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(());
        }
        validate_strict_json_object(bytes).map_err(|_| "invalid_json")?;
        data = serde_json::from_slice(bytes).map_err(|_| "invalid_json")?;
        Ok(())
    };
    let op = match parts.as_slice() {
        ["v1", "status"] if method == Method::GET => "service.status".to_owned(),
        ["v1", "queues"] if method == Method::GET => {
            match (query.get("tag"), query.get("class")) {
                (Some(tag), None) => data["tag"] = json!(tag),
                (None, Some(class)) => data["class"] = json!(class),
                _ => return Err("invalid_request"),
            }
            "queue.status".to_owned()
        }
        ["v1", kind @ ("audit" | "evictions")] if method == Method::GET => {
            let limit = query
                .get("limit")
                .map(|s| s.parse::<i64>())
                .transpose()
                .map_err(|_| "invalid_request")?
                .unwrap_or(20);
            data["limit"] = json!(limit);
            if *kind == "audit" {
                if let Some(before) = query.get("before_sequence") {
                    data["before_sequence"] =
                        json!(before.parse::<i64>().map_err(|_| "invalid_request")?);
                }
                "audit.list".to_owned()
            } else {
                if let Some(lease) = query.get("lease_id") {
                    data["lease_id"] = json!(lease);
                }
                "eviction.list".to_owned()
            }
        }
        ["v1", "resources"] if method == Method::POST => {
            read_body(false)?;
            "resource.add".to_owned()
        }
        ["v1", "rbac", "grants"] => {
            if method == Method::GET {
                for key in ["subject", "scope"] {
                    if let Some(value) = query.get(key) {
                        data[key] = json!(value);
                    }
                }
                "rbac.list".to_owned()
            } else if method == Method::POST {
                read_body(false)?;
                "rbac.grant".to_owned()
            } else if method == Method::DELETE {
                read_body(true)?;
                for key in ["subject", "role", "scope"] {
                    if let Some(value) = query.get(key) {
                        data[key] = json!(value);
                    }
                }
                "rbac.revoke".to_owned()
            } else {
                return Err("invalid_request");
            }
        }
        ["v1", "leases", "acquire"] if method == Method::POST => {
            read_body(false)?;
            id = match data.as_object_mut().and_then(|o| o.remove("request_id")) {
                Some(Value::String(id)) => id,
                Some(_) => return Err("invalid_request"),
                None => query
                    .get("request_id")
                    .cloned()
                    .unwrap_or_else(|| hex::encode(rand::random::<[u8; 16]>())),
            };
            "lease.acquire".to_owned()
        }
        ["v1", "leases", lease]
            if method == Method::GET && haligward_lease_wire::valid_lease_id(lease) =>
        {
            data["lease_id"] = json!(lease);
            "lease.status".to_owned()
        }
        ["v1", "requests", request]
            if method == Method::GET && haligward_lease_wire::valid_request_id(request) =>
        {
            data["request_id"] = json!(request);
            "lease.status".to_owned()
        }
        ["v1", "requests", request, action @ ("wait" | "cancel")]
            if method == Method::POST && haligward_lease_wire::valid_request_id(request) =>
        {
            id = (*request).to_owned();
            format!("lease.{action}")
        }
        [
            "v1",
            "leases",
            lease,
            action @ ("renew" | "release" | "evict"),
        ] if method == Method::POST && haligward_lease_wire::valid_lease_id(lease) => {
            if *action != "release" {
                read_body(*action == "evict")?;
            }
            data["lease_id"] = json!(lease);
            format!("lease.{action}")
        }
        [
            "v1",
            "resources",
            resource,
            action @ ("enable" | "disable" | "recover"),
        ] if method == Method::POST && haligward_lease_wire::valid_tag_or_resource_id(resource) => {
            read_body(*action != "recover")?;
            data["resource_id"] = json!(resource);
            format!("resource.{action}")
        }
        ["v1", "pools", tag, "policy"]
            if method == Method::POST && haligward_lease_wire::valid_tag_or_resource_id(tag) =>
        {
            read_body(false)?;
            data["tag"] = json!(tag);
            "pool.configure".to_owned()
        }
        _ => return Err("invalid_request"),
    };
    let mut request = json!({"version":1,"type":"request","op":op,"data":data});
    if is_key_operation(&op) {
        request["request_id"] = json!(id);
    }
    Ok(request)
}

/// Serve cleartext or TLS connections through the same Axum router.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    tls: Option<Arc<rustls::ServerConfig>>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut workers = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let router = router.clone(); let tls = tls.clone(); let shutdown = cancel.child_token();
                    workers.spawn(async move {
                        let io: Box<dyn AsyncStream> = if let Some(tls) = tls {
                            let accept = tokio_rustls::TlsAcceptor::from(tls);
                            let stream = tokio::select! { biased; _ = shutdown.cancelled() => return, result = tokio::time::timeout(Duration::from_secs(5), accept.accept(stream)) => match result { Ok(Ok(stream)) => stream, _ => return } };
                            Box::new(stream)
                        } else { Box::new(stream) };
                        let mut builder = Builder::new(TokioExecutor::new());
                        builder.http1().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
                        let connection = builder.serve_connection_with_upgrades(TokioIo::new(io), TowerToHyperService::new(router));
                        tokio::pin!(connection);
                        tokio::select! {
                            _ = &mut connection => {},
                            _ = shutdown.cancelled() => {
                                connection.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(5), connection).await;
                            }
                        }
                    });
                }
                Err(e) => break Err(e),
            },
            Some(_) = workers.join_next(), if !workers.is_empty() => {},
        }
    };
    cancel.cancel();
    while workers.join_next().await.is_some() {}
    result
}
trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncStream for T {}
