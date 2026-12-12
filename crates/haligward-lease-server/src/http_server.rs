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
    AuthMethodsResponse, MAX_FRAME_BYTES, MAX_SSO_VERIFY_BODY, WireResponse, http_status_for_code,
    is_key_operation, validate_strict_json_object,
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
use crate::server::{blocking_pool, complete_wait, request_blocking};
use crate::sso_api::{SsoCaller, SsoGlobalRole, SsoHttpError};
use crate::store_api::LeaseStore;

pub const SESSION_COOKIE: &str = "haligward_lease_session";

struct HttpState<S: LeaseStore> {
    protocol: Arc<Protocol<S>>,
    blocking_permits: Arc<tokio::sync::Semaphore>,
    cancel: CancellationToken,
}

pub fn router<S: LeaseStore>(protocol: Arc<Protocol<S>>, cancel: CancellationToken) -> Router {
    router_with_permits(protocol, cancel, blocking_pool())
}

pub(crate) fn router_with_permits<S: LeaseStore>(
    protocol: Arc<Protocol<S>>,
    cancel: CancellationToken,
    blocking_permits: Arc<tokio::sync::Semaphore>,
) -> Router {
    Router::new()
        .fallback(handle::<S>)
        .with_state(Arc::new(HttpState {
            protocol,
            cancel,
            blocking_permits,
        }))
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
    let mut response = json_response(
        error.status,
        json!({"code":error.code,"error":error.error,"message":error.error}),
    );
    if error.status == 401 {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"seallink-sso\""),
        );
    }
    response
}
fn sso_failure(status: u16, code: &str, message: &str) -> Response {
    sso_error(SsoHttpError::new(status, code, message))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn unique_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|v| v.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(value)
}

fn same_origin(parts: &axum::http::request::Parts, tls: bool) -> bool {
    let headers = &parts.headers;
    let (Ok(origin), Ok(site), Ok(host)) = (
        unique_header(headers, "origin"),
        unique_header(headers, "sec-fetch-site"),
        unique_header(headers, "host"),
    ) else {
        return false;
    };
    if site.is_some_and(|site| site != "same-origin" && site != "none") {
        return false;
    }
    let Some(host) = host.or_else(|| parts.uri.authority().map(|a| a.as_str())) else {
        return false;
    };
    if host.is_empty() || host.contains(['@', '/', '?', '#', '\\']) {
        return false;
    }
    if host.parse::<axum::http::uri::Authority>().is_err() {
        return false;
    }
    let scheme = if tls { "https" } else { "http" };
    let Ok(expected) = url::Url::parse(&format!("{scheme}://{host}")) else {
        return false;
    };
    let Some(origin) = origin else {
        return matches!(parts.method, Method::GET | Method::HEAD) || site == Some("same-origin");
    };
    let Ok(actual) = url::Url::parse(origin) else {
        return false;
    };
    actual.origin() == expected.origin()
        && actual.path() == "/"
        && actual.query().is_none()
        && actual.fragment().is_none()
        && actual.username().is_empty()
        && actual.password().is_none()
}

fn session_token(parts: &axum::http::request::Parts, tls: bool) -> Result<String, SsoHttpError> {
    let headers = &parts.headers;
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
                    if !same_origin(parts, tls) {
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
    let bytes = tokio::time::timeout(Duration::from_secs(5), to_bytes(body, limit))
        .await
        .map_err(|_| SsoHttpError::new(400, "INVALID_REQUEST", "request body timed out"))?
        .map_err(|_| {
            SsoHttpError::new(
                400,
                "INVALID_REQUEST",
                "request body unreadable or too large",
            )
        })?;
    if allow_empty && bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    let valid = if bytes.len() <= MAX_FRAME_BYTES {
        validate_strict_json_object(&bytes).is_ok()
    } else {
        // Only the public verify endpoint can exceed the wire frame limit.
        validate_large_verify_body(&bytes).is_ok()
    };
    if !valid {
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
    if matches!(path, "/healthz" | "/v1/health")
        || path.starts_with("/auth/")
        || path.starts_with("/v1/auth/")
        || path.starts_with("/v1/sso/")
        || path == "/v1/roles"
        || path.starts_with("/v1/roles/")
    {
        // Disable every SSO endpoint even when an unused runtime was injected in stub mode.
        let unavailable = provider == AuthProviderMode::Stub || config.seallink_runtime.is_none();
        let discovery = parts.method == Method::GET
            && matches!(path, "/healthz" | "/v1/health" | "/v1/auth/methods");
        if unavailable && !discovery {
            return sso_failure(503, "SSO_UNAVAILABLE", "SealLink SSO unavailable");
        }
        let public = parts.method == Method::POST
            && matches!(path, "/v1/auth/challenge" | "/v1/auth/verify");
        let logout = (parts.method == Method::POST && path == "/v1/auth/logout")
            || (parts.method == Method::DELETE && path == "/v1/auth/session");
        // Authenticate before polling a protected body. Logout must still work
        // for disabled sessions, so it validates the token through logout itself.
        let caller = if discovery || public || logout {
            None
        } else {
            let Some(runtime) = config.seallink_runtime.clone() else {
                return sso_failure(503, "SSO_UNAVAILABLE", "SealLink SSO unavailable");
            };
            let token = match session_token(&parts, config.tls_cert_file.is_some()) {
                Ok(token) => token,
                Err(e) => return sso_error(e),
            };
            match request_blocking(&state.blocking_permits, &state.cancel, move || {
                runtime.authenticate_session(&token)
            })
            .await
            {
                Ok(Ok(caller)) if !caller.disabled => Some(caller),
                Ok(Ok(_)) => return sso_failure(403, "FORBIDDEN", "auth record disabled"),
                Ok(Err(e)) => return sso_error(e),
                Err(_) => return sso_failure(503, "SSO_UNAVAILABLE", "SealLink SSO unavailable"),
            }
        };
        if caller
            .as_ref()
            .is_some_and(|c| c.global_role == SsoGlobalRole::Guest)
            && !(parts.method == Method::GET && path == "/v1/auth/me")
            && !(parts.method == Method::POST && path == "/v1/auth/invites/redeem")
        {
            return sso_failure(
                403,
                "FORBIDDEN",
                "guest role pending admin approval or invite redemption",
            );
        }
        let needs_body = parts.method == Method::POST && !logout;
        let body = if needs_body {
            match read_sso_body(
                body,
                if path == "/v1/auth/verify" {
                    MAX_SSO_VERIFY_BODY
                } else {
                    MAX_FRAME_BYTES
                },
                path == "/v1/auth/challenge",
            )
            .await
            {
                Ok(body) => body,
                Err(e) => return sso_error(e),
            }
        } else {
            json!({})
        };
        let config = config.clone();
        return request_blocking(&state.blocking_permits, &state.cancel, move || {
            handle_sso(config, parts, body, provider, caller)
        })
        .await
        .unwrap_or_else(|_| sso_failure(503, "SSO_UNAVAILABLE", "SealLink SSO unavailable"));
    }
    // The RPC boundary accepts Bearer credentials only, even with a session cookie.
    let token = match header_str(&parts.headers, "authorization")
        .and_then(|header| parse_bearer_token(header).ok())
    {
        Some(token) => token,
        None => return wire_response(refusal("protocol", "", "unauthenticated")),
    };
    let token = token.to_owned();
    let worker_protocol = protocol.clone();
    let worker_token = token.clone();
    if let Err(code) = request_blocking(&state.blocking_permits, &state.cancel, move || {
        worker_protocol.authenticate(&worker_token)
    })
    .await
    .unwrap_or(Err("daemon_unavailable"))
    {
        return wire_response(refusal("protocol", "", code));
    }
    let bytes =
        match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, MAX_FRAME_BYTES)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return wire_response(refusal("protocol", "", "frame_too_large")),
            Err(_) => return wire_response(refusal("protocol", "", "invalid_request")),
        };
    let encoded;
    let bytes = if path == "/v1/rpc" && parts.method == Method::POST {
        bytes.as_ref()
    } else {
        let request = match rest_request(&parts.method, &parts.uri, &bytes) {
            Ok(request) => request,
            Err(code) => return wire_response(refusal("protocol", "", code)),
        };
        encoded = request;
        &encoded
    };
    let bytes = bytes.to_vec();
    let worker_protocol = protocol.clone();
    let (response, _) = request_blocking(&state.blocking_permits, &state.cancel, move || {
        worker_protocol.handle_authenticated_json(&bytes, &token, true)
    })
    .await
    .unwrap_or_else(|_| (refusal("protocol", "", "storage_unavailable"), false));
    wire_response(
        complete_wait(
            &protocol.store,
            response,
            &state.blocking_permits,
            &state.cancel,
        )
        .await,
    )
}

fn rest_request(
    method: &Method,
    uri: &axum::http::Uri,
    bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let parts: Vec<_> = uri.path().trim_matches('/').split('/').collect();
    let query: std::collections::BTreeMap<String, String> =
        url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let mut data = crate::protocol::RawObject::new();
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
                (Some(tag), None) => {
                    data.insert("tag".to_owned(), raw_json(json!(tag))?);
                }
                (None, Some(class)) => {
                    data.insert("class".to_owned(), raw_json(json!(class))?);
                }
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
            data.insert(("limit").to_owned(), raw_json(json!(limit))?);
            if *kind == "audit" {
                if let Some(before) = query.get("before_sequence") {
                    let before_seq = before.parse::<i64>().map_err(|_| "invalid_request")?;
                    data.insert(("before_sequence").to_owned(), raw_json(json!(before_seq))?);
                }
                "audit.list".to_owned()
            } else {
                if let Some(lease) = query.get("lease_id") {
                    data.insert(("lease_id").to_owned(), raw_json(json!(lease))?);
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
                    if let Some(param) = query.get(key) {
                        data.insert(key.to_owned(), raw_json(Value::String(param.clone()))?);
                    }
                }
                "rbac.list".to_owned()
            } else if method == Method::POST {
                read_body(false)?;
                "rbac.grant".to_owned()
            } else if method == Method::DELETE {
                read_body(true)?;
                for key in ["subject", "role", "scope"] {
                    if let Some(param) = query.get(key) {
                        data.insert(key.to_owned(), raw_json(Value::String(param.clone()))?);
                    }
                }
                "rbac.revoke".to_owned()
            } else {
                return Err("invalid_request");
            }
        }
        ["v1", "leases", "acquire"] if method == Method::POST => {
            read_body(false)?;
            id = match data.remove("request_id") {
                Some(raw) => serde_json::from_str(raw.get()).map_err(|_| "invalid_request")?,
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
            data.insert(("lease_id").to_owned(), raw_json(json!(lease))?);
            "lease.status".to_owned()
        }
        ["v1", "requests", request]
            if method == Method::GET && haligward_lease_wire::valid_request_id(request) =>
        {
            data.insert(("request_id").to_owned(), raw_json(json!(request))?);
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
            data.insert(("lease_id").to_owned(), raw_json(json!(lease))?);
            format!("lease.{action}")
        }
        [
            "v1",
            "resources",
            resource,
            action @ ("enable" | "disable" | "recover"),
        ] if method == Method::POST && haligward_lease_wire::valid_tag_or_resource_id(resource) => {
            read_body(*action != "recover")?;
            data.insert(("resource_id").to_owned(), raw_json(json!(resource))?);
            format!("resource.{action}")
        }
        ["v1", "pools", tag, "policy"]
            if method == Method::POST && haligward_lease_wire::valid_tag_or_resource_id(tag) =>
        {
            read_body(false)?;
            data.insert(("tag").to_owned(), raw_json(json!(tag))?);
            "pool.configure".to_owned()
        }
        _ => return Err("invalid_request"),
    };
    let mut request = crate::protocol::RawObject::new();
    request.insert("version".to_owned(), raw_json(json!(1))?);
    request.insert("type".to_owned(), raw_json(json!("request"))?);
    request.insert("op".to_owned(), raw_json(json!(op))?);
    request.insert(
        "data".to_owned(),
        serde_json::value::RawValue::from_string(
            serde_json::to_string(&data).map_err(|_| "invalid_request")?,
        )
        .map_err(|_| "invalid_request")?,
    );
    if is_key_operation(&op) {
        request.insert("request_id".to_owned(), raw_json(json!(id))?);
    }
    serde_json::to_vec(&request).map_err(|_| "invalid_request")
}

/// Serve cleartext or TLS connections through the same Axum router.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    tls: Option<Arc<rustls::ServerConfig>>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut workers = JoinSet::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(
        crate::unix_server::MAX_CONNECTIONS,
    ));
    let result = loop {
        while workers.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                    let router = router.clone(); let tls = tls.clone(); let shutdown = cancel.child_token();
                    workers.spawn(async move {
                        let _permit = permit;
                        let io: Box<dyn AsyncStream> = if let Some(tls) = tls {
                            let accept = tokio_rustls::TlsAcceptor::from(tls);
                            let stream = tokio::select! { biased; _ = shutdown.cancelled() => return, result = tokio::time::timeout(Duration::from_secs(5), accept.accept(stream)) => match result { Ok(Ok(stream)) => stream, _ => return } };
                            Box::new(stream)
                        } else { Box::new(stream) };
                        let mut builder = Builder::new(TokioExecutor::new());
                        builder.http1().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
                        // PINGs check connection liveness without limiting stream duration.
                        builder.http2()
                            .timer(TokioTimer::new())
                            .max_concurrent_streams(16)
                            .max_header_list_size(16 * 1024)
                            .keep_alive_interval(Duration::from_secs(30))
                            .keep_alive_timeout(Duration::from_secs(10));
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
                Err(e) if crate::unix_server::transient_accept_error(&e) => {
                    tokio::select! { _ = cancel.cancelled() => break Ok(()), _ = tokio::time::sleep(Duration::from_millis(25)) => {} }
                },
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

fn handle_sso(
    config: Arc<crate::config::ServerConfig>,
    parts: axum::http::request::Parts,
    body: Value,
    provider: AuthProviderMode,
    caller: Option<SsoCaller>,
) -> Response {
    let path = canonical_auth_path(parts.uri.path());
    let runtime = (provider != AuthProviderMode::Stub)
        .then_some(config.seallink_runtime.as_deref())
        .flatten();
    if parts.method == Method::GET && matches!(path, "/healthz" | "/v1/health") {
        return json_response(
            200,
            json!({"status":"ok","ok":true,"auth":{"provider":provider.as_str(),"seallink_enabled":runtime.is_some(),"service_id":runtime.map_or("", |r| r.service_id())}}),
        );
    }
    if parts.method == Method::GET && path == "/v1/auth/methods" {
        let token_enabled = provider == AuthProviderMode::Dual
            || (provider == AuthProviderMode::Stub && config.identity_verifier.is_some());
        let out = AuthMethodsResponse {
            provider: provider.as_str().to_owned(),
            token_enabled,
            seallink_enabled: runtime.is_some(),
            service_id: runtime.map(|r| r.service_id().to_owned()),
            network: runtime.map(|r| r.network().to_owned()),
            genesis: runtime.map(|r| {
                let g = r.genesis();
                if g.is_empty() {
                    config.seallink_genesis.clone().unwrap_or_default()
                } else {
                    g.to_owned()
                }
            }),
        };
        return json_response(200, json!(out));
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
        let method = &parts.method;
        if (path == "/v1/auth/logout" && method == Method::POST)
            || (path == "/v1/auth/session" && method == Method::DELETE)
        {
            let token = match session_token(&parts, tls) {
                Ok(token) => token,
                Err(e) => return sso_error(e),
            };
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
        if path == "/v1/auth/challenge" && method == Method::POST {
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
            let mut body = body;
            if body.get("set_cookie").is_some_and(|v| !v.is_boolean())
                || (body.get("payload").is_none()
                    && body.as_object().is_some_and(|o| {
                        o.keys().any(|k| {
                            !["challenge", "auth_proof", "invite_token", "set_cookie"]
                                .contains(&k.as_str())
                        })
                    }))
            {
                return sso_failure(400, "INVALID_REQUEST", "malformed JSON body");
            }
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
            // Preserve the original project IDs and order before RBAC normalization.
            let scopes = caller
                .record
                .get("scopes")
                .filter(|value| value.is_array())
                .cloned()
                .unwrap_or_else(|| {
                    caller
                        .scopes
                        .iter()
                        .map(|(id, level)| json!({"project_id": id, "level": level}))
                        .collect::<Value>()
                });
            return json_response(
                200,
                json!({
                    "sub": caller.sub,
                    "actor_id": caller.identity.sub,
                    "name": caller.name,
                    "role": caller.global_role.as_str(),
                    "record_role": caller.record.get("role").and_then(Value::as_str)
                        .unwrap_or(caller.global_role.as_str()),
                    "is_superadmin": caller.global_role == SsoGlobalRole::Superadmin,
                    "scopes": scopes,
                    "capabilities": caller.capabilities,
                    "card_digest": caller.card_digest,
                    "session_id": caller.session_id,
                    "expires_at": caller.expires_at,
                    "session_expires_at": caller.expires_at,
                    "record": caller.record,
                }),
            );
        }
        let slug = path
            .strip_prefix("/v1/roles/")
            .filter(|s| !s.is_empty() && !s.contains('/'));
        let filter = |key: &str| {
            url::form_urlencoded::parse(parts.uri.query().unwrap_or_default().as_bytes())
                .find(|(name, _)| name == key)
                .map(|(_, value)| value)
        };
        let result = if method == Method::GET {
            match path {
                "/v1/sso/status" => runtime.status(&caller),
                "/v1/sso/identities" => runtime.list_identities(&caller, filter("role").as_deref()),
                "/v1/sso/guests" => runtime.list_guests(&caller),
                "/v1/sso/invites" => runtime.list_invites(&caller, filter("project_id").as_deref()),
                "/v1/roles" => runtime.list_roles(&caller),
                _ if slug.is_some() => runtime.get_role(&caller, slug.unwrap_or("")),
                _ => return sso_failure(405, "INVALID_REQUEST", "unsupported route or method"),
            }
        } else if method == Method::DELETE && slug.is_some() {
            runtime.delete_role(&caller, slug.unwrap_or(""))
        } else if method == Method::POST {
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
    sso_failure(503, "SSO_UNAVAILABLE", "SealLink SSO unavailable")
}

fn raw_json(value: Value) -> Result<Box<serde_json::value::RawValue>, &'static str> {
    serde_json::value::RawValue::from_string(value.to_string()).map_err(|_| "invalid_request")
}

// The wire validator has a 64 KiB frame limit; verify accepts 256 KiB.
// Validate duplicate keys recursively before decoding the ordinary SSO JSON value.
fn validate_large_verify_body(bytes: &[u8]) -> Result<(), serde_json::Error> {
    use serde::Deserialize;
    struct Unique;
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("JSON with unique object keys")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Unique, A::Error> {
                    let mut keys = std::collections::HashSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !keys.insert(key) {
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        map.next_value::<Unique>()?;
                    }
                    Ok(Unique)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Unique, A::Error> {
                    while seq.next_element::<Unique>()?.is_some() {}
                    Ok(Unique)
                }
                fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Unique, E> {
                    Ok(Unique)
                }
                fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Unique, E> {
                    Ok(Unique)
                }
                fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Unique, E> {
                    Ok(Unique)
                }
                fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Unique, E> {
                    Ok(Unique)
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Unique, E> {
                    Ok(Unique)
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                    Ok(Unique)
                }
            }
            de.deserialize_any(Visitor)
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    Unique::deserialize(&mut de)?;
    de.end()
}
