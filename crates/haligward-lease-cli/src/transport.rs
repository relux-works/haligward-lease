use crate::cli::error;
use haligward_lease_wire::{
    MAX_FRAME_BYTES, TerminalEvent, WireRequest, WireResponse, valid_request_id,
    validate_strict_json_object,
};
use serde_json::{Map, Value};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
pub use tokio_util::sync::CancellationToken as Cancellation;

/// A single exchange. Implementations must never retry or implicitly cancel/release a lease.
pub trait TransportClient {
    fn exchange(&self, request: &WireRequest, cancellation: &Cancellation) -> WireResponse;
}
pub fn response_request_id(request: &WireRequest) -> Option<String> {
    let id = if request.op == "lease.status" {
        request.data.get("request_id").and_then(Value::as_str)
    } else {
        request.request_id.as_deref()
    };
    id.filter(|id| valid_request_id(id)).map(str::to_owned)
}
pub fn interrupted(request: &WireRequest, sent: bool) -> WireResponse {
    let mut d = Map::new();
    d.insert(
        "attempt_state".into(),
        if sent { "unknown" } else { "not_sent" }.into(),
    );
    WireResponse::err(
        &request.op,
        response_request_id(request),
        "client_interrupted",
        d,
    )
}
fn failure(request: &WireRequest, code: &str) -> WireResponse {
    error(&request.op, response_request_id(request), code)
}
fn integers_valid(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_i64().is_some(),
        Value::Array(a) => a.iter().all(integers_valid),
        Value::Object(o) => o.values().all(integers_valid),
        _ => true,
    }
}
fn strict_value(raw: &[u8], allowed: &[&str]) -> Option<Value> {
    validate_strict_json_object(raw).ok()?;
    let v: Value = serde_json::from_slice(raw).ok()?;
    if !v.as_object()?.keys().all(|k| allowed.contains(&k.as_str())) || !integers_valid(&v) {
        return None;
    }
    Some(v)
}
pub fn decode_response(raw: &[u8], request: &WireRequest, http: bool) -> Option<WireResponse> {
    let v = strict_value(
        raw,
        &[
            "version",
            "type",
            "op",
            "request_id",
            "state",
            "data",
            "code",
        ],
    )?;
    let r: WireResponse = serde_json::from_value(v).ok()?;
    if r.version != 1
        || r.msg_type != "response"
        || r.request_id.as_deref() == Some("")
        || r.code.as_deref() == Some("")
    {
        return None;
    }
    let protocol = http
        && r.op == "protocol"
        && r.state == "error"
        && r.code.as_ref().is_some_and(|c| !c.is_empty());
    if r.op != request.op && !protocol {
        return None;
    }
    if let Some(id) = response_request_id(request)
        && (r.request_id.as_deref().is_some_and(|other| other != id)
            || (!protocol && r.request_id.as_deref() != Some(&id)))
    {
        return None;
    }
    Some(r)
}
fn decode_event(raw: &[u8], request: &WireRequest) -> Option<WireResponse> {
    let value = strict_value(
        raw,
        &["version", "type", "name", "request_id", "sequence", "data"],
    )?;
    let e: TerminalEvent = serde_json::from_value(value).ok()?;
    let id = request.request_id.as_deref()?;
    if e.version != 1
        || e.msg_type != "event"
        || e.request_id != id
        || e.sequence <= 0
        || e.data.len() != 3
    {
        return None;
    }
    let record = e.data.get("request")?.as_object()?;
    if record.get("request_id")?.as_str() != Some(id) {
        return None;
    }
    let state = record.get("state")?.as_str()?;
    let code = match e.name.as_str() {
        "lease.granted" => {
            let lease = e.data.get("lease")?.as_object()?;
            e.data.get("resource")?.as_object()?;
            if lease.get("request_id")?.as_str() != Some(id) {
                return None;
            }
            match state {
                "leased" if lease.get("state")?.as_str() == Some("active") => "",
                "released" => "lease_released",
                "expired" => "lease_expired",
                "evicted" => "lease_evicted",
                _ => return None,
            }
        }
        "request.timed_out" | "request.cancelled" => {
            if !e.data.get("lease")?.is_null() || !e.data.get("resource")?.is_null() {
                return None;
            }
            match (e.name.as_str(), state) {
                ("request.timed_out", "timed_out") => "request_timed_out",
                ("request.cancelled", "cancelled") => "request_cancelled",
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(if code.is_empty() {
        WireResponse::ok(&request.op, Some(id.into()), "granted", e.data)
    } else {
        WireResponse::err(&request.op, Some(id.into()), code, e.data)
    })
}
fn runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
#[derive(Clone)]
pub struct UnixClient {
    path: PathBuf,
}
impl UnixClient {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
        }
    }
}
impl TransportClient for UnixClient {
    fn exchange(&self, request: &WireRequest, cancel: &Cancellation) -> WireResponse {
        match runtime() {
            Ok(rt) => rt.block_on(self.exchange_async(request, cancel)),
            Err(_) => failure(request, "daemon_unavailable"),
        }
    }
}
impl UnixClient {
    async fn exchange_async(&self, request: &WireRequest, cancel: &Cancellation) -> WireResponse {
        let Ok(mut raw) = serde_json::to_vec(request) else {
            return failure(request, "invalid_request");
        };
        if raw.len() > MAX_FRAME_BYTES {
            return failure(request, "invalid_request");
        }
        raw.push(b'\n');
        let connected = tokio::select! { biased; _=cancel.cancelled()=>return interrupted(request,false), result=tokio::time::timeout(Duration::from_secs(3),tokio::net::UnixStream::connect(&self.path))=>result };
        let Ok(Ok(mut stream)) = connected else {
            return failure(request, "daemon_unavailable");
        };
        let mut written = 0;
        while written < raw.len() {
            let result = tokio::select! {biased; _=cancel.cancelled()=>return interrupted(request,written>0), result=stream.write(&raw[written..])=>result};
            match result {
                Ok(n) if n > 0 => written += n,
                _ => {
                    return failure(
                        request,
                        if written == 0 {
                            "daemon_unavailable"
                        } else {
                            "result_unknown"
                        },
                    );
                }
            }
        }
        let mut stream = BufReader::new(stream);
        let first = tokio::select! { biased; _=cancel.cancelled()=>return interrupted(request,true), result=read_frame(&mut stream)=>result };
        let Some(response) = first.ok().and_then(|r| decode_response(&r, request, false)) else {
            return failure(request, "result_unknown");
        };
        if response.state != "queued"
            || !matches!(request.op.as_str(), "lease.acquire" | "lease.wait")
        {
            return response;
        }
        let event = tokio::select! {biased; _=cancel.cancelled()=>return interrupted(request,true), result=read_frame(&mut stream)=>result};
        event
            .ok()
            .and_then(|r| decode_event(&r, request))
            .unwrap_or_else(|| failure(request, "result_unknown"))
    }
}
async fn read_frame(
    stream: &mut BufReader<tokio::net::UnixStream>,
) -> Result<Vec<u8>, std::io::Error> {
    let mut raw = Vec::new();
    // Include one optional CR and the newline, while bounding unterminated frames.
    stream
        .take((MAX_FRAME_BYTES + 2) as u64)
        .read_until(b'\n', &mut raw)
        .await?;
    if raw.pop() != Some(b'\n') {
        return Err(std::io::Error::other("invalid_frame"));
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    if raw.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::other("frame_too_large"));
    }
    Ok(raw)
}
/// Optional role inspection, cancellable during both headers and body reads.
/// Failure to inspect does not prevent the authenticated RPC from being attempted.
pub fn inspect_identity(base: &str, token: &str, cancel: &Cancellation) -> Option<Value> {
    haligward_lease_server::tls::ensure_crypto_provider();
    let rt = runtime().ok()?;
    rt.block_on(async {
        let probe = async {
            let url = endpoint_url(base, "auth/me").ok()?;
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .min_tls_version(reqwest::tls::Version::TLS_1_2)
                .build()
                .ok()?;
            let mut response = client.get(url).bearer_auth(token).send().await.ok()?;
            if !response.status().is_success() {
                return None;
            }
            let mut raw = Vec::new();
            while let Some(chunk) = response.chunk().await.ok()? {
                if raw.len().saturating_add(chunk.len()) > 4 << 20 {
                    return None;
                }
                raw.extend_from_slice(&chunk);
            }
            serde_json::from_slice(&raw).ok()
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            result = tokio::time::timeout(Duration::from_secs(30), probe) => result.ok().flatten(),
        }
    })
}
#[derive(Clone)]
pub struct HttpClient {
    base_url: String,
    token: String,
}
impl HttpClient {
    pub fn new(base_url: &str, token: &str) -> Self {
        haligward_lease_server::tls::ensure_crypto_provider();
        Self {
            base_url: base_url.into(),
            token: token.into(),
        }
    }
}
impl TransportClient for HttpClient {
    fn exchange(&self, request: &WireRequest, cancel: &Cancellation) -> WireResponse {
        match runtime() {
            Ok(rt) => rt.block_on(self.exchange_async(request, cancel)),
            Err(_) => failure(request, "daemon_unavailable"),
        }
    }
}
impl HttpClient {
    async fn exchange_async(&self, request: &WireRequest, cancel: &Cancellation) -> WireResponse {
        let mut wire = request.clone();
        wire.auth_token = None;
        let Ok(raw) = serde_json::to_vec(&wire) else {
            return failure(request, "invalid_request");
        };
        if raw.len() > MAX_FRAME_BYTES {
            return failure(request, "invalid_request");
        }
        let Ok(url) = endpoint_url(&self.base_url, "v1/rpc") else {
            return failure(request, "invalid_request");
        };
        let Ok(client) = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .build()
        else {
            return failure(request, "daemon_unavailable");
        };
        let sent = Arc::new(AtomicBool::new(false));
        let marker = sent.clone();
        let len = raw.len();
        let body = reqwest::Body::wrap_stream(futures_util::stream::once(async move {
            marker.store(true, Ordering::SeqCst);
            Ok::<_, std::io::Error>(raw)
        }));
        let mut builder = client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::CONTENT_LENGTH, len)
            .body(body);
        if !self.token.is_empty() {
            builder = builder.bearer_auth(&self.token);
        }
        let result = tokio::select! {biased; _=cancel.cancelled()=>return interrupted(request,sent.load(Ordering::SeqCst)), result=builder.send()=>result};
        let mut response = match result {
            Ok(r) => r,
            Err(e) => {
                return failure(
                    request,
                    if e.is_connect() || !sent.load(Ordering::SeqCst) {
                        "daemon_unavailable"
                    } else {
                        "result_unknown"
                    },
                );
            }
        };
        let mut raw = Vec::new();
        loop {
            let result = tokio::select! {biased; _=cancel.cancelled()=>return interrupted(request,true), result=response.chunk()=>result};
            match result {
                Ok(Some(chunk)) if raw.len().saturating_add(chunk.len()) <= MAX_FRAME_BYTES => {
                    raw.extend_from_slice(&chunk)
                }
                Ok(None) => break,
                _ => return failure(request, "result_unknown"),
            }
        }
        decode_response(&raw, request, true).unwrap_or_else(|| failure(request, "result_unknown"))
    }
}
pub fn valid_http_base_url(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
    })
}
pub fn endpoint_url(base: &str, path: &str) -> Result<url::Url, &'static str> {
    if !valid_http_base_url(base) {
        return Err("invalid_request");
    }
    let mut url = url::Url::parse(base).map_err(|_| "invalid_request")?;
    url.set_query(None);
    {
        let mut segments = url.path_segments_mut().map_err(|_| "invalid_request")?;
        segments.pop_if_empty();
        segments.extend(path.trim_start_matches('/').split('/'));
    }
    Ok(url)
}
/// Names are validated and appended as separate segments, never encoded as `id%2Fowner`.
pub fn append_name(url: &mut url::Url, name: &str) -> Result<(), &'static str> {
    if !haligward_lease_wire::validate_subject(name)
        || name
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err("invalid_request");
    }
    url.path_segments_mut()
        .map_err(|_| "invalid_request")?
        .pop_if_empty()
        .extend(name.split('/'));
    Ok(())
}
