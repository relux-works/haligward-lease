#![forbid(unsafe_code)]
//! Shared live-daemon harness for the executable `CONF-001..004` suites.
//!
//! Every daemon started here is a real `Server::start_daemon` instance backed by
//! the real SQLite `Store` and `EvictionDispatcher`. It runs on a dedicated
//! thread with its own Tokio runtime, so test bodies stay synchronous and can
//! use blocking HTTP clients, Unix sockets and in-process CLI entry points.
//! State lives under short `/tmp` directories (Unix `sun_path` limit) and every
//! in-process listener binds `127.0.0.1:0`.

use std::collections::BTreeMap;
use std::fmt::{Debug, Display};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haligward_lease_authstub::{
    DEFAULT_STUB_ISSUER, Identity, MultiKeyJwsVerifier, PrincipalKind, SignOptions, sign_hs256,
};
use haligward_lease_server::store_api::EvictionNotice;
use haligward_lease_server::{
    Clock, ClockError, ClockSample, SanctuaryNotifier, Server, ServerConfig, StoreError,
};
use serde_json::{Value, json};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type TestResult<T = ()> = Result<T, BoxError>;

/// Exact SPEC-001 HL-CORE-009 audit allowlist, in wire order.
pub const AUDIT_FIELDS: [&str; 17] = [
    "sequence",
    "at",
    "operation",
    "actor_kind",
    "actor_component",
    "cause",
    "cause_ref_kind",
    "cause_ref_id",
    "origin",
    "request_id",
    "requester_id",
    "holder_id",
    "legacy_unattributed",
    "target_id",
    "result_code",
    "from_state",
    "to_state",
];

pub const SECOND: i64 = 1_000_000_000;
pub const BOOT_A: &str = "0c0f0a11-0000-4000-8000-00000000000a";
pub const BOOT_B: &str = "0c0f0a11-0000-4000-8000-00000000000b";
/// Shared HS256 fixture secret (>= 32 bytes, never a real credential).
pub const HMAC_SECRET: &[u8] = b"conformance-fixture-hmac-secret-0123456789";

// ---------------------------------------------------------------------------
// Assertions that return errors instead of panicking.
// ---------------------------------------------------------------------------

pub fn fail<T>(message: impl Display) -> TestResult<T> {
    Err(message.to_string().into())
}

pub fn ensure(condition: bool, context: impl Display) -> TestResult {
    if condition {
        Ok(())
    } else {
        fail(format!("assertion failed: {context}"))
    }
}

pub fn ensure_eq<A, B>(actual: A, expected: B, context: impl Display) -> TestResult
where
    A: PartialEq<B> + Debug,
    B: Debug,
{
    if actual == expected {
        Ok(())
    } else {
        fail(format!("{context}: expected {expected:?}, got {actual:?}"))
    }
}

pub fn ensure_ne<A, B>(actual: A, unexpected: B, context: impl Display) -> TestResult
where
    A: PartialEq<B> + Debug,
    B: Debug,
{
    if actual == unexpected {
        fail(format!("{context}: unexpected value {actual:?}"))
    } else {
        Ok(())
    }
}

/// Reads a string at a JSON pointer.
pub fn text(value: &Value, pointer: &str) -> TestResult<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing string {pointer} in {value}").into())
}

/// Reads an integer at a JSON pointer.
pub fn int(value: &Value, pointer: &str) -> TestResult<i64> {
    value
        .pointer(pointer)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("missing integer {pointer} in {value}").into())
}

/// Reads an array at a JSON pointer.
pub fn array<'a>(value: &'a Value, pointer: &str) -> TestResult<&'a Vec<Value>> {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing array {pointer} in {value}").into())
}

/// Asserts a successful wire response with the given state.
pub fn ok_state(response: &Value, state: &str) -> TestResult {
    ensure(
        response.get("code").is_none() && response["state"] == state,
        format!("expected state {state}, got {response}"),
    )
}

/// Asserts a wire refusal with the given code.
pub fn refused(response: &Value, code: &str) -> TestResult {
    ensure(
        response["state"] == "error" && response["code"] == code,
        format!("expected refusal {code}, got {response}"),
    )
}

pub fn keys(value: &Value) -> Vec<String> {
    value
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

/// Asserts every audit entry carries exactly the 17 allowlisted fields.
pub fn ensure_audit_allowlist(entries: &[Value]) -> TestResult {
    let mut expected: Vec<String> = AUDIT_FIELDS.iter().map(|s| (*s).to_owned()).collect();
    expected.sort();
    for entry in entries {
        let mut got = keys(entry);
        got.sort();
        ensure_eq(&got, &expected, "audit field allowlist")?;
    }
    Ok(())
}

pub fn wait_for<T>(
    timeout: Duration,
    what: &str,
    mut probe: impl FnMut() -> TestResult<Option<T>>,
) -> TestResult<T> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(value) = probe()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return fail(format!("timed out waiting for {what}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------------------
// Filesystem fixtures.
// ---------------------------------------------------------------------------

/// Private, canonical `/tmp` root removed on drop.
pub struct Root {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl Root {
    pub fn new() -> TestResult<Self> {
        let dir = tempfile::Builder::new().prefix("hlc-").tempdir_in("/tmp")?;
        let path = fs::canonicalize(dir.path())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self { _dir: dir, path })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
    /// Default state directory (`<root>/s`).
    pub fn state(&self) -> PathBuf {
        self.path.join("s")
    }
    pub fn db(&self) -> PathBuf {
        self.state().join("leases.sqlite")
    }
}

pub fn write_private(path: &Path, contents: &[u8], mode: u32) -> TestResult {
    fs::write(path, contents)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

pub fn mode_of(path: &Path) -> TestResult<u32> {
    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
}

/// Concatenated bytes of the SQLite database and its live sidecars.
pub fn db_bytes(db: &Path) -> TestResult<Vec<u8>> {
    let mut out = fs::read(db)?;
    for suffix in ["-wal", "-journal"] {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        if let Ok(extra) = fs::read(PathBuf::from(name)) {
            out.extend_from_slice(&extra);
        }
    }
    Ok(out)
}

pub fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn free_port() -> TestResult<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

// ---------------------------------------------------------------------------
// Deterministic clock.
// ---------------------------------------------------------------------------

/// Controllable clock: tests advance monotonic time, jump wall time, or reboot.
pub struct ManualClock(Mutex<ClockSample>);

impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(ClockSample {
            wall: SystemTime::now(),
            monotonic_ns: SECOND,
            boot_session_id: BOOT_A.to_owned(),
        })))
    }
    fn with<T>(&self, f: impl FnOnce(&mut ClockSample) -> T) -> TestResult<T> {
        let mut guard = self.0.lock().map_err(|_| "clock poisoned")?;
        Ok(f(&mut guard))
    }
    /// Advances monotonic and wall time together.
    pub fn advance(&self, ns: i64) -> TestResult {
        let step = Duration::from_nanos(u64::try_from(ns)?);
        self.with(|s| {
            s.monotonic_ns += ns;
            s.wall += step;
        })
    }
    /// Moves wall time only (monotonic comparisons must ignore it).
    pub fn jump_wall_back(&self, by: Duration) -> TestResult {
        self.with(|s| {
            s.wall = s.wall.checked_sub(by).unwrap_or(UNIX_EPOCH);
        })
    }
    pub fn reboot(&self, boot: &str) -> TestResult {
        self.with(|s| {
            s.boot_session_id = boot.to_owned();
            s.monotonic_ns = SECOND;
        })
    }
}

impl Clock for ManualClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        self.0.lock().map_err(|_| ClockError).map(|s| s.clone())
    }
}

// ---------------------------------------------------------------------------
// Identity fixtures.
// ---------------------------------------------------------------------------

pub fn identity(sub: &str) -> Identity {
    let now = now_unix();
    Identity {
        iss: DEFAULT_STUB_ISSUER.to_owned(),
        sub: sub.to_owned(),
        kind: PrincipalKind::Human,
        role_profile: String::new(),
        execution: String::new(),
        supervisor: String::new(),
        host: String::new(),
        iat: now - 5,
        exp: now + 3600,
        jti: String::new(),
    }
}

pub fn hs256(sub: &str) -> TestResult<String> {
    Ok(sign_hs256(
        &identity(sub),
        HMAC_SECRET,
        SignOptions::default(),
    )?)
}

pub fn hs256_identity(id: &Identity) -> TestResult<String> {
    Ok(sign_hs256(id, HMAC_SECRET, SignOptions::default())?)
}

pub fn hmac_verifier() -> TestResult<Arc<MultiKeyJwsVerifier>> {
    Ok(Arc::new(MultiKeyJwsVerifier::new(
        Some(HMAC_SECRET),
        &BTreeMap::new(),
        None,
        &[],
        None,
    )?))
}

// ---------------------------------------------------------------------------
// Wire frames.
// ---------------------------------------------------------------------------

/// Builds a request frame; key operations (`lease.acquire|wait|cancel`) carry `request_id`.
pub fn frame(op: &str, request_id: &str, data: Value) -> Value {
    let mut out = json!({"version":1,"type":"request","op":op,"data":data});
    if haligward_lease_wire::is_key_operation(op) {
        out["request_id"] = json!(request_id);
    }
    out
}

pub fn with_token(mut request: Value, token: &str) -> Value {
    request["auth_token"] = json!(token);
    request
}

pub fn acquire_data(tag: &str, duration_ns: i64, wait_ns: Option<i64>) -> Value {
    match wait_ns {
        Some(wait) => {
            json!({"tag":tag,"duration_ns":duration_ns,"wait_mode":"wait","wait_timeout_ns":wait})
        }
        None => json!({"tag":tag,"duration_ns":duration_ns,"wait_mode":"no_wait"}),
    }
}

// ---------------------------------------------------------------------------
// Live daemon.
// ---------------------------------------------------------------------------

pub fn startup_code(error: &StoreError) -> String {
    match error {
        StoreError::Startup(code) => code.clone(),
        other => other.wire_code().to_owned(),
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub raw: Vec<u8>,
    pub body: Value,
}

impl Reply {
    pub fn header(&self, name: &str) -> String {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    }
}

type Ready = Result<(Option<SocketAddr>, PathBuf), String>;

/// A real `Server::start_daemon` running on its own runtime thread.
pub struct Daemon {
    http: Option<SocketAddr>,
    socket: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<Result<(), String>>>,
    client: reqwest::blocking::Client,
}

/// Accepts every Sanctuary notice in-process. Installed by default so the
/// dispatcher never resolves a host `haligward-sanctuary` binary from `PATH`.
pub struct NullSanctuary;

impl SanctuaryNotifier for NullSanctuary {
    fn notify(&self, _target: &str, _notice: &EvictionNotice, _prompt: &str) -> Result<(), String> {
        Ok(())
    }
}

pub fn base_config(root: &Root) -> ServerConfig {
    ServerConfig {
        state_dir: Some(root.state()),
        http_listen_addr: Some("127.0.0.1:0".to_owned()),
        sanctuary_notifier: Some(Arc::new(NullSanctuary)),
        ..ServerConfig::default()
    }
}

impl Daemon {
    /// Starts a daemon; the inner `Err` carries the public startup refusal code.
    pub fn try_start(config: ServerConfig) -> TestResult<Result<Self, String>> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Ready>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || -> Result<(), String> {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async move {
                let mut server = match Server::start_daemon(config).await {
                    Ok(server) => server,
                    Err(error) => {
                        let _ = ready_tx.send(Err(startup_code(&error)));
                        return Ok(());
                    }
                };
                let _ = ready_tx.send(Ok((server.http_addr(), server.socket_path().to_owned())));
                let _ = stop_rx.await;
                server.close().await.map_err(|e| startup_code(&e))
            })
        });
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let ready = ready_rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| "daemon did not report readiness")?;
        let (http, socket) = match ready {
            Ok(ready) => ready,
            Err(code) => {
                let _ = thread.join();
                return Ok(Err(code));
            }
        };
        Ok(Ok(Self {
            http,
            socket,
            stop: Some(stop_tx),
            thread: Some(thread),
            client,
        }))
    }

    pub fn start(config: ServerConfig) -> TestResult<Self> {
        match Self::try_start(config)? {
            Ok(daemon) => Ok(daemon),
            Err(code) => fail(format!("daemon startup refused: {code}")),
        }
    }

    /// Graceful `Server::close`; fails if any worker or the dispatcher failed.
    pub fn close(mut self) -> TestResult {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        match self.thread.take().map(JoinHandle::join) {
            Some(Ok(Ok(()))) | None => Ok(()),
            Some(Ok(Err(code))) => fail(format!("server close failed: {code}")),
            Some(Err(_)) => fail("daemon thread crashed"),
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub fn base(&self) -> TestResult<String> {
        self.http
            .map(|addr| format!("http://{addr}"))
            .ok_or_else(|| "HTTP listener not configured".into())
    }

    pub fn client(&self) -> &reqwest::blocking::Client {
        &self.client
    }

    pub fn http(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> TestResult<Reply> {
        let method = reqwest::Method::from_bytes(method.as_bytes())?;
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base()?));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }
        to_reply(request.send()?)
    }

    pub fn get(&self, path: &str, token: Option<&str>) -> TestResult<Reply> {
        self.http("GET", path, token, None)
    }

    pub fn post(&self, path: &str, token: Option<&str>, body: &Value) -> TestResult<Reply> {
        self.http("POST", path, token, Some(serde_json::to_vec(body)?))
    }

    pub fn rpc(&self, token: &str, request: &Value) -> TestResult<Reply> {
        self.post("/v1/rpc", Some(token), request)
    }

    /// Sends one frame over the Unix socket and returns the first response line.
    pub fn unix(&self, request: &Value) -> TestResult<Value> {
        let mut line = self.unix_line()?;
        line.send(request)?;
        line.recv()
    }

    pub fn unix_raw(&self, bytes: &[u8]) -> TestResult<Value> {
        let mut line = self.unix_line()?;
        line.send_raw(bytes)?;
        line.recv()
    }

    pub fn unix_line(&self) -> TestResult<UnixLine> {
        UnixLine::connect(&self.socket)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn to_reply(response: reqwest::blocking::Response) -> TestResult<Reply> {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let raw = response.bytes()?.to_vec();
    let body = if raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&raw)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()))
    };
    Ok(Reply {
        status,
        headers,
        raw,
        body,
    })
}

/// JSON-Lines Unix socket client with bounded reads.
pub struct UnixLine {
    reader: BufReader<UnixStream>,
}

impl UnixLine {
    pub fn connect(path: &Path) -> TestResult<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        Ok(Self {
            reader: BufReader::new(stream),
        })
    }
    pub fn send(&mut self, request: &Value) -> TestResult {
        let mut bytes = serde_json::to_vec(request)?;
        bytes.push(b'\n');
        self.send_raw(&bytes)
    }
    pub fn send_raw(&mut self, bytes: &[u8]) -> TestResult {
        self.reader.get_mut().write_all(bytes)?;
        Ok(())
    }
    pub fn recv(&mut self) -> TestResult<Value> {
        let mut line = String::new();
        if self.reader.read_line(&mut line)? == 0 {
            return fail("unexpected EOF on Unix socket");
        }
        Ok(serde_json::from_str(&line)?)
    }
    pub fn set_timeout(&self, timeout: Duration) -> TestResult {
        self.reader.get_ref().set_read_timeout(Some(timeout))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Webhook capture sink.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Captured {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Minimal loopback HTTP/1.1 sink recording every request.
pub struct WebhookSink {
    pub url: String,
    captured: Arc<Mutex<Vec<Captured>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WebhookSink {
    pub fn new(status: u16, delay: Duration) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let url = format!("http://{}/hook", listener.local_addr()?);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, flag) = (captured.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Ok(request) = read_http_request(stream, status, delay, &flag)
                            && let Ok(mut all) = sink.lock()
                        {
                            all.push(request);
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Ok(Self {
            url,
            captured,
            stop,
            thread: Some(thread),
        })
    }
    pub fn requests(&self) -> TestResult<Vec<Captured>> {
        Ok(self.captured.lock().map_err(|_| "sink poisoned")?.clone())
    }
}

impl Drop for WebhookSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_http_request(
    mut stream: TcpStream,
    status: u16,
    delay: Duration,
    stop: &AtomicBool,
) -> TestResult<Captured> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return fail("client closed before headers");
        }
        raw.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(raw.get(..header_end).unwrap_or_default()).into_owned();
    let mut lines = head.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("")
        .to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = raw.get(header_end + 4..).unwrap_or_default().to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let deadline = Instant::now() + delay;
    while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let reply = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(reply.as_bytes());
    Ok(Captured {
        path,
        headers,
        body,
    })
}

/// Go-compatible `sha256=<hex>` webhook signature.
pub fn hmac_sha256_signature(secret: &[u8], payload: &[u8]) -> TestResult<String> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret)?;
    mac.update(payload);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}
