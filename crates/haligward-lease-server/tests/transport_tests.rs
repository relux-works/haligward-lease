#![cfg(not(miri))]

//! Live transport conformance for SPEC-001..004 / CONF-001..004.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime};

use haligward_lease_core::CoreError;
use haligward_lease_server::{
    AcquireInput, Clock, ClockError, ClockSample, EvictionDispatcher, EvictionNotice,
    ExternalSsoRuntime, HookPatch, LeaseStore, PendingEvictionJob, PoolPolicyInput,
    ResolvedAuthTarget, SanctuaryNotifier, ServerConfig, SsoCaller, SsoGlobalRole, SsoHttpError,
    StoreError, StoreOutcome, TerminalEvent,
    http_server::SESSION_COOKIE,
    protocol::{Protocol, RawObject, parse_bearer_token},
    seallink_identity,
    server::Server,
    tls::prepare_tls,
    unix_server,
};
use haligward_lease_wire::{
    AuthRole, Grant, Identity, IdentityVerifier, MAX_FRAME_BYTES, PrincipalKind, VerifiedIdentity,
    WireResponse, is_key_operation,
};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Notify, broadcast, watch};
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
fn object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}
fn raw_string(data: &RawObject, key: &str) -> Option<String> {
    data.get(key)
        .and_then(|raw| serde_json::from_str(raw.get()).ok())
}

#[derive(Default)]
struct MemoryState {
    grants: Vec<Grant>,
    requests: BTreeMap<String, AcquireInput>,
    terminal: BTreeMap<String, TerminalEvent>,
    resources: BTreeMap<String, String>,
    last_acquire: Option<AcquireInput>,
    last_policy: Option<PoolPolicyInput>,
    calls: Vec<String>,
}

struct MemoryStore {
    state: Mutex<MemoryState>,
    events: broadcast::Sender<TerminalEvent>,
    changes: watch::Sender<u64>,
    subscribed: Notify,
    passes: AtomicUsize,
    deadline: Mutex<Option<i64>>,
    snapshot_race: AtomicBool,
    fail_grants: AtomicBool,
    fail_target: AtomicBool,
    forbidden_thread: Mutex<Option<std::thread::ThreadId>>,
    status_override: Mutex<Option<StoreOutcome>>,
    record_gate: Option<Arc<BlockingGate>>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            state: Mutex::new(MemoryState::default()),
            events: broadcast::channel(4).0,
            changes: watch::channel(0).0,
            subscribed: Notify::new(),
            passes: AtomicUsize::new(0),
            deadline: Mutex::new(None),
            snapshot_race: AtomicBool::new(false),
            fail_grants: AtomicBool::new(false),
            fail_target: AtomicBool::new(false),
            forbidden_thread: Mutex::new(None),
            status_override: Mutex::new(None),
            record_gate: None,
        }
    }
}

impl MemoryStore {
    fn check_thread(&self) {
        assert_ne!(
            *lock(&self.forbidden_thread),
            Some(std::thread::current().id()),
            "blocking store work on Tokio worker"
        );
    }
    fn record(&self, op: &str) -> StoreOutcome {
        self.check_thread();
        lock(&self.state).calls.push(op.to_owned());
        StoreOutcome::ok("ok", Map::new())
    }
    fn grant(&self, subject: &str, role: AuthRole, scope: &str) {
        lock(&self.state).grants.push(Grant {
            subject: subject.to_owned(),
            role,
            scope: scope.to_owned(),
            granted_by: "test".to_owned(),
            created_at: String::new(),
        });
    }
    fn terminal(&self, id: &str, code: &str) {
        let event = TerminalEvent {
            request_id: id.to_owned(),
            state: if code.is_empty() { "granted" } else { "error" }.to_owned(),
            code: code.to_owned(),
            data: object(
                json!({"request":{"request_id":id,"state":if code.is_empty() {"leased"} else {"cancelled"}}}),
            ),
        };
        lock(&self.state)
            .terminal
            .insert(id.to_owned(), event.clone());
        let _ = self.events.send(event);
    }
    async fn wait_subscribed(&self) -> TestResult {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let notified = self.subscribed.notified();
                if self.events.receiver_count() > 0 {
                    break;
                }
                notified.await;
            }
        })
        .await?;
        Ok(())
    }
}

impl LeaseStore for MemoryStore {
    fn acquire(&self, input: AcquireInput) -> StoreOutcome {
        self.check_thread();
        if input.tag.as_str() == "missing" {
            return StoreOutcome::error("unknown_tag");
        }
        if input.tag.as_str() == "conflict" {
            return StoreOutcome::error("request_id_conflict");
        }
        if input.tag.as_str() == "unavailable" {
            return StoreOutcome::error("storage_unavailable");
        }
        let queued = input.tag.as_str() == "busy";
        let data = object(
            json!({"request":{"request_id":input.request_id.as_str(),"requester_id":input.requester_id.as_str(),"tag":input.tag.as_str(),"state":if queued {"queued"} else {"leased"}}}),
        );
        let mut state = lock(&self.state);
        state.calls.push("lease.acquire".to_owned());
        state.last_acquire = Some(input.clone());
        state
            .requests
            .insert(input.request_id.as_str().to_owned(), input);
        StoreOutcome::ok(if queued { "queued" } else { "granted" }, data)
    }
    fn add_resource_with_class(
        &self,
        tag: &str,
        _class: Option<&str>,
        id: &str,
        _mode: &str,
        _requester_id: &str,
    ) -> StoreOutcome {
        lock(&self.state)
            .resources
            .insert(id.to_owned(), tag.to_owned());
        self.record("resource.add")
    }
    fn set_resource(
        &self,
        operation: &str,
        _id: &str,
        _confirm_stopped: bool,
        _requester_id: &str,
    ) -> StoreOutcome {
        self.record(operation)
    }
    fn configure_pool(&self, input: PoolPolicyInput) -> StoreOutcome {
        lock(&self.state).last_policy = Some(input);
        self.record("pool.configure")
    }
    fn release(&self, _lease_id: &str) -> StoreOutcome {
        self.record("lease.release")
    }
    fn renew(
        &self,
        _lease_id: &str,
        _duration_ns: i64,
        _requester_id: Option<&str>,
    ) -> StoreOutcome {
        self.record("lease.renew")
    }
    fn evict(&self, _lease_id: &str, _requester_id: &str, _reason: &str) -> StoreOutcome {
        self.record("lease.evict")
    }
    fn cancel(&self, request_id: &str) -> StoreOutcome {
        self.terminal(request_id, "request_cancelled");
        self.record("lease.cancel")
    }
    fn status(&self, request_id: Option<&str>, lease_id: Option<&str>) -> StoreOutcome {
        self.check_thread();
        if let Some(outcome) = lock(&self.status_override).clone() {
            return outcome;
        }
        let mut state = lock(&self.state);
        state.calls.push("lease.status".to_owned());
        if let Some(id) = request_id {
            if let Some(event) = state.terminal.get(id) {
                return StoreOutcome {
                    state: event.state.clone(),
                    data: event.data.clone(),
                    code: event.code.clone(),
                };
            }
            if state.requests.contains_key(id) {
                return StoreOutcome::ok(
                    "queued",
                    object(json!({"request":{"request_id":id,"state":"queued"}})),
                );
            }
            StoreOutcome::error("unknown_request")
        } else if lease_id == Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
            StoreOutcome::ok("ok", Map::new())
        } else {
            StoreOutcome::error("unknown_lease")
        }
    }
    fn queue_status(&self, _tag: Option<&str>) -> StoreOutcome {
        self.record("queue.status")
    }
    fn class_queue_status(&self, _class: &str) -> StoreOutcome {
        self.record("queue.status")
    }
    fn service_status(&self) -> StoreOutcome {
        self.record("service.status")
    }
    fn history(&self, _limit: i64, _before: Option<i64>) -> StoreOutcome {
        self.record("audit.list");
        let entries: Vec<_> = lock(&self.state).terminal.values().map(|event| json!({"sequence":7,"request_id":event.request_id,"target_id":event.request_id,"to_state":if event.code == "request_cancelled" {"cancelled"} else if event.code == "request_timed_out" {"timed_out"} else {"leased"}})).collect();
        StoreOutcome::ok("ok", object(json!({"entries":entries})))
    }
    fn eviction_list(&self, _lease_id: Option<&str>, _limit: i64) -> StoreOutcome {
        self.record("eviction.list")
    }
    fn grant_rbac(
        &self,
        _subject: &str,
        _role: &str,
        _scope: &str,
        _granted_by: &str,
    ) -> StoreOutcome {
        self.record("rbac.grant")
    }
    fn revoke_rbac(
        &self,
        _subject: &str,
        _role: &str,
        _scope: &str,
        _revoked_by: &str,
    ) -> StoreOutcome {
        self.record("rbac.revoke")
    }
    fn rbac_list(&self, _subject: Option<&str>, _scope: Option<&str>) -> StoreOutcome {
        self.record("rbac.list")
    }
    fn load_all_rbac_grants(&self) -> Result<Vec<Grant>, StoreError> {
        self.check_thread();
        if self.fail_grants.load(Ordering::SeqCst) {
            return Err(StoreError::StorageUnavailable);
        }
        Ok(lock(&self.state).grants.clone())
    }
    fn resolve_authorization_target(
        &self,
        op: &str,
        request_id: &str,
        data: &RawObject,
    ) -> Result<ResolvedAuthTarget, StoreError> {
        self.check_thread();
        if self.fail_target.load(Ordering::SeqCst) {
            return Err(StoreError::StorageUnavailable);
        }
        let state = lock(&self.state);
        let mut target = ResolvedAuthTarget {
            found: true,
            ..ResolvedAuthTarget::default()
        };
        if matches!(
            op,
            "lease.acquire" | "resource.add" | "pool.configure" | "queue.status"
        ) {
            target.target_tag = raw_string(data, "tag").unwrap_or_default();
            if op != "queue.status"
                && !haligward_lease_wire::valid_tag_or_resource_id(&target.target_tag)
            {
                target.found = false;
            }
        } else if op.starts_with("resource.") {
            let id = raw_string(data, "resource_id").unwrap_or_default();
            target.target_tag = state.resources.get(&id).cloned().unwrap_or_default();
            target.found = !target.target_tag.is_empty();
        } else if matches!(op, "lease.wait" | "lease.cancel")
            || (op == "lease.status" && data.contains_key("request_id"))
        {
            let id = if request_id.is_empty() {
                raw_string(data, "request_id").unwrap_or_default()
            } else {
                request_id.to_owned()
            };
            if let Some(request) = state.requests.get(&id) {
                target.target_tag = request.tag.as_str().to_owned();
                target.owner_sub = request.requester_id.as_str().to_owned();
            } else {
                target.found = false;
            }
        } else if op.starts_with("lease.")
            || (op == "eviction.list" && data.contains_key("lease_id"))
        {
            target.found =
                raw_string(data, "lease_id").as_deref() == Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            target.target_tag = "pool".to_owned();
            target.owner_sub = "consumer".to_owned();
        }
        Ok(target)
    }
    fn ensure_bootstrap_admins(&self, subjects: &[String]) -> Result<(), StoreError> {
        self.check_thread();
        for subject in subjects {
            self.grant(subject, AuthRole::Admin, "*");
        }
        Ok(())
    }
    fn event_snapshot(
        &self,
        request_id: &str,
    ) -> Result<(Option<TerminalEvent>, bool), StoreError> {
        self.check_thread();
        if self.snapshot_race.swap(false, Ordering::SeqCst) {
            self.terminal(request_id, "");
        }
        let state = lock(&self.state);
        Ok((
            state.terminal.get(request_id).cloned(),
            state.requests.contains_key(request_id) && !state.terminal.contains_key(request_id),
        ))
    }
    fn subscribe_events(&self) -> broadcast::Receiver<TerminalEvent> {
        let receiver = self.events.subscribe();
        self.subscribed.notify_waiters();
        receiver
    }
    fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
    fn run_scheduler_pass(&self) -> Result<Option<i64>, StoreError> {
        self.check_thread();
        self.passes.fetch_add(1, Ordering::SeqCst);
        Ok(*lock(&self.deadline))
    }
    fn pending_eviction_jobs(&self) -> Result<Vec<PendingEvictionJob>, StoreError> {
        if self.record_gate.is_none() {
            return Ok(Vec::new());
        }
        Ok((1..=9)
            .map(|id| PendingEvictionJob {
                id,
                attempts: 0,
                channel: "sanctuary_holder".into(),
                target: "worker".into(),
                notice: EvictionNotice {
                    event: "lease.evicted".into(),
                    trigger: "admin".into(),
                    lease_id: format!("{id:032x}"),
                    request_id: id.to_string(),
                    tag: "pool".into(),
                    resource_id: "resource".into(),
                    holder_id: None,
                    fencing_token: id,
                    evicted_by: "admin".into(),
                    ended_at: String::new(),
                    ended_resource_state: "available".into(),
                },
            })
            .collect())
    }
    fn record_eviction_result(
        &self,
        _id: i64,
        _status: &str,
        _attempts: i64,
        _last_error_code: Option<&str>,
    ) -> Result<(), StoreError> {
        if let Some(gate) = &self.record_gate {
            gate.block();
            return Err(StoreError::StorageUnavailable);
        }
        Ok(())
    }
}

fn identity(sub: &str) -> Identity {
    Identity {
        iss: "test-issuer".to_owned(),
        sub: sub.to_owned(),
        kind: PrincipalKind::Human,
        role_profile: String::new(),
        execution: "worker".to_owned(),
        supervisor: "supervisor".to_owned(),
        host: String::new(),
        iat: 1,
        exp: i64::MAX,
        jti: String::new(),
    }
}

#[derive(Default)]
struct StubVerifier {
    calls: AtomicUsize,
}
impl IdentityVerifier for StubVerifier {
    fn verify(&self, token: &str) -> Result<VerifiedIdentity, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let id = match token {
            "stub-admin" => identity("admin"),
            "stub-consumer" => identity("consumer"),
            "stub-watcher" => identity("watcher"),
            _ => return Err(CoreError::Unauthenticated),
        };
        VerifiedIdentity::from_verified_stub(id, 10)
    }
}

#[derive(Default)]
struct MockSso {
    calls: AtomicUsize,
    auth_gate: Option<Arc<BlockingGate>>,
    routes: Mutex<Vec<String>>,
    forbidden_thread: Mutex<Option<std::thread::ThreadId>>,
}
impl MockSso {
    fn check_thread(&self) {
        assert_ne!(
            *lock(&self.forbidden_thread),
            Some(std::thread::current().id()),
            "blocking SSO work on Tokio worker"
        );
    }
    fn response(&self, route: &str) -> Result<Value, SsoHttpError> {
        self.check_thread();
        lock(&self.routes).push(route.to_owned());
        Ok(json!({"route":route}))
    }
}
impl ExternalSsoRuntime for MockSso {
    fn service_id(&self) -> &str {
        self.check_thread();
        "test-service"
    }
    fn registry_url(&self) -> &str {
        "https://registry.example.invalid"
    }
    fn network(&self) -> &str {
        self.check_thread();
        "regtest"
    }
    fn authenticate_session(&self, token: &str) -> Result<SsoCaller, SsoHttpError> {
        self.check_thread();
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.auth_gate {
            gate.block();
        }
        let role = match token {
            "slsso_admin" | "slsso_disabled" => SsoGlobalRole::Admin,
            "slsso_superadmin" => SsoGlobalRole::Superadmin,
            "slsso_user" | "slsso_watcher" | "slsso_pool_admin" | "slsso_collision" => {
                SsoGlobalRole::User
            }
            "slsso_guest" => SsoGlobalRole::Guest,
            "slsso_forbidden" => return Err(SsoHttpError::new(403, "FORBIDDEN", "disabled")),
            _ => return Err(SsoHttpError::new(401, "UNAUTHENTICATED", "invalid session")),
        };
        let mut scopes = BTreeMap::new();
        scopes.insert(
            "pool".to_owned(),
            match token {
                "slsso_watcher" => "read",
                "slsso_pool_admin" => "admin",
                _ => "write",
            }
            .to_owned(),
        );
        if token == "slsso_collision" {
            scopes.insert("pool".to_owned(), "write".to_owned());
            scopes.insert("tag:pool".to_owned(), "read".to_owned());
        }
        Ok(SsoCaller {
            identity: seallink_identity("test-subject", role),
            sub: "test-subject".to_owned(),
            name: "test-account".to_owned(),
            card_digest: "test-digest".to_owned(),
            record: json!({"sub":"test-subject","role":role.as_str(),"card_digest":"test-digest"}),
            global_role: role,
            disabled: token == "slsso_disabled",
            scopes,
            capabilities: vec!["*".to_owned()],
            session_id: "test-session".to_owned(),
            expires_at: 4_070_908_800,
        })
    }
    fn create_challenge(&self, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("challenge")
    }
    fn verify_challenge(&self, body: Value) -> Result<(Value, Option<String>), SsoHttpError> {
        self.check_thread();
        if body.get("fail").is_some() {
            return Err(SsoHttpError::new(409, "CONFLICT", "test conflict"));
        }
        Ok((
            json!({"token":"slsso_admin","token_type":"Bearer"}),
            Some("slsso_admin".to_owned()),
        ))
    }
    fn logout(&self, _raw_token: &str) -> Result<Value, SsoHttpError> {
        self.response("logout")
    }
    fn redeem_invite(&self, _caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("redeem")
    }
    fn status(&self, _caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        self.response("status")
    }
    fn list_identities(
        &self,
        _caller: &SsoCaller,
        _role_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError> {
        self.response("identities")
    }
    fn list_guests(&self, _caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        self.response("guests")
    }
    fn approve_identity(&self, _caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("approve")
    }
    fn revoke_identity(&self, _caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("revoke")
    }
    fn list_invites(
        &self,
        _caller: &SsoCaller,
        _project_id_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError> {
        self.response("invites")
    }
    fn mint_invite(&self, _caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("mint")
    }
    fn revoke_invite(&self, _caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("revoke-invite")
    }
    fn list_roles(&self, _caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        self.response("roles")
    }
    fn get_role(&self, _caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError> {
        if slug == "missing" {
            return Err(SsoHttpError::new(404, "NOT_FOUND", "role preset not found"));
        }
        self.response("role")
    }
    fn save_role(&self, _caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        self.response("save-role")
    }
    fn delete_role(&self, _caller: &SsoCaller, _slug: &str) -> Result<Value, SsoHttpError> {
        self.response("delete-role")
    }
}

struct TestClock;
impl Clock for TestClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        Ok(ClockSample {
            wall: SystemTime::now(),
            monotonic_ns: 1_000,
            boot_session_id: "00000000-0000-0000-0000-000000000001".to_owned(),
        })
    }
}

fn private_temp_dir() -> Result<TempDir, io::Error> {
    let dir = TempDir::new()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn base_config(dir: &TempDir) -> Result<ServerConfig, io::Error> {
    Ok(ServerConfig {
        state_dir: Some(dir.path().canonicalize()?),
        http_listen_addr: Some("127.0.0.1:0".to_owned()),
        clock: Some(Arc::new(TestClock)),
        identity_verifier: Some(Arc::new(StubVerifier::default())),
        bootstrap_admins: vec!["admin".to_owned()],
        ..ServerConfig::default()
    })
}

async fn running(
    config: ServerConfig,
) -> Result<(Arc<MemoryStore>, Server<MemoryStore>, String), Box<dyn Error + Send + Sync>> {
    let store = Arc::new(MemoryStore::default());
    store.grant("consumer", AuthRole::Consumer, "tag:pool");
    store.grant("watcher", AuthRole::Watcher, "tag:pool");
    let mut server = Server::new(store.clone(), config);
    server.start().await?;
    let addr = server
        .http_addr()
        .ok_or_else(|| io::Error::other("HTTP not enabled"))?;
    Ok((store, server, format!("http://{addr}")))
}

fn frame(op: &str, id: &str, data: Value) -> Value {
    let mut request = json!({"version":1,"type":"request","op":op,"data":data});
    if is_key_operation(op) {
        request["request_id"] = json!(id);
    }
    request
}
fn acquire(tag: &str) -> Value {
    json!({"tag":tag,"duration_ns":1_000_000,"wait_mode":"no_wait"})
}
async fn rpc(
    client: &Client,
    base: &str,
    token: &str,
    request: &Value,
) -> Result<reqwest::Response, reqwest::Error> {
    client
        .post(format!("{base}/v1/rpc"))
        .bearer_auth(token)
        .json(request)
        .send()
        .await
}
async fn line(reader: &mut BufReader<UnixStream>) -> Result<Value, Box<dyn Error + Send + Sync>> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)).await??;
    if n == 0 {
        return Err(io::Error::other("unexpected EOF").into());
    }
    Ok(serde_json::from_str(&line)?)
}

#[tokio::test]
async fn unix_live_frames_permissions_and_shutdown() -> TestResult {
    let dir = private_temp_dir()?;
    let (_, mut server, _) = running(base_config(&dir)?).await?;
    assert_eq!(
        std::fs::metadata(server.socket_path())?.mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::metadata(dir.path())?.mode() & 0o777, 0o700);
    let stream = UnixStream::connect(server.socket_path()).await?;
    unix_server::check_peer_uid(&stream, nix::unistd::geteuid().as_raw())?;
    assert!(
        unix_server::check_peer_uid(&stream, nix::unistd::geteuid().as_raw().wrapping_add(1))
            .is_err()
    );
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(
            b"{\"version\":1,\"type\":\"request\",\"op\":\"service.status\",\"data\":{}}\r\n",
        )
        .await?;
    assert_eq!(line(&mut reader).await?["state"], "ok");
    reader.get_mut().write_all(b"{\"version\":1,\"version\":1,\"type\":\"request\",\"op\":\"service.status\",\"data\":{}}\n").await?;
    assert_eq!(line(&mut reader).await?["code"], "invalid_json");
    let mut rest = String::new();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut rest)).await??,
        0
    );
    let mut oversized = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    oversized
        .get_mut()
        .write_all(&vec![b'x'; MAX_FRAME_BYTES + 1])
        .await?;
    assert_eq!(line(&mut oversized).await?["code"], "frame_too_large");
    assert_eq!(oversized.read_line(&mut rest).await?, 0);
    let mut incomplete = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    incomplete.get_mut().write_all(b"{").await?;
    incomplete.get_mut().shutdown().await?;
    assert_eq!(line(&mut incomplete).await?["code"], "invalid_json");
    let mut idle = UnixStream::connect(server.socket_path()).await?;
    let socket = server.socket_path().to_owned();
    server.close().await?;
    assert!(!socket.exists());
    let mut one = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), idle.read(&mut one)).await??,
        0
    );
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn unix_peer_enforcement_uses_kernel_credentials() -> TestResult {
    let (client, stream) = UnixStream::pair()?;
    let protocol = Arc::new(Protocol::new(
        Arc::new(MemoryStore::default()),
        ServerConfig::default(),
    ));
    let worker = tokio::spawn(unix_server::serve_connection(
        stream,
        protocol,
        nix::unistd::geteuid().as_raw().wrapping_add(1),
        CancellationToken::new(),
    ));
    let mut reader = BufReader::new(client);
    assert_eq!(line(&mut reader).await?["code"], "permissions_invalid");
    worker.await??;
    Ok(())
}

#[tokio::test]
async fn unix_stale_socket_and_live_instance_refusal() -> TestResult {
    let dir = private_temp_dir()?;
    let socket = dir.path().canonicalize()?.join("service.sock");
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    // Even without a lock, an accepting daemon must never be unlinked.
    assert!(
        unix_server::bind(
            &socket,
            socket
                .parent()
                .ok_or_else(|| io::Error::other("missing parent"))?
        )
        .await
        .is_err()
    );
    let probe = UnixStream::connect(&socket).await?;
    drop(probe);
    drop(listener);
    let bound = unix_server::bind(
        &socket,
        socket
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )
    .await?;
    let _live = UnixStream::connect(&socket).await?;
    assert!(
        unix_server::bind(
            &socket,
            socket
                .parent()
                .ok_or_else(|| io::Error::other("missing parent"))?
        )
        .await
        .is_err()
    );
    drop(bound);
    assert!(!socket.exists());
    let rebound = unix_server::bind(
        &socket,
        socket
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )
    .await?;
    drop(rebound);
    // A regular file and a permissive parent both fail closed.
    std::fs::write(&socket, b"do not unlink")?;
    assert!(
        unix_server::bind(
            &socket,
            socket
                .parent()
                .ok_or_else(|| io::Error::other("missing parent"))?
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&socket)?, b"do not unlink");
    std::fs::remove_file(&socket)?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
    assert!(
        unix_server::bind(
            &socket,
            socket
                .parent()
                .ok_or_else(|| io::Error::other("missing parent"))?
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn unix_rejects_symlinks_and_preserves_replaced_socket() -> TestResult {
    let dir = private_temp_dir()?;
    let root = dir.path().canonicalize()?;
    let socket = root.join("service.sock");
    let target = root.join("target");
    std::fs::write(&target, b"preserved")?;
    std::os::unix::fs::symlink(&target, &socket)?;
    assert!(
        unix_server::bind(
            &socket,
            socket
                .parent()
                .ok_or_else(|| io::Error::other("missing parent"))?
        )
        .await
        .is_err()
    );
    std::fs::remove_file(&socket)?;
    let bound = unix_server::bind(
        &socket,
        socket
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )
    .await?;
    std::fs::remove_file(&socket)?;
    std::fs::write(&socket, b"replacement")?;
    drop(bound);
    assert_eq!(std::fs::read(&socket)?, b"replacement");
    assert_eq!(std::fs::read(&target)?, b"preserved");
    Ok(())
}

#[tokio::test]
async fn http_rpc_auth_status_headers_and_limits() -> TestResult {
    let dir = private_temp_dir()?;
    let (_, mut server, base) = running(base_config(&dir)?).await?;
    let client = Client::new();
    let request = frame("service.status", "", json!({}));
    let no_auth = client
        .post(format!("{base}/v1/rpc"))
        .json(&request)
        .send()
        .await?;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        no_auth.headers()["www-authenticate"],
        "Bearer realm=\"haligward-lease\""
    );
    assert_eq!(no_auth.headers()["cache-control"], "no-store");
    for header in [
        "Basic stub-admin",
        "Bearer",
        "Bearer ",
        "Bearer stub-admin other",
    ] {
        assert_eq!(
            client
                .post(format!("{base}/v1/rpc"))
                .header("Authorization", header)
                .json(&request)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        rpc(&client, &base, "stub-admin", &request).await?.status(),
        StatusCode::OK
    );
    for (tag, status, code) in [
        ("missing", 404, "unknown_tag"),
        ("conflict", 409, "request_id_conflict"),
        ("unavailable", 503, "storage_unavailable"),
    ] {
        let response = rpc(
            &client,
            &base,
            "stub-admin",
            &frame("lease.acquire", "req1", acquire(tag)),
        )
        .await?;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: WireResponse = response.json().await?;
        assert_eq!(body.code.as_deref(), Some(code));
        assert_eq!(body.request_id.as_deref(), Some("req1"));
    }
    let huge = client
        .post(format!("{base}/v1/rpc"))
        .bearer_auth("stub-admin")
        .body(vec![b' '; MAX_FRAME_BYTES + 1])
        .send()
        .await?;
    assert_eq!(huge.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(huge.headers()["cache-control"], "no-store");
    assert_eq!(huge.json::<Value>().await?["code"], "frame_too_large");
    for body in [
        b"{} {}".as_slice(),
        b"{\"version\":1,\"version\":1}",
        b"{\"data\":{\"x\":1,\"x\":2}}",
    ] {
        assert_eq!(
            client
                .post(format!("{base}/v1/rpc"))
                .bearer_auth("stub-admin")
                .body(body.to_vec())
                .send()
                .await?
                .json::<Value>()
                .await?["code"],
            "invalid_json"
        );
    }
    let mut boundary = serde_json::to_vec(&request)?;
    boundary.resize(MAX_FRAME_BYTES, b' ');
    assert_eq!(
        client
            .post(format!("{base}/v1/rpc"))
            .bearer_auth("stub-admin")
            .body(boundary)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let cookie_only = client
        .post(format!("{base}/v1/rpc"))
        .header("Cookie", format!("{SESSION_COOKIE}=slsso_admin"))
        .json(&request)
        .send()
        .await?;
    assert_eq!(cookie_only.status(), StatusCode::UNAUTHORIZED);
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn provider_isolation_and_sso_denials() -> TestResult {
    for mode in ["seallink", "dual", "stub"] {
        let dir = private_temp_dir()?;
        let stub = Arc::new(StubVerifier::default());
        let sso = Arc::new(MockSso::default());
        let config = ServerConfig {
            auth_provider: Some(mode.to_owned()),
            identity_verifier: Some(stub.clone()),
            seallink_service_id: Some("test-service".to_owned()),
            seallink_runtime: Some(sso.clone()),
            ..base_config(&dir)?
        };
        let (_, mut server, base) = running(config).await?;
        let client = Client::new();
        let request = frame("service.status", "", json!({}));
        let session = rpc(&client, &base, "slsso_admin", &request).await?;
        assert_eq!(
            session.status().as_u16(),
            if mode == "stub" { 401 } else { 200 },
            "mode {mode}"
        );
        let stub_calls = stub.calls.load(Ordering::SeqCst);
        let sso_calls = sso.calls.load(Ordering::SeqCst);
        let local = rpc(&client, &base, "stub-admin", &request).await?;
        if mode != "seallink" {
            assert_eq!(sso.calls.load(Ordering::SeqCst), sso_calls);
        }
        assert_eq!(
            local.status().as_u16(),
            if mode == "seallink" { 401 } else { 200 }
        );
        if mode == "seallink" {
            assert_eq!(stub.calls.load(Ordering::SeqCst), stub_calls);
        }
        if mode == "stub" {
            assert_eq!(sso.calls.load(Ordering::SeqCst), 0);
        }
        for token in ["slsso_guest", "slsso_disabled", "slsso_forbidden"] {
            let response = rpc(&client, &base, token, &request).await?;
            assert_eq!(
                response.status().as_u16(),
                if mode == "stub" { 401 } else { 403 }
            );
        }
        let before = stub.calls.load(Ordering::SeqCst);
        assert_eq!(
            rpc(&client, &base, "slsso_invalid", &request)
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(stub.calls.load(Ordering::SeqCst), before);
        server.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn scoped_rbac_identity_binding_and_hook_injection() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        auth_provider: Some("dual".to_owned()),
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..base_config(&dir)?
    };
    let (store, mut server, base) = running(config).await?;
    let client = Client::new();
    for (token, tag, status) in [
        ("stub-consumer", "pool", 200),
        ("stub-consumer", "other", 403),
        ("stub-watcher", "pool", 403),
        ("stub-admin", "other", 200),
        ("slsso_user", "pool", 200),
        ("slsso_user", "other", 403),
        ("slsso_watcher", "pool", 403),
        ("slsso_admin", "other", 200),
        ("slsso_superadmin", "other", 200),
    ] {
        assert_eq!(
            rpc(
                &client,
                &base,
                token,
                &frame("lease.acquire", "req", acquire(tag))
            )
            .await?
            .status()
            .as_u16(),
            status,
            "{token} {tag}"
        );
    }
    let request = frame("lease.acquire", "bound", acquire("pool"));
    assert_eq!(
        rpc(&client, &base, "stub-consumer", &request)
            .await?
            .status(),
        StatusCode::OK
    );
    {
        let state = lock(&store.state);
        let input = state
            .last_acquire
            .as_ref()
            .ok_or_else(|| io::Error::other("missing acquire"))?;
        assert_eq!(input.requester_id.as_str(), "consumer");
        assert_eq!(
            input
                .notify_sanctuary_holder
                .as_ref()
                .map(|id| id.as_str()),
            Some("worker")
        );
        assert_eq!(
            input
                .notify_sanctuary_supervisor
                .as_ref()
                .map(|id| id.as_str()),
            Some("supervisor")
        );
    }
    let mut spoof = request.clone();
    spoof["data"]["requester_id"] = json!("admin");
    assert_eq!(
        rpc(&client, &base, "stub-consumer", &spoof).await?.status(),
        StatusCode::FORBIDDEN
    );
    let mut spoof = request.clone();
    spoof["data"]["requester_id"] = json!("test-subject");
    assert_eq!(
        rpc(&client, &base, "slsso_user", &spoof).await?.status(),
        StatusCode::FORBIDDEN
    );
    let request = frame("queue.status", "", json!({"tag":"pool"}));
    assert_eq!(
        rpc(&client, &base, "stub-watcher", &request)
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        rpc(&client, &base, "slsso_watcher", &request)
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        rpc(
            &client,
            &base,
            "stub-watcher",
            &frame("service.status", "", json!({}))
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    let request = frame("pool.configure", "", json!({"tag":"pool","priority":1}));
    for (token, status) in [
        ("stub-consumer", 403),
        ("stub-watcher", 403),
        ("stub-admin", 200),
        ("slsso_pool_admin", 200),
    ] {
        assert_eq!(
            rpc(&client, &base, token, &request)
                .await?
                .status()
                .as_u16(),
            status
        );
    }
    store.fail_grants.store(true, Ordering::SeqCst);
    assert_eq!(
        rpc(&client, &base, "stub-admin", &request).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    store.fail_grants.store(false, Ordering::SeqCst);
    store.fail_target.store(true, Ordering::SeqCst);
    assert_eq!(
        rpc(&client, &base, "stub-admin", &request).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    server.close().await?;
    Ok(())
}

#[test]
fn dispatch_all_nineteen_operations_and_policy_null() -> TestResult {
    let store = Arc::new(MemoryStore::default());
    let protocol = Protocol::new(store.clone(), ServerConfig::default());
    let lease = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let vectors = [
        (
            "lease.acquire",
            json!({"tag":"pool","requester_id":"caller","duration_ns":1,"wait_mode":"no_wait"}),
        ),
        ("lease.wait", json!({})),
        ("lease.cancel", json!({})),
        ("lease.release", json!({"lease_id":lease})),
        ("lease.renew", json!({"lease_id":lease,"duration_ns":1})),
        (
            "lease.evict",
            json!({"lease_id":lease,"requester_id":"caller","reason":"reason"}),
        ),
        ("eviction.list", json!({})),
        ("lease.status", json!({"lease_id":lease})),
        (
            "resource.add",
            json!({"tag":"pool","resource_id":"r1","mode":"manual","requester_id":"caller","class":"go-test"}),
        ),
        (
            "resource.disable",
            json!({"resource_id":"r1","requester_id":"caller"}),
        ),
        (
            "resource.enable",
            json!({"resource_id":"r1","requester_id":"caller"}),
        ),
        (
            "resource.recover",
            json!({"resource_id":"r1","requester_id":"caller","confirm_stopped":true}),
        ),
        ("service.status", json!({})),
        ("queue.status", json!({"tag":"pool"})),
        ("audit.list", json!({"limit":20,"before_sequence":10})),
        (
            "pool.configure",
            json!({"tag":"pool","requester_id":"caller","max_active":null,"priority":-1,"max_wait_ns":100,"default_callback_name":""}),
        ),
        (
            "rbac.grant",
            json!({"subject":"caller","role":"consumer","scope":"tag:pool","requester_id":"caller"}),
        ),
        (
            "rbac.revoke",
            json!({"subject":"caller","role":"consumer","scope":"tag:pool","requester_id":"caller"}),
        ),
        ("rbac.list", json!({"subject":"caller","scope":"tag:pool"})),
    ];
    for (op, data) in vectors {
        let (response, malformed) = protocol.handle_authenticated_json(
            &serde_json::to_vec(&frame(op, "req", data))?,
            "",
            false,
        );
        assert!(!malformed, "{op}");
        assert!(response.code.is_none(), "{op}: {:?}", response.code);
        assert_eq!(response.op, op);
    }
    let state = lock(&store.state);
    let policy = state
        .last_policy
        .as_ref()
        .ok_or_else(|| io::Error::other("missing policy"))?;
    assert_eq!(policy.max_active, haligward_lease_core::MaxActivePatch::Clear);
    assert_eq!(policy.priority, Some(-1));
    assert_eq!(policy.default_callback_name, HookPatch::Clear);
    Ok(())
}

#[test]
fn strict_dispatch_refusals_and_response_ids() -> TestResult {
    let protocol = Protocol::new(Arc::new(MemoryStore::default()), ServerConfig::default());
    let vectors = [
        ("lease.acquire", json!({}), "invalid_request"),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":1,"wait_mode":"no_wait"}),
            "invalid_requester_id",
        ),
        (
            "lease.acquire",
            json!({"tag":"Bad","duration_ns":1,"wait_mode":"no_wait","requester_id":"caller"}),
            "invalid_tag",
        ),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":0,"wait_mode":"no_wait","requester_id":"caller"}),
            "invalid_duration",
        ),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":1.0,"wait_mode":"no_wait","requester_id":"caller"}),
            "invalid_request",
        ),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":1,"wait_mode":"other","requester_id":"caller"}),
            "invalid_wait_mode",
        ),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":1,"wait_mode":"wait","requester_id":"caller"}),
            "invalid_wait_timeout",
        ),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":1,"wait_mode":"no_wait","wait_timeout_ns":1,"requester_id":"caller"}),
            "invalid_wait_timeout",
        ),
        (
            "lease.acquire",
            json!({"tag":"pool","duration_ns":1,"wait_mode":"no_wait","notify_callback":"unregistered","requester_id":"caller"}),
            "invalid_request",
        ),
        (
            "resource.add",
            json!({"tag":"pool"}),
            "invalid_requester_id",
        ),
        (
            "resource.add",
            json!({"tag":"Bad","resource_id":"id","mode":"manual","requester_id":"caller"}),
            "invalid_tag",
        ),
        (
            "resource.add",
            json!({"tag":"pool","resource_id":"Bad","mode":"manual","requester_id":"caller"}),
            "invalid_resource_id",
        ),
        (
            "resource.add",
            json!({"tag":"pool","resource_id":"id","mode":"unknown","requester_id":"caller"}),
            "invalid_pool_mode",
        ),
        (
            "resource.add",
            json!({"tag":"pool","resource_id":"id","mode":"manual","requester_id":"caller","class":"unknown"}),
            "invalid_request",
        ),
        (
            "resource.recover",
            json!({"resource_id":"id","confirm_stopped":false,"requester_id":"caller"}),
            "invalid_request",
        ),
        (
            "resource.disable",
            json!({"resource_id":"Bad","requester_id":"caller"}),
            "invalid_resource_id",
        ),
        (
            "resource.enable",
            json!({"resource_id":1,"requester_id":"caller"}),
            "invalid_request",
        ),
        (
            "pool.configure",
            json!({"tag":"Bad","requester_id":"caller"}),
            "invalid_tag",
        ),
        (
            "pool.configure",
            json!({"tag":"pool","requester_id":"caller","max_active":0}),
            "invalid_request",
        ),
        (
            "pool.configure",
            json!({"tag":"pool","requester_id":"caller","priority":1e2}),
            "invalid_request",
        ),
        (
            "pool.configure",
            json!({"tag":"pool","requester_id":"caller","default_webhook_url":"file:///bad"}),
            "invalid_request",
        ),
        (
            "lease.release",
            json!({"lease_id":"bad"}),
            "invalid_lease_id",
        ),
        (
            "lease.renew",
            json!({"lease_id":"bad","duration_ns":1}),
            "invalid_request",
        ),
        (
            "lease.evict",
            json!({"lease_id":"bad","requester_id":"caller"}),
            "invalid_request",
        ),
        (
            "lease.status",
            json!({"lease_id":"bad"}),
            "invalid_lease_id",
        ),
        (
            "lease.status",
            json!({"request_id":"bad id"}),
            "invalid_request_id",
        ),
        (
            "lease.status",
            json!({"request_id":"req","lease_id":"bad"}),
            "invalid_request",
        ),
        ("eviction.list", json!({"limit":101}), "invalid_request"),
        ("service.status", json!({"extra":1}), "invalid_request"),
        ("queue.status", json!({}), "invalid_request"),
        ("queue.status", json!({"tag":"Bad"}), "invalid_request"),
        (
            "queue.status",
            json!({"class":"unknown"}),
            "invalid_request",
        ),
        ("audit.list", json!({"limit":0}), "invalid_request"),
        (
            "audit.list",
            json!({"limit":1,"before_sequence":0}),
            "invalid_request",
        ),
        ("lease.wait", json!({"extra":1}), "invalid_request"),
        ("lease.cancel", json!({"extra":1}), "invalid_request"),
        (
            "rbac.grant",
            json!({"subject":"caller","role":"root","scope":"*","requester_id":"caller"}),
            "invalid_request",
        ),
        (
            "rbac.revoke",
            json!({"subject":"caller","role":"admin","scope":"unknown","requester_id":"caller"}),
            "invalid_request",
        ),
        ("rbac.list", json!({"scope":"unknown"}), "invalid_request"),
    ];
    for (op, data, code) in vectors {
        let (response, malformed) = protocol.handle_authenticated_json(
            &serde_json::to_vec(&frame(op, "req", data))?,
            "",
            false,
        );
        assert!(!malformed);
        assert_eq!(response.code.as_deref(), Some(code), "{op}");
        assert_eq!(
            response.request_id.as_deref(),
            if is_key_operation(op) {
                Some("req")
            } else {
                None
            },
            "{op}"
        );
    }
    for (body, op, code, id) in [
        (
            r#"{"version":2,"type":"request","op":"lease.acquire","request_id":"req","data":{}}"#,
            "lease.acquire",
            "unsupported_version",
            Some("req"),
        ),
        (
            r#"{"version":1.0,"type":"request","op":"service.status","data":{}}"#,
            "service.status",
            "invalid_request",
            None,
        ),
        (
            r#"{"version":1,"type":"request","op":"unknown","data":{}}"#,
            "protocol",
            "unknown_operation",
            None,
        ),
        (
            r#"{"version":1,"type":"request","op":"service.status","request_id":"req","data":{}}"#,
            "service.status",
            "invalid_request",
            None,
        ),
        (
            r#"{"version":1,"type":"request","op":"lease.acquire","request_id":"bad id","data":{"tag":"pool","duration_ns":1,"wait_mode":"no_wait","requester_id":"caller"}}"#,
            "lease.acquire",
            "invalid_request_id",
            None,
        ),
        (
            r#"{"version":1,"type":"request","op":"lease.acquire","request_id":"req","data":{"tag":"pool","duration_ns":1,"wait_mode":"no_wait","requester_id":"\ud800"}}"#,
            "lease.acquire",
            "invalid_requester_id",
            Some("req"),
        ),
        (
            r#"{"version":1,"type":"request","op":"resource.add","data":{"requester_id":"\udfff"}}"#,
            "resource.add",
            "invalid_requester_id",
            None,
        ),
    ] {
        let (response, malformed) = protocol.handle_authenticated_json(body.as_bytes(), "", false);
        assert!(!malformed, "{body}");
        assert_eq!(response.op, op);
        assert_eq!(response.code.as_deref(), Some(code));
        assert_eq!(response.request_id.as_deref(), id);
    }
    Ok(())
}

#[tokio::test]
async fn all_sso_and_role_routes_and_aliases() -> TestResult {
    let dir = private_temp_dir()?;
    let sso = Arc::new(MockSso::default());
    let config = ServerConfig {
        auth_provider: Some("seallink".to_owned()),
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(sso.clone()),
        ..base_config(&dir)?
    };
    let (_, mut server, base) = running(config).await?;
    let client = Client::new();
    for path in ["/healthz", "/v1/health", "/v1/auth/methods"] {
        let response = client.get(format!("{base}{path}")).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: Value = response.json().await?;
        if path.ends_with("methods") {
            assert_eq!(body["provider"], "seallink");
            assert_eq!(body["seallink_enabled"], true);
            assert!(body.get("seallink").is_none());
            assert_eq!(body["token_enabled"], false);
            assert!(body.get("stub").is_none());
            assert_eq!(body["service_id"], "test-service");
            assert_eq!(body["network"], "regtest");
            assert!(body.get("registry").is_none());
        }
    }
    let routes = [
        (Method::POST, "/v1/auth/challenge", json!({}), "challenge"),
        (Method::POST, "/auth/challenge", json!({}), "challenge"),
        (Method::POST, "/v1/auth/verify", json!({"challenge":{}}), ""),
        (Method::POST, "/auth/verify", json!({"challenge":{}}), ""),
        (Method::GET, "/v1/auth/me", json!({}), "me"),
        (Method::GET, "/auth/me", json!({}), "me"),
        (Method::POST, "/v1/auth/logout", json!({}), "logout"),
        (Method::POST, "/auth/logout", json!({}), "logout"),
        (Method::DELETE, "/v1/auth/session", json!({}), "logout"),
        (
            Method::POST,
            "/v1/auth/invites/redeem",
            json!({"invite_token":"invite"}),
            "redeem",
        ),
        (
            Method::POST,
            "/auth/invites/redeem",
            json!({"invite_token":"invite"}),
            "redeem",
        ),
        (Method::GET, "/v1/sso/status", json!({}), "status"),
        (Method::GET, "/v1/sso/identities", json!({}), "identities"),
        (Method::GET, "/v1/sso/guests", json!({}), "guests"),
        (Method::GET, "/auth/admin/guests", json!({}), "guests"),
        (
            Method::POST,
            "/v1/sso/approve",
            json!({"sub":"target","role":"user"}),
            "approve",
        ),
        (
            Method::POST,
            "/auth/admin/approve",
            json!({"sub":"target","role":"user"}),
            "approve",
        ),
        (
            Method::POST,
            "/v1/sso/revoke",
            json!({"sub":"target"}),
            "revoke",
        ),
        (Method::GET, "/v1/sso/invites", json!({}), "invites"),
        (
            Method::POST,
            "/v1/sso/invites",
            json!({"scope":"tag:pool"}),
            "mint",
        ),
        (
            Method::POST,
            "/v1/sso/invites/revoke",
            json!({"jti":"invite"}),
            "revoke-invite",
        ),
        (
            Method::POST,
            "/auth/invites/revoke",
            json!({"jti":"invite"}),
            "revoke-invite",
        ),
        (Method::GET, "/v1/roles", json!({}), "roles"),
        (Method::GET, "/v1/roles/consumer", json!({}), "role"),
        (
            Method::POST,
            "/v1/roles",
            json!({"slug":"custom","capabilities":["leases.read"]}),
            "save-role",
        ),
        (Method::DELETE, "/v1/roles/custom", json!({}), "delete-role"),
    ];
    for (method, path, body, expected) in &routes {
        let response = client
            .request(method.clone(), format!("{base}{path}"))
            .bearer_auth("slsso_admin")
            .json(body)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: Value = response.json().await?;
        if *expected == "me" {
            assert_eq!(body["sub"], "test-subject");
            assert_eq!(body["expires_at"], 4_070_908_800_i64);
            assert_eq!(body["session_expires_at"], 4_070_908_800_i64);
            assert_eq!(
                body["scopes"],
                json!([{"project_id":"pool","level":"write"}])
            );
            assert_eq!(
                body["actor_id"],
                seallink_identity("test-subject", SsoGlobalRole::Admin).sub
            );
        } else if !expected.is_empty() {
            assert_eq!(body["route"], *expected);
        }
    }
    let me: Value = client
        .get(format!("{base}/auth/me"))
        .bearer_auth("slsso_collision")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        me["scopes"],
        json!([
            {"project_id":"pool","level":"write"},
            {"project_id":"tag:pool","level":"read"}
        ])
    );
    for path in ["/v1/auth/me", "/v1/sso/status", "/v1/roles"] {
        let response = client.get(format!("{base}{path}")).send().await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()["www-authenticate"],
            "Bearer realm=\"seallink-sso\""
        );
    }
    for path in ["/v1/sso/status", "/v1/roles"] {
        assert_eq!(
            client
                .get(format!("{base}{path}"))
                .bearer_auth("slsso_guest")
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(format!("{base}{path}"))
                .bearer_auth("slsso_disabled")
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        client
            .get(format!("{base}/v1/auth/me"))
            .bearer_auth("slsso_guest")
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/invites/redeem"))
            .bearer_auth("slsso_guest")
            .json(&json!({"invite_token":"invite"}))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/roles/missing"))
            .bearer_auth("slsso_admin")
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/verify"))
            .json(&json!({"payload":{},"fail":true}))
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/sso/approve"))
            .bearer_auth("slsso_admin")
            .json(&json!({"unexpected":true}))
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    // Repeat every route against a server with no external runtime.
    server.close().await?;
    let dir = private_temp_dir()?;
    let (_, mut server, base) = running(base_config(&dir)?).await?;
    for (method, path, body, _) in routes {
        let response = client
            .request(method, format!("{base}{path}"))
            .json(&body)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.json::<Value>().await?["code"], "SSO_UNAVAILABLE");
    }
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn session_cookies_origin_and_sso_body_caps() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..base_config(&dir)?
    };
    let (_, mut server, base) = running(config).await?;
    let client = Client::new();
    let verify = client
        .post(format!("{base}/v1/auth/verify"))
        .json(&json!({"challenge":{},"set_cookie":true}))
        .send()
        .await?;
    assert_eq!(verify.status(), StatusCode::OK);
    let cookie = verify.headers()["set-cookie"].to_str()?.to_owned();
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    let cookie = cookie
        .split(';')
        .next()
        .ok_or_else(|| io::Error::other("missing cookie"))?;
    assert_eq!(
        client
            .get(format!("{base}/v1/auth/me"))
            .header("Cookie", cookie)
            .header("Origin", &base)
            .header("Sec-Fetch-Site", "same-origin")
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    for (header, value) in [
        ("Origin", "https://evil.example.invalid"),
        ("Origin", "null"),
        ("Sec-Fetch-Site", "cross-site"),
        ("Sec-Fetch-Site", "same-site"),
    ] {
        let response = client
            .get(format!("{base}/v1/auth/me"))
            .header("Cookie", cookie)
            .header(header, value)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.json::<Value>().await?["code"], "ORIGIN_FORBIDDEN");
    }
    let logout = client
        .delete(format!("{base}/v1/auth/session"))
        .header("Cookie", cookie)
        .header("Origin", &base)
        .send()
        .await?;
    assert_eq!(logout.status(), StatusCode::OK);
    assert!(
        logout.headers()["set-cookie"]
            .to_str()?
            .contains("Max-Age=0")
    );
    let no_cookie = client
        .post(format!("{base}/v1/auth/verify"))
        .json(&json!({"challenge":{}}))
        .send()
        .await?;
    assert!(!no_cookie.headers().contains_key("set-cookie"));
    let large = json!({"challenge":"x".repeat(MAX_FRAME_BYTES + 1)});
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/verify"))
            .json(&large)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/verify"))
            .body(vec![b' '; 256 * 1024 + 1])
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/challenge"))
            .body(vec![b' '; MAX_FRAME_BYTES + 1])
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/challenge"))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    for body in ["{} {}", "[]", "{\"x\":1,\"x\":2}"] {
        assert_eq!(
            client
                .post(format!("{base}/v1/auth/challenge"))
                .body(body)
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn queued_waits_events_snapshot_races_lag_and_cancellation() -> TestResult {
    let store = Arc::new(MemoryStore::default());
    let protocol = Arc::new(Protocol::new(store.clone(), ServerConfig::default()));
    let mut data = acquire("busy");
    data["requester_id"] = json!("caller");
    let (queued, _) = protocol.handle_authenticated_json(
        &serde_json::to_vec(&frame("lease.acquire", "queued", data.clone()))?,
        "",
        false,
    );
    assert_eq!(queued.state, "queued");
    let cancel = CancellationToken::new();
    let cloned = protocol.clone();
    let token = cancel.clone();
    let worker = tokio::spawn(async move { cloned.complete_wait(queued, &token).await });
    store.wait_subscribed().await?;
    store.terminal("unrelated", "");
    store.terminal("queued", "");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), worker)
            .await??
            .state,
        "granted"
    );
    // A completion during snapshot cannot be missed.
    let (queued, _) = protocol.handle_authenticated_json(
        &serde_json::to_vec(&frame("lease.acquire", "race", data.clone()))?,
        "",
        false,
    );
    store.snapshot_race.store(true, Ordering::SeqCst);
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(3),
            protocol.complete_wait(queued, &cancel)
        )
        .await?
        .state,
        "granted"
    );
    // Durable snapshot recovery after a broadcast receiver lags.
    let (queued, _) = protocol.handle_authenticated_json(
        &serde_json::to_vec(&frame("lease.acquire", "lag", data.clone()))?,
        "",
        false,
    );
    let cloned = protocol.clone();
    let token = cancel.clone();
    let worker = tokio::spawn(async move { cloned.complete_wait(queued, &token).await });
    store.wait_subscribed().await?;
    store.terminal("lag", "request_cancelled");
    for i in 0..32 {
        store.terminal(&format!("noise{i}"), "");
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), worker)
            .await??
            .code
            .as_deref(),
        Some("request_cancelled")
    );
    let (queued, _) = protocol.handle_authenticated_json(
        &serde_json::to_vec(&frame("lease.acquire", "cancel", data))?,
        "",
        false,
    );
    let cloned = protocol.clone();
    let token = cancel.clone();
    let worker = tokio::spawn(async move { cloned.complete_wait(queued, &token).await });
    store.wait_subscribed().await?;
    cancel.cancel();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), worker)
            .await??
            .code
            .as_deref(),
        Some("daemon_unavailable")
    );
    assert_eq!(store.events.receiver_count(), 0);
    Ok(())
}

#[tokio::test]
async fn live_unix_queue_event_and_http_blocking_wait() -> TestResult {
    let dir = private_temp_dir()?;
    let (store, mut server, base) = running(base_config(&dir)?).await?;
    let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let data = json!({"tag":"busy","duration_ns":1,"wait_mode":"wait","wait_timeout_ns":1_000_000,"requester_id":"caller"});
    let mut bytes = serde_json::to_vec(&frame("lease.acquire", "unix-wait", data))?;
    bytes.push(b'\n');
    reader.get_mut().write_all(&bytes).await?;
    assert_eq!(line(&mut reader).await?["state"], "queued");
    store.wait_subscribed().await?;
    store.terminal("unix-wait", "");
    let event = line(&mut reader).await?;
    assert_eq!(event["type"], "event");
    assert_eq!(event["name"], "lease.granted");
    assert_eq!(event["request_id"], "unix-wait");
    assert_eq!(event["sequence"], 7);
    let client = Client::new();
    let request = frame("lease.acquire", "http-wait", acquire("busy"));
    let base_clone = base.clone();
    let worker = tokio::spawn(async move {
        rpc(&client, &base_clone, "stub-admin", &request)
            .await?
            .json::<Value>()
            .await
    });
    store.wait_subscribed().await?;
    store.terminal("http-wait", "request_cancelled");
    let response = tokio::time::timeout(Duration::from_secs(3), worker).await???;
    assert_eq!(response["code"], "request_cancelled");
    // lease.wait also blocks on an existing queued request.
    store.acquire(
        AcquireInput::parse(
            "wait-op", "admin", "busy", 1, "no_wait", None, None, None, None, None,
        )
        .map_err(io::Error::other)?,
    );
    let base_clone = base.clone();
    let worker = tokio::spawn(async move {
        rpc(
            &Client::new(),
            &base_clone,
            "stub-admin",
            &frame("lease.wait", "wait-op", json!({})),
        )
        .await?
        .json::<Value>()
        .await
    });
    store.wait_subscribed().await?;
    store.terminal("wait-op", "");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), worker).await???["state"],
        "granted"
    );
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn scheduler_changes_deadlines_hook_and_clean_close() -> TestResult {
    let dir = private_temp_dir()?;
    let store = Arc::new(MemoryStore::default());
    let hooks = Arc::new(AtomicUsize::new(0));
    let count = hooks.clone();
    let mut server =
        Server::new(store.clone(), base_config(&dir)?).with_eviction_hook(Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
    server.start().await?;
    tokio::time::timeout(Duration::from_secs(3), async {
        while store.passes.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let before = store.passes.load(Ordering::SeqCst);
    *lock(&store.deadline) = Some(1_000_000);
    store.changes.send_modify(|v| *v += 1);
    tokio::time::timeout(Duration::from_secs(3), async {
        while store.passes.load(Ordering::SeqCst) < before + 3 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    server.close().await?;
    assert_eq!(
        hooks.load(Ordering::SeqCst),
        store.passes.load(Ordering::SeqCst)
    );
    assert!(server.start().await.is_err());
    Ok(())
}

#[test]
fn bearer_parser_matches_go() {
    for header in ["Bearer token", "bearer token", "BEARER   token  "] {
        assert_eq!(parse_bearer_token(header), Ok("token"));
    }
    for header in [
        "",
        "Bearer",
        "Basic token",
        " Bearer token",
        "Bearer a b",
        "Bearer a\tb",
        "Bearer a\rb",
        "Bearer a\nb",
    ] {
        assert_eq!(parse_bearer_token(header), Err("unauthenticated"));
    }
}

#[tokio::test]
async fn unix_auth_token_is_optional_only_without_enforcement() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        rbac_enforce: true,
        ..base_config(&dir)?
    };
    let (_, mut server, _) = running(config).await?;
    let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    for (token, code) in [
        (None, Some("unauthenticated")),
        (Some("invalid"), Some("unauthenticated")),
        (Some("stub-admin"), None),
    ] {
        let mut request = frame("service.status", "", json!({}));
        if let Some(token) = token {
            request["auth_token"] = json!(token);
        }
        let mut bytes = serde_json::to_vec(&request)?;
        bytes.push(b'\n');
        reader.get_mut().write_all(&bytes).await?;
        let response = line(&mut reader).await?;
        assert_eq!(response["code"].as_str(), code);
    }
    server.close().await?;
    Ok(())
}

// Public synthetic test certificate and key; never used outside loopback tests.
const TEST_TLS_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcGqA8z6ImWT3O8sw
44Wpxk4NW3XNtvDBZhoAaCEde/ehRANCAAQQbS954QqSQs6HJ9vqs9DxJjNJ+aCl
gd1FVkWWx+73fi+8Ryx5gj+2BTd2CanTZbtlz7AUUlUMA+snwLyjSNnk
-----END PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIIBljCCATygAwIBAgIUf6ZNIBVN28MU1BGOpBTbvcGOXdswCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMzEyMjk1OFoXDTM2MTEzMDEy
Mjk1OFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEEG0veeEKkkLOhyfb6rPQ8SYzSfmgpYHdRVZFlsfu934vvEcseYI/tgU3
dgmp02W7Zc+wFFJVDAPrJ8C8o0jZ5KNsMGowHQYDVR0OBBYEFA8ScU17WNqD/FsM
5+6Ohu5/2V0rMB8GA1UdIwQYMBaAFA8ScU17WNqD/FsM5+6Ohu5/2V0rMBoGA1Ud
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMC
A0gAMEUCIQC/dYPj4tkUgZ+kOz9GzgUiXG/IPV4OB2ht4bUkTr3jFgIgUR6az4nY
jx/9wBNDdUYJzV8lZalGzc03Q7UXnQedd2I=
-----END CERTIFICATE-----
"#;

fn tls_files(dir: &TempDir) -> Result<(PathBuf, PathBuf), io::Error> {
    let root = dir.path().canonicalize()?;
    let cert = root.join("test-cert.pem");
    let key = root.join("test-key.pem");
    std::fs::write(&cert, TEST_TLS_PEM)?;
    std::fs::write(&key, TEST_TLS_PEM)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    Ok((cert, key))
}

fn tls_client(
    version: &'static rustls::SupportedProtocolVersion,
) -> Result<Arc<rustls::ClientConfig>, Box<dyn Error + Send + Sync>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(TEST_TLS_PEM.as_bytes()) {
        roots.add(cert?)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

#[tokio::test]
async fn tls13_loopback_handshake_and_tls12_refusal() -> TestResult {
    let dir = private_temp_dir()?;
    let (cert, key) = tls_files(&dir)?;
    let config = ServerConfig {
        tls_cert_file: Some(cert),
        tls_key_file: Some(key),
        ..base_config(&dir)?
    };
    let (_, mut server, _) = running(config).await?;
    let addr = server
        .http_addr()
        .ok_or_else(|| io::Error::other("HTTP not enabled"))?;
    let connector = tokio_rustls::TlsConnector::from(tls_client(&rustls::version::TLS13)?);
    let stream = TcpStream::connect(addr).await?;
    let mut tls = tokio::time::timeout(
        Duration::from_secs(3),
        connector.connect(
            rustls::pki_types::ServerName::try_from("localhost")?,
            stream,
        ),
    )
    .await??;
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut output = String::new();
    // HTTP connection close may omit TLS close_notify, so read the HTTP response by line.
    let mut reader = BufReader::new(tls);
    reader.read_line(&mut output).await?;
    assert!(output.starts_with("HTTP/1.1 200"));
    let connector = tokio_rustls::TlsConnector::from(tls_client(&rustls::version::TLS12)?);
    let stream = TcpStream::connect(addr).await?;
    assert!(
        tokio::time::timeout(
            Duration::from_secs(3),
            connector.connect(
                rustls::pki_types::ServerName::try_from("localhost")?,
                stream
            )
        )
        .await?
        .is_err()
    );
    server.close().await?;
    Ok(())
}

#[test]
fn tls_partial_missing_and_invalid_pem_fail_closed() -> TestResult {
    let dir = private_temp_dir()?;
    let (cert, key) = tls_files(&dir)?;
    assert!(prepare_tls(&ServerConfig::default())?.is_none());
    assert!(
        prepare_tls(&ServerConfig {
            tls_cert_file: Some(cert.clone()),
            ..ServerConfig::default()
        })
        .is_err()
    );
    assert!(
        prepare_tls(&ServerConfig {
            tls_key_file: Some(key.clone()),
            ..ServerConfig::default()
        })
        .is_err()
    );
    assert!(
        prepare_tls(&ServerConfig {
            tls_client_ca_file: Some(cert.clone()),
            ..ServerConfig::default()
        })
        .is_err()
    );
    assert!(
        prepare_tls(&ServerConfig {
            tls_cert_file: Some(dir.path().join("missing")),
            tls_key_file: Some(key.clone()),
            ..ServerConfig::default()
        })
        .is_err()
    );
    let config = ServerConfig {
        tls_cert_file: Some(cert.clone()),
        tls_key_file: Some(key.clone()),
        tls_client_ca_file: Some(cert.clone()),
        ..ServerConfig::default()
    };
    assert!(prepare_tls(&config)?.is_some());
    std::fs::write(&cert, b"not PEM")?;
    assert!(prepare_tls(&config).is_err());
    std::fs::write(&cert, TEST_TLS_PEM)?;
    std::fs::write(&key, b"not PEM")?;
    assert!(prepare_tls(&config).is_err());
    std::fs::write(&key, TEST_TLS_PEM)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))?;
    assert!(prepare_tls(&config).is_err());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    let root = dir.path().canonicalize()?;
    let alias = root.join("hard-link.pem");
    std::fs::hard_link(&key, &alias)?;
    assert!(prepare_tls(&config).is_err());
    std::fs::remove_file(alias)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400))?;
    std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644))?;
    assert!(prepare_tls(&config)?.is_some());
    let link = root.join("alias");
    std::os::unix::fs::symlink(&root, &link)?;
    for bad in [
        ServerConfig {
            tls_key_file: Some(link.join("test-key.pem")),
            ..config.clone()
        },
        ServerConfig {
            tls_cert_file: Some(link.join("test-cert.pem")),
            ..config.clone()
        },
        ServerConfig {
            tls_client_ca_file: Some(link.join("test-cert.pem")),
            ..config.clone()
        },
    ] {
        assert!(prepare_tls(&bad).is_err());
    }
    let key_link = root.join("test-key-link.pem");
    std::os::unix::fs::symlink(&key, &key_link)?;
    assert!(
        prepare_tls(&ServerConfig {
            tls_cert_file: Some(cert.clone()),
            tls_key_file: Some(key_link),
            ..ServerConfig::default()
        })
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn mtls_requires_a_client_certificate() -> TestResult {
    let dir = private_temp_dir()?;
    let (cert, key) = tls_files(&dir)?;
    let config = ServerConfig {
        tls_cert_file: Some(cert.clone()),
        tls_key_file: Some(key),
        tls_client_ca_file: Some(cert),
        ..base_config(&dir)?
    };
    let (_, mut server, _) = running(config).await?;
    let addr = server
        .http_addr()
        .ok_or_else(|| io::Error::other("HTTP not enabled"))?;
    let cert = reqwest::Certificate::from_pem(TEST_TLS_PEM.as_bytes())?;
    let client = Client::builder()
        .add_root_certificate(cert)
        .timeout(Duration::from_secs(3))
        .build()?;
    assert!(
        client
            .get(format!("https://localhost:{}/healthz", addr.port()))
            .send()
            .await
            .is_err()
    );
    let client = Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(TEST_TLS_PEM.as_bytes())?)
        .identity(reqwest::Identity::from_pem(TEST_TLS_PEM.as_bytes())?)
        .timeout(Duration::from_secs(3))
        .build()?;
    assert_eq!(
        client
            .get(format!("https://localhost:{}/healthz", addr.port()))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn go_http_rest_adapters_share_dispatch() -> TestResult {
    let dir = private_temp_dir()?;
    let (_, mut server, base) = running(base_config(&dir)?).await?;
    let client = Client::new();
    for (method, path, data) in [
        (Method::GET, "/v1/status", json!({})),
        (Method::GET, "/v1/queues?tag=pool", json!({})),
        (Method::GET, "/v1/queues?class=go-test", json!({})),
        (Method::GET, "/v1/audit?limit=10", json!({})),
        (Method::GET, "/v1/evictions", json!({})),
        (
            Method::POST,
            "/v1/resources",
            json!({"tag":"pool","resource_id":"r1","mode":"manual"}),
        ),
        (Method::POST, "/v1/resources/r1/disable", json!({})),
        (Method::POST, "/v1/resources/r1/enable", json!({})),
        (
            Method::POST,
            "/v1/resources/r1/recover",
            json!({"confirm_stopped":true}),
        ),
        (Method::POST, "/v1/pools/pool/policy", json!({"priority":1})),
        (Method::POST, "/v1/leases/acquire", acquire("pool")),
        (
            Method::POST,
            "/v1/leases/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/renew",
            json!({"duration_ns":1}),
        ),
        (
            Method::POST,
            "/v1/leases/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/release",
            json!({}),
        ),
        (
            Method::POST,
            "/v1/leases/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/evict",
            json!({"reason":"test"}),
        ),
        (
            Method::GET,
            "/v1/leases/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            json!({}),
        ),
        (Method::GET, "/v1/rbac/grants", json!({})),
        (
            Method::POST,
            "/v1/rbac/grants",
            json!({"subject":"caller","role":"consumer","scope":"tag:pool"}),
        ),
        (
            Method::DELETE,
            "/v1/rbac/grants?subject=caller&role=consumer&scope=tag:pool",
            json!({}),
        ),
    ] {
        let response = client
            .request(method.clone(), format!("{base}{path}"))
            .bearer_auth("stub-admin")
            .json(&data)
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await?;
        assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
    }
    server.close().await?;
    Ok(())
}

#[test]
fn webhook_signature_is_go_compatible() -> TestResult {
    let signature = haligward_lease_server::server::webhook_signature(
        b"key",
        b"The quick brown fox jumps over the lazy dog",
    )?;
    assert_eq!(
        signature,
        "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
    Ok(())
}

#[tokio::test]
async fn disconnected_unix_waiter_releases_subscription_after_terminal() -> TestResult {
    let dir = private_temp_dir()?;
    let (store, mut server, _) = running(base_config(&dir)?).await?;
    let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let mut data = acquire("busy");
    data["requester_id"] = json!("caller");
    let mut bytes = serde_json::to_vec(&frame("lease.acquire", "disconnect", data))?;
    bytes.push(b'\n');
    reader.get_mut().write_all(&bytes).await?;
    assert_eq!(line(&mut reader).await?["state"], "queued");
    store.wait_subscribed().await?;
    drop(reader);
    store.terminal("disconnect", "request_cancelled");
    tokio::time::timeout(Duration::from_secs(3), async {
        while store.events.receiver_count() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(lock(&store.state).requests.contains_key("disconnect"));
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn close_cancels_pending_http_and_unix_waits() -> TestResult {
    let dir = private_temp_dir()?;
    let (store, mut server, base) = running(base_config(&dir)?).await?;
    let worker = tokio::spawn(async move {
        rpc(
            &Client::new(),
            &base,
            "stub-admin",
            &frame("lease.acquire", "pending-http", acquire("busy")),
        )
        .await
    });
    store.wait_subscribed().await?;
    let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let mut data = acquire("busy");
    data["requester_id"] = json!("caller");
    let mut bytes = serde_json::to_vec(&frame("lease.acquire", "pending-unix", data))?;
    bytes.push(b'\n');
    reader.get_mut().write_all(&bytes).await?;
    assert_eq!(line(&mut reader).await?["state"], "queued");
    tokio::time::timeout(Duration::from_secs(3), server.close()).await??;
    assert_eq!(store.events.receiver_count(), 0);
    if let Ok(response) = worker.await? {
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(())
}

#[test]
fn unpaired_surrogates_preserve_field_specific_errors() -> TestResult {
    let store = Arc::new(MemoryStore::default());
    store.grant("admin", AuthRole::Admin, "*");
    let protocol = Protocol::new(
        store,
        ServerConfig {
            identity_verifier: Some(Arc::new(StubVerifier::default())),
            ..ServerConfig::default()
        },
    );
    for (key, value, code) in [
        ("tag", r#""\ud800""#, "invalid_tag"),
        ("requester_id", r#""\ud800""#, "invalid_requester_id"),
        ("requester_id", r#""\udfff""#, "invalid_requester_id"),
        ("wait_mode", r#""\ud800""#, "invalid_wait_mode"),
    ] {
        let mut request = frame(
            "lease.acquire",
            "unicode",
            json!({"tag":"pool","requester_id":"admin","duration_ns":1,"wait_mode":"no_wait"}),
        );
        request["data"][key] = json!("REPLACE");
        let bytes = serde_json::to_string(&request)?.replace("\"REPLACE\"", value);
        for (bearer, http) in [("", false), ("stub-admin", true)] {
            let (response, malformed) =
                protocol.handle_authenticated_json(bytes.as_bytes(), bearer, http);
            assert!(!malformed);
            assert_eq!(response.code.as_deref(), Some(code), "{key} {http}");
        }
    }
    Ok(())
}

// Adversarial Workstream 2B regressions: SPEC-001/002/003 -> CONF-001/002/003.
#[tokio::test]
async fn stub_discovery_disables_injected_sso_runtime() -> TestResult {
    for explicit in [false, true] {
        let dir = private_temp_dir()?;
        let sso = Arc::new(MockSso::default());
        let config = ServerConfig {
            auth_provider: explicit.then(|| "stub".to_owned()),
            seallink_service_id: explicit.then(|| "test-service".to_owned()),
            seallink_runtime: Some(sso.clone()),
            ..base_config(&dir)?
        };
        let (_, mut server, base) = running(config).await?;
        let client = Client::new();
        let health: Value = client
            .get(format!("{base}/healthz"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(health["auth"]["seallink_enabled"], false);
        let methods: Value = client
            .get(format!("{base}/v1/auth/methods"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(
            methods,
            json!({"provider":"stub", "token_enabled":true, "seallink_enabled":false})
        );
        for path in [
            "/auth/challenge",
            "/auth/verify",
            "/auth/me",
            "/auth/logout",
            "/auth/unknown",
            "/v1/sso/status",
            "/v1/roles",
            "/v1/roles/test",
        ] {
            let response = client
                .post(format!("{base}{path}"))
                .bearer_auth("slsso_admin")
                .body("malformed")
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(response.json::<Value>().await?["code"], "SSO_UNAVAILABLE");
        }
        assert_eq!(
            rpc(
                &client,
                &base,
                "stub-admin",
                &frame("service.status", "", json!({}))
            )
            .await?
            .status(),
            StatusCode::OK
        );
        assert_eq!(sso.calls.load(Ordering::SeqCst), 0);
        assert!(lock(&sso.routes).is_empty());
        server.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn startup_rejects_paths_before_creation_or_bootstrap() -> TestResult {
    let dir = private_temp_dir()?;
    let root = dir.path().canonicalize()?;
    let state_dir = root.join("state");
    let store = Arc::new(MemoryStore::default());
    for (socket, expected) in [
        (root.join("x".repeat(108)), "socket_path_too_long"),
        (root.join("alias").join("service.sock"), "unsafe_state_path"),
    ] {
        if expected == "unsafe_state_path" {
            std::os::unix::fs::symlink(&root, root.join("alias"))?;
        }
        let mut config = base_config(&dir)?;
        config.state_dir = Some(state_dir.clone());
        config.socket_path = Some(socket);
        let mut server = Server::new(store.clone(), config);
        assert!(matches!(server.start().await, Err(StoreError::Startup(code)) if code == expected));
        assert!(!state_dir.exists());
        assert!(lock(&store.state).grants.is_empty());
    }
    std::fs::create_dir(&state_dir)?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755))?;
    let mut config = base_config(&dir)?;
    config.state_dir = Some(state_dir.clone());
    let mut server = Server::new(store.clone(), config.clone());
    assert!(
        matches!(server.start().await, Err(StoreError::Startup(code)) if code == "permissions_invalid")
    );
    assert!(lock(&store.state).grants.is_empty());
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    // Both the instance lock and socket must be owned before bootstrap mutates storage.
    let socket = root.join("custom.sock");
    config.socket_path = Some(socket.clone());
    let bound = unix_server::bind(&socket, &state_dir).await?;
    assert!(state_dir.join("service.lock").exists());
    assert!(!root.join("custom.lock").exists());
    let mut server = Server::new(store.clone(), config.clone());
    assert!(
        matches!(server.start().await, Err(StoreError::Startup(code)) if code == "instance_running")
    );
    assert!(lock(&store.state).grants.is_empty());
    drop(bound);
    std::fs::write(&socket, b"occupied")?;
    let mut server = Server::new(store.clone(), config.clone());
    assert!(
        matches!(server.start().await, Err(StoreError::Startup(code)) if code == "unsafe_state_path")
    );
    assert!(lock(&store.state).grants.is_empty());
    assert_eq!(std::fs::read(&socket)?, b"occupied");
    std::fs::remove_file(&socket)?;
    let mut server = Server::new(store.clone(), config);
    server.start().await?;
    assert!(!lock(&store.state).grants.is_empty());
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn startup_validates_every_sso_configuration_field() -> TestResult {
    for mode in ["seallink", "dual"] {
        let dir = private_temp_dir()?;
        let valid = ServerConfig {
            auth_provider: Some(mode.to_owned()),
            seallink_service_id: Some("test-service".to_owned()),
            seallink_registry: Some("https://registry.example.invalid/base".to_owned()),
            seallink_bootstrap_superadmins: vec![
                " id/owner, id/backup ".to_owned(),
                "a.b/c_d-".to_owned(),
            ],
            ..base_config(&dir)?
        };
        let mut bad = Vec::new();
        let mut c = valid.clone();
        c.seallink_service_id = None;
        bad.push(c);
        let mut c = valid.clone();
        c.seallink_service_id = Some(" ".to_owned());
        bad.push(c);
        let mut c = valid.clone();
        c.superadmin_ttl = Duration::from_millis(999);
        bad.push(c);
        let mut c = valid.clone();
        c.session_ttl = Duration::ZERO;
        bad.push(c);
        for url in [
            "ftp://registry.example.invalid",
            "https://",
            "nonsense",
            "https://user:pass@registry.example.invalid",
        ] {
            let mut c = valid.clone();
            c.seallink_registry = Some(url.to_owned());
            bad.push(c);
        }
        for name in [
            "id/UPPER",
            "id/name with space",
            "-bad",
            "id/\nname",
            &"a".repeat(256),
        ] {
            let mut c = valid.clone();
            c.seallink_bootstrap_superadmins = vec![name.to_owned()];
            bad.push(c);
        }
        for config in bad {
            let store = Arc::new(MemoryStore::default());
            let mut server = Server::new(store.clone(), config);
            assert!(matches!(
                server.start().await,
                Err(StoreError::InvalidRequest)
            ));
            assert!(lock(&store.state).grants.is_empty());
        }
        let (_, mut server, _) = running(valid.clone()).await?;
        server.close().await?;
        // Stub ignores SSO-specific configuration.
        let mut stub = valid;
        stub.auth_provider = Some("stub".to_owned());
        stub.session_ttl = Duration::ZERO;
        stub.seallink_registry = Some("bad".to_owned());
        let (_, mut server, _) = running(stub).await?;
        server.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn unix_distinguishes_socket_and_lock_modes_from_types() -> TestResult {
    let dir = private_temp_dir()?;
    let root = dir.path().canonicalize()?;
    let socket = root.join("custom.sock");
    let listener = UnixListener::bind(&socket)?;
    drop(listener);
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))?;
    assert_eq!(
        unix_server::bind(&socket, &root)
            .await
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("permissions_invalid")
    );
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let before = std::fs::symlink_metadata(&socket)?;
    std::fs::set_permissions(
        root.join("service.lock"),
        std::fs::Permissions::from_mode(0o644),
    )?;
    assert_eq!(
        unix_server::bind(&socket, &root)
            .await
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("permissions_invalid")
    );
    assert_eq!(std::fs::symlink_metadata(&socket)?.ino(), before.ino());
    std::fs::set_permissions(
        root.join("service.lock"),
        std::fs::Permissions::from_mode(0o600),
    )?;
    let bound = unix_server::bind(&socket, &root).await?;
    assert_eq!(std::fs::metadata(&socket)?.mode() & 0o777, 0o600);
    assert!(
        !std::fs::read_dir(&root)?
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with(".stale-"))
    );
    drop(bound);
    assert!(!socket.exists());
    Ok(())
}

#[tokio::test]
async fn cookie_csrf_rejects_ambiguous_headers_and_accepts_h2_authority() -> TestResult {
    use axum::{
        body::Body,
        http::{HeaderValue, Request},
    };
    use tower::ServiceExt;
    let config = ServerConfig {
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..ServerConfig::default()
    };
    let router = haligward_lease_server::http_server::router(
        Arc::new(Protocol::new(Arc::new(MemoryStore::default()), config)),
        CancellationToken::new(),
    );
    for (method, uri, headers, expected) in [
        ("POST", "http://example.test/auth/logout", vec![], 403),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![("sec-fetch-site", "none")],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![("sec-fetch-site", "same-origin")],
            200,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![("origin", "http://example.test")],
            200,
        ),
        ("GET", "http://example.test/auth/me", vec![], 200),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![
                ("origin", "http://example.test"),
                ("origin", "http://evil.test"),
            ],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![
                ("origin", "http://evil.test"),
                ("origin", "http://example.test"),
            ],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-site", "same-origin"),
            ],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![
                ("origin", "http://example.test"),
                ("host", "example.test/path"),
            ],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![
                ("origin", "http://example.test"),
                ("host", "user@example.test"),
            ],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![
                ("origin", "http://example.test"),
                ("host", "example.test?query"),
            ],
            403,
        ),
        (
            "POST",
            "http://example.test/auth/logout",
            vec![("origin", "http://example.test/path")],
            403,
        ),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .version(axum::http::Version::HTTP_2)
            .header("cookie", format!("{SESSION_COOKIE}=slsso_admin"))
            .body(Body::empty())?;
        for (key, value) in headers {
            request.headers_mut().append(
                axum::http::HeaderName::from_bytes(key.as_bytes())?,
                HeaderValue::from_str(value)?,
            );
        }
        assert_eq!(
            router.clone().oneshot(request).await?.status().as_u16(),
            expected,
            "{method} {uri}"
        );
    }
    for key in ["origin", "sec-fetch-site"] {
        let mut request = Request::builder()
            .method("POST")
            .uri("http://example.test/auth/logout")
            .header("cookie", format!("{SESSION_COOKIE}=slsso_admin"))
            .header("origin", "http://example.test")
            .body(Body::empty())?;
        request.headers_mut().insert(
            axum::http::HeaderName::from_bytes(key.as_bytes())?,
            HeaderValue::from_bytes(b"\xff")?,
        );
        assert_eq!(
            router.clone().oneshot(request).await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    Ok(())
}

#[tokio::test]
async fn verify_strict_json_at_both_body_sizes() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..base_config(&dir)?
    };
    let (_, mut server, base) = running(config).await?;
    let client = Client::new();
    for body in [
        r#"{"challenge":{},"challenge":{}}"#,
        r#"{"challenge":{"a":1,"\u0061":2}}"#,
        r#"{"payload":[{"a":1,"a":2}]}"#,
        "{} {}",
        "[]",
        r#"{"challenge":{},"unknown":1}"#,
        r#"{"challenge":{},"set_cookie":"true"}"#,
        r#"{"payload":{},"set_cookie":null}"#,
    ] {
        for padding in [0, MAX_FRAME_BYTES] {
            let response = client
                .post(format!("{base}/auth/verify"))
                .body(format!("{}{}", " ".repeat(padding), body))
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(response.json::<Value>().await?["code"], "INVALID_REQUEST");
        }
    }
    for body in [
        json!({"challenge":"x".repeat(MAX_FRAME_BYTES+1),"auth_proof":{},"invite_token":"test","set_cookie":false}),
        json!({"payload":{},"signature":"test","set_cookie":true}),
    ] {
        assert_eq!(
            client
                .post(format!("{base}/auth/verify"))
                .json(&body)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
    }
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn rest_preserves_requester_unicode_validation() -> TestResult {
    let dir = private_temp_dir()?;
    let (_, mut server, base) = running(base_config(&dir)?).await?;
    let client = Client::new();
    for requester in [r#""\ud800""#, r#""\udfff""#] {
        let response = client.post(format!("{base}/v1/leases/acquire")).bearer_auth("stub-admin").body(format!(r#"{{"tag":"pool","duration_ns":1,"wait_mode":"no_wait","requester_id":{requester}}}"#)).send().await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>().await?["code"],
            "invalid_requester_id"
        );
    }
    let response = client
        .post(format!("{base}/v1/leases/acquire"))
        .bearer_auth("stub-admin")
        .body(r#"{"tag":"pool","duration_ns":1,"wait_mode":"no_wait","requester_id":"\u0061dmin"}"#)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn wait_uses_durable_terminal_status_and_outcome() -> TestResult {
    let store = Arc::new(MemoryStore::default());
    let protocol = Protocol::new(store.clone(), ServerConfig::default());
    for state in [
        "queued",
        "leased",
        "refused",
        "released",
        "expired",
        "evicted",
        "cancelled",
        "timed_out",
    ] {
        let code = match state {
            "queued" | "leased" => "",
            "refused" => "pool_disabled",
            "released" => "lease_released",
            "expired" => "lease_expired",
            "evicted" => "lease_evicted",
            "cancelled" => "request_cancelled",
            _ => "request_timed_out",
        };
        *lock(&store.status_override) = Some(StoreOutcome::ok(
            state,
            object(json!({"request":{"state":state,"outcome_code":code},"marker":"durable"})),
        ));
        let response = protocol.dispatch("lease.wait", "durable", &RawObject::new());
        assert_eq!(response.code.as_deref().unwrap_or(""), code, "{state}");
        assert_eq!(response.data["marker"], "durable");
        if state == "leased" {
            assert_eq!(response.state, "granted");
        }
        if state == "queued" {
            assert_eq!(response.state, "queued");
        }
    }
    // status.state is authoritative even if a serialized request snapshot is inconsistent.
    *lock(&store.status_override) = Some(StoreOutcome::ok(
        "expired",
        object(json!({"request":{"state":"queued","outcome_code":"lease_expired"}})),
    ));
    assert_eq!(
        protocol
            .dispatch("lease.wait", "durable", &RawObject::new())
            .code
            .as_deref(),
        Some("lease_expired")
    );
    *lock(&store.status_override) = None;
    assert_eq!(
        protocol
            .dispatch("lease.wait", "missing", &RawObject::new())
            .code
            .as_deref(),
        Some("unknown_request")
    );
    for state in ["released", "expired", "evicted", "leased"] {
        lock(&store.state).terminal.insert(
            "terminal".to_owned(),
            TerminalEvent {
                request_id: "terminal".to_owned(),
                state: "granted".to_owned(),
                code: String::new(),
                data: object(json!({"request":{"state":state}})),
            },
        );
        let response = protocol
            .complete_wait(
                WireResponse::ok(
                    "lease.wait",
                    Some("terminal".to_owned()),
                    "queued",
                    Map::new(),
                ),
                &CancellationToken::new(),
            )
            .await;
        let expected = match state {
            "released" => "lease_released",
            "expired" => "lease_expired",
            "evicted" => "lease_evicted",
            _ => "",
        };
        assert_eq!(response.code.as_deref().unwrap_or(""), expected);
    }
    Ok(())
}

#[tokio::test]
async fn overlapping_external_scopes_preserve_stronger_grants() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        auth_provider: Some("dual".to_owned()),
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..base_config(&dir)?
    };
    let (_, mut server, base) = running(config).await?;
    let client = Client::new();
    for (tag, expected) in [("pool", StatusCode::OK), ("other", StatusCode::FORBIDDEN)] {
        assert_eq!(
            rpc(
                &client,
                &base,
                "slsso_collision",
                &frame("lease.acquire", tag, acquire(tag))
            )
            .await?
            .status(),
            expected
        );
    }
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn disabled_sessions_can_logout_but_cannot_access_session() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..base_config(&dir)?
    };
    let (_, mut server, base) = running(config).await?;
    let client = Client::new();
    let response = client
        .get(format!("{base}/auth/me"))
        .bearer_auth("invalid")
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()["www-authenticate"],
        "Bearer realm=\"seallink-sso\""
    );
    assert_eq!(
        client
            .get(format!("{base}/auth/me"))
            .bearer_auth("slsso_disabled")
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for (method, path) in [
        (Method::POST, "/auth/logout"),
        (Method::DELETE, "/v1/auth/session"),
    ] {
        let response = client
            .request(method, format!("{base}{path}"))
            .bearer_auth("slsso_disabled")
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()["set-cookie"]
                .to_str()?
                .contains("Max-Age=0")
        );
    }
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn unix_half_close_preserves_acquire_and_wait_events() -> TestResult {
    let dir = private_temp_dir()?;
    let (store, mut server, _) = running(base_config(&dir)?).await?;
    for op in ["lease.acquire", "lease.wait"] {
        let id = if op == "lease.acquire" {
            "half-acquire"
        } else {
            "half-wait"
        };
        let mut data = acquire("busy");
        data["requester_id"] = json!("caller");
        if op == "lease.wait" {
            let protocol = Protocol::new(store.clone(), ServerConfig::default());
            protocol.handle_authenticated_json(
                &serde_json::to_vec(&frame("lease.acquire", id, data.clone()))?,
                "",
                false,
            );
            data = json!({});
        }
        let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
        let mut bytes = serde_json::to_vec(&frame(op, id, data))?;
        bytes.push(b'\n');
        reader.get_mut().write_all(&bytes).await?;
        reader.get_mut().shutdown().await?;
        assert_eq!(line(&mut reader).await?["state"], "queued");
        store.wait_subscribed().await?;
        // Ensure the clean EOF is observable before the event arrives.
        tokio::task::yield_now().await;
        store.terminal(id, "");
        assert_eq!(line(&mut reader).await?["name"], "lease.granted");
        let mut end = String::new();
        assert_eq!(reader.read_line(&mut end).await?, 0);
    }
    server.close().await?;
    Ok(())
}

#[test]
fn transient_accept_errors_are_retryable_and_permanent_errors_are_not() {
    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::Interrupted,
    ] {
        assert!(unix_server::transient_accept_error(&io::Error::from(kind)));
    }
    for errno in [nix::libc::EMFILE, nix::libc::ENFILE] {
        assert!(unix_server::transient_accept_error(
            &io::Error::from_raw_os_error(errno)
        ));
    }
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::InvalidInput] {
        assert!(!unix_server::transient_accept_error(&io::Error::from(kind)));
    }
}

#[tokio::test]
async fn all_transport_store_and_sso_work_runs_off_tokio_worker() -> TestResult {
    let dir = private_temp_dir()?;
    let store = Arc::new(MemoryStore::default());
    let sso = Arc::new(MockSso::default());
    *lock(&store.forbidden_thread) = Some(std::thread::current().id());
    *lock(&sso.forbidden_thread) = Some(std::thread::current().id());
    let config = ServerConfig {
        auth_provider: Some("dual".to_owned()),
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(sso),
        ..base_config(&dir)?
    };
    let mut server = Server::new(store.clone(), config);
    server.start().await?;
    let base = format!(
        "http://{}",
        server
            .http_addr()
            .ok_or_else(|| io::Error::other("no HTTP"))?
    );
    let client = Client::new();
    assert_eq!(
        rpc(
            &client,
            &base,
            "stub-admin",
            &frame("service.status", "", json!({}))
        )
        .await?
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        rpc(
            &client,
            &base,
            "slsso_admin",
            &frame("service.status", "", json!({}))
        )
        .await?
        .status(),
        StatusCode::OK
    );
    for path in [
        "/healthz",
        "/v1/auth/methods",
        "/auth/me",
        "/v1/sso/status",
        "/v1/roles",
    ] {
        assert_eq!(
            client
                .get(format!("{base}{path}"))
                .bearer_auth("slsso_admin")
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
    }
    for path in ["/auth/challenge", "/auth/verify", "/auth/logout"] {
        assert_eq!(
            client
                .post(format!("{base}{path}"))
                .bearer_auth("slsso_admin")
                .json(&json!({}))
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
    }
    let request = serde_json::to_vec(&frame("service.status", "", json!({})))?;
    assert_eq!(
        server
            .handle_bytes_with_auth(
                &request,
                nix::unistd::geteuid().as_raw(),
                "stub-admin",
                true
            )
            .await
            .0
            .state,
        "ok"
    );
    let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let mut data = acquire("busy");
    data["requester_id"] = json!("caller");
    let mut bytes = serde_json::to_vec(&frame("lease.acquire", "offloaded", data))?;
    bytes.push(b'\n');
    reader.get_mut().write_all(&bytes).await?;
    assert_eq!(line(&mut reader).await?["state"], "queued");
    store.wait_subscribed().await?;
    store.terminal("offloaded", "");
    assert_eq!(line(&mut reader).await?["name"], "lease.granted");
    // Exercise the HTTP wait snapshot and completion boundary as well.
    let request = frame("lease.acquire", "http-offloaded", acquire("busy"));
    let base_clone = base.clone();
    let client_clone = client.clone();
    let worker =
        tokio::spawn(async move { rpc(&client_clone, &base_clone, "stub-admin", &request).await });
    store.wait_subscribed().await?;
    store.terminal("http-offloaded", "");
    assert_eq!(worker.await??.status(), StatusCode::OK);
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn incomplete_http_bodies_time_out_without_blocking_other_clients() -> TestResult {
    let dir = private_temp_dir()?;
    let config = ServerConfig {
        auth_provider: Some("dual".to_owned()),
        seallink_service_id: Some("test-service".to_owned()),
        seallink_runtime: Some(Arc::new(MockSso::default())),
        ..base_config(&dir)?
    };
    let (_, mut server, base) = running(config).await?;
    let addr = server
        .http_addr()
        .ok_or_else(|| io::Error::other("no HTTP"))?;
    let mut clients = Vec::new();
    for path in ["/v1/rpc", "/auth/verify"] {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer stub-admin\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{{").as_bytes()).await?;
        clients.push(stream);
    }
    assert_eq!(
        Client::new()
            .get(format!("{base}/healthz"))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    for mut stream in clients {
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(8), stream.read_to_string(&mut response))
            .await??;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn admitted_connections_are_bounded_and_released_on_both_listeners() -> TestResult {
    let dir = private_temp_dir()?;
    let (_, mut server, _) = running(base_config(&dir)?).await?;
    let mut unix_clients = Vec::new();
    for _ in 0..unix_server::MAX_CONNECTIONS {
        let mut reader = BufReader::new(UnixStream::connect(server.socket_path()).await?);
        reader
            .get_mut()
            .write_all(
                b"{\"version\":1,\"type\":\"request\",\"op\":\"service.status\",\"data\":{}}\n",
            )
            .await?;
        assert_eq!(line(&mut reader).await?["state"], "ok");
        unix_clients.push(reader);
    }
    let mut excess = UnixStream::connect(server.socket_path()).await?;
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), excess.read(&mut byte)).await??,
        0
    );
    drop(unix_clients);
    let addr = server
        .http_addr()
        .ok_or_else(|| io::Error::other("no HTTP"))?;
    let mut http_clients = Vec::new();
    for _ in 0..unix_server::MAX_CONNECTIONS {
        let mut reader = BufReader::new(TcpStream::connect(addr).await?);
        reader
            .get_mut()
            .write_all(format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await?;
        let mut size = 0;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).await?;
            if header == "\r\n" {
                break;
            }
            if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                size = value.trim().parse::<usize>()?;
            }
        }
        let mut body = vec![0; size];
        reader.read_exact(&mut body).await?;
        assert_eq!(serde_json::from_slice::<Value>(&body)?["status"], "ok");
        http_clients.push(reader);
    }
    let mut excess = TcpStream::connect(addr).await?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), excess.read(&mut byte)).await??,
        0
    );
    drop(http_clients);
    server.close().await?;
    Ok(())
}

#[derive(Default)]
struct BlockingGate {
    entered: AtomicUsize,
    open: Mutex<bool>,
    resume: Condvar,
}

impl BlockingGate {
    fn block(&self) {
        self.entered.fetch_add(1, Ordering::SeqCst);
        // Always let the runtime drain if an assertion fails before release.
        drop(
            self.resume
                .wait_timeout_while(lock(&self.open), Duration::from_secs(15), |open| !*open),
        );
    }

    fn release(&self) {
        *lock(&self.open) = true;
        self.resume.notify_all();
    }

    async fn wait_for(&self, count: usize) -> TestResult {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.entered.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        Ok(())
    }
}

impl SanctuaryNotifier for BlockingGate {
    fn notify(&self, _: &str, _: &EvictionNotice, _: &str) -> Result<(), String> {
        self.block();
        Ok(())
    }
}

#[tokio::test]
async fn eviction_permits_drain_after_notifier_and_result_write() -> TestResult {
    let notify = Arc::new(BlockingGate::default());
    let records = Arc::new(BlockingGate::default());
    let store = Arc::new(MemoryStore {
        record_gate: Some(records.clone()),
        ..MemoryStore::default()
    });
    let dispatcher = EvictionDispatcher::new(
        store,
        &ServerConfig {
            sanctuary_notifier: Some(notify.clone()),
            hook_timeout: Duration::from_millis(20),
            ..ServerConfig::default()
        },
    )?;
    dispatcher.dispatch_pending().await;
    notify.wait_for(8).await?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(notify.entered.load(Ordering::SeqCst), 8);
    assert_eq!(records.entered.load(Ordering::SeqCst), 0);
    notify.release();
    records.wait_for(8).await?;
    assert_eq!(notify.entered.load(Ordering::SeqCst), 8);
    assert!(
        tokio::time::timeout(Duration::from_millis(80), dispatcher.stop())
            .await
            .is_err()
    );
    records.release();
    tokio::time::timeout(Duration::from_secs(3), dispatcher.stop()).await?;
    assert_eq!(dispatcher.record_failures(), 8);
    assert_eq!(notify.entered.load(Ordering::SeqCst), 8);
    Ok(())
}

#[tokio::test]
async fn h2_multiplexing_bounds_blocking_work_across_disconnect() -> TestResult {
    check_h2_disconnect(false).await
}

#[tokio::test]
async fn close_waits_for_disconnected_h2_workers_before_releasing_ownership() -> TestResult {
    check_h2_disconnect(true).await
}

async fn check_h2_disconnect(close_while_blocked: bool) -> TestResult {
    use axum::body::Body;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let dir = private_temp_dir()?;
    let gate = Arc::new(BlockingGate::default());
    let config = ServerConfig {
        seallink_service_id: Some("test-service".into()),
        seallink_runtime: Some(Arc::new(MockSso {
            auth_gate: Some(gate.clone()),
            ..MockSso::default()
        })),
        ..base_config(&dir)?
    };
    let (store, mut server, base) = running(config).await?;
    let addr = server.http_addr().ok_or("no HTTP")?;
    let mut drivers = Vec::new();
    let mut streams = tokio::task::JoinSet::new();
    for connection in 1..=2 {
        let stream = TcpStream::connect(addr).await?;
        let (mut sender, driver) =
            http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
        drivers.push(tokio::spawn(driver));
        // Complete the SETTINGS exchange before submitting more than 16 streams.
        if connection == 1 {
            let health = hyper::Request::get(format!("{base}/healthz")).body(Body::empty())?;
            let response = sender.send_request(health).await?;
            assert_eq!(response.version(), hyper::Version::HTTP_2);
            assert_eq!(response.status(), StatusCode::OK);
        }
        for _ in 0..17 {
            let request = hyper::Request::get(format!("{base}/auth/me"))
                .header("authorization", "Bearer slsso_admin")
                .body(Body::empty())?;
            streams.spawn(sender.send_request(request));
        }
        gate.wait_for(16 * connection).await?;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(gate.entered.load(Ordering::SeqCst), 16 * connection);
    }
    for driver in drivers {
        driver.abort();
        let _ = driver.await;
    }
    streams.shutdown().await;
    // With both connections gone, their synchronous SDK calls are still running.
    let mut probe = Box::pin(
        Client::new()
            .get(format!("{base}/auth/me"))
            .bearer_auth("slsso_admin")
            .send(),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut probe)
            .await
            .is_err()
    );
    assert_eq!(gate.entered.load(Ordering::SeqCst), 32);
    let passes = store.passes.load(Ordering::SeqCst);
    store.changes.send_modify(|v| *v += 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while store.passes.load(Ordering::SeqCst) == passes {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    if !close_while_blocked {
        gate.release();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), probe)
                .await??
                .status(),
            StatusCode::OK
        );
        server.close().await?;
        return Ok(());
    }
    drop(probe);
    let socket = server.socket_path().to_owned();
    let service_lock = std::fs::File::open(dir.path().join("service.lock"))?;
    let mut close = Box::pin(server.close());
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut close)
            .await
            .is_err()
    );
    assert!(socket.exists());
    assert!(matches!(
        service_lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    gate.release();
    tokio::time::timeout(Duration::from_secs(3), close).await??;
    assert!(!socket.exists());
    service_lock.try_lock()?;
    Ok(())
}

#[tokio::test]
async fn drop_outside_runtime_drains_a_cancelled_request() -> TestResult {
    let dir = private_temp_dir()?;
    let gate = Arc::new(BlockingGate::default());
    let (_, server, _) = running(ServerConfig {
        seallink_service_id: Some("test-service".into()),
        seallink_runtime: Some(Arc::new(MockSso {
            auth_gate: Some(gate.clone()),
            ..MockSso::default()
        })),
        ..base_config(&dir)?
    })
    .await?;
    let socket = server.socket_path().to_owned();
    let body = serde_json::to_vec(&frame("service.status", "", json!({})))?;
    tokio::select! {
        result = gate.wait_for(1) => result?,
        _ = server.handle_bytes_with_auth(&body, 0, "slsso_admin", true) => {
            return Err("request returned while blocked".into());
        }
    }
    std::thread::spawn(move || drop(server))
        .join()
        .map_err(|_| "drop failed")?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(socket.exists());
    gate.release();
    tokio::time::timeout(Duration::from_secs(3), async {
        while socket.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn stalled_unix_frames_expire_while_a_queued_lease_survives() -> TestResult {
    let dir = private_temp_dir()?;
    let (store, mut server, _) = running(base_config(&dir)?).await?;
    let mut waiter = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let mut data = acquire("busy");
    data["requester_id"] = json!("caller");
    let mut request = serde_json::to_vec(&frame("lease.acquire", "slow-wait", data))?;
    request.push(b'\n');
    waiter.get_mut().write_all(&request).await?;
    assert_eq!(line(&mut waiter).await?["state"], "queued");
    store.wait_subscribed().await?;
    let mut stalled = Vec::new();
    for i in 1..unix_server::MAX_CONNECTIONS {
        let mut stream = UnixStream::connect(server.socket_path()).await?;
        if i % 2 == 0 {
            stream.write_all(b"{").await?;
        }
        stalled.push(stream);
    }
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), stalled[0].read(&mut byte))
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(8), async {
        for mut stream in stalled {
            assert_eq!(stream.read(&mut byte).await?, 0);
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    let mut active = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    active
        .get_mut()
        .write_all(b"{\"version\":1,\"type\":\"request\",\"op\":\"service.status\",\"data\":{}}\n")
        .await?;
    assert_eq!(line(&mut active).await?["state"], "ok");
    store.terminal("slow-wait", "");
    assert_eq!(line(&mut waiter).await?["name"], "lease.granted");
    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn protected_sso_posts_reject_before_polling_the_body() -> TestResult {
    use axum::body::{Body, Bytes};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tower::ServiceExt;

    struct UnreadBody(Arc<AtomicBool>);
    impl hyper::body::Body for UnreadBody {
        type Data = Bytes;
        type Error = io::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, io::Error>>> {
            self.0.store(true, Ordering::SeqCst);
            Poll::Ready(Some(Err(io::Error::other("unexpected read"))))
        }
    }

    for provider in ["stub", "seallink"] {
        let config = ServerConfig {
            auth_provider: Some(provider.into()),
            seallink_service_id: Some("test-service".into()),
            seallink_runtime: Some(Arc::new(MockSso::default())),
            ..ServerConfig::default()
        };
        let router = haligward_lease_server::http_server::router(
            Arc::new(Protocol::new(Arc::new(MemoryStore::default()), config)),
            CancellationToken::new(),
        );
        for path in [
            "/v1/auth/invites/redeem",
            "/auth/invites/redeem",
            "/v1/sso/approve",
            "/auth/admin/approve",
            "/v1/sso/revoke",
            "/v1/sso/invites",
            "/v1/sso/invites/revoke",
            "/auth/invites/revoke",
            "/v1/roles",
        ] {
            for (token, expected) in [("", 401), ("slsso_invalid", 401), ("slsso_disabled", 403)] {
                let polled = Arc::new(AtomicBool::new(false));
                let mut req = hyper::Request::post(path);
                if !token.is_empty() {
                    req = req.header("authorization", format!("Bearer {token}"));
                }
                let request = req.body(Body::new(UnreadBody(polled.clone())))?;
                let response = router.clone().oneshot(request).await?;
                assert!(!polled.load(Ordering::SeqCst), "{path}");
                assert_eq!(
                    response.status().as_u16(),
                    if provider == "stub" { 503 } else { expected },
                    "{path}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn database_sidecars_and_lock_refuse_hard_links() -> TestResult {
    use haligward_lease_server::storage::check_owned_file;
    let dir = private_temp_dir()?;
    let root = dir.path().canonicalize()?;
    let uid = rustix::process::geteuid().as_raw();
    for name in [
        "leases.sqlite",
        "leases.sqlite-wal",
        "leases.sqlite-shm",
        "service.lock",
    ] {
        let path = root.join(name);
        std::fs::write(&path, b"")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        check_owned_file(&path, uid)?;
        std::fs::hard_link(&path, root.join(format!("{name}.alias")))?;
        assert!(
            matches!(check_owned_file(&path, uid), Err(StoreError::Startup(code)) if code == "unsafe_state_path")
        );
    }
    Ok(())
}

#[tokio::test]
async fn prepared_socket_restores_stale_inode_in_the_opened_parent() -> TestResult {
    let dir = private_temp_dir()?;
    let root = dir.path().canonicalize()?;
    let state = root.join("state");
    let parent = root.join("sockets");
    let moved = root.join("original");
    std::fs::create_dir(&parent)?;
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
    let socket = parent.join("s.sock");
    drop(UnixListener::bind(&socket)?);
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let stale = std::fs::symlink_metadata(&socket)?.ino();
    let prepared = unix_server::prepare_bind(&socket, &state).await?;
    std::fs::rename(&parent, &moved)?;
    std::fs::create_dir(&parent)?;
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
    assert!(prepared.finish_bind().is_err());
    assert!(!socket.exists());
    assert_eq!(
        std::fs::symlink_metadata(moved.join("s.sock"))?.ino(),
        stale
    );
    assert_eq!(std::fs::read_dir(&moved)?.count(), 1);
    assert!(
        unix_server::prepare_bind(&parent.join("../s.sock"), &state)
            .await
            .is_err()
    );
    assert!(
        unix_server::prepare_bind(&socket, &root.join("sockets/../state"))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn h2_queued_leases_release_workers_and_survive_frame_deadlines() -> TestResult {
    use axum::body::Body;
    use haligward_lease_server::server::MAX_BLOCKING_WORKERS;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let dir = private_temp_dir()?;
    let (store, mut server, base) = running(base_config(&dir)?).await?;
    let addr = server.http_addr().ok_or("no HTTP")?;
    let count = MAX_BLOCKING_WORKERS + 1;
    let mut drivers = tokio::task::JoinSet::new();
    let mut responses = tokio::task::JoinSet::new();
    for first in (0..count).step_by(16) {
        let stream = TcpStream::connect(addr).await?;
        let (mut sender, driver) =
            http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
        drivers.spawn(driver);
        for i in first..(first + 16).min(count) {
            let frame = frame("lease.acquire", &format!("h2-wait-{i}"), acquire("busy"));
            let request = hyper::Request::post(format!("{base}/v1/rpc"))
                .header("authorization", "Bearer stub-admin")
                .body(Body::from(serde_json::to_vec(&frame)?))?;
            responses.spawn(sender.send_request(request));
        }
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while store.events.receiver_count() < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    assert_eq!(store.events.receiver_count(), count);
    let health = Client::new().get(format!("{base}/healthz")).send();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), health)
            .await??
            .status(),
        StatusCode::OK
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(5200), responses.join_next())
            .await
            .is_err()
    );
    // Overflow the small broadcast channel in one turn to exercise lag recovery.
    for i in 0..count {
        store.terminal(&format!("h2-wait-{i}"), "");
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = responses.join_next().await {
            assert_eq!(result??.status(), StatusCode::OK);
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    })
    .await??;
    drivers.shutdown().await;
    server.close().await?;
    Ok(())
}
