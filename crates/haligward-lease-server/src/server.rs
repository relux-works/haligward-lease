//! Transport orchestration, scheduler wakeups and graceful shutdown.
#![forbid(unsafe_code)]

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use haligward_lease_wire::{WireResponse, valid_hook_name_or_clear, validate_subject_pattern};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::clock::{OsClock, read_clock_sample};
use crate::config::{AuthProviderMode, ServerConfig};
use crate::eviction::EvictionDispatcher;
use crate::protocol::{Protocol, auth_provider, refusal};
use crate::store::Store;
use crate::store_api::{LeaseStore, StoreError, TerminalEvent};
use crate::{http_server, tls, unix_server};

/// Request work shares one budget across transports. Startup, scheduler passes,
/// and eviction delivery run independently. Shutdown drains the entire budget.
pub const MAX_BLOCKING_WORKERS: usize = 32;

pub(crate) fn blocking_pool() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_BLOCKING_WORKERS))
}

pub(crate) async fn request_blocking<T: Send + 'static>(
    blocking_permits: &Arc<Semaphore>,
    cancel: &CancellationToken,
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let permit = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(io::Error::other("daemon_unavailable")),
        permit = blocking_permits.clone().acquire_owned() => permit.map_err(io::Error::other)?,
    };
    if cancel.is_cancelled() {
        return Err(io::Error::other("daemon_unavailable"));
    }
    // Dropping the request future cannot stop a running blocking worker.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(io::Error::other)
}

/// Subscribe first so a terminal event cannot race the snapshot. Each snapshot
/// (including lag recovery) is bounded independently of the asynchronous wait.
pub(crate) async fn wait_for_terminal<S: LeaseStore>(
    store: &Arc<S>,
    id: &str,
    permits: &Arc<Semaphore>,
    cancel: &CancellationToken,
) -> Result<TerminalEvent, &'static str> {
    use tokio::sync::broadcast::error::RecvError;

    let mut events = store.subscribe_events();
    loop {
        let store = store.clone();
        let request = id.to_owned();
        let (event, queued) =
            request_blocking(permits, cancel, move || store.event_snapshot(&request))
                .await
                .map_err(|_| {
                    if cancel.is_cancelled() {
                        "daemon_unavailable"
                    } else {
                        "storage_unavailable"
                    }
                })?
                .map_err(|e| e.wire_code())?;
        if let Some(event) = event {
            return Ok(event);
        }
        if !queued {
            return Err("result_unknown");
        }
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err("daemon_unavailable"),
                event = events.recv() => match event {
                    Ok(event) if event.request_id == id => return Ok(event),
                    Ok(_) => continue,
                    Err(RecvError::Lagged(_)) => break,
                    Err(RecvError::Closed) => return Err("result_unknown"),
                }
            }
        }
    }
}

/// HTTP and in-process callers receive a single terminal response. Unix clients
/// receive the queued response and a separate event on the same connection.
pub(crate) async fn complete_wait<S: LeaseStore>(
    store: &Arc<S>,
    response: WireResponse,
    permits: &Arc<Semaphore>,
    cancel: &CancellationToken,
) -> WireResponse {
    if response.state != "queued" || !matches!(response.op.as_str(), "lease.acquire" | "lease.wait")
    {
        return response;
    }
    let id = response.request_id.as_deref().unwrap_or_default();
    let event = match wait_for_terminal(store, id, permits, cancel).await {
        Ok(event) => event,
        Err(code) => return refusal(&response.op, id, code),
    };
    let code = if event.code.is_empty() {
        match event
            .data
            .get("request")
            .and_then(|r| r.get("state"))
            .and_then(serde_json::Value::as_str)
        {
            Some("released") => "lease_released",
            Some("expired") => "lease_expired",
            Some("evicted") => "lease_evicted",
            _ => {
                return WireResponse::ok(response.op, response.request_id, event.state, event.data);
            }
        }
    } else {
        &event.code
    };
    WireResponse::err(response.op, response.request_id, code, event.data)
}

/// Called after scheduler passes so a separate eviction dispatcher can drain durable jobs.
pub type EvictionHook<S> = Arc<dyn Fn(&S) -> Result<(), StoreError> + Send + Sync>;

pub struct Server<S: LeaseStore> {
    protocol: Arc<Protocol<S>>,
    blocking_permits: Arc<Semaphore>,
    socket_path: PathBuf,
    http_addr: Option<SocketAddr>,
    cancel: CancellationToken,
    workers: Vec<JoinHandle<io::Result<()>>>,
    ownership: Option<unix_server::SocketOwnership>,
    eviction_hook: Option<EvictionHook<S>>,
    eviction_dispatcher: Option<Arc<EvictionDispatcher<S>>>,
    runtime: Option<tokio::runtime::Handle>,
}

impl<S: LeaseStore> Server<S> {
    pub fn new(store: Arc<S>, config: ServerConfig) -> Self {
        Self {
            protocol: Arc::new(Protocol::new(store, config)),
            blocking_permits: blocking_pool(),
            socket_path: PathBuf::new(),
            http_addr: None,
            cancel: CancellationToken::new(),
            workers: Vec::new(),
            ownership: None,
            eviction_hook: None,
            eviction_dispatcher: None,
            runtime: None,
        }
    }

    pub fn with_eviction_hook(mut self, hook: EvictionHook<S>) -> Self {
        self.eviction_hook = Some(hook);
        self
    }

    pub fn with_eviction_dispatcher(mut self, dispatcher: Arc<EvictionDispatcher<S>>) -> Self {
        self.eviction_dispatcher = Some(dispatcher);
        self
    }
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub async fn start(&mut self) -> Result<(), StoreError> {
        tls::ensure_crypto_provider();
        if self.runtime.is_some() || self.cancel.is_cancelled() {
            return Err(StoreError::InvalidRequest);
        }
        if nix::unistd::geteuid().is_root() {
            return Err(StoreError::Startup("unsafe_state_path".to_owned()));
        }
        let config = &self.protocol.config;
        let mode = auth_provider(config)?;
        if mode != AuthProviderMode::Stub
            && (config
                .seallink_service_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                || config.superadmin_ttl < Duration::from_secs(1)
                || config.session_ttl < Duration::from_secs(1)
                || config.seallink_registry.as_deref().is_some_and(|s| {
                    url::Url::parse(s).ok().is_none_or(|url| {
                        !matches!(url.scheme(), "http" | "https")
                            || url.host_str().is_none()
                            || !url.username().is_empty()
                            || url.password().is_some()
                            || url.fragment().is_some()
                    })
                })
                || config
                    .seallink_bootstrap_superadmins
                    .iter()
                    .flat_map(|s| s.split(','))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .any(|s| !valid_seallink_name(s)))
        {
            return Err(StoreError::InvalidRequest);
        }
        for (name, argv) in &config.callbacks {
            if name.is_empty()
                || !valid_hook_name_or_clear(name)
                || argv.first().is_none_or(|arg| !Path::new(arg).is_absolute())
                || argv.iter().any(|s| s.contains('\0'))
            {
                return Err(StoreError::InvalidRequest);
            }
        }
        let clock = config.clock.as_deref().unwrap_or(&OsClock);
        read_clock_sample(clock).map_err(|_| StoreError::ClockUnavailable)?;
        let tls = tls::prepare_tls(config)?;
        let bootstrap: Vec<_> = config
            .bootstrap_admins
            .iter()
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if bootstrap.iter().any(|s| !validate_subject_pattern(s)) {
            return Err(StoreError::InvalidRequest);
        }
        let (state_dir, socket_path) = resolve_socket_path(config)?;
        let tcp = if let Some(addr) = &config.http_listen_addr {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|_| StoreError::Startup("daemon_unavailable".to_owned()))?;
            Some(listener)
        } else {
            None
        };
        let bound = unix_server::bind(&socket_path, &state_dir)
            .await
            .map_err(|e| StoreError::Startup(public_startup_code(&e).to_owned()))?;
        let http_addr = tcp
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
            .map_err(|_| StoreError::Startup("daemon_unavailable".to_owned()))?;
        let store = self.protocol.store.clone();
        tokio::task::spawn_blocking(move || store.ensure_bootstrap_admins(&bootstrap))
            .await
            .map_err(|_| StoreError::StorageUnavailable)??;
        self.socket_path = socket_path;
        self.ownership = Some(bound.ownership);
        self.http_addr = http_addr;
        let cancel = self.cancel.clone();
        let protocol = self.protocol.clone();
        let permits = self.blocking_permits.clone();
        self.workers.push(tokio::spawn(async move {
            let result =
                unix_server::serve_with_permits(bound.listener, protocol, cancel.clone(), permits)
                    .await;
            cancel.cancel();
            result
        }));
        if let Some(listener) = tcp {
            let router = http_server::router_with_permits(
                self.protocol.clone(),
                self.cancel.child_token(),
                self.blocking_permits.clone(),
            );
            let cancel = self.cancel.clone();
            self.workers.push(tokio::spawn(async move {
                let result = http_server::serve(listener, router, tls, cancel.clone()).await;
                cancel.cancel();
                result
            }));
        }
        self.workers.push(tokio::spawn(run_scheduler(
            self.protocol.store.clone(),
            self.eviction_hook.clone(),
            self.eviction_dispatcher.clone(),
            self.cancel.clone(),
        )));
        self.runtime = Some(tokio::runtime::Handle::current());
        Ok(())
    }

    pub async fn handle_bytes_with_auth(
        &self,
        bytes: &[u8],
        uid: u32,
        bearer: &str,
        is_http: bool,
    ) -> (WireResponse, bool) {
        if !is_http && uid != nix::unistd::geteuid().as_raw() {
            return (refusal("protocol", "", "permissions_invalid"), true);
        }
        let protocol = self.protocol.clone();
        let bytes = bytes.to_vec();
        let bearer = bearer.to_owned();
        let (response, malformed) =
            request_blocking(&self.blocking_permits, &self.cancel, move || {
                protocol.handle_authenticated_json(&bytes, &bearer, is_http)
            })
            .await
            .unwrap_or_else(|_| (refusal("protocol", "", "storage_unavailable"), true));
        (
            complete_wait(
                &self.protocol.store,
                response,
                &self.blocking_permits,
                &self.cancel,
            )
            .await,
            malformed,
        )
    }

    fn cancel_workers(&self) {
        self.cancel.cancel();
        if let Some(dispatcher) = &self.eviction_dispatcher {
            dispatcher.cancel();
        }
    }

    pub async fn close(&mut self) -> Result<(), StoreError> {
        self.cancel_workers();
        Self::finish_shutdown(
            &mut self.workers,
            &mut self.eviction_dispatcher,
            &self.blocking_permits,
            &mut self.ownership,
        )
        .await
    }

    async fn finish_shutdown(
        workers: &mut Vec<JoinHandle<io::Result<()>>>,
        dispatcher: &mut Option<Arc<EvictionDispatcher<S>>>,
        blocking_permits: &Semaphore,
        ownership: &mut Option<unix_server::SocketOwnership>,
    ) -> Result<(), StoreError> {
        let mut failed = false;
        // Keep each handle until joined, even if the caller cancels close().
        while let Some(worker) = workers.last_mut() {
            if !matches!(worker.await, Ok(Ok(()))) {
                failed = true;
            }
            workers.pop();
        }
        if let Some(active) = dispatcher.as_ref() {
            active.stop().await;
            dispatcher.take();
        }
        // A disconnected stream can leave a blocking closure running after
        // its listener has exited. The closure itself owns its request permit.
        let _drained = blocking_permits
            .acquire_many(MAX_BLOCKING_WORKERS as u32)
            .await
            .map_err(|_| StoreError::Startup("daemon_unavailable".to_owned()))?;
        ownership.take();
        if failed {
            Err(StoreError::Startup("daemon_unavailable".to_owned()))
        } else {
            Ok(())
        }
    }
}

impl Server<Store> {
    /// Opens SQLite `Store`, binds `service.lock`/Unix socket + optional HTTP/TLS listener,
    /// wires `EvictionDispatcher`, and starts background scheduler & listeners in strict
    /// fail-closed order: acquires `service.lock` and backs up any proven-stale socket inode
    /// before opening/recovering SQLite, restores the stale inode on any earlier failure,
    /// and opens Unix/TCP listeners only after DB recovery and bootstrap admin seeding succeed.
    pub async fn start_daemon(mut config: ServerConfig) -> Result<Self, StoreError> {
        if nix::unistd::geteuid().is_root() {
            return Err(StoreError::Startup("unsafe_state_path".to_owned()));
        }
        let mode = auth_provider(&config)?;
        validate_sso_config(mode, &config)?;
        validate_server_callbacks(&config)?;
        let clock: Arc<dyn crate::clock::Clock> =
            config.clock.clone().unwrap_or_else(|| Arc::new(OsClock));
        read_clock_sample(clock.as_ref()).map_err(|_| StoreError::ClockUnavailable)?;
        let tls = tls::prepare_tls(&config)?;
        let bootstrap = parse_bootstrap_admins(&config)?;
        let (state_dir, socket_path) = resolve_socket_path(&config)?;
        let prepared = unix_server::prepare_bind(&socket_path, &state_dir)
            .await
            .map_err(|e| StoreError::Startup(public_startup_code(&e).to_owned()))?;
        if mode != AuthProviderMode::Stub && config.seallink_runtime.is_none() {
            let sso_cfg = config.clone();
            let sso_dir = state_dir.clone();
            let runtime = tokio::task::spawn_blocking(move || {
                crate::SealLinkSdkRuntime::open(&sso_cfg, &sso_dir)
            })
            .await
            .map_err(|_| StoreError::StorageUnavailable)??;
            config.seallink_runtime = Some(Arc::new(runtime));
        }
        let mut store_cfg = config.clone();
        store_cfg.state_dir = Some(state_dir);
        let store = tokio::task::spawn_blocking(move || Store::open(&store_cfg, clock))
            .await
            .map_err(|_| StoreError::StorageUnavailable)??;
        let store = Arc::new(store);
        let boot_store = store.clone();
        tokio::task::spawn_blocking(move || boot_store.ensure_bootstrap_admins(&bootstrap))
            .await
            .map_err(|_| StoreError::StorageUnavailable)??;
        let dispatcher = Arc::new(
            EvictionDispatcher::new(store.clone(), &config)
                .map_err(|_| StoreError::Startup("daemon_unavailable".to_owned()))?,
        );
        let tcp = if let Some(addr) = &config.http_listen_addr {
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|_| StoreError::Startup("daemon_unavailable".to_owned()))?;
            Some(listener)
        } else {
            None
        };
        let http_addr = tcp
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
            .map_err(|_| StoreError::Startup("daemon_unavailable".to_owned()))?;
        let bound = prepared
            .finish_bind()
            .map_err(|e| StoreError::Startup(public_startup_code(&e).to_owned()))?;
        let protocol = Arc::new(Protocol::new(store, config));
        let cancel = CancellationToken::new();
        let mut workers = Vec::new();
        let blocking_permits = blocking_pool();
        let unix_permits = blocking_permits.clone();
        let unix_cancel = cancel.clone();
        let unix_proto = protocol.clone();
        workers.push(tokio::spawn(async move {
            let result = unix_server::serve_with_permits(
                bound.listener,
                unix_proto,
                unix_cancel.clone(),
                unix_permits,
            )
            .await;
            unix_cancel.cancel();
            result
        }));
        if let Some(listener) = tcp {
            let router = http_server::router_with_permits(
                protocol.clone(),
                cancel.child_token(),
                blocking_permits.clone(),
            );
            let http_cancel = cancel.clone();
            workers.push(tokio::spawn(async move {
                let result = http_server::serve(listener, router, tls, http_cancel.clone()).await;
                http_cancel.cancel();
                result
            }));
        }
        workers.push(tokio::spawn(run_scheduler(
            protocol.store.clone(),
            None,
            Some(dispatcher.clone()),
            cancel.clone(),
        )));
        Ok(Self {
            protocol,
            blocking_permits,
            socket_path,
            http_addr,
            cancel,
            workers,
            ownership: Some(bound.ownership),
            eviction_hook: None,
            eviction_dispatcher: Some(dispatcher),
            runtime: Some(tokio::runtime::Handle::current()),
        })
    }
}

fn validate_sso_config(mode: AuthProviderMode, config: &ServerConfig) -> Result<(), StoreError> {
    if mode != AuthProviderMode::Stub
        && (config
            .seallink_service_id
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
            || config.superadmin_ttl < Duration::from_secs(1)
            || config.session_ttl < Duration::from_secs(1)
            || config.seallink_registry.as_deref().is_some_and(|s| {
                url::Url::parse(s).ok().is_none_or(|url| {
                    !matches!(url.scheme(), "http" | "https")
                        || url.host_str().is_none()
                        || !url.username().is_empty()
                        || url.password().is_some()
                        || url.fragment().is_some()
                })
            })
            || config
                .seallink_bootstrap_superadmins
                .iter()
                .flat_map(|s| s.split(','))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .any(|s| !valid_seallink_name(s)))
    {
        return Err(StoreError::InvalidRequest);
    }
    Ok(())
}

fn validate_server_callbacks(config: &ServerConfig) -> Result<(), StoreError> {
    for (name, argv) in &config.callbacks {
        if name.is_empty()
            || !valid_hook_name_or_clear(name)
            || argv.first().is_none_or(|arg| !Path::new(arg).is_absolute())
            || argv.iter().any(|s| s.contains('\0'))
        {
            return Err(StoreError::InvalidRequest);
        }
    }
    Ok(())
}

fn parse_bootstrap_admins(config: &ServerConfig) -> Result<Vec<String>, StoreError> {
    let bootstrap: Vec<_> = config
        .bootstrap_admins
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if bootstrap.iter().any(|s| !validate_subject_pattern(s)) {
        return Err(StoreError::InvalidRequest);
    }
    Ok(bootstrap)
}

impl<S: LeaseStore> Drop for Server<S> {
    fn drop(&mut self) {
        self.cancel_workers();
        if self.ownership.is_none() && self.eviction_dispatcher.is_none() {
            return;
        }
        let Some(runtime) = self
            .runtime
            .take()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        else {
            return;
        };
        let mut workers = std::mem::take(&mut self.workers);
        let mut dispatcher = self.eviction_dispatcher.take();
        let mut ownership = self.ownership.take();
        let permits = self.blocking_permits.clone();
        // Drop can run outside Tokio or during runtime shutdown. A detached
        // thread can still poll joins and permits without blocking the executor.
        std::thread::spawn(move || {
            let _ = runtime.block_on(Self::finish_shutdown(
                &mut workers,
                &mut dispatcher,
                &permits,
                &mut ownership,
            ));
        });
    }
}

fn public_startup_code(error: &io::Error) -> &'static str {
    match error.to_string().as_str() {
        "instance_running" => "instance_running",
        "socket_stale_uncertain" => "socket_stale_uncertain",
        "socket_path_too_long" => "socket_path_too_long",
        "permissions_invalid" => "permissions_invalid",
        _ => "unsafe_state_path",
    }
}

fn resolve_socket_path(config: &ServerConfig) -> Result<(PathBuf, PathBuf), StoreError> {
    let state = crate::storage::resolve_state_dir(config)?;
    let socket = if let Some(sock) = config
        .socket_path
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        let raw = if sock.is_absolute() {
            sock.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(sock))
                .map_err(|_| StoreError::InvalidRequest)?
        };
        let mut clean = PathBuf::new();
        for comp in raw.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    return Err(StoreError::Startup("unsafe_state_path".to_owned()));
                }
                other => clean.push(other),
            }
        }
        clean
    } else {
        state.join("service.sock")
    };
    unix_server::validate_paths(&socket, &state)
        .map_err(|e| StoreError::Startup(public_startup_code(&e).to_owned()))?;
    Ok((state, socket))
}

async fn run_scheduler<S: LeaseStore>(
    store: Arc<S>,
    hook: Option<EvictionHook<S>>,
    dispatcher: Option<Arc<EvictionDispatcher<S>>>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut changes = store.subscribe_changes();
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        // Mark the watch before running the pass so changes during the pass remain visible.
        changes.borrow_and_update();
        let worker_store = store.clone();
        let worker_hook = hook.clone();
        let pass = tokio::task::spawn_blocking(move || {
            let deadline = worker_store.run_scheduler_pass();
            if let Some(hook) = worker_hook {
                hook(&worker_store)?;
            }
            deadline
        })
        .await;
        if !cancel.is_cancelled()
            && let Some(dispatcher) = &dispatcher
        {
            dispatcher.dispatch_pending().await;
        }
        let delay = match pass {
            Ok(Ok(None)) => None,
            // LeaseStore returns a relative nanosecond delay to its next deadline.
            Ok(Ok(Some(ns))) => Some(Duration::from_nanos(
                u64::try_from(ns).unwrap_or(0).max(1_000_000),
            )),
            Ok(Err(_)) | Err(_) => Some(Duration::from_millis(100)),
        };
        let wake = async {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            changed = changes.changed() => if changed.is_err() { return Ok(()); },
            _ = wake => {},
        }
    }
}

/// Go-compatible eviction webhook signature for use by an injected dispatcher.
/// Send this in both X-Haligward-Lease-Signature and X-Archon-Lease-Signature.
pub fn webhook_signature(secret: &[u8], payload: &[u8]) -> Result<String, StoreError> {
    use hmac::{Hmac, Mac};
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(secret).map_err(|_| StoreError::InvalidRequest)?;
    mac.update(payload);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

fn valid_seallink_name(name: &str) -> bool {
    // SealLink NameStr: ^[a-z0-9][a-z0-9./_-]{0,254}$.
    !name.is_empty()
        && name.len() <= 255
        && name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'/' | b'_' | b'-')
        })
}
