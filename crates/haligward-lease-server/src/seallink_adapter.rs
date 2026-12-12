//! Production adapter for the pinned SealLink SDK and the synchronous server seam.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use haligward_lease_wire::validate_scope;
use seallink_sdk::model::{ApproveInput, MintInviteInput, RevokeInput};
use seallink_sdk::seallink_wire::schema::{ChallengeOptions, VerifyRequest};
use seallink_sdk::store::{KvStore, StoreState};
use seallink_sdk::{
    AuthRecord, AuthSdk, CapabilityLevel, Catalog, IdentityResolver, Principal, RbacAdmin,
    ResolverConfig, RolePreset, RoleRegistry, SdkError, SdkResult, SsoConfig, Store, new_resolver,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::config::{DEFAULT_SEALLINK_NETWORK, DEFAULT_SEALLINK_REGISTRY_URL};
use crate::fs_safe;
use crate::protocol::auth_provider;
use crate::sso_api::{
    ExternalSsoRuntime, LEASE_CAPABILITIES, SsoCaller, SsoGlobalRole, SsoHttpError,
    seallink_identity,
};
use crate::{AuthProviderMode, ServerConfig, StoreError};

const MAX_SSO_STATE_BYTES: usize = 4 * 1024 * 1024;

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

/// Exact Haligward Lease catalog, including immutable Go descriptions and level maps.
pub fn lease_role_catalog() -> Catalog {
    let preset = |slug: &str, scope: &str, description: &str, caps: &[&str]| RolePreset {
        slug: slug.to_owned(),
        scope: scope.to_owned(),
        description: description.to_owned(),
        capabilities: strings(caps),
        builtin: true,
    };
    let pairs = [
        ("read", "watcher"),
        ("write", "consumer"),
        ("admin", "pool_admin"),
    ];
    Catalog {
        capabilities: strings(LEASE_CAPABILITIES),
        builtins: vec![
            preset(
                "superadmin",
                "global",
                "Break-glass root operator with full lease, RBAC, role-preset, and SSO administration.",
                &["*"],
            ),
            preset(
                "admin",
                "global",
                "Daily global lease/pool/resource operator and SSO onboarding admin.",
                &LEASE_CAPABILITIES[..9],
            ),
            preset(
                "pool_admin",
                "project",
                "Pool-scoped administrator able to configure resources, evict leases, and invite consumers.",
                &[
                    "leases.read",
                    "leases.acquire",
                    "leases.evict",
                    "resources.manage",
                    "pools.configure",
                    "sso.invite",
                ],
            ),
            preset(
                "consumer",
                "project",
                "Pool-scoped lease consumer able to acquire, wait, renew, cancel, and release own leases.",
                &["leases.read", "leases.acquire"],
            ),
            preset(
                "watcher",
                "project",
                "Pool-scoped read-only observer for queue, lease, and eviction visibility.",
                &["leases.read"],
            ),
            preset(
                "user",
                "global",
                "Authenticated user authorized strictly by explicit pool grants or scopes.",
                &[],
            ),
            preset(
                "guest",
                "global",
                "Fail-closed unapproved identity pending admin approval or invite redemption.",
                &[],
            ),
        ],
        level_to_preset: pairs
            .iter()
            .map(|(a, b)| ((*a).into(), (*b).into()))
            .collect(),
        preset_to_level: pairs
            .iter()
            .map(|(a, b)| ((*b).into(), (*a).into()))
            .collect(),
        capability_level_order: [
            ("pools.configure", "admin"),
            ("leases.acquire", "write"),
            ("leases.read", "read"),
        ]
        .into_iter()
        .map(|(cap, level)| CapabilityLevel {
            cap: cap.into(),
            level: level.into(),
        })
        .collect(),
        break_glass_capabilities: strings(&["roles.manage", "superadmin.manage"]),
    }
}

fn http_error(error: SdkError) -> SsoHttpError {
    let code = match error.code_str() {
        "UNAUTHORIZED" => "UNAUTHENTICATED",
        "BAD_REQUEST" => "INVALID_REQUEST",
        code => code,
    };
    // SDK storage errors can carry private filesystem paths. Never expose those.
    let message = match error.code_str() {
        "STORAGE_ERROR" | "INTERNAL" => "SealLink SSO unavailable",
        _ => error.message(),
    };
    SsoHttpError::new(error.http_status().as_u16(), code, message)
}

fn decode<T: DeserializeOwned>(value: Value) -> SdkResult<T> {
    serde_json::from_value(value).map_err(|_| SdkError::bad_request("malformed JSON body"))
}
fn encode(value: impl Serialize) -> SdkResult<Value> {
    serde_json::to_value(value).map_err(|_| SdkError::internal("response encoding failed"))
}
fn scope_alias(mut body: Value) -> SdkResult<Value> {
    let object = body
        .as_object_mut()
        .ok_or_else(|| SdkError::bad_request("JSON object required"))?;
    if let Some(scope) = object.remove("scope") {
        let scope: String = decode(scope)?;
        if object
            .get("project_id")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            object.insert("project_id".into(), json!(scope.trim()));
        }
    }
    for value in object.values_mut() {
        if let Value::String(s) = value {
            *s = s.trim().to_owned();
        }
    }
    Ok(body)
}

fn ensure_owned_private_dir_0700(dir: &Path) -> SdkResult<()> {
    fs_safe::ensure_private_dir(dir, rustix::process::geteuid().as_raw())
        .map(|_| ())
        .map_err(|_| SdkError::storage("unsafe SSO directory"))
}

fn open_read_private_0600(path: &Path) -> SdkResult<Option<zeroize::Zeroizing<Vec<u8>>>> {
    let uid = rustix::process::geteuid().as_raw();
    match fs_safe::read_private_file_bounded(path, MAX_SSO_STATE_BYTES, uid, true) {
        Ok(file) if file.mode == 0o600 => Ok(Some(file.bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(SdkError::storage("unsafe SSO state file")),
    }
}

/// Go-compatible `<state-dir>/rbac-admin-state.json` KV store (`map[string]json.RawMessage`).
struct GoCompatKvStore {
    path: PathBuf,
    data: tokio::sync::RwLock<BTreeMap<String, Value>>,
}

impl GoCompatKvStore {
    fn open(path: PathBuf) -> SdkResult<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure_owned_private_dir_0700(parent)?;
        let map = match open_read_private_0600(&path)? {
            None => BTreeMap::new(),
            Some(raw) if raw.iter().all(u8::is_ascii_whitespace) => BTreeMap::new(),
            Some(raw) => serde_json::from_slice(&raw)
                .map_err(|_| SdkError::storage("invalid RBAC admin state"))?,
        };
        Ok(Self {
            path,
            data: tokio::sync::RwLock::new(map),
        })
    }
}

#[async_trait]
impl KvStore for GoCompatKvStore {
    async fn get_system_state(&self, key: &str) -> SdkResult<Option<Value>> {
        Ok(self.data.read().await.get(key).cloned())
    }

    async fn put_system_state(&self, key: &str, value: Value) -> SdkResult<()> {
        let mut data = self.data.write().await;
        let mut next = data.clone();
        next.insert(key.to_owned(), value);
        let raw = serde_json::to_vec(&next)
            .map_err(|_| SdkError::storage("RBAC admin state encoding failed"))?;
        commit_state(&self.path, raw).await?;
        *data = next;
        Ok(())
    }
}

struct SdkClock(Option<Arc<dyn crate::Clock>>);
impl seallink_sdk::Clock for SdkClock {
    fn now_unix(&self) -> i64 {
        if let Some(clock) = &self.0 {
            return clock
                .sample()
                .ok()
                .and_then(|s| s.wall.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(i64::MAX);
        }
        seallink_sdk::Clock::now_unix(&seallink_sdk::SystemClock)
    }
}

/// SealLink authentication and RBAC runtime backed by a dedicated Tokio executor thread.
/// Readers share a snapshot only between fully committed writes. Lock order is
/// state_lock -> AuthSdk store (or RBAC KV data) -> fs_safe::write_atomic_0600.
/// The SDK never calls back into the outer lock. The executor owns its shutdown.
pub struct SealLinkSdkRuntime {
    service_id: String,
    registry_url: String,
    network: String,
    genesis: String,
    sdk: Arc<AuthSdk>,
    admin: Arc<RbacAdmin>,
    clock: Option<Arc<dyn crate::Clock>>,
    state_file: PathBuf,
    handle: tokio::runtime::Handle,
    state_lock: Arc<tokio::sync::RwLock<()>>,
    failed: Arc<AtomicBool>,
    _shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl SealLinkSdkRuntime {
    pub fn open(config: &ServerConfig, state_dir: &Path) -> Result<Self, StoreError> {
        crate::tls::ensure_crypto_provider();
        let cfg = sso_config(config)?;
        let registry = registry_url(config)?;
        let resolver = new_resolver(ResolverConfig::centralized(
            registry,
            &cfg.network,
            &cfg.genesis,
        ))
        .map_err(|_| StoreError::InvalidRequest)?;
        Self::new_with_resolver(config, state_dir, resolver)
    }

    pub fn new_with_resolver(
        config: &ServerConfig,
        state_dir: &Path,
        resolver: Arc<dyn IdentityResolver>,
    ) -> Result<Self, StoreError> {
        crate::tls::ensure_crypto_provider();
        let cfg = sso_config(config)?;
        let registry_url = registry_url(config)?.to_owned();
        let service_id = cfg.service_id.clone();
        let network = cfg.network.clone();
        let genesis = cfg.genesis.clone();
        let state_file = config
            .seallink_state_file
            .clone()
            .unwrap_or_else(|| state_dir.join("seallink-auth.json"));
        let state_file = if state_file.is_absolute() {
            state_file
        } else {
            std::env::current_dir()
                .map_err(|_| StoreError::InvalidRequest)?
                .join(state_file)
        };
        let kv_path = state_dir.join("rbac-admin-state.json");
        let path = state_file.clone();
        let clock_opt = config.clock.clone();
        let clock = Arc::new(SdkClock(clock_opt.clone()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("lease-seallink".into())
            .spawn(move || {
                let result = (|| -> SdkResult<_> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| SdkError::internal("executor unavailable"))?;
                    let parent = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    ensure_owned_private_dir_0700(parent)?;
                    let initial = open_read_private_0600(&path)?;
                    let was_missing = initial.is_none();
                    let state: StoreState = match initial {
                        Some(raw) => decode(
                            serde_json::from_slice(&raw)
                                .map_err(|_| SdkError::storage("invalid SSO state"))?,
                        )?,
                        None => StoreState::default(),
                    };
                    if state.version != StoreState::default().version {
                        return Err(SdkError::storage("unsupported SSO state"));
                    }
                    let store = Arc::new(Store::memory());
                    runtime.block_on(store.mutate(|s| {
                        *s = state;
                        Ok(())
                    }))?;
                    let kv = Arc::new(GoCompatKvStore::open(kv_path)?);
                    let roles = Arc::new(
                        runtime.block_on(RoleRegistry::new_with_kv(lease_role_catalog(), kv))?,
                    );
                    let sdk = Arc::new(
                        AuthSdk::new(cfg, resolver, store, clock)?
                            .with_role_registry(roles.clone()),
                    );
                    let admin = Arc::new(RbacAdmin::new(sdk.clone(), roles));
                    if was_missing {
                        runtime.block_on(persist(&sdk, &path))?;
                    }
                    let handle = runtime.handle().clone();
                    Ok((runtime, handle, sdk, admin))
                })();
                match result {
                    Ok((runtime, handle, sdk, admin)) => {
                        if ready_tx.send(Ok((handle, sdk, admin))).is_err() {
                            return;
                        }
                        runtime.block_on(async move {
                            let _ = shutdown_rx.await;
                        });
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                    }
                }
            })
            .map_err(|_| StoreError::StorageUnavailable)?;
        let (handle, sdk, admin) = ready_rx
            .recv()
            .map_err(|_| StoreError::StorageUnavailable)?
            .map_err(|_| StoreError::Startup("unsafe_state_path".into()))?;
        Ok(Self {
            service_id,
            registry_url,
            network,
            genesis,
            sdk,
            admin,
            clock: clock_opt,
            state_file,
            handle,
            state_lock: Arc::new(tokio::sync::RwLock::new(())),
            failed: Arc::new(AtomicBool::new(false)),
            _shutdown: Some(shutdown_tx),
        })
    }

    fn ensure_healthy(&self) -> Result<(), SsoHttpError> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(http_error(SdkError::storage("SSO persistence unavailable")));
        }
        if let Some(clock) = &self.clock
            && clock.sample().is_err()
        {
            return Err(SsoHttpError::new(
                503,
                "CLOCK_UNAVAILABLE",
                "clock unavailable",
            ));
        }
        Ok(())
    }

    fn run_read<T, F, Fut>(&self, operation: F) -> Result<T, SsoHttpError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<AuthSdk>, Arc<RbacAdmin>) -> Fut + Send + 'static,
        Fut: Future<Output = SdkResult<T>> + Send + 'static,
    {
        self.ensure_healthy()?;
        let sdk = self.sdk.clone();
        let admin = self.admin.clone();
        let state_lock = self.state_lock.clone();
        let failed = self.failed.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        self.handle.spawn(async move {
            let _guard = state_lock.read().await;
            let result = if failed.load(Ordering::SeqCst) {
                Err(SdkError::storage("SSO persistence unavailable"))
            } else {
                operation(sdk, admin).await
            };
            let _ = tx.send(result);
        });
        rx.recv()
            .map_err(|_| http_error(SdkError::storage("SSO executor unavailable")))?
            .map_err(http_error)
    }

    fn run_write<T, F, Fut>(&self, operation: F) -> Result<T, SsoHttpError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<AuthSdk>, Arc<RbacAdmin>) -> Fut + Send + 'static,
        Fut: Future<Output = SdkResult<T>> + Send + 'static,
    {
        self.ensure_healthy()?;
        let sdk = self.sdk.clone();
        let admin = self.admin.clone();
        let path = self.state_file.clone();
        let state_lock = self.state_lock.clone();
        let failed = self.failed.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        self.handle.spawn(async move {
            let _guard = state_lock.write().await;
            let result = if failed.load(Ordering::SeqCst) {
                Err(SdkError::storage("SSO persistence unavailable"))
            } else {
                // Even a refused operation can consume a challenge or replay marker.
                let result = operation(sdk.clone(), admin).await;
                // A KV commit may have failed independently of the auth snapshot.
                let result = persist(&sdk, &path).await.and(result);
                if result
                    .as_ref()
                    .is_err_and(|e| e.code_str() == "STORAGE_ERROR")
                {
                    failed.store(true, Ordering::Release);
                }
                result
            };
            let _ = tx.send(result);
        });
        rx.recv()
            .map_err(|_| http_error(SdkError::storage("SSO executor unavailable")))?
            .map_err(http_error)
    }

    // Refresh the caller inside the operation so a revocation cannot race with a stale snapshot.
    fn run_for<T, F, Fut>(
        &self,
        caller: &SsoCaller,
        mutate: bool,
        operation: F,
    ) -> Result<T, SsoHttpError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<AuthSdk>, Arc<RbacAdmin>, Principal) -> Fut + Send + 'static,
        Fut: Future<Output = SdkResult<T>> + Send + 'static,
    {
        let sub = caller.sub.clone();
        let session_id = caller.session_id.clone();
        let task = move |sdk: Arc<AuthSdk>, admin: Arc<RbacAdmin>| async move {
            let valid = sdk
                .store()
                .read(|s| {
                    s.sessions.values().any(|session| {
                        session.session_id == session_id
                            && session.sub == sub
                            && !session.revoked
                            && session.expires_at > sdk.now()
                    })
                })
                .await;
            if !valid {
                return Err(SdkError::unauthorized(
                    "invalid, expired, or revoked session",
                ));
            }
            let rec = sdk
                .get_record(&sub)
                .await
                .ok_or_else(|| SdkError::unauthorized("identity missing"))?;
            if rec.disabled {
                return Err(SdkError::forbidden("auth record disabled"));
            }
            let principal = admin.principal_for(&rec);
            operation(sdk, admin, principal).await
        };
        if mutate {
            self.run_write(task)
        } else {
            self.run_read(task)
        }
    }
}

async fn persist(sdk: &AuthSdk, path: &Path) -> SdkResult<()> {
    let raw = sdk
        .store()
        .read(serde_json::to_vec)
        .await
        .map_err(|_| SdkError::storage("SSO state encoding failed"))?;
    commit_state(path, raw).await
}

async fn commit_state(path: &Path, raw: Vec<u8>) -> SdkResult<()> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || fs_safe::write_atomic_0600(&path, &raw))
        .await
        .map_err(|_| SdkError::storage("SSO state commit worker failed"))?
        .map_err(|_| SdkError::storage("SSO state commit failed"))
}

fn registry_url(config: &ServerConfig) -> Result<&str, StoreError> {
    let raw = config
        .seallink_registry
        .as_deref()
        .map(str::trim)
        .unwrap_or(DEFAULT_SEALLINK_REGISTRY_URL);
    let url = url::Url::parse(raw).map_err(|_| StoreError::InvalidRequest)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(StoreError::InvalidRequest);
    }
    Ok(raw)
}
fn sso_config(config: &ServerConfig) -> Result<SsoConfig, StoreError> {
    let service = config.seallink_service_id.as_deref().unwrap_or("").trim();
    if service.is_empty()
        || config.superadmin_ttl < Duration::from_secs(1)
        || config.session_ttl < Duration::from_secs(1)
    {
        return Err(StoreError::InvalidRequest);
    }
    let network = config
        .seallink_network
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SEALLINK_NETWORK);
    let genesis = config
        .seallink_genesis
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(seallink_sdk::seallink_wire::hash::DEFAULT_MOCK_GENESIS);
    let mode = auth_provider(config)?;
    let mut cfg = SsoConfig::new(network, genesis, service);
    cfg.provider_name = mode.as_str().to_owned();
    cfg.token_enabled = mode == AuthProviderMode::Dual;
    cfg.bootstrap_admins = config
        .seallink_bootstrap_superadmins
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    cfg.bootstrap_admins.sort();
    cfg.bootstrap_admins.dedup();
    cfg.break_glass_ttl_secs = config.superadmin_ttl.as_secs();
    cfg.daily_ttl_secs = config.session_ttl.as_secs();
    for (preset, level) in [
        ("watcher", "read"),
        ("consumer", "write"),
        ("pool_admin", "admin"),
    ] {
        cfg.invite_presets.insert(
            preset.into(),
            seallink_sdk::InvitePreset {
                level: level.into(),
                role: "user".into(),
            },
        );
    }
    cfg.validated().map_err(|_| StoreError::InvalidRequest)
}

fn level_rank(level: &str) -> u8 {
    match level {
        "admin" => 3,
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
}

fn normalize_seallink_scope(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let scope = if trimmed == "*" || trimmed.starts_with("tag:") || trimmed.starts_with("prefix:") {
        trimmed.to_owned()
    } else {
        format!("tag:{trimmed}")
    };
    validate_scope(&scope).then_some(scope)
}

fn caller(
    network: &str,
    rec: AuthRecord,
    principal: Principal,
    session: seallink_sdk::SessionRecord,
) -> SdkResult<SsoCaller> {
    let role = match principal.global_role.as_str() {
        "superadmin" => SsoGlobalRole::Superadmin,
        "admin" => SsoGlobalRole::Admin,
        "user" => SsoGlobalRole::User,
        "guest" => SsoGlobalRole::Guest,
        _ => return Err(SdkError::forbidden("unsupported global role")),
    };
    let mut identity = seallink_identity(&rec.sub, role);
    identity.iss = format!("seallink:{network}");
    identity.iat = session.issued_at;
    identity.exp = session.expires_at;
    identity.jti = session.session_id.clone();
    // SPEC-003 §3.2: map strictly by Level (never custom preset slug), normalize bare
    // tags to `tag:<tag>`, and retain the highest level when duplicates exist.
    let mut scopes = BTreeMap::<String, String>::new();
    for s in principal.scopes {
        let rank = level_rank(s.level.as_str());
        if rank == 0 {
            continue;
        }
        let Some(norm_scope) = normalize_seallink_scope(&s.project_id) else {
            continue;
        };
        let keep = scopes
            .get(&norm_scope)
            .is_none_or(|existing| rank > level_rank(existing));
        if keep {
            scopes.insert(norm_scope, s.level);
        }
    }
    Ok(SsoCaller {
        identity,
        record: encode(&rec)?,
        card_digest: rec.card_digest,
        sub: rec.sub,
        name: rec.name,
        global_role: role,
        disabled: rec.disabled,
        scopes,
        capabilities: principal.capabilities,
        session_id: session.session_id,
        expires_at: session.expires_at,
    })
}

fn signed_challenge(value: Value) -> SdkResult<Vec<u8>> {
    match value {
        Value::Object(_) => {
            serde_json::to_vec(&value).map_err(|_| SdkError::bad_request("malformed challenge"))
        }
        Value::String(s) if s.starts_with('{') => Ok(s.into_bytes()),
        Value::String(s) => {
            use base64::engine::general_purpose::{
                STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
            };
            for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                if let Ok(raw) = engine.decode(&s)
                    && raw.first() == Some(&b'{')
                {
                    return Ok(raw);
                }
            }
            Err(SdkError::bad_request(
                "challenge string is neither JSON nor base64 JSON",
            ))
        }
        Value::Null => Err(SdkError::unauthorized("signed challenge required")),
        _ => Err(SdkError::bad_request(
            "challenge must be a JSON object or string",
        )),
    }
}

impl ExternalSsoRuntime for SealLinkSdkRuntime {
    fn service_id(&self) -> &str {
        &self.service_id
    }
    fn registry_url(&self) -> &str {
        &self.registry_url
    }
    fn network(&self) -> &str {
        &self.network
    }
    fn genesis(&self) -> &str {
        &self.genesis
    }
    fn authenticate_session(&self, raw_token: &str) -> Result<SsoCaller, SsoHttpError> {
        let token = raw_token.to_owned();
        let network = self.network.clone();
        let session = self.run_read(move |sdk, admin| async move {
            // The pinned SDK propagates a closed seal to its key during authentication.
            // Re-run that exceptional path exclusively, never upgrade a held read lock.
            let store = sdk.store();
            if seallink_sdk::model::is_session_token_shape(&token)
                && let Some(session) = store.lookup_session_by_token(&token).await
                && let Some(seal) = store
                    .key_seal(&session.auth_alg, &session.auth_pubkey)
                    .await
                && store.seal_closed(&seal.txid, seal.vout).await.is_some()
                && store
                    .key_closed(&session.auth_alg, &session.auth_pubkey)
                    .await
                    .is_none()
            {
                return Ok(None);
            }
            let (rec, session) = sdk.authenticate_bearer(&token).await?;
            let p = admin.principal_for(&rec);
            caller(&network, rec, p, session).map(Some)
        })?;
        if let Some(caller) = session {
            return Ok(caller);
        }
        let token = raw_token.to_owned();
        let network = self.network.clone();
        self.run_write(move |sdk, admin| async move {
            let (rec, session) = sdk.authenticate_bearer(&token).await?;
            let p = admin.principal_for(&rec);
            caller(&network, rec, p, session)
        })
    }
    fn create_challenge(&self, body: Value) -> Result<Value, SsoHttpError> {
        self.run_write(move |sdk, _| async move {
            let opts: ChallengeOptions = decode(body)?;
            encode(sdk.issue_challenge(&opts).await?)
        })
    }
    fn verify_challenge(&self, body: Value) -> Result<(Value, Option<String>), SsoHttpError> {
        self.run_write(move |sdk, admin| async move {
            let req = if body.get("payload").is_some() { VerifyRequest { challenge: body, auth_proof: None, invite_token: None } } else { decode(body)? };
            let raw = signed_challenge(req.challenge)?;
            let result = sdk.verify_login(&raw, req.auth_proof.as_ref(), req.invite_token.as_deref()).await?;
            let p = admin.principal_for(&result.record);
            let response = json!({"token":result.token,"token_type":"Bearer","session_id":result.session_id,
                "expires_at":result.expires_at,"session_expires_at":result.expires_at,"sub":result.record.sub,
                "name":result.record.name,"role":p.global_role,"record_role":result.record.role,
                "is_superadmin":p.global_role == "superadmin","capabilities":p.capabilities,"record":result.record});
            Ok((response, Some(result.token)))
        })
    }
    fn logout(&self, raw_token: &str) -> Result<Value, SsoHttpError> {
        let token = raw_token.to_owned();
        self.run_write(move |sdk, _| async move {
            sdk.logout(&token).await?;
            Ok(json!({"status":"logged_out"}))
        })
    }
    fn redeem_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        self.run_for(caller, true, move |sdk, _, p| async move {
            let sub = p.actor_id;
            let req: seallink_sdk::seallink_wire::schema::InviteTokenRequest = decode(body)?;
            let rec = sdk
                .get_record(&sub)
                .await
                .ok_or_else(|| SdkError::unauthorized("identity missing"))?;
            let (record, invite) = sdk
                .redeem_invite_for_record(&rec, &req.invite_token)
                .await?;
            Ok(json!({"record":record,"invite":invite}))
        })
    }
    fn status(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        self.run_for(caller, false, move |_, admin, p| async move {
            if p.global_role == "guest" {
                return Err(SdkError::forbidden("guest role pending approval"));
            }
            encode(admin.status(&p).await?)
        })
    }
    fn list_identities(
        &self,
        caller: &SsoCaller,
        role_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError> {
        let filter = role_filter.unwrap_or_default().to_owned();
        self.run_for(caller, false, move |_, admin, p| async move {
            Ok(json!({"identities":admin.list_identities(&p, &filter).await?}))
        })
    }
    fn list_guests(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        self.run_for(caller, false, move |_, admin, p| async move {
            let guests = admin.list_guests(&p).await?;
            Ok(json!({"guests":guests,"records":guests}))
        })
    }
    fn approve_identity(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        self.run_for(caller, true, move |_, admin, p| async move {
            let req: ApproveInput = decode(scope_alias(body)?)?;
            let view = admin.approve_guest(&p, req).await?;
            Ok(json!({"identity":view,"record":view}))
        })
    }
    fn revoke_identity(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        self.run_for(caller, true, move |_, admin, p| async move {
            let req: RevokeInput = decode(scope_alias(body)?)?;
            encode(admin.revoke_identity(&p, req).await?)
        })
    }
    fn list_invites(
        &self,
        caller: &SsoCaller,
        project_id_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError> {
        let filter = project_id_filter.unwrap_or_default().to_owned();
        self.run_for(caller, false, move |_, admin, p| async move {
            Ok(json!({"invites":admin.list_invites(&p, &filter).await?}))
        })
    }
    fn mint_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        self.run_for(caller, true, move |_, admin, p| async move {
            let req: MintInviteInput = decode(scope_alias(body)?)?;
            encode(admin.mint_invite(&p, req).await?)
        })
    }
    fn revoke_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        self.run_for(caller, true, move |_, admin, p| async move {
            let req: seallink_sdk::seallink_wire::schema::JtiRequest = decode(body)?;
            encode(admin.revoke_invite(&p, &req.jti).await?)
        })
    }
    fn list_roles(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        self.run_for(caller, false, move |_, admin, p| async move {
            let (roles, capabilities) = admin.list_roles(&p).await?;
            Ok(json!({"roles":roles,"capabilities":capabilities}))
        })
    }
    fn get_role(&self, caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError> {
        let slug = slug.to_owned();
        self.run_for(caller, false, move |_, admin, p| async move {
            Ok(json!({"role":admin.get_role(&p, &slug).await?}))
        })
    }
    fn save_role(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        self.run_for(caller, true, move |_, admin, p| async move {
            let preset: RolePreset = decode(body)?;
            Ok(json!({"role":admin.save_role(&p, preset).await?}))
        })
    }
    fn delete_role(&self, caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError> {
        let slug = slug.to_owned();
        self.run_for(caller, true, move |_, admin, p| async move {
            admin.delete_role(&p, &slug).await?;
            Ok(json!({"status":"deleted","slug":slug}))
        })
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn readers_wait_for_durable_state_even_when_operation_returns_error()
    -> Result<(), Box<dyn std::error::Error>> {
        for fail_commit in [false, true] {
            let root = tempfile::tempdir()?;
            let dir = root.path().canonicalize()?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            let runtime = Arc::new(SealLinkSdkRuntime::open(
                &ServerConfig {
                    seallink_service_id: Some("test-service".into()),
                    ..ServerConfig::default()
                },
                &dir,
            )?);
            let path = dir.join("seallink-auth.json");
            let (mutated, ready) = mpsc::channel();
            let (resume, paused) = tokio::sync::oneshot::channel();
            let writer = runtime.clone();
            let write = std::thread::spawn(move || {
                writer.run_write(move |sdk, _| async move {
                    sdk.store()
                        .mutate(|s| {
                            s.system_state.insert("consumed".into(), json!(true));
                            Ok(())
                        })
                        .await?;
                    let _ = mutated.send(());
                    let _ = paused.await;
                    Err::<(), _>(SdkError::bad_request("refused after consumption"))
                })
            });
            ready.recv_timeout(Duration::from_secs(3))?;
            let previous: StoreState = serde_json::from_slice(&fs::read(&path)?)?;
            assert!(!previous.system_state.contains_key("consumed"));
            if fail_commit {
                fs::remove_file(&path)?;
                fs::create_dir(&path)?;
            }
            let (sent, result) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                let _ = sent.send(runtime.run_read(|sdk, _| async move {
                    Ok(sdk
                        .store()
                        .read(|s| s.system_state.contains_key("consumed"))
                        .await)
                }));
            });
            assert!(matches!(
                result.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            resume.send(()).map_err(|_| "writer stopped")?;
            let error = write
                .join()
                .map_err(|_| "writer failed")?
                .err()
                .ok_or("operation accepted")?;
            let read = result.recv_timeout(Duration::from_secs(3))?;
            reader.join().map_err(|_| "reader failed")?;
            if fail_commit {
                assert_eq!(error.status, 503);
                assert_eq!(read.err().ok_or("uncommitted state published")?.status, 503);
            } else {
                assert_eq!(error.status, 400);
                assert!(matches!(read, Ok(true)));
                let committed: StoreState = serde_json::from_slice(&fs::read(path)?)?;
                assert_eq!(committed.system_state.get("consumed"), Some(&json!(true)));
            }
        }
        Ok(())
    }
}
