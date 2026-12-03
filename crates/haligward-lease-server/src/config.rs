use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use haligward_lease_wire::IdentityVerifier;

use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::sso_api::ExternalSsoRuntime;
use crate::store_api::EvictionNotice;

pub const AUTH_PROVIDER_SEALLINK: &str = "seallink";
pub const AUTH_PROVIDER_DUAL: &str = "dual";
pub const AUTH_PROVIDER_STUB: &str = "stub";

pub const DEFAULT_SEALLINK_REGISTRY_URL: &str = "http://127.0.0.1:9106";
pub const DEFAULT_SEALLINK_NETWORK: &str = "regtest";

pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SUPERADMIN_TTL: Duration = Duration::from_secs(20 * 60);
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProviderMode {
    SealLink,
    Dual,
    Stub,
}

impl AuthProviderMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SealLink => AUTH_PROVIDER_SEALLINK,
            Self::Dual => AUTH_PROVIDER_DUAL,
            Self::Stub => AUTH_PROVIDER_STUB,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "seallink" => Some(Self::SealLink),
            "dual" => Some(Self::Dual),
            "stub" => Some(Self::Stub),
            _ => None,
        }
    }
}

/// Optional injectable Sanctuary eviction notifier (for deterministic testing and production).
pub trait SanctuaryNotifier: Send + Sync {
    fn notify(&self, target: &str, notice: &EvictionNotice, prompt: &str) -> Result<(), String>;
}

/// Runtime configuration for `haligward-lease-server` (mirrors Go `lease.Config`).
#[derive(Clone)]
pub struct ServerConfig {
    pub state_dir: Option<PathBuf>,
    pub socket_path: Option<PathBuf>,
    pub clock: Option<Arc<dyn Clock>>,
    pub http_listen_addr: Option<String>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub tls_client_ca_file: Option<PathBuf>,
    pub webhook_secret: Option<Zeroizing<Vec<u8>>>,
    pub sanctuary_bin: Option<String>,
    pub sanctuary_notifier: Option<Arc<dyn SanctuaryNotifier>>,
    pub callbacks: BTreeMap<String, Vec<String>>,
    pub hook_timeout: Duration,
    pub http_client: Option<reqwest::Client>,
    pub identity_verifier: Option<Arc<dyn IdentityVerifier>>,
    pub rbac_enforce: bool,
    pub bootstrap_admins: Vec<String>,
    pub auth_provider: Option<String>,
    pub seallink_service_id: Option<String>,
    pub seallink_registry: Option<String>,
    pub seallink_network: Option<String>,
    pub seallink_genesis: Option<String>,
    pub seallink_bootstrap_superadmins: Vec<String>,
    pub seallink_state_file: Option<PathBuf>,
    pub seallink_runtime: Option<Arc<dyn ExternalSsoRuntime>>,
    pub superadmin_ttl: Duration,
    pub session_ttl: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            state_dir: None,
            socket_path: None,
            clock: None,
            http_listen_addr: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_client_ca_file: None,
            webhook_secret: None,
            sanctuary_bin: None,
            sanctuary_notifier: None,
            callbacks: BTreeMap::new(),
            hook_timeout: DEFAULT_HOOK_TIMEOUT,
            http_client: None,
            identity_verifier: None,
            rbac_enforce: false,
            bootstrap_admins: Vec::new(),
            auth_provider: None,
            seallink_service_id: None,
            seallink_registry: None,
            seallink_network: None,
            seallink_genesis: None,
            seallink_bootstrap_superadmins: Vec::new(),
            seallink_state_file: None,
            seallink_runtime: None,
            superadmin_ttl: DEFAULT_SUPERADMIN_TTL,
            session_ttl: DEFAULT_SESSION_TTL,
        }
    }
}
