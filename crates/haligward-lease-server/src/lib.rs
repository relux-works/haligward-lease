#![forbid(unsafe_code)]

pub mod clock;
pub mod config;
pub mod eviction;
pub(crate) mod fs_safe;
pub mod http_server;
pub mod lifecycle;
pub mod notify;
pub mod policy;
pub mod protocol;
pub mod rbac;
pub mod scheduler;
pub mod schema;
pub mod seallink_adapter;
pub mod server;
pub mod sso_api;
pub mod storage;
pub mod store;
pub mod store_api;
pub mod tls;
pub mod unix_server;

pub use clock::{
    Clock, ClockError, ClockSample, OsClock, normalize_boot_session_id, read_clock_sample,
};
pub use config::{
    AUTH_PROVIDER_DUAL, AUTH_PROVIDER_SEALLINK, AUTH_PROVIDER_STUB, AuthProviderMode,
    DEFAULT_HOOK_TIMEOUT, DEFAULT_SEALLINK_NETWORK, DEFAULT_SEALLINK_REGISTRY_URL,
    DEFAULT_SESSION_TTL, DEFAULT_SUPERADMIN_TTL, SanctuaryNotifier, ServerConfig,
};
pub use eviction::{EvictionDispatcher, deliver_pending_evictions, validate_callbacks};
pub use schema::{SchemaError, ddl, verify};
pub use seallink_adapter::{SealLinkSdkRuntime, lease_role_catalog};
pub use server::{EvictionHook, Server};
pub use sso_api::{
    CAP_LEASES_ACQUIRE, CAP_LEASES_EVICT, CAP_LEASES_READ, CAP_POOLS_CONFIGURE, CAP_RBAC_MANAGE,
    CAP_RESOURCES_MANAGE, CAP_ROLES_MANAGE, CAP_SSO_APPROVE, CAP_SSO_INVITE, CAP_SUPERADMIN_MANAGE,
    CAP_USERS_MANAGE, ExternalSsoRuntime, LEASE_CAPABILITIES, SsoCaller, SsoGlobalRole,
    SsoHttpError, seallink_actor_id, seallink_identity, translate_seallink_scopes,
};
pub use store::Store;
pub use store_api::{
    AcquireInput, EvictionNotice, HookPatch, LeaseStore, PendingEvictionJob, PoolPolicyInput,
    ResolvedAuthTarget, StoreError, StoreOutcome, TerminalEvent,
};
