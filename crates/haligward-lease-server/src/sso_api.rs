use std::collections::BTreeMap;

use haligward_lease_core::{EffectiveRole, scope::translate_seallink_level_code};
use haligward_lease_wire::{AuthRole, Grant, Identity, PrincipalKind, validate_scope};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const CAP_LEASES_READ: &str = "leases.read";
pub const CAP_LEASES_ACQUIRE: &str = "leases.acquire";
pub const CAP_LEASES_EVICT: &str = "leases.evict";
pub const CAP_RESOURCES_MANAGE: &str = "resources.manage";
pub const CAP_POOLS_CONFIGURE: &str = "pools.configure";
pub const CAP_RBAC_MANAGE: &str = "rbac.manage";
pub const CAP_USERS_MANAGE: &str = "users.manage";
pub const CAP_SSO_APPROVE: &str = "sso.approve";
pub const CAP_SSO_INVITE: &str = "sso.invite";
pub const CAP_ROLES_MANAGE: &str = "roles.manage";
pub const CAP_SUPERADMIN_MANAGE: &str = "superadmin.manage";

pub const LEASE_CAPABILITIES: &[&str] = &[
    CAP_LEASES_READ,
    CAP_LEASES_ACQUIRE,
    CAP_LEASES_EVICT,
    CAP_RESOURCES_MANAGE,
    CAP_POOLS_CONFIGURE,
    CAP_RBAC_MANAGE,
    CAP_USERS_MANAGE,
    CAP_SSO_APPROVE,
    CAP_SSO_INVITE,
    CAP_ROLES_MANAGE,
    CAP_SUPERADMIN_MANAGE,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsoGlobalRole {
    Superadmin,
    Admin,
    User,
    Guest,
}

impl SsoGlobalRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Superadmin => "superadmin",
            Self::Admin => "admin",
            Self::User => "user",
            Self::Guest => "guest",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoCaller {
    pub identity: Identity,
    pub sub: String,
    pub name: String,
    pub card_digest: String,
    pub record: Value,
    pub global_role: SsoGlobalRole,
    pub disabled: bool,
    pub scopes: BTreeMap<String, String>,
    pub capabilities: Vec<String>,
    pub session_id: String,
    /// Session expiry in Unix seconds, as returned by SealLink.
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoHttpError {
    pub status: u16,
    pub code: String,
    pub error: String,
}

impl SsoHttpError {
    pub fn new(status: u16, code: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            error: error.into(),
        }
    }
}

/// Deterministic actor identifier for SealLink subjects: `"sl:" + hex(sha256(sub))`.
pub fn seallink_actor_id(sub: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sub.as_bytes());
    format!("sl:{}", hex::encode(hasher.finalize()))
}

/// Translates SealLink project/pool scopes into haligward-lease RBAC grants.
/// Normalizes bare `<tag>` to `tag:<tag>` matching Go `translateSealLinkScopes`,
/// and maps `admin`/`pool_admin` -> `Admin`, `write`/`consumer` -> `Consumer`,
/// `read`/`watcher` -> `Watcher`.
pub fn translate_seallink_scopes(subject: &str, scopes: &BTreeMap<String, String>) -> Vec<Grant> {
    let mut out = Vec::new();
    for (raw_scope, level) in scopes {
        let trimmed = raw_scope.trim();
        if trimmed.is_empty() {
            continue;
        }
        let scope =
            if trimmed == "*" || trimmed.starts_with("tag:") || trimmed.starts_with("prefix:") {
                trimmed.to_owned()
            } else {
                format!("tag:{trimmed}")
            };
        if !validate_scope(&scope) {
            continue;
        }
        let level_code = match level.as_str() {
            "read" | "watcher" => 1,
            "write" | "consumer" => 2,
            "admin" | "pool_admin" => 3,
            _ => 0,
        };
        let role = match translate_seallink_level_code(level_code) {
            EffectiveRole::Admin => AuthRole::Admin,
            EffectiveRole::Consumer => AuthRole::Consumer,
            EffectiveRole::Watcher => AuthRole::Watcher,
            EffectiveRole::None => continue,
        };
        out.push(Grant {
            subject: subject.to_owned(),
            role,
            scope,
            granted_by: "seallink".to_owned(),
            created_at: String::new(),
        });
    }
    out
}

/// Builds a wire `Identity` for a SealLink-authenticated caller.
pub fn seallink_identity(sub: &str, global_role: SsoGlobalRole) -> Identity {
    Identity {
        iss: "seallink".to_owned(),
        sub: seallink_actor_id(sub),
        kind: PrincipalKind::Human,
        role_profile: global_role.as_str().to_owned(),
        execution: String::new(),
        supervisor: String::new(),
        host: String::new(),
        iat: 0,
        exp: 0,
        jti: String::new(),
    }
}

/// Abstract out-of-scope SealLink SSO + RBAC Admin runtime boundary (SPEC-003).
/// Concrete production impl delegates directly to pinned Git-rev `seallink-sdk`.
pub trait ExternalSsoRuntime: Send + Sync + 'static {
    fn service_id(&self) -> &str;
    fn registry_url(&self) -> &str;
    fn network(&self) -> &str;
    fn genesis(&self) -> &str {
        ""
    }
    fn authenticate_session(&self, raw_token: &str) -> Result<SsoCaller, SsoHttpError>;
    fn create_challenge(&self, body: Value) -> Result<Value, SsoHttpError>;
    fn verify_challenge(&self, body: Value) -> Result<(Value, Option<String>), SsoHttpError>;
    fn logout(&self, raw_token: &str) -> Result<Value, SsoHttpError>;
    fn redeem_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError>;
    fn status(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError>;
    fn list_identities(
        &self,
        caller: &SsoCaller,
        role_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError>;
    fn list_guests(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError>;
    fn approve_identity(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError>;
    fn revoke_identity(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError>;
    fn list_invites(
        &self,
        caller: &SsoCaller,
        project_id_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError>;
    fn mint_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError>;
    fn revoke_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError>;
    fn list_roles(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError>;
    fn get_role(&self, caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError>;
    fn save_role(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError>;
    fn delete_role(&self, caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError>;
}
