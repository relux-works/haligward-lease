use haligward_lease_core::{
    CoreError, EffectiveRole, LeaseAction, RbacEvalInput, evaluate_rbac, scope,
};
use serde::{Deserialize, Serialize};

use crate::grammar::{valid_request_id, valid_short_id};

pub const DEFAULT_STUB_ISSUER: &str = "haligward-lease-auth-stub";
pub const STUB_TOKEN_TYPE: &str = "lease-auth-stub+jwt";
pub const MAX_CLOCK_SKEW_SECS: i64 = 30;

pub const SCOPE_GLOBAL: &str = "*";
pub const SCOPE_TAG_PREFIX: &str = "tag:";
pub const SCOPE_PREFIX_PREFIX: &str = "prefix:";
pub const SUBJECT_ROLE_PREFIX: &str = "role:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Agent,
    Human,
    Service,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Agent => "agent",
            PrincipalKind::Human => "human",
            PrincipalKind::Service => "service",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "agent" => Some(PrincipalKind::Agent),
            "human" => Some(PrincipalKind::Human),
            "service" => Some(PrincipalKind::Service),
            _ => None,
        }
    }
}

/// Raw identity claims. Deserializing these does not establish caller identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub iss: String,
    pub sub: String,
    pub kind: PrincipalKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub execution: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub supervisor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jti: String,
}

/// Identity returned by a provider after it has authenticated the caller.
/// Only immutable access to the validated claims is exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct VerifiedIdentity(Identity);

impl VerifiedIdentity {
    /// The stub must first verify the JWS signature and issuer allowlist.
    pub fn from_verified_stub(identity: Identity, now_unix: i64) -> Result<Self, CoreError> {
        identity.validate_claims(now_unix)?;
        Ok(Self(identity))
    }

    /// SealLink checks session expiry externally. Its projection has no JWS timestamps.
    pub fn from_verified_sso(identity: Identity) -> Result<Self, CoreError> {
        identity.validate_fields()?;
        Ok(Self(identity))
    }

    pub fn as_identity(&self) -> &Identity {
        &self.0
    }

    pub fn into_identity(self) -> Identity {
        self.0
    }
}

impl std::ops::Deref for VerifiedIdentity {
    type Target = Identity;

    fn deref(&self) -> &Identity {
        self.as_identity()
    }
}

/// Pluggable caller identity verifier abstraction (SPEC-002 HL-ID-003).
pub trait IdentityVerifier: Send + Sync {
    fn verify(&self, raw_token: &str) -> Result<VerifiedIdentity, CoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthRole {
    Admin,
    Consumer,
    Watcher,
}

impl AuthRole {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthRole::Admin => "admin",
            AuthRole::Consumer => "consumer",
            AuthRole::Watcher => "watcher",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(AuthRole::Admin),
            "consumer" => Some(AuthRole::Consumer),
            "watcher" => Some(AuthRole::Watcher),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            AuthRole::Admin => 3,
            AuthRole::Consumer => 2,
            AuthRole::Watcher => 1,
        }
    }

    pub fn to_core(self) -> EffectiveRole {
        match self {
            AuthRole::Admin => EffectiveRole::Admin,
            AuthRole::Consumer => EffectiveRole::Consumer,
            AuthRole::Watcher => EffectiveRole::Watcher,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub subject: String,
    pub role: AuthRole,
    pub scope: String,
    pub granted_by: String,
    pub created_at: String,
}

/// Validates principal subject: 1..=128 bytes `^[a-z0-9][a-z0-9._:/-]{0,127}$` with zero `..` segments.
pub fn validate_subject(sub: &str) -> bool {
    scope::valid_subject_bytes(sub.as_bytes())
}

pub fn validate_role_profile(rp: &str) -> bool {
    rp.is_empty() || valid_short_id(rp)
}

pub fn validate_execution_id(exec: &str) -> bool {
    exec.is_empty() || valid_short_id(exec)
}

pub fn validate_host(host: &str) -> bool {
    host.is_empty() || valid_short_id(host)
}

pub fn validate_issuer(iss: &str) -> bool {
    let bytes = iss.as_bytes();
    !bytes.is_empty() && bytes.len() <= 128 && bytes.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

pub fn validate_supervisor(sup: &str) -> bool {
    sup.is_empty() || validate_subject(sup)
}

pub fn validate_token_id(jti: &str) -> bool {
    jti.is_empty() || valid_request_id(jti)
}

impl Identity {
    fn validate_fields(&self) -> Result<(), CoreError> {
        if !validate_issuer(&self.iss)
            || !validate_subject(&self.sub)
            || !validate_role_profile(&self.role_profile)
            || !validate_execution_id(&self.execution)
            || !validate_supervisor(&self.supervisor)
            || !validate_host(&self.host)
            || !validate_token_id(&self.jti)
        {
            return Err(CoreError::Unauthenticated);
        }
        Ok(())
    }

    pub fn validate_static(&self) -> Result<(), CoreError> {
        self.validate_fields()?;
        if self.iat <= 0 || self.exp <= self.iat {
            return Err(CoreError::Unauthenticated);
        }
        Ok(())
    }

    pub fn validate_claims(&self, now_unix: i64) -> Result<(), CoreError> {
        self.validate_fields()?;
        validate_claim_times(self.iat, self.exp, now_unix)
    }
}

pub fn validate_claim_times(iat: i64, exp: i64, now_unix: i64) -> Result<(), CoreError> {
    scope::check_claim_times(iat, exp, now_unix, MAX_CLOCK_SKEW_SECS)
}

pub fn validate_subject_pattern(s: &str) -> bool {
    scope::validate_subject_pattern_bytes(s.as_bytes())
}

pub fn validate_scope(scope: &str) -> bool {
    scope::validate_scope_bytes(scope.as_bytes())
}

pub fn scope_matches(scope: &str, target_tag: &str) -> bool {
    scope::scope_matches_bytes(scope.as_bytes(), target_tag.as_bytes())
}

pub fn subject_matches(grant_subject: &str, id: &Identity) -> bool {
    scope::subject_matches_bytes(
        grant_subject.as_bytes(),
        id.sub.as_bytes(),
        id.role_profile.as_bytes(),
    )
}

pub fn effective_role_for(id: &Identity, grants: &[Grant], target_tag: &str) -> EffectiveRole {
    let mut best = EffectiveRole::None;
    for grant in grants {
        let matched =
            subject_matches(&grant.subject, id) && scope_matches(&grant.scope, target_tag);
        best = scope::effective_role_step(best, matched, grant.role.to_core());
    }
    best
}

pub fn required_role_for_action(action: LeaseAction) -> AuthRole {
    match action {
        LeaseAction::ResourceAdd
        | LeaseAction::ResourceDisable
        | LeaseAction::ResourceEnable
        | LeaseAction::ResourceRecover
        | LeaseAction::PoolConfigure
        | LeaseAction::LeaseEvict
        | LeaseAction::RbacGrant
        | LeaseAction::RbacRevoke
        | LeaseAction::RbacList => AuthRole::Admin,
        LeaseAction::LeaseAcquire
        | LeaseAction::LeaseWait
        | LeaseAction::LeaseRenew
        | LeaseAction::LeaseCancel
        | LeaseAction::LeaseRelease => AuthRole::Consumer,
        LeaseAction::LeaseStatus
        | LeaseAction::ServiceStatus
        | LeaseAction::QueueStatus
        | LeaseAction::AuditList
        | LeaseAction::EvictionList => AuthRole::Watcher,
    }
}

pub fn has_any_grant_at_least(id: &Identity, grants: &[Grant], min_role: AuthRole) -> bool {
    let min_rank = min_role.rank();
    grants.iter().any(|g| {
        subject_matches(&g.subject, id) && validate_scope(&g.scope) && g.role.rank() >= min_rank
    })
}

/// Target context for an RBAC authorization check.
#[derive(Debug, Clone, Copy)]
pub struct AuthTarget<'a> {
    pub action: LeaseAction,
    pub target_tag: &'a str,
    pub target_found: bool,
    pub owner_sub: &'a str,
}

/// Evaluates authorization by computing global/scoped roles and delegating strictly
/// to the Lean-verified `haligward_lease_core::evaluate_rbac` kernel!
pub fn authorize_identity(
    id: &Identity,
    grants: &[Grant],
    is_guest_or_disabled: bool,
    requester_matches_sub: bool,
    target: AuthTarget<'_>,
) -> bool {
    if !validate_subject(&id.sub) {
        return false;
    }
    let global_role = effective_role_for(id, grants, "");
    let has_target_tag = !target.target_tag.is_empty();
    let scoped_role = if has_target_tag {
        effective_role_for(id, grants, target.target_tag)
    } else {
        EffectiveRole::None
    };
    let has_any_grant_for_action =
        has_any_grant_at_least(id, grants, required_role_for_action(target.action));
    let is_owner = !target.owner_sub.is_empty() && id.sub == target.owner_sub;
    evaluate_rbac(RbacEvalInput {
        is_guest_or_disabled,
        requester_matches_sub,
        global_role,
        scoped_role,
        has_any_grant_for_action,
        target_found: target.target_found,
        has_target_tag,
        is_owner,
        action: target.action,
    })
    .is_ok()
}
