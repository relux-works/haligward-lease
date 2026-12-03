use haligward_lease_core::{CoreError, EffectiveRole, LeaseAction, RbacEvalInput, evaluate_rbac};
use serde::{Deserialize, Serialize};

use crate::grammar::{valid_request_id, valid_short_id, valid_tag_or_resource_id};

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

/// Verified caller identity carried across `authstub` and external SSO providers (SPEC-002 HL-ID-001).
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

/// Pluggable caller identity verifier abstraction (SPEC-002 HL-ID-003).
pub trait IdentityVerifier: Send + Sync {
    fn verify(&self, raw_token: &str) -> Result<Identity, CoreError>;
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
    let bytes = sub.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    let chars_ok = bytes.iter().all(|&b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
    });
    if !chars_ok {
        return false;
    }
    !sub.split('/').any(|seg| seg == "..")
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
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

pub fn validate_supervisor(sup: &str) -> bool {
    sup.is_empty() || validate_subject(sup)
}

pub fn validate_token_id(jti: &str) -> bool {
    jti.is_empty() || valid_request_id(jti)
}

impl Identity {
    pub fn validate_static(&self) -> Result<(), CoreError> {
        if !validate_issuer(&self.iss)
            || !validate_subject(&self.sub)
            || !validate_role_profile(&self.role_profile)
            || !validate_execution_id(&self.execution)
            || !validate_supervisor(&self.supervisor)
            || !validate_host(&self.host)
            || !validate_token_id(&self.jti)
            || self.iat <= 0
            || self.exp <= self.iat
        {
            return Err(CoreError::Unauthenticated);
        }
        Ok(())
    }

    pub fn validate_claims(&self, now_unix: i64) -> Result<(), CoreError> {
        self.validate_static()?;
        let min_exp = now_unix.saturating_sub(MAX_CLOCK_SKEW_SECS);
        let max_iat = now_unix.saturating_add(MAX_CLOCK_SKEW_SECS);
        if self.exp < min_exp || self.iat > max_iat {
            return Err(CoreError::Unauthenticated);
        }
        Ok(())
    }
}

pub fn validate_subject_pattern(s: &str) -> bool {
    if let Some(rp) = s.strip_prefix(SUBJECT_ROLE_PREFIX) {
        !rp.is_empty() && valid_short_id(rp)
    } else {
        validate_subject(s)
    }
}

fn valid_scope_prefix(p: &str) -> bool {
    let bytes = p.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
    })
}

pub fn validate_scope(scope: &str) -> bool {
    if scope == SCOPE_GLOBAL {
        return true;
    }
    if let Some(tag) = scope.strip_prefix(SCOPE_TAG_PREFIX) {
        return valid_tag_or_resource_id(tag);
    }
    if let Some(prefix) = scope.strip_prefix(SCOPE_PREFIX_PREFIX) {
        return valid_scope_prefix(prefix);
    }
    false
}

fn is_tag_sep(b: u8) -> bool {
    matches!(b, b'.' | b'-' | b'_')
}

/// Separator-bounded scope matching (SPEC-002 §3.2).
pub fn scope_matches(scope: &str, target_tag: &str) -> bool {
    if !validate_scope(scope) {
        return false;
    }
    if scope == SCOPE_GLOBAL {
        return target_tag.is_empty() || valid_tag_or_resource_id(target_tag);
    }
    if !valid_tag_or_resource_id(target_tag) {
        return false;
    }
    if let Some(tag) = scope.strip_prefix(SCOPE_TAG_PREFIX) {
        return target_tag == tag;
    }
    if let Some(prefix) = scope.strip_prefix(SCOPE_PREFIX_PREFIX) {
        let pbytes = prefix.as_bytes();
        if let Some(&last) = pbytes.last()
            && is_tag_sep(last)
        {
            return target_tag.starts_with(prefix);
        }
        if target_tag == prefix {
            return true;
        }
        let tbytes = target_tag.as_bytes();
        return tbytes.len() > pbytes.len()
            && target_tag.starts_with(prefix)
            && is_tag_sep(tbytes[pbytes.len()]);
    }
    false
}

pub fn subject_matches(grant_subject: &str, id: &Identity) -> bool {
    if !validate_subject_pattern(grant_subject) {
        return false;
    }
    if let Some(rp) = grant_subject.strip_prefix(SUBJECT_ROLE_PREFIX) {
        return !id.role_profile.is_empty()
            && valid_short_id(&id.role_profile)
            && rp == id.role_profile;
    }
    validate_subject(&id.sub) && grant_subject == id.sub
}

pub fn effective_role_for(id: &Identity, grants: &[Grant], target_tag: &str) -> EffectiveRole {
    if !validate_subject(&id.sub) {
        return EffectiveRole::None;
    }
    let mut best: Option<AuthRole> = None;
    for g in grants {
        if !subject_matches(&g.subject, id) || !scope_matches(&g.scope, target_tag) {
            continue;
        }
        if best.is_none_or(|b| g.role.rank() > b.rank()) {
            best = Some(g.role);
        }
    }
    best.map_or(EffectiveRole::None, AuthRole::to_core)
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
        subject_matches(&g.subject, id)
            && validate_scope(&g.scope)
            && g.role.rank() >= min_rank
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
