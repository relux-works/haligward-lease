#![cfg(not(miri))]
#![forbid(unsafe_code)]
//! CONF-003 (`C3-01..C3-06`) end-to-end against a real `Server::start_daemon`
//! with a mock `ExternalSsoRuntime` and the `haligward-lease-cli` entry points.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use haligward_lease_cli::service_lifecycle::{validate_installed_binary, validate_loopback_listen};
use haligward_lease_cli::service_ops::{self, BootoutOutcome, ServicePlatform};
use haligward_lease_cli::sso_auth_cmd::{self, LoginExecutor};
use haligward_lease_cli::{Cancellation, UnavailableHooks, run_with_hooks, sso_admin_cmd};
use haligward_lease_conformance::*;
use haligward_lease_server::{
    DEFAULT_SESSION_TTL, DEFAULT_SUPERADMIN_TTL, ExternalSsoRuntime, LEASE_CAPABILITIES,
    ServerConfig, SsoCaller, SsoGlobalRole, SsoHttpError, seallink_actor_id, seallink_identity,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SERVICE_ID: &str = "haligward-lease.test";
const REGISTRY_CANARY: &str = "http://registry-canary.invalid:7777";
const OWNER: &str = "id/owner";

fn session_token(label: &str) -> String {
    format!("slsso_{}", hex::encode(Sha256::digest(label.as_bytes())))
}

#[derive(Clone)]
struct Session {
    sub: String,
    name: String,
    role: SsoGlobalRole,
    disabled: bool,
    expired: bool,
    scopes: BTreeMap<String, String>,
    expires_at: i64,
}

#[derive(Default)]
struct State {
    sessions: BTreeMap<String, Session>,
    revoked: BTreeSet<String>,
    registry: BTreeSet<String>,
    approved: BTreeSet<String>,
    invites: BTreeMap<String, (String, &'static str)>,
    roles: BTreeSet<String>,
    next: u32,
}

/// Deterministic stand-in for the external SealLink runtime boundary.
#[derive(Default)]
struct MockSso(Mutex<State>);

fn err(status: u16, code: &str) -> SsoHttpError {
    SsoHttpError::new(status, code, code.to_ascii_lowercase())
}

impl MockSso {
    fn state(&self) -> Result<MutexGuard<'_, State>, SsoHttpError> {
        self.0.lock().map_err(|_| err(503, "SSO_UNAVAILABLE"))
    }
    fn with_sessions() -> TestResult<Arc<Self>> {
        let mock = Arc::new(Self::default());
        {
            let mut s = mock.0.lock().map_err(|_| "poisoned")?;
            for name in [OWNER, "id/owner.admin", "id/newbie", "id/guest"] {
                s.registry.insert(name.to_owned());
            }
            for slug in [
                "superadmin",
                "admin",
                "pool-admin",
                "consumer",
                "watcher",
                "guest",
                "auditor",
            ] {
                s.roles.insert(slug.to_owned());
            }
            let scopes = |pairs: &[(&str, &str)]| {
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<BTreeMap<_, _>>()
            };
            let now = now_unix();
            let ttl = |d: Duration| now + i64::try_from(d.as_secs()).unwrap_or(0);
            for (label, sub, name, role, disabled, expired, sc) in [
                (
                    "super",
                    "sub-owner",
                    OWNER,
                    SsoGlobalRole::Superadmin,
                    false,
                    false,
                    scopes(&[]),
                ),
                (
                    "admin",
                    "sub-admin",
                    "id/owner.admin",
                    SsoGlobalRole::Admin,
                    false,
                    false,
                    scopes(&[]),
                ),
                (
                    "writer",
                    "sub-writer",
                    "id/writer",
                    SsoGlobalRole::User,
                    false,
                    false,
                    scopes(&[("tag:sc.pool", "write")]),
                ),
                (
                    "dbuser",
                    "sub-dbuser",
                    "id/dbuser",
                    SsoGlobalRole::User,
                    false,
                    false,
                    scopes(&[]),
                ),
                (
                    "reader",
                    "sub-reader",
                    "id/reader",
                    SsoGlobalRole::User,
                    false,
                    false,
                    scopes(&[("sc.pool", "read")]),
                ),
                (
                    "pooladm",
                    "sub-pooladm",
                    "id/pooladm",
                    SsoGlobalRole::User,
                    false,
                    false,
                    scopes(&[("prefix:sc", "admin")]),
                ),
                (
                    "guest",
                    "sub-guest",
                    "id/guest",
                    SsoGlobalRole::Guest,
                    false,
                    false,
                    scopes(&[]),
                ),
                (
                    "disabled",
                    "sub-disabled",
                    "id/disabled",
                    SsoGlobalRole::Admin,
                    true,
                    false,
                    scopes(&[]),
                ),
                (
                    "expired",
                    "sub-owner",
                    OWNER,
                    SsoGlobalRole::Superadmin,
                    false,
                    true,
                    scopes(&[]),
                ),
                (
                    "logout-a",
                    "sub-admin",
                    "id/owner.admin",
                    SsoGlobalRole::Admin,
                    false,
                    false,
                    scopes(&[]),
                ),
                (
                    "logout-b",
                    "sub-admin",
                    "id/owner.admin",
                    SsoGlobalRole::Admin,
                    false,
                    false,
                    scopes(&[]),
                ),
            ] {
                let expires_at = if role == SsoGlobalRole::Superadmin {
                    ttl(DEFAULT_SUPERADMIN_TTL)
                } else {
                    ttl(DEFAULT_SESSION_TTL)
                };
                s.sessions.insert(
                    session_token(label),
                    Session {
                        sub: sub.to_owned(),
                        name: name.to_owned(),
                        role,
                        disabled,
                        expired,
                        scopes: sc,
                        expires_at,
                    },
                );
            }
        }
        Ok(mock)
    }
    fn require_admin(caller: &SsoCaller) -> Result<(), SsoHttpError> {
        match caller.global_role {
            SsoGlobalRole::Superadmin | SsoGlobalRole::Admin => Ok(()),
            _ => Err(err(403, "FORBIDDEN")),
        }
    }
    fn require_superadmin(caller: &SsoCaller) -> Result<(), SsoHttpError> {
        if caller.global_role == SsoGlobalRole::Superadmin {
            Ok(())
        } else {
            Err(err(403, "SUPERADMIN_REQUIRED"))
        }
    }
}

fn capabilities(role: SsoGlobalRole) -> Vec<String> {
    let all = LEASE_CAPABILITIES.iter().map(|s| (*s).to_owned());
    match role {
        SsoGlobalRole::Superadmin => all.collect(),
        SsoGlobalRole::Admin => all
            .filter(|c| c != "roles.manage" && c != "superadmin.manage")
            .collect(),
        SsoGlobalRole::User => vec!["leases.read".to_owned(), "leases.acquire".to_owned()],
        SsoGlobalRole::Guest => Vec::new(),
    }
}

impl ExternalSsoRuntime for MockSso {
    fn service_id(&self) -> &str {
        SERVICE_ID
    }
    fn registry_url(&self) -> &str {
        REGISTRY_CANARY
    }
    fn network(&self) -> &str {
        "regtest"
    }
    fn authenticate_session(&self, raw_token: &str) -> Result<SsoCaller, SsoHttpError> {
        let state = self.state()?;
        if state.revoked.contains(raw_token) {
            return Err(err(401, "UNAUTHENTICATED"));
        }
        let session = state
            .sessions
            .get(raw_token)
            .ok_or_else(|| err(401, "UNAUTHENTICATED"))?;
        if session.expired {
            return Err(err(401, "UNAUTHENTICATED"));
        }
        Ok(SsoCaller {
            identity: seallink_identity(&session.sub, session.role),
            sub: session.sub.clone(),
            name: session.name.clone(),
            card_digest: format!("digest-{}", session.sub),
            record: json!({"sub": session.sub, "name": session.name, "role": session.role.as_str()}),
            global_role: session.role,
            disabled: session.disabled,
            scopes: session.scopes.clone(),
            capabilities: capabilities(session.role),
            session_id: format!("sess-{}", raw_token.get(6..14).unwrap_or("")),
            expires_at: session.expires_at,
        })
    }
    fn create_challenge(&self, _body: Value) -> Result<Value, SsoHttpError> {
        Ok(json!({"challenge":"fixture-challenge","service_id":SERVICE_ID}))
    }
    fn verify_challenge(&self, body: Value) -> Result<(Value, Option<String>), SsoHttpError> {
        let name = body
            .pointer("/auth_proof/name")
            .and_then(Value::as_str)
            .ok_or_else(|| err(400, "INVALID_REQUEST"))?;
        let mut state = self.state()?;
        if !state.registry.contains(name) {
            return Err(err(404, "NOT_FOUND"));
        }
        state.next += 1;
        let token = session_token(&format!("login-{}", state.next));
        let role = if name == OWNER {
            SsoGlobalRole::Superadmin
        } else {
            SsoGlobalRole::Admin
        };
        let ttl = if role == SsoGlobalRole::Superadmin {
            DEFAULT_SUPERADMIN_TTL
        } else {
            DEFAULT_SESSION_TTL
        };
        let expires_at = now_unix() + i64::try_from(ttl.as_secs()).unwrap_or(0);
        state.sessions.insert(
            token.clone(),
            Session {
                sub: format!("sub-{name}"),
                name: name.to_owned(),
                role,
                disabled: false,
                expired: false,
                scopes: BTreeMap::new(),
                expires_at,
            },
        );
        Ok((
            json!({"token":token,"token_type":"Bearer","role":role.as_str(),"expires_at":expires_at}),
            Some(token),
        ))
    }
    fn logout(&self, raw_token: &str) -> Result<Value, SsoHttpError> {
        self.state()?.revoked.insert(raw_token.to_owned());
        Ok(json!({"status":"logged_out","revoked":true}))
    }
    fn redeem_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        let token = body["invite_token"].as_str().unwrap_or("").to_owned();
        let mut state = self.state()?;
        let invite = state
            .invites
            .get_mut(&token)
            .ok_or_else(|| err(404, "NOT_FOUND"))?;
        match invite.1 {
            "revoked" => Err(err(409, "CONFLICT")),
            "redeemed" => Err(err(409, "CONFLICT")),
            _ => {
                invite.1 = "redeemed";
                Ok(json!({"record":{"name":caller.name,"role":"user"}}))
            }
        }
    }
    fn status(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        Ok(json!({"provider":"seallink","caller_role":caller.global_role.as_str()}))
    }
    fn list_identities(
        &self,
        caller: &SsoCaller,
        role_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        let identities: Vec<_> = self
            .state()?
            .approved
            .iter()
            .filter(|_| role_filter.is_none_or(|r| !r.is_empty()))
            .cloned()
            .collect();
        Ok(json!({"identities": identities}))
    }
    fn list_guests(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        Ok(json!({"identities":[]}))
    }
    fn approve_identity(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        let name = body["name"].as_str().unwrap_or("");
        let role = body["role"].as_str().unwrap_or("user");
        if role == "superadmin" && caller.global_role != SsoGlobalRole::Superadmin {
            return Err(err(403, "PRIVILEGE_ESCALATION_DENIED"));
        }
        let mut state = self.state()?;
        if !state.registry.contains(name) {
            return Err(err(404, "NOT_FOUND"));
        }
        state.approved.insert(name.to_owned());
        Ok(json!({"identity":{"name":name,"role":role}}))
    }
    fn revoke_identity(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        if body["name"] == OWNER {
            Self::require_superadmin(caller)?;
        }
        Ok(json!({"revoked":true}))
    }
    fn list_invites(
        &self,
        caller: &SsoCaller,
        project_id_filter: Option<&str>,
    ) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        Ok(
            json!({"invites":self.state()?.invites.values().filter(|_| project_id_filter.is_none_or(|p| !p.is_empty())).map(|(jti, s)| json!({"jti":jti,"state":s})).collect::<Vec<_>>()}),
        )
    }
    fn mint_invite(&self, caller: &SsoCaller, _body: Value) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        let mut state = self.state()?;
        state.next += 1;
        let jti = format!("jti-{}", state.next);
        let token = format!("invite-{}", state.next);
        state.invites.insert(token.clone(), (jti.clone(), "minted"));
        Ok(json!({"jti":jti,"invite_token":token}))
    }
    fn revoke_invite(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        let jti = body["jti"].as_str().unwrap_or("");
        let mut state = self.state()?;
        let invite = state
            .invites
            .values_mut()
            .find(|(id, _)| id == jti)
            .ok_or_else(|| err(404, "NOT_FOUND"))?;
        invite.1 = "revoked";
        Ok(json!({"revoked":true}))
    }
    fn list_roles(&self, caller: &SsoCaller) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        Ok(json!({"roles":self.state()?.roles.iter().collect::<Vec<_>>()}))
    }
    fn get_role(&self, caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError> {
        Self::require_admin(caller)?;
        if self.state()?.roles.contains(slug) {
            Ok(json!({"slug":slug}))
        } else {
            Err(err(404, "NOT_FOUND"))
        }
    }
    fn save_role(&self, caller: &SsoCaller, body: Value) -> Result<Value, SsoHttpError> {
        Self::require_superadmin(caller)?;
        let slug = body["slug"].as_str().unwrap_or("").to_owned();
        self.state()?.roles.insert(slug.clone());
        Ok(json!({"slug":slug}))
    }
    fn delete_role(&self, caller: &SsoCaller, slug: &str) -> Result<Value, SsoHttpError> {
        Self::require_superadmin(caller)?;
        self.state()?.roles.remove(slug);
        Ok(json!({"deleted":slug}))
    }
}

fn sso_config(root: &Root, mode: &str, mock: &Arc<MockSso>) -> TestResult<ServerConfig> {
    Ok(ServerConfig {
        auth_provider: Some(mode.to_owned()),
        identity_verifier: Some(hmac_verifier()?),
        bootstrap_admins: vec!["stub-admin".to_owned()],
        seallink_service_id: Some(SERVICE_ID.to_owned()),
        seallink_registry: Some(REGISTRY_CANARY.to_owned()),
        seallink_network: Some("regtest".to_owned()),
        seallink_bootstrap_superadmins: vec![OWNER.to_owned()],
        seallink_state_file: Some(root.join("sso-state.json")),
        seallink_runtime: Some(mock.clone()),
        ..base_config(root)
    })
}

fn status_frame() -> Value {
    frame("service.status", "", json!({}))
}

fn expect(reply: &Reply, status: u16, context: &str) -> TestResult {
    ensure_eq(
        reply.status,
        status,
        format!("{context}: {}", String::from_utf8_lossy(&reply.raw)),
    )
}

fn expect_code(reply: &Reply, status: u16, code: &str, context: &str) -> TestResult {
    expect(reply, status, context)?;
    ensure_eq(&reply.body["code"], &json!(code), context)
}

fn add(d: &Daemon, token: &str, tag: &str, id: &str) -> TestResult<Reply> {
    d.rpc(
        token,
        &frame(
            "resource.add",
            "",
            json!({"tag":tag,"resource_id":id,"mode":"manual"}),
        ),
    )
}

// C3-01: provider isolation (seallink/dual/stub), 67-byte actor binding on requests,
// leases and audit rows, and fail-closed SSO startup configuration.
#[test]
fn c3_01_provider_isolation_actor_binding_and_startup_refusals() -> TestResult {
    let stub = hs256("stub-admin")?;
    let admin = session_token("admin");
    for mode in ["seallink", "dual", "stub"] {
        let root = Root::new()?;
        let mock = MockSso::with_sessions()?;
        let d = Daemon::start(sso_config(&root, mode, &mock)?)?;
        let sso_status = d.rpc(&admin, &status_frame())?;
        expect(&sso_status, if mode == "stub" { 401 } else { 200 }, mode)?;
        let stub_status = d.rpc(&stub, &status_frame())?;
        expect(
            &stub_status,
            if mode == "seallink" { 401 } else { 200 },
            mode,
        )?;
        let rest = d.get("/v1/status", Some(&admin))?;
        expect(&rest, if mode == "stub" { 401 } else { 200 }, mode)?;
        if mode == "stub" {
            let methods = d.get("/v1/auth/methods", None)?;
            ensure_eq(
                &methods.body["seallink_enabled"],
                &json!(false),
                "stub disables SSO",
            )?;
            expect(&d.get("/auth/me", Some(&admin))?, 503, "stub SSO routes")?;
        }
        if mode == "seallink" {
            let actor = seallink_actor_id("sub-admin");
            ensure_eq(actor.len(), 67, "actor id length")?;
            ensure(actor.starts_with("sl:"), "actor prefix")?;
            expect(&add(&d, &admin, "sc.pool", "sc-1")?, 200, "admin add")?;
            let writer = session_token("writer");
            let granted = d.rpc(
                &writer,
                &frame(
                    "lease.acquire",
                    "sl-1",
                    acquire_data("sc.pool", 60 * SECOND, None),
                ),
            )?;
            expect(&granted, 200, "scoped user acquire")?;
            let writer_actor = seallink_actor_id("sub-writer");
            ensure_eq(
                &granted.body["data"]["lease"]["holder_id"],
                &json!(writer_actor),
                "lease holder",
            )?;
            ensure_eq(
                &granted.body["data"]["request"]["requester_id"],
                &json!(writer_actor),
                "requester",
            )?;
            let audit = d.rpc(&admin, &frame("audit.list", "", json!({"limit":20})))?;
            let entries = array(&audit.body, "/data/entries")?;
            ensure(
                entries
                    .iter()
                    .any(|e| e["operation"] == "resource.add" && e["requester_id"] == actor),
                "audit bound to admin actor",
            )?;
            ensure(
                !contains_bytes(&audit.raw, b"sub-admin"),
                "raw SealLink subject not exposed",
            )?;
        }
        d.close()?;
    }
    let mock = MockSso::with_sessions()?;
    for (name, mutate) in [
        ("missing service id", 0),
        ("non-http registry", 1),
        ("credentialed registry", 2),
        ("short superadmin ttl", 3),
        ("short session ttl", 4),
        ("invalid bootstrap name", 5),
    ] {
        let root = Root::new()?;
        let mut config = sso_config(&root, "seallink", &mock)?;
        match mutate {
            0 => config.seallink_service_id = None,
            1 => config.seallink_registry = Some("ftp://registry.invalid".to_owned()),
            2 => config.seallink_registry = Some("http://user:pw@registry.invalid".to_owned()),
            3 => config.superadmin_ttl = Duration::from_millis(500),
            4 => config.session_ttl = Duration::from_millis(500),
            _ => config.seallink_bootstrap_superadmins = vec!["Bad Name".to_owned()],
        }
        ensure_eq(
            Daemon::try_start(config)?.err(),
            Some("invalid_request".to_owned()),
            name,
        )?;
        ensure(!root.db().exists(), format!("{name}: no state created"))?;
    }
    // Real auto-wired SealLinkSdkRuntime (seallink_runtime = None) fails closed on
    // missing service ID and on non-private / unreadable seallink-auth.json.
    for (label, provider, bad_state, want_code) in [
        (
            "auto seallink missing service id",
            "seallink",
            false,
            "invalid_request",
        ),
        (
            "auto dual missing service id",
            "dual",
            false,
            "invalid_request",
        ),
        (
            "auto seallink bad mode state file",
            "seallink",
            true,
            "unsafe_state_path",
        ),
    ] {
        let root = Root::new()?;
        let mut config = sso_config(&root, provider, &mock)?;
        config.seallink_runtime = None;
        if bad_state {
            use std::os::unix::fs::PermissionsExt;
            config.seallink_state_file = None;
            std::fs::create_dir_all(root.state())?;
            std::fs::set_permissions(root.state(), std::fs::Permissions::from_mode(0o700))?;
            write_private(&root.state().join("seallink-auth.json"), b"{}", 0o644)?;
        } else {
            config.seallink_service_id = None;
        }
        ensure_eq(
            Daemon::try_start(config)?.err(),
            Some(want_code.to_owned()),
            label,
        )?;
        ensure(!root.db().exists(), format!("{label}: no state created"))?;
    }
    Ok(())
}

// C3-02: challenge/verify login, /auth/me reporting (20m superadmin vs 8h daily),
// expired sessions fail closed, and both logout routes durably revoke the bearer.
#[test]
fn c3_02_sessions_me_expiry_and_logout() -> TestResult {
    let root = Root::new()?;
    let mock = MockSso::with_sessions()?;
    let d = Daemon::start(sso_config(&root, "seallink", &mock)?)?;
    expect(
        &d.post("/v1/auth/challenge", None, &json!({}))?,
        200,
        "challenge",
    )?;
    let verify = d.post(
        "/v1/auth/verify",
        None,
        &json!({"challenge":"fixture-challenge","auth_proof":{"name":OWNER},"set_cookie":true}),
    )?;
    expect(&verify, 200, "verify")?;
    let cookie = verify.header("set-cookie");
    ensure(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
        format!("session cookie flags: {cookie}"),
    )?;
    let minted = text(&verify.body, "/token")?;
    ensure(
        minted.starts_with("slsso_") && minted.len() == 70,
        "opaque session token",
    )?;
    let now = now_unix();
    for (token, role, is_super, ttl) in [
        (minted.as_str(), "superadmin", true, DEFAULT_SUPERADMIN_TTL),
        (&session_token("admin"), "admin", false, DEFAULT_SESSION_TTL),
    ] {
        let me = d.get("/auth/me", Some(token))?;
        expect(&me, 200, role)?;
        ensure_eq(&me.body["role"], &json!(role), "role")?;
        ensure_eq(&me.body["is_superadmin"], &json!(is_super), "is_superadmin")?;
        ensure_eq(text(&me.body, "/actor_id")?.len(), 67, "actor id")?;
        let expires = int(&me.body, "/session_expires_at")?;
        ensure_eq(int(&me.body, "/expires_at")?, expires, "session expiry")?;
        ensure_eq(&me.body["scopes"], &json!([]), "empty scopes")?;
        let ttl = i64::try_from(ttl.as_secs())?;
        ensure(
            (expires - now - ttl).abs() <= 5,
            format!("{role} session ttl"),
        )?;
        let caps = array(&me.body, "/capabilities")?;
        ensure_eq(
            caps.iter().any(|c| c == "superadmin.manage"),
            is_super,
            "superadmin capability",
        )?;
    }
    let writer = d.get("/v1/auth/me", Some(&session_token("writer")))?;
    expect(&writer, 200, "writer /v1/auth/me")?;
    ensure_eq(
        &writer.body["scopes"],
        &json!([{"project_id":"tag:sc.pool","level":"write"}]),
        "project scopes",
    )?;
    ensure_eq(LEASE_CAPABILITIES.len(), 11, "closed capability catalog")?;
    let expired = session_token("expired");
    let expired_me = d.get("/auth/me", Some(&expired))?;
    expect(&expired_me, 401, "expired /auth/me")?;
    ensure_eq(
        expired_me.header("www-authenticate"),
        "Bearer realm=\"seallink-sso\"",
        "sso challenge header",
    )?;
    let rpc = d.rpc(&expired, &status_frame())?;
    expect(&rpc, 401, "expired rpc")?;
    ensure_eq(
        rpc.header("www-authenticate"),
        "Bearer realm=\"haligward-lease\"",
        "challenge header",
    )?;
    for (label, method, path) in [
        ("logout-a", "POST", "/auth/logout"),
        ("logout-b", "DELETE", "/v1/auth/session"),
    ] {
        let token = session_token(label);
        expect(&d.rpc(&token, &status_frame())?, 200, "before logout")?;
        expect(&d.http(method, path, Some(&token), None)?, 200, path)?;
        expect(&d.rpc(&token, &status_frame())?, 401, "after logout")?;
        expect(&d.get("/auth/me", Some(&token))?, 401, "me after logout")?;
    }
    d.close()
}

// C3-03: guests and disabled records are 403 everywhere except /auth/me, logout and
// invite redemption; daily admins cannot mutate roles or revoke a superadmin;
// privilege widening is denied; user scopes map admin/write/read to RBAC roles.
#[test]
fn c3_03_guest_disabled_escalation_and_scope_mapping() -> TestResult {
    let root = Root::new()?;
    let mock = MockSso::with_sessions()?;
    let d = Daemon::start(sso_config(&root, "seallink", &mock)?)?;
    let (super_tok, admin, guest, disabled) = (
        session_token("super"),
        session_token("admin"),
        session_token("guest"),
        session_token("disabled"),
    );
    for (method, path) in [
        ("GET", "/v1/status"),
        ("GET", "/v1/sso/status"),
        ("GET", "/v1/roles"),
    ] {
        expect(&d.http(method, path, Some(&guest), None)?, 403, path)?;
        expect(&d.http(method, path, Some(&disabled), None)?, 403, path)?;
    }
    expect(&d.rpc(&guest, &status_frame())?, 403, "guest rpc")?;
    expect(&d.rpc(&disabled, &status_frame())?, 403, "disabled rpc")?;
    expect(&d.get("/auth/me", Some(&guest))?, 200, "guest /auth/me")?;
    expect(
        &d.get("/auth/me", Some(&disabled))?,
        403,
        "disabled /auth/me",
    )?;
    let invite = d.post(
        "/v1/sso/invites",
        Some(&admin),
        &json!({"scope":"tag:sc.pool","level":"write","target_name":"id/guest"}),
    )?;
    expect(&invite, 200, "mint invite")?;
    let redeem = json!({"invite_token":text(&invite.body, "/invite_token")?});
    expect(
        &d.post("/v1/auth/invites/redeem", Some(&guest), &redeem)?,
        200,
        "guest redeem",
    )?;
    let role = json!({"slug":"custom","capabilities":["leases.read"]});
    expect_code(
        &d.post("/v1/roles", Some(&admin), &role)?,
        403,
        "SUPERADMIN_REQUIRED",
        "admin role save",
    )?;
    expect_code(
        &d.http("DELETE", "/v1/roles/auditor", Some(&admin), None)?,
        403,
        "SUPERADMIN_REQUIRED",
        "admin role delete",
    )?;
    expect(
        &d.post("/v1/roles", Some(&super_tok), &role)?,
        200,
        "superadmin role save",
    )?;
    expect_code(
        &d.post("/v1/sso/revoke", Some(&admin), &json!({"name":OWNER}))?,
        403,
        "SUPERADMIN_REQUIRED",
        "admin revokes superadmin",
    )?;
    expect_code(
        &d.post(
            "/v1/sso/approve",
            Some(&admin),
            &json!({"name":"id/newbie","role":"superadmin"}),
        )?,
        403,
        "PRIVILEGE_ESCALATION_DENIED",
        "privilege widening",
    )?;
    expect(
        &d.http("POST", "/auth/logout", Some(&guest), None)?,
        200,
        "guest logout",
    )?;
    // Scope mapping: write->consumer, read->watcher, admin->admin.
    expect(&add(&d, &admin, "sc.pool", "sc-1")?, 200, "daily admin add")?;
    expect(
        &add(&d, &super_tok, "other.pool", "ot-1")?,
        200,
        "superadmin add",
    )?;
    let acquire = |token: &str, id: &str, tag: &str| {
        d.rpc(
            token,
            &frame("lease.acquire", id, acquire_data(tag, 60 * SECOND, None)),
        )
    };
    let writer = session_token("writer");
    let reader = session_token("reader");
    let pooladm = session_token("pooladm");
    expect(
        &acquire(&writer, "w-1", "sc.pool")?,
        200,
        "write -> consumer",
    )?;
    expect(
        &acquire(&writer, "w-2", "other.pool")?,
        403,
        "write outside scope",
    )?;
    expect(
        &acquire(&reader, "r-1", "sc.pool")?,
        403,
        "read cannot acquire",
    )?;
    expect(
        &d.rpc(
            &reader,
            &frame("queue.status", "", json!({"tag":"sc.pool"})),
        )?,
        200,
        "read -> watcher",
    )?;
    expect(
        &add(&d, &pooladm, "sc.pool", "sc-2")?,
        200,
        "admin -> admin in prefix",
    )?;
    expect(
        &add(&d, &pooladm, "other.pool", "ot-2")?,
        403,
        "admin outside prefix",
    )?;
    expect(
        &add(&d, &writer, "sc.pool", "sc-3")?,
        403,
        "consumer cannot manage",
    )?;
    // SQLite rbac_grants union for an SSO user with empty external scopes.
    let dbuser = session_token("dbuser");
    expect(
        &acquire(&dbuser, "db-0", "sc.pool")?,
        403,
        "ungranted sso user denied",
    )?;
    let dbuser_actor = seallink_actor_id("sub-dbuser");
    expect(
        &d.rpc(
            &admin,
            &frame(
                "rbac.grant",
                "",
                json!({"subject": dbuser_actor, "role": "consumer", "scope": "tag:sc.pool"}),
            ),
        )?,
        200,
        "grant sqlite rbac to sso actor",
    )?;
    expect(
        &acquire(&dbuser, "db-1", "sc.pool")?,
        200,
        "sqlite rbac union allows scoped acquire",
    )?;
    expect(
        &acquire(&dbuser, "db-2", "other.pool")?,
        403,
        "sqlite rbac union denies outside scope",
    )?;
    d.close()
}

// C3-04: public discovery is non-secret and no-store; approve by registry name
// (unknown -> 404); malformed bodies -> 400; revoked or replayed invites refused.
#[test]
fn c3_04_discovery_approval_and_invite_lifecycle() -> TestResult {
    let root = Root::new()?;
    let mock = MockSso::with_sessions()?;
    let d = Daemon::start(sso_config(&root, "seallink", &mock)?)?;
    let admin = session_token("admin");
    let health = d.get("/healthz", None)?;
    let methods = d.get("/v1/auth/methods", None)?;
    for reply in [&health, &methods] {
        expect(reply, 200, "discovery")?;
        ensure_eq(reply.header("cache-control"), "no-store", "no-store")?;
        for secret in [
            REGISTRY_CANARY.as_bytes(),
            b"registry-canary",
            OWNER.as_bytes(),
            root.path().to_string_lossy().as_bytes(),
            HMAC_SECRET,
        ] {
            ensure(!contains_bytes(&reply.raw, secret), "discovery leak")?;
        }
    }
    ensure_eq(
        &health.body["auth"]["service_id"],
        &json!(SERVICE_ID),
        "health service id",
    )?;
    ensure_eq(&methods.body["provider"], &json!("seallink"), "provider")?;
    ensure_eq(
        &methods.body["seallink_enabled"],
        &json!(true),
        "seallink enabled",
    )?;
    expect(
        &d.post("/v1/sso/approve", Some(&admin), &json!({"name":"id/ghost"}))?,
        404,
        "unknown registry name",
    )?;
    expect(
        &d.post(
            "/v1/sso/approve",
            Some(&admin),
            &json!({"name":"id/newbie","role":"user"}),
        )?,
        200,
        "pre-approve",
    )?;
    for body in [
        b"{".as_slice(),
        b"{\"name\":\"id/newbie\"} {}",
        b"{\"name\":\"a\",\"name\":\"b\"}",
        b"{\"unknown\":true}",
        b"[]",
    ] {
        expect(
            &d.http("POST", "/v1/sso/approve", Some(&admin), Some(body.to_vec()))?,
            400,
            &String::from_utf8_lossy(body),
        )?;
    }
    let guest = session_token("guest");
    let mint = || {
        d.post(
            "/v1/sso/invites",
            Some(&admin),
            &json!({"scope":"tag:sc.pool","level":"read"}),
        )
    };
    let revoked = mint()?;
    expect(&revoked, 200, "mint")?;
    expect(
        &d.get("/v1/sso/invites", Some(&admin))?,
        200,
        "list invites",
    )?;
    expect(
        &d.post(
            "/v1/sso/invites/revoke",
            Some(&admin),
            &json!({"jti":text(&revoked.body, "/jti")?}),
        )?,
        200,
        "revoke invite",
    )?;
    let redeem = |reply: &Reply| -> TestResult<Reply> {
        d.post(
            "/v1/auth/invites/redeem",
            Some(&guest),
            &json!({"invite_token":text(&reply.body, "/invite_token")?}),
        )
    };
    expect_code(&redeem(&revoked)?, 409, "CONFLICT", "revoked invite")?;
    let fresh = mint()?;
    expect(&redeem(&fresh)?, 200, "first redemption")?;
    expect_code(&redeem(&fresh)?, 409, "CONFLICT", "replayed invite")?;
    d.close()
}

struct Signer {
    token: RefCell<String>,
    calls: RefCell<Vec<Vec<String>>>,
}

impl LoginExecutor for Signer {
    fn login(&self, _bin: &str, args: &[String]) -> Result<Vec<u8>, &'static str> {
        self.calls.borrow_mut().push(args.to_vec());
        serde_json::to_vec(&json!({"token":*self.token.borrow()})).map_err(|_| "fixture")
    }
}

fn run_cli(words: &[&str], url: &str, token: &str) -> (i32, Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_hooks(
        &args(words),
        &mut out,
        &mut err,
        url,
        token,
        &Cancellation::new(),
        &UnavailableHooks,
        &UnavailableHooks,
    );
    (code, out, err)
}

// C3-05: CLI login-sso forwards signer flags, caches the bearer in a private
// host-scoped file, warns only on stderr for superadmin, reuses the cache for SSO
// and lease commands, logs out durably, and fails closed on unsafe caches.
#[test]
fn c3_05_cli_login_cache_warning_reuse_and_logout() -> TestResult {
    let root = Root::new()?;
    let mock = MockSso::with_sessions()?;
    let d = Daemon::start(sso_config(&root, "seallink", &mock)?)?;
    let url = d.base()?;
    expect(
        &add(&d, &session_token("admin"), "sso.pool", "sso-1")?,
        200,
        "seed pool",
    )?;
    let cache = root.join("cfg").join("sessions.json");
    let path = cache.to_string_lossy().into_owned();
    let super_tok = session_token("super");
    let signer = Signer {
        token: RefCell::new(super_tok.clone()),
        calls: RefCell::new(Vec::new()),
    };
    let login = |name: &str, file: &str, signer: &Signer| {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sso_auth_cmd::run_with_executor(
            &args(&[
                "login-sso",
                "--name",
                name,
                "--signer",
                "vault:owner/seallink-auth",
                "--signer-bin",
                "/fixture/bin/signer",
                "--key-dir",
                "/fixture/keys",
                "--session-file",
                file,
                "--json",
            ]),
            &url,
            "",
            &mut out,
            &mut err,
            signer,
        );
        (code, out, err)
    };
    let (code, out, err) = login(OWNER, &path, &signer);
    ensure_eq(code, 0, format!("login: {}", String::from_utf8_lossy(&err)))?;
    let printed: Value = serde_json::from_slice(&out)?;
    ensure_eq(&printed["role"], &json!("superadmin"), "login role")?;
    ensure(
        !contains_bytes(&out, super_tok.as_bytes()),
        "token on stdout",
    )?;
    ensure(
        !contains_bytes(&err, super_tok.as_bytes()),
        "token on stderr",
    )?;
    ensure(
        String::from_utf8_lossy(&err).contains("WARNING [BREAK-GLASS SUPERADMIN]"),
        "break-glass warning",
    )?;
    ensure_eq(mode_of(&cache)?, 0o600, "cache mode")?;
    {
        let calls = signer.calls.borrow();
        let call = calls.first().ok_or("signer call")?;
        for pair in [
            ["--signer", "vault:owner/seallink-auth"],
            ["--signer-bin", "/fixture/bin/signer"],
            ["--home", "/fixture/keys"],
            ["--service-id", SERVICE_ID],
        ] {
            ensure(
                call.windows(2).any(|w| w == pair),
                format!("signer flag {pair:?}"),
            )?;
        }
    }
    // Cached bearer reused by SSO admin and lease commands; JSON stdout stays clean.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = sso_admin_cmd::run(
        &args(&["status", "--session-file", &path, "--json"]),
        &url,
        "",
        &mut out,
        &mut err,
    );
    ensure_eq(code, 0, "sso status")?;
    ensure_eq(
        &serde_json::from_slice::<Value>(&out)?["caller_role"],
        &json!("superadmin"),
        "sso status via cache",
    )?;
    ensure(
        String::from_utf8_lossy(&err).contains("BREAK-GLASS"),
        "warning on stderr",
    )?;
    let (code, out, _) = run_cli(
        &[
            "queue",
            "status",
            "--tag",
            "sso.pool",
            "--json",
            "--session-file",
            &path,
        ],
        &url,
        "",
    );
    ensure_eq(code, 0, "lease command via cached bearer")?;
    ok_state(&serde_json::from_slice(&out)?, "ok")?;
    // Daily admin login is silent.
    let daily = root.join("daily.json").to_string_lossy().into_owned();
    *signer.token.borrow_mut() = session_token("admin");
    let (code, _, err) = login("id/owner.admin", &daily, &signer);
    ensure_eq(code, 0, "daily login")?;
    ensure(err.is_empty(), "daily admin login is silent")?;
    // Logout revokes the server session and removes the cache entry.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = sso_auth_cmd::run(
        &args(&["logout", "--session-file", &path, "--json"]),
        &url,
        "",
        &mut out,
        &mut err,
    );
    ensure_eq(code, 0, "logout")?;
    expect(
        &d.rpc(&super_tok, &status_frame())?,
        401,
        "revoked after CLI logout",
    )?;
    // Unsafe caches fail closed without echoing secrets.
    let loose = root.join("loose.json");
    fs::copy(&daily, &loose)?;
    fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    let link = root.join("link.json");
    symlink(&daily, &link)?;
    for unsafe_cache in [&loose, &link] {
        let file = unsafe_cache.to_string_lossy().into_owned();
        let (code, out, err) = run_cli(
            &[
                "queue",
                "status",
                "--tag",
                "sso.pool",
                "--json",
                "--session-file",
                &file,
            ],
            &url,
            "",
        );
        ensure_ne(code, 0, format!("unsafe cache {file}"))?;
        let admin_tok = session_token("admin");
        ensure(
            !contains_bytes(&out, admin_tok.as_bytes())
                && !contains_bytes(&err, admin_tok.as_bytes()),
            "cached token echoed",
        )?;
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = sso_auth_cmd::run_with_executor(
        &args(&["login-sso", "--session-file", &path]),
        &url,
        "",
        &mut out,
        &mut err,
        &signer,
    );
    ensure_ne(code, 0, "missing --name")?;
    let dead = format!("http://127.0.0.1:{}", free_port()?);
    let (code, out, err) = run_cli(&["service", "status", "--json"], &dead, &super_tok);
    ensure_ne(code, 0, "unreachable daemon")?;
    ensure(
        !contains_bytes(&out, super_tok.as_bytes()) && !contains_bytes(&err, super_tok.as_bytes()),
        "token echoed on failure",
    )?;
    d.close()
}

struct Platform {
    home: PathBuf,
    os: &'static str,
    calls: RefCell<Vec<Vec<String>>>,
}

impl ServicePlatform for Platform {
    fn os(&self) -> &str {
        self.os
    }
    fn uid(&self) -> u32 {
        501
    }
    fn home(&self) -> Result<PathBuf, &'static str> {
        Ok(self.home.clone())
    }
    fn is_temp(&self, _: &Path) -> bool {
        false
    }
    fn launchctl(&self, a: &[&str]) -> Result<String, &'static str> {
        self.calls.borrow_mut().push(args(a));
        Ok("state = running\npid = 4242\n".into())
    }
    fn bootout(&self, target: &str) -> BootoutOutcome {
        self.calls.borrow_mut().push(args(&["bootout", target]));
        BootoutOutcome::Unloaded
    }
    fn health(&self, _: &str) -> Result<Value, &'static str> {
        Ok(json!({"status":"ok","ok":true,"auth":{"provider":"seallink","service_id":SERVICE_ID}}))
    }
    fn probe_wait(&self) -> Duration {
        Duration::ZERO
    }
}

// C3-06: `service install --dry-run` renders the Aqua LaunchAgent for loopback 9110
// without touching launchd; unsafe binaries, non-loopback listeners and non-macOS
// fail closed; `service status --json` keeps the RPC contract on a live daemon.
#[test]
fn c3_06_launch_agent_dry_run_guards_and_status_contract() -> TestResult {
    let root = Root::new()?;
    let bin = root.join("home/.local/bin/haligward-lease");
    fs::create_dir_all(bin.parent().ok_or("parent")?)?;
    write_private(&bin, b"fixture executable", 0o755)?;
    let platform = Platform {
        home: root.join("home"),
        os: "darwin",
        calls: RefCell::new(Vec::new()),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = service_ops::run(
        &args(&["install", "--dry-run", "--bootstrap-superadmin", OWNER]),
        "",
        "",
        &mut out,
        &mut err,
        &platform,
    );
    ensure_eq(
        code,
        0,
        format!("dry run: {}", String::from_utf8_lossy(&err)),
    )?;
    ensure(
        platform.calls.borrow().is_empty(),
        "dry run never calls launchctl",
    )?;
    ensure(
        !root.join("home/Library/LaunchAgents").exists(),
        "dry run writes no plist",
    )?;
    let xml = String::from_utf8(out)?;
    for want in [
        "<string>works.relux.haligward-lease</string>",
        "<key>LimitLoadToSessionType</key>",
        "<string>Aqua</string>",
        "<string>127.0.0.1:9110</string>",
        "<string>--seallink-service-id</string>",
    ] {
        ensure(xml.contains(want), format!("plist missing {want}"))?;
    }
    ensure(
        xml.contains(&bin.to_string_lossy().into_owned()),
        "standalone binary path",
    )?;
    let mut out = Vec::new();
    ensure_eq(
        service_ops::run(
            &args(&["install", "--dry-run", "--listen", "0.0.0.0:9110"]),
            "",
            "",
            &mut out,
            &mut err,
            &platform,
        ) != 0,
        true,
        "non-loopback listen refused",
    )?;
    let linux = Platform {
        os: "linux",
        ..platform
    };
    ensure_ne(
        service_ops::run(&args(&["install"]), "", "", &mut out, &mut err, &linux),
        0,
        "non-macOS fails closed",
    )?;
    // Binary guards.
    ensure(
        validate_installed_binary(&bin, false, |_| false).is_ok(),
        "safe binary control",
    )?;
    ensure(
        validate_installed_binary(&bin, false, |_| true).is_err(),
        "temp path",
    )?;
    ensure(
        validate_installed_binary(&bin, true, |_| true).is_ok(),
        "--allow-dev-path",
    )?;
    let link = root.join("link-bin");
    symlink(&bin, &link)?;
    ensure(
        validate_installed_binary(&link, false, |_| false).is_err(),
        "symlinked binary",
    )?;
    let repo = root.join("repo");
    fs::create_dir_all(repo.join(".git"))?;
    let in_repo = repo.join("haligward-lease");
    write_private(&in_repo, b"fixture", 0o755)?;
    ensure(
        validate_installed_binary(&in_repo, false, |_| false).is_err(),
        "binary in git repo",
    )?;
    for mode in [0o775, 0o757, 0o777] {
        fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        ensure(
            validate_installed_binary(&bin, true, |_| false).is_err(),
            format!("writable {mode:o}"),
        )?;
    }
    for listen in ["127.0.0.1:9110", "[::1]:9110"] {
        ensure(validate_loopback_listen(listen).is_ok(), listen)?;
    }
    for listen in ["0.0.0.0:9110", "[::]:9110", "example.test:9110", ":9110"] {
        ensure(validate_loopback_listen(listen).is_err(), listen)?;
    }
    // `service status --json` stays an RPC against a live SSO daemon.
    let mock = MockSso::with_sessions()?;
    let d = Daemon::start(sso_config(&root, "seallink", &mock)?)?;
    let (code, out, _) = run_cli(
        &["service", "status", "--json"],
        &d.base()?,
        &session_token("admin"),
    );
    ensure_eq(code, 0, "service status --json")?;
    let status: Value = serde_json::from_slice(&out)?;
    ensure_eq(&status["op"], &json!("service.status"), "RPC op")?;
    ok_state(&status, "ok")?;
    d.close()
}
