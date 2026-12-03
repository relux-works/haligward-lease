//! Strict protocol dispatch (SPEC-001/002/003, CONF-001/002/003).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use haligward_lease_wire::*;
use serde_json::{Map, Value, value::RawValue};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::config::{AuthProviderMode, ServerConfig};
use crate::sso_api::{SsoCaller, SsoGlobalRole};
use crate::store_api::{
    AcquireInput, LeaseStore, PoolPolicyInput, StoreError, StoreOutcome, TerminalEvent,
};

pub type RawObject = BTreeMap<String, Box<RawValue>>;

pub struct AuthenticatedCaller {
    pub identity: Identity,
    pub sso: Option<SsoCaller>,
}

pub struct Protocol<S: LeaseStore> {
    pub store: Arc<S>,
    pub config: Arc<ServerConfig>,
}

pub fn auth_provider(config: &ServerConfig) -> Result<AuthProviderMode, StoreError> {
    match config.auth_provider.as_deref().map(str::trim) {
        None | Some("") => Ok(
            if config
                .seallink_service_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                AuthProviderMode::SealLink
            } else {
                AuthProviderMode::Stub
            },
        ),
        Some(raw) => AuthProviderMode::parse(raw).ok_or(StoreError::InvalidRequest),
    }
}

pub fn parse_bearer_token(header: &str) -> Result<&str, &'static str> {
    let (scheme, token) = header.split_once(' ').ok_or("unauthenticated")?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.contains([' ', '\t', '\r', '\n'])
    {
        return Err("unauthenticated");
    }
    Ok(token)
}

pub fn refusal(op: &str, id: &str, code: &str) -> WireResponse {
    WireResponse::err(op, Some(id.to_owned()), code, Map::new())
}

fn result(op: &str, id: &str, outcome: StoreOutcome) -> WireResponse {
    if outcome.code.is_empty() {
        WireResponse::ok(op, Some(id.to_owned()), outcome.state, outcome.data)
    } else {
        WireResponse::err(op, Some(id.to_owned()), outcome.code, outcome.data)
    }
}

fn terminal_code(state: &str) -> &'static str {
    match state {
        "released" => "lease_released",
        "expired" => "lease_expired",
        "evicted" => "lease_evicted",
        "cancelled" => "request_cancelled",
        "timed_out" => "request_timed_out",
        _ => "invalid_request",
    }
}

fn raw<'a>(data: &'a RawObject, key: &str) -> Option<&'a str> {
    data.get(key).map(|v| v.get())
}
fn string(data: &RawObject, key: &str) -> Option<String> {
    raw(data, key).and_then(go_json_string)
}

// encoding/json replaces unpaired UTF-16 surrogates in ordinary string fields.
// Requester IDs retain their original RawValue for the stricter Unicode check.
fn go_json_string(raw: &str) -> Option<String> {
    if let Ok(value) = serde_json::from_str::<String>(raw) {
        return Some(value);
    }
    let bytes = raw.as_bytes();
    let mut repaired = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\\') {
            if bytes.get(i + 1) != Some(&b'u') {
                repaired.extend_from_slice(bytes.get(i..i + 2)?);
                i += 2;
                continue;
            }
            let unit = u16::from_str_radix(std::str::from_utf8(bytes.get(i + 2..i + 6)?).ok()?, 16)
                .ok()?;
            if (0xd800..=0xdbff).contains(&unit) {
                let low = bytes
                    .get(i + 6..i + 8)
                    .filter(|b| *b == b"\\u")
                    .and_then(|_| bytes.get(i + 8..i + 12))
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .and_then(|s| u16::from_str_radix(s, 16).ok());
                if low.is_some_and(|low| (0xdc00..=0xdfff).contains(&low)) {
                    repaired.extend_from_slice(bytes.get(i..i + 12)?);
                    i += 12;
                    continue;
                }
            }
            if (0xd800..=0xdfff).contains(&unit) {
                repaired.extend_from_slice(b"\\ufffd");
                i += 6;
                continue;
            }
        }
        repaired.push(bytes[i]);
        i += 1;
    }
    serde_json::from_slice(&repaired).ok()
}
fn integer(data: &RawObject, key: &str) -> Option<i64> {
    raw(data, key).and_then(parse_strict_i64)
}
fn only(data: &RawObject, keys: &[&str]) -> bool {
    data.keys().all(|key| keys.contains(&key.as_str()))
}
fn fields(data: &RawObject, required: &[&str], optional: &[&str]) -> bool {
    required.iter().all(|key| data.contains_key(*key))
        && data
            .keys()
            .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
}
fn caller_id(data: &RawObject) -> Result<String, &'static str> {
    if !raw(data, "requester_id").is_some_and(valid_json_string_unicode) {
        return Err("invalid_requester_id");
    }
    string(data, "requester_id")
        .filter(|v| valid_requester_id(v))
        .ok_or("invalid_requester_id")
}
fn str_field(data: &RawObject, key: &str) -> Result<String, &'static str> {
    string(data, key).ok_or("invalid_request")
}
fn int_field(data: &RawObject, key: &str) -> Result<i64, &'static str> {
    integer(data, key).ok_or("invalid_request")
}
fn optional_string(
    data: &RawObject,
    key: &str,
    validate: impl Fn(&str) -> bool,
) -> Result<Option<String>, &'static str> {
    if !data.contains_key(key) {
        return Ok(None);
    }
    str_field(data, key).and_then(|s| {
        if validate(&s) {
            Ok(Some(s))
        } else {
            Err("invalid_request")
        }
    })
}
fn optional_int(data: &RawObject, key: &str) -> Result<Option<i64>, &'static str> {
    if data.contains_key(key) {
        Ok(Some(int_field(data, key)?))
    } else {
        Ok(None)
    }
}
fn insert_string(data: &mut RawObject, key: &str, value: &str) -> Result<(), &'static str> {
    let encoded = serde_json::to_string(value).map_err(|_| "invalid_request")?;
    data.insert(
        key.to_owned(),
        RawValue::from_string(encoded).map_err(|_| "invalid_request")?,
    );
    Ok(())
}

fn early_id(top: &RawObject, op: &str) -> String {
    let candidate = if is_key_operation(op) {
        string(top, "request_id")
    } else if op == "lease.status"
        && only(top, &["version", "type", "op", "data", "auth_token"])
        && string(top, "type").as_deref() == Some("request")
    {
        raw(top, "data")
            .and_then(|r| serde_json::from_str::<RawObject>(r).ok())
            .filter(|d| d.len() == 1 && only(d, &["request_id"]))
            .and_then(|d| string(&d, "request_id"))
    } else {
        None
    };
    candidate
        .filter(|v| valid_request_id(v))
        .unwrap_or_default()
}

impl<S: LeaseStore> Protocol<S> {
    pub fn new(store: Arc<S>, config: ServerConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
        }
    }

    pub fn authenticate(&self, token: &str) -> Result<AuthenticatedCaller, &'static str> {
        if token.is_empty() {
            return Err("unauthenticated");
        }
        let mode = auth_provider(&self.config).map_err(|_| "unauthenticated")?;
        let use_sso = mode == AuthProviderMode::SealLink
            || (mode == AuthProviderMode::Dual && token.starts_with("slsso_"));
        if use_sso {
            let runtime = self
                .config
                .seallink_runtime
                .as_ref()
                .ok_or("unauthenticated")?;
            let caller = runtime.authenticate_session(token).map_err(|error| {
                if error.status == 403 {
                    "forbidden"
                } else {
                    "unauthenticated"
                }
            })?;
            if caller.disabled || caller.global_role == SsoGlobalRole::Guest {
                return Err("forbidden");
            }
            return Ok(AuthenticatedCaller {
                identity: caller.identity.clone(),
                sso: Some(caller),
            });
        }
        if token.starts_with("slsso_") {
            return Err("unauthenticated");
        }
        let identity = self
            .config
            .identity_verifier
            .as_ref()
            .ok_or("unauthenticated")?
            .verify(token)
            .map_err(|_| "unauthenticated")?;
        Ok(AuthenticatedCaller {
            identity,
            sso: None,
        })
    }

    fn authorize(
        &self,
        caller: &AuthenticatedCaller,
        op: &str,
        id: &str,
        data: &RawObject,
    ) -> Result<(), &'static str> {
        let mut grants = self
            .store
            .load_all_rbac_grants()
            .map_err(|e| e.wire_code())?;
        if let Some(sso) = &caller.sso {
            match sso.global_role {
                SsoGlobalRole::Guest => return Err("forbidden"),
                SsoGlobalRole::Superadmin | SsoGlobalRole::Admin => grants.push(Grant {
                    subject: caller.identity.sub.clone(),
                    role: AuthRole::Admin,
                    scope: "*".to_owned(),
                    granted_by: "seallink".to_owned(),
                    created_at: String::new(),
                }),
                SsoGlobalRole::User => {
                    // Go accepts bare project IDs in addition to canonical scope strings.
                    for (scope, level) in &sso.scopes {
                        let scope = scope.trim();
                        let scope = if scope == "*"
                            || scope.starts_with("tag:")
                            || scope.starts_with("prefix:")
                        {
                            scope.to_owned()
                        } else {
                            format!("tag:{scope}")
                        };
                        let role = match level.as_str() {
                            "admin" | "pool_admin" => AuthRole::Admin,
                            "write" | "consumer" => AuthRole::Consumer,
                            "read" | "watcher" => AuthRole::Watcher,
                            _ => continue,
                        };
                        if validate_scope(&scope) {
                            grants.push(Grant {
                                subject: caller.identity.sub.clone(),
                                role,
                                scope,
                                granted_by: "seallink".to_owned(),
                                created_at: String::new(),
                            });
                        }
                    }
                }
            }
        }
        let target = self
            .store
            .resolve_authorization_target(op, id, data)
            .map_err(|e| e.wire_code())?;
        let action = action_for_op(op).ok_or("unknown_operation")?;
        if authorize_identity(
            &caller.identity,
            &grants,
            caller
                .sso
                .as_ref()
                .is_some_and(|sso| sso.disabled || sso.global_role == SsoGlobalRole::Guest),
            !op_accepts_requester_id(op)
                || string(data, "requester_id").is_some_and(|id| id == caller.identity.sub),
            AuthTarget {
                action,
                target_tag: &target.target_tag,
                target_found: target.found,
                owner_sub: &target.owner_sub,
            },
        ) {
            Ok(())
        } else {
            Err("forbidden")
        }
    }

    /// The boolean tells a stream transport to close after a malformed frame.
    pub fn handle_authenticated_json(
        &self,
        bytes: &[u8],
        bearer: &str,
        is_http: bool,
    ) -> (WireResponse, bool) {
        if let Err(error) = validate_strict_json_object(bytes) {
            let code = if bytes.len() > MAX_FRAME_BYTES {
                "frame_too_large"
            } else {
                let _ = error;
                "invalid_json"
            };
            return (refusal("protocol", "", code), true);
        }
        let top: RawObject = match serde_json::from_slice(bytes) {
            Ok(top) => top,
            Err(_) => return (refusal("protocol", "", "invalid_json"), true),
        };
        let op_name = string(&top, "op");
        let op = op_name
            .as_deref()
            .filter(|op| known_operation(op))
            .unwrap_or("protocol");
        let response_id = early_id(&top, op_name.as_deref().unwrap_or(""));
        let error = |code: &str| (refusal(op, &response_id, code), false);
        let caller = if is_http {
            match self.authenticate(bearer) {
                Ok(caller) => Some(caller),
                Err(code) => return error(code),
            }
        } else if top.contains_key("auth_token") {
            match string(&top, "auth_token")
                .ok_or("unauthenticated")
                .and_then(|token| self.authenticate(&token))
            {
                Ok(caller) => Some(caller),
                Err(code) => return error(code),
            }
        } else if self.config.rbac_enforce {
            return error("unauthenticated");
        } else {
            None
        };
        match integer(&top, "version") {
            None => return error("invalid_request"),
            Some(1) => {}
            Some(_) => return error("unsupported_version"),
        }
        let Some(op) = op_name else {
            return (refusal("protocol", "", "invalid_request"), false);
        };
        if !known_operation(&op) {
            return (refusal("protocol", "", "unknown_operation"), false);
        }
        let mut keys = vec!["version", "type", "op", "data", "auth_token"];
        let id = if is_key_operation(&op) {
            keys.push("request_id");
            match string(&top, "request_id") {
                Some(id) => id,
                None => return (refusal(&op, "", "invalid_request"), false),
            }
        } else {
            if top.contains_key("request_id") {
                return (refusal(&op, "", "invalid_request"), false);
            }
            String::new()
        };
        let fail = |code: &str| (refusal(&op, &response_id, code), false);
        if !only(&top, &keys) || string(&top, "type").as_deref() != Some("request") {
            return fail("invalid_request");
        }
        let mut data: RawObject = match raw(&top, "data").and_then(|r| serde_json::from_str(r).ok())
        {
            Some(data) => data,
            None => return fail("invalid_request"),
        };
        if let Some(caller) = caller {
            if op_accepts_requester_id(&op) {
                if data.contains_key("requester_id") {
                    if !raw(&data, "requester_id").is_some_and(valid_json_string_unicode) {
                        return fail("invalid_requester_id");
                    }
                    if raw(&data, "requester_id").is_some_and(valid_json_string_unicode)
                        && string(&data, "requester_id").is_some_and(|s| s != caller.identity.sub)
                    {
                        return fail("forbidden");
                    }
                } else if let Err(code) =
                    insert_string(&mut data, "requester_id", &caller.identity.sub)
                {
                    return fail(code);
                }
            }
            if op == "lease.acquire" {
                for (key, value) in [
                    ("notify_sanctuary_holder", &caller.identity.execution),
                    ("notify_sanctuary_supervisor", &caller.identity.supervisor),
                ] {
                    if !data.contains_key(key)
                        && !value.is_empty()
                        && valid_hook_name_or_clear(value)
                        && let Err(code) = insert_string(&mut data, key, value)
                    {
                        return fail(code);
                    }
                }
            }
            if let Err(code) = self.authorize(&caller, &op, &id, &data) {
                return fail(code);
            }
        }
        (self.dispatch(&op, &id, &data), false)
    }

    pub fn dispatch(&self, op: &str, id: &str, data: &RawObject) -> WireResponse {
        let mut response_id = if is_key_operation(op) && valid_request_id(id) {
            id.to_owned()
        } else {
            String::new()
        };
        let outcome = self
            .dispatch_inner(op, id, data, &mut response_id)
            .unwrap_or_else(StoreOutcome::error);
        result(op, &response_id, outcome)
    }

    fn dispatch_inner(
        &self,
        op: &str,
        id: &str,
        d: &RawObject,
        response_id: &mut String,
    ) -> Result<StoreOutcome, &'static str> {
        let require = |required: &[&str], optional: &[&str]| {
            if fields(d, required, optional) {
                Ok(())
            } else {
                Err("invalid_request")
            }
        };
        Ok(match op {
            "lease.acquire" => {
                require(
                    &["tag", "duration_ns", "wait_mode"],
                    &[
                        "wait_timeout_ns",
                        "requester_id",
                        "notify_webhook",
                        "notify_sanctuary_holder",
                        "notify_sanctuary_supervisor",
                        "notify_callback",
                    ],
                )?;
                let requester_id = caller_id(d)?;
                let tag = str_field(d, "tag")?;
                let duration_ns = int_field(d, "duration_ns")?;
                let wait_mode = str_field(d, "wait_mode")?;
                let wait_timeout_ns = optional_int(d, "wait_timeout_ns")?;
                if !valid_request_id(id) {
                    return Err("invalid_request_id");
                }
                if !valid_tag_or_resource_id(&tag) {
                    return Err("invalid_tag");
                }
                if duration_ns <= 0 {
                    return Err("invalid_duration");
                }
                if wait_mode != "wait" && wait_mode != "no_wait" {
                    return Err("invalid_wait_mode");
                }
                if (wait_mode == "wait" && !wait_timeout_ns.is_some_and(|n| n > 0))
                    || (wait_mode == "no_wait" && wait_timeout_ns.is_some())
                {
                    return Err("invalid_wait_timeout");
                }
                self.store.acquire(AcquireInput {
                    request_id: id.to_owned(),
                    requester_id,
                    tag,
                    duration_ns,
                    wait_mode,
                    wait_timeout_ns,
                    notify_webhook: optional_string(d, "notify_webhook", valid_webhook_url)?,
                    notify_sanctuary_holder: optional_string(d, "notify_sanctuary_holder", |s| {
                        !s.is_empty() && valid_hook_name_or_clear(s)
                    })?,
                    notify_sanctuary_supervisor: optional_string(
                        d,
                        "notify_sanctuary_supervisor",
                        |s| !s.is_empty() && valid_hook_name_or_clear(s),
                    )?,
                    notify_callback: optional_string(d, "notify_callback", |s| {
                        !s.is_empty()
                            && valid_hook_name_or_clear(s)
                            && self.config.callbacks.contains_key(s)
                    })?,
                })
            }
            "resource.add" => {
                let requester = caller_id(d)?;
                require(&["tag", "resource_id", "mode", "requester_id"], &["class"])?;
                let tag = str_field(d, "tag")?;
                let resource = str_field(d, "resource_id")?;
                let mode = str_field(d, "mode")?;
                let class = optional_string(d, "class", valid_lease_class)?;
                if !valid_tag_or_resource_id(&tag) {
                    return Err("invalid_tag");
                }
                if !valid_tag_or_resource_id(&resource) {
                    return Err("invalid_resource_id");
                }
                if mode != "manual" && mode != "command" {
                    return Err("invalid_pool_mode");
                }
                self.store.add_resource_with_class(
                    &tag,
                    class.as_deref(),
                    &resource,
                    &mode,
                    &requester,
                )
            }
            "resource.disable" | "resource.enable" | "resource.recover" => {
                let requester = caller_id(d)?;
                let recover = op == "resource.recover";
                if recover {
                    require(&["resource_id", "requester_id", "confirm_stopped"], &[])?;
                } else {
                    require(&["resource_id", "requester_id"], &[])?;
                }
                let resource = str_field(d, "resource_id")?;
                let confirm = if recover {
                    raw(d, "confirm_stopped")
                        .and_then(|s| serde_json::from_str::<bool>(s).ok())
                        .ok_or("invalid_request")?
                } else {
                    false
                };
                if !valid_tag_or_resource_id(&resource) {
                    return Err("invalid_resource_id");
                }
                if recover && !confirm {
                    return Err("invalid_request");
                }
                self.store.set_resource(op, &resource, confirm, &requester)
            }
            "pool.configure" => {
                let requester_id = caller_id(d)?;
                if !only(
                    d,
                    &[
                        "requester_id",
                        "tag",
                        "max_lease_ns",
                        "max_total_lease_ns",
                        "max_wait_ns",
                        "priority",
                        "max_active",
                        "default_webhook_url",
                        "default_sanctuary_supervisor",
                        "default_callback_name",
                    ],
                ) || d.len() < 2
                {
                    return Err("invalid_request");
                }
                let tag = string(d, "tag")
                    .filter(|s| valid_tag_or_resource_id(s))
                    .ok_or("invalid_tag")?;
                let max_lease_ns = optional_int(d, "max_lease_ns")?;
                let max_total_lease_ns = optional_int(d, "max_total_lease_ns")?;
                let max_wait_ns = optional_int(d, "max_wait_ns")?;
                let priority = optional_int(d, "priority")?;
                let clear_max_active = raw(d, "max_active").is_some_and(|s| s.trim() == "null");
                let max_active = if clear_max_active {
                    None
                } else {
                    optional_int(d, "max_active")?
                };
                if max_active.is_some_and(|n| n <= 0) {
                    return Err("invalid_request");
                }
                self.store.configure_pool(PoolPolicyInput {
                    tag,
                    requester_id,
                    max_lease_ns,
                    max_total_lease_ns,
                    max_wait_ns,
                    priority,
                    max_active,
                    clear_max_active,
                    default_webhook_url: optional_string(d, "default_webhook_url", |s| {
                        s.is_empty() || valid_webhook_url(s)
                    })?,
                    default_sanctuary_supervisor: optional_string(
                        d,
                        "default_sanctuary_supervisor",
                        valid_hook_name_or_clear,
                    )?,
                    default_callback_name: optional_string(
                        d,
                        "default_callback_name",
                        valid_hook_name_or_clear,
                    )?,
                })
            }
            "lease.release" => {
                require(&["lease_id"], &[])?;
                let lease = str_field(d, "lease_id")?;
                if !valid_lease_id(&lease) {
                    return Err("invalid_lease_id");
                }
                self.store.release(&lease)
            }
            "lease.renew" => {
                require(&["lease_id", "duration_ns"], &["requester_id"])?;
                let lease = str_field(d, "lease_id")?;
                let duration = int_field(d, "duration_ns")?;
                if !valid_lease_id(&lease) || duration <= 0 {
                    return Err("invalid_request");
                }
                let requester = if d.contains_key("requester_id") {
                    Some(caller_id(d)?)
                } else {
                    None
                };
                self.store.renew(&lease, duration, requester.as_deref())
            }
            "lease.evict" => {
                require(&["lease_id", "requester_id"], &["reason"])?;
                let lease = str_field(d, "lease_id")?;
                let requester = caller_id(d).map_err(|_| "invalid_request")?;
                if !valid_lease_id(&lease) {
                    return Err("invalid_request");
                }
                let reason =
                    optional_string(d, "reason", valid_printable_reason)?.unwrap_or_default();
                self.store.evict(&lease, &requester, &reason)
            }
            "eviction.list" => {
                require(&[], &["lease_id", "limit"])?;
                let lease = optional_string(d, "lease_id", valid_lease_id)?;
                let limit = optional_int(d, "limit")?.unwrap_or(20);
                if !(1..=100).contains(&limit) {
                    return Err("invalid_request");
                }
                self.store.eviction_list(lease.as_deref(), limit)
            }
            "service.status" => {
                require(&[], &[])?;
                self.store.service_status()
            }
            "queue.status" => {
                if d.len() != 1 {
                    return Err("invalid_request");
                }
                if d.contains_key("class") {
                    let class = str_field(d, "class")?;
                    if !valid_lease_class(&class) {
                        return Err("invalid_request");
                    }
                    self.store.class_queue_status(&class)
                } else {
                    require(&["tag"], &[])?;
                    let tag = str_field(d, "tag")?;
                    if !valid_tag_or_resource_id(&tag) {
                        return Err("invalid_request");
                    }
                    self.store.queue_status(Some(&tag))
                }
            }
            "audit.list" => {
                require(&["limit"], &["before_sequence"])?;
                let limit = int_field(d, "limit")?;
                if !(1..=100).contains(&limit) {
                    return Err("invalid_request");
                }
                let before = optional_int(d, "before_sequence")?;
                if before.is_some_and(|n| n <= 0) {
                    return Err("invalid_request");
                }
                self.store.history(limit, before)
            }
            "lease.wait" | "lease.cancel" => {
                require(&[], &[])?;
                if !valid_request_id(id) {
                    return Err("invalid_request_id");
                }
                if op == "lease.cancel" {
                    self.store.cancel(id)
                } else {
                    // The store contract exposes snapshots instead of a blocking Wait method.
                    self.store.run_scheduler_pass().map_err(|e| e.wire_code())?;
                    let status = self.store.status(Some(id), None);
                    if !status.code.is_empty() {
                        status
                    } else {
                        let request_state = status.state.as_str();
                        match request_state {
                            "queued" => StoreOutcome::ok("queued", status.data),
                            "leased" | "granted" => StoreOutcome::ok("granted", status.data),
                            "refused" | "released" | "expired" | "evicted" | "cancelled"
                            | "timed_out" => {
                                let code = status
                                    .data
                                    .get("request")
                                    .and_then(|r| r.get("outcome_code"))
                                    .and_then(Value::as_str)
                                    .filter(|code| !code.is_empty())
                                    .unwrap_or_else(|| terminal_code(request_state))
                                    .to_owned();
                                StoreOutcome::error_with_data(code, status.data)
                            }
                            _ => status,
                        }
                    }
                }
            }
            "lease.status" => {
                if d.len() != 1 {
                    return Err("invalid_request");
                }
                if d.contains_key("request_id") {
                    let request = str_field(d, "request_id")?;
                    if !valid_request_id(&request) {
                        return Err("invalid_request_id");
                    }
                    *response_id = request.clone();
                    self.store.status(Some(&request), None)
                } else {
                    require(&["lease_id"], &[])?;
                    let lease = str_field(d, "lease_id")?;
                    if !valid_lease_id(&lease) {
                        return Err("invalid_lease_id");
                    }
                    self.store.status(None, Some(&lease))
                }
            }
            "rbac.grant" | "rbac.revoke" => {
                let requester = caller_id(d)?;
                require(&["subject", "role", "scope", "requester_id"], &[])?;
                let subject = str_field(d, "subject")?;
                let role = str_field(d, "role")?;
                let scope = str_field(d, "scope")?;
                if !validate_subject_pattern(&subject)
                    || AuthRole::parse(&role).is_none()
                    || !validate_scope(&scope)
                {
                    return Err("invalid_request");
                }
                if op == "rbac.grant" {
                    self.store.grant_rbac(&subject, &role, &scope, &requester)
                } else {
                    self.store.revoke_rbac(&subject, &role, &scope, &requester)
                }
            }
            "rbac.list" => {
                require(&[], &["subject", "scope"])?;
                let subject = optional_string(d, "subject", validate_subject_pattern)?;
                let scope = optional_string(d, "scope", validate_scope)?;
                self.store.rbac_list(subject.as_deref(), scope.as_deref())
            }
            _ => return Err("unknown_operation"),
        })
    }

    /// Subscribe before reading the snapshot, closing the check/subscribe race.
    /// Lagged receivers recover from durable state instead of polling or losing results.
    pub async fn wait_for_terminal(
        &self,
        id: &str,
        cancel: &CancellationToken,
    ) -> Result<TerminalEvent, &'static str> {
        let mut events = self.store.subscribe_events();
        loop {
            if cancel.is_cancelled() {
                return Err("daemon_unavailable");
            }
            let store = self.store.clone();
            let request_id = id.to_owned();
            let (event, queued) =
                tokio::task::spawn_blocking(move || store.event_snapshot(&request_id))
                    .await
                    .map_err(|_| "storage_unavailable")?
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
                        Err(broadcast::error::RecvError::Lagged(_)) => break,
                        Err(broadcast::error::RecvError::Closed) => return Err("result_unknown"),
                    }
                }
            }
        }
    }

    pub async fn complete_wait(
        &self,
        response: WireResponse,
        cancel: &CancellationToken,
    ) -> WireResponse {
        if response.state != "queued"
            || !matches!(response.op.as_str(), "lease.acquire" | "lease.wait")
        {
            return response;
        }
        let id = response.request_id.as_deref().unwrap_or("");
        match self.wait_for_terminal(id, cancel).await {
            Ok(mut event) => {
                if event.code.is_empty() {
                    let state = event
                        .data
                        .get("request")
                        .and_then(|r| r.get("state"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if matches!(state, "released" | "expired" | "evicted") {
                        event.code = terminal_code(state).to_owned();
                    }
                }
                result(
                    &response.op,
                    id,
                    StoreOutcome {
                        state: event.state,
                        data: event.data,
                        code: event.code,
                    },
                )
            }
            Err(code) => refusal(&response.op, id, code),
        }
    }
}

/// Convert a terminal verdict to the Go Unix event envelope. The pinned store
/// event contract omits the audit sequence, so recover it through History.
pub fn terminal_wire_event<S: LeaseStore>(
    store: &S,
    event: TerminalEvent,
) -> Result<Value, &'static str> {
    let (name, to_state) = match event.code.as_str() {
        "request_cancelled" => ("request.cancelled", "cancelled"),
        "request_timed_out" => ("request.timed_out", "timed_out"),
        _ => ("lease.granted", "leased"),
    };
    let mut before = None;
    let sequence = loop {
        let history = store.history(100, before);
        if !history.code.is_empty() {
            return Err("result_unknown");
        }
        let entries = history
            .data
            .get("entries")
            .and_then(Value::as_array)
            .ok_or("result_unknown")?;
        if let Some(sequence) = entries
            .iter()
            .find(|entry| {
                entry.get("request_id").and_then(Value::as_str) == Some(&event.request_id)
                    && entry.get("target_id").and_then(Value::as_str) == Some(&event.request_id)
                    && entry.get("to_state").and_then(Value::as_str) == Some(to_state)
            })
            .and_then(|entry| entry.get("sequence"))
            .and_then(Value::as_i64)
            .filter(|n| *n > 0)
        {
            break sequence;
        }
        let next = entries
            .iter()
            .filter_map(|entry| entry.get("sequence").and_then(Value::as_i64))
            .min()
            .filter(|n| *n > 0)
            .ok_or("result_unknown")?;
        if entries.len() < 100 || before.is_some_and(|previous| next >= previous) {
            return Err("result_unknown");
        }
        before = Some(next);
    };
    Ok(
        serde_json::json!({"version":1,"type":"event","name":name,"request_id":event.request_id,"sequence":sequence,"data":event.data}),
    )
}
