use std::collections::BTreeMap;

use haligward_lease_core::{
    MaxActivePatch, PositiveI64, WaitMode, WaitSpec, check_acquire_duration,
    parse_max_active_patch, parse_wait_spec,
};
use haligward_lease_wire::{
    Grant, core_error_code,
    refined::{HookName, RequestId, RequesterId, ShortId, Tag, WebhookUrl},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{broadcast, watch};

/// Uniform outcome triple returned by store operations (matches Go `(state, data, code)`).
#[derive(Debug, Clone)]
pub struct StoreOutcome {
    pub state: String,
    pub data: Map<String, Value>,
    pub code: String,
}

impl StoreOutcome {
    pub fn ok(state: impl Into<String>, data: Map<String, Value>) -> Self {
        Self {
            state: state.into(),
            data,
            code: String::new(),
        }
    }

    pub fn error(code: impl Into<String>) -> Self {
        Self {
            state: "error".to_owned(),
            data: Map::new(),
            code: code.into(),
        }
    }

    pub fn error_with_data(code: impl Into<String>, data: Map<String, Value>) -> Self {
        Self {
            state: "error".to_owned(),
            data,
            code: code.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookPatch<T> {
    Unchanged,
    Clear,
    Set(T),
}

#[derive(Debug, Clone)]
pub struct AcquireInput {
    pub request_id: RequestId,
    pub requester_id: RequesterId,
    pub tag: Tag,
    pub duration_ns: PositiveI64,
    pub wait_spec: WaitSpec,
    pub notify_webhook: Option<WebhookUrl>,
    pub notify_sanctuary_holder: Option<ShortId>,
    pub notify_sanctuary_supervisor: Option<ShortId>,
    pub notify_callback: Option<HookName>,
}

impl AcquireInput {
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        request_id: impl Into<String>,
        requester_id: impl Into<String>,
        tag: impl Into<String>,
        duration_ns: i64,
        wait_mode: &str,
        wait_timeout_ns: Option<i64>,
        notify_webhook: Option<String>,
        notify_sanctuary_holder: Option<String>,
        notify_sanctuary_supervisor: Option<String>,
        notify_callback: Option<String>,
    ) -> Result<Self, &'static str> {
        let request_id = RequestId::try_from(request_id.into())?;
        let tag = Tag::try_from(tag.into())?;
        let notify_webhook = notify_webhook.map(WebhookUrl::try_from).transpose()?;
        let notify_sanctuary_holder = notify_sanctuary_holder.map(ShortId::try_from).transpose()?;
        let notify_sanctuary_supervisor = notify_sanctuary_supervisor
            .map(ShortId::try_from)
            .transpose()?;
        let notify_callback = notify_callback.map(HookName::try_from).transpose()?;
        let requester_id = RequesterId::try_from(requester_id.into())?;
        check_acquire_duration(duration_ns, i64::MAX).map_err(core_error_code)?;
        let duration_ns = PositiveI64::parse(duration_ns).map_err(|_| "invalid_duration")?;
        let mode = match wait_mode {
            "wait" => WaitMode::Wait,
            "no_wait" => WaitMode::NoWait,
            _ => return Err("invalid_wait_mode"),
        };
        let wait_spec = parse_wait_spec(
            mode,
            wait_timeout_ns.is_some(),
            wait_timeout_ns.unwrap_or(0),
        )
        .map_err(core_error_code)?;
        Ok(Self {
            request_id,
            requester_id,
            tag,
            duration_ns,
            wait_spec,
            notify_webhook,
            notify_sanctuary_holder,
            notify_sanctuary_supervisor,
            notify_callback,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PoolPolicyInput {
    pub tag: Tag,
    pub requester_id: RequesterId,
    pub max_lease_ns: Option<i64>,
    pub max_total_lease_ns: Option<i64>,
    pub max_wait_ns: Option<i64>,
    pub priority: Option<i64>,
    pub max_active: MaxActivePatch,
    pub default_webhook_url: HookPatch<WebhookUrl>,
    pub default_sanctuary_supervisor: HookPatch<ShortId>,
    pub default_callback_name: HookPatch<HookName>,
}

impl PoolPolicyInput {
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        tag: impl Into<String>,
        requester_id: impl Into<String>,
        max_lease_ns: Option<i64>,
        max_total_lease_ns: Option<i64>,
        max_wait_ns: Option<i64>,
        priority: Option<i64>,
        clear_max_active: bool,
        max_active: Option<i64>,
        default_webhook_url: Option<String>,
        default_sanctuary_supervisor: Option<String>,
        default_callback_name: Option<String>,
    ) -> Result<Self, &'static str> {
        let requester_id =
            RequesterId::try_from(requester_id.into()).map_err(|_| "invalid_request")?;
        let tag = Tag::try_from(tag.into()).map_err(|_| "invalid_request")?;
        let max_active = parse_max_active_patch(
            clear_max_active,
            max_active.is_some(),
            max_active.unwrap_or(0),
        )
        .map_err(core_error_code)?;
        let default_webhook_url = match default_webhook_url {
            None => HookPatch::Unchanged,
            Some(s) if s.is_empty() => HookPatch::Clear,
            Some(s) => HookPatch::Set(WebhookUrl::try_from(s)?),
        };
        let default_sanctuary_supervisor = match default_sanctuary_supervisor {
            None => HookPatch::Unchanged,
            Some(s) if s.is_empty() => HookPatch::Clear,
            Some(s) => HookPatch::Set(ShortId::try_from(s)?),
        };
        let default_callback_name = match default_callback_name {
            None => HookPatch::Unchanged,
            Some(s) if s.is_empty() => HookPatch::Clear,
            Some(s) => HookPatch::Set(HookName::try_from(s)?),
        };
        Ok(Self {
            tag,
            requester_id,
            max_lease_ns,
            max_total_lease_ns,
            max_wait_ns,
            priority,
            max_active,
            default_webhook_url,
            default_sanctuary_supervisor,
            default_callback_name,
        })
    }
}

#[derive(Debug, Clone)]
pub struct TerminalEvent {
    pub request_id: String,
    pub state: String,
    pub data: Map<String, Value>,
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionNotice {
    pub event: String,
    pub trigger: String,
    pub lease_id: String,
    pub request_id: String,
    pub tag: String,
    pub resource_id: String,
    pub holder_id: Option<String>,
    pub fencing_token: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evicted_by: String,
    pub ended_at: String,
    pub ended_resource_state: String,
}

#[derive(Debug, Clone)]
pub struct PendingEvictionJob {
    pub id: i64,
    pub channel: String,
    pub target: String,
    pub attempts: i64,
    pub notice: EvictionNotice,
}

#[derive(Debug, Clone, Default)]
pub struct ResolvedAuthTarget {
    pub target_tag: String,
    pub owner_sub: String,
    pub found: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("storage unavailable")]
    StorageUnavailable,
    #[error("clock unavailable")]
    ClockUnavailable,
    #[error("invalid request")]
    InvalidRequest,
    #[error("startup error: {0}")]
    Startup(String),
}

impl StoreError {
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::ClockUnavailable => "clock_unavailable",
            Self::InvalidRequest => "invalid_request",
            Self::StorageUnavailable | Self::Startup(_) => "storage_unavailable",
        }
    }
}

/// Pinned storage & scheduling contract implemented by `Store` and mocked by transport tests.
pub trait LeaseStore: Send + Sync + 'static {
    fn acquire(&self, input: AcquireInput) -> StoreOutcome;
    fn add_resource_with_class(
        &self,
        tag: &str,
        class: Option<&str>,
        id: &str,
        mode: &str,
        requester_id: &str,
    ) -> StoreOutcome;
    fn set_resource(
        &self,
        operation: &str,
        id: &str,
        confirm_stopped: bool,
        requester_id: &str,
    ) -> StoreOutcome;
    fn configure_pool(&self, input: PoolPolicyInput) -> StoreOutcome;
    fn release(&self, lease_id: &str) -> StoreOutcome;
    fn renew(&self, lease_id: &str, duration_ns: i64, requester_id: Option<&str>) -> StoreOutcome;
    fn evict(&self, lease_id: &str, requester_id: &str, reason: &str) -> StoreOutcome;
    fn cancel(&self, request_id: &str) -> StoreOutcome;
    fn status(&self, request_id: Option<&str>, lease_id: Option<&str>) -> StoreOutcome;
    fn queue_status(&self, tag: Option<&str>) -> StoreOutcome;
    fn class_queue_status(&self, class: &str) -> StoreOutcome;
    fn service_status(&self) -> StoreOutcome;
    fn history(&self, limit: i64, before: Option<i64>) -> StoreOutcome;
    fn eviction_list(&self, lease_id: Option<&str>, limit: i64) -> StoreOutcome;
    fn grant_rbac(&self, subject: &str, role: &str, scope: &str, granted_by: &str) -> StoreOutcome;
    fn revoke_rbac(&self, subject: &str, role: &str, scope: &str, revoked_by: &str)
    -> StoreOutcome;
    fn rbac_list(&self, subject: Option<&str>, scope: Option<&str>) -> StoreOutcome;
    fn load_all_rbac_grants(&self) -> Result<Vec<Grant>, StoreError>;
    fn resolve_authorization_target(
        &self,
        op: &str,
        request_id: &str,
        data: &BTreeMap<String, Box<serde_json::value::RawValue>>,
    ) -> Result<ResolvedAuthTarget, StoreError>;
    fn ensure_bootstrap_admins(&self, subjects: &[String]) -> Result<(), StoreError>;
    fn event_snapshot(&self, request_id: &str)
    -> Result<(Option<TerminalEvent>, bool), StoreError>;
    fn subscribe_events(&self) -> broadcast::Receiver<TerminalEvent>;
    fn subscribe_changes(&self) -> watch::Receiver<u64>;
    fn run_scheduler_pass(&self) -> Result<Option<i64>, StoreError>;
    fn pending_eviction_jobs(&self) -> Result<Vec<PendingEvictionJob>, StoreError>;
    fn record_eviction_result(
        &self,
        id: i64,
        status: &str,
        attempts: i64,
        last_error_code: Option<&str>,
    ) -> Result<(), StoreError>;
}
