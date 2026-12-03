use std::collections::BTreeMap;

use haligward_lease_wire::Grant;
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

#[derive(Debug, Clone)]
pub struct AcquireInput {
    pub request_id: String,
    pub requester_id: String,
    pub tag: String,
    pub duration_ns: i64,
    pub wait_mode: String,
    pub wait_timeout_ns: Option<i64>,
    pub notify_webhook: Option<String>,
    pub notify_sanctuary_holder: Option<String>,
    pub notify_sanctuary_supervisor: Option<String>,
    pub notify_callback: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PoolPolicyInput {
    pub tag: String,
    pub requester_id: String,
    pub max_lease_ns: Option<i64>,
    pub max_total_lease_ns: Option<i64>,
    pub max_wait_ns: Option<i64>,
    pub priority: Option<i64>,
    pub max_active: Option<i64>,
    pub clear_max_active: bool,
    pub default_webhook_url: Option<String>,
    pub default_sanctuary_supervisor: Option<String>,
    pub default_callback_name: Option<String>,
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
    pub version: i32,
    pub event: String,
    pub trigger: String,
    pub lease_id: String,
    pub request_id: String,
    pub resource_id: String,
    pub tag: String,
    pub fencing_token: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub occurred_at: String,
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
    fn revoke_rbac(
        &self,
        subject: &str,
        role: &str,
        scope: &str,
        revoked_by: &str,
    ) -> StoreOutcome;
    fn rbac_list(&self, subject: Option<&str>, scope: Option<&str>) -> StoreOutcome;
    fn load_all_rbac_grants(&self) -> Result<Vec<Grant>, StoreError>;
    fn resolve_authorization_target(
        &self,
        op: &str,
        request_id: &str,
        data: &BTreeMap<String, Box<serde_json::value::RawValue>>,
    ) -> Result<ResolvedAuthTarget, StoreError>;
    fn ensure_bootstrap_admins(&self, subjects: &[String]) -> Result<(), StoreError>;
    fn event_snapshot(&self, request_id: &str) -> Result<(Option<TerminalEvent>, bool), StoreError>;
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
