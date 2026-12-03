use haligward_lease_core::LeaseAction;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRequest {
    pub version: i64,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    pub data: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireResponse {
    pub version: i64,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub state: String,
    pub data: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl WireResponse {
    pub fn ok(
        op: impl Into<String>,
        request_id: Option<String>,
        state: impl Into<String>,
        data: Map<String, Value>,
    ) -> Self {
        Self {
            version: 1,
            msg_type: "response".to_owned(),
            op: op.into(),
            request_id: request_id.filter(|s| !s.is_empty()),
            state: state.into(),
            data,
            code: None,
        }
    }

    pub fn err(
        op: impl Into<String>,
        request_id: Option<String>,
        code: impl Into<String>,
        data: Map<String, Value>,
    ) -> Self {
        Self {
            version: 1,
            msg_type: "response".to_owned(),
            op: op.into(),
            request_id: request_id.filter(|s| !s.is_empty()),
            state: "error".to_owned(),
            data,
            code: Some(code.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalEvent {
    pub version: i64,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub name: String,
    pub request_id: String,
    pub sequence: i64,
    pub data: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRecord {
    pub request_id: String,
    pub requester_id: Option<String>,
    pub legacy_unattributed: bool,
    pub tag: String,
    pub duration_ns: i64,
    pub wait_mode: String,
    pub wait_timeout_ns: Option<i64>,
    pub queue_sequence: Option<i64>,
    pub queued_at: Option<String>,
    pub wait_deadline_at: Option<String>,
    pub state: String,
    pub outcome_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub id: String,
    pub request_id: String,
    pub holder_id: Option<String>,
    pub legacy_unattributed: bool,
    pub tag: String,
    pub resource_id: String,
    pub state: String,
    pub duration_ns: i64,
    pub granted_at: String,
    pub hard_end_at: String,
    pub fencing_token: i64,
    pub ended_at: Option<String>,
    pub ended_resource_state: Option<String>,
    pub ended_fencing_token: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub id: String,
    pub tag: String,
    pub mode: String,
    pub state: String,
    pub fencing_token: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    pub tag: String,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatus {
    pub tag: String,
    pub mode: String,
    pub resources: Vec<ResourceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub queued_requests: i64,
    pub active_leases: i64,
    pub terminal_requests: i64,
    pub audit_rows: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolPolicyRecord {
    pub tag: String,
    pub max_lease_ns: i64,
    pub max_total_lease_ns: i64,
    pub max_wait_ns: i64,
    pub priority: i64,
    pub max_active: Option<i64>,
    pub default_webhook_url: Option<String>,
    pub default_sanctuary_supervisor: Option<String>,
    pub default_callback_name: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassActiveLease {
    pub holder_id: Option<String>,
    pub state: String,
    pub granted_at: String,
    pub hard_end_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassQueuedRequest {
    pub requester_id: Option<String>,
    pub state: String,
    pub queued_at: String,
    pub wait_deadline_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassQueueStatus {
    pub class: String,
    pub active_count: i64,
    pub queued_count: i64,
    pub oldest_queued_at: Option<String>,
    pub active_leases: Vec<ClassActiveLease>,
    pub queued_requests: Vec<ClassQueuedRequest>,
}

/// Exact 17-field allowlisted audit record (SPEC-001 HL-CORE-009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: i64,
    pub at: String,
    pub operation: String,
    pub actor_kind: String,
    pub actor_component: Option<String>,
    pub cause: Option<String>,
    pub cause_ref_kind: Option<String>,
    pub cause_ref_id: Option<String>,
    pub origin: Option<String>,
    pub request_id: Option<String>,
    pub requester_id: Option<String>,
    pub holder_id: Option<String>,
    pub legacy_unattributed: bool,
    pub target_id: Option<String>,
    pub result_code: String,
    pub from_state: Option<String>,
    pub to_state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionDeliveryRecord {
    pub id: i64,
    pub lease_id: String,
    pub request_id: String,
    pub trigger: String,
    pub channel: String,
    pub target: String,
    pub status: String,
    pub attempts: i64,
    pub last_error_code: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionNotice {
    pub event: String,
    pub trigger: String,
    pub lease_id: String,
    pub request_id: String,
    pub tag: String,
    pub resource_id: String,
    pub holder_id: Option<String>,
    pub fencing_token: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evicted_by: Option<String>,
    pub ended_at: String,
    pub ended_resource_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacGrantRecord {
    pub subject: String,
    pub role: String,
    pub scope: String,
    pub granted_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzAuthMeta {
    pub provider: String,
    pub seallink_enabled: bool,
    pub service_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
    pub ok: bool,
    pub auth: HealthzAuthMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthMethodsResponse {
    pub provider: String,
    pub token_enabled: bool,
    pub seallink_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<String>,
}

pub fn action_for_op(op: &str) -> Option<LeaseAction> {
    match op {
        "resource.add" => Some(LeaseAction::ResourceAdd),
        "resource.disable" => Some(LeaseAction::ResourceDisable),
        "resource.enable" => Some(LeaseAction::ResourceEnable),
        "resource.recover" => Some(LeaseAction::ResourceRecover),
        "pool.configure" => Some(LeaseAction::PoolConfigure),
        "lease.acquire" => Some(LeaseAction::LeaseAcquire),
        "lease.wait" => Some(LeaseAction::LeaseWait),
        "lease.renew" => Some(LeaseAction::LeaseRenew),
        "lease.cancel" => Some(LeaseAction::LeaseCancel),
        "lease.release" => Some(LeaseAction::LeaseRelease),
        "lease.evict" => Some(LeaseAction::LeaseEvict),
        "lease.status" => Some(LeaseAction::LeaseStatus),
        "service.status" => Some(LeaseAction::ServiceStatus),
        "queue.status" => Some(LeaseAction::QueueStatus),
        "audit.list" => Some(LeaseAction::AuditList),
        "eviction.list" => Some(LeaseAction::EvictionList),
        "rbac.grant" => Some(LeaseAction::RbacGrant),
        "rbac.revoke" => Some(LeaseAction::RbacRevoke),
        "rbac.list" => Some(LeaseAction::RbacList),
        _ => None,
    }
}

pub fn known_operation(op: &str) -> bool {
    action_for_op(op).is_some()
}

pub fn is_key_operation(op: &str) -> bool {
    matches!(op, "lease.acquire" | "lease.wait" | "lease.cancel")
}

pub fn op_accepts_requester_id(op: &str) -> bool {
    matches!(
        op,
        "lease.acquire"
            | "lease.renew"
            | "lease.evict"
            | "resource.add"
            | "resource.disable"
            | "resource.enable"
            | "resource.recover"
            | "pool.configure"
            | "rbac.grant"
            | "rbac.revoke"
    )
}
