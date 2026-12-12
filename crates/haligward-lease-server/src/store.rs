//! Transactional SQLite implementation of the transport-independent store contract.
use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use haligward_lease_core::{
    FencingToken, LeaseFencingToken, PoolMode, ResourceSnapshot, ResourceState,
};
use haligward_lease_wire::{Grant, LeaseRecord, RequestRecord, ResourceRecord};
use rand::RngCore;
use rusqlite::{Connection, Params, TransactionBehavior, params, types::ValueRef};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use tokio::sync::{broadcast, watch};

use crate::clock::{Clock, ClockError, ClockSample, read_clock_sample};
use crate::config::ServerConfig;
use crate::notify::Notifier;
use crate::store_api::{
    AcquireInput, LeaseStore, PendingEvictionJob, PoolPolicyInput, ResolvedAuthTarget, StoreError,
    StoreOutcome, TerminalEvent,
};

pub(crate) type Result<T> = std::result::Result<T, StoreError>;
pub(crate) type Data = Map<String, Value>;

impl From<rusqlite::Error> for StoreError {
    fn from(_: rusqlite::Error) -> Self {
        Self::StorageUnavailable
    }
}
impl From<ClockError> for StoreError {
    fn from(_: ClockError) -> Self {
        Self::ClockUnavailable
    }
}
impl From<crate::schema::SchemaError> for StoreError {
    fn from(_: crate::schema::SchemaError) -> Self {
        Self::Startup("state_incompatible".into())
    }
}
impl From<serde_json::Error> for StoreError {
    fn from(_: serde_json::Error) -> Self {
        Self::StorageUnavailable
    }
}

pub(crate) fn new_id() -> Result<String> {
    let mut bytes = [0; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| StoreError::StorageUnavailable)?;
    Ok(hex::encode(bytes))
}

pub(crate) fn rows(db: &Connection, sql: &str, args: impl Params) -> Result<Vec<Data>> {
    let mut stmt = db.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let mut cursor = stmt.query(args)?;
    let mut out = Vec::new();
    while let Some(row) = cursor.next()? {
        let mut data = Map::new();
        for (index, name) in names.iter().enumerate() {
            let value = match row.get_ref(index)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) if name == "legacy_unattributed" => Value::Bool(n == 1),
                ValueRef::Integer(n) => json!(n),
                ValueRef::Text(bytes) => Value::String(
                    std::str::from_utf8(bytes)
                        .map_err(|_| StoreError::StorageUnavailable)?
                        .to_owned(),
                ),
                _ => return Err(StoreError::StorageUnavailable),
            };
            data.insert(name.clone(), value);
        }
        out.push(data);
    }
    Ok(out)
}
pub(crate) fn one(db: &Connection, sql: &str, args: impl Params) -> Result<Data> {
    let mut result = rows(db, sql, args)?;
    if result.len() != 1 {
        return Err(StoreError::StorageUnavailable);
    }
    result.pop().ok_or(StoreError::StorageUnavailable)
}
pub(crate) fn decode<T: DeserializeOwned>(row: Data) -> Result<T> {
    Ok(serde_json::from_value(Value::Object(row))?)
}
pub(crate) fn string<'a>(row: &'a Data, key: &str) -> Result<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .ok_or(StoreError::StorageUnavailable)
}
pub(crate) fn number(row: &Data, key: &str) -> Result<i64> {
    row.get(key)
        .and_then(Value::as_i64)
        .ok_or(StoreError::StorageUnavailable)
}
pub(crate) fn object(value: Value) -> Data {
    match value {
        Value::Object(data) => data,
        _ => Map::new(),
    }
}
pub(crate) fn ok(state: &str, data: Value) -> StoreOutcome {
    StoreOutcome::ok(state, object(data))
}
pub(crate) fn outcome(result: Result<StoreOutcome>) -> StoreOutcome {
    result.unwrap_or_else(|e| StoreOutcome::error(e.wire_code()))
}

#[derive(Deserialize)]
pub(crate) struct Request {
    #[serde(flatten)]
    pub record: RequestRecord,
    pub class: Option<String>,
    pub class_queue_sequence: Option<i64>,
    pub queue_boot_session_id: Option<String>,
    pub queue_started_monotonic_ns: Option<i64>,
    pub wait_deadline_monotonic_ns: Option<i64>,
}
impl Deref for Request {
    type Target = RequestRecord;
    fn deref(&self) -> &Self::Target {
        &self.record
    }
}
#[derive(Deserialize)]
pub(crate) struct Lease {
    #[serde(flatten)]
    pub record: LeaseRecord,
    pub boot_session_id: String,
    pub granted_monotonic_ns: i64,
    pub hard_end_monotonic_ns: i64,
}
impl Deref for Lease {
    type Target = LeaseRecord;
    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

pub(crate) fn request(db: &Connection, id: &str) -> Result<Option<Request>> {
    rows(db, "SELECT * FROM requests WHERE request_id=?", [id])?
        .pop()
        .map(decode)
        .transpose()
}
pub(crate) fn lease(db: &Connection, id: &str) -> Result<Option<Lease>> {
    rows(
        db,
        "SELECT l.*,r.tag FROM leases l JOIN resources r ON r.id=l.resource_id WHERE l.id=?",
        [id],
    )?
    .pop()
    .map(|row| {
        let item: Lease = decode(row)?;
        LeaseFencingToken::parse(item.fencing_token).map_err(|_| StoreError::StorageUnavailable)?;
        Ok(item)
    })
    .transpose()
}
pub(crate) fn resource(db: &Connection, id: &str) -> Result<Option<ResourceRecord>> {
    rows(db, "SELECT r.id,r.tag,p.mode,r.state,r.fencing_token FROM resources r JOIN pools p ON p.tag=r.tag WHERE r.id=?", [id])?.pop().map(decode).transpose()
}
pub(crate) fn resource_snapshot(r: &ResourceRecord) -> Result<ResourceSnapshot> {
    let mode = match r.mode.as_str() {
        "manual" => PoolMode::Manual,
        "command" => PoolMode::Command,
        _ => return Err(StoreError::StorageUnavailable),
    };
    let state = match r.state.as_str() {
        "available" => ResourceState::Available,
        "leased" => ResourceState::Leased,
        "disabled" => ResourceState::Disabled,
        "cleanup_pending" => ResourceState::CleanupPending,
        "quarantined" => ResourceState::Quarantined,
        _ => return Err(StoreError::StorageUnavailable),
    };
    Ok(ResourceSnapshot {
        mode,
        state,
        fencing_token: FencingToken::value(
            FencingToken::parse(r.fencing_token).map_err(|_| StoreError::StorageUnavailable)?,
        ),
    })
}
pub(crate) fn resource_state(state: ResourceState) -> &'static str {
    match state {
        ResourceState::Available => "available",
        ResourceState::Leased => "leased",
        ResourceState::Disabled => "disabled",
        ResourceState::CleanupPending => "cleanup_pending",
        ResourceState::Quarantined => "quarantined",
    }
}

pub(crate) fn request_result(db: &Connection, id: &str) -> Result<Data> {
    let req = request(db, id)?.ok_or(StoreError::StorageUnavailable)?;
    let ids = rows(db, "SELECT id FROM leases WHERE request_id=?", [id])?;
    let Some(row) = ids.first() else {
        return Ok(object(
            json!({"request":req.record,"lease":null,"resource":null}),
        ));
    };
    let item = lease(db, string(row, "id")?)?.ok_or(StoreError::StorageUnavailable)?;
    let mut res = resource(db, &item.resource_id)?.ok_or(StoreError::StorageUnavailable)?;
    if item.state != "active" {
        res.state = item
            .ended_resource_state
            .clone()
            .ok_or(StoreError::StorageUnavailable)?;
        res.fencing_token = item
            .ended_fencing_token
            .ok_or(StoreError::StorageUnavailable)?;
    }
    Ok(object(
        json!({"request":req.record,"lease":item.record,"resource":res}),
    ))
}

/// Audit context makes caller identity and causal links explicit at every write.
pub(crate) struct Audit<'a> {
    pub operation: &'a str,
    pub request_id: Option<&'a str>,
    pub caller: Option<&'a str>,
    pub cause: Option<(&'a str, &'a str, &'a str)>,
    pub target: &'a str,
    pub code: &'a str,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
}
pub(crate) fn audit(db: &Connection, sample: &ClockSample, a: Audit<'_>) -> Result<()> {
    let mut requester = None;
    let mut holder = None;
    let mut legacy = false;
    if let Some(id) = a.request_id {
        let req = request(db, id)?.ok_or(StoreError::StorageUnavailable)?;
        requester = req.requester_id.clone();
        legacy = req.legacy_unattributed;
        if let Some(row) = rows(
            db,
            "SELECT holder_id,legacy_unattributed FROM leases WHERE request_id=?",
            [id],
        )?
        .first()
        {
            holder = row
                .get("holder_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            legacy |= row.get("legacy_unattributed") == Some(&Value::Bool(true));
        }
    }
    if let Some(caller) = a.caller {
        requester = Some(caller.to_owned());
        if legacy {
            holder = None;
        }
        legacy = false;
    }
    let (kind, component, cause, ref_kind, ref_id) = match a.cause {
        Some((cause, kind, id)) => {
            // Preserve auditability for legacy pre-128-byte resource IDs without violating
            // the schema's `length(CAST(cause_ref_id AS BLOB)) BETWEEN 1 AND 128` CHECK.
            let (rk, ri) = if !id.is_empty() && id.len() <= 128 {
                (Some(kind), Some(id))
            } else {
                (None, None)
            };
            ("system", Some("scheduler"), Some(cause), rk, ri)
        }
        None => ("caller", None, None, None, None),
    };
    db.execute("INSERT INTO audit(at,operation,actor_kind,actor_component,cause,cause_ref_kind,cause_ref_id,origin,request_id,requester_id,holder_id,legacy_unattributed,target_id,result_code,from_state,to_state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![sample.wall_timestamp()?,a.operation,kind,component,cause,ref_kind,ref_id,legacy.then_some("pre_v3"),a.request_id,requester,holder,legacy,a.target,a.code,a.from,a.to])?;
    Ok(())
}

/// A synchronous store: SQLite and notification ordering are serialized; hook
/// delivery happens separately and never retains this mutex across an await.
pub struct Store {
    db: Mutex<Connection>,
    clock: Arc<dyn Clock>,
    notifier: Notifier,
}
impl Store {
    pub fn open(config: &ServerConfig, clock: Arc<dyn Clock>) -> Result<Self> {
        let db = crate::storage::open_database(config, clock.as_ref())?;
        Ok(Self {
            db: Mutex::new(db),
            clock,
            notifier: Notifier::new(),
        })
    }
    pub(crate) fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut db = self.db.lock().map_err(|_| StoreError::StorageUnavailable)?;
        let tx = db.transaction()?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok(result)
    }
    pub(crate) fn transaction<T>(
        &self,
        schedule: bool,
        f: impl FnOnce(&Connection, &ClockSample, &mut Vec<TerminalEvent>) -> Result<T>,
    ) -> Result<T> {
        let mut db = self.db.lock().map_err(|_| StoreError::StorageUnavailable)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Sample after acquiring SQLite's writer lock, including cross-process contention.
        let sample = read_clock_sample(self.clock.as_ref())?;
        let before = tx.total_changes();
        let mut events = Vec::new();
        if schedule {
            crate::scheduler::schedule(&tx, &sample, "scheduler", &mut events)?;
        }
        let result = f(&tx, &sample, &mut events)?;
        let changed = tx.total_changes() != before;
        tx.commit()?;
        self.notifier.publish(events, changed);
        Ok(result)
    }
    pub(crate) fn sample(&self) -> Result<ClockSample> {
        Ok(read_clock_sample(self.clock.as_ref())?)
    }
}

impl LeaseStore for Store {
    fn acquire(&self, input: AcquireInput) -> StoreOutcome {
        crate::scheduler::acquire(self, input)
    }
    fn add_resource_with_class(
        &self,
        tag: &str,
        class: Option<&str>,
        id: &str,
        mode: &str,
        requester_id: &str,
    ) -> StoreOutcome {
        crate::lifecycle::add_resource(self, tag, class, id, mode, requester_id)
    }
    fn set_resource(
        &self,
        operation: &str,
        id: &str,
        confirm_stopped: bool,
        requester_id: &str,
    ) -> StoreOutcome {
        crate::lifecycle::set_resource(self, operation, id, confirm_stopped, requester_id)
    }
    fn configure_pool(&self, input: PoolPolicyInput) -> StoreOutcome {
        crate::policy::configure(self, input)
    }
    fn release(&self, lease_id: &str) -> StoreOutcome {
        crate::lifecycle::release(self, lease_id)
    }
    fn renew(&self, lease_id: &str, duration_ns: i64, requester_id: Option<&str>) -> StoreOutcome {
        crate::lifecycle::renew(self, lease_id, duration_ns, requester_id)
    }
    fn evict(&self, lease_id: &str, requester_id: &str, reason: &str) -> StoreOutcome {
        crate::lifecycle::evict(self, lease_id, requester_id, reason)
    }
    fn cancel(&self, request_id: &str) -> StoreOutcome {
        crate::lifecycle::cancel(self, request_id)
    }
    fn status(&self, request_id: Option<&str>, lease_id: Option<&str>) -> StoreOutcome {
        outcome(self.read(|db| {
            if let Some(id) = request_id.filter(|s| !s.is_empty()) {
                let Some(req) = request(db, id)? else {
                    return Ok(StoreOutcome::error("unknown_request"));
                };
                return Ok(StoreOutcome::ok(&req.state, request_result(db, id)?));
            }
            let Some(item) = lease(db, lease_id.unwrap_or(""))? else {
                return Ok(StoreOutcome::error("unknown_lease"));
            };
            Ok(StoreOutcome::ok(
                &item.state,
                request_result(db, &item.request_id)?,
            ))
        }))
    }
    fn queue_status(&self, tag: Option<&str>) -> StoreOutcome {
        crate::scheduler::queue_status(self, tag.unwrap_or(""))
    }
    fn class_queue_status(&self, class: &str) -> StoreOutcome {
        crate::scheduler::class_queue_status(self, class)
    }
    fn service_status(&self) -> StoreOutcome {
        outcome(self.read(|db| {
            let settings = one(db, "SELECT schema_version,owner_uid,max_lease_ns AS max_lease_duration_ns,max_wait_ns AS max_wait_timeout_ns FROM settings", [])?;
            let mut pools = rows(db, "SELECT tag,mode FROM pools ORDER BY tag COLLATE BINARY", [])?;
            for pool in &mut pools {
                let resources = rows(db, "SELECT r.id,r.tag,p.mode,r.state,r.fencing_token FROM resources r JOIN pools p ON p.tag=r.tag WHERE r.tag=? ORDER BY r.id COLLATE BINARY", [string(pool, "tag")?])?;
                pool.insert("resources".to_owned(), json!(resources));
            }
            let counts = one(db, "SELECT COALESCE(SUM(state='queued'),0) AS queued_requests,COALESCE(SUM(state='leased'),0) AS active_leases,COALESCE(SUM(state IN ('released','expired','evicted','cancelled','timed_out','refused')),0) AS terminal_requests,(SELECT COUNT(*) FROM audit) AS audit_rows FROM requests", [])?;
            let mut data = settings;
            data.insert("pools".to_owned(), json!(pools));
            data.insert("counts".to_owned(), json!(counts));
            Ok(StoreOutcome::ok("ok", data))
        }))
    }
    fn history(&self, limit: i64, before: Option<i64>) -> StoreOutcome {
        if !(1..=100).contains(&limit) || !before.is_none_or(|b| b > 0) {
            return StoreOutcome::error("invalid_request");
        }
        outcome(self.read(|db| {
            let mut entries = rows(db, "SELECT * FROM audit WHERE (?1 IS NULL OR sequence<?1) ORDER BY sequence DESC LIMIT ?2", params![before,limit])?;
            entries.reverse();
            Ok(ok("ok", json!({"entries":entries})))
        }))
    }
    fn eviction_list(&self, lease_id: Option<&str>, limit: i64) -> StoreOutcome {
        if !(1..=100).contains(&limit)
            || !lease_id.is_none_or(|id| !id.is_empty() && haligward_lease_wire::valid_lease_id(id))
        {
            return StoreOutcome::error("invalid_request");
        }
        outcome(self.read(|db| {
            let deliveries = rows(db, "SELECT * FROM eviction_deliveries WHERE (?1 IS NULL OR lease_id=?1) ORDER BY id DESC LIMIT ?2", params![lease_id,limit])?;
            Ok(ok("ok", json!({"deliveries":deliveries})))
        }))
    }
    fn grant_rbac(&self, subject: &str, role: &str, scope: &str, granted_by: &str) -> StoreOutcome {
        crate::rbac::grant(self, subject, role, scope, granted_by)
    }
    fn revoke_rbac(
        &self,
        subject: &str,
        role: &str,
        scope: &str,
        revoked_by: &str,
    ) -> StoreOutcome {
        crate::rbac::revoke(self, subject, role, scope, revoked_by)
    }
    fn rbac_list(&self, subject: Option<&str>, scope: Option<&str>) -> StoreOutcome {
        crate::rbac::list(self, subject, scope)
    }
    fn load_all_rbac_grants(&self) -> Result<Vec<Grant>> {
        self.read(|db| crate::rbac::load(db, None, None))
    }
    fn resolve_authorization_target(
        &self,
        op: &str,
        request_id: &str,
        data: &BTreeMap<String, Box<serde_json::value::RawValue>>,
    ) -> Result<ResolvedAuthTarget> {
        crate::rbac::resolve(self, op, request_id, data)
    }
    fn ensure_bootstrap_admins(&self, subjects: &[String]) -> Result<()> {
        crate::rbac::bootstrap(self, subjects)
    }
    fn event_snapshot(&self, request_id: &str) -> Result<(Option<TerminalEvent>, bool)> {
        self.read(|db| crate::notify::snapshot(db, request_id))
    }
    fn subscribe_events(&self) -> broadcast::Receiver<TerminalEvent> {
        self.notifier.events.subscribe()
    }
    fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.notifier.changes.subscribe()
    }
    fn run_scheduler_pass(&self) -> Result<Option<i64>> {
        self.transaction(true, |db, sample, _| {
            let deadline: Option<i64> = db.query_row("SELECT MIN(deadline) FROM (SELECT hard_end_monotonic_ns AS deadline FROM leases WHERE state='active' UNION ALL SELECT wait_deadline_monotonic_ns FROM requests WHERE state='queued')", [], |r| r.get(0))?;
            Ok(deadline.map(|n| n.saturating_sub(sample.monotonic_ns).max(0)))
        })
    }
    fn pending_eviction_jobs(&self) -> Result<Vec<PendingEvictionJob>> {
        self.read(crate::lifecycle::pending_jobs)
    }
    fn record_eviction_result(
        &self,
        id: i64,
        status: &str,
        attempts: i64,
        last_error_code: Option<&str>,
    ) -> Result<()> {
        if !matches!(
            (status, last_error_code),
            ("delivered", None)
                | (
                    "failed",
                    Some(
                        "http_status"
                            | "connect_failed"
                            | "timeout"
                            | "exec_failed"
                            | "unconfigured"
                    )
                )
        ) || attempts < 1
        {
            return Err(StoreError::InvalidRequest);
        }
        // Delivery must still be recorded if the injected clock becomes unavailable.
        let mut db = self.db.lock().map_err(|_| StoreError::StorageUnavailable)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let at = self
            .sample()
            .and_then(|s| Ok(s.wall_timestamp()?))
            .or_else(|_| {
                crate::clock::system_time_to_rfc3339(std::time::SystemTime::now())
                    .map_err(StoreError::from)
            })?;
        tx.execute("UPDATE eviction_deliveries SET status=?,attempts=?,last_error_code=?,updated_at=? WHERE id=? AND status='pending'", params![status,attempts,last_error_code,at,id])?;
        tx.commit()?;
        Ok(())
    }
}
