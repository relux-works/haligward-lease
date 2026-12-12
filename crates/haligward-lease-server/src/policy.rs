//! Dynamic pool policy persistence over class and global defaults.
use haligward_lease_core::{
    CoreError, DEFAULT_MAX_LEASE_NS, DEFAULT_MAX_WAIT_NS, MaxActiveCap, MaxActivePatch,
    NonNegativeI64, PoolPolicyBounds, PositiveI64, parse_max_active_cap, validate_pool_policy,
};
use haligward_lease_wire::{PoolPolicyRecord, core_error_code};
use rusqlite::{Connection, params};
use serde_json::json;

use crate::store::{Audit, Data, Result, Store, audit, decode, number, ok, one, outcome, rows};
use crate::store_api::{HookPatch, PoolPolicyInput, StoreError, StoreOutcome};

pub(crate) fn effective(
    db: &Connection,
    tag: &str,
    class: Option<&str>,
) -> Result<PoolPolicyRecord> {
    let mut policy = PoolPolicyRecord {
        tag: tag.to_owned(),
        max_lease_ns: DEFAULT_MAX_LEASE_NS,
        max_total_lease_ns: 4 * DEFAULT_MAX_LEASE_NS,
        max_wait_ns: DEFAULT_MAX_WAIT_NS,
        priority: 0,
        max_active: None,
        default_webhook_url: None,
        default_sanctuary_supervisor: None,
        default_callback_name: None,
        updated_by: String::new(),
        updated_at: String::new(),
    };
    if let Some(class) = class {
        let row = class_policy(db, class)?;
        policy.max_lease_ns = number(&row, "max_lease_ns")?;
        policy.max_total_lease_ns = policy
            .max_lease_ns
            .checked_mul(4)
            .ok_or(StoreError::StorageUnavailable)?;
        policy.priority = number(&row, "priority")?;
        policy.max_active = Some(number(&row, "max_active")?);
    }
    if let Some(row) = rows(db, "SELECT * FROM pool_policies WHERE tag=?", [tag])?.pop() {
        policy = decode(row)?;
    }
    validate_bounds(&policy).map_err(|_| StoreError::StorageUnavailable)?;
    Ok(policy)
}
pub(crate) fn class_policy(db: &Connection, class: &str) -> Result<Data> {
    let row = one(db, "SELECT * FROM lease_classes WHERE class=?", [class])?;
    if !haligward_lease_wire::valid_lease_class(class)
        || number(&row, "priority")? < 0
        || number(&row, "max_active")? < 1
        || number(&row, "max_lease_ns")? <= 0
    {
        return Err(StoreError::StorageUnavailable);
    }
    Ok(row)
}
fn validate_bounds(p: &PoolPolicyRecord) -> std::result::Result<(), CoreError> {
    validate_pool_policy(PoolPolicyBounds {
        max_lease_ns: p.max_lease_ns,
        max_total_lease_ns: p.max_total_lease_ns,
        max_wait_ns: p.max_wait_ns,
        priority: NonNegativeI64::value(NonNegativeI64::parse(p.priority)?),
        has_max_active: p.max_active.is_some(),
        max_active: p.max_active.unwrap_or(0),
    })
}
pub(crate) fn pool_class(db: &Connection, tag: &str) -> Result<Option<String>> {
    let row = one(db, "SELECT class FROM pools WHERE tag=?", [tag])?;
    Ok(row
        .get("class")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned))
}
pub(crate) fn pool_active_and_cap(
    db: &Connection,
    tag: &str,
    class: Option<&str>,
) -> Result<(i64, MaxActiveCap)> {
    let policy = effective(db, tag, class)?;
    let cap = parse_max_active_cap(policy.max_active.is_some(), policy.max_active.unwrap_or(0))
        .map_err(|_| StoreError::StorageUnavailable)?;
    let active: i64 = db.query_row(
        "SELECT COUNT(*) FROM leases l JOIN resources r ON r.id=l.resource_id WHERE r.tag=? AND l.state='active'",
        [tag],
        |r| r.get(0),
    )?;
    Ok((active, cap))
}
pub(crate) fn configure(store: &Store, input: PoolPolicyInput) -> StoreOutcome {
    let tag = input.tag.as_str();
    let requester = input.requester_id.as_str();
    outcome(store.transaction(true, |db,sample,events| {
        if rows(db,"SELECT tag FROM pools WHERE tag=?",[tag])?.is_empty() { return Ok(StoreOutcome::error("unknown_tag")); }
        let class = pool_class(db,tag)?;
        let mut p = effective(db,tag,class.as_deref())?;
        if let Some(n) = input.max_lease_ns { p.max_lease_ns = n; }
        if let Some(n) = input.max_total_lease_ns { p.max_total_lease_ns = n; }
        if let Some(n) = input.max_wait_ns { p.max_wait_ns = n; }
        if let Some(n) = input.priority { p.priority = n; }
        match input.max_active {
            MaxActivePatch::Clear => p.max_active = None,
            MaxActivePatch::Set(limit) => p.max_active = Some(PositiveI64::value(limit)),
            MaxActivePatch::Unchanged => {}
        }
        match &input.default_webhook_url {
            HookPatch::Unchanged => {}
            HookPatch::Clear => p.default_webhook_url = None,
            HookPatch::Set(value) => p.default_webhook_url = Some(value.as_str().to_owned()),
        }
        match &input.default_sanctuary_supervisor {
            HookPatch::Unchanged => {}
            HookPatch::Clear => p.default_sanctuary_supervisor = None,
            HookPatch::Set(value) => {
                p.default_sanctuary_supervisor = Some(value.as_str().to_owned())
            }
        }
        match &input.default_callback_name {
            HookPatch::Unchanged => {}
            HookPatch::Clear => p.default_callback_name = None,
            HookPatch::Set(value) => p.default_callback_name = Some(value.as_str().to_owned()),
        }
        if input.max_total_lease_ns.is_none() && p.max_total_lease_ns < p.max_lease_ns { p.max_total_lease_ns = p.max_lease_ns; }
        if let Err(e) = validate_bounds(&p) { return Ok(StoreOutcome::error(core_error_code(e))); }
        p.updated_by = requester.to_owned();
        p.updated_at = sample.wall_timestamp()?;
        db.execute("INSERT INTO pool_policies VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tag) DO UPDATE SET max_lease_ns=excluded.max_lease_ns,max_total_lease_ns=excluded.max_total_lease_ns,max_wait_ns=excluded.max_wait_ns,priority=excluded.priority,max_active=excluded.max_active,default_webhook_url=excluded.default_webhook_url,default_sanctuary_supervisor=excluded.default_sanctuary_supervisor,default_callback_name=excluded.default_callback_name,updated_by=excluded.updated_by,updated_at=excluded.updated_at",params![p.tag,p.max_lease_ns,p.max_total_lease_ns,p.max_wait_ns,p.priority,p.max_active,p.default_webhook_url,p.default_sanctuary_supervisor,p.default_callback_name,p.updated_by,p.updated_at])?;
        audit(db,sample,Audit { operation:"pool.configure",request_id:None,caller:Some(requester),cause:None,target:tag,code:"ok",from:None,to:Some("configured") })?;
        crate::scheduler::schedule_queued(db,sample,events)?;
        Ok(ok("configured",json!({"policy":p})))
    }))
}
