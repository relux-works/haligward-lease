//! Resource and lease lifecycle mutations, with pure transitions delegated to core.
use haligward_lease_core::{
    BootEpochMatch, CoreError, LeaseState, RenewInput, RequestState, StopConfirmation,
    check_renew_duration_positive, disable_resource, enable_resource, end_resource_lease,
    evaluate_cancel_with_outcome, evaluate_evict, evaluate_release, evaluate_renew,
    recover_resource,
};
use haligward_lease_wire::{
    core_error_code, mapped_lease_class, parse_core_error_code, valid_lease_class,
    valid_printable_reason, valid_requester_id, valid_tag_or_resource_id,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::clock::ClockSample;
use crate::notify::push_event;
use crate::policy;
use crate::scheduler::schedule_queued;
use crate::store::*;
use crate::store_api::{EvictionNotice, PendingEvictionJob, StoreError, StoreOutcome};

pub(crate) fn add_resource(
    store: &Store,
    tag: &str,
    class: Option<&str>,
    id: &str,
    mode: &str,
    caller: &str,
) -> StoreOutcome {
    if !valid_requester_id(caller) {
        return StoreOutcome::error("invalid_requester_id");
    }
    if !valid_tag_or_resource_id(tag) {
        return StoreOutcome::error("invalid_tag");
    }
    if !valid_tag_or_resource_id(id) {
        return StoreOutcome::error("invalid_resource_id");
    }
    let class = class.filter(|s| !s.is_empty());
    if class.is_some_and(|c| !valid_lease_class(c) || mode != "manual")
        || mapped_lease_class(tag)
            .is_some_and(|mapped| mode != "manual" || class.is_some_and(|c| c != mapped))
    {
        return StoreOutcome::error("invalid_request");
    }
    outcome(store.transaction(true, |db, sample, events| {
        if resource(db, id)?.is_some() {
            return Ok(StoreOutcome::error("duplicate_resource_id"));
        }
        let pool = rows(db, "SELECT mode,class FROM pools WHERE tag=?", [tag])?.pop();
        let effective_class = if let Some(pool) = &pool {
            if string(pool, "mode")? != mode {
                return Ok(StoreOutcome::error("pool_mode_mismatch"));
            }
            let stored = pool.get("class").and_then(Value::as_str);
            if class.is_some() && class != stored {
                return Ok(StoreOutcome::error("invalid_request"));
            }
            stored
        } else {
            class.or_else(|| mapped_lease_class(tag))
        };
        let at = sample.wall_timestamp()?;
        if pool.is_none() {
            db.execute(
                "INSERT INTO pools VALUES(?,?,?,1,?)",
                params![tag, effective_class, mode, at],
            )?;
        }
        db.execute(
            "INSERT INTO resources VALUES(?,?,'available',0,?,?)",
            params![id, tag, at, at],
        )?;
        audit(
            db,
            sample,
            Audit {
                operation: "resource.add",
                request_id: None,
                caller: Some(caller),
                cause: None,
                target: id,
                code: "ok",
                from: None,
                to: Some("available"),
            },
        )?;
        schedule_queued(db, sample, events)?;
        let added = resource(db, id)?;
        Ok(ok(
            "added",
            json!({"pool":{"tag":tag,"mode":mode},"resource":added}),
        ))
    }))
}
pub(crate) fn set_resource(
    store: &Store,
    op: &str,
    id: &str,
    confirm: bool,
    caller: &str,
) -> StoreOutcome {
    if !valid_requester_id(caller) {
        return StoreOutcome::error("invalid_requester_id");
    }
    if !valid_tag_or_resource_id(id) {
        return StoreOutcome::error("invalid_resource_id");
    }
    outcome(store.transaction(true, |db, sample, events| {
        let Some(res) = resource(db, id)? else {
            return Ok(StoreOutcome::error("unknown_resource"));
        };
        let snapshot = resource_snapshot(&res)?;
        let confirmation = if confirm {
            StopConfirmation::Confirmed
        } else {
            StopConfirmation::Unconfirmed
        };
        let (state, result) = match op {
            "resource.disable" => ("disabled", disable_resource(snapshot)),
            "resource.enable" => ("enabled", enable_resource(snapshot)),
            "resource.recover" => ("recovered", recover_resource(snapshot, confirmation)),
            _ => return Ok(StoreOutcome::error("unknown_operation")),
        };
        let next = match result {
            Ok(next) => next,
            Err(e) => return Ok(StoreOutcome::error(core_error_code(e))),
        };
        let target = resource_state(next.state);
        if target != res.state {
            db.execute(
                "UPDATE resources SET state=?,updated_at=? WHERE id=?",
                params![target, sample.wall_timestamp()?, id],
            )?;
            audit(
                db,
                sample,
                Audit {
                    operation: op,
                    request_id: None,
                    caller: Some(caller),
                    cause: None,
                    target: id,
                    code: "ok",
                    from: Some(&res.state),
                    to: Some(target),
                },
            )?;
            schedule_queued(db, sample, events)?;
        }
        let updated = resource(db, id)?;
        Ok(ok(state, json!({"resource":updated})))
    }))
}
fn lease_state(state: &str) -> Result<LeaseState> {
    match state {
        "active" => Ok(LeaseState::Active),
        "released" => Ok(LeaseState::Released),
        "expired" => Ok(LeaseState::Expired),
        "evicted" => Ok(LeaseState::Evicted),
        _ => Err(StoreError::StorageUnavailable),
    }
}
fn lease_state_name(state: LeaseState) -> &'static str {
    match state {
        LeaseState::Active => "active",
        LeaseState::Released => "released",
        LeaseState::Expired => "expired",
        LeaseState::Evicted => "evicted",
    }
}
pub(crate) fn end_lease(
    db: &Connection,
    sample: &ClockSample,
    item: &Lease,
    terminal: &str,
    operation: &str,
    cause: Option<&str>,
) -> Result<()> {
    if item.state != "active" {
        return Err(StoreError::StorageUnavailable);
    }
    let res = resource(db, &item.resource_id)?.ok_or(StoreError::StorageUnavailable)?;
    let next =
        end_resource_lease(resource_snapshot(&res)?).map_err(|_| StoreError::StorageUnavailable)?;
    let resource_state = resource_state(next.state);
    let code = match terminal {
        "released" => "lease_released",
        "expired" => "lease_expired",
        "evicted" => "lease_evicted",
        _ => return Err(StoreError::StorageUnavailable),
    };
    let at = sample.wall_timestamp()?;
    db.execute("UPDATE leases SET state=?,ended_at=?,ended_resource_state=?,ended_fencing_token=? WHERE id=? AND state='active'",params![terminal,at,resource_state,item.fencing_token,item.id])?;
    db.execute("UPDATE requests SET state=?,outcome_code=?,updated_at=? WHERE request_id=? AND state='leased'",params![terminal,code,at,item.request_id])?;
    db.execute(
        "UPDATE resources SET state=?,updated_at=? WHERE id=? AND state='leased'",
        params![resource_state, at, item.resource_id],
    )?;
    for (target, from, to) in [
        (item.id.as_str(), "active", terminal),
        (item.request_id.as_str(), "leased", terminal),
        (item.resource_id.as_str(), "leased", resource_state),
    ] {
        audit(
            db,
            sample,
            Audit {
                operation,
                request_id: Some(&item.request_id),
                caller: None,
                cause: cause.map(|c| (c, "lease", item.id.as_str())),
                target,
                code,
                from: Some(from),
                to: Some(to),
            },
        )?;
    }
    Ok(())
}
pub(crate) fn release(store: &Store, id: &str) -> StoreOutcome {
    outcome(store.transaction(true, |db, sample, events| {
        let Some(item) = lease(db, id)? else {
            return Ok(StoreOutcome::error("unknown_lease"));
        };
        let epoch = if item.boot_session_id == sample.boot_session_id {
            BootEpochMatch::SameBoot
        } else {
            BootEpochMatch::BootChanged
        };
        let next = evaluate_release(
            lease_state(&item.state)?,
            epoch,
            sample.monotonic_ns,
            item.hard_end_monotonic_ns,
        );
        let state = lease_state_name(next);
        if item.state == "active" {
            end_lease(db, sample, &item, state, "lease.release", None)?;
        }
        let data = request_result(db, &item.request_id)?;
        schedule_queued(db, sample, events)?;
        Ok(StoreOutcome::ok(state, data))
    }))
}
pub(crate) fn evict(store: &Store, id: &str, caller: &str, reason: &str) -> StoreOutcome {
    if !valid_requester_id(caller) || (!reason.is_empty() && !valid_printable_reason(reason)) {
        return StoreOutcome::error("invalid_request");
    }
    outcome(store.transaction(true, |db, sample, events| {
        let Some(item) = lease(db, id)? else {
            return Ok(StoreOutcome::error("unknown_lease"));
        };
        let epoch = if item.boot_session_id == sample.boot_session_id {
            BootEpochMatch::SameBoot
        } else {
            BootEpochMatch::BootChanged
        };
        let next = evaluate_evict(
            lease_state(&item.state)?,
            epoch,
            sample.monotonic_ns,
            item.hard_end_monotonic_ns,
        );
        let state = lease_state_name(next);
        if item.state == "active" {
            end_lease(db, sample, &item, state, "lease.evict", Some("eviction"))?;
            audit(
                db,
                sample,
                Audit {
                    operation: "lease.evict",
                    request_id: None,
                    caller: Some(caller),
                    cause: None,
                    target: id,
                    code: "ok",
                    from: Some("active"),
                    to: Some("evicted"),
                },
            )?;
            enqueue_deliveries(db, sample, &item, "eviction")?;
        }
        let data = request_result(db, &item.request_id)?;
        schedule_queued(db, sample, events)?;
        Ok(StoreOutcome::ok(state, data))
    }))
}
pub(crate) fn renew(store: &Store, id: &str, duration: i64, caller: Option<&str>) -> StoreOutcome {
    if check_renew_duration_positive(duration).is_err()
        || caller.is_some_and(|c| !valid_requester_id(c))
    {
        return StoreOutcome::error("invalid_request");
    }
    outcome(store.transaction(true, |db, sample, _| {
        let Some(item) = lease(db, id)? else {
            return Ok(StoreOutcome::error("unknown_lease"));
        };
        let data = request_result(db, &item.request_id)?;
        let class = policy::pool_class(db, &item.tag)?;
        let p = policy::effective(db, &item.tag, class.as_deref())?;
        let boot_epoch = if item.boot_session_id == sample.boot_session_id {
            BootEpochMatch::SameBoot
        } else {
            BootEpochMatch::BootChanged
        };
        let verdict = match evaluate_renew(RenewInput {
            lease_state: lease_state(&item.state)?,
            boot_epoch,
            monotonic_now: sample.monotonic_ns,
            granted_monotonic_ns: item.granted_monotonic_ns,
            current_hard_end_monotonic_ns: item.hard_end_monotonic_ns,
            duration_ns: duration,
            max_lease_ns: p.max_lease_ns,
            max_total_lease_ns: p.max_total_lease_ns,
        }) {
            Ok(v) => v,
            Err(e) => return Ok(StoreOutcome::error_with_data(core_error_code(e), data)),
        };
        db.execute(
            "UPDATE leases SET duration_ns=?,hard_end_at=?,hard_end_monotonic_ns=? WHERE id=?",
            params![
                verdict.new_duration_ns,
                sample.wall_timestamp_plus_ns(
                    verdict.new_hard_end_monotonic_ns - sample.monotonic_ns
                )?,
                verdict.new_hard_end_monotonic_ns,
                id
            ],
        )?;
        audit(
            db,
            sample,
            Audit {
                operation: "lease.renew",
                request_id: Some(&item.request_id),
                caller,
                cause: None,
                target: id,
                code: "ok",
                from: Some("active"),
                to: Some("active"),
            },
        )?;
        Ok(StoreOutcome::ok(
            "renewed",
            request_result(db, &item.request_id)?,
        ))
    }))
}
pub(crate) fn cancel(store: &Store, id: &str) -> StoreOutcome {
    outcome(store.transaction(true, |db, sample, events| {
        let Some(req) = request(db, id)? else {
            return Ok(StoreOutcome::error("unknown_request"));
        };
        let state = match req.state.as_str() {
            "queued" => RequestState::Queued,
            "leased" => RequestState::Leased,
            "released" => RequestState::Released,
            "expired" => RequestState::Expired,
            "evicted" => RequestState::Evicted,
            "cancelled" => RequestState::Cancelled,
            "timed_out" => RequestState::TimedOut,
            "refused" => RequestState::Refused,
            _ => return Err(StoreError::StorageUnavailable),
        };
        let stored_refusal = if matches!(state, RequestState::Refused) {
            match req.outcome_code.as_deref().and_then(parse_core_error_code) {
                Some(
                    err @ (CoreError::DurationExceedsMax
                    | CoreError::WaitExceedsMax
                    | CoreError::UnknownTag
                    | CoreError::AdapterRequired
                    | CoreError::PoolDisabled
                    | CoreError::NoWaitBusy
                    | CoreError::QueueSequenceExhausted),
                ) => err,
                _ => return Err(StoreError::StorageUnavailable),
            }
        } else {
            CoreError::InvalidTransition
        };
        let epoch = if req.queue_boot_session_id.as_deref() == Some(&sample.boot_session_id) {
            BootEpochMatch::SameBoot
        } else {
            BootEpochMatch::BootChanged
        };
        if let Err(e) = evaluate_cancel_with_outcome(
            state,
            epoch,
            sample.monotonic_ns,
            req.wait_deadline_monotonic_ns.unwrap_or(0),
            stored_refusal,
        ) {
            return Ok(StoreOutcome::error_with_data(
                core_error_code(e),
                request_result(db, id)?,
            ));
        }
        db.execute(
            "UPDATE requests SET state='cancelled',outcome_code='request_cancelled',updated_at=? WHERE request_id=?",
            params![sample.wall_timestamp()?, id],
        )?;
        audit(db, sample, Audit {
            operation: "lease.cancel", request_id: Some(id), caller: None, cause: None,
            target: id, code: "request_cancelled", from: Some("queued"), to: Some("cancelled"),
        })?;
        push_event(db, id, events)?;
        let data = request_result(db, id)?;
        schedule_queued(db, sample, events)?;
        Ok(StoreOutcome::ok("cancelled", data))
    }))
}
pub(crate) fn enqueue_deliveries(
    db: &Connection,
    sample: &ClockSample,
    item: &Lease,
    trigger: &str,
) -> Result<()> {
    let row = one(
        db,
        "SELECT COALESCE(h.webhook_url,p.default_webhook_url) AS webhook,h.sanctuary_holder,COALESCE(h.sanctuary_supervisor,p.default_sanctuary_supervisor) AS sanctuary_supervisor,COALESCE(h.callback_name,p.default_callback_name) AS callback FROM requests r JOIN pools pl ON pl.tag=r.tag LEFT JOIN lease_hooks h ON h.request_id=r.request_id LEFT JOIN pool_policies p ON p.tag=r.tag WHERE r.request_id=?",
        [&item.request_id],
    )?;
    for channel in [
        "webhook",
        "sanctuary_holder",
        "sanctuary_supervisor",
        "callback",
    ] {
        if let Some(target) = row
            .get(channel)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            db.execute("INSERT INTO eviction_deliveries(lease_id,request_id,trigger,channel,target,status,attempts,last_error_code,created_at,updated_at) VALUES(?,?,?,?,?,'pending',0,NULL,?,?)",params![item.id,item.request_id,trigger,channel,target,sample.wall_timestamp()?,sample.wall_timestamp()?])?;
        }
    }
    Ok(())
}
pub(crate) fn pending_jobs(db: &Connection) -> Result<Vec<PendingEvictionJob>> {
    let mut jobs = Vec::new();
    for row in rows(
        db,
        "SELECT * FROM eviction_deliveries WHERE status='pending' ORDER BY id",
        [],
    )? {
        let item = lease(db, string(&row, "lease_id")?)?.ok_or(StoreError::StorageUnavailable)?;
        let trigger = string(&row, "trigger")?;
        let evicted_by = if trigger == "eviction" {
            rows(db,"SELECT requester_id FROM audit WHERE operation='lease.evict' AND actor_kind='caller' AND target_id=? ORDER BY sequence DESC LIMIT 1",[&item.id])?.first().and_then(|r|r.get("requester_id")).and_then(Value::as_str).unwrap_or("").to_owned()
        } else {
            String::new()
        };
        jobs.push(PendingEvictionJob {
            id: number(&row, "id")?,
            channel: string(&row, "channel")?.to_owned(),
            target: string(&row, "target")?.to_owned(),
            attempts: number(&row, "attempts")?,
            notice: EvictionNotice {
                event: if trigger == "eviction" {
                    "lease.evicted"
                } else {
                    "lease.expired"
                }
                .to_owned(),
                trigger: trigger.to_owned(),
                lease_id: item.id.clone(),
                request_id: item.request_id.clone(),
                tag: item.tag.clone(),
                resource_id: item.resource_id.clone(),
                holder_id: item.holder_id.clone(),
                fencing_token: item.fencing_token,
                evicted_by,
                ended_at: item
                    .ended_at
                    .clone()
                    .ok_or(StoreError::StorageUnavailable)?,
                ended_resource_state: item
                    .ended_resource_state
                    .clone()
                    .ok_or(StoreError::StorageUnavailable)?,
            },
        });
    }
    Ok(jobs)
}
