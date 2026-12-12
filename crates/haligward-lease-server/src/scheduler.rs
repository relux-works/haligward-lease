//! Deadline processing and priority/FIFO scheduling in the writer transaction.
use haligward_lease_core::{
    AcquirePolicyInput, AcquireVerdict, BootEpochMatch, MaxActiveCap, PoolMode, PositiveI64,
    RequestState, WaitMode, WaitSpec, can_grant_direct_acquire, can_promote_class_head,
    can_promote_waiter, disable_if_saturated, evaluate_acquire_policy, grant_resource,
    is_deadline_or_boot_reached, is_deadline_reached, parse_max_active_cap, waiter_outranks,
};
use haligward_lease_wire::{
    core_error_code,
    refined::{HookName, ShortId, WebhookUrl},
    valid_lease_class, valid_requester_id,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::clock::ClockSample;
use crate::notify::push_event;
use crate::policy;
use crate::store::{
    Audit, Request, Result, Store, audit, decode, lease, new_id, number, ok, one, outcome, request,
    request_result, resource, resource_snapshot, resource_state, rows, string,
};
use crate::store_api::{AcquireInput, StoreError, StoreOutcome, TerminalEvent};

fn boot_epoch_match(stored: Option<&str>, current: &str) -> BootEpochMatch {
    if stored == Some(current) {
        BootEpochMatch::SameBoot
    } else {
        BootEpochMatch::BootChanged
    }
}

pub(crate) fn schedule(
    db: &Connection,
    sample: &ClockSample,
    operation: &str,
    events: &mut Vec<TerminalEvent>,
) -> Result<()> {
    for row in rows(
        db,
        "SELECT id FROM leases WHERE state='active' ORDER BY id COLLATE BINARY",
        [],
    )? {
        let item = lease(db, string(&row, "id")?)?.ok_or(StoreError::StorageUnavailable)?;
        let epoch = boot_epoch_match(Some(&item.boot_session_id), &sample.boot_session_id);
        let boot_changed = matches!(epoch, BootEpochMatch::BootChanged);
        if is_deadline_or_boot_reached(epoch, sample.monotonic_ns, item.hard_end_monotonic_ns) {
            crate::lifecycle::end_lease(
                db,
                sample,
                &item,
                "expired",
                operation,
                Some(if boot_changed {
                    "boot_change"
                } else {
                    "expiry"
                }),
            )?;
            crate::lifecycle::enqueue_deliveries(db, sample, &item, "expiry")?;
        }
    }
    for row in rows(
        db,
        "SELECT request_id FROM requests WHERE state='queued' ORDER BY tag,queue_sequence",
        [],
    )? {
        let id = string(&row, "request_id")?;
        let req = request(db, id)?.ok_or(StoreError::StorageUnavailable)?;
        let epoch = boot_epoch_match(
            req.queue_boot_session_id.as_deref(),
            &sample.boot_session_id,
        );
        let boot_changed = matches!(epoch, BootEpochMatch::BootChanged);
        let deadline = req
            .wait_deadline_monotonic_ns
            .ok_or(StoreError::StorageUnavailable)?;
        if is_deadline_or_boot_reached(epoch, sample.monotonic_ns, deadline) {
            db.execute("UPDATE requests SET state='timed_out',outcome_code='request_timed_out',updated_at=? WHERE request_id=?",params![sample.wall_timestamp()?,id])?;
            audit(
                db,
                sample,
                Audit {
                    operation,
                    request_id: Some(id),
                    caller: None,
                    cause: Some((
                        if boot_changed {
                            "boot_change"
                        } else {
                            "timeout"
                        },
                        "request",
                        id,
                    )),
                    target: id,
                    code: "request_timed_out",
                    from: Some("queued"),
                    to: Some("timed_out"),
                },
            )?;
            push_event(db, id, events)?;
        }
    }
    for row in rows(
        db,
        "SELECT id FROM resources WHERE state='available' AND fencing_token=? ORDER BY tag COLLATE BINARY,id",
        [i64::MAX],
    )? {
        let id = string(&row, "id")?;
        let res = resource(db, id)?.ok_or(StoreError::StorageUnavailable)?;
        let next = disable_if_saturated(resource_snapshot(&res)?);
        db.execute(
            "UPDATE resources SET state=?,updated_at=? WHERE id=?",
            params![resource_state(next.state), sample.wall_timestamp()?, id],
        )?;
        let causes = rows(
            db,
            "SELECT id,request_id FROM leases WHERE resource_id=? AND fencing_token=?",
            params![id, res.fencing_token],
        )?;
        if causes.len() > 1 {
            return Err(StoreError::StorageUnavailable);
        }
        let (kind, cause_id, request_id) = if let Some(c) = causes.first() {
            ("lease", string(c, "id")?, Some(string(c, "request_id")?))
        } else {
            ("resource", id, None)
        };
        audit(
            db,
            sample,
            Audit {
                operation: "scheduler",
                request_id,
                caller: None,
                cause: Some(("exhaustion", kind, cause_id)),
                target: id,
                code: "ok",
                from: Some("available"),
                to: Some("disabled"),
            },
        )?;
    }
    schedule_queued(db, sample, events)
}
fn class_active(db: &Connection, class: &str) -> Result<i64> {
    Ok(db.query_row("SELECT COUNT(*) FROM leases l JOIN requests r ON r.request_id=l.request_id WHERE r.class=? AND l.state='active'",[class],|r| r.get(0))?)
}
fn higher_priority_queue(db: &Connection, priority: i64) -> Result<bool> {
    Ok(!rows(db,"SELECT r.request_id FROM requests r JOIN lease_classes c ON c.class=r.class WHERE r.state='queued' AND c.priority>? LIMIT 1",[priority])?.is_empty())
}
fn class_has_waiter(db: &Connection, class: &str) -> Result<bool> {
    Ok(!rows(
        db,
        "SELECT request_id FROM requests WHERE class=? AND state='queued' LIMIT 1",
        [class],
    )?
    .is_empty())
}
fn available(db: &Connection, tag: &str) -> Result<Option<String>> {
    rows(db,"SELECT id FROM resources WHERE tag=? AND state='available' ORDER BY id COLLATE BINARY LIMIT 1",[tag])?.first().map(|r| Ok(string(r,"id")?.to_owned())).transpose()
}
pub(crate) fn schedule_queued(
    db: &Connection,
    sample: &ClockSample,
    events: &mut Vec<TerminalEvent>,
) -> Result<()> {
    loop {
        let heads = rows(
            db,
            "SELECT r.tag,r.request_id,r.queue_sequence,COALESCE(pp.priority,0) AS priority FROM requests r JOIN pools p ON p.tag=r.tag LEFT JOIN pool_policies pp ON pp.tag=r.tag WHERE r.state='queued' AND p.class IS NULL AND r.queue_sequence=(SELECT MIN(r2.queue_sequence) FROM requests r2 WHERE r2.tag=r.tag AND r2.state='queued')",
            [],
        )?;
        let mut best: Option<(String, String, i64, i64, String)> = None;
        for row in heads {
            let tag = string(&row, "tag")?;
            let (pool_active, pool_max) = policy::pool_active_and_cap(db, tag, None)?;
            if !can_grant_direct_acquire(
                true,
                pool_active,
                pool_max,
                false,
                0,
                MaxActiveCap::Unlimited,
                false,
                false,
            ) {
                continue;
            }
            let req_id = string(&row, "request_id")?;
            let req = request(db, req_id)?.ok_or(StoreError::StorageUnavailable)?;
            if req.class.is_some() {
                return Err(StoreError::StorageUnavailable);
            }
            let Some(resource_id) = available(db, tag)? else {
                continue;
            };
            let priority = number(&row, "priority")?;
            let seq = number(&row, "queue_sequence")?;
            let wins = match &best {
                None => true,
                Some((best_tag, _, best_prio, best_seq, _)) => {
                    waiter_outranks(priority, seq, *best_prio, *best_seq)
                        || (priority == *best_prio && seq == *best_seq && tag < best_tag.as_str())
                }
            };
            if wins {
                best = Some((
                    tag.to_owned(),
                    req_id.to_owned(),
                    priority,
                    seq,
                    resource_id,
                ));
            }
        }
        let Some((_, req_id, _, _, resource_id)) = best else {
            break;
        };
        promote(db, sample, &req_id, &resource_id, events)?;
    }
    for row in rows(
        db,
        "SELECT class FROM lease_classes ORDER BY priority DESC,class COLLATE BINARY",
        [],
    )? {
        let class = string(&row, "class")?;
        let p = policy::class_policy(db, class)?;
        let class_prio = number(&p, "priority")?;
        let class_max_raw = number(&p, "max_active")?;
        let class_max = parse_max_active_cap(true, class_max_raw)
            .map_err(|_| StoreError::StorageUnavailable)?;
        loop {
            let higher = higher_priority_queue(db, class_prio)?;
            let active = class_active(db, class)?;
            if higher || active >= class_max_raw {
                break;
            }
            let Some(head) = rows(db,"SELECT request_id,tag,class_queue_sequence FROM requests WHERE class=? AND state='queued' ORDER BY class_queue_sequence,request_id COLLATE BINARY LIMIT 1",[class])?.pop() else { break };
            let tag = string(&head, "tag")?;
            if number(&head, "class_queue_sequence")? < 1 {
                return Err(StoreError::StorageUnavailable);
            }
            let (pool_active, pool_max) = policy::pool_active_and_cap(db, tag, Some(class))?;
            if !can_promote_class_head(true, true, pool_active, pool_max, active, class_max, higher)
            {
                break;
            }
            let req =
                request(db, string(&head, "request_id")?)?.ok_or(StoreError::StorageUnavailable)?;
            if req.class.as_deref() != Some(class)
                || policy::pool_class(db, tag)?.as_deref() != Some(class)
            {
                return Err(StoreError::StorageUnavailable);
            }
            let avail = rows(db, "SELECT r.id FROM resources r JOIN pools p ON p.tag=r.tag WHERE p.class=? AND r.tag=? AND r.state='available' ORDER BY r.id COLLATE BINARY LIMIT 1", params![class, tag])?.pop();
            if !can_promote_class_head(
                true,
                avail.is_some(),
                pool_active,
                pool_max,
                active,
                class_max,
                higher,
            ) {
                break;
            }
            let Some(row) = avail else { break };
            let resource_id = string(&row, "id")?;
            promote(
                db,
                sample,
                string(&head, "request_id")?,
                resource_id,
                events,
            )?;
        }
    }
    Ok(())
}
fn promote(
    db: &Connection,
    sample: &ClockSample,
    id: &str,
    resource_id: &str,
    events: &mut Vec<TerminalEvent>,
) -> Result<()> {
    let req = request(db, id)?.ok_or(StoreError::StorageUnavailable)?;
    let epoch = boot_epoch_match(
        req.queue_boot_session_id.as_deref(),
        &sample.boot_session_id,
    );
    if !can_promote_waiter(
        RequestState::Queued,
        epoch,
        sample.monotonic_ns,
        req.wait_deadline_monotonic_ns
            .ok_or(StoreError::StorageUnavailable)?,
    ) {
        return Err(StoreError::StorageUnavailable);
    }
    grant(db, sample, id, resource_id, true)?;
    push_event(db, id, events)
}
fn grant(
    db: &Connection,
    sample: &ClockSample,
    id: &str,
    resource_id: &str,
    queued: bool,
) -> Result<()> {
    let req = request(db, id)?.ok_or(StoreError::StorageUnavailable)?;
    let res = resource(db, resource_id)?.ok_or(StoreError::StorageUnavailable)?;
    let next =
        grant_resource(resource_snapshot(&res)?).map_err(|_| StoreError::StorageUnavailable)?;
    let end = sample
        .monotonic_ns
        .checked_add(req.duration_ns)
        .ok_or(StoreError::StorageUnavailable)?;
    let lease_id = new_id()?;
    let at = sample.wall_timestamp()?;
    db.execute(
        "UPDATE requests SET state='leased',outcome_code=NULL,updated_at=? WHERE request_id=?",
        params![at, id],
    )?;
    db.execute(
        "UPDATE resources SET state=?,fencing_token=?,updated_at=? WHERE id=?",
        params![
            resource_state(next.state),
            next.fencing_token,
            at,
            resource_id
        ],
    )?;
    db.execute(
        "INSERT INTO leases VALUES(?,?,?, ?,?,'active',?,?,?,?,?,?,?,NULL,NULL,NULL)",
        params![
            lease_id,
            id,
            req.requester_id,
            req.legacy_unattributed,
            resource_id,
            req.duration_ns,
            at,
            sample.wall_timestamp_plus_ns(req.duration_ns)?,
            sample.boot_session_id,
            sample.monotonic_ns,
            end,
            next.fencing_token
        ],
    )?;
    let cause = if queued { "promotion" } else { "grant" };
    audit(
        db,
        sample,
        Audit {
            operation: if queued { "scheduler" } else { "lease.acquire" },
            request_id: Some(id),
            caller: None,
            cause: queued.then_some((cause, "request", id)),
            target: id,
            code: "ok",
            from: queued.then_some("queued"),
            to: Some("leased"),
        },
    )?;
    for (target, from, to) in [
        (lease_id.as_str(), None, "active"),
        (resource_id, Some("available"), "leased"),
    ] {
        audit(
            db,
            sample,
            Audit {
                operation: "scheduler",
                request_id: Some(id),
                caller: None,
                cause: Some((cause, "request", id)),
                target,
                code: "ok",
                from,
                to: Some(to),
            },
        )?;
    }
    Ok(())
}
fn hooks_match(db: &Connection, input: &AcquireInput) -> Result<bool> {
    let hooks = rows(
        db,
        "SELECT webhook_url,sanctuary_holder,sanctuary_supervisor,callback_name FROM lease_hooks WHERE request_id=?",
        [input.request_id.as_str()],
    )?;
    for (key, value) in [
        ("webhook_url", input.notify_webhook.as_ref().map(WebhookUrl::as_str)),
        (
            "sanctuary_holder",
            input.notify_sanctuary_holder.as_ref().map(ShortId::as_str),
        ),
        (
            "sanctuary_supervisor",
            input
                .notify_sanctuary_supervisor
                .as_ref()
                .map(ShortId::as_str),
        ),
        ("callback_name", input.notify_callback.as_ref().map(HookName::as_str)),
    ] {
        if hooks
            .first()
            .and_then(|row| row.get(key))
            .and_then(Value::as_str)
            != value
        {
            return Ok(false);
        }
    }
    Ok(true)
}
fn save_hooks(db: &Connection, sample: &ClockSample, input: &AcquireInput) -> Result<()> {
    if input.notify_webhook.is_some()
        || input.notify_sanctuary_holder.is_some()
        || input.notify_sanctuary_supervisor.is_some()
        || input.notify_callback.is_some()
    {
        db.execute(
            "INSERT INTO lease_hooks VALUES(?,?,?,?,?,?)",
            params![
                input.request_id.as_str(),
                input.notify_webhook.as_ref().map(WebhookUrl::as_str),
                input.notify_sanctuary_holder.as_ref().map(ShortId::as_str),
                input
                    .notify_sanctuary_supervisor
                    .as_ref()
                    .map(ShortId::as_str),
                input.notify_callback.as_ref().map(HookName::as_str),
                sample.wall_timestamp()?
            ],
        )?;
    }
    Ok(())
}
pub(crate) fn acquire(store: &Store, input: AcquireInput) -> StoreOutcome {
    let duration_ns = PositiveI64::value(input.duration_ns);
    let (wait_mode, wait_mode_str, wait_timeout_ns) = match input.wait_spec {
        WaitSpec::NoWait => (WaitMode::NoWait, "no_wait", None),
        WaitSpec::Wait(timeout) => (WaitMode::Wait, "wait", Some(PositiveI64::value(timeout))),
    };
    let req_id = input.request_id.as_str();
    let req_caller = input.requester_id.as_str();
    let tag = input.tag.as_str();
    outcome(store.transaction(true, |db,sample,events| {
        if let Some(old) = request(db,req_id)? {
            let data = request_result(db,req_id)?;
            if old.legacy_unattributed || old.requester_id.as_deref() != Some(req_caller) || old.tag != tag || old.duration_ns != duration_ns || old.wait_mode != wait_mode_str || old.wait_timeout_ns != wait_timeout_ns || !hooks_match(db,&input)? {
                return Ok(StoreOutcome::error_with_data("request_id_conflict",data));
            }
            return Ok(match old.state.as_str() { "leased" => StoreOutcome::ok("granted",data), "queued" => StoreOutcome::ok("queued",data), _ => StoreOutcome::error_with_data(old.outcome_code.as_deref().unwrap_or(""),data) });
        }
        let pool = rows(db,"SELECT * FROM pools WHERE tag=?",[tag])?.pop();
        let class = pool.as_ref().and_then(|r| r.get("class")).and_then(Value::as_str);
        let p = policy::effective(db,tag,class)?;
        let resource_id = available(db,tag)?;
        let counts = one(db,"SELECT COUNT(*) AS total,COALESCE(SUM(state='disabled'),0) AS disabled FROM resources WHERE tag=?",[tag])?;
        let pool_seq = pool.as_ref().map(|r| number(r,"next_queue_sequence")).transpose()?.unwrap_or(1);
        let (pool_active_count, pool_max_active) = if pool.is_some() {
            policy::pool_active_and_cap(db, tag, class)?
        } else {
            (0, MaxActiveCap::Unlimited)
        };
        let (class_seq, class_active_count, class_max_active, same_class_waiting, higher_class_waiting) =
            if let Some(c) = class {
                let cp = policy::class_policy(db, c)?;
                let c_max = parse_max_active_cap(true, number(&cp, "max_active")?)
                    .map_err(|_| StoreError::StorageUnavailable)?;
                (
                    number(&cp, "next_queue_sequence")?,
                    class_active(db, c)?,
                    c_max,
                    class_has_waiter(db, c)?,
                    higher_priority_queue(db, number(&cp, "priority")?)?,
                )
            } else {
                (1, 0, MaxActiveCap::Unlimited, false, false)
            };
        let verdict = evaluate_acquire_policy(AcquirePolicyInput {
            tag_exists: pool.is_some(),
            pool_mode: if pool.as_ref().and_then(|r| r.get("mode")).and_then(Value::as_str) == Some("command") {
                PoolMode::Command
            } else {
                PoolMode::Manual
            },
            duration_ns,
            wait_mode,
            wait_timeout_ns: wait_timeout_ns.unwrap_or(0),
            effective_max_lease_ns: p.max_lease_ns,
            effective_max_wait_ns: p.max_wait_ns,
            all_resources_disabled: number(&counts, "total")? > 0
                && number(&counts, "total")? == number(&counts, "disabled")?,
            has_available_resource: resource_id.is_some(),
            pool_active_count,
            pool_max_active,
            class_active_count,
            class_max_active,
            same_class_waiting,
            higher_class_waiting,
            tag_next_queue_seq: pool_seq,
            has_class: class.is_some(),
            class_next_queue_seq: class_seq,
        });
        let (state, code) = match verdict {
            Ok(AcquireVerdict::GrantNow) => ("leased", None),
            Ok(AcquireVerdict::Enqueue) => ("queued", None),
            Err(e) => ("refused", Some(core_error_code(e))),
        };
        let at = sample.wall_timestamp()?;
        if state == "queued" {
            let wait = wait_timeout_ns.ok_or(StoreError::StorageUnavailable)?;
            let deadline = sample.monotonic_ns.checked_add(wait).ok_or(StoreError::StorageUnavailable)?;
            db.execute("UPDATE pools SET next_queue_sequence=? WHERE tag=?",params![pool_seq+1,tag])?;
            if let Some(c) = class { db.execute("UPDATE lease_classes SET next_queue_sequence=? WHERE class=?",params![class_seq+1,c])?; }
            db.execute("INSERT INTO requests VALUES(?,?,0,?,?,?,?,?,?,?,?,?,?,?,?, 'queued',NULL,?,?)",params![req_id,req_caller,tag,class,duration_ns,wait_mode_str,wait_timeout_ns,pool_seq,class.map(|_|class_seq),at,sample.wall_timestamp_plus_ns(wait)?,sample.boot_session_id,sample.monotonic_ns,deadline,at,at])?;
        } else {
            db.execute("INSERT INTO requests VALUES(?,?,0,?,?,?,?,?,NULL,NULL,NULL,NULL,NULL,NULL,NULL,?,?,?,?)",params![req_id,req_caller,tag,class,duration_ns,wait_mode_str,wait_timeout_ns,state,code,at,at])?;
        }
        save_hooks(db,sample,&input)?;
        if state == "leased" {
            grant(db,sample,req_id,resource_id.as_deref().ok_or(StoreError::StorageUnavailable)?,false)?;
        } else {
            audit(db,sample,Audit { operation:"lease.acquire",request_id:Some(req_id),caller:None,cause:None,target:req_id,code:code.unwrap_or("ok"),from:None,to:Some(state) })?;
        }
        let data = request_result(db,req_id)?;
        if state == "queued" { schedule_queued(db,sample,events)?; }
        Ok(if let Some(code) = code { StoreOutcome::error_with_data(code,data) } else { StoreOutcome::ok(if state=="leased" {"granted"} else {state},data) })
    }))
}

fn verify_epoch(db: &Connection, sample: &ClockSample) -> Result<()> {
    let boot: String = db.query_row("SELECT boot_session_id FROM settings", [], |r| r.get(0))?;
    if boot != sample.boot_session_id {
        return Err(StoreError::StorageUnavailable);
    }
    Ok(())
}
fn valid_timestamp(value: &str) -> bool {
    // Go's fixed UTC layout, including actual calendar validation.
    let bytes = value.as_bytes();
    if bytes.len() != 30
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[29] != b'Z'
    {
        return false;
    }
    if bytes
        .iter()
        .enumerate()
        .any(|(i, b)| !matches!(i, 4 | 7 | 10 | 13 | 16 | 19 | 29) && !b.is_ascii_digit())
    {
        return false;
    }
    let part = |a, b| {
        value
            .get(a..b)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0)
    };
    let y = part(0, 4);
    let m = part(5, 7);
    let d = part(8, 10);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    d > 0 && d <= days && part(11, 13) < 24 && part(14, 16) < 60 && part(17, 19) < 60
}
fn validate_waiter(
    db: &Connection,
    sample: &ClockSample,
    req: &Request,
    classified: bool,
) -> Result<()> {
    let p = policy::effective(db, &req.tag, req.class.as_deref())?;
    let started = req
        .queue_started_monotonic_ns
        .ok_or(StoreError::StorageUnavailable)?;
    let deadline = req
        .wait_deadline_monotonic_ns
        .ok_or(StoreError::StorageUnavailable)?;
    let timeout = req.wait_timeout_ns.ok_or(StoreError::StorageUnavailable)?;
    if req.queue_sequence.unwrap_or(0) < 1
        || (classified && req.class_queue_sequence.unwrap_or(0) < 1)
        || !req.queued_at.as_deref().is_some_and(valid_timestamp)
        || (classified && !req.wait_deadline_at.as_deref().is_some_and(valid_timestamp))
        || timeout <= 0
        || timeout > p.max_wait_ns
        || req.queue_boot_session_id.as_deref() != Some(&sample.boot_session_id)
        || started < 0
        || started > sample.monotonic_ns
        || deadline <= started
        || deadline - started != timeout
        || (classified && !valid_identity(req.requester_id.as_deref(), req.legacy_unattributed))
    {
        return Err(StoreError::StorageUnavailable);
    }
    Ok(())
}
fn valid_identity(id: Option<&str>, legacy: bool) -> bool {
    match id {
        None => legacy,
        Some(id) => !legacy && valid_requester_id(id),
    }
}
pub(crate) fn queue_status(store: &Store, tag: &str) -> StoreOutcome {
    outcome(store.read(|db| {
        let sample = store.sample()?;
        verify_epoch(db, &sample)?;
        let mut count = 0;
        let mut oldest: Option<String> = None;
        for row in rows(
            db,
            "SELECT * FROM requests WHERE tag=? AND state='queued'",
            [tag],
        )? {
            let req: Request = decode(row)?;
            validate_waiter(db, &sample, &req, false)?;
            if is_deadline_reached(
                sample.monotonic_ns,
                req.wait_deadline_monotonic_ns
                    .ok_or(StoreError::StorageUnavailable)?,
            ) {
                continue;
            }
            count += 1;
            if oldest.is_none() || req.queued_at < oldest {
                oldest = req.queued_at.clone();
            }
        }
        Ok(ok(
            "ok",
            json!({"tag":tag,"queued_count":count,"oldest_queued_at":oldest}),
        ))
    }))
}
pub(crate) fn class_queue_status(store: &Store, class: &str) -> StoreOutcome {
    if !valid_lease_class(class) {
        return StoreOutcome::error("invalid_request");
    }
    outcome(store.read(|db| {
        policy::class_policy(db,class)?;
        let sample=store.sample()?; verify_epoch(db,&sample)?;
        let mut active=Vec::new(); let mut queued=Vec::new(); let mut oldest:Option<String>=None;
        for row in rows(db,"SELECT l.id FROM leases l JOIN requests r ON r.request_id=l.request_id WHERE r.class=? AND l.state='active' ORDER BY l.granted_at COLLATE BINARY,COALESCE(l.holder_id,'') COLLATE BINARY",[class])? {
            let item=lease(db,string(&row,"id")?)?.ok_or(StoreError::StorageUnavailable)?;
            let req=request(db,&item.request_id)?.ok_or(StoreError::StorageUnavailable)?;
            let p=policy::effective(db,&item.tag,Some(class))?;
            if item.legacy_unattributed!=req.legacy_unattributed || item.holder_id!=req.requester_id || !valid_identity(item.holder_id.as_deref(),item.legacy_unattributed) || !valid_timestamp(&item.granted_at) || !valid_timestamp(&item.hard_end_at) || item.hard_end_at<=item.granted_at || item.duration_ns<=0 || item.duration_ns>p.max_total_lease_ns || item.boot_session_id!=sample.boot_session_id || item.granted_monotonic_ns<0 || item.hard_end_monotonic_ns<=item.granted_monotonic_ns || item.hard_end_monotonic_ns-item.granted_monotonic_ns!=item.duration_ns {return Err(StoreError::StorageUnavailable);}
            active.push(json!({"holder_id":item.holder_id,"state":"active","granted_at":item.granted_at,"hard_end_at":item.hard_end_at}));
        }
        for row in rows(db,"SELECT * FROM requests WHERE class=? AND state='queued' ORDER BY class_queue_sequence,request_id COLLATE BINARY",[class])? {
            let req:Request=decode(row)?; validate_waiter(db,&sample,&req,true)?;
            if is_deadline_reached(sample.monotonic_ns,req.wait_deadline_monotonic_ns.ok_or(StoreError::StorageUnavailable)?) {continue;}
            if oldest.is_none() {oldest=req.queued_at.clone();}
            queued.push(json!({"requester_id":req.requester_id,"state":"queued","queued_at":req.queued_at,"wait_deadline_at":req.wait_deadline_at}));
        }
        Ok(ok("ok",json!({"class":class,"active_count":active.len(),"queued_count":queued.len(),"oldest_queued_at":oldest,"active_leases":active,"queued_requests":queued})))
    }))
}
