//! Persistent grants and authorization target lookup for the authentication layer.
use haligward_lease_core::evaluate_rbac_revoke_checked;
use haligward_lease_wire::{
    AuthRole, Grant, core_error_code, parse_strict_json_string, valid_lease_id, valid_request_id,
    valid_requester_id, valid_tag_or_resource_id, validate_scope, validate_subject_pattern,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json, value::RawValue};
use std::collections::BTreeMap;

use crate::store::*;
use crate::store_api::{ResolvedAuthTarget, StoreError, StoreOutcome};

fn valid(subject: &str, role: &str, scope: &str) -> bool {
    validate_subject_pattern(subject) && AuthRole::parse(role).is_some() && validate_scope(scope)
}
pub(crate) fn bootstrap(store: &Store, subjects: &[String]) -> Result<()> {
    let mut cleaned = Vec::new();
    for raw in subjects {
        for part in raw.split(',') {
            let sub = part.trim();
            if sub.is_empty() {
                continue;
            }
            if !validate_subject_pattern(sub) {
                return Err(StoreError::InvalidRequest);
            }
            cleaned.push(sub);
        }
    }
    if cleaned.is_empty() {
        return Ok(());
    }
    store.transaction(false, |db, sample, _| {
        for sub in cleaned {
            db.execute(
                "INSERT OR IGNORE INTO rbac_grants VALUES(?,'admin','*','bootstrap',?)",
                params![sub, sample.wall_timestamp()?],
            )?;
        }
        Ok(())
    })
}
pub(crate) fn load(
    db: &Connection,
    subject: Option<&str>,
    scope: Option<&str>,
) -> Result<Vec<Grant>> {
    rows(db,"SELECT * FROM rbac_grants WHERE (?1 IS NULL OR subject=?1) AND (?2 IS NULL OR scope=?2) ORDER BY subject COLLATE BINARY,scope COLLATE BINARY,role COLLATE BINARY",params![subject,scope])?.into_iter().map(decode).collect()
}
pub(crate) fn list(store: &Store, subject: Option<&str>, scope: Option<&str>) -> StoreOutcome {
    let subject = subject.filter(|s| !s.is_empty());
    let scope = scope.filter(|s| !s.is_empty());
    if subject.is_some_and(|s| !validate_subject_pattern(s))
        || scope.is_some_and(|s| !validate_scope(s))
    {
        return StoreOutcome::error("invalid_request");
    }
    outcome(store.read(|db| Ok(ok("ok", json!({"grants":load(db,subject,scope)?})))))
}
pub(crate) fn grant(
    store: &Store,
    subject: &str,
    role: &str,
    scope: &str,
    caller: &str,
) -> StoreOutcome {
    if !valid(subject, role, scope) {
        return StoreOutcome::error("invalid_request");
    }
    if !valid_requester_id(caller) {
        return StoreOutcome::error("invalid_requester_id");
    }
    outcome(store.transaction(false, |db, sample, _| {
        if let Some(row) = rows(
            db,
            "SELECT * FROM rbac_grants WHERE subject=? AND role=? AND scope=?",
            params![subject, role, scope],
        )?
        .pop()
        {
            return Ok(ok("granted", json!({"grant":row})));
        }
        db.execute(
            "INSERT INTO rbac_grants VALUES(?,?,?,?,?)",
            params![subject, role, scope, caller, sample.wall_timestamp()?],
        )?;
        audit(
            db,
            sample,
            Audit {
                operation: "rbac.grant",
                request_id: None,
                caller: Some(caller),
                cause: None,
                target: subject,
                code: "ok",
                from: None,
                to: Some(role),
            },
        )?;
        let row = one(
            db,
            "SELECT * FROM rbac_grants WHERE subject=? AND role=? AND scope=?",
            params![subject, role, scope],
        )?;
        Ok(ok("granted", json!({"grant":row})))
    }))
}
pub(crate) fn revoke(
    store: &Store,
    subject: &str,
    role: &str,
    scope: &str,
    caller: &str,
) -> StoreOutcome {
    if !valid(subject, role, scope) {
        return StoreOutcome::error("invalid_request");
    }
    if !valid_requester_id(caller) {
        return StoreOutcome::error("invalid_requester_id");
    }
    outcome(store.transaction(false, |db, sample, _| {
        let exists = !rows(
            db,
            "SELECT subject FROM rbac_grants WHERE subject=? AND role=? AND scope=?",
            params![subject, role, scope],
        )?
        .is_empty();
        let count: i64 = db.query_row(
            "SELECT COUNT(*) FROM rbac_grants WHERE role='admin' AND scope='*'",
            [],
            |r| r.get(0),
        )?;
        let removed =
            match evaluate_rbac_revoke_checked(exists, role == "admin" && scope == "*", count) {
                Ok(b) => b,
                Err(e) => return Ok(StoreOutcome::error(core_error_code(e))),
            };
        if removed {
            db.execute(
                "DELETE FROM rbac_grants WHERE subject=? AND role=? AND scope=?",
                params![subject, role, scope],
            )?;
            audit(
                db,
                sample,
                Audit {
                    operation: "rbac.revoke",
                    request_id: None,
                    caller: Some(caller),
                    cause: None,
                    target: subject,
                    code: "ok",
                    from: Some(role),
                    to: None,
                },
            )?;
        }
        Ok(ok(
            "revoked",
            json!({"subject":subject,"role":role,"scope":scope,"revoked":removed}),
        ))
    }))
}
pub(crate) fn resolve(
    store: &Store,
    op: &str,
    request_id: &str,
    data: &BTreeMap<String, Box<RawValue>>,
) -> Result<ResolvedAuthTarget> {
    let field = |key: &str| {
        data.get(key)
            .and_then(|v| parse_strict_json_string(v.get()))
    };
    let found = |tag: String| ResolvedAuthTarget {
        target_tag: tag,
        owner_sub: String::new(),
        found: true,
    };
    match op {
        "lease.acquire" | "resource.add" | "pool.configure" => {
            return Ok(field("tag")
                .filter(|s| valid_tag_or_resource_id(s))
                .map(found)
                .unwrap_or_default());
        }
        "queue.status" => {
            return Ok(found(
                field("tag")
                    .filter(|s| valid_tag_or_resource_id(s))
                    .unwrap_or_default(),
            ));
        }
        "service.status" | "audit.list" | "rbac.grant" | "rbac.revoke" | "rbac.list" => {
            return Ok(found(String::new()));
        }
        "eviction.list" if !data.contains_key("lease_id") => return Ok(found(String::new())),
        _ => {}
    }
    store.read(|db| {
        let (sql,id,validator):( &str,Option<String>,fn(&str)->bool)=match op {
            "resource.disable"|"resource.enable"|"resource.recover"=>("SELECT tag,NULL AS owner FROM resources WHERE id=?",field("resource_id"),valid_tag_or_resource_id),
            "lease.wait"|"lease.cancel"=>("SELECT tag,requester_id AS owner FROM requests WHERE request_id=?",Some(request_id.to_owned()),valid_request_id),
            "lease.status" if data.contains_key("request_id")=>("SELECT tag,requester_id AS owner FROM requests WHERE request_id=?",field("request_id"),valid_request_id),
            "lease.status"|"lease.renew"|"lease.release"|"lease.evict"=>("SELECT r.tag,l.holder_id AS owner FROM leases l JOIN resources r ON r.id=l.resource_id WHERE l.id=?",field("lease_id"),valid_lease_id),
            "eviction.list"=>("SELECT r.tag,NULL AS owner FROM leases l JOIN resources r ON r.id=l.resource_id WHERE l.id=?",field("lease_id"),valid_lease_id),
            _=>return Ok(ResolvedAuthTarget::default()),
        };
        let Some(id)=id.filter(|s|validator(s)) else {return Ok(ResolvedAuthTarget::default());};
        let Some(row)=rows(db,sql,[id])?.pop() else {return Ok(ResolvedAuthTarget::default());};
        Ok(ResolvedAuthTarget {target_tag:string(&row,"tag")?.to_owned(),owner_sub:row.get("owner").and_then(Value::as_str).unwrap_or("").to_owned(),found:true})
    })
}
