//! Commit-ordered change and request completion notifications.
use rusqlite::Connection;
use tokio::sync::{broadcast, watch};

use crate::store::{Result, request, request_result};
use crate::store_api::{StoreError, TerminalEvent};

pub(crate) struct Notifier {
    pub events: broadcast::Sender<TerminalEvent>,
    pub changes: watch::Sender<u64>,
}
impl Notifier {
    pub fn new() -> Self {
        Self {
            events: broadcast::channel(1024).0,
            changes: watch::channel(0).0,
        }
    }
    pub fn publish(&self, events: Vec<TerminalEvent>, changed: bool) {
        for event in events {
            let _ = self.events.send(event);
        }
        if changed {
            self.changes.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
}
pub(crate) fn snapshot(db: &Connection, id: &str) -> Result<(Option<TerminalEvent>, bool)> {
    let req = request(db, id)?.ok_or(StoreError::StorageUnavailable)?;
    let (state, code, audit_state) = match req.state.as_str() {
        "queued" => return Ok((None, true)),
        "leased" | "released" | "expired" | "evicted" => ("granted", "", "leased"),
        "cancelled" => ("error", "request_cancelled", "cancelled"),
        "timed_out" => ("error", "request_timed_out", "timed_out"),
        _ => return Ok((None, false)),
    };
    let count: i64 = db.query_row(
        "SELECT COUNT(*) FROM audit WHERE request_id=?1 AND target_id=?1 AND to_state=?2",
        [id, audit_state],
        |r| r.get(0),
    )?;
    if count == 0 {
        return Err(StoreError::StorageUnavailable);
    }
    Ok((
        Some(TerminalEvent {
            request_id: id.to_owned(),
            state: state.to_owned(),
            code: code.to_owned(),
            data: request_result(db, id)?,
        }),
        false,
    ))
}
pub(crate) fn push_event(db: &Connection, id: &str, events: &mut Vec<TerminalEvent>) -> Result<()> {
    let (event, _) = snapshot(db, id)?;
    events.push(event.ok_or(StoreError::StorageUnavailable)?);
    Ok(())
}
