#![cfg(not(miri))]
#![forbid(unsafe_code)]
//! CONF-001 (`C1-01..C1-08`) end-to-end against a real `Server::start_daemon`
//! with the real SQLite `Store` and `EvictionDispatcher`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haligward_lease_cli::{Cancellation, run_at_socket, run_at_url};
use haligward_lease_conformance::*;
use haligward_lease_server::store_api::EvictionNotice;
use haligward_lease_server::{SanctuaryNotifier, ServerConfig};
use haligward_lease_wire::{MAX_FRAME_BYTES, cli_exit_status_for_code};
use nix::unistd::Uid;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const OPERATOR: &str = "operator";
const HOLDER: &str = "holder";

fn acq(tag: &str, duration_ns: i64, wait_ns: Option<i64>) -> Value {
    let mut data = acquire_data(tag, duration_ns, wait_ns);
    data["requester_id"] = json!(HOLDER);
    data
}

fn call(d: &Daemon, op: &str, id: &str, data: Value) -> TestResult<Value> {
    d.unix(&frame(op, id, data))
}

fn ok(d: &Daemon, op: &str, id: &str, data: Value, state: &str) -> TestResult<Value> {
    let response = call(d, op, id, data)?;
    ok_state(&response, state)?;
    Ok(response)
}

fn refuse(d: &Daemon, op: &str, id: &str, data: Value, code: &str) -> TestResult<Value> {
    let response = call(d, op, id, data)?;
    refused(&response, code)?;
    Ok(response)
}

fn add(d: &Daemon, tag: &str, id: &str, mode: &str) -> TestResult<Value> {
    ok(
        d,
        "resource.add",
        "",
        json!({"tag":tag,"resource_id":id,"mode":mode,"requester_id":OPERATOR}),
        "added",
    )
}

fn lease_id(response: &Value) -> TestResult<String> {
    text(response, "/data/lease/id")
}

fn request_state(d: &Daemon, id: &str) -> TestResult<String> {
    text(
        &call(d, "lease.status", "", json!({"request_id":id}))?,
        "/data/request/state",
    )
}

fn clocked(root: &Root, clock: &Arc<ManualClock>) -> ServerConfig {
    ServerConfig {
        clock: Some(clock.clone()),
        ..base_config(root)
    }
}

fn audit_entries(d: &Daemon) -> TestResult<Vec<Value>> {
    let response = ok(d, "audit.list", "", json!({"limit":100}), "ok")?;
    Ok(array(&response, "/data/entries")?.clone())
}

// ---------------------------------------------------------------------------
// C1-01 schema migration and fail-closed startup.
// ---------------------------------------------------------------------------

/// Writes a canonical pre-v4 database: an active lease (fencing 7) and a queued waiter.
fn legacy_fixture(root: &Root, version: u32, clock: &ManualClock) -> TestResult {
    use haligward_lease_server::Clock;
    let state = root.state();
    haligward_lease_server::storage::ensure_state_dir(&state, Uid::effective().as_raw())?;
    let db_path = root.db();
    let db = Connection::open(&db_path)?;
    std::fs::set_permissions(
        &db_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;
    db.execute_batch(&haligward_lease_server::schema::ddl(version)?)?;
    let sample = clock.sample()?;
    let at = sample.wall_timestamp()?;
    db.execute(
        "INSERT INTO settings VALUES(1,?,?,?,?,?,?)",
        params![
            version,
            Uid::effective().as_raw(),
            1_200_000_000_000_i64,
            if version == 1 {
                1_800_000_000_000_i64
            } else {
                14_400_000_000_000_i64
            },
            BOOT_A,
            at
        ],
    )?;
    if version >= 3 {
        db.execute(
            "INSERT INTO lease_classes VALUES('go-test',1,1,1200000000000,2,?)",
            [&at],
        )?;
        db.execute(
            "INSERT INTO lease_classes VALUES('jvm-build',2,1,1800000000000,1,?)",
            [&at],
        )?;
        db.execute(
            "INSERT INTO pools VALUES('mac.go-test-manual','go-test','manual',8,?)",
            [&at],
        )?;
    } else {
        db.execute(
            "INSERT INTO pools VALUES('mac.go-test-manual','manual',8,?)",
            [&at],
        )?;
    }
    db.execute(
        "INSERT INTO resources VALUES('old-resource','mac.go-test-manual','leased',7,?,?)",
        params![at, at],
    )?;
    let (cols, active, queued) = if version >= 3 {
        (
            ",requester_id,legacy_unattributed,class,class_queue_sequence",
            ",'old-holder',0,'go-test',NULL",
            ",'old-waiter',0,'go-test',1",
        )
    } else {
        ("", "", "")
    };
    db.execute(
        &format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,state,created_at,updated_at{cols}) VALUES('old-active','mac.go-test-manual',10000000000,'no_wait','leased',?1,?1{active})"),
        [&at],
    )?;
    db.execute(
        &format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,wait_timeout_ns,queue_sequence,queued_at,wait_deadline_at,queue_boot_session_id,queue_started_monotonic_ns,wait_deadline_monotonic_ns,state,created_at,updated_at{cols}) VALUES('old-queued','mac.go-test-manual',10000000000,'wait',60000000000,7,?1,?2,?3,1000000000,61000000000,'queued',?1,?1{queued})"),
        params![at, sample.wall_timestamp_plus_ns(60 * SECOND)?, BOOT_A],
    )?;
    let (lcols, lvals) = if version >= 3 {
        (",holder_id,legacy_unattributed", ",'old-holder',0")
    } else {
        ("", "")
    };
    db.execute(
        &format!("INSERT INTO leases(id,request_id,resource_id,state,duration_ns,granted_at,hard_end_at,boot_session_id,granted_monotonic_ns,hard_end_monotonic_ns,fencing_token{lcols}) VALUES('0123456789abcdef0123456789abcdef','old-active','old-resource','active',10000000000,?1,?2,?3,1000000000,11000000000,7{lvals})"),
        params![at, sample.wall_timestamp_plus_ns(10 * SECOND)?, BOOT_A],
    )?;
    if version >= 3 {
        db.execute(
            "INSERT INTO audit(sequence,at,operation,actor_kind,request_id,requester_id,holder_id,legacy_unattributed,target_id,result_code,to_state) VALUES(9,?,'lease.acquire','caller','old-active','old-holder','old-holder',0,'old-active','ok','leased')",
            [&at],
        )?;
    } else {
        db.execute(
            "INSERT INTO audit VALUES(9,?,'lease.acquire','old-active','old-active','ok',NULL,'leased')",
            [&at],
        )?;
    }
    Ok(())
}

// C1-01: v1/v2/v3 fixtures migrate to v4 at daemon startup, preserving leases,
// fencing tokens, queue order and legacy attribution.
#[test]
fn c1_01_legacy_schemas_migrate_to_v4_through_live_daemon() -> TestResult {
    for version in 1..=3_u32 {
        let root = Root::new()?;
        let clock = ManualClock::new();
        legacy_fixture(&root, version, &clock)?;
        let d = Daemon::start(clocked(&root, &clock))?;
        let db = Connection::open(root.db())?;
        ensure_eq(
            haligward_lease_server::schema::verify(&db, Uid::effective().as_raw())?,
            4,
            format!("schema version after v{version} migration"),
        )?;
        let active = ok(
            &d,
            "lease.status",
            "",
            json!({"request_id":"old-active"}),
            "leased",
        )?;
        ensure_eq(
            int(&active, "/data/lease/fencing_token")?,
            7,
            "fencing preserved",
        )?;
        ensure_eq(
            &active["data"]["request"]["legacy_unattributed"],
            &json!(version < 3),
            "legacy attribution",
        )?;
        ensure_eq(
            request_state(&d, "old-queued")?,
            "queued",
            "queued waiter preserved",
        )?;
        let entries = audit_entries(&d)?;
        ensure_audit_allowlist(&entries)?;
        let first = entries.last().ok_or("migrated audit row")?;
        ensure_eq(
            &first["actor_kind"],
            &json!(if version < 3 { "legacy" } else { "caller" }),
            "legacy audit actor",
        )?;
        ok(
            &d,
            "lease.release",
            "",
            json!({"lease_id":"0123456789abcdef0123456789abcdef"}),
            "released",
        )?;
        let promoted = ok(
            &d,
            "lease.status",
            "",
            json!({"request_id":"old-queued"}),
            "leased",
        )?;
        ensure_eq(
            int(&promoted, "/data/lease/fencing_token")?,
            8,
            "fencing monotonic after migration",
        )?;
        drop(db);
        d.close()?;
    }
    Ok(())
}

// C1-01 negative: incompatible or corrupt state refuses startup without mutating DB files.
#[test]
fn c1_01_incompatible_and_corrupt_state_refuse_startup_unchanged() -> TestResult {
    for (sql, expected) in [
        ("PRAGMA user_version=5", "state_incompatible"),
        ("CREATE TABLE extra(value TEXT)", "state_incompatible"),
    ] {
        let root = Root::new()?;
        Daemon::start(base_config(&root))?.close()?;
        Connection::open(root.db())?.execute_batch(sql)?;
        let before = db_bytes(&root.db())?;
        ensure_eq(
            Daemon::try_start(base_config(&root))?.err(),
            Some(expected.to_owned()),
            sql,
        )?;
        ensure(
            db_bytes(&root.db())? == before,
            format!("{sql}: DB bytes changed"),
        )?;
    }
    // Orphan sidecars without a database.
    for suffix in ["-wal", "-journal"] {
        let root = Root::new()?;
        haligward_lease_server::storage::ensure_state_dir(
            &root.state(),
            Uid::effective().as_raw(),
        )?;
        let orphan = root.state().join(format!("leases.sqlite{suffix}"));
        write_private(&orphan, b"", 0o600)?;
        ensure_eq(
            Daemon::try_start(base_config(&root))?.err(),
            Some("state_corrupt".to_owned()),
            format!("orphan {suffix}"),
        )?;
        ensure(orphan.exists(), "orphan sidecar preserved")?;
        ensure(!root.db().exists(), "no database created")?;
    }
    // Hot journal beside an existing database.
    let root = Root::new()?;
    Daemon::start(base_config(&root))?.close()?;
    let before = db_bytes(&root.db())?;
    write_private(&root.state().join("leases.sqlite-journal"), b"", 0o600)?;
    ensure_eq(
        Daemon::try_start(base_config(&root))?.err(),
        Some("state_corrupt".to_owned()),
        "journal beside database",
    )?;
    ensure(
        fs::read(root.db())? == before,
        "database untouched by refused start",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// C1-02 manual pool lifecycle, command pools, policies and classes.
// ---------------------------------------------------------------------------

// C1-02: available -> leased -> available with strictly increasing fencing tokens;
// pool policy caps, fail-closed refusals and class priority over the live socket.
#[test]
fn c1_02_pool_lifecycle_policy_and_class_priority() -> TestResult {
    let root = Root::new()?;
    let d = Daemon::start(base_config(&root))?;
    add(&d, "qa.pool", "qa-1", "manual")?;
    let mut last_token = 0;
    for round in 0..3 {
        let id = format!("cycle-{round}");
        let granted = ok(
            &d,
            "lease.acquire",
            &id,
            acq("qa.pool", 60 * SECOND, None),
            "granted",
        )?;
        ensure_eq(
            &granted["data"]["resource"]["state"],
            &json!("leased"),
            "leased",
        )?;
        let token = int(&granted, "/data/lease/fencing_token")?;
        ensure(token > last_token, "fencing token strictly increases")?;
        last_token = token;
        let released = ok(
            &d,
            "lease.release",
            "",
            json!({"lease_id":lease_id(&granted)?}),
            "released",
        )?;
        ensure_eq(
            &released["data"]["resource"]["state"],
            &json!("available"),
            "available after release",
        )?;
    }
    // Command-mode pools require an adapter.
    add(&d, "cmd.pool", "cmd-1", "command")?;
    refuse(
        &d,
        "lease.acquire",
        "cmd-raw",
        acq("cmd.pool", SECOND, None),
        "adapter_required",
    )?;
    ensure_eq(cli_exit_status_for_code("adapter_required"), 5, "exit 5")?;
    // Policy configuration and invalid bounds.
    let policy = json!({"tag":"qa.pool","requester_id":OPERATOR,"max_lease_ns":30*SECOND,"max_total_lease_ns":60*SECOND,"max_wait_ns":120*SECOND,"priority":3,"max_active":1});
    ok(&d, "pool.configure", "", policy, "configured")?;
    for (bad, code) in [
        (
            json!({"tag":"qa.pool","requester_id":OPERATOR,"max_lease_ns":0}),
            "invalid_request",
        ),
        (
            json!({"tag":"qa.pool","requester_id":OPERATOR,"max_lease_ns":30*SECOND,"max_total_lease_ns":SECOND}),
            "invalid_request",
        ),
        (
            json!({"tag":"qa.pool","requester_id":OPERATOR,"max_active":0}),
            "invalid_request",
        ),
        (
            json!({"tag":"nope.pool","requester_id":OPERATOR,"priority":1}),
            "unknown_tag",
        ),
    ] {
        refuse(&d, "pool.configure", "", bad, code)?;
    }
    refuse(
        &d,
        "lease.acquire",
        "too-long",
        acq("qa.pool", 31 * SECOND, None),
        "duration_exceeds_max",
    )?;
    add(&d, "qa.pool", "qa-2", "manual")?;
    let held = ok(
        &d,
        "lease.acquire",
        "cap-held",
        acq("qa.pool", 10 * SECOND, None),
        "granted",
    )?;
    refuse(
        &d,
        "lease.acquire",
        "cap-busy",
        acq("qa.pool", 10 * SECOND, None),
        "no_wait_busy",
    )?;
    ensure_eq(cli_exit_status_for_code("no_wait_busy"), 75, "exit 75")?;
    let mut waiter = d.unix_line()?;
    waiter.send(&frame(
        "lease.acquire",
        "cap-wait",
        acq("qa.pool", 10 * SECOND, Some(60 * SECOND)),
    ))?;
    ok_state(&waiter.recv()?, "queued")?;
    // Clearing max_active wakes the waiter in the same transaction.
    ok(
        &d,
        "pool.configure",
        "",
        json!({"tag":"qa.pool","requester_id":OPERATOR,"max_active":null}),
        "configured",
    )?;
    let event = waiter.recv()?;
    ensure_eq(&event["name"], &json!("lease.granted"), "waiter promoted")?;
    // Disabling a leased resource is an invalid transition.
    let held_resource = text(&held, "/data/resource/id")?;
    refuse(
        &d,
        "resource.disable",
        "",
        json!({"resource_id":held_resource,"requester_id":OPERATOR}),
        "invalid_transition",
    )?;
    // An all-disabled pool refuses as pool_disabled.
    add(&d, "dis.pool", "dis-1", "manual")?;
    ok(
        &d,
        "resource.disable",
        "",
        json!({"resource_id":"dis-1","requester_id":OPERATOR}),
        "disabled",
    )?;
    refuse(
        &d,
        "lease.acquire",
        "dis-acq",
        acq("dis.pool", SECOND, None),
        "pool_disabled",
    )?;
    // Fixed classes: a queued jvm-build waiter outranks go-test and blocks it without preemption.
    add(&d, "mac.go-test-manual", "go-1", "manual")?;
    add(&d, "mac.jvm-build", "jvm-1", "manual")?;
    ok(
        &d,
        "resource.add",
        "",
        json!({"tag":"qa.go","class":"go-test","resource_id":"go-2","mode":"manual","requester_id":OPERATOR}),
        "added",
    )?;
    let jvm = ok(
        &d,
        "lease.acquire",
        "jvm",
        acq("mac.jvm-build", 60 * SECOND, None),
        "granted",
    )?;
    ok(
        &d,
        "lease.acquire",
        "jvm-wait",
        acq("mac.jvm-build", 60 * SECOND, Some(60 * SECOND)),
        "queued",
    )?;
    refuse(
        &d,
        "lease.acquire",
        "go-busy",
        acq("mac.go-test-manual", 60 * SECOND, None),
        "no_wait_busy",
    )?;
    ok(
        &d,
        "lease.acquire",
        "go-wait",
        acq("mac.go-test-manual", 60 * SECOND, Some(60 * SECOND)),
        "queued",
    )?;
    ok(
        &d,
        "lease.acquire",
        "go-next",
        acq("qa.go", 60 * SECOND, Some(60 * SECOND)),
        "queued",
    )?;
    ensure_eq(
        request_state(&d, "jvm")?,
        "leased",
        "jvm lease not preempted",
    )?;
    ok(
        &d,
        "lease.release",
        "",
        json!({"lease_id":lease_id(&jvm)?}),
        "released",
    )?;
    ensure_eq(
        request_state(&d, "go-wait")?,
        "leased",
        "FIFO head promoted",
    )?;
    ensure_eq(request_state(&d, "go-next")?, "queued", "FIFO order kept")?;
    let class = ok(&d, "queue.status", "", json!({"class":"go-test"}), "ok")?;
    ensure_eq(int(&class, "/data/active_count")?, 1, "class active")?;
    ensure_eq(int(&class, "/data/queued_count")?, 1, "class queued")?;
    d.close()
}

// ---------------------------------------------------------------------------
// C1-03 renewal caps.
// ---------------------------------------------------------------------------

// C1-03: renewal extends to max(hard_end, now+d) within single (20s) and cumulative
// (30s) caps; overdue renewal is lease_expired; non-positive is invalid_request.
#[test]
fn c1_03_renewal_caps_expiry_and_invalid_durations() -> TestResult {
    let root = Root::new()?;
    let clock = ManualClock::new();
    let d = Daemon::start(clocked(&root, &clock))?;
    add(&d, "rn.pool", "rn-1", "manual")?;
    ok(
        &d,
        "pool.configure",
        "",
        json!({"tag":"rn.pool","requester_id":OPERATOR,"max_lease_ns":20*SECOND,"max_total_lease_ns":30*SECOND}),
        "configured",
    )?;
    let granted = ok(
        &d,
        "lease.acquire",
        "rn-a",
        acq("rn.pool", 10 * SECOND, None),
        "granted",
    )?;
    let id = lease_id(&granted)?;
    let renew = |ns: i64| json!({"lease_id":id,"duration_ns":ns,"requester_id":"renewer"});
    clock.advance(5 * SECOND)?;
    refuse(
        &d,
        "lease.renew",
        "",
        renew(21 * SECOND),
        "duration_exceeds_max",
    )?;
    let renewed = ok(&d, "lease.renew", "", renew(20 * SECOND), "renewed")?;
    ensure_eq(
        int(&renewed, "/data/lease/duration_ns")?,
        25 * SECOND,
        "hard end = now + 20s",
    )?;
    let same = ok(&d, "lease.renew", "", renew(SECOND), "renewed")?;
    ensure_eq(
        &same["data"]["lease"],
        &renewed["data"]["lease"],
        "max() keeps later hard end",
    )?;
    clock.advance(7 * SECOND)?;
    refuse(
        &d,
        "lease.renew",
        "",
        renew(19 * SECOND),
        "duration_exceeds_max",
    )?;
    let capped = ok(&d, "lease.renew", "", renew(18 * SECOND), "renewed")?;
    ensure_eq(
        int(&capped, "/data/lease/duration_ns")?,
        30 * SECOND,
        "cumulative cap reached",
    )?;
    for bad in [0, -SECOND] {
        refuse(&d, "lease.renew", "", renew(bad), "invalid_request")?;
    }
    ensure(
        audit_entries(&d)?
            .iter()
            .any(|e| e["operation"] == "lease.renew" && e["requester_id"] == "renewer"),
        "renew writes caller audit row",
    )?;
    // Exact hard-end tie: expired before renew, release returns expired.
    clock.advance(18 * SECOND)?;
    let mut out = Vec::new();
    let code = run_at_socket(
        &args(&["lease", "renew", "--id", &id, "--duration", "1s", "--json"]),
        &mut out,
        d.socket(),
        "",
        &Cancellation::new(),
    );
    let response: Value = serde_json::from_slice(&out)?;
    refused(&response, "lease_expired")?;
    ensure_eq(code, 4, "CLI exit for lease_expired")?;
    ok(&d, "lease.release", "", json!({"lease_id":id}), "expired")?;
    d.close()
}

// ---------------------------------------------------------------------------
// C1-04 admin eviction.
// ---------------------------------------------------------------------------

// C1-04: lease.evict reclaims the slot and promotes the oldest waiter atomically;
// repeated evicts and evicts of terminal leases replay immutable snapshots.
#[test]
fn c1_04_evict_reclaims_promotes_and_replays_terminal_snapshots() -> TestResult {
    let root = Root::new()?;
    let d = Daemon::start(base_config(&root))?;
    add(&d, "ev.pool", "ev-1", "manual")?;
    let held = ok(
        &d,
        "lease.acquire",
        "ev-hold",
        acq("ev.pool", 60 * SECOND, None),
        "granted",
    )?;
    let lease = lease_id(&held)?;
    let mut waiter = d.unix_line()?;
    waiter.send(&frame(
        "lease.acquire",
        "ev-wait",
        acq("ev.pool", 60 * SECOND, Some(60 * SECOND)),
    ))?;
    ok_state(&waiter.recv()?, "queued")?;
    let evict = json!({"lease_id":lease,"requester_id":OPERATOR,"reason":"maintenance"});
    let evicted = ok(&d, "lease.evict", "", evict.clone(), "evicted")?;
    ensure_eq(
        &evicted["data"]["request"]["outcome_code"],
        &json!("lease_evicted"),
        "outcome code",
    )?;
    ensure_eq(
        &waiter.recv()?["name"],
        &json!("lease.granted"),
        "waiter event",
    )?;
    let promoted = ok(
        &d,
        "lease.status",
        "",
        json!({"request_id":"ev-wait"}),
        "leased",
    )?;
    ensure_eq(
        int(&promoted, "/data/lease/fencing_token")?,
        int(&held, "/data/lease/fencing_token")? + 1,
        "promotion uses next fence",
    )?;
    ensure_eq(
        ok(&d, "lease.evict", "", evict, "evicted")?,
        evicted,
        "idempotent evict replay",
    )?;
    refuse(
        &d,
        "lease.evict",
        "",
        json!({"lease_id":"ffffffffffffffffffffffffffffffff","requester_id":OPERATOR}),
        "unknown_lease",
    )?;
    ensure_eq(cli_exit_status_for_code("unknown_lease"), 3, "exit 3")?;
    // Evicting an already released lease returns its snapshot without touching the reused resource.
    let second = lease_id(&promoted)?;
    let released = ok(
        &d,
        "lease.release",
        "",
        json!({"lease_id":second}),
        "released",
    )?;
    let reused = ok(
        &d,
        "lease.acquire",
        "ev-reuse",
        acq("ev.pool", 60 * SECOND, None),
        "granted",
    )?;
    let replay = ok(
        &d,
        "lease.evict",
        "",
        json!({"lease_id":second,"requester_id":OPERATOR}),
        "released",
    )?;
    ensure_eq(
        &replay["data"]["lease"],
        &released["data"]["lease"],
        "immutable snapshot",
    )?;
    ensure_eq(
        request_state(&d, "ev-reuse")?,
        "leased",
        "reused resource untouched",
    )?;
    ensure_eq(
        int(&reused, "/data/lease/fencing_token")?,
        int(&promoted, "/data/lease/fencing_token")? + 1,
        "fence after reuse",
    )?;
    d.close()
}

// ---------------------------------------------------------------------------
// C1-05 eviction hooks.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CaptureSanctuary(Mutex<Vec<(String, String)>>);
impl SanctuaryNotifier for CaptureSanctuary {
    fn notify(&self, target: &str, notice: &EvictionNotice, _prompt: &str) -> Result<(), String> {
        self.0
            .lock()
            .map_err(|_| "poisoned".to_owned())?
            .push((target.to_owned(), notice.trigger.clone()));
        Ok(())
    }
}

fn deliveries(d: &Daemon, lease: &str) -> TestResult<Vec<Value>> {
    let response = ok(
        d,
        "eviction.list",
        "",
        json!({"lease_id":lease,"limit":100}),
        "ok",
    )?;
    Ok(array(&response, "/data/deliveries")?.clone())
}

fn settled(d: &Daemon, lease: &str, count: usize) -> TestResult<Vec<Value>> {
    wait_for(Duration::from_secs(15), "eviction deliveries", || {
        let rows = deliveries(d, lease)?;
        Ok((rows.len() == count && rows.iter().all(|r| r["status"] != "pending")).then_some(rows))
    })
}

// C1-05: expiry and eviction both deliver signed webhooks (both header families),
// Sanctuary notices and allowlisted callback stdin; failures are sanitized and
// never delay slot reclamation; malformed hook targets are refused.
#[test]
fn c1_05_eviction_hooks_deliver_and_fail_closed() -> TestResult {
    let root = Root::new()?;
    let secret = b"webhook-fixture-secret-0123456789".to_vec();
    let sink = WebhookSink::new(200, Duration::ZERO)?;
    let sanctuary = Arc::new(CaptureSanctuary::default());
    let out = root.join("callback.out");
    let script = root.join("cb.sh");
    write_private(
        &script,
        b"#!/bin/sh\nIFS= read -r payload || [ -n \"$payload\" ] || exit 1\nprintf '%s\\n' \"$payload\" >> \"$1\"\n",
        0o700,
    )?;
    let mut callbacks = BTreeMap::new();
    callbacks.insert(
        "notify-cb".to_owned(),
        vec![
            script.to_string_lossy().into_owned(),
            out.to_string_lossy().into_owned(),
        ],
    );
    let config = ServerConfig {
        webhook_secret: Some(secret.clone().into()),
        sanctuary_notifier: Some(sanctuary.clone()),
        callbacks,
        hook_timeout: Duration::from_millis(1500),
        ..base_config(&root)
    };
    let d = Daemon::start(config)?;
    add(&d, "hk.pool", "hk-1", "manual")?;
    let hooked = |duration: i64, webhook: &str| {
        let mut data = acq("hk.pool", duration, None);
        data["notify_webhook"] = json!(webhook);
        data["notify_sanctuary_holder"] = json!("holder-exec");
        data["notify_sanctuary_supervisor"] = json!("super-exec");
        data["notify_callback"] = json!("notify-cb");
        data
    };
    // Admin eviction trigger.
    let granted = ok(
        &d,
        "lease.acquire",
        "hk-evict",
        hooked(60 * SECOND, &sink.url),
        "granted",
    )?;
    let evicted_lease = lease_id(&granted)?;
    ok(
        &d,
        "lease.evict",
        "",
        json!({"lease_id":evicted_lease,"requester_id":OPERATOR}),
        "evicted",
    )?;
    let rows = settled(&d, &evicted_lease, 4)?;
    for row in &rows {
        ensure_eq(
            &row["status"],
            &json!("delivered"),
            format!(
                "eviction {} delivery ({})",
                row["channel"], row["last_error_code"]
            ),
        )?;
        ensure_eq(&row["trigger"], &json!("eviction"), "eviction trigger")?;
    }
    // Expiry trigger.
    let expiring = ok(
        &d,
        "lease.acquire",
        "hk-expire",
        hooked(300_000_000, &sink.url),
        "granted",
    )?;
    let expired_lease = lease_id(&expiring)?;
    for row in settled(&d, &expired_lease, 4)? {
        ensure_eq(
            &row["status"],
            &json!("delivered"),
            format!(
                "expiry {} delivery ({})",
                row["channel"], row["last_error_code"]
            ),
        )?;
        ensure_eq(&row["trigger"], &json!("expiry"), "expiry trigger")?;
    }
    let requests = sink.requests()?;
    ensure_eq(requests.len(), 2, "two webhook posts")?;
    for (request, event) in requests.iter().zip(["lease.evicted", "lease.expired"]) {
        let signature = hmac_sha256_signature(&secret, &request.body)?;
        for (name, want) in [
            ("x-haligward-lease-event", event.to_owned()),
            ("x-archon-lease-event", event.to_owned()),
            ("x-haligward-lease-signature", signature.clone()),
            ("x-archon-lease-signature", signature.clone()),
        ] {
            ensure_eq(request.headers.get(name), Some(&want), name)?;
        }
        let notice: Value = serde_json::from_slice(&request.body)?;
        ensure_eq(&notice["event"], &json!(event), "notice event")?;
    }
    let notices = sanctuary.0.lock().map_err(|_| "poisoned")?.clone();
    ensure_eq(notices.len(), 4, "holder + supervisor for both triggers")?;
    ensure(
        notices
            .iter()
            .any(|(t, g)| t == "holder-exec" && g == "eviction")
            && notices
                .iter()
                .any(|(t, g)| t == "super-exec" && g == "expiry"),
        "sanctuary targets",
    )?;
    let callback = fs::read_to_string(&out)?;
    ensure(
        callback.contains(&evicted_lease) && callback.contains(&expired_lease),
        "callback stdin JSON",
    )?;
    // Failures are sanitized and do not delay reclamation.
    let dead = format!("http://127.0.0.1:{}/hook", free_port()?);
    let slow = WebhookSink::new(200, Duration::from_secs(4))?;
    let broken = WebhookSink::new(500, Duration::ZERO)?;
    for (name, url, code, attempts) in [
        ("hk-dead", dead.as_str(), "connect_failed", 2),
        ("hk-slow", slow.url.as_str(), "timeout", 1),
        ("hk-5xx", broken.url.as_str(), "http_status", 2),
    ] {
        let mut data = acq("hk.pool", 60 * SECOND, None);
        data["notify_webhook"] = json!(url);
        let held = ok(&d, "lease.acquire", name, data, "granted")?;
        let lease = lease_id(&held)?;
        ok(
            &d,
            "lease.evict",
            "",
            json!({"lease_id":lease,"requester_id":OPERATOR}),
            "evicted",
        )?;
        let next = ok(
            &d,
            "lease.acquire",
            &format!("{name}-next"),
            acq("hk.pool", 60 * SECOND, None),
            "granted",
        )?;
        let row = settled(&d, &lease, 1)?;
        let row = row.first().ok_or("delivery row")?;
        ensure_eq(&row["status"], &json!("failed"), name)?;
        ensure_eq(&row["last_error_code"], &json!(code), name)?;
        ensure_eq(int(row, "/attempts")?, attempts, name)?;
        ok(
            &d,
            "lease.release",
            "",
            json!({"lease_id":lease_id(&next)?}),
            "released",
        )?;
    }
    // Malformed targets are refused before any request is created.
    for (key, value) in [
        ("notify_webhook", "ftp://127.0.0.1/hook"),
        ("notify_webhook", "http://bad host/hook"),
        ("notify_callback", "unregistered"),
        ("notify_sanctuary_holder", "a;rm -rf"),
        ("notify_callback", "cb$(id)"),
    ] {
        let mut data = acq("hk.pool", SECOND, None);
        data[key] = json!(value);
        refuse(&d, "lease.acquire", "hk-bad", data, "invalid_request")?;
    }
    refuse(
        &d,
        "lease.status",
        "",
        json!({"request_id":"hk-bad"}),
        "unknown_request",
    )?;
    let raw = serde_json::to_vec(&deliveries(&d, &evicted_lease)?)?;
    ensure(!contains_bytes(&raw, &secret), "secret not reflected")?;
    d.close()
}

// ---------------------------------------------------------------------------
// C1-06 dual transport.
// ---------------------------------------------------------------------------

// C1-06: one daemon serves Unix and HTTP/JSON simultaneously with identical results,
// REST routes match /v1/rpc, frame/JSON limits refuse exactly, and disconnecting a
// waiter leaves the durable queued request intact.
#[test]
fn c1_06_dual_transport_rest_limits_and_disconnects() -> TestResult {
    let root = Root::new()?;
    let config = ServerConfig {
        identity_verifier: Some(hmac_verifier()?),
        bootstrap_admins: vec!["http-admin".to_owned()],
        ..base_config(&root)
    };
    let d = Daemon::start(config)?;
    let admin = hs256("http-admin")?;
    let status = frame("service.status", "", json!({}));
    let unix = d.unix(&status)?;
    let http = d.rpc(&admin, &status)?;
    ensure_eq(http.status, 200, "rpc status")?;
    ensure_eq(&http.body, &unix, "Unix == HTTP")?;
    ensure_eq(
        &d.get("/v1/status", Some(&admin))?.body,
        &unix,
        "REST status",
    )?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_at_url(
        &args(&["service", "status", "--json"]),
        &mut out,
        &mut err,
        &d.base()?,
        &admin,
    );
    ensure_eq(code, 0, "CLI --url exit")?;
    ensure_eq(serde_json::from_slice::<Value>(&out)?, unix, "CLI JSON")?;
    // REST adapters and RPC share dispatch.
    let added = d.post(
        "/v1/resources",
        Some(&admin),
        &json!({"tag":"rest.pool","resource_id":"rest-1","mode":"manual"}),
    )?;
    ensure_eq(added.status, 200, "REST resource.add")?;
    ok_state(&added.body, "added")?;
    let rpc_queue = d.rpc(
        &admin,
        &frame("queue.status", "", json!({"tag":"rest.pool"})),
    )?;
    ensure_eq(
        &d.get("/v1/queues?tag=rest.pool", Some(&admin))?.body,
        &rpc_queue.body,
        "REST queue",
    )?;
    let granted = d.post(
        "/v1/leases/acquire",
        Some(&admin),
        &json!({"request_id":"rest-acq","tag":"rest.pool","duration_ns":60*SECOND,"wait_mode":"no_wait"}),
    )?;
    ok_state(&granted.body, "granted")?;
    let lease = lease_id(&granted.body)?;
    let by_lease = d.get(&format!("/v1/leases/{lease}"), Some(&admin))?;
    let rpc_lease = d.rpc(
        &admin,
        &frame("lease.status", "", json!({"lease_id":lease})),
    )?;
    ensure_eq(&by_lease.body, &rpc_lease.body, "REST lease status")?;
    ok_state(
        &d.post(
            &format!("/v1/leases/{lease}/renew"),
            Some(&admin),
            &json!({"duration_ns":10*SECOND}),
        )?
        .body,
        "renewed",
    )?;
    ok_state(
        &d.http(
            "POST",
            &format!("/v1/leases/{lease}/release"),
            Some(&admin),
            None,
        )?
        .body,
        "released",
    )?;
    let rest_audit = d.get("/v1/audit?limit=5", Some(&admin))?;
    let rpc_audit = d.rpc(&admin, &frame("audit.list", "", json!({"limit":5})))?;
    ensure_eq(&rest_audit.body, &rpc_audit.body, "REST audit")?;
    // Frame and JSON limits.
    let huge = d.http(
        "POST",
        "/v1/rpc",
        Some(&admin),
        Some(vec![b' '; MAX_FRAME_BYTES + 1]),
    )?;
    ensure_eq(huge.status, 413, "HTTP 413")?;
    refused(&huge.body, "frame_too_large")?;
    let mut line = vec![b' '; MAX_FRAME_BYTES + 10];
    line.push(b'\n');
    refused(&d.unix_raw(&line)?, "frame_too_large")?;
    ensure_eq(cli_exit_status_for_code("frame_too_large"), 2, "exit 2")?;
    let duplicate =
        br#"{"version":1,"version":1,"type":"request","op":"service.status","data":{}}"#;
    let invalid_utf8 =
        b"{\"version\":1,\"type\":\"request\",\"op\":\"service.status\",\"data\":{\"\xff\":1}}";
    for body in [duplicate.as_slice(), invalid_utf8.as_slice()] {
        let reply = d.http("POST", "/v1/rpc", Some(&admin), Some(body.to_vec()))?;
        ensure_eq(reply.status, 400, "HTTP invalid_json status")?;
        refused(&reply.body, "invalid_json")?;
        let mut framed = body.to_vec();
        framed.push(b'\n');
        refused(&d.unix_raw(&framed)?, "invalid_json")?;
    }
    // Disconnected waiters leave durable queued requests intact.
    add(&d, "dc.pool", "dc-1", "manual")?;
    let holder = ok(
        &d,
        "lease.acquire",
        "dc-hold",
        acq("dc.pool", 60 * SECOND, None),
        "granted",
    )?;
    let mut unix_waiter = d.unix_line()?;
    unix_waiter.send(&frame(
        "lease.acquire",
        "dc-unix",
        acq("dc.pool", 60 * SECOND, Some(60 * SECOND)),
    ))?;
    ok_state(&unix_waiter.recv()?, "queued")?;
    drop(unix_waiter);
    let impatient = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()?;
    let timed_out = impatient
        .post(format!("{}/v1/rpc", d.base()?))
        .bearer_auth(&admin)
        .json(&frame(
            "lease.acquire",
            "dc-http",
            acquire_data("dc.pool", 60 * SECOND, Some(60 * SECOND)),
        ))
        .send();
    ensure(
        timed_out.is_err(),
        "HTTP waiter disconnected by client timeout",
    )?;
    for id in ["dc-unix", "dc-http"] {
        ensure_eq(
            request_state(&d, id)?,
            "queued",
            format!("{id} still queued"),
        )?;
    }
    let first = ok(
        &d,
        "lease.release",
        "",
        json!({"lease_id":lease_id(&holder)?}),
        "released",
    )?;
    ensure(first["state"] == "released", "holder released")?;
    ensure_eq(request_state(&d, "dc-unix")?, "leased", "FIFO head granted")?;
    ensure_eq(
        request_state(&d, "dc-http")?,
        "queued",
        "second waiter queued",
    )?;
    d.close()
}

// ---------------------------------------------------------------------------
// C1-07 restart, reboot, idempotency, cancellation.
// ---------------------------------------------------------------------------

// C1-07: monotonic deadlines survive restarts and ignore wall-clock jumps; a boot
// change expires leases and waiters; request_id replays exactly or conflicts;
// cancel and grant are mutually exclusive; queue exhaustion refuses.
#[test]
fn c1_07_restart_reboot_replay_and_cancellation() -> TestResult {
    let root = Root::new()?;
    let clock = ManualClock::new();
    let d = Daemon::start(clocked(&root, &clock))?;
    add(&d, "rs.pool", "rs-1", "manual")?;
    let first = ok(
        &d,
        "lease.acquire",
        "rs-1",
        acq("rs.pool", 10 * SECOND, None),
        "granted",
    )?;
    let first_lease = lease_id(&first)?;
    d.close()?;
    // Same-boot downtime past the deadline while wall clock runs backwards.
    clock.advance(11 * SECOND)?;
    clock.jump_wall_back(Duration::from_secs(86_400))?;
    let d = Daemon::start(clocked(&root, &clock))?;
    wait_for(Duration::from_secs(5), "restart expiry", || {
        let status = call(&d, "lease.status", "", json!({"lease_id":first_lease}))?;
        Ok((status["state"] == "expired").then_some(()))
    })?;
    // A wall jump alone never expires a monotonic deadline.
    let second = ok(
        &d,
        "lease.acquire",
        "rs-2",
        acq("rs.pool", 10 * SECOND, None),
        "granted",
    )?;
    let second_lease = lease_id(&second)?;
    clock.jump_wall_back(Duration::from_secs(86_400))?;
    clock.advance(9 * SECOND)?;
    ok(
        &d,
        "lease.renew",
        "",
        json!({"lease_id":second_lease,"duration_ns":SECOND}),
        "renewed",
    )?;
    ok(
        &d,
        "lease.release",
        "",
        json!({"lease_id":second_lease}),
        "released",
    )?;
    // Exact-deadline tie expires before release.
    let tie = ok(
        &d,
        "lease.acquire",
        "rs-tie",
        acq("rs.pool", 5 * SECOND, None),
        "granted",
    )?;
    clock.advance(5 * SECOND)?;
    ok(
        &d,
        "lease.release",
        "",
        json!({"lease_id":lease_id(&tie)?}),
        "expired",
    )?;
    // Idempotent replay and conflict.
    let data = acq("rs.pool", 600 * SECOND, None);
    let granted = ok(&d, "lease.acquire", "id-1", data.clone(), "granted")?;
    ensure_eq(
        ok(&d, "lease.acquire", "id-1", data, "granted")?,
        granted.clone(),
        "exact replay",
    )?;
    refuse(
        &d,
        "lease.acquire",
        "id-1",
        acq("rs.pool", 599 * SECOND, None),
        "request_id_conflict",
    )?;
    ensure_eq(cli_exit_status_for_code("request_id_conflict"), 5, "exit 5")?;
    let wait = acq("rs.pool", 60 * SECOND, Some(60 * SECOND));
    let queued = ok(&d, "lease.acquire", "id-q", wait.clone(), "queued")?;
    let replayed = ok(&d, "lease.acquire", "id-q", wait, "queued")?;
    ensure_eq(
        &replayed["data"]["request"],
        &queued["data"]["request"],
        "queued replay",
    )?;
    // Cancel vs grant.
    ok(&d, "lease.cancel", "id-q", json!({}), "cancelled")?;
    refuse(&d, "lease.cancel", "id-q", json!({}), "request_cancelled")?;
    refuse(
        &d,
        "lease.cancel",
        "id-1",
        json!({}),
        "request_not_cancellable",
    )?;
    ensure_eq(
        cli_exit_status_for_code("request_not_cancellable"),
        5,
        "exit 5",
    )?;
    // Reboot: queued waiters time out and active leases expire before granting.
    ok(
        &d,
        "lease.acquire",
        "rb-wait",
        acq("rs.pool", SECOND, Some(60 * SECOND)),
        "queued",
    )?;
    d.close()?;
    clock.reboot(BOOT_B)?;
    let d = Daemon::start(clocked(&root, &clock))?;
    ensure_eq(
        request_state(&d, "id-1")?,
        "expired",
        "reboot expires lease",
    )?;
    ensure_eq(
        request_state(&d, "rb-wait")?,
        "timed_out",
        "reboot times out waiter",
    )?;
    // Queue sequence exhaustion.
    let busy = ok(
        &d,
        "lease.acquire",
        "qx-hold",
        acq("rs.pool", 600 * SECOND, None),
        "granted",
    )?;
    ensure(busy["state"] == "granted", "pool busy")?;
    d.close()?;
    Connection::open(root.db())?.execute(
        "UPDATE pools SET next_queue_sequence=? WHERE tag='rs.pool'",
        [i64::MAX],
    )?;
    let d = Daemon::start(clocked(&root, &clock))?;
    refuse(
        &d,
        "lease.acquire",
        "qx-wait",
        acq("rs.pool", SECOND, Some(60 * SECOND)),
        "queue_sequence_exhausted",
    )?;
    ensure_eq(
        cli_exit_status_for_code("queue_sequence_exhausted"),
        5,
        "exit 5",
    )?;
    d.close()
}

// ---------------------------------------------------------------------------
// C1-08 privacy, permissions and clean shutdown.
// ---------------------------------------------------------------------------

// C1-08: 17-field audit allowlist, 0700/0600 modes, symlink
// and permission refusals, no boot/monotonic/secret leakage, clean close.
#[test]
fn c1_08_privacy_permissions_and_clean_close() -> TestResult {
    let root = Root::new()?;
    let clock = ManualClock::new();
    let config = ServerConfig {
        clock: Some(clock.clone()),
        identity_verifier: Some(hmac_verifier()?),
        bootstrap_admins: vec!["priv-admin".to_owned()],
        ..base_config(&root)
    };
    let d = Daemon::start(config.clone())?;
    let admin = hs256("priv-admin")?;
    let mut transcripts: Vec<Vec<u8>> = Vec::new();
    add(&d, "pv.pool", "pv-1", "manual")?;
    let granted = ok(
        &d,
        "lease.acquire",
        "pv-a",
        acq("pv.pool", 60 * SECOND, None),
        "granted",
    )?;
    transcripts.push(serde_json::to_vec(&granted)?);
    let canary = "sk-canary-7f3e1d9b5a";
    let rejected = call(
        &d,
        "lease.acquire",
        "pv-bad",
        json!({"tag":"BAD TAG","duration_ns":SECOND,"wait_mode":"no_wait","requester_id":canary}),
    )?;
    refused(&rejected, "invalid_tag")?;
    transcripts.push(serde_json::to_vec(&rejected)?);
    let audit = d.rpc(&admin, &frame("audit.list", "", json!({"limit":100})))?;
    ensure_eq(audit.status, 200, "audit over HTTP")?;
    ensure_audit_allowlist(array(&audit.body, "/data/entries")?)?;
    transcripts.push(audit.raw.clone());
    for op in ["service.status", "queue.status"] {
        let data = if op == "queue.status" {
            json!({"tag":"pv.pool"})
        } else {
            json!({})
        };
        transcripts.push(d.rpc(&admin, &frame(op, "", data))?.raw);
    }
    transcripts.push(d.get("/healthz", None)?.raw);
    for raw in &transcripts {
        ensure(
            !contains_bytes(raw, BOOT_A.as_bytes()),
            "boot session leaked",
        )?;
        ensure(!contains_bytes(raw, b"monotonic"), "monotonic leaked")?;
        ensure(
            !contains_bytes(raw, canary.as_bytes()),
            "rejected input reflected",
        )?;
    }
    ensure_eq(mode_of(&root.state())?, 0o700, "state dir mode")?;
    ensure_eq(mode_of(&root.db())?, 0o600, "database mode")?;
    ensure_eq(mode_of(d.socket())?, 0o600, "socket mode")?;
    let db = db_bytes(&root.db())?;
    ensure(
        !contains_bytes(&db, canary.as_bytes()),
        "rejected input persisted",
    )?;
    ensure(!contains_bytes(&db, admin.as_bytes()), "bearer persisted")?;
    {
        let conn = Connection::open(root.db())?;
        let mut stmt = conn.prepare("SELECT * FROM audit")?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for i in 0..columns {
                let value: rusqlite::types::Value = row.get(i)?;
                if let rusqlite::types::Value::Text(s) = value {
                    ensure(!s.contains(BOOT_A), "boot id in audit table")?;
                }
            }
        }
    }
    let socket = d.socket().to_owned();
    d.close()?;
    ensure(!socket.exists(), "socket removed by clean close")?;
    // Restart proves the lock was released, then close cleanly again.
    Daemon::start(config)?.close()?;
    // Symlinked state directory refuses.
    let other = Root::new()?;
    let real = other.join("real");
    fs::create_dir(&real)?;
    fs::set_permissions(&real, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    symlink(&real, other.state())?;
    ensure_eq(
        Daemon::try_start(base_config(&other))?.err(),
        Some("unsafe_state_path".to_owned()),
        "symlinked state dir",
    )?;
    // Group-readable state directory refuses.
    let loose = Root::new()?;
    fs::create_dir(loose.state())?;
    fs::set_permissions(
        loose.state(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )?;
    ensure_eq(
        Daemon::try_start(base_config(&loose))?.err(),
        Some("permissions_invalid".to_owned()),
        "0755 state dir",
    )?;
    ensure(!loose.db().exists(), "no DB created on refusal")?;
    Ok(())
}
