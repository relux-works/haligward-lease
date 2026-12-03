//! State-directory resolution and filesystem preflight.
//!
//! The SQLite store must only be opened after these checks have succeeded.
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use nix::unistd::{Uid, User};

use crate::config::ServerConfig;
use crate::store_api::StoreError;

fn unsafe_path() -> StoreError {
    StoreError::Startup("unsafe_state_path".to_owned())
}

/// Select the configured directory, environment override, or the first existing
/// state directory in compatibility order. The account database is the only
/// source of the default home directory.
pub fn resolve_state_dir(config: &ServerConfig) -> Result<PathBuf> {
    if Uid::effective().is_root() {
        return Err(unsafe_path());
    }
    if let Some(path) = config
        .state_dir
        .as_ref()
        .filter(|path| !path.as_os_str().is_empty())
    {
        return absolute(path);
    }
    if let Some(value) = haligward_lease_wire::first_non_empty_env(&[
        "HALIGWARD_LEASE_STATE_DIR",
        "ARCHON_LEASE_STATE_DIR",
        "SWARMA_LEASE_STATE_DIR",
    ]) {
        return absolute(Path::new(&value));
    }
    let account = User::from_uid(Uid::effective())
        .map_err(|_| unsafe_path())?
        .ok_or_else(unsafe_path)?;
    if account.dir.as_os_str().is_empty() {
        return Err(unsafe_path());
    }
    default_state_dir(&account.dir)
}

/// Select a legacy directory without following its final component.
pub fn default_state_dir(home: &Path) -> Result<PathBuf> {
    let preferred = home.join(".haligward-lease");
    for name in [".haligward-lease", ".archon-lease", ".swarma-lease"] {
        let candidate = home.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return absolute(&candidate),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(unsafe_path()),
        }
    }
    absolute(&preferred)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let input = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| unsafe_path())?
            .join(path)
    };
    let mut result = PathBuf::new();
    for component in input.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other.as_os_str()),
        }
    }
    Ok(result)
}

/// Reject symlinks in every component, create a missing final directory, and
/// require ownership and exact private permissions on the state directory.
pub fn ensure_state_dir(path: &Path, owner_uid: u32) -> Result<()> {
    let path = absolute(path)?;
    let mut current = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let last = index + 1 == components.len();
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound && last => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                match builder.create(&current) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(unsafe_path()),
                }
                fs::symlink_metadata(&current).map_err(|_| unsafe_path())?
            }
            Err(_) => return Err(unsafe_path()),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(unsafe_path());
        }
        if last && metadata.uid() != owner_uid {
            return Err(unsafe_path());
        }
        if last && metadata.mode() & 0o7777 != 0o700 {
            return Err(StoreError::Startup("permissions_invalid".into()));
        }
    }
    Ok(())
}

/// Verify a database or SQLite sidecar before it is opened.
pub fn check_owned_file(path: &Path, owner_uid: u32) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| unsafe_path())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.uid() != owner_uid {
        return Err(unsafe_path());
    }
    if metadata.mode() & 0o7777 != 0o600 {
        return Err(StoreError::Startup("permissions_invalid".into()));
    }
    Ok(())
}

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

use haligward_lease_core::{DEFAULT_MAX_LEASE_NS, DEFAULT_MAX_WAIT_NS, JVM_MAX_LEASE_NS};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};

use crate::clock::{Clock, ClockSample, read_clock_sample};
use crate::schema;
use crate::store::{Result, new_id};

fn sidecars(dir: &Path, uid: u32, exists: bool) -> Result<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let path = dir.join(format!("leases.sqlite{suffix}"));
        match fs::symlink_metadata(&path) {
            Ok(_) if !exists || suffix == "-journal" => return Err(state_corrupt()),
            Ok(_) => check_owned_file(&path, uid)?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(unsafe_path()),
        }
    }
    Ok(())
}

fn state_corrupt() -> StoreError {
    StoreError::Startup("state_corrupt".into())
}

fn cleanup_bootstrap(dir: &Path, uid: u32) -> Result<()> {
    let mut bases = std::collections::BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(|_| unsafe_path())? {
        let entry = entry.map_err(|_| unsafe_path())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(unsafe_path)?;
        let Some(nonce) = name.strip_prefix(".leases.sqlite.init-") else {
            continue;
        };
        let nonce = ["-journal", "-wal", "-shm"]
            .into_iter()
            .find_map(|suffix| nonce.strip_suffix(suffix))
            .unwrap_or(nonce);
        if !haligward_lease_wire::valid_lease_id(nonce) {
            return Err(state_corrupt());
        }
        bases.insert(format!(".leases.sqlite.init-{nonce}"));
    }
    // Preflight the entire recovery set before removing even a valid journal.
    let mut removable = Vec::new();
    for base in bases {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let path = dir.join(format!("{base}{suffix}"));
            match fs::symlink_metadata(&path) {
                Ok(_) if matches!(suffix, "-wal" | "-shm") => return Err(state_corrupt()),
                Ok(_) => {
                    check_owned_file(&path, uid)?;
                    removable.push(path);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(_) => return Err(unsafe_path()),
            }
        }
    }
    for path in removable {
        fs::remove_file(path).map_err(|_| state_corrupt())?;
    }
    Ok(())
}

// SchemaError intentionally has no detail. Diagnose its refusal here without
// weakening the canonical verifier or changing its public contract.
fn verify_schema(db: &Connection, uid: u32) -> Result<u32> {
    if let Ok(version) = schema::verify(db, uid) {
        return Ok(version);
    }
    let incompatible = || StoreError::Startup("state_incompatible".into());
    let version: u32 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|_| state_corrupt())?;
    let ddl = schema::ddl(version).map_err(|_| incompatible())?;
    let integrity: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| state_corrupt())?;
    if integrity != "ok" {
        return Err(state_corrupt());
    }
    fn definitions(db: &Connection) -> Result<Vec<(String, String, String)>> {
        let mut stmt = db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, String>(2)?
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
            ))
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(&ddl)?;
    if definitions(db)? != definitions(&expected)? {
        return Err(incompatible());
    }
    let owner: u32 = db
        .query_row(
            "SELECT owner_uid FROM settings WHERE singleton_id=1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| state_corrupt())?;
    if owner != uid {
        return Err(unsafe_path());
    }
    // With canonical structure and ownership, verification failed on data,
    // integrity, foreign keys, or boot epochs: all are corrupt state.
    Err(state_corrupt())
}

pub(crate) fn seed_classes(db: &Connection, at: &str) -> Result<()> {
    for (class, priority, duration) in [
        ("go-test", 1, DEFAULT_MAX_LEASE_NS),
        ("jvm-build", 2, JVM_MAX_LEASE_NS),
    ] {
        db.execute(
            "INSERT INTO lease_classes VALUES(?,?,1,?,1,?)",
            params![class, priority, duration, at],
        )?;
    }
    Ok(())
}

fn bootstrap(dir: &Path, uid: u32, clock: &dyn Clock) -> Result<()> {
    cleanup_bootstrap(dir, uid)?;
    let path = dir.join(format!(".leases.sqlite.init-{}", new_id()?));
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| unsafe_path())?;
    check_owned_file(&path, uid)?;
    let result = (|| {
        let mut db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sample = read_clock_sample(clock)?;
        let at = sample.wall_timestamp()?;
        tx.execute_batch(&schema::ddl(4)?)?;
        tx.execute(
            "INSERT INTO settings VALUES(1,4,?,?,?,?,?)",
            params![
                uid,
                DEFAULT_MAX_LEASE_NS,
                DEFAULT_MAX_WAIT_NS,
                sample.boot_session_id,
                at
            ],
        )?;
        seed_classes(&tx, &at)?;
        for (tag, resource) in [
            ("mac.go-test", "go-test-01"),
            ("mac.swift-test", "swift-test-01"),
        ] {
            tx.execute("INSERT INTO pools(tag,mode,next_queue_sequence,created_at) VALUES(?,'command',1,?)", params![tag, at])?;
            tx.execute(
                "INSERT INTO resources VALUES(?,?,'available',0,?,?)",
                params![resource, tag, at, at],
            )?;
        }
        verify_schema(&tx, uid)?;
        tx.commit()?;
        db.close().map_err(|_| StoreError::StorageUnavailable)?;
        file.sync_all()
            .map_err(|_| StoreError::StorageUnavailable)?;
        fs::rename(&path, dir.join("leases.sqlite")).map_err(|_| StoreError::StorageUnavailable)?;
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| StoreError::StorageUnavailable)?;
        Ok(())
    })();
    if result.is_err() {
        cleanup_bootstrap(dir, uid)?;
    }
    result
}

/// Open only a verified private database. Migration and boot recovery share one
/// immediate transaction, so a failed clock sample or recovery rolls both back.
pub(crate) fn open_database(config: &ServerConfig, clock: &dyn Clock) -> Result<Connection> {
    if Uid::effective().is_root() {
        return Err(unsafe_path());
    }
    open_database_inner(config, clock).map_err(|error| match error {
        StoreError::StorageUnavailable => state_corrupt(),
        other => other,
    })
}

fn open_database_inner(config: &ServerConfig, clock: &dyn Clock) -> Result<Connection> {
    let dir = resolve_state_dir(config)?;
    let uid = Uid::effective().as_raw();
    ensure_state_dir(&dir, uid)?;
    let path = dir.join("leases.sqlite");
    let exists = match fs::symlink_metadata(&path) {
        Ok(_) => {
            check_owned_file(&path, uid)?;
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(_) => return Err(unsafe_path()),
    };
    sidecars(&dir, uid, exists)?;
    if !exists {
        bootstrap(&dir, uid, clock)?;
    }
    let mut db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
    if exists {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        migrate(&tx, uid)?;
        let sample = read_clock_sample(clock)?;
        recover_boot(&tx, &sample)?;
        verify_schema(&tx, uid)?;
        tx.commit()?;
    }
    db.execute_batch("PRAGMA journal_mode=WAL;")?;
    verify_schema(&db, uid)?;
    sidecars(&dir, uid, true)?;
    Ok(db)
}

fn recover_boot(db: &Connection, sample: &ClockSample) -> Result<()> {
    let mut events = Vec::new();
    crate::scheduler::schedule(db, sample, "startup.recovery", &mut events)?;
    db.execute(
        "UPDATE settings SET boot_session_id=?1 WHERE singleton_id=1 AND boot_session_id!=?1",
        [&sample.boot_session_id],
    )?;
    Ok(())
}

fn migrate(db: &Connection, uid: u32) -> Result<()> {
    let mut version = verify_schema(db, uid)?;
    if version == 1 {
        db.execute_batch("ALTER TABLE settings RENAME TO settings_v1;")?;
        let ddl = schema::ddl(2)?;
        let settings = ddl
            .split(';')
            .next()
            .ok_or(StoreError::StorageUnavailable)?;
        db.execute_batch(settings)?;
        db.execute_batch("INSERT INTO settings SELECT singleton_id,2,owner_uid,max_lease_ns,14400000000000,boot_session_id,created_at FROM settings_v1; DROP TABLE settings_v1; PRAGMA user_version=2;")?;
        version = verify_schema(db, uid)?;
    }
    if version == 2 {
        migrate_v2(db)?;
        version = verify_schema(db, uid)?;
    }
    if version == 3 {
        migrate_v3(db)?;
        verify_schema(db, uid)?;
    }
    Ok(())
}

fn migrate_v2(db: &Connection) -> Result<()> {
    db.execute_batch(
        "DROP INDEX requests_tag_queue_sequence; DROP INDEX leases_one_active_resource;",
    )?;
    for table in [
        "audit",
        "leases",
        "requests",
        "resources",
        "pools",
        "settings",
    ] {
        db.execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_v2;"))?;
    }
    db.execute_batch(&schema::ddl(3)?)?;
    db.execute_batch("INSERT INTO settings SELECT singleton_id,3,owner_uid,max_lease_ns,max_wait_ns,boot_session_id,created_at FROM settings_v2;")?;
    let at: String = db.query_row("SELECT created_at FROM settings", [], |r| r.get(0))?;
    seed_classes(db, &at)?;
    db.execute_batch("INSERT INTO pools SELECT tag,CASE WHEN mode='manual' AND tag='mac.go-test-manual' THEN 'go-test' WHEN mode='manual' AND tag='mac.jvm-build' THEN 'jvm-build' ELSE NULL END,mode,next_queue_sequence,created_at FROM pools_v2;
INSERT INTO resources SELECT * FROM resources_v2;
INSERT INTO requests SELECT r.request_id,NULL,1,r.tag,p.class,r.duration_ns,r.wait_mode,r.wait_timeout_ns,r.queue_sequence,NULL,r.queued_at,r.wait_deadline_at,r.queue_boot_session_id,r.queue_started_monotonic_ns,r.wait_deadline_monotonic_ns,r.state,r.outcome_code,r.created_at,r.updated_at FROM requests_v2 r LEFT JOIN pools p ON p.tag=r.tag;")?;
    for class in ["go-test", "jvm-build"] {
        let mut stmt = db.prepare("SELECT request_id FROM requests WHERE class=? AND state='queued' ORDER BY queued_at COLLATE BINARY,tag COLLATE BINARY,queue_sequence,request_id COLLATE BINARY")?;
        let ids = stmt
            .query_map([class], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (i, id) in ids.iter().enumerate() {
            let sequence = i64::try_from(i + 1).map_err(|_| StoreError::StorageUnavailable)?;
            db.execute(
                "UPDATE requests SET class_queue_sequence=? WHERE request_id=?",
                params![sequence, id],
            )?;
        }
        let used: i64 = db.query_row("SELECT COALESCE(SUM(next_queue_sequence-1),0) FROM pools_v2 WHERE mode='manual' AND ((tag='mac.go-test-manual' AND ?1='go-test') OR (tag='mac.jvm-build' AND ?1='jvm-build'))", [class], |r| r.get(0))?;
        let count = i64::try_from(ids.len()).map_err(|_| StoreError::StorageUnavailable)?;
        let next = used
            .max(count)
            .checked_add(1)
            .ok_or(StoreError::StorageUnavailable)?;
        db.execute(
            "UPDATE lease_classes SET next_queue_sequence=? WHERE class=?",
            params![next, class],
        )?;
    }
    db.execute_batch("INSERT INTO leases SELECT id,request_id,NULL,1,resource_id,state,duration_ns,granted_at,hard_end_at,boot_session_id,granted_monotonic_ns,hard_end_monotonic_ns,fencing_token,ended_at,ended_resource_state,ended_fencing_token FROM leases_v2;
INSERT INTO audit SELECT sequence,at,operation,'legacy',NULL,NULL,NULL,NULL,'pre_v3',request_id,NULL,NULL,1,target_id,result_code,from_state,to_state FROM audit_v2;")?;
    for table in [
        "audit",
        "leases",
        "requests",
        "resources",
        "pools",
        "settings",
    ] {
        db.execute_batch(&format!("DROP TABLE {table}_v2;"))?;
    }
    Ok(())
}

fn migrate_v3(db: &Connection) -> Result<()> {
    let sequence: i64 = db.query_row(
        "SELECT COALESCE(MAX(seq),0) FROM sqlite_sequence WHERE name='audit'",
        [],
        |r| r.get(0),
    )?;
    db.execute_batch("DROP INDEX leases_one_active_resource; DROP INDEX requests_class_queue_sequence; DROP INDEX requests_tag_queue_sequence;")?;
    for table in [
        "audit",
        "leases",
        "requests",
        "resources",
        "pools",
        "lease_classes",
        "settings",
    ] {
        db.execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_v3;"))?;
    }
    db.execute_batch(&schema::ddl(4)?)?;
    db.execute_batch("INSERT INTO settings SELECT singleton_id,4,owner_uid,max_lease_ns,max_wait_ns,boot_session_id,created_at FROM settings_v3;")?;
    for table in [
        "lease_classes",
        "pools",
        "resources",
        "requests",
        "leases",
        "audit",
    ] {
        db.execute_batch(&format!("INSERT INTO {table} SELECT * FROM {table}_v3;"))?;
    }
    for table in [
        "leases",
        "requests",
        "resources",
        "pools",
        "lease_classes",
        "settings",
        "audit",
    ] {
        db.execute_batch(&format!("DROP TABLE {table}_v3;"))?;
    }
    if sequence > 0
        && db.execute(
            "UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name='audit'",
            [sequence],
        )? == 0
    {
        db.execute("INSERT INTO sqlite_sequence VALUES('audit',?)", [sequence])?;
    }
    Ok(())
}
