//! Canonical SQLite schema definitions and fail-closed structural verification.
use haligward_lease_wire::valid_uuid;
use rusqlite::Connection;
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
#[error("incompatible or corrupt database")]
pub struct SchemaError;

/// SQL used by the Go server for the specified schema generation.
pub fn ddl(version: u32) -> Result<String, SchemaError> {
    let v2 = include_str!("schema_v2.sql");
    let v3 = include_str!("schema_v3.sql");
    match version {
        1 => Ok(v2
            .replace("schema_version=2", "schema_version=1")
            .replace("max_wait_ns=14400000000000", "max_wait_ns=1800000000000")
            .replace("user_version=2", "user_version=1")),
        2 => Ok(v2.to_owned()),
        3 => Ok(v3.to_owned()),
        4 => {
            let mut sql = v3.to_owned();
            for (old, new) in [
                (
                    "schema_version INTEGER NOT NULL CHECK(schema_version=3)",
                    "schema_version INTEGER NOT NULL CHECK(schema_version=4)",
                ),
                (
                    "('queued','leased','released','expired','cancelled','timed_out','refused')",
                    "('queued','leased','released','expired','evicted','cancelled','timed_out','refused')",
                ),
                (
                    "state TEXT NOT NULL CHECK(state IN ('active','released','expired'))",
                    "state TEXT NOT NULL CHECK(state IN ('active','released','expired','evicted'))",
                ),
                (
                    "state IN ('released','expired') AND ended_at",
                    "state IN ('released','expired','evicted') AND ended_at",
                ),
                (
                    "actor_component TEXT CHECK(actor_component IS NULL OR actor_component='scheduler')",
                    "actor_component TEXT CHECK(actor_component IS NULL OR actor_component IN ('scheduler','evictor'))",
                ),
                (
                    "('grant','promotion','expiry','timeout','exhaustion','boot_change')",
                    "('grant','promotion','expiry','timeout','exhaustion','boot_change','eviction')",
                ),
                (
                    "('request','lease','resource')",
                    "('request','lease','resource','pool','rbac')",
                ),
                (
                    "actor_kind='system' AND actor_component='scheduler'",
                    "actor_kind='system' AND actor_component IN ('scheduler','evictor')",
                ),
                ("PRAGMA user_version=3;", "PRAGMA user_version=4;"),
            ] {
                sql = sql.replace(old, new);
            }
            sql.push_str(include_str!("schema_v4_extensions.sql"));
            Ok(sql)
        }
        _ => Err(SchemaError),
    }
}

fn definitions(db: &Connection) -> Result<BTreeMap<(String, String), String>, SchemaError> {
    let mut stmt = db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").map_err(|_| SchemaError)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|_| SchemaError)?;
    let mut result = BTreeMap::new();
    for row in rows {
        let (kind, name, sql) = row.map_err(|_| SchemaError)?;
        result.insert(
            (kind, name),
            sql.split_whitespace().collect::<Vec<_>>().join(" "),
        );
    }
    Ok(result)
}

/// Verify exact schema, owner, integrity and live boot epochs before use.
pub fn verify(db: &Connection, owner_uid: u32) -> Result<u32, SchemaError> {
    let version: u32 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|_| SchemaError)?;
    let expected = Connection::open_in_memory().map_err(|_| SchemaError)?;
    expected
        .execute_batch(&ddl(version)?)
        .map_err(|_| SchemaError)?;
    if definitions(db)? != definitions(&expected)? {
        return Err(SchemaError);
    }
    let integrity: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|_| SchemaError)?;
    if integrity != "ok" {
        return Err(SchemaError);
    }
    let foreign_keys: i64 = db
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .map_err(|_| SchemaError)?;
    if foreign_keys != 0 {
        return Err(SchemaError);
    }
    let (stored_version, uid, max_lease, max_wait, boot): (u32, u32, i64, i64, String) = db.query_row(
        "SELECT schema_version,owner_uid,max_lease_ns,max_wait_ns,boot_session_id FROM settings WHERE singleton_id=1", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    ).map_err(|_| SchemaError)?;
    let wait = if version == 1 {
        1_800_000_000_000
    } else {
        14_400_000_000_000
    };
    if stored_version != version
        || uid != owner_uid
        || max_lease != 1_200_000_000_000
        || max_wait != wait
        || !valid_uuid(&boot)
    {
        return Err(SchemaError);
    }
    let mismatches: i64 = db.query_row("SELECT (SELECT count(*) FROM leases WHERE state='active' AND boot_session_id != ?1) + (SELECT count(*) FROM requests WHERE state='queued' AND (queue_boot_session_id IS NULL OR queue_boot_session_id != ?1))", [&boot], |r| r.get(0)).map_err(|_| SchemaError)?;
    if mismatches != 0 {
        return Err(SchemaError);
    }
    Ok(version)
}
