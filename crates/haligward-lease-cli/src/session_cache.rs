use crate::local_fs::{atomic_write_at, check_private_dir, open_parent, open_read_at};
use rustix::fs::Mode;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const SCHEMA: &str = "haligward-lease-sessions/v1";
const MAX_SESSION_CACHE_BYTES: usize = 1024 * 1024;
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CachedSession {
    #[serde(default)]
    pub host_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default)]
    pub token: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub updated_at: i64,
}
fn is_zero(v: &i64) -> bool {
    *v == 0
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionCache {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub sessions: BTreeMap<String, CachedSession>,
}
impl Default for SessionCache {
    fn default() -> Self {
        Self {
            schema: SCHEMA.into(),
            sessions: BTreeMap::new(),
        }
    }
}
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
pub fn session_cache_path(explicit: &str) -> PathBuf {
    if !explicit.trim().is_empty() {
        return explicit.trim().into();
    }
    let env = crate::cli::env_value("SESSION_FILE");
    if !env.is_empty() {
        return env.into();
    }
    if let Some(xdg) = haligward_lease_wire::first_non_empty_env(&["XDG_CONFIG_HOME"]) {
        return PathBuf::from(xdg).join("haligward-lease/sessions.json");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| crate::launch_agent::system_home().ok())
        .unwrap_or_default();
    home.join(".config/haligward-lease/sessions.json")
}
pub fn session_cache_key(url: &str) -> String {
    format!("url:{}", url.trim().trim_end_matches('/').to_lowercase())
}
fn open_session_file_at(dir: &File, leaf: &OsStr) -> io::Result<Option<File>> {
    match open_read_at(dir, leaf) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.mode() & 0o7777 != 0o600
                || meta.uid() != rustix::process::geteuid().as_raw()
            {
                return Err(io::Error::other(
                    "session cache must be an owned 0600 regular file with one link",
                ));
            }
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn open_session_file(path: &Path) -> io::Result<Option<File>> {
    match open_parent(path, None) {
        Ok((dir, leaf)) => {
            let Some(file) = open_session_file_at(&dir, leaf)? else {
                return Ok(None);
            };
            check_private_dir(&dir)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub fn check_session_file(path: &Path) -> std::io::Result<bool> {
    Ok(open_session_file(path)?.is_some())
}
pub fn load_session_cache(path: &Path) -> std::io::Result<SessionCache> {
    let Some(file) = open_session_file(path)? else {
        return Ok(SessionCache::default());
    };
    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_SESSION_CACHE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_SESSION_CACHE_BYTES {
        return Err(io::Error::other("session cache exceeds 1 MiB"));
    }
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(SessionCache::default());
    }
    let mut cache: SessionCache = serde_json::from_slice(&raw)
        .map_err(|_| std::io::Error::other("invalid session cache JSON"))?;
    if !cache.schema.is_empty() && cache.schema != SCHEMA {
        return Err(std::io::Error::other("unsupported session cache schema"));
    }
    cache.schema = SCHEMA.into();
    Ok(cache)
}
pub fn save_session_cache(path: &Path, cache: &SessionCache) -> std::io::Result<()> {
    let mut cache = cache.clone();
    cache.schema = SCHEMA.into();
    let mut raw = Zeroizing::new(
        serde_json::to_vec_pretty(&cache).map_err(|_| io::Error::other("invalid session cache"))?,
    );
    raw.push(b'\n');
    if raw.len() > MAX_SESSION_CACHE_BYTES {
        return Err(io::Error::other("session cache exceeds 1 MiB"));
    }
    let (dir, leaf) = open_parent(path, Some(Mode::RWXU))?;
    check_private_dir(&dir)?;
    open_session_file_at(&dir, leaf)?;
    atomic_write_at(&dir, leaf, &raw, Mode::RUSR | Mode::WUSR)
}
pub fn load_cached_session(
    explicit: &str,
    url: &str,
    now: i64,
) -> std::io::Result<Option<CachedSession>> {
    Ok(load_session_cache(&session_cache_path(explicit))?
        .sessions
        .remove(&session_cache_key(url))
        .filter(|s| !s.token.trim().is_empty() && (s.expires_at <= 0 || now < s.expires_at)))
}
pub fn save_cached_session(
    explicit: &str,
    url: &str,
    mut entry: CachedSession,
) -> std::io::Result<()> {
    let path = session_cache_path(explicit);
    let mut cache = load_session_cache(&path)?;
    entry.host_url = url.trim().trim_end_matches('/').into();
    entry.token = entry.token.trim().into();
    if entry.updated_at == 0 {
        entry.updated_at = now_unix();
    }
    cache.sessions.insert(session_cache_key(url), entry);
    save_session_cache(&path, &cache)
}
pub fn delete_cached_session(explicit: &str, url: &str) -> std::io::Result<()> {
    let path = session_cache_path(explicit);
    if !check_session_file(&path)? {
        return Ok(());
    }
    let mut cache = load_session_cache(&path)?;
    cache.sessions.remove(&session_cache_key(url));
    save_session_cache(&path, &cache)
}
pub fn format_superadmin_warning(s: &CachedSession, now: i64) -> String {
    if !s.role.trim().eq_ignore_ascii_case("superadmin") {
        return String::new();
    }
    let host = if s.service_id.is_empty() {
        &s.host_url
    } else {
        &s.service_id
    };
    let who = if s.name.is_empty() {
        "superadmin"
    } else {
        &s.name
    };
    let ttl = if s.expires_at > 0 {
        let rem = s.expires_at.saturating_sub(now);
        if rem <= 0 {
            " (EXPIRED)".into()
        } else if rem < 60 {
            format!(" (expires in {rem}s)")
        } else {
            format!(" (expires in {}m)", rem.saturating_add(59) / 60)
        }
    } else {
        String::new()
    };
    let hint = if who.ends_with(".admin") || !who.starts_with("id/") {
        "id/<owner>.admin".into()
    } else {
        format!("{who}.admin")
    };
    format!(
        "WARNING [BREAK-GLASS SUPERADMIN]: acting as {who} on {host}{ttl}. Switch to daily admin: haligward-lease auth login-sso --name {hint}"
    )
}
pub fn warn(s: &CachedSession, out: &mut dyn Write) {
    let warning = format_superadmin_warning(s, now_unix());
    if !warning.is_empty() {
        let _ = writeln!(out, "{warning}");
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn cache_read_is_bounded() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
        let path = temp.path().join("sessions.json");
        save_session_cache(&path, &SessionCache::default())?;
        fs::write(&path, vec![b' '; MAX_SESSION_CACHE_BYTES])?;
        assert!(load_session_cache(&path)?.sessions.is_empty());
        fs::write(&path, vec![b' '; MAX_SESSION_CACHE_BYTES + 1])?;
        assert!(load_session_cache(&path).is_err());
        Ok(())
    }

    #[test]
    fn cache_refuses_hardlinks_symlinked_ancestors_and_open_parents() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let real = temp.path().join("real");
        let file = real.join("private/sessions.json");
        let cache = SessionCache::default();
        save_session_cache(&file, &cache)?;

        let hardlink = real.join("hardlink");
        fs::hard_link(&file, &hardlink)?;
        assert!(load_session_cache(&file).is_err());
        assert!(save_session_cache(&file, &cache).is_err());
        fs::remove_file(hardlink)?;

        let alias = temp.path().join("alias");
        symlink(&real, &alias)?;
        let through_alias = alias.join("private/sessions.json");
        assert!(load_session_cache(&through_alias).is_err());
        assert!(save_session_cache(&through_alias, &cache).is_err());

        fs::set_permissions(real.join("private"), fs::Permissions::from_mode(0o755))?;
        assert!(load_session_cache(&file).is_err());
        assert!(save_session_cache(&file, &cache).is_err());
        Ok(())
    }
}
