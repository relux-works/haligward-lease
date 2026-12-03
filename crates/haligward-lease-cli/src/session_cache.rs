use nix::{fcntl::OFlag, unistd::Uid};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SCHEMA: &str = "haligward-lease-sessions/v1";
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
fn bad_cache() -> std::io::Error {
    std::io::Error::other("session cache must be an owned, non-symlink 0600 regular file")
}
fn check_metadata(meta: &fs::Metadata) -> std::io::Result<()> {
    if !meta.is_file()
        || meta.permissions().mode() & 0o7777 != 0o600
        || meta.uid() != Uid::effective().as_raw()
    {
        return Err(bad_cache());
    }
    Ok(())
}
pub fn check_session_file(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check_metadata(&meta)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
pub fn load_session_cache(path: &Path) -> std::io::Result<SessionCache> {
    if !check_session_file(path)? {
        return Ok(SessionCache::default());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path)?;
    check_metadata(&file.metadata()?)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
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
    check_session_file(path)?;
    let mut cache = cache.clone();
    cache.schema = SCHEMA.into();
    let mut raw = serde_json::to_vec_pretty(&cache)
        .map_err(|_| std::io::Error::other("invalid session cache"))?;
    raw.push(b'\n');
    atomic_write(path, &raw, 0o600, 0o700)
}
pub(crate) fn atomic_write(
    path: &Path,
    raw: &[u8],
    mode: u32,
    dir_mode: u32,
) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(dir_mode)
        .create(dir)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.is_file()
    {
        return Err(std::io::Error::other("refusing non-regular destination"));
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".haligward-lease-")
        .tempfile_in(dir)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.write_all(raw)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()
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
