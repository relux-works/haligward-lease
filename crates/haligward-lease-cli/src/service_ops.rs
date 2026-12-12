use crate::{
    flags::parse_flags,
    launch_agent::LABEL,
    local_fs::{check_private_dir, ensure_dir_at, open_parent, open_state_parent},
    service_lifecycle::*,
    sso_auth_cmd::{SsoHttpClient, resolve_bearer, resolve_sso_url, text},
};
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, Stat, fchmod, linkat, openat, renameat, statat, unlinkat,
};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq, Eq)]
pub enum BootoutOutcome {
    Unloaded,
    NotLoaded,
    /// launchctl ran but did not confirm the service state.
    Indeterminate(String),
    /// Could not run launchctl.
    Failed(String),
}

/// Platform side effects are injectable so lifecycle tests never touch the live LaunchAgent.
pub trait ServicePlatform {
    fn os(&self) -> &str;
    fn uid(&self) -> u32;
    fn home(&self) -> Result<PathBuf, &'static str>;
    fn is_temp(&self, path: &Path) -> bool {
        is_temp_path(path)
    }
    fn launchctl(&self, args: &[&str]) -> Result<String, &'static str>;
    fn bootout(&self, target: &str) -> BootoutOutcome;
    fn sync_plist(&self, file: &fs::File) -> io::Result<()> {
        file.sync_all()
    }
    fn rename_plist(&self, dir: &fs::File, staged: &str, leaf: &OsStr) -> io::Result<()> {
        Ok(renameat(dir, staged, dir, leaf)?)
    }
    fn health(&self, url: &str) -> Result<Value, &'static str> {
        let (status, raw) = SsoHttpClient::with_timeout(url, "", Duration::from_secs(2))?.request(
            "GET",
            "/healthz",
            &[],
            None,
        )?;
        if status != 200 {
            return Err("healthz request refused");
        }
        let value: Value = serde_json::from_slice(&raw).map_err(|_| "invalid health JSON")?;
        if text(&value, "status") != "ok" {
            return Err("healthz did not report status=ok");
        }
        Ok(value)
    }
    fn probe_wait(&self) -> Duration {
        Duration::from_secs(5)
    }
}
pub struct SystemService;
impl ServicePlatform for SystemService {
    fn os(&self) -> &str {
        std::env::consts::OS
    }
    fn uid(&self) -> u32 {
        nix::unistd::Uid::current().as_raw()
    }
    fn home(&self) -> Result<PathBuf, &'static str> {
        crate::launch_agent::system_home()
    }
    fn launchctl(&self, args: &[&str]) -> Result<String, &'static str> {
        let output = Command::new("/bin/launchctl")
            .args(args)
            .output()
            .map_err(|_| "launchctl failed")?;
        if !output.status.success() {
            return Err("launchctl failed");
        }
        String::from_utf8(output.stdout).map_err(|_| "invalid launchctl output")
    }
    fn bootout(&self, target: &str) -> BootoutOutcome {
        match Command::new("/bin/launchctl")
            .args(["bootout", target])
            .env("LC_ALL", "C")
            .output()
        {
            Ok(output) if output.status.success() => BootoutOutcome::Unloaded,
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if confirms_service_absent(output.status.code(), &stderr) {
                    BootoutOutcome::NotLoaded
                } else {
                    BootoutOutcome::Indeterminate(format!("{}: {}", output.status, stderr.trim()))
                }
            }
            Err(e) => BootoutOutcome::Failed(e.to_string()),
        }
    }
}
fn confirms_service_absent(code: Option<i32>, stderr: &str) -> bool {
    let message = match code {
        Some(3) => "Boot-out failed: 3: No such process",
        Some(113) => "Boot-out failed: 113: Could not find specified service",
        _ => return false,
    };
    stderr.lines().any(|line| line.trim() == message)
}
pub fn is_lifecycle(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("service") {
        return false;
    }
    match args.get(1).map(String::as_str) {
        Some("install" | "uninstall") => true,
        Some("status") => {
            let names = args[2..]
                .iter()
                .map(|a| a.split('=').next().unwrap_or(""))
                .collect::<Vec<_>>();
            names
                .iter()
                .any(|n| matches!(*n, "--launchd" | "--plist" | "--listen" | "--session-file"))
                || !names.contains(&"--json")
        }
        _ => false,
    }
}
pub fn parse_launchctl_print(result: Result<String, &str>) -> Value {
    let Ok(output) = result else {
        return json!({"loaded":false,"running":false,"state":"not_loaded"});
    };
    let mut state = "loaded";
    let mut pid = 0;
    for line in output.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("state = ") {
            state = rest.trim();
        } else if let Some(rest) = line.strip_prefix("pid = ") {
            pid = rest.trim().parse::<i64>().unwrap_or(0).max(0);
        }
    }
    let mut result = json!({"loaded":true,"running":state=="running" || pid>0,"state":state});
    if pid > 0 {
        result["pid"] = pid.into();
    }
    result
}
fn diagnostic(err: &mut dyn Write, sub: &str, message: &str, code: i32) -> i32 {
    let _ = writeln!(err, "service {sub}: {message}");
    code
}
fn macos(platform: &dyn ServicePlatform) -> bool {
    matches!(platform.os(), "macos" | "darwin")
}
fn plist_path(explicit: &str, p: &dyn ServicePlatform) -> Result<PathBuf, &'static str> {
    if explicit.is_empty() {
        Ok(p.home()?.join("Library/LaunchAgents").join(PLIST_NAME))
    } else {
        std::path::absolute(explicit).map_err(|_| "invalid plist path")
    }
}
fn prepare_state_dir(path: &Path) -> io::Result<()> {
    let (parent, leaf) = open_state_parent(path)?;
    check_private_dir(&ensure_dir_at(&parent, leaf, Mode::RWXU)?)
}

struct StagedPlist<'a> {
    dir: fs::File,
    leaf: &'a OsStr,
    temp: Option<String>,
    backup: Option<String>,
    original: Option<Stat>,
}

impl Drop for StagedPlist<'_> {
    fn drop(&mut self) {
        for name in self.temp.iter().chain(&self.backup) {
            let _ = unlinkat(&self.dir, name.as_str(), AtFlags::empty());
        }
    }
}

impl<'a> StagedPlist<'a> {
    fn stage(path: &'a Path, xml: &[u8], p: &dyn ServicePlatform) -> io::Result<Self> {
        let (dir, leaf) = open_parent(path, Some(Mode::from(0o755)))?;
        let original = match statat(&dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => Some(st),
            Err(rustix::io::Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(io::Error::other("refusing non-regular plist path")),
        };
        let id = crate::cli::new_request_id().map_err(io::Error::other)?;
        let name = format!(".haligward-lease-{id}.plist.tmp");
        let mut file = fs::File::from(openat(
            &dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        let mut staged = Self {
            dir,
            leaf,
            temp: Some(name),
            backup: None,
            original,
        };
        file.write_all(xml)?;
        fchmod(&file, Mode::from(0o644))?;
        p.sync_plist(&file)?;
        // Keep the original inode available until the directory sync commits the rename.
        if staged.original.is_some() {
            let backup = format!(".haligward-lease-{id}.previous");
            linkat(
                &staged.dir,
                leaf,
                &staged.dir,
                backup.as_str(),
                AtFlags::empty(),
            )?;
            staged.backup = Some(backup);
        }
        Ok(staged)
    }

    fn publish(mut self, p: &dyn ServicePlatform) -> io::Result<()> {
        let name = self
            .temp
            .as_deref()
            .ok_or_else(|| io::Error::other("missing staged plist"))?;
        p.rename_plist(&self.dir, name, self.leaf)?;
        self.temp = None;
        if let Err(sync_err) = p.sync_plist(&self.dir) {
            // Leave the backup for recovery if restoring the original also fails.
            let restore = match self.backup.take() {
                Some(backup) => renameat(&self.dir, backup.as_str(), &self.dir, self.leaf),
                None => unlinkat(&self.dir, self.leaf, AtFlags::empty()),
            };
            if let Err(e) = restore {
                return Err(io::Error::other(format!(
                    "{sync_err}; restore plist failed: {e}"
                )));
            }
            let _ = self.dir.sync_all();
            return Err(sync_err);
        }
        Ok(())
    }
}

fn original_in_place(path: &Path, original: Option<&Stat>) -> bool {
    original.is_some_and(|old| {
        statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|st| st.st_dev == old.st_dev && st.st_ino == old.st_ino)
    })
}

pub fn run(
    args: &[String],
    base: &str,
    token: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
    platform: &dyn ServicePlatform,
) -> i32 {
    match args.first().map(String::as_str) {
        Some("install") => install(&args[1..], out, err, platform),
        Some("uninstall") => uninstall(&args[1..], out, err, platform),
        Some("status") => status(&args[1..], base, token, out, err, platform),
        _ => diagnostic(err, "", "expected install, uninstall, or status", 2),
    }
}
fn install(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    p: &dyn ServicePlatform,
) -> i32 {
    let result = p
        .home()
        .and_then(|home| parse_install(args, &home, |path| p.is_temp(path)));
    let (spec, dry_run, json_out) = match result {
        Ok(r) => r,
        Err(e) => return diagnostic(err, "install", e, 2),
    };
    let xml = match render_service_plist(&spec) {
        Ok(xml) => xml,
        Err(e) => return diagnostic(err, "install", e, 1),
    };
    let mut result = json!({"ok":true,"label":spec.label,"plist_path":spec.plist_path,"binary":spec.binary_path,"state_dir":spec.state_dir,"listen":spec.listen,"service_id":spec.service_id,"log_path":spec.log_path});
    if dry_run {
        result["dry_run"] = true.into();
        result["plist"] = xml.clone().into();
        return if json_out {
            crate::cli::write_json(out, &result)
        } else if out.write_all(xml.as_bytes()).is_ok() {
            0
        } else {
            69
        };
    }
    if !macos(p) {
        return diagnostic(err, "install", "requires macOS LaunchAgents", 1);
    }
    if let Err(e) = prepare_state_dir(&spec.state_dir) {
        return diagnostic(err, "install", &format!("state directory: {e}"), 1);
    }
    let staged = match StagedPlist::stage(&spec.plist_path, xml.as_bytes(), p) {
        Ok(staged) => staged,
        Err(e) => return diagnostic(err, "install", &format!("stage plist failed: {e}"), 1),
    };
    let domain = format!("gui/{}", p.uid());
    let target = format!("{domain}/{}", spec.label);
    let bootout = p.bootout(&target);
    if let BootoutOutcome::Indeterminate(e) | BootoutOutcome::Failed(e) = bootout {
        return diagnostic(err, "install", &format!("launchctl bootout failed: {e}"), 1);
    }
    let path = spec.plist_path.to_string_lossy();
    // launchd can take a moment to release the label after a successful bootout.
    let bootstrap = || {
        let args = ["bootstrap", &domain, &path];
        let first = p.launchctl(&args);
        if first.is_err() && bootout == BootoutOutcome::Unloaded {
            std::thread::sleep(Duration::from_millis(150));
            return p.launchctl(&args);
        }
        first
    };
    let original = staged.original;
    if let Err(e) = staged.publish(p) {
        let mut message = format!("publish plist failed: {e}");
        if bootout == BootoutOutcome::Unloaded
            && original_in_place(&spec.plist_path, original.as_ref())
            && bootstrap().is_err()
        {
            message.push_str(". Rollback bootstrap failed");
        }
        return diagnostic(err, "install", &message, 1);
    }
    if bootstrap().is_err() {
        return diagnostic(err, "install", "launchctl bootstrap failed", 1);
    }
    if p.launchctl(&["kickstart", "-k", &target]).is_err() {
        return diagnostic(err, "install", "launchctl kickstart failed", 1);
    }
    let url = format!("http://{}", spec.listen);
    let deadline = Instant::now() + p.probe_wait();
    let health = loop {
        let h = p.health(&url);
        if h.is_ok() || Instant::now() >= deadline {
            break h;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    result["launchctl"] = parse_launchctl_print(p.launchctl(&["print", &target]));
    result["healthy"] = health.is_ok().into();
    result["ok"] = health.is_ok().into();
    match health {
        Ok(h) => result["health"] = h,
        Err(e) => {
            result["health_error"] = e.into();
            if json_out {
                crate::cli::write_json(out, &result);
            }
            return diagnostic(err, "install", "loaded but health probe failed", 1);
        }
    }
    if json_out {
        crate::cli::write_json(out, &result)
    } else {
        let _ = writeln!(
            out,
            "installed & running {} on {url} (service_id={}, plist={})",
            spec.label,
            spec.service_id,
            spec.plist_path.display()
        );
        0
    }
}
fn uninstall(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    p: &dyn ServicePlatform,
) -> i32 {
    let f = parse_flags(args, &["--plist"], &["--json"]);
    if f.invalid {
        return diagnostic(err, "uninstall", "invalid flags", 2);
    }
    if !macos(p) {
        return diagnostic(err, "uninstall", "requires macOS LaunchAgents", 1);
    }
    let path = match plist_path(f.get("--plist"), p) {
        Ok(p) => p,
        Err(e) => return diagnostic(err, "uninstall", e, 1),
    };
    let target = format!("gui/{}/{LABEL}", p.uid());
    let unloaded = match p.bootout(&target) {
        BootoutOutcome::Unloaded => true,
        BootoutOutcome::NotLoaded => false,
        BootoutOutcome::Indeterminate(e) | BootoutOutcome::Failed(e) => {
            return diagnostic(
                err,
                "uninstall",
                &format!("launchctl bootout failed: {e}"),
                1,
            );
        }
    };
    let removed = match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {
            if fs::remove_file(&path).is_err() {
                return diagnostic(err, "uninstall", "remove plist failed", 1);
            }
            true
        }
        Ok(_) => return diagnostic(err, "uninstall", "refusing non-regular plist path", 1),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return diagnostic(err, "uninstall", "inspect plist failed", 1),
    };
    if f.has("--json") {
        crate::cli::write_json(
            out,
            &json!({"ok":true,"label":LABEL,"plist_path":path,"unloaded":unloaded,"removed":removed}),
        )
    } else {
        let _ = writeln!(
            out,
            "uninstalled {LABEL} (unloaded={unloaded}, removed={removed})"
        );
        0
    }
}
fn status(
    args: &[String],
    base: &str,
    token: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
    p: &dyn ServicePlatform,
) -> i32 {
    let f = parse_flags(
        args,
        &["--plist", "--listen", "--url", "--session-file"],
        &["--launchd", "--json"],
    );
    if f.invalid {
        return diagnostic(err, "status", "invalid flags", 2);
    }
    let path = plist_path(f.get("--plist"), p).unwrap_or_default();
    let installed = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
    let listen = if f.has("--listen") {
        match validate_loopback_listen(f.get("--listen")) {
            Ok(v) => v,
            Err(e) => return diagnostic(err, "status", e, 2),
        }
    } else {
        DEFAULT_LISTEN.into()
    };
    let url = resolve_sso_url(
        if f.has("--url") {
            f.get("--url").into()
        } else if base.is_empty() {
            format!("http://{listen}")
        } else {
            base.into()
        }
        .as_str(),
    );
    let target = format!("gui/{}/{LABEL}", p.uid());
    let lc = if macos(p) {
        parse_launchctl_print(p.launchctl(&["print", &target]))
    } else {
        json!({"loaded":false,"running":false,"state":"unsupported_os"})
    };
    let health = p.health(&url);
    let healthy = health.is_ok();
    let mut res = json!({"ok":healthy,"label":LABEL,"plist_path":path,"installed":installed,"url":url,"launchctl":lc,"healthy":healthy});
    match &health {
        Ok(h) => res["health"] = h.clone(),
        Err(e) => res["health_error"] = (*e).into(),
    }
    if healthy
        && let Ok((bearer, cached)) = resolve_bearer(&url, token, f.get("--session-file"), err)
        && !bearer.is_empty()
        && let Ok(client) = SsoHttpClient::new(&url, &bearer)
    {
        if let Ok((200, raw)) = client.request("GET", "/auth/me", &[], None)
            && let Ok(v) = serde_json::from_slice::<Value>(&raw)
        {
            if cached.is_none() {
                crate::session_cache::warn(
                    &crate::sso_auth_cmd::session_from_me(&url, &bearer, &v),
                    err,
                );
            }
            res["auth_me"] = v;
        }
        if let Ok((200, raw)) = client.request("GET", "/v1/status", &[], None)
            && let Ok(v) = serde_json::from_slice::<Value>(&raw)
        {
            res["service_status"] = v;
        }
    }
    if f.has("--json") {
        let code = crate::cli::write_json(out, &res);
        if code != 0 {
            return code;
        }
    } else {
        let _ = writeln!(
            out,
            "service: {LABEL} (installed={installed}, launchd={}, url={url}, healthy={healthy})",
            text(&lc, "state")
        );
        if let Some(auth) = res["health"].get("auth") {
            let _ = writeln!(
                out,
                "auth: provider={} seallink={} service_id={}",
                text(auth, "provider"),
                auth["seallink_enabled"],
                text(auth, "service_id")
            );
        }
        if let Some(me) = res.get("auth_me") {
            let _ = writeln!(
                out,
                "caller: {} (role={})",
                text(me, "name"),
                text(me, "role")
            );
        }
        if let Some(counts) = res["service_status"]["data"].get("counts") {
            let _ = writeln!(
                out,
                "leases: active={} queued={} audit_rows={}",
                counts["active_leases"], counts["queued_requests"], counts["audit_rows"]
            );
        }
        if !healthy {
            let _ = writeln!(err, "health probe failed");
        }
    }
    if healthy { 0 } else { 69 }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Platform {
        home: PathBuf,
        exit_code: Option<i32>,
        stderr: &'static str,
    }

    impl ServicePlatform for Platform {
        fn os(&self) -> &str {
            "macos"
        }
        fn uid(&self) -> u32 {
            501
        }
        fn home(&self) -> Result<PathBuf, &'static str> {
            Ok(self.home.clone())
        }
        fn launchctl(&self, _: &[&str]) -> Result<String, &'static str> {
            Err("unexpected launchctl call")
        }
        fn bootout(&self, target: &str) -> BootoutOutcome {
            assert_eq!(target, format!("gui/501/{LABEL}"));
            if confirms_service_absent(self.exit_code, self.stderr) {
                BootoutOutcome::NotLoaded
            } else {
                BootoutOutcome::Failed(self.stderr.into())
            }
        }
    }

    #[test]
    fn uninstall_is_idempotent_when_launchctl_confirms_absence()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let p = Platform {
            home: temp.path().into(),
            exit_code: Some(3),
            stderr: "Boot-out failed: 3: No such process\n",
        };
        let plist = plist_path("", &p)?;
        fs::create_dir_all(temp.path().join("Library/LaunchAgents"))?;
        fs::write(&plist, b"fixture plist")?;
        for removed in [true, false] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(uninstall(&["--json".into()], &mut out, &mut err, &p), 0);
            let result: Value = serde_json::from_slice(&out)?;
            assert_eq!(result["unloaded"], false);
            assert_eq!(result["removed"], removed);
            assert!(!plist.exists());
        }
        Ok(())
    }

    #[test]
    fn uninstall_retains_plist_when_bootout_fails() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let p = Platform {
            home: temp.path().into(),
            exit_code: Some(5),
            stderr: "Boot-out failed: 5: Input/output error\n",
        };
        let plist = plist_path("", &p)?;
        fs::create_dir_all(temp.path().join("Library/LaunchAgents"))?;
        fs::write(&plist, b"fixture plist")?;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(uninstall(&[], &mut out, &mut err, &p), 1);
        assert!(String::from_utf8(err)?.contains("launchctl bootout failed"));
        assert_eq!(fs::read(&plist)?, b"fixture plist");
        Ok(())
    }

    #[test]
    fn install_requires_a_private_non_symlink_state_directory() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let state = root.join("state");
        prepare_state_dir(&state)?;
        let alias = root.join("alias");
        symlink(&state, &alias)?;
        assert!(prepare_state_dir(&alias).is_err());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755))?;
        assert!(prepare_state_dir(&state).is_err());
        Ok(())
    }
}
