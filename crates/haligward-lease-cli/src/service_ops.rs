use crate::{
    flags::parse_flags,
    launch_agent::LABEL,
    service_lifecycle::*,
    sso_auth_cmd::{SsoHttpClient, resolve_bearer, resolve_sso_url, text},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

/// Platform side effects are injectable so lifecycle tests never touch the live LaunchAgent.
pub trait ServicePlatform {
    fn os(&self) -> &str;
    fn uid(&self) -> u32;
    fn home(&self) -> Result<PathBuf, &'static str>;
    fn is_temp(&self, path: &Path) -> bool {
        is_temp_path(path)
    }
    fn launchctl(&self, args: &[&str]) -> Result<String, &'static str>;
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
    if fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&spec.state_dir)
        .is_err()
    {
        return diagnostic(err, "install", "create state directory failed", 1);
    }
    if crate::session_cache::atomic_write(&spec.plist_path, xml.as_bytes(), 0o644, 0o755).is_err() {
        return diagnostic(err, "install", "write plist failed", 1);
    }
    let domain = format!("gui/{}", p.uid());
    let target = format!("{domain}/{}", spec.label);
    let bootout = p.launchctl(&["bootout", &target]);
    let path = spec.plist_path.to_string_lossy();
    let mut bootstrap = p.launchctl(&["bootstrap", &domain, &path]);
    if bootstrap.is_err() && bootout.is_ok() {
        std::thread::sleep(Duration::from_millis(150));
        bootstrap = p.launchctl(&["bootstrap", &domain, &path]);
    }
    if bootstrap.is_err() {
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
    let unloaded = p.launchctl(&["bootout", &target]).is_ok();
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
