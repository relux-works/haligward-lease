use crate::{
    flags::parse_config,
    hooks::parse_go_duration,
    launch_agent::{LABEL, XML_HEADER, escape_xml},
};
use std::{
    fs,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9110";
pub const DEFAULT_SERVICE_ID: &str = "haligward-lease.local";
pub const DEFAULT_REGISTRY: &str = "http://127.0.0.1:9106";
pub const PLIST_NAME: &str = "works.relux.haligward-lease.plist";
#[derive(Clone)]
pub struct ServiceSpec {
    pub label: String,
    pub plist_path: PathBuf,
    pub binary_path: PathBuf,
    pub state_dir: PathBuf,
    pub listen: String,
    pub auth_provider: String,
    pub service_id: String,
    pub registry: String,
    pub network: String,
    pub genesis: String,
    pub bootstrap_superadmins: Vec<String>,
    pub superadmin_ttl: String,
    pub session_ttl: String,
    pub log_path: PathBuf,
    pub home: PathBuf,
    pub path_env: String,
}
pub fn validate_loopback_listen(raw: &str) -> Result<String, &'static str> {
    let addr = raw.trim();
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:").ok_or("invalid listen address")?
    } else {
        addr.split_once(':').ok_or("invalid listen address")?
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
        return Err("invalid listen address");
    }
    if host != "localhost" && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        return Err("refusing non-loopback listen address");
    }
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}
pub fn is_temp_path(path: &Path) -> bool {
    [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
    ]
    .iter()
    .any(|p| path.starts_with(p))
}
pub fn has_git_ancestor(path: &Path) -> bool {
    path.parent().is_some_and(|p| {
        p.ancestors()
            .any(|dir| fs::symlink_metadata(dir.join(".git")).is_ok())
    })
}
pub fn validate_installed_binary(
    path: &Path,
    allow_dev: bool,
    is_temp: impl Fn(&Path) -> bool,
) -> Result<PathBuf, &'static str> {
    if path.as_os_str().is_empty() {
        return Err("binary path required");
    }
    let abs = std::path::absolute(path).map_err(|_| "invalid binary path")?;
    let meta = fs::symlink_metadata(&abs).map_err(|_| "standalone binary not found")?;
    let resolved = fs::canonicalize(&abs).map_err(|_| "cannot resolve binary")?;
    let target = fs::metadata(&resolved).map_err(|_| "cannot inspect binary")?;
    if !target.is_file() || target.mode() & 0o111 == 0 {
        return Err("binary must be a regular executable file");
    }
    // Writable binaries remain refused with --allow-dev-path, matching Go's safety invariant.
    if target.mode() & 0o022 != 0 {
        return Err("binary has unsafe group/other write permissions");
    }
    if target.uid() != 0 && target.uid() != rustix::process::geteuid().as_raw() {
        return Err("binary must be owned by the effective user or root");
    }
    if !allow_dev
        && (meta.file_type().is_symlink() || has_git_ancestor(&resolved) || is_temp(&resolved))
    {
        return Err(
            "refusing symlinked, git repository, or temporary binary (pass --allow-dev-path for development)",
        );
    }
    Ok(resolved)
}
pub fn parse_install(
    args: &[String],
    home: &Path,
    is_temp: impl Fn(&Path) -> bool,
) -> Result<(ServiceSpec, bool, bool), &'static str> {
    let values = [
        "--listen",
        "--auth-provider",
        "--service-id",
        "--seallink-service-id",
        "--registry",
        "--seallink-registry",
        "--network",
        "--seallink-network",
        "--genesis",
        "--seallink-genesis",
        "--bootstrap-superadmin",
        "--seallink-bootstrap-superadmin",
        "--superadmin-ttl",
        "--session-ttl",
        "--state-dir",
        "--bin",
        "--plist",
        "--log",
    ];
    let f = parse_config(
        args,
        &values,
        &["--allow-dev-path", "--dry-run", "--json"],
        &["--bootstrap-superadmin", "--seallink-bootstrap-superadmin"],
    )?;
    let get = |k: &str, default: &str| {
        f.get(k)
            .and_then(|v| v.last())
            .map(|v| v.trim())
            .unwrap_or(default)
            .to_owned()
    };
    let home = std::path::absolute(home).map_err(|_| "invalid home")?;
    let mut s = ServiceSpec {
        label: LABEL.into(),
        plist_path: home.join("Library/LaunchAgents").join(PLIST_NAME),
        binary_path: home.join(".local/bin/haligward-lease"),
        state_dir: home.join(".haligward-lease"),
        listen: get("--listen", DEFAULT_LISTEN),
        auth_provider: get("--auth-provider", "seallink"),
        service_id: DEFAULT_SERVICE_ID.into(),
        registry: DEFAULT_REGISTRY.into(),
        network: "regtest".into(),
        genesis: String::new(),
        bootstrap_superadmins: vec![],
        superadmin_ttl: get("--superadmin-ttl", "20m"),
        session_ttl: get("--session-ttl", "8h"),
        log_path: PathBuf::new(),
        path_env: format!(
            "{}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            home.join(".local/bin").display()
        ),
        home,
    };
    // Aliases have last-argument-wins semantics, while identical flags cannot repeat.
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (k, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if !values.contains(&k) {
            continue;
        }
        let v = inline
            .or_else(|| iter.next().map(String::as_str))
            .ok_or("invalid flag")?
            .trim();
        if v.is_empty() {
            return Err("empty flag value");
        }
        match k {
            "--service-id" | "--seallink-service-id" => s.service_id = v.into(),
            "--registry" | "--seallink-registry" => s.registry = v.into(),
            "--network" | "--seallink-network" => s.network = v.into(),
            "--genesis" | "--seallink-genesis" => s.genesis = v.into(),
            "--bootstrap-superadmin" | "--seallink-bootstrap-superadmin" => {
                s.bootstrap_superadmins.extend(
                    v.split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_owned),
                )
            }
            _ => {}
        }
    }
    s.listen = validate_loopback_listen(&s.listen)?;
    for (flag, target) in [
        ("--bin", &mut s.binary_path),
        ("--state-dir", &mut s.state_dir),
        ("--plist", &mut s.plist_path),
    ] {
        if f.contains_key(flag) {
            *target = std::path::absolute(get(flag, "")).map_err(|_| "invalid path")?;
        }
    }
    s.binary_path =
        validate_installed_binary(&s.binary_path, f.contains_key("--allow-dev-path"), is_temp)?;
    // Apply the daemon's component and socket length checks even for --dry-run.
    haligward_lease_server::unix_server::validate_paths(
        &s.state_dir.join("service.sock"),
        &s.state_dir,
    )
    .map_err(|_| "invalid state directory or socket path")?;
    s.log_path = if f.contains_key("--log") {
        std::path::absolute(get("--log", "")).map_err(|_| "invalid log path")?
    } else {
        s.state_dir.join("service.log")
    };
    if !matches!(s.auth_provider.as_str(), "seallink" | "dual" | "stub") {
        return Err("invalid auth provider");
    }
    if parse_go_duration(&s.superadmin_ttl)? < 1_000_000_000
        || parse_go_duration(&s.session_ttl)? < 1_000_000_000
    {
        return Err("invalid TTL");
    }
    Ok((s, f.contains_key("--dry-run"), f.contains_key("--json")))
}
pub fn render_service_plist(s: &ServiceSpec) -> Result<String, &'static str> {
    let mut args = vec![
        s.binary_path.to_string_lossy().into_owned(),
        "serve".into(),
        "--listen".into(),
        s.listen.clone(),
        "--state-dir".into(),
        s.state_dir.to_string_lossy().into_owned(),
    ];
    for (flag, value) in [
        ("--auth-provider", &s.auth_provider),
        ("--seallink-service-id", &s.service_id),
        ("--seallink-registry", &s.registry),
        ("--seallink-network", &s.network),
        ("--seallink-genesis", &s.genesis),
    ] {
        if !value.is_empty() {
            args.extend([flag.into(), value.clone()]);
        }
    }
    for admin in &s.bootstrap_superadmins {
        args.extend(["--seallink-bootstrap-superadmin".into(), admin.clone()]);
    }
    for (flag, value) in [
        ("--superadmin-ttl", &s.superadmin_ttl),
        ("--session-ttl", &s.session_ttl),
    ] {
        if !value.is_empty() {
            args.extend([flag.into(), value.clone()]);
        }
    }
    let mut out = XML_HEADER.to_owned();
    fn kv(out: &mut String, key: &str, value: &str) -> Result<(), &'static str> {
        out.push_str(&format!(
            "\t<key>{}</key>\n\t<string>{}</string>\n",
            escape_xml(key)?,
            escape_xml(value)?
        ));
        Ok(())
    }
    kv(&mut out, "Label", &s.label)?;
    out.push_str("\t<key>ProgramArguments</key>\n\t<array>\n");
    for a in args {
        out.push_str(&format!("\t\t<string>{}</string>\n", escape_xml(&a)?));
    }
    out.push_str("\t</array>\n");
    kv(&mut out, "LimitLoadToSessionType", "Aqua")?;
    out.push_str("\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n\t<key>ThrottleInterval</key>\n\t<integer>5</integer>\n\t<key>Umask</key>\n\t<integer>63</integer>\n\t<key>EnvironmentVariables</key>\n\t<dict>\n");
    out.push_str(&format!("\t\t<key>HOME</key>\n\t\t<string>{}</string>\n\t\t<key>PATH</key>\n\t\t<string>{}</string>\n\t</dict>\n",escape_xml(&s.home.to_string_lossy())?,escape_xml(&s.path_env)?));
    kv(&mut out, "StandardOutPath", &s.log_path.to_string_lossy())?;
    kv(&mut out, "StandardErrorPath", &s.log_path.to_string_lossy())?;
    out.push_str("</dict>\n</plist>\n");
    Ok(out)
}
