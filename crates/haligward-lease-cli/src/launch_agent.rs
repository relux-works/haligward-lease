use nix::unistd::{Uid, User};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};
pub const LABEL: &str = "works.relux.haligward-lease";
pub const XML_HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n";
pub fn system_home() -> Result<PathBuf, &'static str> {
    let uid = Uid::effective();
    if uid.is_root() {
        return Err("unsafe_state_path");
    }
    let user = User::from_uid(uid)
        .map_err(|_| "unsafe_state_path")?
        .ok_or("unsafe_state_path")?;
    if !user.dir.is_absolute() {
        return Err("unsafe_state_path");
    }
    Ok(user.dir)
}
pub fn default_state_dir(home: &Path) -> PathBuf {
    for name in [".haligward-lease", ".archon-lease", ".swarma-lease"] {
        let path = home.join(name);
        if !matches!(std::fs::symlink_metadata(&path),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            return path;
        }
    }
    home.join(".haligward-lease")
}
pub fn default_socket_path() -> Result<PathBuf, &'static str> {
    let path = default_state_dir(&system_home()?).join("service.sock");
    let capacity = if cfg!(target_os = "macos") { 104 } else { 108 };
    if path.as_os_str().len() + 1 > capacity {
        return Err("socket_path_too_long");
    }
    Ok(path)
}
#[derive(Clone)]
pub struct LaunchAgentDefinition {
    pub label: String,
    pub arguments: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub requires_background_session: bool,
}
pub fn definition_for_home(home: &Path) -> LaunchAgentDefinition {
    LaunchAgentDefinition {
        label: LABEL.into(),
        arguments: vec![
            home.join("Library/Application Support/haligward-lease/bin/haligward-lease")
                .to_string_lossy()
                .into_owned(),
            "serve".into(),
        ],
        environment: BTreeMap::new(),
        requires_background_session: false,
    }
}
pub fn escape_xml(value: &str) -> Result<String, &'static str> {
    let mut out = String::new();
    for c in value.chars() {
        if !matches!(c,'\t'|'\n'|'\r'|'\u{20}'..='\u{d7ff}'|'\u{e000}'..='\u{fffd}'|'\u{10000}'..='\u{10ffff}')
        {
            return Err("invalid XML character in plist text");
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&#39;"),
            '"' => out.push_str("&#34;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    Ok(out)
}
fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with(['.', '-'])
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
}
fn valid_env(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .enumerate()
            .all(|(i, c)| c.is_ascii_alphabetic() || c == b'_' || (i > 0 && c.is_ascii_digit()))
}
pub fn render_launch_agent(d: &LaunchAgentDefinition) -> Result<String, &'static str> {
    if !valid_label(&d.label)
        || d.arguments
            .first()
            .is_none_or(|a| !Path::new(a).is_absolute())
        || d.arguments.iter().any(|a| a.is_empty())
        || d.environment.keys().any(|k| !valid_env(k))
    {
        return Err("invalid launch agent definition");
    }
    let mut out = XML_HEADER.to_owned();
    out.push_str(&format!("    <key>Label</key>\n    <string>{}</string>\n    <key>ProgramArguments</key>\n    <array>\n",escape_xml(&d.label)?));
    for a in &d.arguments {
        out.push_str(&format!("        <string>{}</string>\n", escape_xml(a)?));
    }
    out.push_str("    </array>\n");
    if d.requires_background_session {
        out.push_str("    <key>LimitLoadToSessionType</key>\n    <string>Background</string>\n");
    }
    out.push_str("    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <true/>\n");
    if !d.environment.is_empty() {
        out.push_str("    <key>EnvironmentVariables</key>\n    <dict>\n");
        for (k, v) in &d.environment {
            out.push_str(&format!(
                "        <key>{}</key>\n        <string>{}</string>\n",
                escape_xml(k)?,
                escape_xml(v)?
            ));
        }
        out.push_str("    </dict>\n");
    }
    out.push_str("</dict>\n</plist>\n");
    if [
        "__LABEL__",
        "__PROGRAM_ARGUMENTS__",
        "__ENVIRONMENT_",
        "__SESSION_TYPE_LIMIT__",
    ]
    .iter()
    .any(|p| out.contains(p))
    {
        return Err("launch agent template has an unreplaced placeholder");
    }
    Ok(out)
}
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if args.len() != 1 {
        let _ = writeln!(err, "usage: haligward-lease launch-agent");
        return 2;
    }
    if !cfg!(target_os = "macos") {
        let _ = writeln!(err, "launch-agent is available on macOS only");
        return 1;
    }
    let result = system_home().and_then(|home| render_launch_agent(&definition_for_home(&home)));
    match result {
        Ok(xml) => {
            if out.write_all(xml.as_bytes()).is_ok() {
                0
            } else {
                let _ = writeln!(err, "launch-agent: write plist failed");
                1
            }
        }
        Err(e) => {
            let _ = writeln!(err, "launch-agent: {e}");
            1
        }
    }
}
