#![cfg(not(miri))]
#![forbid(unsafe_code)]
mod common;
use common::{TestResult, args};
use haligward_lease_cli::launch_agent::*;
use haligward_lease_cli::service_lifecycle::PLIST_NAME;
use haligward_lease_cli::service_ops::{self, BootoutOutcome, ServicePlatform};
use std::{
    cell::{Cell, RefCell},
    ffi::OsStr,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    StageSync,
    Bootout,
    Rename,
    RenameAndBootstrap,
    DirectorySync,
}

struct InstallPlatform {
    home: PathBuf,
    calls: RefCell<Vec<String>>,
    failure: Option<Failure>,
    staged: Cell<bool>,
    loaded: bool,
}

impl ServicePlatform for InstallPlatform {
    fn os(&self) -> &str {
        "macos"
    }
    fn uid(&self) -> u32 {
        501
    }
    fn home(&self) -> Result<PathBuf, &'static str> {
        Ok(self.home.clone())
    }
    fn sync_plist(&self, file: &fs::File) -> io::Result<()> {
        let meta = file.metadata()?;
        if meta.is_dir() {
            if self.failure == Some(Failure::DirectorySync) {
                return Err(io::Error::other("injected directory sync failure"));
            }
        } else {
            assert!(self.calls.borrow().is_empty());
            assert_eq!(meta.mode() & 0o777, 0o644);
            assert!(meta.len() > 0);
            if self.failure == Some(Failure::StageSync) {
                return Err(io::Error::other("injected file sync failure"));
            }
            file.sync_all()?;
            self.staged.set(true);
            return Ok(());
        }
        file.sync_all()
    }
    fn rename_plist(&self, dir: &fs::File, staged: &str, leaf: &OsStr) -> io::Result<()> {
        assert_eq!(*self.calls.borrow(), [format!("bootout gui/501/{LABEL}")]);
        if matches!(
            self.failure,
            Some(Failure::Rename | Failure::RenameAndBootstrap)
        ) {
            return Err(io::Error::other("injected rename failure"));
        }
        Ok(rustix::fs::renameat(dir, staged, dir, leaf)?)
    }
    fn bootout(&self, target: &str) -> BootoutOutcome {
        assert!(self.staged.get());
        self.calls.borrow_mut().push(format!("bootout {target}"));
        if self.failure == Some(Failure::Bootout) {
            BootoutOutcome::Indeterminate("indeterminate I/O error".into())
        } else if self.loaded {
            BootoutOutcome::Unloaded
        } else {
            BootoutOutcome::NotLoaded
        }
    }
    fn launchctl(&self, words: &[&str]) -> Result<String, &'static str> {
        self.calls.borrow_mut().push(words.join(" "));
        if let ["bootstrap", _, path] = words
            && self.failure.is_some()
        {
            assert_eq!(
                fs::read(path).ok().as_deref(),
                Some(&b"existing plist\n"[..])
            );
            if self.failure == Some(Failure::RenameAndBootstrap) {
                return Err("injected bootstrap failure");
            }
        }
        Ok("state = running".into())
    }
    fn health(&self, _: &str) -> Result<serde_json::Value, &'static str> {
        Ok(serde_json::json!({"status":"ok"}))
    }
}

fn install_platform(dir: &Path) -> std::io::Result<InstallPlatform> {
    let home = dir.canonicalize()?;
    let bin = home.join(".local/bin/haligward-lease");
    fs::create_dir_all(home.join(".local/bin"))?;
    fs::write(&bin, b"fixture executable")?;
    fs::set_permissions(bin, fs::Permissions::from_mode(0o755))?;
    Ok(InstallPlatform {
        home,
        calls: RefCell::default(),
        failure: None,
        staged: Cell::default(),
        loaded: false,
    })
}

#[test]
fn install_rejects_state_dir_aliases_before_render_or_launch() -> TestResult {
    let dir = tempfile::tempdir_in("/tmp")?;
    let platform = install_platform(dir.path())?;
    let state = platform.home.join("state");
    let alias = platform.home.join("alias");
    symlink(&platform.home, &alias)?;
    let mut aliases = vec![alias.join("state"), alias];
    let var_temp;
    if cfg!(target_os = "macos") {
        assert!(state.starts_with("/private/tmp"));
        aliases.push(dir.path().join("state"));
        var_temp = tempfile::tempdir_in("/var/tmp")?;
        aliases.push(var_temp.path().join("state"));
    }
    for path in aliases {
        for dry_run in [false, true] {
            let mut words = args(&[
                "install",
                "--allow-dev-path",
                "--state-dir",
                path.to_str().ok_or("state path")?,
            ]);
            if dry_run {
                words.push("--dry-run".into());
            }
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_ne!(
                service_ops::run(&words, "", "", &mut out, &mut err, &platform),
                0
            );
            assert!(String::from_utf8(err)?.contains("state directory"));
            assert!(out.is_empty());
        }
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut words = args(&[
        "install",
        "--allow-dev-path",
        "--state-dir",
        state.to_str().ok_or("state path")?,
    ]);
    words.push("--dry-run".into());
    assert_eq!(
        service_ops::run(&words, "", "", &mut out, &mut err, &platform),
        0
    );
    assert!(String::from_utf8(out)?.contains(&format!("<string>{}</string>", state.display())));
    assert!(platform.calls.borrow().is_empty());
    assert!(!state.exists());
    words.pop();
    assert_eq!(
        service_ops::run(&words, "", "", &mut Vec::new(), &mut err, &platform),
        0
    );
    assert!(state.is_dir());
    let plist = platform.home.join("Library/LaunchAgents").join(PLIST_NAME);
    assert!(fs::read_to_string(plist)?.contains(&format!("<string>{}</string>", state.display())));
    Ok(())
}

fn failed_replacement(failure: Failure, loaded: bool, message: &str) -> TestResult {
    let dir = tempfile::tempdir_in("/tmp")?;
    let mut platform = install_platform(dir.path())?;
    platform.failure = Some(failure);
    platform.loaded = loaded;
    let agents = platform.home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents)?;
    let plist = agents.join(PLIST_NAME);
    fs::write(&plist, b"existing plist\n")?;
    let original = fs::metadata(&plist)?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        service_ops::run(
            &args(&["install", "--allow-dev-path"]),
            "",
            "",
            &mut out,
            &mut err,
            &platform,
        ),
        1
    );
    let err = String::from_utf8(err)?;
    assert!(err.contains(message), "{err}");
    let mut expected = Vec::new();
    if failure != Failure::StageSync {
        expected.push(format!("bootout gui/501/{LABEL}"));
    }
    if loaded
        && matches!(
            failure,
            Failure::Rename | Failure::DirectorySync | Failure::RenameAndBootstrap
        )
    {
        expected.push(format!("bootstrap gui/501 {}", plist.display()));
    }
    if failure == Failure::RenameAndBootstrap {
        expected.push(format!("bootstrap gui/501 {}", plist.display()));
        assert!(err.contains("Rollback bootstrap failed"), "{err}");
    }
    assert_eq!(*platform.calls.borrow(), expected);
    assert_eq!(fs::read_dir(&agents)?.count(), 1);
    assert_eq!(fs::metadata(&plist)?.ino(), original.ino());
    assert_eq!(fs::read(plist)?, b"existing plist\n");
    Ok(())
}

#[test]
fn install_staging_failure_leaves_running_agent_untouched() -> TestResult {
    failed_replacement(Failure::StageSync, true, "injected file sync failure")
}

#[test]
fn install_preserves_plist_on_indeterminate_bootout() -> TestResult {
    failed_replacement(Failure::Bootout, true, "launchctl bootout failed")
}

#[test]
fn install_publish_failure_reloads_only_a_previously_loaded_agent() -> TestResult {
    for loaded in [true, false] {
        failed_replacement(Failure::Rename, loaded, "injected rename failure")?;
        failed_replacement(
            Failure::DirectorySync,
            loaded,
            "injected directory sync failure",
        )?;
    }
    Ok(())
}

#[test]
fn install_reports_both_publication_and_rollback_failures() -> TestResult {
    failed_replacement(Failure::RenameAndBootstrap, true, "injected rename failure")
}

#[test]
fn stable_absolute_program_and_opt_in_background_limit() -> TestResult {
    let mut definition = definition_for_home(Path::new("/fixture/account"));
    assert_eq!(
        definition.arguments,
        args(&[
            "/fixture/account/Library/Application Support/haligward-lease/bin/haligward-lease",
            "serve"
        ])
    );
    let xml = render_launch_agent(&definition)?;
    assert!(xml.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(xml.contains("<key>KeepAlive</key>\n    <true/>"));
    assert!(!xml.contains("LimitLoadToSessionType"));
    assert!(!xml.contains("EnvironmentVariables"));
    definition.requires_background_session = true;
    assert!(
        render_launch_agent(&definition)?
            .contains("<key>LimitLoadToSessionType</key>\n    <string>Background</string>")
    );
    Ok(())
}
#[test]
fn xml_special_characters_are_escaped_and_environment_is_sorted() -> TestResult {
    let mut definition = definition_for_home(Path::new("/fixture/A&B <account>"));
    definition
        .environment
        .insert("Z_KEY".into(), "left&<right>".into());
    definition
        .environment
        .insert("A_KEY".into(), "\"'\t\n\r".into());
    let xml = render_launch_agent(&definition)?;
    for expected in [
        "A&amp;B &lt;account&gt;",
        "left&amp;&lt;right&gt;",
        "&#34;&#39;&#x9;&#xA;&#xD;",
    ] {
        assert!(xml.contains(expected));
    }
    assert!(xml.find("A_KEY") < xml.find("Z_KEY"));
    Ok(())
}
#[test]
fn unsafe_definitions_and_xml_controls_fail_closed() {
    for control in ['\0', '\u{1}', '\u{b}', '\u{fffe}', '\u{ffff}'] {
        assert!(escape_xml(&format!("bad{control}text")).is_err());
    }
    let valid = definition_for_home(Path::new("/fixture/account"));
    let mut invalid = valid.clone();
    invalid.arguments[0] = "relative/program".into();
    assert!(render_launch_agent(&invalid).is_err());
    let mut invalid = valid.clone();
    invalid.label = "../label".into();
    assert!(render_launch_agent(&invalid).is_err());
    let mut invalid = valid.clone();
    invalid.environment.insert("BAD=KEY".into(), "value".into());
    assert!(render_launch_agent(&invalid).is_err());
    let mut invalid = valid.clone();
    invalid.environment.insert("1BAD".into(), "value".into());
    assert!(render_launch_agent(&invalid).is_err());
    let mut invalid = valid;
    invalid.arguments.push("".into());
    assert!(render_launch_agent(&invalid).is_err());
}
#[test]
fn launch_agent_uses_system_account_home_and_rejects_extra_flags() -> TestResult {
    let binary = env!("CARGO_BIN_EXE_haligward-lease");
    let output = Command::new(binary)
        .arg("launch-agent")
        .env("HOME", "/fixture/untrusted-home")
        .output()?;
    if cfg!(target_os = "macos") {
        assert!(output.status.success());
        let home = system_home()?;
        let expected = escape_xml(
            &home
                .join("Library/Application Support/haligward-lease/bin/haligward-lease")
                .to_string_lossy(),
        )?;
        assert!(String::from_utf8_lossy(&output.stdout).contains(&expected));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("untrusted-home"));
    } else {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("available on macOS only"));
    }
    let output = Command::new(binary)
        .args(["launch-agent", "--write"])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "usage: haligward-lease launch-agent\n"
    );
    Ok(())
}
