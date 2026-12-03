#![forbid(unsafe_code)]
mod common;
use common::{TestResult, args};
use haligward_lease_cli::launch_agent::*;
use std::{path::Path, process::Command};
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
