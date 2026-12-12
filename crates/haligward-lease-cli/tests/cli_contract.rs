#![cfg(not(miri))]
#![forbid(unsafe_code)]
mod common;
use common::{TestResult, args};
use haligward_lease_cli::{cli::*, hooks::*, launch_agent::*, transport::*};
use haligward_lease_wire::{
    WireRequest, WireResponse, cli_exit_status_for_code, parse_cli_duration,
};
use serde_json::{Map, json};
use std::{cell::RefCell, process::Command};

fn request(words: &[&str], token: bool) -> Result<WireRequest, String> {
    build_request(&args(words), token).map_err(|e| format!("{e:?}"))
}
#[test]
fn exact_wire_error_and_no_private_reflection() -> TestResult {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_at_url(
            &args(&[
                "lease",
                "request",
                "--tag",
                "private/rejected/value",
                "--duration",
                "10s",
                "--no-wait",
                "--json"
            ]),
            &mut out,
            &mut err,
            "http://127.0.0.1:1",
            "test-bearer"
        ),
        2
    );
    assert_eq!(
        String::from_utf8(out)?,
        "{\"version\":1,\"type\":\"response\",\"op\":\"lease.acquire\",\"state\":\"error\",\"data\":{},\"code\":\"invalid_tag\"}\n"
    );
    assert!(err.is_empty());
    Ok(())
}
#[test]
fn ambiguous_and_known_request_keys_match_go() -> TestResult {
    let cases: [(&[&str], Option<&str>); 12] = [
        (&["--request-id", "syntax-key"], Some("syntax-key")),
        (
            &["--unknown=value", "--request-id=syntax-key", "--json"],
            Some("syntax-key"),
        ),
        (
            &["--request-id=syntax-key", "--unknown=value", "--json"],
            Some("syntax-key"),
        ),
        (
            &["--request-id", "syntax-key", "--unknown"],
            Some("syntax-key"),
        ),
        (
            &["--request-id", "syntax-key", "--json", "--json"],
            Some("syntax-key"),
        ),
        (&["--unknown", "--request-id", "syntax-key"], None),
        (
            &[
                "--request-id",
                "syntax-key",
                "--request-id",
                "other",
                "--json",
            ],
            None,
        ),
        (
            &[
                "--request-id",
                "syntax-key",
                "--unknown",
                "--request-id",
                "other",
            ],
            None,
        ),
        (&["--request-id", "bad key", "--unknown"], None),
        (&["--request-id", "--json"], None),
        (
            &["--request-id=syntax-key", "--json=true"],
            Some("syntax-key"),
        ),
        (
            &["--request-id=syntax-key", "positional", "--json"],
            Some("syntax-key"),
        ),
    ];
    for sub in ["request", "wait", "cancel", "status"] {
        for (flags, id) in cases {
            let mut a = args(&["lease", sub]);
            a.extend(args(flags));
            let response = build_request(&a, false)
                .err()
                .ok_or("malformed command accepted")?;
            assert_eq!(response.code.as_deref(), Some("invalid_request"), "{a:?}");
            assert_eq!(response.request_id.as_deref(), id, "{a:?}");
            assert!(response.data.is_empty());
        }
    }
    let e = build_request(
        &args(&[
            "lease",
            "status",
            "--request-id",
            "key",
            "--id",
            "00000000000000000000000000000001",
            "--unknown",
        ]),
        false,
    )
    .err()
    .ok_or("accepted")?;
    assert!(e.request_id.is_none());
    Ok(())
}
#[test]
fn every_resource_mutation_binds_requester_before_transport() -> TestResult {
    for words in [
        args(&[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual",
        ]),
        args(&["resource", "disable", "--id", "qa-01"]),
        args(&["resource", "enable", "--id", "qa-01"]),
        args(&["resource", "recover", "--id", "qa-01", "--confirm-stopped"]),
    ] {
        for id in [None, Some(""), Some("bad\nvalue"), Some("--json")] {
            let mut a = words.clone();
            if let Some(id) = id {
                a.extend(args(&["--requester-id", id]));
            }
            a.push("--json".into());
            let e = build_request(&a, false)
                .err()
                .ok_or("invalid requester accepted")?;
            assert_eq!(e.code.as_deref(), Some("invalid_requester_id"));
        }
        let mut a = words.clone();
        a.extend(args(&["--requester-id=--json", "--json"]));
        let r = build_request(&a, false).map_err(|e| format!("{e:?}"))?;
        assert_eq!(r.data["requester_id"], "--json");
        let mut a = words;
        a.push("--json".into());
        assert!(build_request(&a, true).is_ok());
    }
    Ok(())
}
#[test]
fn acquisition_validation_order_and_auto_key() -> TestResult {
    let base = args(&[
        "lease",
        "request",
        "--tag",
        "qa.pool",
        "--duration",
        "10s",
        "--no-wait",
        "--json",
    ]);
    let mut a = base.clone();
    a.extend(args(&["--request-id", "caller-validation"]));
    let e = build_request(&a, false)
        .err()
        .ok_or("missing requester accepted")?;
    assert_eq!(e.code.as_deref(), Some("invalid_requester_id"));
    assert_eq!(e.request_id.as_deref(), Some("caller-validation"));
    let id = "λ".repeat(64);
    let mut a = base.clone();
    a.extend(["--requester-id".into(), id.clone()]);
    let one = build_request(&a, false).map_err(|e| format!("{e:?}"))?;
    let two = build_request(&a, false).map_err(|e| format!("{e:?}"))?;
    assert_eq!(one.data["requester_id"], id);
    let key = one.request_id.as_deref().ok_or("missing auto key")?;
    assert!(
        key.len() == 32
            && key
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    assert_ne!(one.request_id, two.request_id);
    for (flag, value, code) in [
        ("--tag", "Bad Tag", "invalid_tag"),
        ("--duration", "0s", "invalid_duration"),
    ] {
        let mut a = base.clone();
        let index = a.iter().position(|s| s == flag).ok_or("flag absent")?;
        a[index + 1] = value.into();
        a.extend(args(&["--request-id", "bad key"]));
        let e = build_request(&a, false).err().ok_or("accepted")?;
        assert_eq!(e.code.as_deref(), Some(code));
        assert!(e.request_id.is_none());
    }
    for (flags, code) in [
        (&["--wait", "--no-wait"][..], "invalid_wait_mode"),
        (&["--wait"][..], "invalid_wait_timeout"),
        (
            &["--no-wait", "--wait-timeout", "1s"][..],
            "invalid_wait_timeout",
        ),
    ] {
        let mut a = args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "10s",
            "--request-id",
            "safe",
            "--json",
        ]);
        a.extend(args(flags));
        let e = build_request(&a, true).err().ok_or("accepted")?;
        assert_eq!(e.code.as_deref(), Some(code));
        assert_eq!(e.request_id.as_deref(), Some("safe"));
    }
    Ok(())
}
#[test]
fn native_operations_have_exact_fields() -> TestResult {
    let r = request(
        &[
            "resource",
            "add",
            "--tag",
            "mac.jvm-build",
            "--id",
            "jvm-cli-01",
            "--mode",
            "manual",
            "--class",
            "jvm-build",
            "--requester-id",
            "opaque:manager",
            "--json",
        ],
        false,
    )?;
    assert_eq!(
        json!(r.data),
        json!({"tag":"mac.jvm-build","resource_id":"jvm-cli-01","mode":"manual","class":"jvm-build","requester_id":"opaque:manager"})
    );
    for sub in ["wait", "cancel"] {
        let r = request(&["lease", sub, "--request-id", "req-01", "--json"], false)?;
        assert_eq!(r.op, format!("lease.{sub}"));
        assert_eq!(r.request_id.as_deref(), Some("req-01"));
        assert!(r.data.is_empty());
    }
    let r = request(
        &["queue", "status", "--class", "jvm-build", "--json"],
        false,
    )?;
    assert_eq!(json!(r.data), json!({"class":"jvm-build"}));
    let r = request(&["history", "--json"], false)?;
    assert_eq!(r.op, "audit.list");
    assert_eq!(json!(r.data), json!({"limit":20}));
    let r = request(
        &[
            "history",
            "--limit",
            "1",
            "--before-sequence",
            "2",
            "--json",
        ],
        false,
    )?;
    assert_eq!(json!(r.data), json!({"limit":1,"before_sequence":2}));
    let r = request(
        &[
            "pool",
            "configure",
            "--tag",
            "qa.pool",
            "--max-lease",
            "1m",
            "--max-total-lease",
            "4m",
            "--max-wait",
            "4h",
            "--priority",
            "2",
            "--max-active",
            "1",
            "--json",
        ],
        true,
    )?;
    assert_eq!(
        json!(r.data),
        json!({"tag":"qa.pool","max_lease_ns":60000000000_i64,"max_total_lease_ns":240000000000_i64,"max_wait_ns":14400000000000_i64,"priority":2,"max_active":1})
    );
    let r = request(
        &[
            "rbac",
            "grant",
            "--subject",
            "role:operator",
            "--role",
            "consumer",
            "--scope",
            "prefix:qa",
            "--json",
        ],
        true,
    )?;
    assert_eq!(
        json!(r.data),
        json!({"subject":"role:operator","role":"consumer","scope":"prefix:qa"})
    );
    for sub in ["release", "renew", "evict"] {
        let mut a = args(&[
            "lease",
            sub,
            "--id",
            "00000000000000000000000000000001",
            "--json",
        ]);
        if sub == "renew" {
            a.extend(args(&["--duration", "2s"]));
        }
        let r = build_request(&a, true).map_err(|e| format!("{e:?}"))?;
        assert_eq!(r.data["lease_id"], "00000000000000000000000000000001");
    }
    assert_eq!(
        request(&["eviction", "list", "--json"], false)?.data["limit"],
        20
    );
    Ok(())
}
#[test]
fn malformed_selectors_and_limits_are_local() -> TestResult {
    for words in [
        &["queue", "status", "--json"][..],
        &["queue", "status", "--tag", "bad/tag", "--json"],
        &[
            "queue",
            "status",
            "--tag",
            "qa.first",
            "--tag",
            "qa.second",
            "--json",
        ],
        &["queue", "status", "--tag", "qa.valid"],
        &["queue", "status", "--class", "unknown", "--json"],
        &[
            "queue", "status", "--tag", "qa.pool", "--class", "go-test", "--json",
        ],
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "command", "--class",
            "go-test", "--json",
        ],
        &["history", "--limit", "101", "--json"],
        &["history", "--before-sequence", "0", "--json"],
        &["lease", "status", "--json"],
    ] {
        let e = build_request(&args(words), true)
            .err()
            .ok_or("invalid command accepted")?;
        assert_eq!(e.code.as_deref(), Some("invalid_request"));
    }
    Ok(())
}
#[test]
fn duration_grammar_and_refusal_exits() {
    for (input, want) in [
        ("1ns", 1),
        ("2us", 2000),
        ("3ms", 3_000_000),
        ("4s", 4_000_000_000),
        ("5m", 300_000_000_000),
        ("1h", 3_600_000_000_000),
    ] {
        assert_eq!(parse_cli_duration(input).ok(), Some(want));
    }
    for input in [
        "0s",
        "-1s",
        "+1s",
        "1.5s",
        " 1s",
        "1µs",
        "9223372036854775808ns",
    ] {
        assert!(parse_cli_duration(input).is_err());
    }
    for (code, want) in [
        ("", 0),
        ("invalid_json", 2),
        ("invalid_requester_id", 2),
        ("unknown_request", 3),
        ("lease_evicted", 4),
        ("request_timed_out", 4),
        ("request_id_conflict", 5),
        ("unauthenticated", 6),
        ("forbidden", 6),
        ("no_wait_busy", 75),
        ("daemon_unavailable", 69),
        ("socket_path_too_long", 69),
        ("client_interrupted", 130),
    ] {
        assert_eq!(cli_exit_status_for_code(code), want);
    }
}
#[test]
fn every_command_requires_json_and_rejects_duplicates() -> TestResult {
    for words in [
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual",
        ][..],
        &["resource", "enable", "--id", "qa-01"],
        &["resource", "disable", "--id", "qa-01"],
        &["resource", "recover", "--id", "qa-01", "--confirm-stopped"],
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "1s",
            "--no-wait",
        ],
        &["lease", "wait", "--request-id", "key"],
        &["lease", "cancel", "--request-id", "key"],
        &["lease", "status", "--request-id", "key"],
        &["pool", "configure", "--tag", "qa.pool"],
        &["eviction", "list"],
        &["rbac", "list"],
        &["service", "status"],
        &["queue", "status", "--tag", "qa.pool"],
        &["history", "--limit", "20"],
    ] {
        let e = build_request(&args(words), true)
            .err()
            .ok_or("missing json accepted")?;
        assert_eq!(e.code.as_deref(), Some("invalid_request"));
        let mut a = args(words);
        a.extend(args(&["--json", "--json"]));
        assert!(build_request(&a, true).is_err());
        let mut a = args(words);
        a.extend(args(&["--json", "--unknown=secret"]));
        assert!(build_request(&a, true).is_err());
    }
    Ok(())
}
struct Capture(RefCell<Vec<WireRequest>>);
impl TransportClient for Capture {
    fn exchange(&self, r: &WireRequest, _: &Cancellation) -> WireResponse {
        self.0.borrow_mut().push(r.clone());
        WireResponse::ok(&r.op, r.request_id.clone(), "ok", Map::new())
    }
}
#[test]
fn transport_port_receives_only_validated_requests() {
    let t = Capture(RefCell::new(vec![]));
    let mut out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["service", "status", "--json"]),
            &mut out,
            "test-bearer",
            &Cancellation::new(),
            &t
        ),
        0
    );
    assert_eq!(t.0.borrow().len(), 1);
    assert_eq!(t.0.borrow()[0].auth_token.as_deref(), Some("test-bearer"));
    assert_eq!(
        run_rpc(
            &args(&["service", "status", "--oops"]),
            &mut out,
            "",
            &Cancellation::new(),
            &t
        ),
        2
    );
    assert_eq!(t.0.borrow().len(), 1);
}
#[test]
fn all_binaries_preserve_environment_precedence() -> TestResult {
    let fixture = common::HttpFixture::new(|r| {
        if r.headers.get("authorization").map(String::as_str) != Some("Bearer test-caller") {
            return (
                401,
                json!({"version":1,"type":"response","op":"protocol","state":"error","data":{},"code":"unauthenticated"}),
            );
        }
        (
            200,
            json!({"version":1,"type":"response","op":"service.status","state":"ok","data":{}}),
        )
    })?;
    for binary in [
        env!("CARGO_BIN_EXE_haligward-lease"),
        env!("CARGO_BIN_EXE_archon-lease"),
        env!("CARGO_BIN_EXE_swarma-lease"),
    ] {
        for chosen in 0..3 {
            let mut command = Command::new(binary);
            command.args(["service", "status", "--json"]);
            for (i, prefix) in ["HALIGWARD", "ARCHON", "SWARMA"].iter().enumerate() {
                command.env(
                    format!("{prefix}_LEASE_URL"),
                    if i == chosen {
                        fixture.url.as_str()
                    } else if i < chosen {
                        "  "
                    } else {
                        "http://127.0.0.1:1"
                    },
                );
                command.env(
                    format!("{prefix}_LEASE_TOKEN"),
                    if i == chosen {
                        " test-caller "
                    } else if i < chosen {
                        " "
                    } else {
                        "wrong-bearer"
                    },
                );
            }
            let output = command.output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(output.stderr.is_empty());
        }
    }
    fixture.finish()
}
#[test]
fn transport_flag_overrides_and_refusals() -> TestResult {
    let (a, url, token, _) = extract_transport_flags(
        &args(&[
            "service",
            "status",
            "--url",
            "https://flag.example",
            "--token=flag-token",
            "--json",
        ]),
        "https://env.example",
        "env-token",
    )?;
    assert_eq!(a, args(&["service", "status", "--json"]));
    assert_eq!(url, "https://flag.example");
    assert_eq!(token, "flag-token");
    for words in [
        &["--url", "one", "--url", "two"][..],
        &["--token="],
        &["--url"],
        &["--url", "--json"],
    ] {
        assert!(extract_transport_flags(&args(words), "", "").is_err());
    }
    Ok(())
}
#[test]
fn serve_and_token_hooks_parse_without_implementation_dependencies() -> TestResult {
    let config = parse_serve_config(&args(&[
        "--listen",
        "127.0.0.1:0",
        "--rbac-enforce",
        "--bootstrap-admin",
        "operator",
        "--bootstrap-admin",
        "second",
        "--callback",
        "notify=/bin/true",
        "--superadmin-ttl",
        "1m30s",
    ]))?;
    assert!(config.rbac_enforce);
    assert_eq!(config.all("bootstrap-admin"), args(&["operator", "second"]));
    assert_eq!(config.get("listen"), "127.0.0.1:0");
    for words in [
        &["--listen", "a", "--listen", "b"][..],
        &["--rbac-enforce=true"],
        &["--unknown", "x"],
        &["--superadmin-ttl", "1ms"],
        &[
            "--callback",
            "bad=/bin/true",
            "--callback",
            "bad=/bin/false",
        ],
        &["--callback", "name=relative"],
    ] {
        assert!(parse_serve_config(&args(words)).is_err());
    }
    let seen = RefCell::new(false);
    let handler = ServeHandler(
        |c: &ServeConfig, _: &Cancellation, _: &mut dyn std::io::Write| {
            assert_eq!(c.get("listen"), "127.0.0.1:0");
            *seen.borrow_mut() = true;
            0
        },
    );
    assert_eq!(
        run_with_hooks(
            &args(&["serve", "--listen", "127.0.0.1:0"]),
            &mut Vec::new(),
            &mut Vec::new(),
            "",
            "",
            &Cancellation::new(),
            &handler,
            &UnavailableHooks
        ),
        0
    );
    assert!(*seen.borrow());
    let c = parse_token_command(&args(&[
        "verify",
        "--token",
        "test-bearer",
        "--ed25519-pub",
        "first.pem",
        "--ed25519-pub",
        "second.pem",
        "--issuer",
        "first",
        "--issuer",
        "second",
        "--json",
    ]))
    .map_err(|r| format!("{r:?}"))?;
    assert_eq!(c.all("ed25519-pub").len(), 2);
    let c = parse_token_command(&args(&[
        "issue",
        "--sub",
        "operator",
        "--kind",
        "human",
        "--hmac-secret-file",
        "secret.file",
        "--json",
    ]))
    .map_err(|r| format!("{r:?}"))?;
    assert_eq!(c.operation, "token.issue");
    let e = parse_token_command(&args(&[
        "keygen",
        "--priv-out",
        "secret.file",
        "--pub-out",
        "public.file",
    ]))
    .err()
    .ok_or("accepted")?;
    assert_eq!(e.code.as_deref(), Some("invalid_request"));
    Ok(())
}
#[test]
fn go_config_duration_grammar() -> TestResult {
    for (s, n) in [
        ("1h30m", 5_400_000_000_000),
        ("1.5s", 1_500_000_000),
        (".5s", 500_000_000),
        ("1.s", 1_000_000_000),
        ("-1s", -1_000_000_000),
        ("0", 0),
        ("1µs", 1000),
    ] {
        assert_eq!(parse_go_duration(s)?, n);
    }
    for s in ["", "1", "1..5s", "1e3s", "1 s", "9223372036854775808ns"] {
        assert!(parse_go_duration(s).is_err());
    }
    Ok(())
}
#[test]
fn state_directory_migration_is_ordered() -> TestResult {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    assert_eq!(default_state_dir(home), home.join(".haligward-lease"));
    for name in [".swarma-lease", ".archon-lease", ".haligward-lease"] {
        std::fs::create_dir(home.join(name))?;
        assert_eq!(default_state_dir(home), home.join(name));
    }
    Ok(())
}

#[test]
fn transport_prefix_preserves_nested_session_file() -> TestResult {
    for words in [
        &["auth", "status"][..],
        &["sso", "status"],
        &["service", "status"],
    ] {
        let mut a = args(&["--url", "https://example.test"]);
        a.extend(args(words));
        a.extend(args(&["--session-file", "fixture.json", "--json"]));
        let (remaining, _, _, session) = extract_transport_flags(&a, "", "")?;
        assert!(session.is_empty());
        assert!(
            remaining
                .windows(2)
                .any(|w| w == ["--session-file", "fixture.json"])
        );
    }
    Ok(())
}
#[test]
fn json_html_and_line_separator_escaping_matches_go() -> TestResult {
    let mut out = Vec::new();
    let data = json!({"value":"<&>\u{2028}\u{2029}"})
        .as_object()
        .cloned()
        .ok_or("object")?;
    assert_eq!(
        write_response(
            &mut out,
            &WireResponse::ok("service.status", None, "ok", data)
        ),
        0
    );
    assert!(String::from_utf8(out)?.contains(r#""value":"\u003c\u0026\u003e\u2028\u2029""#));
    Ok(())
}
