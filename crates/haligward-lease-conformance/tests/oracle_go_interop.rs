#![cfg(not(miri))]
#![forbid(unsafe_code)]
//! CONF-004 `C4-06`: Rust-vs-Go oracle and bidirectional SQLite v1 through v4 interop.
//!
//! Builds the Go `./cmd/haligward-lease` into a private temp dir, locates the
//! built Rust binaries (`haligward-lease`, `archon-lease`, `swarma-lease`), and
//! drives isolated ephemeral daemons (private `/tmp` state, loopback listeners,
//! sanitized environment). Never touches a host daemon, home state or keychain.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use std::{env, fs};

use haligward_lease_conformance::*;
use haligward_lease_server::{OsClock, read_clock_sample, schema};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{AccessFlags, Pid, Uid, access};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const ADMIN: &str = "oracle-admin";
const USER: &str = "oracle-user";
const FAKE_LEASE: &str = "ffffffffffffffffffffffffffffffff";

// ---------------------------------------------------------------------------
// Binaries.
// ---------------------------------------------------------------------------

fn repo_root() -> TestResult<PathBuf> {
    let manifest = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    Ok(fs::canonicalize(manifest.join("../.."))?)
}

fn rust_bin_dir() -> TestResult<PathBuf> {
    const BINS: [&str; 3] = ["haligward-lease", "archon-lease", "swarma-lease"];
    static BUILT_DIR: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let res = BUILT_DIR.get_or_init(|| {
        let root = repo_root().map_err(|e| e.to_string())?;
        let profile = if cfg!(not(debug_assertions)) {
            "release"
        } else {
            "debug"
        };
        let mut candidates = Vec::new();
        if let Some(dir) = env::var_os("CARGO_TARGET_DIR") {
            candidates.push(root.join(dir).join(profile));
        }
        if let Ok(exe) = env::current_exe() {
            for ancestor in exe.ancestors().skip(1) {
                candidates.push(ancestor.to_owned());
                candidates.push(ancestor.join(profile));
            }
        }
        candidates.push(root.join("target").join(profile));
        let prebuilt = || {
            candidates
                .iter()
                .find(|dir| BINS.iter().all(|b| dir.join(b).is_file()))
                .cloned()
        };
        if let Some(dir) = prebuilt() {
            return Ok(dir);
        }
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cmd = Command::new(cargo);
        cmd.args(["build", "--bins", "-p", "haligward-lease-cli"]);
        if profile == "release" {
            cmd.arg("--release");
        }
        let status = cmd
            .current_dir(&root)
            .status()
            .map_err(|e| format!("cargo build --bins spawn failed: {e}"))?;
        if !status.success() {
            return Err(format!("cargo build --bins failed: {status}"));
        }
        prebuilt().ok_or_else(|| "built Rust binaries not found".to_owned())
    });
    match res {
        Ok(dir) => Ok(dir.clone()),
        Err(msg) => fail(msg),
    }
}

struct Bins {
    go: PathBuf,
    rust: PathBuf,
}

fn go_tool() -> TestResult<PathBuf> {
    let path = env::var_os("PATH").unwrap_or_default();
    let fallbacks = [
        "/opt/homebrew/bin/go",
        "/usr/local/go/bin/go",
        "/usr/local/bin/go",
    ];
    env::split_paths(&path)
        .map(|dir| dir.join("go"))
        .chain(fallbacks.map(PathBuf::from))
        .find(|path| path.is_file() && access(path, AccessFlags::X_OK).is_ok())
        .map(std::path::absolute)
        .transpose()?
        .ok_or_else(|| "go toolchain unavailable".into())
}

fn bins(root: &Root) -> TestResult<Bins> {
    let go = root.join("go-haligward-lease");
    let output = Command::new(go_tool()?)
        .args(["build", "-o"])
        .arg(&go)
        .arg("./cmd/haligward-lease")
        .current_dir(repo_root()?)
        .output()
        .map_err(|e| format!("go toolchain unavailable: {e}"))?;
    ensure(
        output.status.success(),
        format!(
            "go build failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    let dir = rust_bin_dir()?;
    Ok(Bins {
        go,
        rust: dir.join("haligward-lease"),
    })
}

/// Removes every inherited lease/SSO variable and pins HOME to the private root.
fn sanitized(binary: &Path, root: &Root) -> Command {
    let mut cmd = Command::new(binary);
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy().into_owned();
        if key.contains("_LEASE_") || key.starts_with("SEALLINK") || key == "XDG_CONFIG_HOME" {
            cmd.env_remove(key);
        }
    }
    cmd.env("HOME", root.join("home"))
        .env("HALIGWARD_LEASE_SESSION_FILE", root.join("sessions.json"))
        .stdin(Stdio::null());
    cmd
}

// ---------------------------------------------------------------------------
// Ephemeral daemons.
// ---------------------------------------------------------------------------

struct Proc {
    child: Option<Child>,
    url: String,
    state: PathBuf,
    log: PathBuf,
    name: String,
}

impl Proc {
    fn spawn(
        binary: &Path,
        root: &Root,
        name: &str,
        state: &Path,
        env: &[(&str, &str)],
        bootstrap_flag: bool,
    ) -> TestResult<Self> {
        let secret = root.join("hmac.secret");
        if !secret.exists() {
            write_private(&secret, HMAC_SECRET, 0o600)?;
        }
        fs::create_dir_all(root.join("home"))?;
        let port = free_port()?;
        let log = root.join(&format!("{name}.log"));
        let mut cmd = sanitized(binary, root);
        cmd.arg("serve")
            .args(["--listen", &format!("127.0.0.1:{port}")])
            .arg("--state-dir")
            .arg(state)
            .arg("--socket")
            .arg(state.join("service.sock"))
            .arg("--hmac-secret-file")
            .arg(&secret)
            .args([
                "--auth-provider",
                "stub",
                "--sanctuary-bin",
                "/usr/bin/true",
            ]);
        if bootstrap_flag {
            cmd.args(["--bootstrap-admin", ADMIN]);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let child = cmd
            .stdout(fs::File::create(root.join(&format!("{name}.out")))?)
            .stderr(fs::File::create(&log)?)
            .spawn()?;
        let mut proc = Self {
            child: Some(child),
            url: format!("http://127.0.0.1:{port}"),
            state: state.to_owned(),
            log,
            name: name.to_owned(),
        };
        proc.wait_ready()?;
        Ok(proc)
    }

    fn wait_ready(&mut self) -> TestResult {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(child) = self.child.as_mut()
                && let Some(status) = child.try_wait()?
            {
                return fail(format!(
                    "{} exited early ({status}): {}",
                    self.name,
                    self.log_tail()
                ));
            }
            if let Ok(resp) = client.get(format!("{}/healthz", self.url)).send()
                && resp.status().is_success()
                && self.state.join("service.sock").exists()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return fail(format!("{} not ready: {}", self.name, self.log_tail()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn log_tail(&self) -> String {
        fs::read_to_string(&self.log)
            .map(|s| {
                s.chars()
                    .rev()
                    .take(600)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Graceful SIGTERM shutdown; a clean exit leaves no orphan WAL sidecars.
    fn stop(mut self) -> TestResult {
        let pid = {
            let child = self.child.as_ref().ok_or("already stopped")?;
            Pid::from_raw(i32::try_from(child.id())?)
        };
        kill(pid, Signal::SIGTERM)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let status: ExitStatus = loop {
            let child = self.child.as_mut().ok_or("already stopped")?;
            if let Some(status) = child.try_wait()? {
                self.child = None;
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                self.child = None;
                return fail(format!("{} did not stop on SIGTERM", self.name));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        ensure(
            status.success(),
            format!("{} exit {status}: {}", self.name, self.log_tail()),
        )
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// ---------------------------------------------------------------------------
// CLI execution and normalization.
// ---------------------------------------------------------------------------

struct Run {
    code: i32,
    stdout: Vec<u8>,
    json: Value,
}

fn cli(binary: &Path, root: &Root, words: &[String], url: &str, token: &str) -> TestResult<Run> {
    let output = sanitized(binary, root)
        .args(words)
        .env("HALIGWARD_LEASE_URL", url)
        .env("HALIGWARD_LEASE_TOKEN", token)
        .output()?;
    let code = output.status.code().ok_or("CLI terminated by signal")?;
    let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    Ok(Run {
        code,
        stdout: output.stdout,
        json,
    })
}

fn is_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 20
        && b.len() <= 35
        && b.get(4) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.last() == Some(&b'Z')
        && b.iter().take(4).all(u8::is_ascii_digit)
}

fn is_lease_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Replaces volatile JSON string values (timestamps, random lease IDs) with
/// placeholders while preserving every other byte, including key order.
fn normalize(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            out.push(c);
            continue;
        }
        let mut literal = String::new();
        let mut escaped = false;
        for d in chars.by_ref() {
            if escaped {
                literal.push(d);
                escaped = false;
            } else if d == '\\' {
                literal.push(d);
                escaped = true;
            } else if d == '"' {
                break;
            } else {
                literal.push(d);
            }
        }
        out.push('"');
        if is_timestamp(&literal) {
            out.push_str("<ts>");
        } else if is_lease_id(&literal) && literal != FAKE_LEASE {
            out.push_str("<lease-id>");
        } else {
            out.push_str(&literal);
        }
        out.push('"');
    }
    out
}

/// Ordered keys of the top-level JSON object (the wire envelope).
fn envelope_keys(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    let mut keys = Vec::new();
    let mut depth = 0_i32;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            '"' => {
                let mut literal = String::new();
                let mut escaped = false;
                for d in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if d == '\\' {
                        escaped = true;
                        continue;
                    } else if d == '"' {
                        break;
                    }
                    literal.push(d);
                }
                while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
                    chars.next();
                }
                if depth == 1 && chars.peek() == Some(&':') {
                    keys.push(literal);
                }
            }
            _ => {}
        }
    }
    keys
}

/// Canonical (sorted-key) serialization with volatile values normalized.
fn canonical(raw: &[u8]) -> String {
    serde_json::from_slice::<Value>(raw)
        .ok()
        .and_then(|v| serde_json::to_vec(&v).ok())
        .map_or_else(|| normalize(raw), |bytes| normalize(&bytes))
}

// ---------------------------------------------------------------------------
// Oracle quad: {Go, Rust} daemon x {Rust, Go} CLI with identical sequences.
// ---------------------------------------------------------------------------

struct Lane {
    label: String,
    daemon: Proc,
    cli: PathBuf,
    leases: Vec<String>,
}

struct Quad<'a> {
    root: &'a Root,
    lanes: Vec<Lane>,
    tokens: (String, String),
}

impl Quad<'_> {
    /// Runs one command on every lane; exit codes and normalized stdout bytes must match.
    fn step(&mut self, words: &[&str], who: &str, expect_code: i32) -> TestResult<Vec<Value>> {
        let token = match who {
            "admin" => self.tokens.0.clone(),
            "user" => self.tokens.1.clone(),
            other => other.to_owned(),
        };
        let mut reference: Option<(String, String)> = None;
        let mut results = Vec::new();
        for lane in &mut self.lanes {
            let argv: Vec<String> = words
                .iter()
                .map(|w| match *w {
                    "{lease}" => lane.leases.last().cloned().unwrap_or_default(),
                    other => other.to_owned(),
                })
                .collect();
            let run = cli(&lane.cli, self.root, &argv, &lane.daemon.url, &token)?;
            ensure_eq(
                run.code,
                expect_code,
                format!(
                    "{} exit for {words:?}: {}",
                    lane.label,
                    String::from_utf8_lossy(&run.stdout)
                ),
            )?;
            let normalized = normalize(&run.stdout);
            match &reference {
                None => reference = Some((lane.label.clone(), normalized)),
                Some((label, want)) => ensure_eq(
                    &normalized,
                    want,
                    format!("{words:?}: {} vs {label}", lane.label),
                )?,
            }
            if let Some(id) = run.json.pointer("/data/lease/id").and_then(Value::as_str)
                && run.json["op"] == "lease.acquire"
            {
                lane.leases.push(id.to_owned());
            }
            results.push(run.json);
        }
        Ok(results)
    }

    /// Raw HTTP parity: status, envelope key order and canonical body bytes.
    ///
    /// Not compared, as known non-normative divergences between the Go and Rust
    /// servers: the trailing newline Go's json.Encoder appends, the key order of
    /// nested `data` objects (Go struct order vs sorted map keys), and
    /// `WWW-Authenticate` on RPC routes (SPEC-003 requires it on SSO routes only).
    /// CLI stdout, which both CLIs re-serialize, is compared byte-for-byte in `step`.
    fn http(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> TestResult<(u16, Value)> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        let mut reference: Option<(String, u16, Vec<String>, String)> = None;
        let mut last = (0, Value::Null);
        for lane in &self.lanes {
            let method = reqwest::Method::from_bytes(method.as_bytes())?;
            let mut request = client.request(method, format!("{}{path}", lane.daemon.url));
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            if let Some(body) = &body {
                request = request.body(body.clone());
            }
            let reply = to_reply(request.send()?)?;
            let envelope = envelope_keys(&reply.raw);
            let body = canonical(&reply.raw);
            match &reference {
                None => reference = Some((lane.label.clone(), reply.status, envelope, body)),
                Some((label, status, want_envelope, want_body)) => {
                    ensure_eq(
                        reply.status,
                        *status,
                        format!("{path} status {} vs {label}", lane.label),
                    )?;
                    ensure_eq(
                        &envelope,
                        want_envelope,
                        format!("{path} envelope {} vs {label}", lane.label),
                    )?;
                    ensure_eq(
                        &body,
                        want_body,
                        format!("{path} body {} vs {label}", lane.label),
                    )?;
                }
            }
            last = (reply.status, reply.body);
        }
        Ok(last)
    }
}

// C4-06: identical CLI/RPC/REST sequences against Go and Rust daemons (driven by
// both the Rust and the Go CLI) yield identical exit codes 0/2/3/4/5/6/75,
// byte-identical normalized JSON, identical HTTP statuses and refusal codes, the
// 17-field audit shape, and identical audit columns in SQLite.
#[test]
fn c4_06_wire_cli_http_oracle_rust_vs_go() -> TestResult {
    let root = Root::new()?;
    let bins = bins(&root)?;
    let mut lanes = Vec::new();
    for (label, daemon_bin, cli_bin) in [
        ("go-daemon/rust-cli", &bins.go, &bins.rust),
        ("rust-daemon/rust-cli", &bins.rust, &bins.rust),
        ("go-daemon/go-cli", &bins.go, &bins.go),
        ("rust-daemon/go-cli", &bins.rust, &bins.go),
    ] {
        let short = label.replace("-daemon/", "").replace("-cli", "");
        let daemon = Proc::spawn(daemon_bin, &root, &short, &root.join(&short), &[], true)?;
        lanes.push(Lane {
            label: label.to_owned(),
            daemon,
            cli: cli_bin.clone(),
            leases: Vec::new(),
        });
    }
    let mut q = Quad {
        root: &root,
        lanes,
        tokens: (hs256(ADMIN)?, hs256(USER)?),
    };
    q.step(&["service", "status", "--json"], "admin", 0)?;
    q.step(
        &[
            "rbac",
            "grant",
            "--subject",
            USER,
            "--role",
            "consumer",
            "--scope",
            "tag:qa.pool",
            "--json",
        ],
        "admin",
        0,
    )?;
    q.step(
        &[
            "rbac",
            "grant",
            "--subject",
            "oracle-admin2",
            "--role",
            "admin",
            "--scope",
            "*",
            "--json",
        ],
        "admin",
        0,
    )?;
    q.step(&["rbac", "list", "--json"], "admin", 0)?;
    q.step(
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual", "--json",
        ],
        "admin",
        0,
    )?;
    q.step(
        &[
            "resource", "add", "--tag", "cmd.pool", "--id", "cmd-01", "--mode", "command", "--json",
        ],
        "admin",
        0,
    )?;
    q.step(
        &["resource", "disable", "--id", "qa-01", "--json"],
        "admin",
        0,
    )?;
    q.step(
        &["resource", "enable", "--id", "qa-01", "--json"],
        "admin",
        0,
    )?;
    q.step(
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
        "admin",
        0,
    )?;
    let granted = q.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "oracle-1",
            "--json",
        ],
        "user",
        0,
    )?;
    for g in &granted {
        ensure_eq(&g["state"], &json!("granted"), "granted")?;
    }
    q.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "oracle-busy",
            "--json",
        ],
        "user",
        75,
    )?;
    q.step(
        &[
            "lease",
            "request",
            "--tag",
            "cmd.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "oracle-cmd",
            "--json",
        ],
        "admin",
        5,
    )?;
    q.step(
        &["resource", "disable", "--id", "qa-01", "--json"],
        "admin",
        5,
    )?;
    q.step(
        &[
            "lease",
            "renew",
            "--id",
            "{lease}",
            "--duration",
            "20s",
            "--json",
        ],
        "user",
        0,
    )?;
    q.step(
        &["lease", "status", "--request-id", "oracle-1", "--json"],
        "user",
        0,
    )?;
    q.step(
        &["queue", "status", "--tag", "qa.pool", "--json"],
        "admin",
        0,
    )?;
    q.step(
        &["lease", "release", "--id", "{lease}", "--json"],
        "user",
        0,
    )?;
    q.step(
        &[
            "lease",
            "renew",
            "--id",
            "{lease}",
            "--duration",
            "1s",
            "--json",
        ],
        "user",
        4,
    )?;
    q.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "oracle-2",
            "--json",
        ],
        "user",
        0,
    )?;
    q.step(
        &[
            "lease", "evict", "--id", "{lease}", "--reason", "preempt", "--json",
        ],
        "admin",
        0,
    )?;
    q.step(
        &["eviction", "list", "--lease-id", "{lease}", "--json"],
        "admin",
        0,
    )?;
    q.step(
        &["lease", "status", "--id", FAKE_LEASE, "--json"],
        "admin",
        3,
    )?;
    q.step(
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-02", "--mode", "manual", "--json",
        ],
        "user",
        6,
    )?;
    q.step(&["service", "status", "--json"], "not-a-token", 6)?;
    q.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "0s",
            "--no-wait",
            "--request-id",
            "oracle-zero",
            "--json",
        ],
        "user",
        2,
    )?;
    q.step(
        &[
            "rbac",
            "revoke",
            "--subject",
            "oracle-admin2",
            "--role",
            "admin",
            "--scope",
            "*",
            "--json",
        ],
        "admin",
        0,
    )?;
    q.step(
        &[
            "rbac",
            "revoke",
            "--subject",
            ADMIN,
            "--role",
            "admin",
            "--scope",
            "*",
            "--json",
        ],
        "admin",
        5,
    )?;
    let history = q.step(&["history", "--limit", "100", "--json"], "admin", 0)?;
    for h in &history {
        let entries = array(h, "/data/entries")?;
        ensure(!entries.is_empty(), "audit rows present")?;
        ensure_audit_allowlist(entries)?;
    }
    q.step(&["service", "status", "--json"], "admin", 0)?;
    // Raw HTTP parity (read-only or refused requests keep lanes in lockstep).
    let admin = q.tokens.0.clone();
    let status = frame("service.status", "", json!({}));
    let (code, _) = q.http("POST", "/v1/rpc", None, Some(serde_json::to_vec(&status)?))?;
    ensure_eq(code, 401, "missing bearer")?;
    let (code, body) = q.http("POST", "/v1/rpc", Some(&admin), Some(vec![b' '; 65_537]))?;
    ensure_eq(code, 413, "frame too large")?;
    refused(&body, "frame_too_large")?;
    let dup =
        br#"{"version":1,"version":1,"type":"request","op":"service.status","data":{}}"#.to_vec();
    let (code, body) = q.http("POST", "/v1/rpc", Some(&admin), Some(dup))?;
    ensure_eq(code, 400, "duplicate keys")?;
    refused(&body, "invalid_json")?;
    let (code, _) = q.http(
        "GET",
        &format!("/v1/leases/{FAKE_LEASE}"),
        Some(&admin),
        None,
    )?;
    ensure_eq(code, 404, "unknown lease")?;
    let (code, _) = q.http("GET", "/v1/status", Some(&admin), None)?;
    ensure_eq(code, 200, "REST status")?;
    let (code, body) = q.http("GET", "/v1/audit?limit=100", Some(&admin), None)?;
    ensure_eq(code, 200, "REST audit")?;
    ensure_audit_allowlist(array(&body, "/data/entries")?)?;
    let (code, _) = q.http(
        "POST",
        "/v1/rpc",
        Some(&q.tokens.1.clone()),
        Some(serde_json::to_vec(&frame("rbac.list", "", json!({})))?),
    )?;
    ensure_eq(code, 403, "consumer rbac.list")?;
    // Stop all daemons cleanly and compare the persisted audit columns.
    let mut columns: Vec<(String, Vec<String>)> = Vec::new();
    let lanes = std::mem::take(&mut q.lanes);
    for lane in lanes {
        let db_path = lane.daemon.state.join("leases.sqlite");
        lane.daemon.stop()?;
        let db = Connection::open(&db_path)?;
        let mut stmt = db.prepare("SELECT name FROM pragma_table_info('audit') ORDER BY cid")?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ensure_eq(
            haligward_lease_server::schema::verify(&db, Uid::effective().as_raw())?,
            4,
            format!("{} schema v4", lane.label),
        )?;
        columns.push((lane.label, names));
    }
    let (first_label, first) = columns.first().ok_or("columns")?;
    for field in AUDIT_FIELDS {
        ensure(
            first.iter().any(|c| c == field),
            format!("audit column {field}"),
        )?;
    }
    for (label, names) in &columns {
        ensure_eq(
            names,
            first,
            format!("audit columns {label} vs {first_label}"),
        )?;
    }
    Ok(())
}

// C4-06 / C3-02 / C3-05: run both CLI binaries against both production HTTP
// handlers. Only the external identity provider and signer are fixtures.
mod sso {
    use super::*;
    use haligward_lease_server::{
        ExternalSsoRuntime, ServerConfig, SsoCaller, SsoGlobalRole, SsoHttpError, seallink_identity,
    };
    use std::io::{BufRead, BufReader};
    use std::sync::Arc;

    const SERVICE: &str = "lease.test";
    const NAME: &str = "id/oracle";
    const EXPIRY: i64 = 4_070_908_800;

    struct FixtureSso {
        token: String,
    }

    // Only login and session lookup should reach the runtime in this test.
    macro_rules! unused_routes {
        ($($name:ident($($arg:ty),*);)*) => {
            $(fn $name(&self, $(_: $arg),*) -> Result<Value, SsoHttpError> {
                Err(SsoHttpError::new(404, "NOT_FOUND", stringify!($name)))
            })*
        };
    }

    impl ExternalSsoRuntime for FixtureSso {
        fn service_id(&self) -> &str {
            SERVICE
        }
        fn registry_url(&self) -> &str {
            "http://registry.invalid"
        }
        fn network(&self) -> &str {
            "regtest"
        }
        fn verify_challenge(&self, body: Value) -> Result<(Value, Option<String>), SsoHttpError> {
            if body["challenge"] != "fixture" {
                return Err(SsoHttpError::new(
                    400,
                    "INVALID_REQUEST",
                    "unexpected challenge",
                ));
            }
            Ok((
                json!({"token":self.token, "expires_at":EXPIRY, "session_expires_at":EXPIRY}),
                None,
            ))
        }
        fn authenticate_session(&self, token: &str) -> Result<SsoCaller, SsoHttpError> {
            if token != self.token {
                return Err(SsoHttpError::new(401, "UNAUTHENTICATED", "unknown session"));
            }
            let role = SsoGlobalRole::Superadmin;
            Ok(SsoCaller {
                identity: seallink_identity("fixture-sub", role),
                sub: "fixture-sub".into(),
                name: NAME.into(),
                card_digest: String::new(),
                record: json!({"name":NAME, "role":role.as_str()}),
                global_role: role,
                disabled: false,
                scopes: Default::default(),
                capabilities: Vec::new(),
                session_id: "fixture-session".into(),
                expires_at: EXPIRY,
            })
        }

        unused_routes! {
            create_challenge(Value);
            logout(&str);
            redeem_invite(&SsoCaller, Value);
            status(&SsoCaller);
            list_identities(&SsoCaller, Option<&str>);
            list_guests(&SsoCaller);
            approve_identity(&SsoCaller, Value);
            revoke_identity(&SsoCaller, Value);
            list_invites(&SsoCaller, Option<&str>);
            mint_invite(&SsoCaller, Value);
            revoke_invite(&SsoCaller, Value);
            list_roles(&SsoCaller);
            get_role(&SsoCaller, &str);
            save_role(&SsoCaller, Value);
            delete_role(&SsoCaller, &str);
        }
    }

    // A Go build overlay lets us use the existing CONF-003 resolver, clock and
    // signed /auth/challenge + /auth/verify exchange without editing the checkout.
    const GO_FIXTURE: &str = r#"package lease

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/relux-works/seallink-sso/pkg/seallinkwire"
)

func TestOracleSSO(t *testing.T) {
	const name = "id/oracle"
	const ttl = 20 * time.Minute
	dir := ssoShortDir(t)
	resolver := newSSOTestResolver(t, name)
	sample := hardEndBaseSample()
	sample.Wall = time.Unix(4070908800, 0).Add(-ttl)
	srv, err := Start(Config{
		StateDir:                     dir,
		SocketPath:                   filepath.Join(dir, "s.sock"),
		HTTPListenAddr:               "127.0.0.1:0",
		Clock:                        newControlledLeaseClock(sample),
		AuthProvider:                 AuthProviderSealLink,
		SealLinkServiceID:            "lease.test",
		SealLinkNetwork:              seallinkwire.DefaultMockNetwork,
		SealLinkGenesis:              seallinkwire.DefaultMockGenesis,
		SealLinkBootstrapSuperadmins: []string{name},
		SealLinkResolver:             resolver,
		SuperadminTTL:                ttl,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() {
		cancel()
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	url := "http://" + srv.HTTPAddr()
	_, verified := ssoLoginAs(t, url, resolver, name, "")
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"url": url, "verified": verified}); err != nil {
		t.Fatal(err)
	}
	// The parent closes the pipe when both clients have finished.
	_, _ = io.Copy(io.Discard, os.Stdin)
}
"#;

    fn go_server(root: &Root, bins: &Bins) -> TestResult {
        let repo = repo_root()?;
        let source = root.join("oracle_test.go");
        let overlay = root.join("overlay.json");
        let binary = root.join("sso.test");
        write_private(&source, GO_FIXTURE.as_bytes(), 0o600)?;
        let target = repo.join("internal/lease/oracle_sso_test.go");
        let mapping = json!({"Replace":{(target.to_str().ok_or("overlay path")?):source}});
        write_private(&overlay, &serde_json::to_vec(&mapping)?, 0o600)?;
        let build = Command::new(go_tool()?)
            .current_dir(&repo)
            .args(["test", "-c", "-overlay"])
            .arg(&overlay)
            .arg("-o")
            .arg(&binary)
            .arg("./internal/lease")
            .status()?;
        ensure(build.success(), "build Go SSO fixture")?;
        let mut child = sanitized(&binary, root)
            .args(["-test.run=^TestOracleSSO$", "-test.timeout=60s"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let result = (|| -> TestResult {
            let mut line = String::new();
            BufReader::new(child.stdout.as_mut().ok_or("Go fixture stdout")?)
                .read_line(&mut line)?;
            let ready: Value = serde_json::from_str(&line)?;
            check_clients(bins, "go", &text(&ready, "/url")?, &ready["verified"])
        })();
        // wait_with_output closes stdin even on an assertion failure.
        let output = child.wait_with_output()?;
        ensure(
            output.status.success(),
            format!(
                "Go SSO fixture: {}",
                String::from_utf8_lossy(&output.stdout)
            ),
        )?;
        result
    }

    fn check_me(me: &Value, label: &str) -> TestResult {
        for field in ["/expires_at", "/session_expires_at"] {
            ensure_eq(int(me, field)?, EXPIRY, format!("{label} {field}"))?;
        }
        ensure_eq(&me["scopes"], &json!([]), format!("{label} scopes"))?;
        ensure_eq(&me["name"], NAME, format!("{label} identity"))
    }

    fn check_clients(bins: &Bins, server: &str, url: &str, verified: &Value) -> TestResult {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()?;
        let methods: Value = client
            .get(format!("{url}/v1/auth/methods"))
            .send()?
            .error_for_status()?
            .json()?;
        ensure_eq(&methods["provider"], "seallink", "SSO provider")?;
        ensure_eq(&methods["service_id"], SERVICE, "service discovery")?;
        ensure_eq(&methods["seallink_enabled"], &json!(true), "SSO enabled")?;
        let token = verified["token"]
            .as_str()
            .ok_or("missing verified session")?;
        for field in ["expires_at", "session_expires_at"] {
            ensure_eq(
                verified[field].as_i64(),
                Some(EXPIRY),
                format!("{server} /auth/verify {field}"),
            )?;
        }
        let me: Value = client
            .get(format!("{url}/auth/me"))
            .bearer_auth(token)
            .send()?
            .error_for_status()?
            .json()?;
        check_me(&me, server)?;

        for (name, binary) in [("rust", &bins.rust), ("go", &bins.go)] {
            let label = format!("{name} CLI / {server} server");
            let lane = Root::new()?;
            let signer = lane.join("signer");
            write_private(
                &signer,
                br#"#!/bin/sh
set -eu
test "$1" = login
cat "$0.token"
"#,
                0o700,
            )?;
            write_private(&lane.join("signer.token"), token.as_bytes(), 0o600)?;
            let dir = lane.join("cache");
            let cache = dir.join("sessions.json");
            let path = cache.to_str().ok_or("cache path")?;
            let login = args(&[
                "auth",
                "login-sso",
                "--name",
                NAME,
                "--bin",
                signer.to_str().ok_or("signer path")?,
                "--session-file",
                path,
                "--json",
            ]);
            let logged_in = must(cli(binary, &lane, &login, url, "")?, 0, &label)?;
            ensure_eq(&logged_in["ok"], &json!(true), &label)?;
            ensure_eq(int(&logged_in, "/expires_at")?, EXPIRY, &label)?;
            ensure_eq(mode_of(&dir)?, 0o700, &label)?;
            ensure_eq(mode_of(&cache)?, 0o600, &label)?;
            let saved: Value = serde_json::from_slice(&fs::read(&cache)?)?;
            let entry = &saved["sessions"][format!("url:{url}")];
            ensure_eq(
                entry["expires_at"].as_i64(),
                Some(EXPIRY),
                format!("{label} cached expiry"),
            )?;
            ensure(entry["token"] == token, format!("{label} cached session"))?;

            let status = args(&["auth", "status", "--session-file", path, "--json"]);
            let active = must(cli(binary, &lane, &status, url, "")?, 0, &label)?;
            ensure_eq(&active["authenticated"], &json!(true), &label)?;
            check_me(&active, &label)?;
        }
        Ok(())
    }

    #[test]
    fn c4_06_sso_auth_me_and_cached_expiry() -> TestResult {
        let root = Root::new()?;
        let bins = bins(&root)?;
        let daemon = Daemon::start(ServerConfig {
            auth_provider: Some("seallink".into()),
            seallink_service_id: Some(SERVICE.into()),
            seallink_runtime: Some(Arc::new(FixtureSso {
                token: format!("slsso_{}", "a".repeat(64)),
            })),
            ..base_config(&root)
        })?;
        let verified = daemon.post("/auth/verify", None, &json!({"challenge":"fixture"}))?;
        ensure_eq(verified.status, 200, "Rust /auth/verify")?;
        check_clients(&bins, "rust", &daemon.base()?, &verified.body)?;
        daemon.close()?;
        go_server(&root, &bins)
    }
}

// ---------------------------------------------------------------------------
// Bidirectional SQLite interop.
// ---------------------------------------------------------------------------

fn must(run: Run, code: i32, what: &str) -> TestResult<Value> {
    ensure_eq(
        run.code,
        code,
        format!("{what}: {}", String::from_utf8_lossy(&run.stdout)),
    )?;
    Ok(run.json)
}

/// Seeds pools, policies, grants, completed leases, plus one active lease and queued waiter.
fn seed(
    cli_bin: &Path,
    root: &Root,
    url: &str,
    admin: &str,
    user: &str,
    tag: &str,
) -> TestResult<(i64, String, std::thread::JoinHandle<()>)> {
    let a = |w: &[&str]| cli(cli_bin, root, &args(w), url, admin);
    let u = |w: &[&str]| cli(cli_bin, root, &args(w), url, user);
    let scope = format!("tag:{tag}");
    must(
        a(&[
            "rbac",
            "grant",
            "--subject",
            USER,
            "--role",
            "consumer",
            "--scope",
            &scope,
            "--json",
        ])?,
        0,
        "grant",
    )?;
    must(
        a(&[
            "resource", "add", "--tag", tag, "--id", "io-1", "--mode", "manual", "--json",
        ])?,
        0,
        "add",
    )?;
    must(
        a(&[
            "pool",
            "configure",
            "--tag",
            tag,
            "--max-lease",
            "2m",
            "--max-total-lease",
            "10m",
            "--priority",
            "1",
            "--json",
        ])?,
        0,
        "configure",
    )?;
    for id in ["seed-1", "seed-2"] {
        let granted = must(
            u(&[
                "lease",
                "request",
                "--tag",
                tag,
                "--duration",
                "60s",
                "--no-wait",
                "--request-id",
                id,
                "--json",
            ])?,
            0,
            id,
        )?;
        let lease = text(&granted, "/data/lease/id")?;
        let _ = int(&granted, "/data/lease/fencing_token")?;
        must(
            u(&[
                "lease",
                "renew",
                "--id",
                &lease,
                "--duration",
                "90s",
                "--json",
            ])?,
            0,
            "renew",
        )?;
        must(
            u(&["lease", "release", "--id", &lease, "--json"])?,
            0,
            "release",
        )?;
    }
    // Leave an active lease and a queued waiter across the Go <-> Rust handoff.
    let active = must(
        u(&[
            "lease",
            "request",
            "--tag",
            tag,
            "--duration",
            "90s",
            "--no-wait",
            "--request-id",
            "seed-active",
            "--json",
        ])?,
        0,
        "seed active lease",
    )?;
    let active_lease = text(&active, "/data/lease/id")?;
    let token = int(&active, "/data/lease/fencing_token")?;
    // Queue a waiter over HTTP /v1/rpc on a background thread (HTTP lease.acquire wait
    // blocks until granted or daemon shutdown) and wait until SQLite records queued_count == 1.
    let waiter_body = json!({
        "version": 1,
        "type": "request",
        "op": "lease.acquire",
        "request_id": "seed-waiter",
        "data": {
            "tag": tag,
            "duration_ns": 60_000_000_000_i64,
            "wait_mode": "wait",
            "wait_timeout_ns": 60_000_000_000_i64,
        }
    });
    let waiter_url = format!("{url}/v1/rpc");
    let waiter_user = user.to_owned();
    let waiter_thread = std::thread::spawn(move || {
        if let Ok(http) = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
        {
            let _ = http
                .post(waiter_url)
                .bearer_auth(waiter_user)
                .json(&waiter_body)
                .send();
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let q = must(
            a(&["queue", "status", "--tag", tag, "--json"])?,
            0,
            "poll seeded queue status",
        )?;
        if int(&q, "/data/queued_count")? == 1 {
            break;
        }
        if Instant::now() >= deadline {
            return fail("seeded waiter did not enter queue");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok((token, active_lease, waiter_thread))
}

/// Opens foreign state, verifies active lease + queued waiter promotion, then leases with higher fence.
fn verify_foreign(
    cli_bin: &Path,
    root: &Root,
    url: &str,
    admin: &str,
    user: &str,
    tag: &str,
    seeded: (i64, &str),
) -> TestResult {
    let (previous, active_lease) = seeded;
    let a = |w: &[&str]| cli(cli_bin, root, &args(w), url, admin);
    let u = |w: &[&str]| cli(cli_bin, root, &args(w), url, user);
    let status = must(a(&["service", "status", "--json"])?, 0, "service status")?;
    let pool = array(&status, "/data/pools")?
        .iter()
        .find(|p| p["tag"] == tag)
        .ok_or("seeded pool missing")?;
    let resource = array(pool, "/resources")?
        .iter()
        .find(|r| r["id"] == "io-1")
        .ok_or("seeded resource missing")?;
    ensure_eq(&resource["state"], &json!("leased"), "resource leased")?;
    ensure_eq(
        int(resource, "/fencing_token")?,
        previous,
        "persisted fence",
    )?;
    let q = must(
        a(&["queue", "status", "--tag", tag, "--json"])?,
        0,
        "queue status",
    )?;
    ensure_eq(
        int(&q, "/data/queued_count")?,
        1,
        "foreign queued waiter preserved",
    )?;
    let waiter_before = must(
        u(&["lease", "status", "--request-id", "seed-waiter", "--json"])?,
        0,
        "foreign waiter status before release",
    )?;
    ensure_eq(
        text(&waiter_before, "/data/request/state")?,
        "queued",
        "foreign waiter queued before release",
    )?;
    // Release the foreign active lease and verify the foreign queued waiter is promoted.
    must(
        u(&["lease", "release", "--id", active_lease, "--json"])?,
        0,
        "release foreign active lease",
    )?;
    let q_after = must(
        a(&["queue", "status", "--tag", tag, "--json"])?,
        0,
        "queue status after promotion",
    )?;
    ensure_eq(
        int(&q_after, "/data/queued_count")?,
        0,
        "foreign waiter promoted out of queue",
    )?;
    let promoted = must(
        u(&["lease", "status", "--request-id", "seed-waiter", "--json"])?,
        0,
        "foreign waiter promoted status",
    )?;
    ensure_eq(
        text(&promoted, "/data/request/state")?,
        "leased",
        "foreign waiter promoted to leased",
    )?;
    let promoted_id = text(&promoted, "/data/lease/id")?;
    let promoted_fence = int(&promoted, "/data/lease/fencing_token")?;
    ensure(
        promoted_fence > previous,
        format!("promoted fence {promoted_fence} > foreign {previous}"),
    )?;
    must(
        u(&["lease", "release", "--id", &promoted_id, "--json"])?,
        0,
        "release promoted foreign waiter",
    )?;
    let history = must(a(&["history", "--limit", "100", "--json"])?, 0, "history")?;
    let entries = array(&history, "/data/entries")?;
    ensure_audit_allowlist(entries)?;
    ensure(
        entries
            .iter()
            .filter(|e| e["operation"] == "lease.release")
            .count()
            >= 2,
        "foreign audit rows readable",
    )?;
    let grants = must(a(&["rbac", "list", "--json"])?, 0, "rbac list")?;
    ensure(
        array(&grants, "/data/grants")?
            .iter()
            .any(|g| g["subject"] == USER && g["role"] == "consumer"),
        "foreign grant readable",
    )?;
    ensure(
        array(&grants, "/data/grants")?
            .iter()
            .any(|g| g["subject"] == ADMIN && g["role"] == "admin" && g["scope"] == "*"),
        "foreign bootstrap admin readable",
    )?;
    let granted = must(
        u(&[
            "lease",
            "request",
            "--tag",
            tag,
            "--duration",
            "60s",
            "--no-wait",
            "--request-id",
            "after-handoff",
            "--json",
        ])?,
        0,
        "acquire after handoff",
    )?;
    let fence = int(&granted, "/data/lease/fencing_token")?;
    ensure(
        fence > promoted_fence,
        format!("fencing {fence} > promoted {promoted_fence}"),
    )?;
    let lease = text(&granted, "/data/lease/id")?;
    must(
        u(&[
            "lease",
            "renew",
            "--id",
            &lease,
            "--duration",
            "90s",
            "--json",
        ])?,
        0,
        "renew after handoff",
    )?;
    must(
        u(&["lease", "release", "--id", &lease, "--json"])?,
        0,
        "release after handoff",
    )?;
    // Replaying a foreign terminal request is an immutable terminal refusal, not a new grant.
    let replay = u(&[
        "lease",
        "request",
        "--tag",
        tag,
        "--duration",
        "60s",
        "--no-wait",
        "--request-id",
        "seed-1",
        "--json",
    ])?;
    ensure_eq(replay.code, 4, "foreign request replay")?;
    refused(&replay.json, "lease_released")
}

const OLD_LEASE: &str = "00000000000000000000000000000007";

/// Use the current boot epoch so both daemon processes see live deadlines.
/// The two available pools also exercise equal-priority promotion in one recovery pass.
fn seed_legacy(state: &Path, version: u32) -> TestResult {
    let uid = Uid::effective().as_raw();
    haligward_lease_server::storage::ensure_state_dir(state, uid)?;
    let path = state.join("leases.sqlite");
    write_private(&path, &[], 0o600)?;
    let db = Connection::open(path)?;
    db.execute_batch(&schema::ddl(version)?)?;
    let sample = read_clock_sample(&OsClock)?;
    let at = sample.wall_timestamp()?;
    let deadline = sample.wall_timestamp_plus_ns(300 * SECOND)?;
    let end = sample.monotonic_ns + 300 * SECOND;
    let max_wait = if version == 1 { 1800 } else { 14400 };
    db.execute(
        "INSERT INTO settings VALUES(1,?,?,1200000000000,?,?,?)",
        params![version, uid, max_wait * SECOND, sample.boot_session_id, at],
    )?;
    // v3 can contain both pre-v3 terminal rows and attributed live work.
    let (request_cols, lease_cols, live, terminal) = if version == 3 {
        db.execute(
            "INSERT INTO lease_classes VALUES('go-test',1,1,1200000000000,1,?1),
                                             ('jvm-build',2,1,1800000000000,1,?1)",
            [&at],
        )?;
        (
            ",requester_id,legacy_unattributed",
            ",holder_id,legacy_unattributed",
            ",'io-owner',0",
            ",NULL,1",
        )
    } else {
        ("", "", "", "")
    };
    db.execute(
        "INSERT INTO pools(tag,mode,next_queue_sequence,created_at) VALUES
         ('io.pool','manual',2,?1),('qa.a','manual',3,?1),('qa.z','manual',2,?1)",
        [&at],
    )?;
    db.execute(
        "INSERT INTO resources VALUES ('io-1','io.pool','leased',7,?1,?1),
         ('res-a','qa.a','available',0,?1,?1),('res-z','qa.z','available',0,?1,?1)",
        [&at],
    )?;
    db.execute(
        &format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,state,outcome_code,
                  created_at,updated_at{request_cols}) VALUES
                  ('io-done','io.pool',300000000000,'no_wait','released','lease_released',?1,?1{terminal}),
                  ('io-active','io.pool',300000000000,'no_wait','leased',NULL,?1,?1{live})"),
        [&at],
    )?;
    db.execute(
        &format!("INSERT INTO leases(id,request_id,resource_id,state,duration_ns,granted_at,
                  hard_end_at,boot_session_id,granted_monotonic_ns,hard_end_monotonic_ns,
                  fencing_token,ended_at,ended_resource_state,ended_fencing_token{lease_cols}) VALUES
                  ('00000000000000000000000000000006','io-done','io-1','released',300000000000,
                   ?1,?2,?3,?4,?5,6,?1,'available',6{terminal}),
                  (?6,'io-active','io-1','active',300000000000,?1,?2,?3,?4,?5,7,NULL,NULL,NULL{live})"),
        params![at, deadline, sample.boot_session_id, sample.monotonic_ns, end, OLD_LEASE],
    )?;
    for (id, tag, seq) in [
        ("io-waiter", "io.pool", 1),
        ("a-seq2", "qa.a", 2),
        ("z-seq1", "qa.z", 1),
    ] {
        db.execute(
            &format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,wait_timeout_ns,
                      queue_sequence,queued_at,wait_deadline_at,queue_boot_session_id,
                      queue_started_monotonic_ns,wait_deadline_monotonic_ns,state,created_at,
                      updated_at{request_cols}) VALUES
                      (?1,?2,300000000000,'wait',300000000000,?3,?4,?5,?6,?7,?8,'queued',?4,?4{live})"),
            params![id, tag, seq, at, deadline, sample.boot_session_id, sample.monotonic_ns, end],
        )?;
    }
    if version == 3 {
        db.execute(
            "INSERT INTO audit(sequence,at,operation,actor_kind,origin,request_id,requester_id,
             holder_id,legacy_unattributed,target_id,result_code,from_state,to_state) VALUES
             (40,?1,'lease.release','legacy','pre_v3','io-done',NULL,NULL,1,'io-done','lease_released','leased','released'),
             (41,?1,'lease.acquire','caller',NULL,'io-active','io-owner','io-owner',0,'io-active','ok',NULL,'leased')",
            [&at],
        )?;
    } else {
        db.execute(
            "INSERT INTO audit VALUES
             (40,?1,'lease.release','io-done','io-done','lease_released','leased','released'),
             (41,?1,'lease.acquire','io-active','io-active','ok',NULL,'leased')",
            [&at],
        )?;
    }
    ensure_eq(schema::verify(&db, uid)?, version, "legacy fixture version")
}

fn check_migrated_audit(migrated: &[Value], owner: &Value) -> TestResult {
    let legacy = owner.is_null();
    let done = migrated.first().ok_or("missing terminal audit")?;
    ensure_eq(&done["request_id"], "io-done", "terminal audit")?;
    ensure_eq(&done["actor_kind"], "legacy", "terminal actor")?;
    ensure_eq(&done["origin"], "pre_v3", "terminal origin")?;
    ensure_eq(&done["legacy_unattributed"], true, "terminal marker")?;
    let active = migrated.get(1).ok_or("missing active audit")?;
    ensure_eq(&active["request_id"], "io-active", "active audit")?;
    ensure_eq(
        &active["actor_kind"],
        if legacy { "legacy" } else { "caller" },
        "active actor",
    )?;
    ensure_eq(&active["legacy_unattributed"], legacy, "active marker")?;
    ensure_eq(&active["requester_id"], owner, "active requester")?;
    ensure_eq(&active["holder_id"], owner, "active holder")?;
    let promotions = migrated
        .iter()
        .filter(|row| {
            row["cause"] == "promotion"
                && row["from_state"] == "queued"
                && row["to_state"] == "leased"
        })
        .map(|row| text(row, "/request_id"))
        .collect::<TestResult<Vec<_>>>()?;
    ensure_eq(
        promotions,
        ["z-seq1", "a-seq2"],
        "equal-priority recovery order",
    )
}

fn check_grant(data: &Value, owner: &Value, fence: i64) -> TestResult {
    let request = &data["request"];
    let lease = &data["lease"];
    ensure_eq(&request["state"], "leased", "leased request")?;
    ensure_eq(&request["requester_id"], owner, "request owner")?;
    ensure_eq(
        &request["legacy_unattributed"],
        owner.is_null(),
        "request attribution",
    )?;
    ensure_eq(&lease["state"], "active", "active lease")?;
    ensure_eq(&lease["holder_id"], owner, "lease holder")?;
    ensure_eq(
        &lease["legacy_unattributed"],
        owner.is_null(),
        "lease attribution",
    )?;
    ensure_eq(&lease["resource_id"], "io-1", "same resource")?;
    ensure_eq(int(lease, "/fencing_token")?, fence, "lease fence")?;
    ensure_eq(
        int(data, "/resource/fencing_token")?,
        fence,
        "resource fence",
    )
}

fn legacy_handoff(
    root: &Root,
    first: &Path,
    second: &Path,
    admin: &str,
    case: &str,
    version: u32,
) -> TestResult {
    let state = root.join(case);
    seed_legacy(&state, version)?;
    let verify_v4 = || -> TestResult {
        let db = Connection::open(state.join("leases.sqlite"))?;
        ensure_eq(schema::verify(&db, Uid::effective().as_raw())?, 4, case)
    };
    let legacy = version < 3;
    let owner = json!((!legacy).then_some("io-owner"));
    let run = |bin: &Path, daemon: &Proc, words: &[&str]| -> TestResult<Value> {
        let response = must(cli(bin, root, &args(words), &daemon.url, admin)?, 0, case)?;
        Ok(response["data"].clone())
    };
    let snapshot = |bin: &Path, daemon: &Proc| -> TestResult<[Value; 3]> {
        let status = |id: &str| {
            run(
                bin,
                daemon,
                &["lease", "status", "--request-id", id, "--json"],
            )
        };
        Ok([
            status("io-done")?,
            status("io-active")?,
            status("io-waiter")?,
        ])
    };
    let history = |bin: &Path, daemon: &Proc| -> TestResult<Vec<Value>> {
        let data = run(bin, daemon, &["history", "--limit", "100", "--json"])?;
        let entries = array(&data, "/entries")?;
        ensure_audit_allowlist(entries)?;
        for (sequence, entry) in (40_i64..).zip(entries) {
            ensure_eq(
                int(entry, "/sequence")?,
                sequence,
                "continuous audit sequence",
            )?;
        }
        Ok(entries.clone())
    };
    let writer = Proc::spawn(first, root, &format!("{case}-upgrade"), &state, &[], true)?;
    let upgraded = snapshot(first, &writer)?;
    let migrated = history(first, &writer)?;
    writer.stop()?;
    verify_v4()?;
    check_migrated_audit(&migrated, &owner)?;

    // Reopen without re-bootstrapping admin and compare complete public records
    // before the foreign daemon changes any of the migrated leases.
    let reader = Proc::spawn(second, root, &format!("{case}-reopen"), &state, &[], false)?;
    let reopened = snapshot(second, &reader)?;
    ensure_eq(&reopened, &upgraded, "records across handoff")?;
    let [done, active, queued] = reopened;
    ensure_eq(&done["request"]["state"], "released", "terminal request")?;
    ensure_eq(
        &done["request"]["outcome_code"],
        "lease_released",
        "terminal outcome",
    )?;
    ensure_eq(&done["lease"]["state"], "released", "terminal lease")?;
    ensure_eq(
        &done["request"]["legacy_unattributed"],
        true,
        "terminal request marker",
    )?;
    ensure_eq(
        &done["lease"]["legacy_unattributed"],
        true,
        "terminal lease marker",
    )?;
    ensure_eq(
        int(&done, "/lease/ended_fencing_token")?,
        6,
        "terminal fence",
    )?;
    ensure_eq(&active["lease"]["id"], OLD_LEASE, "original lease")?;
    check_grant(&active, &owner, 7)?;
    let waiter = &queued["request"];
    ensure_eq(&waiter["state"], "queued", "queued state")?;
    ensure_eq(int(waiter, "/queue_sequence")?, 1, "waiter sequence")?;
    ensure_eq(&waiter["requester_id"], &owner, "queued owner")?;
    ensure_eq(&waiter["legacy_unattributed"], legacy, "queued attribution")?;

    let foreign = |words: &[&str]| run(second, &reader, words);
    let status = |id: &str| foreign(&["lease", "status", "--request-id", id, "--json"]);
    let release = |id: &str| foreign(&["lease", "release", "--id", id, "--json"]);
    release(OLD_LEASE)?;
    let promoted = status("io-waiter")?;
    check_grant(&promoted, &owner, 8)?;
    release(&text(&promoted, "/lease/id")?)?;
    let fresh = foreign(&[
        "lease",
        "request",
        "--tag",
        "io.pool",
        "--duration",
        "60s",
        "--no-wait",
        "--request-id",
        "io-fresh",
        "--json",
    ])?;
    check_grant(&fresh, &json!(ADMIN), 9)?;
    ensure_eq(status("io-done")?, done, "immutable terminal result")?;
    let after = history(second, &reader)?;
    ensure(
        after.starts_with(&migrated),
        "foreign daemon preserved migrated audit",
    )?;
    let appended = &after[migrated.len()..];
    ensure(
        appended.iter().any(|row| {
            row["request_id"] == "io-waiter"
                && row["cause"] == "promotion"
                && row["to_state"] == "active"
                && row["legacy_unattributed"] == legacy
                && row["holder_id"] == owner
        }),
        "foreign promotion audit with inherited identity",
    )?;
    ensure(
        appended.iter().any(|row| {
            row["request_id"] == "io-fresh" && row["cause"] == "grant" && row["holder_id"] == ADMIN
        }),
        "foreign grant appended to audit",
    )?;
    reader.stop()?;
    verify_v4()
}

// C4-06: Go state opened by Rust (A) and Rust state opened by Go (B), with service,
// queue, audit and RBAC reads plus a new lease whose fence exceeds the foreign one.
#[test]
fn c4_06_bidirectional_sqlite_v4_interop() -> TestResult {
    let root = Root::new()?;
    let bins = bins(&root)?;
    let admin = hs256(ADMIN)?;
    let user = hs256(USER)?;
    for (direction, first, second) in [
        ("go-to-rust", &bins.go, &bins.rust),
        ("rust-to-go", &bins.rust, &bins.go),
    ] {
        for version in 1..=3 {
            let case = format!("{direction}-v{version}");
            legacy_handoff(&root, first, second, &admin, &case, version)
                .map_err(|err| format!("{case}: {err}"))?;
        }
        let state = root.join(&format!("{direction}-state"));
        let writer = Proc::spawn(
            first,
            &root,
            &format!("{direction}-writer"),
            &state,
            &[],
            true,
        )?;
        let tag = "io.pool";
        let (previous, active_lease, waiter_thread) =
            seed(first, &root, &writer.url, &admin, &user, tag)?;
        ensure_eq(previous, 3, format!("{direction}: three seeded grants"))?;
        writer.stop()?;
        let _ = waiter_thread.join();
        // WAL sidecars may persist beside the database; a hot rollback journal may not.
        ensure(
            !state.join("leases.sqlite-journal").exists(),
            format!("{direction}: clean shutdown left a hot journal"),
        )?;
        // The reader opens the writer's files without re-bootstrapping admin.
        let reader = Proc::spawn(
            second,
            &root,
            &format!("{direction}-reader"),
            &state,
            &[],
            false,
        )?;
        verify_foreign(
            second,
            &root,
            &reader.url,
            &admin,
            &user,
            tag,
            (previous, &active_lease),
        )?;
        reader.stop()?;
        ensure_eq(
            haligward_lease_server::schema::verify(
                &Connection::open(state.join("leases.sqlite"))?,
                Uid::effective().as_raw(),
            )?,
            4,
            format!("{direction}: shared state remains schema v4"),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backwards-compatible binaries and environment precedence.
// ---------------------------------------------------------------------------

/// (name, binary, environment, expected exit code)
type EnvCase<'a> = (&'a str, &'a Path, Vec<(&'a str, String)>, i32);

fn env_cli(binary: &Path, root: &Root, env: &[(&str, &str)]) -> TestResult<Run> {
    let mut cmd = sanitized(binary, root);
    cmd.args(["service", "status", "--json"]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output()?;
    Ok(Run {
        code: output.status.code().ok_or("signal")?,
        json: serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
        stdout: output.stdout,
    })
}

// C4-06 / HL-COMPAT: archon-lease and swarma-lease run against the live Rust daemon
// and honour HALIGWARD_LEASE_* > ARCHON_LEASE_* > SWARMA_LEASE_* for URL, token and
// serve-time bootstrap admin.
#[test]
fn c4_06_compat_binaries_and_env_precedence() -> TestResult {
    let root = Root::new()?;
    let dir = rust_bin_dir()?;
    let (rust, archon, swarma) = (
        dir.join("haligward-lease"),
        dir.join("archon-lease"),
        dir.join("swarma-lease"),
    );
    // archon-lease serves; bootstrap admin comes from env with HALIGWARD > ARCHON precedence.
    let daemon = Proc::spawn(
        &archon,
        &root,
        "compat",
        &root.join("compat-state"),
        &[
            ("HALIGWARD_LEASE_BOOTSTRAP_ADMIN", ADMIN),
            ("ARCHON_LEASE_BOOTSTRAP_ADMIN", "archon-only-admin"),
            ("SWARMA_LEASE_BOOTSTRAP_ADMIN", "swarma-only-admin"),
        ],
        false,
    )?;
    let url = daemon.url.clone();
    let dead = format!("http://127.0.0.1:{}", free_port()?);
    let admin = hs256(ADMIN)?;
    let grants = cli(
        &rust,
        &root,
        &args(&["rbac", "list", "--json"]),
        &url,
        &admin,
    )?;
    ensure_eq(grants.code, 0, "rbac list")?;
    let subjects: Vec<&str> = array(&grants.json, "/data/grants")?
        .iter()
        .filter_map(|g| g["subject"].as_str())
        .collect();
    ensure_eq(subjects, vec![ADMIN], "HALIGWARD bootstrap env wins")?;
    let cases: Vec<EnvCase> = vec![
        (
            "archon env",
            &archon,
            vec![
                ("ARCHON_LEASE_URL", url.clone()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "swarma env",
            &swarma,
            vec![
                ("SWARMA_LEASE_URL", url.clone()),
                ("SWARMA_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "HALIGWARD token beats ARCHON",
            &archon,
            vec![
                ("HALIGWARD_LEASE_URL", url.clone()),
                ("HALIGWARD_LEASE_TOKEN", "bogus".into()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
            ],
            6,
        ),
        (
            "blank HALIGWARD falls through to ARCHON",
            &swarma,
            vec![
                ("ARCHON_LEASE_URL", url.clone()),
                ("HALIGWARD_LEASE_TOKEN", "  ".into()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
                ("SWARMA_LEASE_TOKEN", "bogus".into()),
            ],
            0,
        ),
        (
            "ARCHON URL beats SWARMA",
            &swarma,
            vec![
                ("ARCHON_LEASE_URL", url.clone()),
                ("SWARMA_LEASE_URL", dead.clone()),
                ("SWARMA_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "HALIGWARD URL beats ARCHON",
            &rust,
            vec![
                ("HALIGWARD_LEASE_URL", dead.clone()),
                ("ARCHON_LEASE_URL", url.clone()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
            ],
            69,
        ),
    ];
    for (name, binary, env, code) in cases {
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let run = env_cli(binary, &root, &env)?;
        ensure_eq(
            run.code,
            code,
            format!("{name}: {}", String::from_utf8_lossy(&run.stdout)),
        )?;
        if code == 0 {
            ensure_eq(&run.json["op"], &json!("service.status"), name)?;
            ok_state(&run.json, "ok")?;
        }
        ensure(
            !contains_bytes(&run.stdout, admin.as_bytes()),
            "token echoed",
        )?;
    }
    daemon.stop()
}
