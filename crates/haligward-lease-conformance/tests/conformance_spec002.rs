#![cfg(not(miri))]
#![forbid(unsafe_code)]
//! CONF-002 (`C2-01..C2-07`) end-to-end against a real `Server::start_daemon`
//! wired to `authstub::MultiKeyJwsVerifier` and the CLI `AuthstubTokenHook`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{SigningKey, VerifyingKey};
use haligward_lease_authstub::{
    MultiKeyJwsVerifier, SignOptions, generate_ed25519_keypair, load_hmac_secret_file, sign_ed25519,
};
use haligward_lease_cli::{
    AuthstubTokenHook, Cancellation, UnavailableHooks, run_at_url, run_with_hooks,
};
use haligward_lease_conformance::*;
use haligward_lease_server::ServerConfig;
use serde_json::{Value, json};

const ADMIN: &str = "adm";

struct Keys {
    k1: SigningKey,
    k2: SigningKey,
    k1_pub: VerifyingKey,
    k2_pub: VerifyingKey,
}

fn keys() -> TestResult<Keys> {
    let (k1, k1_pub) = generate_ed25519_keypair()?;
    let (k2, k2_pub) = generate_ed25519_keypair()?;
    Ok(Keys {
        k1,
        k2,
        k1_pub,
        k2_pub,
    })
}

fn verifier(keys: &Keys) -> TestResult<Arc<MultiKeyJwsVerifier>> {
    let mut map = BTreeMap::new();
    map.insert("k1".to_owned(), keys.k1_pub);
    map.insert("k2".to_owned(), keys.k2_pub);
    Ok(Arc::new(MultiKeyJwsVerifier::new(
        Some(HMAC_SECRET),
        &map,
        None,
        &[],
        None,
    )?))
}

fn auth_config(root: &Root, keys: &Keys) -> TestResult<ServerConfig> {
    Ok(ServerConfig {
        identity_verifier: Some(verifier(keys)?),
        bootstrap_admins: vec![ADMIN.to_owned()],
        ..base_config(root)
    })
}

/// Signs an arbitrary header/payload with the fixture HMAC secret.
fn raw_hs256(header: &Value, payload: &Value) -> TestResult<String> {
    use hmac::{Hmac, Mac};
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload)?)
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(HMAC_SECRET)?;
    mac.update(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ))
}

fn stub_header() -> Value {
    json!({"alg":"HS256","typ":"lease-auth-stub+jwt"})
}

fn status_frame() -> Value {
    frame("service.status", "", json!({}))
}

fn expect_status(reply: &Reply, status: u16, code: &str, context: &str) -> TestResult {
    ensure_eq(reply.status, status, format!("{context}: HTTP status"))?;
    refused(&reply.body, code)
}

fn grant(d: &Daemon, admin: &str, subject: &str, role: &str, scope: &str) -> TestResult {
    let reply = d.rpc(
        admin,
        &frame(
            "rbac.grant",
            "",
            json!({"subject":subject,"role":role,"scope":scope}),
        ),
    )?;
    ensure_eq(reply.status, 200, format!("grant {subject} {role} {scope}"))?;
    ok_state(&reply.body, "granted")
}

fn add_resource(d: &Daemon, admin: &str, tag: &str, id: &str) -> TestResult {
    let reply = d.rpc(
        admin,
        &frame(
            "resource.add",
            "",
            json!({"tag":tag,"resource_id":id,"mode":"manual"}),
        ),
    )?;
    ensure_eq(reply.status, 200, format!("add {id}"))?;
    ok_state(&reply.body, "added")
}

fn acquire(d: &Daemon, token: &str, id: &str, tag: &str) -> TestResult<Reply> {
    d.rpc(
        token,
        &frame("lease.acquire", id, acquire_data(tag, 60 * SECOND, None)),
    )
}

// C2-01: HS256 and rotated EdDSA kids authenticate over live HTTP Bearer and the
// Unix socket; every malformed, expired, tampered or foreign token is a 401
// `unauthenticated` with `WWW-Authenticate` and CLI exit 6.
#[test]
fn c2_01_jws_algorithms_and_refusals_over_live_transports() -> TestResult {
    let root = Root::new()?;
    let keys = keys()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    let admin_id = identity(ADMIN);
    let good = [
        hs256(ADMIN)?,
        sign_ed25519(&admin_id, &keys.k1, SignOptions { kid: Some("k1") })?,
        sign_ed25519(&admin_id, &keys.k2, SignOptions { kid: Some("k2") })?,
    ];
    for token in &good {
        let reply = d.rpc(token, &status_frame())?;
        ensure_eq(reply.status, 200, "valid token over HTTP")?;
        ok_state(&d.unix(&with_token(status_frame(), token))?, "ok")?;
    }
    let normalized = verifier(&keys)?.verify_token(&good[1])?;
    ensure_eq(&normalized.sub, &ADMIN.to_owned(), "normalized sub")?;
    let now = now_unix();
    let payload = |patch: Value| -> TestResult<Value> {
        let mut base = serde_json::to_value(identity(ADMIN))?;
        if let (Some(target), Some(patch)) = (base.as_object_mut(), patch.as_object()) {
            for (k, v) in patch {
                target.insert(k.clone(), v.clone());
            }
        }
        Ok(base)
    };
    let valid_payload = payload(json!({}))?;
    let k9 = generate_ed25519_keypair()?.0;
    let tampered = {
        let parts: Vec<&str> = good[0].split('.').collect();
        let forged =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload(json!({"sub":"intruder"}))?)?);
        format!(
            "{}.{}.{}",
            parts.first().ok_or("header")?,
            forged,
            parts.get(2).ok_or("sig")?
        )
    };
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"lease-auth-stub+jwt"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_payload)?)
    );
    let bad: Vec<(&str, String)> = vec![
        ("alg=none", none),
        (
            "wrong typ",
            raw_hs256(&json!({"alg":"HS256","typ":"JWT"}), &valid_payload)?,
        ),
        ("tampered payload", tampered),
        ("tampered signature", format!("{}x", good[0])),
        (
            "expired",
            raw_hs256(
                &stub_header(),
                &payload(json!({"iat":now-600,"exp":now-300}))?,
            )?,
        ),
        (
            "future iat",
            raw_hs256(
                &stub_header(),
                &payload(json!({"iat":now+300,"exp":now+900}))?,
            )?,
        ),
        (
            "wrong issuer",
            raw_hs256(&stub_header(), &payload(json!({"iss":"foreign-issuer"}))?)?,
        ),
        (
            "traversal sub",
            raw_hs256(&stub_header(), &payload(json!({"sub":"../adm"}))?)?,
        ),
        (
            "malformed kind",
            raw_hs256(&stub_header(), &payload(json!({"kind":"robot"}))?)?,
        ),
        (
            "unknown kid",
            sign_ed25519(&admin_id, &k9, SignOptions { kid: Some("k9") })?,
        ),
        ("garbage", "not-a-token".to_owned()),
    ];
    for (name, token) in &bad {
        let reply = d.rpc(token, &status_frame())?;
        expect_status(&reply, 401, "unauthenticated", name)?;
        ensure_eq(
            reply.header("www-authenticate"),
            "Bearer realm=\"haligward-lease\"",
            name,
        )?;
        refused(
            &d.unix(&with_token(status_frame(), token))?,
            "unauthenticated",
        )?;
        ensure(
            !contains_bytes(&reply.raw, token.as_bytes()),
            "token reflected",
        )?;
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_at_url(
        &args(&["service", "status", "--json"]),
        &mut out,
        &mut err,
        &d.base()?,
        "not-a-token",
    );
    ensure_eq(code, 6, "CLI exit for unauthenticated")?;
    refused(&serde_json::from_slice(&out)?, "unauthenticated")?;
    d.close()
}

// C2-02: kid rotation behind IdentityVerifier with defensive key copies; CLI token
// keygen/issue/verify round-trip; key-file and wrong-key failures fail closed
// without reflecting secrets.
#[test]
fn c2_02_rotation_cli_token_roundtrip_and_key_file_refusals() -> TestResult {
    let keys = keys()?;
    let mut map = BTreeMap::new();
    map.insert("k2".to_owned(), keys.k2_pub);
    let rotated = MultiKeyJwsVerifier::new(None, &map, None, &[], None)?;
    map.insert("k1".to_owned(), keys.k1_pub);
    map.clear();
    let id = identity("rotating");
    ensure(
        rotated
            .verify_token(&sign_ed25519(
                &id,
                &keys.k2,
                SignOptions { kid: Some("k2") },
            )?)
            .is_ok(),
        "current kid verifies after caller map mutation",
    )?;
    ensure(
        rotated
            .verify_token(&sign_ed25519(
                &id,
                &keys.k1,
                SignOptions { kid: Some("k1") },
            )?)
            .is_err(),
        "retired kid refused",
    )?;
    ensure(
        rotated
            .verify_token(&sign_ed25519(
                &id,
                &keys.k1,
                SignOptions { kid: Some("k2") },
            )?)
            .is_err(),
        "wrong key under known kid refused",
    )?;
    // CLI token keygen / issue / verify.
    let root = Root::new()?;
    let private = root.join("signer.pem");
    let public = root.join("signer.pub.pem");
    let token_cli = |words: Vec<String>| -> (i32, Vec<u8>, Vec<u8>) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_hooks(
            &words,
            &mut out,
            &mut err,
            "",
            "",
            &Cancellation::new(),
            &UnavailableHooks,
            &AuthstubTokenHook,
        );
        (code, out, err)
    };
    let p = private.to_string_lossy().into_owned();
    let q = public.to_string_lossy().into_owned();
    let (code, out, _) = token_cli(args(&[
        "token",
        "keygen",
        "--priv-out",
        &p,
        "--pub-out",
        &q,
        "--json",
    ]));
    ensure_eq(code, 0, "keygen exit")?;
    ensure_eq(mode_of(&private)?, 0o600, "private key mode")?;
    let pem = fs::read(&private)?;
    ensure(!contains_bytes(&out, &pem), "keygen stdout leaks key")?;
    let (code, out, _) = token_cli(args(&[
        "token",
        "issue",
        "--sub",
        "cli-user",
        "--kind",
        "human",
        "--ttl",
        "1h",
        "--kid",
        "rk1",
        "--ed25519-key",
        &p,
        "--json",
    ]));
    ensure_eq(code, 0, "issue exit")?;
    let issued: Value = serde_json::from_slice(&out)?;
    let token = text(&issued, "/data/token")?;
    ensure(!contains_bytes(&out, &pem), "issue stdout leaks key")?;
    let pubspec = format!("rk1={q}");
    let (code, out, _) = token_cli(args(&[
        "token",
        "verify",
        "--token",
        &token,
        "--ed25519-pub",
        &pubspec,
        "--json",
    ]));
    ensure_eq(code, 0, "verify exit")?;
    ensure_eq(
        text(&serde_json::from_slice(&out)?, "/data/identity/sub")?,
        "cli-user",
        "verified sub",
    )?;
    let other = root.join("other.pem");
    let other_pub = root.join("other.pub.pem");
    let (o, op) = (
        other.to_string_lossy().into_owned(),
        other_pub.to_string_lossy().into_owned(),
    );
    ensure_eq(
        token_cli(args(&[
            "token",
            "keygen",
            "--priv-out",
            &o,
            "--pub-out",
            &op,
            "--json",
        ]))
        .0,
        0,
        "second keygen",
    )?;
    let wrong = format!("rk1={op}");
    let (code, out, err) = token_cli(args(&[
        "token",
        "verify",
        "--token",
        &token,
        "--ed25519-pub",
        &wrong,
        "--json",
    ]));
    ensure_eq(code, 6, "wrong key exit")?;
    refused(&serde_json::from_slice(&out)?, "unauthenticated")?;
    ensure(
        !contains_bytes(&out, token.as_bytes()) && !contains_bytes(&err, token.as_bytes()),
        "bearer not reflected",
    )?;
    // Key files: empty, symlinked, world-readable.
    let empty = root.join("empty.secret");
    write_private(&empty, b"", 0o600)?;
    ensure(load_hmac_secret_file(&empty).is_err(), "empty secret")?;
    let real = root.join("real.secret");
    write_private(&real, HMAC_SECRET, 0o600)?;
    ensure(load_hmac_secret_file(&real).is_ok(), "valid secret control")?;
    let link = root.join("link.secret");
    symlink(&real, &link)?;
    ensure(load_hmac_secret_file(&link).is_err(), "symlinked secret")?;
    let open = root.join("open.secret");
    write_private(&open, HMAC_SECRET, 0o644)?;
    ensure(
        load_hmac_secret_file(&open).is_err(),
        "world-readable secret",
    )?;
    let bad_secret = root.join("bad.secret").to_string_lossy().into_owned();
    let open_secret = open.to_string_lossy().into_owned();
    for (label, path) in [
        ("missing secret file refused", &bad_secret),
        ("world-readable secret file refused", &open_secret),
    ] {
        let (code, out, err) = token_cli(args(&[
            "token",
            "issue",
            "--sub",
            "x",
            "--kind",
            "human",
            "--hmac-secret-file",
            path,
            "--json",
        ]));
        ensure_ne(code, 0, label)?;
        ensure(
            !contains_bytes(&out, HMAC_SECRET) && !contains_bytes(&err, HMAC_SECRET),
            format!("{label}: secret not reflected"),
        )?;
    }
    Ok(())
}

// C2-03: Bearer binds requester_id to the verified sub (auto-populated when absent);
// a mismatched requester_id is 403; Unix supports same-UID compat and enforced mode.
#[test]
fn c2_03_bearer_binding_and_unix_modes() -> TestResult {
    let root = Root::new()?;
    let keys = keys()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    let admin = hs256(ADMIN)?;
    add_resource(&d, &admin, "bind.pool", "bind-1")?;
    let audit = d.rpc(&admin, &frame("audit.list", "", json!({"limit":5})))?;
    let entry = array(&audit.body, "/data/entries")?
        .iter()
        .find(|e| e["operation"] == "resource.add")
        .ok_or("resource.add audit row")?;
    ensure_eq(
        &entry["requester_id"],
        &json!(ADMIN),
        "requester bound to sub",
    )?;
    let spoof = d.rpc(
        &admin,
        &frame(
            "resource.add",
            "",
            json!({"tag":"bind.pool","resource_id":"bind-2","mode":"manual","requester_id":"someone-else"}),
        ),
    )?;
    expect_status(&spoof, 403, "forbidden", "requester mismatch")?;
    for header in ["", "Basic abc", "Bearer", "Bearer a b"] {
        let mut request = d.client().post(format!("{}/v1/rpc", d.base()?));
        if !header.is_empty() {
            request = request.header("Authorization", header);
        }
        let reply = to_reply(request.json(&status_frame()).send()?)?;
        expect_status(&reply, 401, "unauthenticated", header)?;
    }
    // Unix compat: same-UID without token works; a supplied bad token fails closed.
    ok_state(&d.unix(&status_frame())?, "ok")?;
    refused(&d.unix(&with_token(status_frame(), ""))?, "unauthenticated")?;
    refused(
        &d.unix(&with_token(status_frame(), "bogus"))?,
        "unauthenticated",
    )?;
    d.close()?;
    // Enforced mode: the socket requires a verified token.
    let enforced = Daemon::start(ServerConfig {
        rbac_enforce: true,
        ..auth_config(&root, &keys)?
    })?;
    refused(&enforced.unix(&status_frame())?, "unauthenticated")?;
    ok_state(&enforced.unix(&with_token(status_frame(), &admin))?, "ok")?;
    enforced.close()
}

// C2-04: admin manages everything; consumer acquires/renews/releases own leases;
// watcher reads only. Every forbidden mutation is 403 and leaves state unchanged.
#[test]
fn c2_04_role_matrix_admin_consumer_watcher() -> TestResult {
    let root = Root::new()?;
    let keys = keys()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    let admin = hs256(ADMIN)?;
    let consumer = hs256("cons")?;
    let watcher = hs256("watch")?;
    grant(&d, &admin, "cons", "consumer", "tag:mx.pool")?;
    grant(&d, &admin, "watch", "watcher", "*")?;
    add_resource(&d, &admin, "mx.pool", "mx-1")?;
    let held = acquire(&d, &consumer, "mx-held", "mx.pool")?;
    ensure_eq(held.status, 200, "consumer acquire")?;
    let lease = text(&held.body, "/data/lease/id")?;
    for (op, id, data) in [
        ("service.status", "", json!({})),
        ("queue.status", "", json!({"tag":"mx.pool"})),
        ("lease.status", "", json!({"lease_id":lease})),
        ("audit.list", "", json!({"limit":5})),
        ("eviction.list", "", json!({"limit":5})),
    ] {
        ensure_eq(
            d.rpc(&watcher, &frame(op, id, data))?.status,
            200,
            format!("watcher {op}"),
        )?;
    }
    let mutations = [
        (
            "lease.acquire",
            "w-acq",
            acquire_data("mx.pool", SECOND, None),
        ),
        (
            "lease.renew",
            "",
            json!({"lease_id":lease,"duration_ns":SECOND}),
        ),
        ("lease.cancel", "mx-held", json!({})),
        ("lease.release", "", json!({"lease_id":lease})),
        ("lease.evict", "", json!({"lease_id":lease})),
        (
            "resource.add",
            "",
            json!({"tag":"mx.pool","resource_id":"mx-2","mode":"manual"}),
        ),
        ("resource.disable", "", json!({"resource_id":"mx-1"})),
        ("pool.configure", "", json!({"tag":"mx.pool","priority":1})),
        (
            "rbac.grant",
            "",
            json!({"subject":"x","role":"admin","scope":"*"}),
        ),
        (
            "rbac.revoke",
            "",
            json!({"subject":ADMIN,"role":"admin","scope":"*"}),
        ),
    ];
    for (op, id, data) in &mutations {
        let reply = d.rpc(&watcher, &frame(op, id, data.clone()))?;
        expect_status(&reply, 403, "forbidden", &format!("watcher {op}"))?;
    }
    for (op, id, data) in [
        (
            "resource.add",
            "",
            json!({"tag":"mx.pool","resource_id":"mx-3","mode":"manual"}),
        ),
        ("resource.disable", "", json!({"resource_id":"mx-1"})),
        ("resource.enable", "", json!({"resource_id":"mx-1"})),
        ("pool.configure", "", json!({"tag":"mx.pool","priority":1})),
        ("lease.evict", "", json!({"lease_id":lease})),
        (
            "rbac.grant",
            "",
            json!({"subject":"x","role":"consumer","scope":"tag:mx.pool"}),
        ),
        ("rbac.list", "", json!({})),
    ] {
        let reply = d.rpc(&consumer, &frame(op, id, data))?;
        expect_status(&reply, 403, "forbidden", &format!("consumer {op}"))?;
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_at_url(
        &args(&[
            "resource", "add", "--tag", "mx.pool", "--id", "mx-9", "--mode", "manual", "--json",
        ]),
        &mut out,
        &mut err,
        &d.base()?,
        &watcher,
    );
    ensure_eq(code, 6, "CLI exit for forbidden")?;
    let status = d.rpc(
        &admin,
        &frame("lease.status", "", json!({"lease_id":lease})),
    )?;
    ok_state(&status.body, "active")?;
    ok_state(
        &d.rpc(
            &consumer,
            &frame(
                "lease.renew",
                "",
                json!({"lease_id":lease,"duration_ns":SECOND}),
            ),
        )?
        .body,
        "renewed",
    )?;
    ok_state(
        &d.rpc(
            &consumer,
            &frame("lease.release", "", json!({"lease_id":lease})),
        )?
        .body,
        "released",
    )?;
    d.close()
}

// C2-05: grants match exact subjects and role:<profile> across *, tag: and
// separator-bounded prefix:; the highest matching role wins; zero grants deny,
// including anti-enumeration of missing targets.
#[test]
fn c2_05_scope_matching_role_profiles_and_default_deny() -> TestResult {
    let root = Root::new()?;
    let keys = keys()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    let admin = hs256(ADMIN)?;
    for (tag, id) in [
        ("build-host.go-test", "bh-1"),
        ("build-host2.go-test", "bh2-1"),
        ("primary.usb-device-01", "usb-1"),
    ] {
        add_resource(&d, &admin, tag, id)?;
    }
    grant(&d, &admin, "pfx", "consumer", "prefix:build-host")?;
    grant(&d, &admin, "tagged", "consumer", "tag:build-host.go-test")?;
    grant(
        &d,
        &admin,
        "role:ci-runner",
        "consumer",
        "tag:primary.usb-device-01",
    )?;
    grant(&d, &admin, "multi", "watcher", "*")?;
    grant(&d, &admin, "multi", "admin", "tag:primary.usb-device-01")?;
    let pfx = hs256("pfx")?;
    ensure_eq(
        acquire(&d, &pfx, "p-1", "build-host.go-test")?.status,
        200,
        "prefix covers",
    )?;
    expect_status(
        &acquire(&d, &pfx, "p-2", "build-host2.go-test")?,
        403,
        "forbidden",
        "prefix is separator-bounded",
    )?;
    expect_status(
        &acquire(&d, &hs256("tagged")?, "t-1", "primary.usb-device-01")?,
        403,
        "forbidden",
        "exact tag only",
    )?;
    let mut ci = identity("ci-bot");
    ci.role_profile = "ci-runner".to_owned();
    ensure_eq(
        acquire(&d, &hs256_identity(&ci)?, "ci-1", "primary.usb-device-01")?.status,
        200,
        "role:<profile> grant",
    )?;
    let multi = hs256("multi")?;
    let added = d.rpc(
        &multi,
        &frame(
            "resource.add",
            "",
            json!({"tag":"primary.usb-device-01","resource_id":"usb-2","mode":"manual"}),
        ),
    )?;
    ensure_eq(added.status, 200, "highest role wins in scope")?;
    expect_status(
        &d.rpc(
            &multi,
            &frame(
                "resource.add",
                "",
                json!({"tag":"build-host.go-test","resource_id":"bh-9","mode":"manual"}),
            ),
        )?,
        403,
        "forbidden",
        "watcher outside admin scope",
    )?;
    let nobody = hs256("nobody")?;
    expect_status(
        &d.rpc(&nobody, &status_frame())?,
        403,
        "forbidden",
        "default deny",
    )?;
    let missing = json!({"lease_id":"ffffffffffffffffffffffffffffffff"});
    expect_status(
        &d.rpc(&nobody, &frame("lease.status", "", missing.clone()))?,
        403,
        "forbidden",
        "anti-enumeration",
    )?;
    expect_status(
        &d.rpc(&admin, &frame("lease.status", "", missing))?,
        404,
        "unknown_lease",
        "admin sees missing lease",
    )?;
    d.close()
}

// C2-06: consumers act on their own requests/leases only; admins act across holders.
#[test]
fn c2_06_consumer_ownership_isolation() -> TestResult {
    let root = Root::new()?;
    let keys = keys()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    let admin = hs256(ADMIN)?;
    add_resource(&d, &admin, "own.pool", "own-1")?;
    add_resource(&d, &admin, "own.pool", "own-2")?;
    grant(&d, &admin, "ca", "consumer", "tag:own.pool")?;
    grant(&d, &admin, "cb", "consumer", "tag:own.pool")?;
    let (ca, cb) = (hs256("ca")?, hs256("cb")?);
    let la = text(
        &acquire(&d, &ca, "own-a", "own.pool")?.body,
        "/data/lease/id",
    )?;
    let lb = text(
        &acquire(&d, &cb, "own-b", "own.pool")?.body,
        "/data/lease/id",
    )?;
    let mut queued = d.unix_line()?;
    queued.send(&with_token(
        frame(
            "lease.acquire",
            "own-q",
            acquire_data("own.pool", SECOND, Some(60 * SECOND)),
        ),
        &ca,
    ))?;
    ok_state(&queued.recv()?, "queued")?;
    for (op, id, data) in [
        (
            "lease.renew",
            "",
            json!({"lease_id":la,"duration_ns":SECOND}),
        ),
        ("lease.release", "", json!({"lease_id":la})),
        ("lease.cancel", "own-q", json!({})),
    ] {
        expect_status(
            &d.rpc(&cb, &frame(op, id, data))?,
            403,
            "forbidden",
            &format!("cross-holder {op}"),
        )?;
    }
    ok_state(
        &d.rpc(&admin, &frame("lease.status", "", json!({"lease_id":la})))?
            .body,
        "active",
    )?;
    ok_state(
        &d.rpc(
            &admin,
            &frame("lease.status", "", json!({"request_id":"own-q"})),
        )?
        .body,
        "queued",
    )?;
    ok_state(
        &d.rpc(&ca, &frame("lease.cancel", "own-q", json!({})))?.body,
        "cancelled",
    )?;
    ok_state(
        &d.rpc(&ca, &frame("lease.release", "", json!({"lease_id":la})))?
            .body,
        "released",
    )?;
    ok_state(
        &d.rpc(&admin, &frame("lease.release", "", json!({"lease_id":lb})))?
            .body,
        "released",
    )?;
    d.close()
}

// C2-07: --bootstrap-admin seeds idempotently; RBAC management requires global admin
// and is audited; revoking the last global admin is 409 invalid_transition; raw
// tokens never reach SQLite.
#[test]
fn c2_07_bootstrap_rbac_management_and_last_admin_guard() -> TestResult {
    let root = Root::new()?;
    let keys = keys()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    let admin = hs256(ADMIN)?;
    let listed = d.get("/v1/rbac/grants", Some(&admin))?;
    ensure_eq(listed.status, 200, "REST rbac list")?;
    let seeded = array(&listed.body, "/data/grants")?.clone();
    ensure(
        seeded
            .iter()
            .any(|g| g["subject"] == ADMIN && g["role"] == "admin" && g["scope"] == "*"),
        "bootstrap admin seeded",
    )?;
    d.close()?;
    let d = Daemon::start(auth_config(&root, &keys)?)?;
    ensure_eq(
        array(
            &d.get("/v1/rbac/grants", Some(&admin))?.body,
            "/data/grants",
        )?
        .len(),
        seeded.len(),
        "bootstrap idempotent across restart",
    )?;
    let posted = d.post(
        "/v1/rbac/grants",
        Some(&admin),
        &json!({"subject":"adm2","role":"admin","scope":"*"}),
    )?;
    ensure_eq(posted.status, 200, "REST rbac grant")?;
    grant(&d, &admin, "scoped", "admin", "tag:only.pool")?;
    expect_status(
        &d.rpc(&hs256("scoped")?, &frame("rbac.list", "", json!({})))?,
        403,
        "forbidden",
        "scoped admin cannot manage RBAC",
    )?;
    let revoked = d.http(
        "DELETE",
        "/v1/rbac/grants?subject=adm2&role=admin&scope=*",
        Some(&admin),
        None,
    )?;
    ensure_eq(revoked.status, 200, "REST revoke")?;
    ensure_eq(
        &revoked.body["data"]["revoked"],
        &json!(true),
        "one of two admins revoked",
    )?;
    let last = d.rpc(
        &admin,
        &frame(
            "rbac.revoke",
            "",
            json!({"subject":ADMIN,"role":"admin","scope":"*"}),
        ),
    )?;
    expect_status(&last, 409, "invalid_transition", "last global admin")?;
    let audit = d.rpc(&admin, &frame("audit.list", "", json!({"limit":50})))?;
    ensure(
        array(&audit.body, "/data/entries")?
            .iter()
            .any(|e| e["operation"] == "rbac.grant" && e["requester_id"] == ADMIN),
        "rbac.grant audited with caller",
    )?;
    let db = db_bytes(&root.db())?;
    for token in [&admin, &hs256("scoped")?] {
        ensure(
            !contains_bytes(&db, token.as_bytes()),
            "raw token persisted",
        )?;
    }
    ensure(
        !contains_bytes(&audit.raw, admin.as_bytes()),
        "raw token in audit",
    )?;
    d.close()
}
