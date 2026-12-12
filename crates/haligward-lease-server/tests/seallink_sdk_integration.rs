#![cfg(not(miri))]

//! Real pinned-SDK signatures, Merkle proofs, and daemon HTTP on ephemeral ports.
#![forbid(unsafe_code)]
use haligward_lease_server::{
    Clock, ClockError, ClockSample, ExternalSsoRuntime, SealLinkSdkRuntime, Server, ServerConfig,
    StoreError, lease_role_catalog, seallink_actor_id,
};
use reqwest::{Client, Method};
use seallink_sdk::model::{random_hex, seal_key};
use seallink_sdk::{
    ChainInfo, RefusalCode, ResolvedIdentity, SdkError, SdkResult, SealObservation, StaticResolver,
    seallink_wire,
};
use seallink_wire::crypto::{OwnerKeyPair, SigAlg, SigningKey};
use seallink_wire::hash::sha256_hex;
use seallink_wire::merkle::{AUTH_SET_DEPTH, build_sparse_masked_tree};
use seallink_wire::schema::{
    AuthChallengePayload, AuthEntry, AuthEntryProof, Card, ChallengeResponse, InvitePayload,
    Manifest, ManifestSets, NameValue, NameValueManifestPin, Seal, SetHead, SetPin,
    TYPE_AUTH_CHALLENGE, TYPE_AUTH_ENTRY, TYPE_CARD, TYPE_INVITE, TYPE_MANIFEST, TYPE_SET_HEAD,
    WireObject, jcs_of,
};
use seallink_wire::script::{Outpoint, OwnerScriptPolicy, derive_sub};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicI64, Ordering},
};
use std::time::{Duration, UNIX_EPOCH};
const NOW: i64 = 1_800_000_000;
const GENESIS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SERVICE: &str = "lease.tests.local";
const STATE_FILE: &str = "seallink-auth.json";
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn wire<T>(r: Result<T, RefusalCode>) -> SdkResult<T> {
    r.map_err(SdkError::from)
}
struct TestClock(AtomicI64, AtomicBool);
impl TestClock {
    fn set_fail(&self, fail: bool) {
        self.1.store(fail, Ordering::SeqCst);
    }
}
impl Clock for TestClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        if self.1.load(Ordering::SeqCst) {
            return Err(ClockError);
        }
        let now = self.0.load(Ordering::SeqCst);
        Ok(ClockSample {
            wall: UNIX_EPOCH + Duration::from_secs(u64::try_from(now).map_err(|_| ClockError)?),
            monotonic_ns: (now - NOW + 1) * 1_000_000_000,
            boot_session_id: "11111111-1111-1111-1111-111111111111".into(),
        })
    }
}
struct Fixture {
    dir: tempfile::TempDir,
    config: ServerConfig,
    resolver: Arc<StaticResolver>,
    clock: Arc<TestClock>,
}
impl Fixture {
    fn new() -> TestResult<Self> {
        let dir = tempfile::Builder::new()
            .prefix("hl-sdk-")
            .tempdir_in(std::fs::canonicalize("/tmp")?)?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let clock = Arc::new(TestClock(AtomicI64::new(NOW), AtomicBool::new(false)));
        let config = ServerConfig {
            state_dir: Some(dir.path().canonicalize()?),
            socket_path: Some(dir.path().canonicalize()?.join("s.sock")),
            http_listen_addr: Some("127.0.0.1:0".into()),
            auth_provider: Some("seallink".into()),
            seallink_service_id: Some(SERVICE.into()),
            seallink_genesis: Some(GENESIS.into()),
            seallink_bootstrap_superadmins: vec!["id/root".into()],
            clock: Some(clock.clone()),
            ..ServerConfig::default()
        };
        let resolver = Arc::new(StaticResolver::new(ChainInfo {
            network: "regtest".into(),
            genesis: GENESIS.into(),
            tip_height: 10,
            tip_hash: "aa".repeat(32),
            now: u64::try_from(NOW)?,
        }));
        Ok(Self {
            dir,
            config,
            resolver,
            clock,
        })
    }
    fn runtime(&self) -> TestResult<Arc<SealLinkSdkRuntime>> {
        Ok(Arc::new(SealLinkSdkRuntime::new_with_resolver(
            &self.config,
            self.dir.path(),
            self.resolver.clone(),
        )?))
    }
    fn register(&self, name: &str, key: &SigningKey) -> TestResult<ResolvedIdentity> {
        let owner = wire(OwnerKeyPair::generate())?;
        let policy = OwnerScriptPolicy::key(owner.public_key_hex());
        let registration = Outpoint {
            txid: random_hex::<32>()?,
            vout: 0,
        };
        let seal = Seal {
            txid: random_hex::<32>()?,
            vout: 0,
            script_policy: policy.clone(),
        };
        let entry = AuthEntry {
            type_: TYPE_AUTH_ENTRY.into(),
            network: "regtest".into(),
            owner: name.into(),
            salt: random_hex::<32>()?,
            label: "primary".into(),
            alg: key.alg().to_optional(),
            key: key.public_key_hex(),
            seal: seal.clone(),
        };
        let (root, proofs) = wire(build_sparse_masked_tree(
            AUTH_SET_DEPTH,
            TYPE_AUTH_ENTRY,
            &[wire(jcs_of(&entry))?],
            None,
        ))?;
        let proof = proofs.into_iter().next().ok_or("missing generated proof")?;
        let head = SetHead {
            type_: TYPE_SET_HEAD.into(),
            network: "regtest".into(),
            owner: name.into(),
            set_kind: "auth".into(),
            seq: 1,
            merkle_root: root,
        };
        let card = Card {
            type_: TYPE_CARD.into(),
            network: "regtest".into(),
            name: name.into(),
            seq: 1,
            kind: "person".into(),
            display: name.into(),
            operator: None,
            avatar: None,
            avatars: None,
            links: None,
            transports: vec![],
            relays: vec![],
            role: String::new(),
            contact: String::new(),
            replaces: 0,
        };
        let card_digest = sha256_hex(&wire(card.to_jcs())?);
        let manifest = Manifest {
            type_: TYPE_MANIFEST.into(),
            network: "regtest".into(),
            owner: name.into(),
            seq: 1,
            sets: Some(ManifestSets {
                auth: Some(SetPin {
                    seq: 1,
                    sha256: sha256_hex(&wire(head.to_jcs())?),
                }),
                card: Some(SetPin {
                    seq: 1,
                    sha256: card_digest.clone(),
                }),
                members: None,
            }),
        };
        let observation = SealObservation {
            state: "unspent".into(),
            confirmed_height: 10,
            tip_height: 10,
            script_pubkey_hex: wire(policy.script_pubkey_hex())?,
            spent_by_txid: String::new(),
            absent_from_utxo: false,
        };
        let identity = ResolvedIdentity {
            name: name.into(),
            network: "regtest".into(),
            genesis: GENESIS.into(),
            sub: wire(derive_sub("regtest", name, &registration, &policy))?,
            tip_height: 10,
            registration,
            owner_policy: policy,
            name_value: NameValue {
                m: Some(NameValueManifestPin {
                    h: sha256_hex(&wire(manifest.to_jcs())?),
                    s: 1,
                }),
                ..NameValue::default()
            },
            manifest,
            card,
            card_sha256: card_digest,
            auth_set_head: head.clone(),
            auth_proofs: vec![AuthEntryProof { head, entry, proof }],
            member_set_head: None,
            member_proofs: vec![],
            seals: BTreeMap::from([(seal_key(&seal.txid, seal.vout), observation.clone())]),
        };
        self.resolver
            .insert_seal(&seal.txid, seal.vout, observation);
        self.resolver.insert_identity(identity.clone());
        Ok(identity)
    }
}

async fn request(
    client: &Client,
    base: &str,
    method: Method,
    path: &str,
    token: &str,
    body: Value,
    expected: u16,
) -> TestResult<Value> {
    let mut req = client.request(method, format!("{base}{path}"));
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    if !body.is_null() {
        req = req.json(&body);
    }
    let response = req.send().await?;
    let status = response.status().as_u16();
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let value: Value = response.json().await?;
    assert_eq!(status, expected, "{path}: {value}");
    Ok(value)
}

async fn login(
    client: &Client,
    base: &str,
    name: &str,
    key: &SigningKey,
    inline: Option<&AuthEntryProof>,
    encoding: usize,
) -> TestResult<(String, Value)> {
    let c: ChallengeResponse = serde_json::from_value(
        request(
            client,
            base,
            Method::POST,
            "/auth/challenge",
            "",
            json!({}),
            200,
        )
        .await?,
    )?;
    let payload = AuthChallengePayload {
        type_: TYPE_AUTH_CHALLENGE.into(),
        network: c.network,
        genesis: c.genesis,
        service_id: c.service_id,
        audience: c.audience,
        channel_binding: c.channel_binding,
        name: Some(name.into()),
        nonce: c.nonce,
        issued_at: u64::try_from(c.issued_at)?,
        expires_at: u64::try_from(c.expires_at)?,
        auth_alg: key.alg().as_str().into(),
        auth_pubkey: key.public_key_hex(),
    };
    let raw = seallink_sdk::sso::sign_auth_challenge(key, payload)?;
    let signed: Value = serde_json::from_slice(&raw)?;
    let body = match encoding {
        0 => signed,
        1 => json!({"challenge":signed,"auth_proof":inline}),
        2 => json!({"challenge":String::from_utf8(raw)?,"auth_proof":inline}),
        _ => {
            use base64::Engine;
            json!({"challenge":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw),"auth_proof":inline})
        }
    };
    let result = request(
        client,
        base,
        Method::POST,
        "/auth/verify",
        "",
        body.clone(),
        200,
    )
    .await?;
    // Signed proofs are single-use even when login was otherwise valid.
    request(client, base, Method::POST, "/auth/verify", "", body, 401).await?;
    let token = result["token"].as_str().ok_or("missing bearer")?.to_owned();
    assert_eq!(token.len(), 70);
    assert!(token.starts_with("slsso_"));
    assert!(
        token[6..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    Ok((token, result))
}

async fn rpc(
    client: &Client,
    base: &str,
    token: &str,
    op: &str,
    id: Option<&str>,
    data: Value,
    expected: u16,
) -> TestResult<Value> {
    let mut body = json!({"version":1,"type":"request","op":op,"data":data});
    if let Some(id) = id {
        body["request_id"] = json!(id);
    }
    request(client, base, Method::POST, "/v1/rpc", token, body, expected).await
}

fn invite(key: &SigningKey, jti: &str, target: &str) -> TestResult<String> {
    let payload = InvitePayload {
        type_: TYPE_INVITE.into(),
        network: "regtest".into(),
        jti: jti.into(),
        iss: "id/root".into(),
        iss_sub: None,
        aud: SERVICE.into(),
        project_id: "tag:build.sdk".into(),
        level: "consumer".into(),
        role: "user".into(),
        dimensions: None,
        target_name: Some(target.into()),
        iat: u64::try_from(NOW)?,
        exp: u64::try_from(NOW + 3600)?,
        single_use: true,
    };
    Ok(wire(seallink_wire::invite::sign_invite(key, &payload))?)
}

#[test]
fn catalog_matches_go_and_builtins_are_immutable() -> TestResult {
    let catalog = lease_role_catalog();
    catalog.validate()?;
    assert_eq!(
        catalog.capabilities,
        [
            "leases.read",
            "leases.acquire",
            "leases.evict",
            "resources.manage",
            "pools.configure",
            "rbac.manage",
            "users.manage",
            "sso.approve",
            "sso.invite",
            "roles.manage",
            "superadmin.manage"
        ]
    );
    assert_eq!(catalog.builtins.len(), 7);
    for (preset, (slug, scope, caps)) in catalog.builtins.iter().zip([
        ("superadmin", "global", vec!["*"]),
        (
            "admin",
            "global",
            vec![
                "leases.read",
                "leases.acquire",
                "leases.evict",
                "resources.manage",
                "pools.configure",
                "rbac.manage",
                "users.manage",
                "sso.approve",
                "sso.invite",
            ],
        ),
        (
            "pool_admin",
            "project",
            vec![
                "leases.read",
                "leases.acquire",
                "leases.evict",
                "resources.manage",
                "pools.configure",
                "sso.invite",
            ],
        ),
        ("consumer", "project", vec!["leases.read", "leases.acquire"]),
        ("watcher", "project", vec!["leases.read"]),
        ("user", "global", vec![]),
        ("guest", "global", vec![]),
    ]) {
        assert_eq!(preset.slug, slug);
        assert_eq!(preset.scope, scope);
        assert_eq!(preset.capabilities, caps);
        assert!(preset.builtin);
    }
    assert_eq!(catalog.level_to_preset.len(), 3);
    assert_eq!(catalog.preset_to_level.len(), 3);
    for preset in &catalog.builtins {
        assert!(!preset.description.is_empty());
    }
    assert_eq!(
        catalog
            .capability_level_order
            .iter()
            .map(|c| (c.cap.as_str(), c.level.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("pools.configure", "admin"),
            ("leases.acquire", "write"),
            ("leases.read", "read"),
        ]
    );
    assert_eq!(
        catalog.break_glass_capabilities,
        vec!["roles.manage", "superadmin.manage"]
    );
    for (level, preset) in [
        ("read", "watcher"),
        ("write", "consumer"),
        ("admin", "pool_admin"),
    ] {
        assert_eq!(
            catalog.level_to_preset.get(level).map(String::as_str),
            Some(preset)
        );
        assert_eq!(
            catalog.preset_to_level.get(preset).map(String::as_str),
            Some(level)
        );
    }
    let f = Fixture::new()?;
    // No ambient Tokio runtime: construction, synchronous use and drop all work.
    let runtime = f.runtime()?;
    assert_eq!(runtime.service_id(), SERVICE);
    assert_eq!(runtime.network(), "regtest");
    assert_eq!(runtime.genesis(), GENESIS);
    assert_eq!(runtime.registry_url(), "http://127.0.0.1:9106");
    assert!(runtime.create_challenge(json!({})).is_ok());
    Ok(())
}

#[tokio::test]
async fn real_sdk_daemon_auth_rbac_invites_audit_and_restart() -> TestResult {
    let f = Fixture::new()?;
    let root_key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    let admin_key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    let user_key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    let guest_key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    let root_id = f.register("id/root", &root_key)?;
    let admin_id = f.register("id/daily", &admin_key)?;
    let user_id = f.register("id/worker", &user_key)?;
    let guest_id = f.register("id/visitor", &guest_key)?;
    assert!(user_id.sub.len() > 128);
    let runtime = f.runtime()?;
    let mut config = f.config.clone();
    config.seallink_runtime = Some(runtime.clone());
    let mut server = Server::start_daemon(config).await?;
    let base = format!("http://{}", server.http_addr().ok_or("HTTP disabled")?);
    let client = Client::builder().timeout(Duration::from_secs(15)).build()?;
    let (root, root_response) = login(
        &client,
        &base,
        "id/root",
        &root_key,
        Some(&root_id.auth_proofs[0]),
        1,
    )
    .await?;
    assert_eq!(root_response["role"], "superadmin");
    assert_eq!(root_response["record_role"], "admin");
    assert_eq!(root_response["is_superadmin"], true);
    assert_eq!(root_response["expires_at"], NOW + 1200);
    assert_eq!(root_response["session_expires_at"], NOW + 1200);
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/approve",
        &root,
        json!({"name":"id/daily","role":"admin"}),
        200,
    )
    .await?;
    let missing = request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/approve",
        &root,
        json!({"name":"id/unknown","role":"user"}),
        404,
    )
    .await?;
    assert_eq!(missing["code"], "NOT_FOUND");
    let (admin, response) = login(
        &client,
        &base,
        "id/daily",
        &admin_key,
        Some(&admin_id.auth_proofs[0]),
        2,
    )
    .await?;
    assert_eq!(response["role"], "admin");
    assert_eq!(response["is_superadmin"], false);
    assert_eq!(response["expires_at"], NOW + 28800);
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/approve",
        &admin,
        json!({"name":"id/worker","role":"user","scope":"tag:build.sdk","level":"consumer"}),
        200,
    )
    .await?;
    let (user, user_response) = login(
        &client,
        &base,
        "id/worker",
        &user_key,
        Some(&user_id.auth_proofs[0]),
        3,
    )
    .await?;
    let (guest, response) = login(
        &client,
        &base,
        "id/visitor",
        &guest_key,
        Some(&guest_id.auth_proofs[0]),
        0,
    )
    .await?;
    assert_eq!(response["role"], "guest");
    let actor = seallink_actor_id(&user_id.sub);
    assert_eq!(actor.len(), 67);
    let me = request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &user,
        Value::Null,
        200,
    )
    .await?;
    assert_eq!(me["actor_id"], actor);
    assert_eq!(me["card_digest"], user_id.card_sha256);
    assert_eq!(me["record"], user_response["record"]);
    assert_eq!(me["record"]["sub"], user_id.sub);
    assert_eq!(me["record"]["role"], "user");
    let identities = request(
        &client,
        &base,
        Method::GET,
        "/v1/sso/identities?role=%75ser",
        &admin,
        Value::Null,
        200,
    )
    .await?;
    let filtered = identities["identities"]
        .as_array()
        .ok_or("identities missing")?;
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["sub"], user_id.sub);
    assert_eq!(me["expires_at"], NOW + 28800);
    assert_eq!(me["session_expires_at"], NOW + 28800);
    assert_eq!(me["scopes"], me["record"]["scopes"]);
    assert_eq!(me["scopes"][0]["project_id"], "tag:build.sdk");
    assert_eq!(me["scopes"][0]["level"], "write");
    assert_eq!(
        runtime
            .authenticate_session(&user)
            .map_err(|_| "session failed")?
            .expires_at,
        NOW + 28800
    );
    let denied = rpc(
        &client,
        &base,
        &guest,
        "resource.add",
        None,
        json!({"tag":"build.sdk","resource_id":"runner-guest","mode":"manual"}),
        403,
    )
    .await?;
    assert_eq!(denied["code"], "forbidden");
    request(
        &client,
        &base,
        Method::GET,
        "/v1/sso/status",
        &guest,
        Value::Null,
        403,
    )
    .await?;
    request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &guest,
        Value::Null,
        200,
    )
    .await?;
    let added = rpc(
        &client,
        &base,
        &admin,
        "resource.add",
        None,
        json!({"tag":"build.sdk","resource_id":"runner-01","mode":"manual"}),
        200,
    )
    .await?;
    assert_eq!(added["state"], "added");
    let granted = rpc(
        &client,
        &base,
        &user,
        "lease.acquire",
        Some("sdk-acquire"),
        json!({"tag":"build.sdk","duration_ns":300_000_000_000_i64,"wait_mode":"no_wait"}),
        200,
    )
    .await?;
    assert_eq!(granted["state"], "granted");
    let lease_id = granted["data"]["lease"]["id"]
        .as_str()
        .ok_or("lease missing")?;
    let lease = rpc(
        &client,
        &base,
        &user,
        "lease.status",
        None,
        json!({"lease_id":lease_id}),
        200,
    )
    .await?;
    assert_eq!(lease["data"]["lease"]["holder_id"], actor);
    let audit = rpc(
        &client,
        &base,
        &admin,
        "audit.list",
        None,
        json!({"limit":100}),
        200,
    )
    .await?;
    let rows = audit["data"]["entries"].as_array().ok_or("audit missing")?;
    let row = rows
        .iter()
        .find(|r| r["operation"] == "lease.acquire")
        .ok_or("acquire audit missing")?;
    assert_eq!(row.as_object().ok_or("audit row")?.len(), 17);
    assert_eq!(row["requester_id"], actor);
    assert_eq!(row["holder_id"], actor);
    // A valid stub token is still rejected when the provider is SealLink.
    let stub_identity = haligward_lease_wire::Identity {
        iss: haligward_lease_wire::DEFAULT_STUB_ISSUER.into(),
        sub: "legacy-admin".into(),
        kind: haligward_lease_wire::PrincipalKind::Agent,
        role_profile: String::new(),
        execution: String::new(),
        supervisor: String::new(),
        host: String::new(),
        iat: NOW,
        exp: NOW + 3600,
        jti: String::new(),
    };
    let secret = [42_u8; 32];
    let stub = haligward_lease_authstub::sign_hs256(&stub_identity, &secret, Default::default())?;
    rpc(
        &client,
        &base,
        &stub,
        "resource.add",
        None,
        json!({"tag":"build.sdk","resource_id":"stub-runner","mode":"manual"}),
        401,
    )
    .await?;

    let preset = json!({"slug":"observer","scope":"project","capabilities":["leases.read"]});
    for (method, path, body) in [
        (Method::POST, "/v1/roles", preset.clone()),
        (Method::DELETE, "/v1/roles/observer", Value::Null),
    ] {
        let denied = request(&client, &base, method, path, &admin, body, 403).await?;
        assert_eq!(denied["code"], "SUPERADMIN_REQUIRED");
    }
    request(
        &client,
        &base,
        Method::POST,
        "/v1/roles",
        &root,
        preset.clone(),
        200,
    )
    .await?;
    request(
        &client,
        &base,
        Method::GET,
        "/v1/roles/observer",
        &admin,
        Value::Null,
        200,
    )
    .await?;
    let builtins = request(
        &client,
        &base,
        Method::GET,
        "/v1/roles",
        &admin,
        Value::Null,
        200,
    )
    .await?;
    assert_eq!(builtins["roles"].as_array().ok_or("roles")?.len(), 8);
    request(
        &client,
        &base,
        Method::DELETE,
        "/v1/roles/consumer",
        &root,
        Value::Null,
        409,
    )
    .await?;
    request(
        &client,
        &base,
        Method::POST,
        "/v1/roles",
        &root,
        json!({"slug":"consumer","scope":"project","capabilities":["leases.read"]}),
        409,
    )
    .await?;
    request(
        &client,
        &base,
        Method::POST,
        "/v1/roles",
        &root,
        json!({"slug":"temporary_observer","scope":"project","capabilities":["leases.read"]}),
        200,
    )
    .await?;
    request(
        &client,
        &base,
        Method::DELETE,
        "/v1/roles/temporary_observer",
        &root,
        Value::Null,
        200,
    )
    .await?;
    let missing = request(
        &client,
        &base,
        Method::GET,
        "/v1/roles/temporary_observer",
        &admin,
        Value::Null,
        404,
    )
    .await?;
    assert_eq!(missing["code"], "NOT_FOUND");
    let invalid = request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/approve",
        &admin,
        json!({"name":"id/visitor","role":"user","project_id":"tag:build.sdk"}),
        400,
    )
    .await?;
    assert_eq!(invalid["code"], "INVALID_REQUEST");
    // Caller snapshots convey identity, never authority: re-read current records.
    let mut forged = runtime
        .authenticate_session(&admin)
        .map_err(|_| "admin caller")?;
    forged.global_role = haligward_lease_server::SsoGlobalRole::Superadmin;
    forged.capabilities = vec!["*".into()];
    let refusal = runtime
        .save_role(&forged, preset.clone())
        .err()
        .ok_or("forged role accepted")?;
    assert_eq!(refusal.status, 403);
    assert_eq!(refusal.code, "SUPERADMIN_REQUIRED");
    let denied = request(&client, &base, Method::POST, "/v1/sso/approve", &user,
        json!({"name":"id/visitor","project_id":"tag:build.sdk","role":"admin","level":"pool_admin"}), 403).await?;
    assert_eq!(denied["code"], "PRIVILEGE_ESCALATION_DENIED");
    let denied = request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/revoke",
        &admin,
        json!({"name":"id/root"}),
        403,
    )
    .await?;
    assert_eq!(denied["code"], "SUPERADMIN_REQUIRED");
    for path in [
        "/v1/sso/status",
        "/v1/sso/identities",
        "/v1/sso/guests",
        "/v1/sso/invites",
    ] {
        request(&client, &base, Method::GET, path, &admin, Value::Null, 200).await?;
    }
    let draft = request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/invites",
        &admin,
        json!({"scope":"tag:build.sdk","role_preset":"consumer","ttl":"1h"}),
        200,
    )
    .await?;
    assert!(draft["cli_command"].as_str().is_some_and(|s| !s.is_empty()));
    for (project, count) in [("tag%3Abuild.sdk", 1), ("tag%3Aother", 0)] {
        let path = format!("/v1/sso/invites?project_id={project}");
        let result = request(&client, &base, Method::GET, &path, &admin, Value::Null, 200).await?;
        let invites = result["invites"].as_array().ok_or("invites missing")?;
        assert_eq!(invites.len(), count);
        if let Some(invite) = invites.first() {
            assert_eq!(invite["jti"], draft["jti"]);
        }
    }
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/invites/revoke",
        &admin,
        json!({"jti":draft["jti"]}),
        200,
    )
    .await?;
    let jti = random_hex::<32>()?;
    let invitation = invite(&root_key, &jti, "id/visitor")?;
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/invites",
        &root,
        json!({"invite_token":invitation}),
        200,
    )
    .await?;
    let redeem = json!({"invite_token":invitation});
    let redeemed = request(
        &client,
        &base,
        Method::POST,
        "/auth/invites/redeem",
        &guest,
        redeem.clone(),
        200,
    )
    .await?;
    assert_eq!(redeemed["record"]["role"], "user");
    let replay = request(
        &client,
        &base,
        Method::POST,
        "/auth/invites/redeem",
        &guest,
        redeem,
        403,
    )
    .await?;
    assert_eq!(replay["code"], "INVITE_REPLAY");
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/revoke",
        &admin,
        json!({"name":"id/worker","scope":"tag:build.sdk"}),
        200,
    )
    .await?;
    rpc(
        &client,
        &base,
        &user,
        "lease.acquire",
        Some("no-scope"),
        json!({"tag":"build.sdk","duration_ns":1_000_000_000,"wait_mode":"no_wait"}),
        403,
    )
    .await?;
    let blocked_jti = random_hex::<32>()?;
    let blocked = invite(&root_key, &blocked_jti, "id/visitor")?;
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/invites",
        &root,
        json!({"invite_token":blocked}),
        200,
    )
    .await?;
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/invites/revoke",
        &admin,
        json!({"jti":blocked_jti}),
        200,
    )
    .await?;
    let refused = request(
        &client,
        &base,
        Method::POST,
        "/auth/invites/redeem",
        &guest,
        json!({"invite_token":blocked}),
        403,
    )
    .await?;
    assert_eq!(refused["code"], "INVITE_REVOKED");
    request(
        &client,
        &base,
        Method::POST,
        "/v1/sso/revoke",
        &admin,
        json!({"name":"id/visitor"}),
        200,
    )
    .await?;
    request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &guest,
        Value::Null,
        403,
    )
    .await?;
    request(
        &client,
        &base,
        Method::POST,
        "/auth/logout",
        &user,
        json!({}),
        200,
    )
    .await?;
    request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &user,
        Value::Null,
        401,
    )
    .await?;
    f.clock.0.store(NOW + 1500, Ordering::SeqCst);
    request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &root,
        Value::Null,
        401,
    )
    .await?;
    request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &admin,
        Value::Null,
        200,
    )
    .await?;
    server.close().await?;
    drop(server);
    drop(runtime);
    let state_file = f.dir.path().join(STATE_FILE);
    let metadata = std::fs::symlink_metadata(&state_file)?;
    assert!(metadata.file_type().is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let persisted = std::fs::read_to_string(&state_file)?;
    for secret_token in [&root, &admin, &user, &guest, &invitation, &blocked] {
        assert!(!persisted.contains(secret_token));
    }
    let reopened = f.runtime()?;
    assert!(reopened.authenticate_session(&admin).is_ok());
    assert!(reopened.authenticate_session(&user).is_err());
    let admin_caller = reopened
        .authenticate_session(&admin)
        .map_err(|_| "admin not persisted")?;
    assert!(reopened.get_role(&admin_caller, "observer").is_ok());
    let mut config = f.config.clone();
    config.seallink_runtime = Some(reopened.clone());
    let mut server = Server::start_daemon(config).await?;
    let base = format!("http://{}", server.http_addr().ok_or("HTTP disabled")?);
    request(
        &client,
        &base,
        Method::DELETE,
        "/v1/auth/session",
        &admin,
        Value::Null,
        200,
    )
    .await?;
    request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &admin,
        Value::Null,
        401,
    )
    .await?;
    server.close().await?;
    drop(server);
    drop(reopened);
    assert!(f.runtime()?.authenticate_session(&admin).is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_runtime_startup_and_invalid_configuration_fail_closed() -> TestResult {
    let f = Fixture::new()?;
    // Construct the centralized resolver without sending any registry request.
    let mut server = Server::start_daemon(f.config.clone()).await?;
    let base = format!("http://{}", server.http_addr().ok_or("HTTP disabled")?);
    let client = Client::new();
    let methods = request(
        &client,
        &base,
        Method::GET,
        "/v1/auth/methods",
        "",
        Value::Null,
        200,
    )
    .await?;
    assert_eq!(methods["seallink_enabled"], true);
    request(
        &client,
        &base,
        Method::POST,
        "/auth/challenge",
        "",
        json!({}),
        200,
    )
    .await?;
    server.close().await?;
    drop(server);
    for config in [
        ServerConfig {
            seallink_service_id: None,
            ..f.config.clone()
        },
        ServerConfig {
            superadmin_ttl: Duration::from_millis(999),
            ..f.config.clone()
        },
        ServerConfig {
            session_ttl: Duration::ZERO,
            ..f.config.clone()
        },
        ServerConfig {
            seallink_registry: Some("file:///registry".into()),
            ..f.config.clone()
        },
        ServerConfig {
            seallink_registry: Some("http://user:password@127.0.0.1/".into()),
            ..f.config.clone()
        },
        ServerConfig {
            seallink_bootstrap_superadmins: vec!["invalid name".into()],
            ..f.config.clone()
        },
    ] {
        assert!(matches!(
            Server::start_daemon(config.clone()).await,
            Err(StoreError::InvalidRequest)
        ));
        assert!(matches!(
            SealLinkSdkRuntime::new_with_resolver(&config, f.dir.path(), f.resolver.clone()),
            Err(StoreError::InvalidRequest)
        ));
    }
    let state = f.dir.path().join(STATE_FILE);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        Server::start_daemon(f.config.clone()).await,
        Err(StoreError::Startup(code)) if code == "unsafe_state_path"
    ));
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600))?;
    let saved = f.dir.path().join("saved.json");
    std::fs::rename(&state, &saved)?;
    std::os::unix::fs::symlink(&saved, &state)?;
    assert!(matches!(
        Server::start_daemon(f.config.clone()).await,
        Err(StoreError::Startup(code)) if code == "unsafe_state_path"
    ));
    std::fs::remove_file(&state)?;
    std::fs::write(&state, b"invalid json")?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        Server::start_daemon(f.config.clone()).await,
        Err(StoreError::Startup(code)) if code == "unsafe_state_path"
    ));
    // Restore valid state and prove post-bind startup failures left no leaked lock/socket.
    std::fs::rename(&saved, &state)?;
    let mut recovered = Server::start_daemon(f.config.clone()).await?;
    recovered.close().await?;
    // A configured alternate file is validated and used too.
    std::fs::remove_file(&state)?;
    let custom = f.dir.path().join("custom-sso.json");
    let config = ServerConfig {
        seallink_state_file: Some(custom.clone()),
        ..f.config.clone()
    };
    drop(SealLinkSdkRuntime::new_with_resolver(
        &config,
        f.dir.path(),
        f.resolver.clone(),
    )?);
    assert_eq!(
        std::fs::metadata(custom)?.permissions().mode() & 0o777,
        0o600
    );
    Ok(())
}

/// Claim: Go-written `<state-dir>/seallink-auth.json` + `<state-dir>/rbac-admin-state.json`
/// survive cutover (approved users, custom role presets, consumed invite JTIs); external scopes
/// translate strictly by level (never preset slug), normalize bare tags, retain highest level on
/// duplicates, report `seallink:<network>` issuer and resolved genesis, and read-only bearer auth
/// does not rewrite `seallink-auth.json`.
#[tokio::test]
async fn go_state_cutover_scope_parity_and_readonly_no_rewrite() -> TestResult {
    let f = Fixture::new()?;
    let root_key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    let user_key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    let root_id = f.register("id/root", &root_key)?;
    let user_id = f.register("id/cutover", &user_key)?;

    // Seed Go-format `seallink-auth.json` and `rbac-admin-state.json` directly on disk.
    let session_token = "slsso_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let token_hash = sha256_hex(session_token.as_bytes());
    let used_jti = random_hex::<32>()?;
    let root_policy_hash = sha256_hex(&wire(jcs_of(&root_id.owner_policy))?);
    let user_policy_hash = sha256_hex(&wire(jcs_of(&user_id.owner_policy))?);
    let go_auth_state = json!({
        "version": 1,
        "records": {
            root_id.sub.clone(): {
                "sub": root_id.sub.clone(),
                "name": "id/root",
                "registration": {"txid": root_id.registration.txid, "vout": root_id.registration.vout},
                "owner_policy_hash": root_policy_hash,
                "role": "superadmin",
                "disabled": false,
                "scopes": []
            },
            user_id.sub.clone(): {
                "sub": user_id.sub.clone(),
                "name": "id/cutover",
                "registration": {"txid": user_id.registration.txid, "vout": user_id.registration.vout},
                "owner_policy_hash": user_policy_hash,
                "role": "user",
                "disabled": false,
                "scopes": [
                    {"project_id": "gpu-a", "level": "read", "preset": "observer"},
                    {"project_id": "tag:gpu-a", "level": "write", "preset": "consumer"},
                    {"project_id": "tag:gpu-b", "level": "read", "preset": "write"}
                ]
            }
        },
        "pending_challenges": {},
        "used_nonces": {},
        "sessions": {
            token_hash.clone(): {
                "session_id": "sess-go-cutover",
                "sub": user_id.sub.clone(),
                "name": "id/cutover",
                "token_hash": token_hash,
                "auth_alg": user_key.alg().as_str(),
                "auth_pubkey": user_key.public_key_hex(),
                "issued_at": NOW - 60,
                "expires_at": NOW + 3600,
                "revoked": false
            }
        },
        "used_invites": {
            used_jti.clone(): {
                "jti": used_jti.clone(),
                "redeemed_by_sub": user_id.sub.clone(),
                "redeemed_by_name": "id/cutover",
                "redeemed_at": NOW - 30,
                "expires_at": NOW + 3600
            }
        },
        "revoked_invites": {},
        "seal_closures": {}
    });
    let go_kv_state = json!({
        "role_presets_v1": {
            "observer": {
                "slug": "observer",
                "scope": "project",
                "description": "Custom Go observer preset",
                "capabilities": ["leases.read"],
                "builtin": false
            },
            "write": {
                "slug": "write",
                "scope": "project",
                "description": "Adversarial slug named write at read level",
                "capabilities": ["leases.read"],
                "builtin": false
            }
        }
    });
    let auth_path = f.dir.path().join("seallink-auth.json");
    let kv_path = f.dir.path().join("rbac-admin-state.json");
    std::fs::write(&auth_path, serde_json::to_vec(&go_auth_state)?)?;
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600))?;
    std::fs::write(&kv_path, serde_json::to_vec(&go_kv_state)?)?;
    std::fs::set_permissions(&kv_path, std::fs::Permissions::from_mode(0o600))?;

    let runtime = f.runtime()?;
    let caller = runtime
        .authenticate_session(session_token)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(caller.identity.iss, "seallink:regtest");
    assert_eq!(
        caller.scopes.get("tag:gpu-a").map(String::as_str),
        Some("write")
    );
    assert_eq!(
        caller.scopes.get("tag:gpu-b").map(String::as_str),
        Some("read")
    );

    let mut cfg = f.config.clone();
    cfg.seallink_runtime = Some(runtime);
    let mut server = Server::start_daemon(cfg).await?;
    let base = format!("http://{}", server.http_addr().ok_or("no http addr")?);
    let client = Client::new();

    // /v1/auth/methods returns resolved genesis.
    let methods: Value = client
        .get(format!("{base}/v1/auth/methods"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(methods["genesis"], GENESIS);

    let me = request(
        &client,
        &base,
        Method::GET,
        "/v1/auth/me",
        session_token,
        Value::Null,
        200,
    )
    .await?;
    assert_eq!(me["expires_at"], NOW + 3600);
    assert_eq!(me["session_expires_at"], NOW + 3600);
    assert_eq!(
        me["scopes"],
        go_auth_state["records"][&user_id.sub]["scopes"]
    );

    // Seed gpu-a and gpu-b resources as bootstrap superadmin via Unix/admin login.
    let (root_tok, _) = login(&client, &base, "id/root", &root_key, None, 1).await?;
    let roles_resp: Value = client
        .get(format!("{base}/v1/roles"))
        .bearer_auth(&root_tok)
        .send()
        .await?
        .json()
        .await?;
    let slugs: Vec<&str> = roles_resp["roles"]
        .as_array()
        .ok_or("roles array")?
        .iter()
        .filter_map(|r| r["slug"].as_str())
        .collect();
    assert!(slugs.contains(&"observer"));
    assert!(slugs.contains(&"write"));

    for (tag, id) in [("gpu-a", "ga-1"), ("gpu-b", "gb-1")] {
        rpc(
            &client,
            &base,
            &root_tok,
            "resource.add",
            None,
            json!({"tag": tag, "resource_id": id, "mode": "manual"}),
            200,
        )
        .await?;
    }

    // Replaying the Go-consumed single-use invite fails closed with 403 INVITE_REPLAY.
    let replayed_invite = invite(&root_key, &used_jti, "id/cutover")?;
    let replay_body = request(
        &client,
        &base,
        Method::POST,
        "/v1/auth/invites/redeem",
        session_token,
        json!({"invite_token": replayed_invite}),
        403,
    )
    .await?;
    assert_eq!(replay_body["code"], "INVITE_REPLAY");

    // Record auth state inode before read-only RPCs; verify read-only auth does not rewrite disk.
    let ino_before = std::fs::metadata(&auth_path)?.ino();
    rpc(
        &client,
        &base,
        session_token,
        "queue.status",
        None,
        json!({"tag": "gpu-b"}),
        200,
    )
    .await?;
    // Slug named "write" at level "read" MUST NOT escalate to Consumer on gpu-b.
    rpc(
        &client,
        &base,
        session_token,
        "lease.acquire",
        Some("req-b"),
        json!({"tag": "gpu-b", "duration_ns": 30_000_000_000_i64, "wait_mode": "no_wait"}),
        403,
    )
    .await?;
    // Bare tag "gpu-a" normalized to "tag:gpu-a" with highest level ("write") allows acquire.
    rpc(
        &client,
        &base,
        session_token,
        "lease.acquire",
        Some("req-a"),
        json!({"tag": "gpu-a", "duration_ns": 30_000_000_000_i64, "wait_mode": "no_wait"}),
        200,
    )
    .await?;
    assert_eq!(
        std::fs::metadata(&auth_path)?.ino(),
        ino_before,
        "read-only bearer auth must not rewrite seallink-auth.json"
    );

    server.close().await?;
    Ok(())
}

#[tokio::test]
async fn failed_persistence_returns_unavailable_and_keeps_runtime_closed() -> TestResult {
    check_failed_persistence(STATE_FILE).await
}

#[tokio::test]
async fn failed_role_commit_keeps_runtime_closed_even_when_auth_snapshot_succeeds() -> TestResult {
    check_failed_persistence("rbac-admin-state.json").await
}

async fn check_failed_persistence(state_file: &str) -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let f = Fixture::new()?;
    let key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    f.register("id/root", &key)?;
    let runtime = f.runtime()?;
    let mut server = Server::start_daemon(ServerConfig {
        seallink_runtime: Some(runtime.clone()),
        ..f.config.clone()
    })
    .await?;
    let base = format!("http://{}", server.http_addr().ok_or("HTTP disabled")?);
    let client = Client::new();
    let (token, _) = login(&client, &base, "id/root", &key, None, 1).await?;
    let path = f.dir.path().join(state_file);
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    std::fs::create_dir(&path)?;
    let result = if state_file == STATE_FILE {
        runtime.create_challenge(json!({}))
    } else {
        let caller = runtime
            .authenticate_session(&token)
            .map_err(|_| "session failed")?;
        runtime.save_role(
            &caller,
            json!({"slug":"observer","scope":"project","capabilities":["leases.read"]}),
        )
    };
    let error = result.err().ok_or("unsafe state accepted")?;
    assert_eq!(error.status, 503);
    assert_eq!(error.code, "STORAGE_ERROR");
    assert_eq!(error.error, "SealLink SSO unavailable");
    std::fs::remove_dir(&path)?;
    let response = rpc(
        &client,
        &base,
        &token,
        "service.status",
        None,
        json!({}),
        503,
    )
    .await?;
    assert_eq!(response["code"], "storage_unavailable");
    let response = request(
        &client,
        &base,
        Method::GET,
        "/v1/status",
        &token,
        Value::Null,
        503,
    )
    .await?;
    assert_eq!(response["code"], "storage_unavailable");

    let mut socket = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let frame = json!({
        "version":1, "type":"request", "op":"service.status", "data":{}, "auth_token":token
    });
    socket
        .get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_line(&mut line)).await??;
    assert_eq!(
        serde_json::from_str::<Value>(&line)?["code"],
        "storage_unavailable"
    );
    server.close().await?;

    let read_error = runtime
        .authenticate_session("invalid")
        .err()
        .ok_or("failed runtime accepted a read")?;
    assert_eq!(read_error.status, 503);
    let error = runtime
        .create_challenge(json!({}))
        .err()
        .ok_or("failed runtime reopened")?;
    assert_eq!(error.status, 503);
    Ok(())
}

#[test]
fn sdk_state_rejects_linked_files_and_symlinked_parents() -> TestResult {
    let f = Fixture::new()?;
    let dir = f.dir.path();
    drop(f.runtime()?);
    let alias = dir.join("alias");
    std::os::unix::fs::symlink(dir, &alias)?;
    let cfg = ServerConfig {
        seallink_state_file: Some(alias.join(STATE_FILE)),
        ..f.config.clone()
    };
    assert!(SealLinkSdkRuntime::new_with_resolver(&cfg, dir, f.resolver.clone()).is_err());
    let kv_path = dir.join("rbac-admin-state.json");
    std::fs::write(&kv_path, b"{}")?;
    std::fs::set_permissions(&kv_path, std::fs::Permissions::from_mode(0o600))?;
    for path in [dir.join(STATE_FILE), kv_path] {
        let linked = dir.join("extra-link");
        std::fs::hard_link(&path, &linked)?;
        assert!(f.runtime().is_err());
        std::fs::remove_file(linked)?;
    }
    let runtime = f.runtime()?;
    let auth = dir.join(STATE_FILE);
    let original = std::fs::read(&auth)?;
    std::fs::hard_link(&auth, dir.join("extra-link"))?;
    assert_eq!(
        runtime
            .create_challenge(json!({}))
            .err()
            .ok_or("linked state replaced")?
            .status,
        503
    );
    assert_eq!(std::fs::read(auth)?, original);
    Ok(())
}

#[tokio::test]
async fn clock_failure_surfaces_clock_unavailable_across_rpc_rest_and_unix() -> TestResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let f = Fixture::new()?;
    let key = wire(SigningKey::generate(SigAlg::Ed25519))?;
    f.register("id/root", &key)?;
    let runtime = f.runtime()?;
    let mut server = Server::start_daemon(ServerConfig {
        seallink_runtime: Some(runtime.clone()),
        ..f.config.clone()
    })
    .await?;
    let base = format!("http://{}", server.http_addr().ok_or("HTTP disabled")?);
    let client = Client::new();
    let (token, _) = login(&client, &base, "id/root", &key, None, 1).await?;

    f.clock.set_fail(true);

    let auth_me = request(
        &client,
        &base,
        Method::GET,
        "/auth/me",
        &token,
        Value::Null,
        503,
    )
    .await?;
    assert_eq!(auth_me["code"], "CLOCK_UNAVAILABLE");

    let rpc_resp = rpc(
        &client,
        &base,
        &token,
        "service.status",
        None,
        json!({}),
        503,
    )
    .await?;
    assert_eq!(rpc_resp["code"], "clock_unavailable");

    let rest_resp = request(
        &client,
        &base,
        Method::GET,
        "/v1/status",
        &token,
        Value::Null,
        503,
    )
    .await?;
    assert_eq!(rest_resp["code"], "clock_unavailable");

    let mut socket = BufReader::new(UnixStream::connect(server.socket_path()).await?);
    let frame = json!({
        "version": 1,
        "type": "request",
        "op": "service.status",
        "data": {},
        "auth_token": token
    });
    socket
        .get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await?;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_line(&mut line)).await??;
    assert_eq!(
        serde_json::from_str::<Value>(&line)?["code"],
        "clock_unavailable"
    );

    f.clock.set_fail(false);
    server.close().await?;
    Ok(())
}
