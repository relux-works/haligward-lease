//! SPEC-002 / CONF-002 vectors ported from internal/authstub/conformance_spec002_test.go.
//! Rust's enums make malformed roles/kinds/actions unrepresentable; those wire
//! refusals are tested through serde instead. Cancellation uses an AtomicBool
//! adapter because the shared Rust IdentityVerifier has no context parameter.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use haligward_lease_authstub::*;
use haligward_lease_core::{CoreError, EffectiveRole, LeaseAction as Action};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    error::Error,
    sync::{Arc, atomic::AtomicBool},
};

#[cfg(not(miri))]
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

type TestResult = Result<(), Box<dyn Error>>;
const NOW: i64 = 1_800_000_000;
const SECRET: &[u8] = b"authstub-test-hmac-secret-0123456789";
const HS_HEADER: &str = r#"{"alg":"HS256","typ":"lease-auth-stub+jwt"}"#;

#[cfg(not(miri))]
fn tempdir() -> Result<tempfile::TempDir, Box<dyn Error>> {
    Ok(tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?)
}

fn base_identity() -> Identity {
    Identity {
        iss: DEFAULT_STUB_ISSUER.into(),
        sub: "agent:build-runner-agent".into(),
        kind: PrincipalKind::Agent,
        role_profile: "ap-role-tech-lead".into(),
        execution: "exec-01".into(),
        supervisor: "sysadmin-lead".into(),
        host: "build-host".into(),
        iat: NOW - 60,
        exp: NOW + 600,
        jti: "jti-0001".into(),
    }
}
fn minimal_identity() -> Identity {
    Identity {
        iss: String::new(),
        sub: "alice".into(),
        kind: PrincipalKind::Human,
        role_profile: String::new(),
        execution: String::new(),
        supervisor: String::new(),
        host: String::new(),
        iat: NOW,
        exp: NOW + 60,
        jti: String::new(),
    }
}
fn verifier(
    secret: Option<&[u8]>,
    keys: &BTreeMap<String, VerifyingKey>,
    default: Option<&VerifyingKey>,
    issuers: &[String],
) -> Result<MultiKeyJwsVerifier, AuthStubError> {
    MultiKeyJwsVerifier::new(secret, keys, default, issuers, Some(Arc::new(|| NOW)))
}
fn hs_verifier() -> Result<MultiKeyJwsVerifier, AuthStubError> {
    verifier(Some(SECRET), &BTreeMap::new(), None, &[])
}
fn raw_hs(header: &str, payload: &str, secret: &[u8]) -> Result<String, Box<dyn Error>> {
    let input = format!("{}.{}", B64.encode(header), B64.encode(payload));
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)?;
    mac.update(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        B64.encode(mac.finalize().into_bytes())
    ))
}
fn raw_ed(header: &str, payload: &str, key: &SigningKey) -> String {
    let input = format!("{}.{}", B64.encode(header), B64.encode(payload));
    format!(
        "{input}.{}",
        B64.encode(key.sign(input.as_bytes()).to_bytes())
    )
}
fn sign_hs(id: &Identity) -> Result<String, AuthStubError> {
    sign_hs256(id, SECRET, SignOptions::default())
}
fn sign_ed(id: &Identity, key: &SigningKey, kid: Option<&str>) -> Result<String, AuthStubError> {
    sign_ed25519(id, key, SignOptions { kid })
}
fn rejected(v: &MultiKeyJwsVerifier, token: &str) {
    assert_eq!(v.verify_token(token), Err(AuthStubError::Unauthenticated));
    assert!(matches!(v.verify(token), Err(CoreError::Unauthenticated)));
}

#[test]
fn jws_header_type_is_stub_specific() -> TestResult {
    let v = hs_verifier()?;
    let good = sign_hs(&base_identity())?;
    assert_eq!(v.verify_token(&good)?.into_identity(), base_identity());
    let legacy = raw_hs(
        r#"{"alg":"HS256","typ":"pantheon+jwt"}"#,
        &serde_json::to_string(&base_identity())?,
        SECRET,
    )?;
    rejected(&v, &legacy);
    Ok(())
}

#[test]
fn c2_01_sign_verify_round_trip() -> TestResult {
    let (key, public) = generate_ed25519_keypair()?;
    let (default_key, default_public) = generate_ed25519_keypair()?;
    let v = verifier(
        Some(SECRET),
        &BTreeMap::from([("k1".into(), public)]),
        Some(&default_public),
        &[],
    )?;
    let want = base_identity();
    let tokens = [
        sign_ed(&want, &key, Some("k1"))?,
        sign_ed(&want, &default_key, None)?,
        sign_hs(&want)?,
        sign_hs256(
            &want,
            SECRET,
            SignOptions {
                kid: Some("hmac-1"),
            },
        )?,
    ];
    for token in tokens {
        assert_eq!(v.verify_token(&token)?.into_identity(), want);
    }
    let minimal = minimal_identity();
    let mut expected = minimal.clone();
    expected.iss = DEFAULT_STUB_ISSUER.into();
    assert_eq!(
        v.verify_token(&sign_hs(&minimal)?)?.into_identity(),
        expected
    );
    // Deterministic compact bytes and field order match the Go reference.
    let header = B64.encode(HS_HEADER);
    let payload = r#"{"iss":"haligward-lease-auth-stub","sub":"agent:build-runner-agent","kind":"agent","role_profile":"ap-role-tech-lead","execution":"exec-01","supervisor":"sysadmin-lead","host":"build-host","iat":1799999940,"exp":1800000600,"jti":"jti-0001"}"#;
    let token = sign_hs(&want)?;
    assert!(token.starts_with(&format!("{header}.{}.", B64.encode(payload))));
    assert_eq!(token, raw_hs(HS_HEADER, payload, SECRET)?);
    Ok(())
}

#[test]
fn c2_01_eddsa_kidless_requires_default_key() -> TestResult {
    let (key, public) = generate_ed25519_keypair()?;
    let v = verifier(None, &BTreeMap::from([("k1".into(), public)]), None, &[])?;
    rejected(&v, &sign_ed(&base_identity(), &key, None)?);
    assert_eq!(
        v.verify_token(&sign_ed(&base_identity(), &key, Some("k1"))?)?
            .into_identity(),
        base_identity()
    );
    Ok(())
}

#[test]
fn c2_01_verifier_rejections() -> TestResult {
    let (key, public) = generate_ed25519_keypair()?;
    let (other, _) = generate_ed25519_keypair()?;
    let v = verifier(
        Some(SECRET),
        &BTreeMap::from([("k1".into(), public)]),
        None,
        &[],
    )?;
    let good = sign_hs(&base_identity())?;
    assert_eq!(v.verify_token(&good)?.into_identity(), base_identity());
    let parts: Vec<_> = good.split('.').collect();
    let payload = serde_json::to_string(&base_identity())?;
    let mut bad = vec![
        String::new(),
        format!("{}.{}", parts[0], parts[1]),
        format!("{good}.x"),
        "A".repeat(MAX_TOKEN_BYTES + 1),
        format!("{}.\n{}.{}", parts[0], parts[1], parts[2]),
        format!("{good}\r\n"),
        format!("{} .{}.{}", parts[0], parts[1], parts[2]),
        format!("{good}="),
        format!("{}.{}.+/", parts[0], parts[1]),
        format!("{}.{}.", parts[0], parts[1]),
    ];
    // Flip unused trailing bits without changing the decoded HMAC under a
    // permissive decoder. Strict canonical base64url must reject it.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut noncanonical = good.as_bytes().to_vec();
    let last = noncanonical.last_mut().ok_or("missing signature")?;
    let index = alphabet
        .iter()
        .position(|b| b == last)
        .ok_or("invalid base64")?;
    *last = alphabet[index ^ 1];
    bad.push(String::from_utf8(noncanonical)?);
    for header in [
        r#"{"alg":"none","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"RS256","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"hs256","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"alg":"HS256"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","crit":"x"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","crit":["x"],"x":true}"#,
        r#"{"alg":"none","alg":"HS256","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"HS256","\u0061lg":"HS256","typ":"lease-auth-stub+jwt"}"#,
        r#"{"ALG":"HS256","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","kid":"../k"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","kid":"-bad"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","kid":null}"#,
        r#"{"alg":null,"typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt"}{}"#,
        r#"[]"#,
    ] {
        bad.push(raw_hs(header, &payload, SECRET)?);
    }
    bad.push(format!(
        "{}.{}.{}",
        B64.encode(r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","kid":"x"}"#),
        parts[1],
        parts[2]
    ));
    bad.push(format!(
        "{}.{}.{}",
        parts[0],
        B64.encode(payload.replace("build-runner-agent", "sysadmin-lead")),
        parts[2]
    ));
    let mut sig = B64.decode(parts[2])?;
    sig[0] ^= 1;
    bad.push(format!("{}.{}.{}", parts[0], parts[1], B64.encode(sig)));
    bad.push(format!("{}.{}.{}", parts[0], parts[1], &parts[2][..20]));
    bad.push(raw_hs(
        HS_HEADER,
        &payload,
        b"another-secret-0123456789abcdef",
    )?);
    bad.push(raw_hs(HS_HEADER, &payload, public.as_bytes())?);
    bad.push(raw_ed(
        r#"{"alg":"EdDSA","typ":"lease-auth-stub+jwt","kid":"k2"}"#,
        &payload,
        &key,
    ));
    bad.push(raw_ed(
        r#"{"alg":"EdDSA","typ":"lease-auth-stub+jwt","kid":"k1"}"#,
        &payload,
        &other,
    ));
    for p in [
        format!("{payload}x"),
        format!("{payload}{{}}"),
        payload.replacen('{', r#"{"sub":"sysadmin-lead","#, 1),
        payload.replace("\"sub\"", "\"Sub\""),
        payload.replacen('{', r#"{"aud":"x","#, 1),
        "[]".into(),
        "null".into(),
        payload.replace("1800000600", "1800000600.0"),
        payload.replace("1800000600", "\"1800000600\""),
    ] {
        bad.push(raw_hs(HS_HEADER, &p, SECRET)?);
    }
    let fields = [
        ("exp", json!(NOW - 31)),
        ("iat", json!(NOW + 31)),
        ("exp", json!(-1)),
        ("iat", json!(0)),
        ("exp", json!(NOW - 60)),
        ("iss", json!("evil-authstub")),
        ("sub", json!("Sysadmin-Lead")),
        ("sub", json!("sysadmin lead")),
        ("sub", json!("subject/../root")),
        ("sub", json!("../etc/passwd")),
        ("sub", json!("a;rm")),
        ("sub", json!("")),
        ("sub", json!("a".repeat(129))),
        ("sub", Value::Null),
        ("kind", json!("robot")),
        ("kind", json!("Agent")),
        ("execution", json!("Exec 1")),
        ("supervisor", json!("Boss!")),
        ("role_profile", json!("ap role")),
        ("host", json!("host/evil")),
        ("jti", json!("jti with space")),
        ("iat", json!(i64::MIN)),
        ("iat", json!(i64::MAX)),
        ("exp", json!(i64::MIN)),
        ("exp", json!(18446744073709551615u64)),
        ("role_profile", Value::Null),
        ("host", json!({})),
    ];
    for (field, value) in fields {
        let mut claims = serde_json::to_value(base_identity())?;
        claims[field] = value;
        bad.push(raw_hs(HS_HEADER, &serde_json::to_string(&claims)?, SECRET)?);
    }
    for token in bad {
        rejected(&v, &token);
    }
    Ok(())
}

#[test]
fn c2_01_clock_skew_boundary() -> TestResult {
    let v = hs_verifier()?;
    for delta in [30, 31] {
        let mut id = base_identity();
        id.iat = NOW - 300;
        id.exp = NOW - delta;
        let token = sign_hs(&id)?;
        assert_eq!(v.verify(&token).is_ok(), delta == 30);
        id.iat = NOW + delta;
        id.exp = NOW + 300;
        assert_eq!(v.verify_token(&sign_hs(&id)?).is_ok(), delta == 30);
    }
    let mut id = base_identity();
    id.iat = 1;
    id.exp = i64::MAX;
    for now in [i64::MIN, i64::MAX] {
        let v = MultiKeyJwsVerifier::new(
            Some(SECRET),
            &BTreeMap::new(),
            None,
            &[],
            Some(Arc::new(move || now)),
        )?;
        assert_eq!(v.verify_token(&sign_hs(&id)?).is_ok(), now == i64::MAX);
    }
    Ok(())
}

#[test]
fn c2_01_algorithm_requires_configured_key() -> TestResult {
    let (key, public) = generate_ed25519_keypair()?;
    let ed_only = verifier(None, &BTreeMap::new(), Some(&public), &[])?;
    let hs_only = hs_verifier()?;
    let hs = sign_hs(&base_identity())?;
    let ed = sign_ed(&base_identity(), &key, None)?;
    rejected(&ed_only, &hs);
    rejected(&hs_only, &ed);
    assert!(ed_only.verify_token(&ed).is_ok());
    assert!(hs_only.verify_token(&hs).is_ok());
    Ok(())
}

#[test]
fn c2_01_issuer_allowlist() -> TestResult {
    let v = verifier(
        Some(SECRET),
        &BTreeMap::new(),
        None,
        &["authstub-sso".into()],
    )?;
    let mut id = base_identity();
    id.iss = "authstub-sso".into();
    assert_eq!(v.verify_token(&sign_hs(&id)?)?.into_identity(), id);
    rejected(&v, &sign_hs(&base_identity())?);
    Ok(())
}

#[test]
fn c2_01_cancelled_context() -> TestResult {
    let v = hs_verifier()?;
    let token = sign_hs(&base_identity())?;
    assert_eq!(
        v.verify_with_cancellation(&token, &AtomicBool::new(true)),
        Err(AuthStubError::Unauthenticated)
    );
    assert_eq!(
        v.verify_with_cancellation(&token, &AtomicBool::new(false))?
            .into_identity(),
        base_identity()
    );
    Ok(())
}

#[test]
fn c2_01_signer_validation() -> TestResult {
    let (key, _) = generate_ed25519_keypair()?;
    assert_eq!(
        sign_hs256(&base_identity(), b"short-secret-15", SignOptions::default()),
        Err(AuthStubError::InvalidKey)
    );
    sign_hs256(&base_identity(), &SECRET[..16], SignOptions::default())?;
    for kid in ["", "bad kid", "-bad", "k/1"] {
        assert_eq!(
            sign_ed(&base_identity(), &key, Some(kid)),
            Err(AuthStubError::InvalidKey)
        );
        assert_eq!(
            sign_hs256(&base_identity(), SECRET, SignOptions { kid: Some(kid) }),
            Err(AuthStubError::InvalidKey)
        );
    }
    // Uppercase key IDs match Go `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
    sign_ed(&base_identity(), &key, Some("K1"))?;
    sign_hs256(
        &base_identity(),
        SECRET,
        SignOptions {
            kid: Some("Upper_1"),
        },
    )?;
    let mut bad = base_identity();
    bad.sub = "Bad Subject".into();
    assert_eq!(
        sign_ed(&bad, &key, None),
        Err(AuthStubError::Unauthenticated)
    );
    bad = base_identity();
    bad.exp = bad.iat;
    assert_eq!(sign_hs(&bad), Err(AuthStubError::Unauthenticated));
    let mut id = base_identity();
    id.iss.clear();
    assert_eq!(
        hs_verifier()?.verify_token(&sign_hs(&id)?)?.iss,
        DEFAULT_STUB_ISSUER
    );
    // The dalek SigningKey type makes wrong-size private keys unrepresentable.
    assert!(SigningKey::try_from(&[0u8; 31][..]).is_err());
    Ok(())
}

#[test]
fn c2_default_and_explicit_issuer_allowlists() -> TestResult {
    let default = hs_verifier()?;
    let mut id = base_identity();
    id.iss = "custom-sso".into();
    let token = sign_hs(&id)?;
    rejected(&default, &token);
    let v = verifier(
        Some(SECRET),
        &BTreeMap::new(),
        None,
        &["custom-sso".into(), "second-sso".into()],
    )?;
    assert_eq!(v.verify_token(&token)?.into_identity(), id);
    id.iss = "second-sso".into();
    assert_eq!(v.verify_token(&sign_hs(&id)?)?.into_identity(), id);
    Ok(())
}

#[test]
fn c2_01_field_validators() -> TestResult {
    for s in [
        "sysadmin-lead",
        "haligward-lease-lead",
        "agent:build-runner-agent",
        "human:alice",
        "a",
        &"a".repeat(128),
    ] {
        assert!(validate_subject(s));
    }
    for s in [
        "",
        "Sysadmin",
        "a b",
        "a\tb",
        "a\0",
        "-lead",
        "a$(x)",
        "a/../b",
        "a/..",
        &"a".repeat(129),
        "ä",
    ] {
        assert!(!validate_subject(s));
    }
    for s in [
        "",
        "ap-role-sysadmin",
        "ap-role-tech-lead",
        "development_go_developer",
        &"a".repeat(64),
    ] {
        assert!(validate_role_profile(s) && validate_execution_id(s) && validate_host(s));
    }
    for s in ["AP-ROLE", "a:b", "a/b", " a", "_a", &"a".repeat(65)] {
        assert!(!validate_role_profile(s) && !validate_execution_id(s) && !validate_host(s));
    }
    for kind in [
        PrincipalKind::Agent,
        PrincipalKind::Human,
        PrincipalKind::Service,
    ] {
        assert_eq!(PrincipalKind::parse(kind.as_str()), Some(kind));
    }
    for kind in ["", "Agent", "robot", "agent "] {
        assert_eq!(PrincipalKind::parse(kind), None);
        assert!(serde_json::from_value::<PrincipalKind>(json!(kind)).is_err());
    }
    for s in [
        DEFAULT_STUB_ISSUER,
        "custom-sso",
        "https://sso.example/realm",
    ] {
        assert!(validate_issuer(s));
    }
    for s in ["", "a b", "a\n", "é", &"a".repeat(129)] {
        assert!(!validate_issuer(s));
    }
    assert!(validate_token_id("JTI:upper-1"));
    assert!(!validate_token_id("jti/invalid"));
    assert!(validate_supervisor("human:alice"));
    assert!(!validate_supervisor("a/../b"));
    Ok(())
}

#[test]
fn c2_02_key_rotation() -> TestResult {
    let (old, old_pub) = generate_ed25519_keypair()?;
    let (new, new_pub) = generate_ed25519_keypair()?;
    let old_token = sign_ed(&base_identity(), &old, Some("2026-10"))?;
    let new_token = sign_ed(&base_identity(), &new, Some("2026-11"))?;
    let both = verifier(
        None,
        &BTreeMap::from([("2026-10".into(), old_pub), ("2026-11".into(), new_pub)]),
        None,
        &[],
    )?;
    for token in [&old_token, &new_token] {
        assert_eq!(both.verify_token(token)?.into_identity(), base_identity());
    }
    let retired = verifier(
        None,
        &BTreeMap::from([("2026-11".into(), new_pub)]),
        None,
        &[],
    )?;
    rejected(&retired, &old_token);
    assert_eq!(
        retired.verify_token(&new_token)?.into_identity(),
        base_identity()
    );
    rejected(&retired, &sign_ed(&base_identity(), &old, Some("2026-11"))?);
    Ok(())
}

#[test]
fn c2_02_verifier_copies_keys() -> TestResult {
    let (key, public) = generate_ed25519_keypair()?;
    let mut keys = BTreeMap::from([("k".into(), public)]);
    let mut secret = SECRET.to_vec();
    let mut issuers = vec![DEFAULT_STUB_ISSUER.to_owned()];
    let mut default = public;
    let v = verifier(Some(&secret), &keys, Some(&default), &issuers)?;
    secret.fill(0);
    keys.clear();
    issuers.clear();
    default = SigningKey::from_bytes(&[42; 32]).verifying_key();
    assert_ne!(default, public);
    for token in [
        sign_hs(&base_identity())?,
        sign_ed(&base_identity(), &key, Some("k"))?,
        sign_ed(&base_identity(), &key, None)?,
    ] {
        assert_eq!(v.verify_token(&token)?.into_identity(), base_identity());
    }
    Ok(())
}

#[test]
fn c2_02_constructor_rejects() -> TestResult {
    let (_, public) = generate_ed25519_keypair()?;
    assert!(matches!(
        verifier(None, &BTreeMap::new(), None, &[]),
        Err(AuthStubError::InvalidKey)
    ));
    for secret in [b"".as_slice(), b"fifteen-bytes!!", b"short"] {
        for keys in [BTreeMap::new(), BTreeMap::from([("k".into(), public)])] {
            assert!(matches!(
                verifier(Some(secret), &keys, None, &[]),
                Err(AuthStubError::InvalidKey)
            ));
        }
    }
    for kid in ["", "k/1", "-bad", &"k".repeat(65)] {
        assert!(matches!(
            verifier(
                Some(SECRET),
                &BTreeMap::from([(kid.into(), public)]),
                None,
                &[]
            ),
            Err(AuthStubError::InvalidKey)
        ));
    }
    verifier(
        Some(SECRET),
        &BTreeMap::from([("UPPER-1".into(), public)]),
        None,
        &[],
    )?;
    for issuer in ["", "bad issuer", "é", &"a".repeat(129)] {
        assert!(matches!(
            verifier(Some(SECRET), &BTreeMap::new(), None, &[issuer.into()]),
            Err(AuthStubError::InvalidKey)
        ));
    }
    assert!(VerifyingKey::try_from(&public.as_bytes()[..31]).is_err());
    assert!(VerifyingKey::try_from(&[0u8; 33][..]).is_err());
    verifier(Some(b"sixteen-bytes!!!"), &BTreeMap::new(), None, &[])?;
    Ok(())
}

#[cfg(not(miri))]
#[test]
fn c2_02_pem_round_trip() -> TestResult {
    let dir = tempdir()?;
    let private_path = dir.path().join("private.pem");
    let public_path = dir.path().join("public.pem");
    let equal_path = dir.path().join("a=b.pem");
    let (private, public) = generate_ed25519_keypair()?;
    write_ed25519_keypair_pem(&private_path, &public_path, &private)?;
    assert_eq!(
        fs::metadata(&private_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&public_path)?.permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(
        load_ed25519_private_key_pem(&private_path)?.to_bytes(),
        private.to_bytes()
    );
    assert_eq!(load_ed25519_public_key_pem(&public_path)?, public);
    fs::copy(&public_path, &equal_path)?;
    let entries = [
        format!("K1={}", public_path.display()),
        equal_path.display().to_string(),
    ];
    let keys = load_ed25519_public_key_map(&entries)?;
    assert_eq!(keys.default, Some(public));
    assert_eq!(keys.named.len(), 1);
    assert_eq!(keys.named.get("K1"), Some(&public));
    let v = verifier(None, &keys.named, keys.default.as_ref(), &[])?;
    for kid in [Some("K1"), None] {
        assert_eq!(
            v.verify_token(&sign_ed(
                &base_identity(),
                &load_ed25519_private_key_pem(&private_path)?,
                kid
            )?)?
            .into_identity(),
            base_identity()
        );
    }
    assert!(matches!(
        load_ed25519_private_key_pem(&public_path),
        Err(AuthStubError::InvalidKey)
    ));
    assert!(matches!(
        load_ed25519_public_key_pem(&private_path),
        Err(AuthStubError::InvalidKey)
    ));
    assert!(matches!(
        load_ed25519_private_key_pem(""),
        Err(AuthStubError::InvalidKey)
    ));
    assert!(matches!(
        load_ed25519_public_key_pem(dir.path().join("absent")),
        Err(AuthStubError::InvalidKey)
    ));
    let bytes = fs::read(&public_path)?;
    let text = String::from_utf8(bytes.clone())?;
    for data in [
        b"not a pem file".to_vec(),
        [bytes.clone(), bytes.clone()].concat(),
        [bytes.clone(), b"trailing".to_vec()].concat(),
        [b"leading".to_vec(), bytes.clone()].concat(),
        text.replace(
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----\nComment: invalid",
        )
        .into_bytes(),
    ] {
        let path = dir.path().join("bad.pem");
        fs::write(&path, data)?;
        assert!(matches!(
            load_ed25519_public_key_pem(&path),
            Err(AuthStubError::InvalidKey)
        ));
    }
    for entries in [
        vec![],
        vec![entries[0].clone(), entries[0].clone()],
        vec![entries[1].clone(), entries[1].clone()],
        vec!["k=".into()],
    ] {
        assert!(matches!(
            load_ed25519_public_key_map(&entries),
            Err(AuthStubError::InvalidKey)
        ));
    }
    assert_eq!(
        write_ed25519_keypair_pem(&private_path, &public_path, &private),
        Err(AuthStubError::InvalidKey)
    );
    Ok(())
}

#[cfg(not(miri))]
#[test]
fn c2_02_hmac_secret_file() -> TestResult {
    // Verify non-canonicalized tempdir (e.g. /var -> /private/var on macOS) works directly.
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("secret");
    fs::write(&path, [SECRET, b"\r\n\n"].concat())?;
    // Group/world-readable modes MUST fail closed.
    for bad_mode in [0o640, 0o644, 0o666, 0o777] {
        fs::set_permissions(&path, fs::Permissions::from_mode(bad_mode))?;
        assert_eq!(
            load_hmac_secret_file(&path).err(),
            Some(AuthStubError::InvalidKey),
            "mode {bad_mode:o} must be rejected"
        );
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
    assert_eq!(load_hmac_secret_file(&path)?.as_slice(), SECRET);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let secret = load_hmac_secret_file(&path)?;
    assert_eq!(secret.as_slice(), SECRET);
    assert_eq!(
        verifier(Some(&secret), &BTreeMap::new(), None, &[])?
            .verify_token(&sign_hs(&base_identity())?)?
            .into_identity(),
        base_identity()
    );
    for bytes in [
        b"fifteen-bytes!!\n\n\n\n".to_vec(),
        vec![],
        vec![0; keys::MAX_KEY_FILE_BYTES + 1],
        vec![b' '; 32],
        b"\t\r\n".repeat(32),
    ] {
        fs::write(&path, bytes)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            load_hmac_secret_file(&path),
            Err(AuthStubError::InvalidKey)
        ));
    }
    fs::write(&path, b" 0123456789abcdef \n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        load_hmac_secret_file(&path)?.as_slice(),
        b" 0123456789abcdef "
    );
    fs::write(
        &path,
        [b"a".as_slice(), &vec![b'z'; keys::MAX_KEY_FILE_BYTES - 1]].concat(),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        load_hmac_secret_file(&path)?.len(),
        keys::MAX_KEY_FILE_BYTES
    );

    // Private Ed25519 PEM MUST also reject non-owner-only permissions; public PEM allows 0644.
    let priv_path = dir.path().join("priv.pem");
    let pub_path = dir.path().join("pub.pem");
    let (priv_key, _pub_key) = generate_ed25519_keypair()?;
    write_ed25519_keypair_pem(&priv_path, &pub_path, &priv_key)?;
    for bad_mode in [0o640, 0o644, 0o666, 0o777] {
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(bad_mode))?;
        assert_eq!(
            load_ed25519_private_key_pem(&priv_path).err(),
            Some(AuthStubError::InvalidKey),
            "private key mode {bad_mode:o} must be rejected"
        );
    }
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o400))?;
    assert_eq!(
        load_ed25519_private_key_pem(&priv_path)?.to_bytes(),
        priv_key.to_bytes()
    );
    // Aliased path spellings (e.g. `dir/a.pem` vs `dir/./a.pem`) must fail before creating either file.
    let alias_a = dir.path().join("alias.pem");
    let alias_b = dir.path().join(".").join("alias.pem");
    assert_eq!(
        write_ed25519_keypair_pem(&alias_a, &alias_b, &priv_key),
        Err(AuthStubError::InvalidKey)
    );
    assert!(!alias_a.exists());
    Ok(())
}

#[test]
fn c2_02_errors_do_not_leak_secrets_or_tokens() -> TestResult {
    let secret = b"TOPSECRET-hmac-value-do-not-leak-0001";
    let short = b"LEAKME-short15!";
    let v = verifier(Some(secret), &BTreeMap::new(), None, &[])?;
    let good = sign_hs256(&base_identity(), secret, SignOptions::default())?;
    let parts: Vec<_> = good.split('.').collect();
    let payload = serde_json::to_string(&base_identity())?;
    let mut tokens = vec![
        format!("{good}x"),
        good[..good.len() - 2].into(),
        format!("TOKENSECRET.{}.{}", parts[1], parts[2]),
        String::new(),
        format!("{good}.{good}"),
        "A".repeat(MAX_TOKEN_BYTES + 1),
    ];
    for header in [
        r#"{"alg":"none","typ":"lease-auth-stub+jwt"}"#,
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"alg":"HS256","typ":"lease-auth-stub+jwt","kid":"LEAK/KID"}"#,
    ] {
        tokens.push(raw_hs(header, &payload, secret)?);
    }
    tokens.push(raw_ed(
        r#"{"alg":"EdDSA","typ":"lease-auth-stub+jwt","kid":"leakkid"}"#,
        &payload,
        &SigningKey::from_bytes(&[0; 32]),
    ));
    tokens.push(raw_hs(HS_HEADER, r#"{"LEAKKEY":1}"#, secret)?);
    tokens.push(raw_hs(
        HS_HEADER,
        &payload.replace("build-runner-agent", "LEAK SUB"),
        secret,
    )?);
    tokens.push(format!(
        "{}.{}.{}",
        parts[0],
        B64.encode(r#"{"sub":"LEAKSUB"}"#),
        parts[2]
    ));
    let mut id = base_identity();
    id.exp = NOW - 3600;
    id.iat = id.exp - 60;
    tokens.push(sign_hs256(&id, secret, SignOptions::default())?);
    id = base_identity();
    id.iat = NOW + 3600;
    id.exp = id.iat + 60;
    tokens.push(sign_hs256(&id, secret, SignOptions::default())?);
    id = base_identity();
    id.iss = "LEAKISSUER".into();
    tokens.push(sign_hs256(&id, secret, SignOptions::default())?);
    tokens.push(sign_hs256(
        &base_identity(),
        b"TOPSECRET-other-secret-value-0002",
        SignOptions::default(),
    )?);
    let mut errors = Vec::new();
    for token in &tokens {
        errors.push(v.verify_token(token).err().ok_or("token verified")?);
    }
    errors.push(
        verifier(Some(short), &BTreeMap::new(), None, &[])
            .err()
            .ok_or("constructor accepted short secret")?,
    );
    errors.push(
        sign_hs256(&base_identity(), short, SignOptions::default())
            .err()
            .ok_or("signer accepted short secret")?,
    );
    #[cfg(not(miri))]
    {
        let dir = tempdir()?;
        let path = dir.path().join("LEAKPATH");
        fs::write(&path, short)?;
        errors.push(
            load_hmac_secret_file(&path)
                .err()
                .ok_or("loader accepted short secret")?,
        );
        errors.push(
            load_ed25519_private_key_pem(&path)
                .err()
                .ok_or("loader accepted garbage")?,
        );
    }
    let forbidden = [
        std::str::from_utf8(secret)?,
        std::str::from_utf8(short)?,
        "TOPSECRET",
        "LEAKME",
        "TOKENSECRET",
        "LEAKSUB",
        "LEAKKEY",
        "LEAK SUB",
        "LEAKISSUER",
        "LEAK/KID",
        "leakkid",
        "LEAKPATH",
        good.as_str(),
        parts[0],
        parts[1],
        parts[2],
    ];
    for error in errors {
        for msg in [error.to_string(), format!("{error:?}")] {
            for value in forbidden
                .into_iter()
                .chain(tokens.iter().map(String::as_str))
            {
                if !value.is_empty() {
                    assert!(!msg.contains(value));
                }
            }
        }
        assert!(std::error::Error::source(&error).is_none());
    }
    Ok(())
}

#[cfg(not(miri))]
#[test]
fn key_io_refuses_symlinks_and_non_files() -> TestResult {
    let dir = tempdir()?;
    let (private, _) = generate_ed25519_keypair()?;
    let p = dir.path().join("private.pem");
    let q = dir.path().join("public.pem");
    write_ed25519_keypair_pem(&p, &q, &private)?;
    let before = fs::read(&p)?;
    let alias = dir.path().join("hard-link");
    fs::hard_link(&p, &alias)?;
    assert!(load_ed25519_private_key_pem(&p).is_err());
    assert!(load_ed25519_private_key_pem(&alias).is_err());
    fs::remove_file(&alias)?;
    assert!(load_ed25519_private_key_pem(&p).is_ok());
    let link = dir.path().join("link");
    symlink(&p, &link)?;
    assert!(matches!(
        load_ed25519_private_key_pem(&link),
        Err(AuthStubError::InvalidKey)
    ));
    assert!(matches!(
        load_ed25519_public_key_pem(&link),
        Err(AuthStubError::InvalidKey)
    ));
    assert!(matches!(
        load_hmac_secret_file(&link),
        Err(AuthStubError::InvalidKey)
    ));
    assert_eq!(
        write_ed25519_keypair_pem(&link, dir.path().join("new-public"), &private),
        Err(AuthStubError::InvalidKey)
    );
    assert!(!dir.path().join("new-public").exists());
    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("absent"), &dangling)?;
    assert_eq!(
        write_ed25519_keypair_pem(dir.path().join("new-private"), &dangling, &private),
        Err(AuthStubError::InvalidKey)
    );
    assert!(!dir.path().join("new-private").exists());
    let linkdir = dir.path().join("linked-dir");
    symlink(dir.path(), &linkdir)?;
    assert!(matches!(
        load_ed25519_private_key_pem(linkdir.join("private.pem")),
        Err(AuthStubError::InvalidKey)
    ));
    assert_eq!(
        write_ed25519_keypair_pem(
            linkdir.join("new-private"),
            linkdir.join("new-public"),
            &private
        ),
        Err(AuthStubError::InvalidKey)
    );
    assert!(matches!(
        load_hmac_secret_file(dir.path()),
        Err(AuthStubError::InvalidKey)
    ));
    assert_eq!(
        write_ed25519_keypair_pem(&p, &p, &private),
        Err(AuthStubError::InvalidKey)
    );
    assert_eq!(fs::read(&p)?, before);
    // All failed publications clean their sibling temporary files.
    for entry in fs::read_dir(dir.path())? {
        assert!(
            !entry?
                .file_name()
                .to_string_lossy()
                .starts_with(".lease-key-")
        );
    }
    Ok(())
}

#[test]
fn strict_ed25519_rejects_high_order_tampering_and_small_order_points() -> TestResult {
    let key = SigningKey::from_bytes(&[7; 32]);
    let public = key.verifying_key();
    let v = verifier(None, &BTreeMap::new(), Some(&public), &[])?;
    let good = sign_ed(&base_identity(), &key, None)?;
    assert_eq!(v.verify_token(&good)?.into_identity(), base_identity());
    let parts: Vec<_> = good.split('.').collect();
    let signature = B64.decode(parts[2])?;
    let token_with = |bytes: &[u8]| format!("{}.{}.{}", parts[0], parts[1], B64.encode(bytes));
    for position in [0, 31, 32, 63] {
        let mut bad = signature.clone();
        bad[position] ^= 0x80;
        rejected(&v, &token_with(&bad));
    }
    // S + the group order L encodes the same scalar modulo L. It must fail.
    let order: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut malleable = signature.clone();
    let mut carry = 0u16;
    for (s, l) in malleable[32..].iter_mut().zip(order) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum as u8;
        carry = sum >> 8;
    }
    rejected(&v, &token_with(&malleable));
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    let weak = VerifyingKey::from_bytes(&identity_point)?;
    let weak_v = verifier(None, &BTreeMap::new(), Some(&weak), &[])?;
    let mut forged = [0u8; 64];
    forged[..32].copy_from_slice(&identity_point);
    // A=identity, R=identity, S=0 satisfies the group equation for any
    // message under permissive Ed25519; strict verification rejects it.
    rejected(&weak_v, &token_with(&forged));
    let mut small_r = signature.clone();
    small_r[..32].copy_from_slice(&identity_point);
    rejected(&v, &token_with(&small_r));
    for len in [1, 32, 63, 65] {
        rejected(&v, &token_with(&vec![0; len]));
    }
    rejected(
        &v,
        &format!(
            "{}.{}.{}",
            parts[0],
            B64.encode(serde_json::to_string(&minimal_identity())?),
            parts[2]
        ),
    );
    Ok(())
}

#[test]
fn c2_04_validate_scope_and_subject_pattern() -> TestResult {
    for s in [
        "*",
        "tag:lab-host.usb-reader-a",
        "prefix:build-host.",
        "prefix:build-host",
        "prefix:a",
    ] {
        assert!(validate_scope(s));
    }
    for s in [
        "",
        "**",
        "tag:",
        "tag:Work",
        "tag:a..b",
        "tag:a.",
        "prefix:",
        "prefix:.x",
        "prefix:A",
        &format!("prefix:{}", "a".repeat(129)),
        "global",
        "tag:*",
    ] {
        assert!(!validate_scope(s));
    }
    for s in ["sysadmin-lead", "role:ap-role-sysadmin", "human:alice"] {
        assert!(validate_subject_pattern(s));
    }
    for s in ["", "role:", "role:Bad", "role:a:b", "Sysadmin"] {
        assert!(!validate_subject_pattern(s));
    }
    for role in ["", "Admin", "root", "owner"] {
        assert_eq!(AuthRole::parse(role), None);
        assert!(serde_json::from_value::<AuthRole>(json!(role)).is_err());
    }
    Ok(())
}

#[test]
fn c2_04_scope_matches() -> TestResult {
    let cases = [
        ("*", "", true),
        ("*", "anything.at-all", true),
        ("*", "Bad Tag", false),
        ("tag:lab-host.usb-reader-a", "lab-host.usb-reader-a", true),
        ("tag:lab-host.usb-reader-a", "lab-host.usb-reader-a0", false),
        ("tag:lab-host.usb-reader-a", "lab-host", false),
        ("tag:lab-host.usb-reader-a", "", false),
        ("prefix:build-host", "build-host", true),
        ("prefix:build-host", "build-host.go-test", true),
        ("prefix:build-host", "build-host-01", true),
        ("prefix:build-host", "build-host_vm", true),
        ("prefix:build-host", "build-host2.go-test", false),
        ("prefix:build-host", "build-host2", false),
        ("prefix:build-host", "build-hos", false),
        ("prefix:build-host", "", false),
        ("prefix:build-host.", "build-host.go-test", true),
        ("prefix:build-host.", "build-host.a.b", true),
        ("prefix:build-host.", "build-host", false),
        ("prefix:build-host.", "build-host2.foo", false),
        ("prefix:build-host.", "build-host-01", false),
        ("prefix:build-host.", "", false),
        ("prefix:build-host.", "build-host..x", false),
        ("bogus", "build-host", false),
        ("tag:", "", false),
    ];
    for (scope, tag, want) in cases {
        assert_eq!(scope_matches(scope, tag), want, "{scope} / {tag}");
    }
    Ok(())
}

fn principal(sub: &str, profile: &str) -> Identity {
    let mut id = base_identity();
    id.sub = sub.into();
    id.role_profile = profile.into();
    id
}
fn grant(subject: &str, role: AuthRole, scope: &str) -> Grant {
    Grant {
        subject: subject.into(),
        role,
        scope: scope.into(),
        granted_by: String::new(),
        created_at: String::new(),
    }
}
fn matrix_grants() -> Vec<Grant> {
    use AuthRole::*;
    vec![
        grant("sysadmin-lead", Admin, "*"),
        grant("role:ap-role-sysadmin", Admin, "*"),
        grant("build-runner-agent", Consumer, "prefix:build-host."),
        grant("alice", Consumer, "prefix:build-host"),
        grant("hardware-lead", Consumer, "tag:lab-host.usb-reader-a"),
        grant("hardware-lead", Watcher, "*"),
        grant("haligward-pulse", Watcher, "*"),
        grant("hardware-admin", Admin, "tag:lab-host.usb-reader-a"),
        grant("stranger", Admin, "everything"),
        grant("Stranger", Admin, "*"),
    ]
}
fn authorize(id: &Identity, grants: &[Grant], action: Action, tag: &str, owner: &str) -> bool {
    authorize_identity(
        id,
        grants,
        false,
        true,
        AuthTarget {
            action,
            target_tag: tag,
            target_found: true,
            owner_sub: owner,
        },
    )
}
const ALL_ACTIONS: [Action; 19] = [
    Action::ResourceAdd,
    Action::ResourceDisable,
    Action::ResourceEnable,
    Action::ResourceRecover,
    Action::PoolConfigure,
    Action::LeaseAcquire,
    Action::LeaseWait,
    Action::LeaseRenew,
    Action::LeaseCancel,
    Action::LeaseRelease,
    Action::LeaseEvict,
    Action::LeaseStatus,
    Action::ServiceStatus,
    Action::QueueStatus,
    Action::AuditList,
    Action::EvictionList,
    Action::RbacGrant,
    Action::RbacRevoke,
    Action::RbacList,
];
const ADMIN_ACTIONS: [Action; 9] = [
    Action::ResourceAdd,
    Action::ResourceDisable,
    Action::ResourceEnable,
    Action::ResourceRecover,
    Action::PoolConfigure,
    Action::LeaseEvict,
    Action::RbacGrant,
    Action::RbacRevoke,
    Action::RbacList,
];

#[test]
fn c2_04_effective_role() -> TestResult {
    let grants = matrix_grants();
    let cases = [
        (principal("sysadmin-lead", ""), "", EffectiveRole::Admin),
        (
            principal("agent:ops-bot", "ap-role-sysadmin"),
            "build-host.go-test",
            EffectiveRole::Admin,
        ),
        (
            principal("hardware-lead", ""),
            "lab-host.usb-reader-a",
            EffectiveRole::Consumer,
        ),
        (
            principal("hardware-lead", ""),
            "build-host.go-test",
            EffectiveRole::Watcher,
        ),
        (
            principal("build-runner-agent", "development_go_developer"),
            "build-host.go-test",
            EffectiveRole::Consumer,
        ),
        (
            principal("build-runner-agent", "development_go_developer"),
            "build-host2.go-test",
            EffectiveRole::None,
        ),
        (
            principal("build-runner-agent", "development_go_developer"),
            "",
            EffectiveRole::None,
        ),
        (
            principal("stranger", ""),
            "build-host.go-test",
            EffectiveRole::None,
        ),
        (
            principal("role:ap-role-sysadmin", ""),
            "",
            EffectiveRole::None,
        ),
        (
            principal("hardware-admin", ""),
            "lab-host.other",
            EffectiveRole::None,
        ),
        (principal("agent:ops-bot", ""), "", EffectiveRole::None),
    ];
    for (id, tag, want) in cases {
        assert!(effective_role_for(&id, &grants, tag) == want);
    }
    assert!(subject_matches(
        "role:ap-role-sysadmin",
        &principal("agent:ops-bot", "ap-role-sysadmin")
    ));
    assert!(!subject_matches(
        "role:ap-role-sysadmin",
        &principal("role:ap-role-sysadmin", "")
    ));
    assert!(
        serde_json::from_str::<Grant>(
            r#"{"subject":"stranger","role":"root","scope":"*","granted_by":"","created_at":""}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn c2_05_authorize_matrix() -> TestResult {
    let grants = matrix_grants();
    let sysadmin = principal("sysadmin-lead", "");
    let role_admin = principal("agent:ops-bot", "ap-role-sysadmin");
    let developer = principal("build-runner-agent", "development_go_developer");
    let alice = principal("alice", "");
    let hardware = principal("hardware-lead", "");
    let pulse = principal("haligward-pulse", "");
    let tag_admin = principal("hardware-admin", "");
    let stranger = principal("stranger", "");
    let impostor = principal("role:ap-role-sysadmin", "");
    let empty = principal("", "ap-role-sysadmin");
    let rows = [
        (
            "sysadmin rbac.grant",
            &sysadmin,
            Action::RbacGrant,
            "",
            "",
            true,
        ),
        (
            "role-admin rbac.revoke",
            &role_admin,
            Action::RbacRevoke,
            "",
            "",
            true,
        ),
        (
            "role-admin resource.add",
            &role_admin,
            Action::ResourceAdd,
            "build-host2.go-test",
            "",
            true,
        ),
        (
            "sysadmin pool.configure",
            &sysadmin,
            Action::PoolConfigure,
            "lab-host.usb-reader-a",
            "",
            true,
        ),
        (
            "sysadmin evict B's lease",
            &sysadmin,
            Action::LeaseEvict,
            "build-host.go-test",
            "alice",
            true,
        ),
        (
            "sysadmin release B's lease",
            &sysadmin,
            Action::LeaseRelease,
            "build-host.go-test",
            "alice",
            true,
        ),
        (
            "sysadmin cancel B's lease",
            &sysadmin,
            Action::LeaseCancel,
            "build-host.go-test",
            "alice",
            true,
        ),
        (
            "sysadmin renew legacy lease",
            &sysadmin,
            Action::LeaseRenew,
            "build-host.go-test",
            "",
            true,
        ),
        (
            "sysadmin resource.add needs tag",
            &sysadmin,
            Action::ResourceAdd,
            "",
            "",
            false,
        ),
        (
            "sysadmin acquire needs tag",
            &sysadmin,
            Action::LeaseAcquire,
            "",
            "",
            false,
        ),
        (
            "sysadmin release needs tag",
            &sysadmin,
            Action::LeaseRelease,
            "",
            "sysadmin-lead",
            false,
        ),
        (
            "tag-admin evict in scope",
            &tag_admin,
            Action::LeaseEvict,
            "lab-host.usb-reader-a",
            "hardware-lead",
            true,
        ),
        (
            "tag-admin resource.recover in scope",
            &tag_admin,
            Action::ResourceRecover,
            "lab-host.usb-reader-a",
            "",
            true,
        ),
        (
            "tag-admin resource.add out of scope",
            &tag_admin,
            Action::ResourceAdd,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "tag-admin rbac.grant",
            &tag_admin,
            Action::RbacGrant,
            "",
            "",
            false,
        ),
        (
            "tag-admin rbac.grant with tag",
            &tag_admin,
            Action::RbacGrant,
            "lab-host.usb-reader-a",
            "",
            false,
        ),
        (
            "tag-admin rbac.list",
            &tag_admin,
            Action::RbacList,
            "lab-host.usb-reader-a",
            "",
            false,
        ),
        (
            "tag-admin audit.list (no global)",
            &tag_admin,
            Action::AuditList,
            "",
            "",
            false,
        ),
        (
            "tag-admin eviction.list scoped",
            &tag_admin,
            Action::EvictionList,
            "lab-host.usb-reader-a",
            "",
            true,
        ),
        (
            "codex acquire build-host.go-test",
            &developer,
            Action::LeaseAcquire,
            "build-host.go-test",
            "",
            true,
        ),
        (
            "codex wait build-host.go-test",
            &developer,
            Action::LeaseWait,
            "build-host.go-test",
            "",
            true,
        ),
        (
            "codex acquire build-host2",
            &developer,
            Action::LeaseAcquire,
            "build-host2.go-test",
            "",
            false,
        ),
        (
            "codex acquire bare build-host (dot prefix)",
            &developer,
            Action::LeaseAcquire,
            "build-host",
            "",
            false,
        ),
        (
            "alice acquire bare build-host",
            &alice,
            Action::LeaseAcquire,
            "build-host",
            "",
            true,
        ),
        (
            "alice acquire build-host-01",
            &alice,
            Action::LeaseAcquire,
            "build-host-01",
            "",
            true,
        ),
        (
            "alice acquire build-host_vm",
            &alice,
            Action::LeaseAcquire,
            "build-host_vm",
            "",
            true,
        ),
        (
            "alice acquire build-host2.go-test",
            &alice,
            Action::LeaseAcquire,
            "build-host2.go-test",
            "",
            false,
        ),
        (
            "hw acquire exact tag",
            &hardware,
            Action::LeaseAcquire,
            "lab-host.usb-reader-a",
            "",
            true,
        ),
        (
            "hw acquire other tag (watcher only)",
            &hardware,
            Action::LeaseAcquire,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "codex renew own",
            &developer,
            Action::LeaseRenew,
            "build-host.go-test",
            "build-runner-agent",
            true,
        ),
        (
            "codex cancel own",
            &developer,
            Action::LeaseCancel,
            "build-host.go-test",
            "build-runner-agent",
            true,
        ),
        (
            "codex release own",
            &developer,
            Action::LeaseRelease,
            "build-host.go-test",
            "build-runner-agent",
            true,
        ),
        (
            "codex renew alice's",
            &developer,
            Action::LeaseRenew,
            "build-host.go-test",
            "alice",
            false,
        ),
        (
            "codex cancel alice's",
            &developer,
            Action::LeaseCancel,
            "build-host.go-test",
            "alice",
            false,
        ),
        (
            "codex release alice's",
            &developer,
            Action::LeaseRelease,
            "build-host.go-test",
            "alice",
            false,
        ),
        (
            "codex release legacy unattributed",
            &developer,
            Action::LeaseRelease,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "codex release own out of scope",
            &developer,
            Action::LeaseRelease,
            "build-host2.go-test",
            "build-runner-agent",
            false,
        ),
        (
            "codex evict own",
            &developer,
            Action::LeaseEvict,
            "build-host.go-test",
            "build-runner-agent",
            false,
        ),
        (
            "hw release own where only watcher",
            &hardware,
            Action::LeaseRelease,
            "build-host.go-test",
            "hardware-lead",
            false,
        ),
        (
            "codex resource.add",
            &developer,
            Action::ResourceAdd,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "codex resource.disable",
            &developer,
            Action::ResourceDisable,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "codex pool.configure",
            &developer,
            Action::PoolConfigure,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "codex rbac.grant",
            &developer,
            Action::RbacGrant,
            "",
            "",
            false,
        ),
        (
            "codex rbac.list",
            &developer,
            Action::RbacList,
            "",
            "",
            false,
        ),
        (
            "pulse service.status",
            &pulse,
            Action::ServiceStatus,
            "",
            "",
            true,
        ),
        ("pulse audit.list", &pulse, Action::AuditList, "", "", true),
        (
            "pulse eviction.list",
            &pulse,
            Action::EvictionList,
            "",
            "",
            true,
        ),
        (
            "pulse queue.status class",
            &pulse,
            Action::QueueStatus,
            "",
            "",
            true,
        ),
        (
            "pulse lease.status tag",
            &pulse,
            Action::LeaseStatus,
            "build-host2.go-test",
            "",
            true,
        ),
        (
            "codex queue.status in scope",
            &developer,
            Action::QueueStatus,
            "build-host.go-test",
            "",
            true,
        ),
        (
            "codex lease.status in scope",
            &developer,
            Action::LeaseStatus,
            "build-host.go-test",
            "",
            true,
        ),
        (
            "codex queue.status class (no global)",
            &developer,
            Action::QueueStatus,
            "",
            "",
            false,
        ),
        (
            "codex lease.status out of scope",
            &developer,
            Action::LeaseStatus,
            "build-host2.go-test",
            "",
            false,
        ),
        (
            "codex service.status (no global)",
            &developer,
            Action::ServiceStatus,
            "",
            "",
            false,
        ),
        (
            "codex audit.list (no global)",
            &developer,
            Action::AuditList,
            "build-host.go-test",
            "",
            false,
        ),
        (
            "codex eviction.list scoped",
            &developer,
            Action::EvictionList,
            "build-host.go-test",
            "",
            true,
        ),
        (
            "codex eviction.list global",
            &developer,
            Action::EvictionList,
            "",
            "",
            false,
        ),
        (
            "hw service.status (global watcher)",
            &hardware,
            Action::ServiceStatus,
            "",
            "",
            true,
        ),
        (
            "sysadmin audit.list",
            &sysadmin,
            Action::AuditList,
            "",
            "",
            true,
        ),
        (
            "empty subject",
            &empty,
            Action::ServiceStatus,
            "",
            "",
            false,
        ),
        (
            "role-subject impostor",
            &impostor,
            Action::RbacGrant,
            "",
            "",
            false,
        ),
        (
            "stranger malformed grants",
            &stranger,
            Action::ServiceStatus,
            "",
            "",
            false,
        ),
    ];
    for (name, id, action, tag, owner, want) in rows {
        assert_eq!(authorize(id, &grants, action, tag, owner), want, "{name}");
    }
    // Unknown/empty actions fail at the closed Rust wire-action boundary.
    for action in ["lease.steal", ""] {
        assert!(haligward_lease_wire::dto::action_for_op(action).is_none());
    }
    Ok(())
}

#[test]
fn c2_05_watcher_denied_all_mutations() -> TestResult {
    let grants = matrix_grants();
    let watcher = principal("haligward-pulse", "");
    let reads = [
        Action::ServiceStatus,
        Action::AuditList,
        Action::EvictionList,
        Action::QueueStatus,
        Action::LeaseStatus,
    ];
    for action in ALL_ACTIONS {
        if reads.contains(&action) {
            assert!(authorize(&watcher, &grants, action, "", ""));
        } else {
            for tag in ["", "build-host.go-test", "lab-host.usb-reader-a"] {
                assert!(!authorize(&watcher, &grants, action, tag, &watcher.sub));
            }
        }
    }
    Ok(())
}

#[test]
fn c2_05_consumer_denied_admin_ops() -> TestResult {
    let grants = matrix_grants();
    let admin = principal("sysadmin-lead", "");
    for action in ADMIN_ACTIONS {
        for subject in ["build-runner-agent", "alice", "hardware-lead"] {
            let id = principal(subject, "");
            for tag in ["", "build-host.go-test", "lab-host.usb-reader-a"] {
                assert!(!authorize(&id, &grants, action, tag, &id.sub));
            }
        }
        let tag = if [Action::RbacGrant, Action::RbacRevoke, Action::RbacList].contains(&action) {
            ""
        } else {
            "build-host.go-test"
        };
        assert!(authorize(&admin, &grants, action, tag, ""));
    }
    Ok(())
}

#[test]
fn c2_06_zero_grant_default_deny() -> TestResult {
    for grants in [&[][..], Vec::<Grant>::new().as_slice()] {
        for id in [
            principal("sysadmin-lead", ""),
            principal("agent:ops-bot", "ap-role-sysadmin"),
            principal("build-runner-agent", ""),
            principal("haligward-pulse", ""),
        ] {
            for action in ALL_ACTIONS {
                for tag in ["", "build-host.go-test"] {
                    assert!(!authorize(&id, grants, action, tag, &id.sub));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn c2_06_rbac_requires_global_admin() -> TestResult {
    let admin = principal("hardware-admin", "");
    let mut scoped = vec![
        grant(&admin.sub, AuthRole::Admin, "tag:foo"),
        grant(&admin.sub, AuthRole::Admin, "prefix:build-host"),
    ];
    for action in [Action::RbacGrant, Action::RbacRevoke, Action::RbacList] {
        for tag in ["", "foo", "build-host"] {
            assert!(!authorize(&admin, &scoped, action, tag, ""));
        }
    }
    scoped.push(grant(&admin.sub, AuthRole::Watcher, "*"));
    assert!(!authorize(&admin, &scoped, Action::RbacList, "", ""));
    scoped.push(grant(&admin.sub, AuthRole::Admin, "*"));
    assert!(authorize(&admin, &scoped, Action::RbacGrant, "", ""));
    Ok(())
}

#[test]
fn c2_06_grant_json_shape() -> TestResult {
    let mut g = grant("role:ap-role-sysadmin", AuthRole::Admin, "*");
    g.granted_by = "sysadmin-lead".into();
    g.created_at = "2026-11-30T00:00:00Z".into();
    let want = r#"{"subject":"role:ap-role-sysadmin","role":"admin","scope":"*","granted_by":"sysadmin-lead","created_at":"2026-11-30T00:00:00Z"}"#;
    assert_eq!(serde_json::to_string(&g)?, want);
    assert_eq!(serde_json::from_str::<Grant>(want)?, g);
    Ok(())
}

#[test]
fn verifier_is_concurrent_and_honors_shared_authorization_guards() -> TestResult {
    let v: Arc<dyn IdentityVerifier> = Arc::new(hs_verifier()?);
    let token = sign_hs(&base_identity())?;
    let mut threads = Vec::new();
    for _ in 0..8 {
        let v = v.clone();
        let token = token.clone();
        threads.push(std::thread::spawn(move || v.verify(&token).is_ok()));
    }
    for thread in threads {
        assert!(thread.join().map_err(|_| "verification thread failed")?);
    }
    let admin = principal("sysadmin-lead", "");
    let grants = matrix_grants();
    let target = AuthTarget {
        action: Action::LeaseRelease,
        target_tag: "build-host.go-test",
        target_found: true,
        owner_sub: "alice",
    };
    assert!(authorize_identity(&admin, &grants, false, true, target));
    assert!(!authorize_identity(&admin, &grants, true, true, target));
    assert!(!authorize_identity(&admin, &grants, false, false, target));
    let consumer = principal("build-runner-agent", "");
    let missing = AuthTarget {
        action: Action::ResourceDisable,
        target_tag: "",
        target_found: false,
        owner_sub: "",
    };
    assert!(authorize_identity(&admin, &grants, false, true, missing));
    assert!(!authorize_identity(
        &consumer, &grants, false, true, missing
    ));
    Ok(())
}

#[cfg(not(miri))]
#[test]
fn c2_07_go_rust_bidirectional_interop() -> TestResult {
    let manifest_dir =
        std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into());
    let repo_root = std::path::Path::new(&manifest_dir)
        .parent()
        .and_then(|p| p.parent())
        .ok_or("missing repo root")?;
    let go_bin = [
        "go",
        "/opt/homebrew/bin/go",
        "/usr/local/go/bin/go",
        "/usr/local/bin/go",
    ]
    .into_iter()
    .find(|path| {
        std::process::Command::new(path)
            .arg("version")
            .output()
            .is_ok_and(|out| out.status.success())
    })
    .ok_or("go toolchain unavailable for bidirectional interop test")?;
    let dir = tempfile::tempdir()?;
    let go_cli = dir.path().join("haligward-lease-go");
    let build = std::process::Command::new(go_bin)
        .current_dir(repo_root)
        .args(["build", "-o"])
        .arg(&go_cli)
        .arg("./cmd/haligward-lease")
        .output()?;
    assert!(
        build.status.success(),
        "go build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    // 1. Go keygen -> Rust loads PEMs cleanly.
    let go_priv = dir.path().join("go-priv.pem");
    let go_pub = dir.path().join("go-pub.pem");
    let kg = std::process::Command::new(&go_cli)
        .args(["token", "keygen", "--json", "--priv-out"])
        .arg(&go_priv)
        .arg("--pub-out")
        .arg(&go_pub)
        .output()?;
    assert!(kg.status.success(), "go keygen failed");
    let rust_loaded_priv = load_ed25519_private_key_pem(&go_priv)?;
    let rust_loaded_pub = load_ed25519_public_key_pem(&go_pub)?;
    assert_eq!(rust_loaded_priv.verifying_key(), rust_loaded_pub);

    // 2. Rust keygen -> Go issues tokens (kidless, lowercase k1, uppercase K1) -> Rust verifies.
    let rust_priv_path = dir.path().join("rust-priv.pem");
    let rust_pub_path = dir.path().join("rust-pub.pem");
    let (rust_priv, rust_pub) = generate_ed25519_keypair()?;
    write_ed25519_keypair_pem(&rust_priv_path, &rust_pub_path, &rust_priv)?;

    let hmac_path = dir.path().join("hmac.secret");
    fs::write(&hmac_path, SECRET)?;
    fs::set_permissions(&hmac_path, fs::Permissions::from_mode(0o600))?;

    let mut ed_map = BTreeMap::new();
    ed_map.insert("k1".to_owned(), rust_pub);
    ed_map.insert("K1".to_owned(), rust_pub);
    let rust_v = MultiKeyJwsVerifier::new(Some(SECRET), &ed_map, Some(&rust_pub), &[], None)?;

    for kid in [None, Some("k1"), Some("K1")] {
        let mut cmd = std::process::Command::new(&go_cli);
        cmd.args([
            "token",
            "issue",
            "--json",
            "--sub",
            "agent:interop-go",
            "--kind",
            "agent",
            "--role-profile",
            "ap-role-tech-lead",
            "--execution",
            "exec-interop",
            "--supervisor",
            "sysadmin-lead",
            "--ttl",
            "10m",
            "--ed25519-key",
        ])
        .arg(&rust_priv_path);
        if let Some(k) = kid {
            cmd.args(["--kid", k]);
        }
        let out = cmd.output()?;
        assert!(
            out.status.success(),
            "go token issue failed for kid={kid:?}"
        );
        let resp: Value = serde_json::from_slice(&out.stdout)?;
        let tok = resp["data"]["token"]
            .as_str()
            .ok_or("missing token in go issue output")?;
        let verified = rust_v.verify_token(tok)?;
        assert_eq!(verified.sub, "agent:interop-go");
        assert_eq!(verified.kind, PrincipalKind::Agent);
        assert_eq!(verified.role_profile, "ap-role-tech-lead");
        assert_eq!(verified.execution, "exec-interop");
        assert_eq!(verified.supervisor, "sysadmin-lead");
    }

    // Go HS256 issue -> Rust verifies.
    let go_hs = std::process::Command::new(&go_cli)
        .args([
            "token",
            "issue",
            "--json",
            "--sub",
            "alice",
            "--kind",
            "human",
            "--ttl",
            "10m",
            "--hmac-secret-file",
        ])
        .arg(&hmac_path)
        .output()?;
    assert!(go_hs.status.success(), "go hs256 issue failed");
    let go_hs_resp: Value = serde_json::from_slice(&go_hs.stdout)?;
    let go_hs_tok = go_hs_resp["data"]["token"]
        .as_str()
        .ok_or("missing hs token")?;
    assert_eq!(rust_v.verify_token(go_hs_tok)?.sub, "alice");

    // 3. Rust signs Ed25519 (kidless, k1, K1) + HS256 -> Go verifies with exact Identity parity.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let rust_id = Identity {
        iss: DEFAULT_STUB_ISSUER.to_owned(),
        sub: "agent:interop-rust".to_owned(),
        kind: PrincipalKind::Agent,
        role_profile: "ap-role-sysadmin".to_owned(),
        execution: "rust-exec".to_owned(),
        supervisor: "cto".to_owned(),
        host: "build-host".to_owned(),
        iat: now_secs - 5,
        exp: now_secs + 600,
        jti: "jti-interop-1".to_owned(),
    };
    for (kid, pub_arg) in [
        (None, rust_pub_path.display().to_string()),
        (Some("k1"), format!("k1={}", rust_pub_path.display())),
        (Some("K1"), format!("K1={}", rust_pub_path.display())),
    ] {
        let tok = sign_ed25519(&rust_id, &rust_priv, SignOptions { kid })?;
        let out = std::process::Command::new(&go_cli)
            .args([
                "token",
                "verify",
                "--json",
                "--token",
                &tok,
                "--ed25519-pub",
                &pub_arg,
            ])
            .output()?;
        assert!(
            out.status.success(),
            "go verify failed for rust ed25519 kid={kid:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let resp: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(resp["state"], "verified");
        assert_eq!(resp["data"]["identity"]["sub"], "agent:interop-rust");
        assert_eq!(resp["data"]["identity"]["role_profile"], "ap-role-sysadmin");
    }

    let rust_hs_tok = sign_hs256(&rust_id, SECRET, SignOptions::default())?;
    let out = std::process::Command::new(&go_cli)
        .args([
            "token",
            "verify",
            "--json",
            "--token",
            &rust_hs_tok,
            "--hmac-secret-file",
        ])
        .arg(&hmac_path)
        .output()?;
    assert!(out.status.success(), "go verify failed for rust hs256");
    let resp: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(resp["state"], "verified");
    assert_eq!(resp["data"]["identity"]["sub"], "agent:interop-rust");
    Ok(())
}
