//! Strict compact JWS encoding and signing.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{AuthStubError, DEFAULT_STUB_ISSUER, Identity, STUB_TOKEN_TYPE};

pub const ALG_EDDSA: &str = "EdDSA";
pub const ALG_HS256: &str = "HS256";
pub const MAX_TOKEN_BYTES: usize = 8192;
pub const MIN_HMAC_SECRET_BYTES: usize = 16;
pub const RECOMMENDED_HMAC_SECRET_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwsAlg {
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "HS256")]
    Hs256,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SignOptions<'a> {
    /// `None` omits the header; an explicitly empty or invalid ID is rejected.
    pub kid: Option<&'a str>,
}

/// Key IDs match Go `internal/authstub` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, 1..=64 ASCII bytes).
pub fn validate_key_id(kid: &str) -> bool {
    let bytes = kid.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {
    pub alg: JwsAlg,
    pub typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

pub(crate) struct CompactToken {
    pub header: Header,
    pub identity: Identity,
    pub signing_input: String,
    pub signature: Vec<u8>,
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, AuthStubError> {
    if segment.is_empty() {
        return Err(AuthStubError::Unauthenticated);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| AuthStubError::Unauthenticated)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != segment {
        return Err(AuthStubError::Unauthenticated);
    }
    Ok(bytes)
}

// Validate object keys before deserializing Identity: its shared serde shape
// intentionally permits unknown fields for other transports. MapAccess sees
// decoded keys, so escaped spellings cannot bypass duplicate detection.
fn strict_json<T: DeserializeOwned>(bytes: &[u8], allowed: &[&str]) -> Result<T, AuthStubError> {
    struct Object<'a>(&'a [&'a str]);
    impl<'de> serde::de::Visitor<'de> for Object<'_> {
        type Value = ();
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a strict scalar object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
            let mut seen = std::collections::BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !self.0.contains(&key.as_str()) || !seen.insert(key) {
                    return Err(serde::de::Error::custom("invalid object"));
                }
                let value: serde_json::Value = map.next_value()?;
                if !matches!(
                    value,
                    serde_json::Value::String(_) | serde_json::Value::Number(_)
                ) {
                    return Err(serde::de::Error::custom("invalid scalar"));
                }
            }
            Ok(())
        }
    }
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    serde::de::Deserializer::deserialize_map(&mut decoder, Object(allowed))
        .map_err(|_| AuthStubError::Unauthenticated)?;
    decoder.end().map_err(|_| AuthStubError::Unauthenticated)?;
    serde_json::from_slice(bytes).map_err(|_| AuthStubError::Unauthenticated)
}

pub(crate) fn parse_compact(raw: &str) -> Result<CompactToken, AuthStubError> {
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(AuthStubError::Unauthenticated);
    }
    let mut parts = raw.split('.');
    let h = parts.next().ok_or(AuthStubError::Unauthenticated)?;
    let p = parts.next().ok_or(AuthStubError::Unauthenticated)?;
    let s = parts.next().ok_or(AuthStubError::Unauthenticated)?;
    if parts.next().is_some() {
        return Err(AuthStubError::Unauthenticated);
    }
    let header: Header = strict_json(&decode_segment(h)?, &["alg", "typ", "kid"])?;
    let identity = strict_json(
        &decode_segment(p)?,
        &[
            "iss",
            "sub",
            "kind",
            "role_profile",
            "execution",
            "supervisor",
            "host",
            "iat",
            "exp",
            "jti",
        ],
    )?;
    let signature = decode_segment(s)?;
    if header.typ != STUB_TOKEN_TYPE
        || header
            .kid
            .as_deref()
            .is_some_and(|kid| !validate_key_id(kid))
    {
        return Err(AuthStubError::Unauthenticated);
    }
    Ok(CompactToken {
        header,
        identity,
        signing_input: format!("{h}.{p}"),
        signature,
    })
}

fn signing_input(
    identity: &Identity,
    alg: JwsAlg,
    options: SignOptions<'_>,
) -> Result<String, AuthStubError> {
    if options.kid.is_some_and(|kid| !validate_key_id(kid)) {
        return Err(AuthStubError::InvalidKey);
    }
    let mut identity = identity.clone();
    if identity.iss.is_empty() {
        identity.iss = DEFAULT_STUB_ISSUER.to_owned();
    }
    identity
        .validate_static()
        .map_err(|_| AuthStubError::Unauthenticated)?;
    let header = Header {
        alg,
        typ: STUB_TOKEN_TYPE.to_owned(),
        kid: options.kid.map(str::to_owned),
    };
    let header = serde_json::to_vec(&header).map_err(|_| AuthStubError::Unauthenticated)?;
    let payload = serde_json::to_vec(&identity).map_err(|_| AuthStubError::Unauthenticated)?;
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    // Reserve enough room for the longest supported signature.
    if input.len() + 1 + 86 > MAX_TOKEN_BYTES {
        return Err(AuthStubError::Unauthenticated);
    }
    Ok(input)
}

/// Sign a chosen validity window; only verifiers check the current clock.
pub fn sign_ed25519(
    identity: &Identity,
    key: &SigningKey,
    options: SignOptions<'_>,
) -> Result<String, AuthStubError> {
    let input = signing_input(identity, JwsAlg::EdDsa, options)?;
    let signature = key.sign(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

pub(crate) fn hmac_tag(secret: &[u8], input: &[u8]) -> Result<[u8; 32], AuthStubError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| AuthStubError::InvalidKey)?;
    mac.update(input);
    Ok(mac.finalize().into_bytes().into())
}

pub fn sign_hs256(
    identity: &Identity,
    secret: &[u8],
    options: SignOptions<'_>,
) -> Result<String, AuthStubError> {
    if secret.len() < MIN_HMAC_SECRET_BYTES {
        return Err(AuthStubError::InvalidKey);
    }
    let secret = Zeroizing::new(secret.to_vec());
    let input = signing_input(identity, JwsAlg::Hs256, options)?;
    let tag = hmac_tag(&secret, input.as_bytes())?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(tag)))
}
