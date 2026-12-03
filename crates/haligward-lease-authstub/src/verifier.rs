//! Immutable, concurrently usable multi-key verifier.
use ed25519_dalek::{Signature, VerifyingKey};
use haligward_lease_core::CoreError;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    AuthStubError, DEFAULT_STUB_ISSUER, Identity, IdentityVerifier, MIN_HMAC_SECRET_BYTES,
    jws::{ALG_EDDSA, ALG_HS256, hmac_tag, parse_compact},
    validate_issuer, validate_key_id,
};

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Holds defensive copies; intentionally does not implement `Debug`.
pub struct MultiKeyJwsVerifier {
    hmac_secret: Option<Zeroizing<Vec<u8>>>,
    ed25519_keys: BTreeMap<String, VerifyingKey>,
    default_ed25519_key: Option<VerifyingKey>,
    allowed_issuers: BTreeSet<String>,
    now: Clock,
}

impl MultiKeyJwsVerifier {
    /// `None` disables HMAC. `Some` requires at least 16 bytes, including when
    /// Ed25519 is configured. Named keys must have nonempty short IDs; the
    /// separate default key is used exclusively for kidless tokens.
    pub fn new(
        hmac_secret: Option<&[u8]>,
        ed25519_keys: &BTreeMap<String, VerifyingKey>,
        default_ed25519_key: Option<&VerifyingKey>,
        allowed_issuers: &[String],
        now: Option<Clock>,
    ) -> Result<Self, AuthStubError> {
        if (hmac_secret.is_none() && ed25519_keys.is_empty() && default_ed25519_key.is_none())
            || hmac_secret.is_some_and(|secret| secret.len() < MIN_HMAC_SECRET_BYTES)
            || ed25519_keys.keys().any(|kid| !validate_key_id(kid))
            || allowed_issuers
                .iter()
                .any(|issuer| !validate_issuer(issuer))
        {
            return Err(AuthStubError::InvalidKey);
        }
        let allowed_issuers = if allowed_issuers.is_empty() {
            BTreeSet::from([DEFAULT_STUB_ISSUER.to_owned()])
        } else {
            allowed_issuers.iter().cloned().collect()
        };
        Ok(Self {
            hmac_secret: hmac_secret.map(|secret| Zeroizing::new(secret.to_vec())),
            ed25519_keys: ed25519_keys.clone(),
            default_ed25519_key: default_ed25519_key.copied(),
            allowed_issuers,
            now: now.unwrap_or_else(|| Arc::new(system_now)),
        })
    }

    pub fn verify_token(&self, raw_token: &str) -> Result<Identity, AuthStubError> {
        let token = parse_compact(raw_token)?;
        match token.header.alg.as_str() {
            ALG_HS256 => {
                let secret = self
                    .hmac_secret
                    .as_ref()
                    .ok_or(AuthStubError::Unauthenticated)?;
                let expected = hmac_tag(secret, token.signing_input.as_bytes())
                    .map_err(|_| AuthStubError::Unauthenticated)?;
                if !bool::from(expected.as_slice().ct_eq(&token.signature)) {
                    return Err(AuthStubError::Unauthenticated);
                }
            }
            ALG_EDDSA => {
                let key = if let Some(kid) = token.header.kid.as_deref() {
                    self.ed25519_keys.get(kid)
                } else {
                    self.default_ed25519_key.as_ref()
                }
                .ok_or(AuthStubError::Unauthenticated)?;
                let signature = Signature::from_slice(&token.signature)
                    .map_err(|_| AuthStubError::Unauthenticated)?;
                // Cofactorless verification rejects malleable scalars and
                // small-order public keys/R points. Never use `verify` here.
                key.verify_strict(token.signing_input.as_bytes(), &signature)
                    .map_err(|_| AuthStubError::Unauthenticated)?;
            }
            _ => return Err(AuthStubError::Unauthenticated),
        }
        if !self.allowed_issuers.contains(&token.identity.iss) {
            return Err(AuthStubError::Unauthenticated);
        }
        token
            .identity
            .validate_claims((self.now)())
            .map_err(|_| AuthStubError::Unauthenticated)?;
        Ok(token.identity)
    }

    /// Optional cancellation adapter for callers with a request cancellation
    /// flag; the shared wire trait itself has no context parameter.
    pub fn verify_with_cancellation(
        &self,
        raw_token: &str,
        cancelled: &AtomicBool,
    ) -> Result<Identity, AuthStubError> {
        if cancelled.load(Ordering::Acquire) {
            return Err(AuthStubError::Unauthenticated);
        }
        self.verify_token(raw_token)
    }
}

impl IdentityVerifier for MultiKeyJwsVerifier {
    fn verify(&self, raw_token: &str) -> Result<Identity, CoreError> {
        self.verify_token(raw_token)
            .map_err(|_| CoreError::Unauthenticated)
    }
}

fn system_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => {
            let duration = error.duration();
            let seconds = duration
                .as_secs()
                .saturating_add(u64::from(duration.subsec_nanos() != 0));
            i64::try_from(seconds).map_or(i64::MIN, |seconds| -seconds)
        }
    }
}
