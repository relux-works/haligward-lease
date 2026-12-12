#![forbid(unsafe_code)]
//! Opt-in local JWS authentication stub for SPEC-002 / CONF-002.
//!
//! Claims and authorization use the wire crate's shared contract. Keys and
//! tokens are never embedded in errors; verifier failures map to the core's
//! `Unauthenticated` error at the `IdentityVerifier` boundary.

pub mod jws;
pub mod keys;
pub mod verifier;

pub use haligward_lease_wire::auth::*;
pub use jws::{
    ALG_EDDSA, ALG_HS256, JwsAlg, MAX_TOKEN_BYTES, MIN_HMAC_SECRET_BYTES,
    RECOMMENDED_HMAC_SECRET_BYTES, SignOptions, sign_ed25519, sign_hs256, validate_key_id,
};
pub use keys::{
    Ed25519KeyRing, generate_ed25519_keypair, load_ed25519_private_key_pem,
    load_ed25519_public_key_map, load_ed25519_public_key_pem, load_hmac_secret_file,
    write_ed25519_keypair_pem,
};
pub use verifier::{Clock, MultiKeyJwsVerifier};

/// Fixed errors deliberately carry no source error, path, claim, or key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthStubError {
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("invalid_key")]
    InvalidKey,
}
