//! Concrete `TokenHook` backed by `haligward-lease-authstub` (`token keygen|issue|verify`).
use std::collections::BTreeMap;

use haligward_lease_authstub::{
    ALG_EDDSA, DEFAULT_STUB_ISSUER, Identity, MultiKeyJwsVerifier, PrincipalKind, SignOptions,
    generate_ed25519_keypair, load_ed25519_private_key_pem, load_ed25519_public_key_map,
    load_hmac_secret_file, sign_ed25519, sign_hs256, write_ed25519_keypair_pem,
};
use haligward_lease_wire::{WireResponse, parse_cli_duration};
use serde_json::{Map, Value, json};

use crate::cli::error;
use crate::hooks::{TokenCommand, TokenHook};
use crate::session_cache::now_unix;

#[derive(Debug, Default, Clone, Copy)]
pub struct AuthstubTokenHook;

impl TokenHook for AuthstubTokenHook {
    fn execute(&self, command: &TokenCommand) -> WireResponse {
        match command.operation.as_str() {
            "token.keygen" => run_keygen(command),
            "token.issue" => run_issue(command),
            "token.verify" => run_verify(command),
            _ => error(&command.operation, None, "invalid_request"),
        }
    }
}

fn ok_response(op: &str, state: &str, data: Value) -> WireResponse {
    let obj = match data {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    WireResponse {
        version: 1,
        msg_type: "response".to_owned(),
        op: op.to_owned(),
        request_id: None,
        state: state.to_owned(),
        data: obj,
        code: None,
    }
}

fn run_keygen(cmd: &TokenCommand) -> WireResponse {
    let priv_out = cmd.get("priv-out");
    let pub_out = cmd.get("pub-out");
    if priv_out.is_empty() || pub_out.is_empty() {
        return error("token.keygen", None, "invalid_request");
    }
    let Ok((private, _)) = generate_ed25519_keypair() else {
        return error("token.keygen", None, "storage_unavailable");
    };
    if write_ed25519_keypair_pem(priv_out, pub_out, &private).is_err() {
        return error("token.keygen", None, "storage_unavailable");
    }
    ok_response("token.keygen", "generated", json!({ "alg": ALG_EDDSA }))
}

fn run_issue(cmd: &TokenCommand) -> WireResponse {
    let has_hmac = !cmd.get("hmac-secret-file").is_empty();
    let has_ed = !cmd.get("ed25519-key").is_empty();
    if has_hmac == has_ed {
        return error("token.issue", None, "invalid_request");
    }
    let Some(kind) = PrincipalKind::parse(cmd.get("kind")) else {
        return error("token.issue", None, "invalid_request");
    };
    let ttl_secs: i64 = if cmd.get("ttl").is_empty() {
        3600
    } else {
        match parse_cli_duration(cmd.get("ttl")) {
            Ok(ns) if ns >= 1_000_000_000 => ns / 1_000_000_000,
            _ => return error("token.issue", None, "invalid_duration"),
        }
    };
    let now = now_unix();
    let Some(exp) = now.checked_add(ttl_secs) else {
        return error("token.issue", None, "invalid_duration");
    };
    let issuer = if cmd.get("issuer").is_empty() {
        DEFAULT_STUB_ISSUER.to_owned()
    } else {
        cmd.get("issuer").to_owned()
    };
    let identity = Identity {
        iss: issuer,
        sub: cmd.get("sub").to_owned(),
        kind,
        role_profile: cmd.get("role-profile").to_owned(),
        execution: cmd.get("execution").to_owned(),
        supervisor: cmd.get("supervisor").to_owned(),
        host: cmd.get("host").to_owned(),
        iat: now,
        exp,
        jti: cmd.get("jti").to_owned(),
    };
    let kid = if cmd.get("kid").is_empty() {
        None
    } else {
        Some(cmd.get("kid"))
    };
    let options = SignOptions { kid };
    let token = if !cmd.get("hmac-secret-file").is_empty() {
        let Ok(secret) = load_hmac_secret_file(cmd.get("hmac-secret-file")) else {
            return error("token.issue", None, "invalid_request");
        };
        match sign_hs256(&identity, &secret, options) {
            Ok(tok) => tok,
            Err(_) => return error("token.issue", None, "invalid_request"),
        }
    } else {
        let Ok(priv_key) = load_ed25519_private_key_pem(cmd.get("ed25519-key")) else {
            return error("token.issue", None, "invalid_request");
        };
        match sign_ed25519(&identity, &priv_key, options) {
            Ok(tok) => tok,
            Err(_) => return error("token.issue", None, "invalid_request"),
        }
    };
    ok_response(
        "token.issue",
        "issued",
        json!({ "token": token, "identity": identity }),
    )
}

fn run_verify(cmd: &TokenCommand) -> WireResponse {
    let hmac_secret = if cmd.get("hmac-secret-file").is_empty() {
        None
    } else {
        match load_hmac_secret_file(cmd.get("hmac-secret-file")) {
            Ok(secret) => Some(secret),
            Err(_) => return error("token.verify", None, "invalid_request"),
        }
    };
    let (ed_keys, default_ed) = if cmd.all("ed25519-pub").is_empty() {
        (BTreeMap::new(), None)
    } else {
        match load_ed25519_public_key_map(cmd.all("ed25519-pub")) {
            Ok(mut map) => {
                let default_key = map.remove("");
                (map, default_key)
            }
            Err(_) => return error("token.verify", None, "invalid_request"),
        }
    };
    let Ok(verifier) = MultiKeyJwsVerifier::new(
        hmac_secret.as_deref().map(Vec::as_slice),
        &ed_keys,
        default_ed.as_ref(),
        cmd.all("issuer"),
        None,
    ) else {
        return error("token.verify", None, "invalid_request");
    };
    match verifier.verify_token(cmd.get("token")) {
        Ok(identity) => ok_response("token.verify", "verified", json!({ "identity": identity })),
        Err(_) => error("token.verify", None, "unauthenticated"),
    }
}
