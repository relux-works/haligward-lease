//! Concrete `ServeHook` wiring `haligward-lease serve` to `haligward-lease-server`.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use haligward_lease_authstub::{
    MultiKeyJwsVerifier, load_ed25519_public_key_map, load_hmac_secret_file,
};
use haligward_lease_server::{
    DEFAULT_SESSION_TTL, DEFAULT_SUPERADMIN_TTL, Server, ServerConfig, StoreError,
    validate_callbacks,
};
use haligward_lease_wire::format_utc_nanos;
use zeroize::Zeroizing;

use crate::hooks::{ServeConfig, ServeHook, parse_go_duration};
use crate::local_fs::{open_parent, open_read_at};
use crate::session_cache::now_unix;
use crate::transport::Cancellation;

const MAX_WEBHOOK_SECRET_BYTES: usize = 64 * 1024;

#[derive(Debug, Default, Clone, Copy)]
pub struct ServerServeHook;

impl ServeHook for ServerServeHook {
    fn validate(&self, config: &ServeConfig) -> Result<(), &'static str> {
        let _ = build_server_config(config)?;
        Ok(())
    }

    fn serve(
        &self,
        config: &ServeConfig,
        cancellation: &Cancellation,
        stderr: &mut dyn Write,
    ) -> i32 {
        let server_cfg = match build_server_config(config) {
            Ok(cfg) => cfg,
            Err(code) => {
                log_error(stderr, code);
                return 69;
            }
        };
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        else {
            log_error(stderr, "daemon_unavailable");
            return 69;
        };
        rt.block_on(async move {
            let mut server = match Server::start_daemon(server_cfg).await {
                Ok(s) => s,
                Err(err) => {
                    log_error(stderr, startup_error_code(&err));
                    return 69;
                }
            };
            log_event(stderr, "service_started");
            let server_cancel = server.cancellation_token();
            tokio::select! {
                _ = cancellation.cancelled() => {},
                _ = server_cancel.cancelled() => {},
            }
            if let Err(err) = server.close().await {
                log_error(stderr, startup_error_code(&err));
                return 69;
            }
            log_event(stderr, "service_stopped");
            0
        })
    }
}

fn startup_error_code(err: &StoreError) -> &str {
    match err {
        StoreError::Startup(code) => code.as_str(),
        other => other.wire_code(),
    }
}

fn log_event(stderr: &mut dyn Write, event: &str) {
    let timestamp = format_utc_nanos(now_unix(), 0);
    let _ = writeln!(stderr, "timestamp={timestamp} severity=info event={event}");
}

fn log_error(stderr: &mut dyn Write, code: &str) {
    let timestamp = format_utc_nanos(now_unix(), 0);
    let _ = writeln!(stderr, "timestamp={timestamp} severity=error code={code}");
}

fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn read_webhook_secret_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let (dir, leaf) = open_parent(path, None).map_err(|_| "invalid_request")?;
    let file = open_read_at(&dir, leaf).map_err(|_| "invalid_request")?;
    let meta = file.metadata().map_err(|_| "invalid_request")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err("invalid_request");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_WEBHOOK_SECRET_BYTES + 1));
    file.take((MAX_WEBHOOK_SECRET_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "invalid_request")?;
    if buf.len() > MAX_WEBHOOK_SECRET_BYTES {
        return Err("invalid_request");
    }
    while matches!(buf.last(), Some(b'\r' | b'\n')) {
        buf.pop();
    }
    Ok(buf)
}

pub fn build_server_config(cfg: &ServeConfig) -> Result<ServerConfig, &'static str> {
    let mut out = ServerConfig {
        state_dir: non_empty(cfg.get("state-dir")).map(PathBuf::from),
        socket_path: non_empty(cfg.get("socket")).map(PathBuf::from),
        http_listen_addr: non_empty(cfg.get("listen")),
        tls_cert_file: non_empty(cfg.get("tls-cert")).map(PathBuf::from),
        tls_key_file: non_empty(cfg.get("tls-key")).map(PathBuf::from),
        tls_client_ca_file: non_empty(cfg.get("tls-client-ca")).map(PathBuf::from),
        sanctuary_bin: non_empty(cfg.get("sanctuary-bin")),
        rbac_enforce: cfg.rbac_enforce,
        bootstrap_admins: cfg.all("bootstrap-admin").to_vec(),
        auth_provider: non_empty(cfg.get("auth-provider")),
        seallink_service_id: non_empty(cfg.get("seallink-service-id")),
        seallink_registry: non_empty(cfg.get("seallink-registry")),
        seallink_network: non_empty(cfg.get("seallink-network")),
        seallink_genesis: non_empty(cfg.get("seallink-genesis")),
        seallink_bootstrap_superadmins: cfg.all("seallink-bootstrap-superadmin").to_vec(),
        seallink_state_file: non_empty(cfg.get("seallink-state-file")).map(PathBuf::from),
        superadmin_ttl: DEFAULT_SUPERADMIN_TTL,
        session_ttl: DEFAULT_SESSION_TTL,
        ..ServerConfig::default()
    };

    if !cfg.get("superadmin-ttl").is_empty() {
        let ns = parse_go_duration(cfg.get("superadmin-ttl"))?;
        if ns < 1_000_000_000 {
            return Err("invalid_request");
        }
        out.superadmin_ttl =
            Duration::from_nanos(u64::try_from(ns).map_err(|_| "invalid_request")?);
    }
    if !cfg.get("session-ttl").is_empty() {
        let ns = parse_go_duration(cfg.get("session-ttl"))?;
        if ns < 1_000_000_000 {
            return Err("invalid_request");
        }
        out.session_ttl = Duration::from_nanos(u64::try_from(ns).map_err(|_| "invalid_request")?);
    }

    if !cfg.get("webhook-secret-file").is_empty() {
        let secret = read_webhook_secret_bounded(Path::new(cfg.get("webhook-secret-file")))?;
        out.webhook_secret = Some(secret);
    }

    let mut callbacks = BTreeMap::new();
    for entry in cfg.all("callback") {
        let Some((name, path)) = entry.split_once('=') else {
            return Err("invalid_request");
        };
        if callbacks.contains_key(name) {
            return Err("invalid_request");
        }
        callbacks.insert(name.to_owned(), vec![path.to_owned()]);
    }
    validate_callbacks(&callbacks).map_err(|_| "invalid_request")?;
    out.callbacks = callbacks;

    let hmac_path = cfg.get("hmac-secret-file");
    let ed_pubs = cfg.all("ed25519-pub");
    if !hmac_path.is_empty() || !ed_pubs.is_empty() {
        let hmac = if hmac_path.is_empty() {
            None
        } else {
            Some(load_hmac_secret_file(hmac_path).map_err(|_| "invalid_request")?)
        };
        let (ed_map, default_ed) = if ed_pubs.is_empty() {
            (BTreeMap::new(), None)
        } else {
            let ring = load_ed25519_public_key_map(ed_pubs).map_err(|_| "invalid_request")?;
            (ring.named, ring.default)
        };
        let verifier = MultiKeyJwsVerifier::new(
            hmac.as_deref().map(Vec::as_slice),
            &ed_map,
            default_ed.as_ref(),
            cfg.all("issuer"),
            None,
        )
        .map_err(|_| "invalid_request")?;
        out.identity_verifier = Some(Arc::new(verifier));
    }

    Ok(out)
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{OpenOptionsExt, symlink},
    };

    #[test]
    fn webhook_secret_refuses_parent_traversal_and_hardlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::Builder::new().tempdir_in("/tmp")?;
        let secret = dir.path().join("secret");
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&secret)?
            .write_all(b"fixture-secret\r\n")?;
        assert_eq!(&*read_webhook_secret_bounded(&secret)?, b"fixture-secret");

        let sub = dir.path().join("sub");
        fs::create_dir(&sub)?;
        assert!(read_webhook_secret_bounded(&sub.join("../secret")).is_err());
        let alias = dir.path().join("alias");
        symlink(&sub, &alias)?;
        assert!(read_webhook_secret_bounded(&alias.join("../secret")).is_err());

        fs::hard_link(&secret, dir.path().join("other-name"))?;
        assert!(read_webhook_secret_bounded(&secret).is_err());
        Ok(())
    }
}
