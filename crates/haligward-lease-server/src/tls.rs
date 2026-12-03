//! Fail-closed TLS 1.3 configuration, optionally requiring client certificates.
#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{Cursor, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use zeroize::Zeroizing;

use crate::config::ServerConfig as Config;
use crate::store_api::StoreError;

const MAX_PEM_FILE_BYTES: usize = 256 * 1024;

fn read_pem_file(path: &Path, require_private_key_perms: bool) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let invalid = || StoreError::InvalidRequest;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| invalid())?;
    let meta = file.metadata().map_err(|_| invalid())?;
    if !meta.is_file() {
        return Err(invalid());
    }
    if require_private_key_perms
        && (meta.uid() != nix::unistd::geteuid().as_raw()
            || (meta.permissions().mode() & 0o077 != 0))
    {
        return Err(invalid());
    }
    let cap = usize::try_from(meta.len().min((MAX_PEM_FILE_BYTES + 1) as u64))
        .unwrap_or(MAX_PEM_FILE_BYTES + 1);
    let mut raw = Zeroizing::new(Vec::with_capacity(cap));
    file.take((MAX_PEM_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| invalid())?;
    if raw.len() > MAX_PEM_FILE_BYTES {
        return Err(invalid());
    }
    Ok(raw)
}

pub fn prepare_tls(config: &Config) -> Result<Option<Arc<ServerConfig>>, StoreError> {
    let invalid = || StoreError::InvalidRequest;
    let (cert_path, key_path) = match (&config.tls_cert_file, &config.tls_key_file) {
        (None, None) if config.tls_client_ca_file.is_none() => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => return Err(invalid()),
    };
    let cert_bytes = read_pem_file(cert_path, false)?;
    let mut cert_reader = Cursor::new(cert_bytes.as_slice());
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certs.is_empty() {
        return Err(invalid());
    }
    let key_bytes = read_pem_file(key_path, true)?;
    let mut key_reader = Cursor::new(key_bytes.as_slice());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| invalid())?;
    let builder = if let Some(ca_path) = &config.tls_client_ca_file {
        let ca_bytes = read_pem_file(ca_path, false)?;
        let mut reader = Cursor::new(ca_bytes.as_slice());
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut reader) {
            roots
                .add(cert.map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
        }
        if roots.is_empty() {
            return Err(invalid());
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| invalid())?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut tls = builder
        .with_single_cert(certs, key)
        .map_err(|_| invalid())?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(Arc::new(tls)))
}
