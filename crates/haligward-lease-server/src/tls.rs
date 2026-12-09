//! Fail-closed TLS 1.3 configuration, optionally requiring client certificates.
#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use zeroize::Zeroizing;

use crate::config::ServerConfig as Config;
use crate::store_api::StoreError;

const MAX_PEM_FILE_BYTES: usize = 256 * 1024;

/// Installs AWS-LC as the process-wide default `rustls` crypto provider if none is installed.
/// Transitive HTTP/SDK crates enable `ring` alongside `aws_lc_rs`, so any connector calling
/// `rustls::ClientConfig::builder()` (such as SealLink SDK's webpki registry resolver) would
/// panic unless a default provider is explicitly selected first.
pub fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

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
    ensure_crypto_provider();
    let invalid = || StoreError::InvalidRequest;
    let (cert_path, key_path) = match (&config.tls_cert_file, &config.tls_key_file) {
        (None, None) if config.tls_client_ca_file.is_none() => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => return Err(invalid()),
    };
    let cert_bytes = read_pem_file(cert_path, false)?;
    let certs = CertificateDer::pem_slice_iter(cert_bytes.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certs.is_empty() {
        return Err(invalid());
    }
    let key_bytes = read_pem_file(key_path, true)?;
    let key = PrivateKeyDer::from_pem_slice(key_bytes.as_slice()).map_err(|_| invalid())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| invalid())?;
    let builder = if let Some(ca_path) = &config.tls_client_ca_file {
        let ca_bytes = read_pem_file(ca_path, false)?;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_bytes.as_slice()) {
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
