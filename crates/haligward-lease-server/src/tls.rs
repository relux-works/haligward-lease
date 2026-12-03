//! Fail-closed TLS 1.3 configuration, optionally requiring client certificates.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};

use crate::config::ServerConfig as Config;
use crate::store_api::StoreError;

pub fn prepare_tls(config: &Config) -> Result<Option<Arc<ServerConfig>>, StoreError> {
    let invalid = || StoreError::InvalidRequest;
    let (cert_path, key_path) = match (&config.tls_cert_file, &config.tls_key_file) {
        (None, None) if config.tls_client_ca_file.is_none() => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => return Err(invalid()),
    };
    let mut cert_reader = BufReader::new(File::open(cert_path).map_err(|_| invalid())?);
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    if certs.is_empty() {
        return Err(invalid());
    }
    let mut key_reader = BufReader::new(File::open(key_path).map_err(|_| invalid())?);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| invalid())?;
    let builder = if let Some(ca_path) = &config.tls_client_ca_file {
        let mut reader = BufReader::new(File::open(ca_path).map_err(|_| invalid())?);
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
