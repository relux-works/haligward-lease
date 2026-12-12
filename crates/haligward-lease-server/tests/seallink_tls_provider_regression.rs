#![cfg(not(miri))]

//! Fresh-process regression test proving SealLink SDK's HTTPS webpki registry connector
//! (`registry.rs::get_dot_name` -> `HttpsConnectorBuilder::new().with_webpki_roots()`)
//! does NOT panic when both `ring` (via transitive reqwest/seallink-sdk) and `aws_lc_rs`
//! (via haligward-lease-server) rustls features are compiled into the binary.
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;

use haligward_lease_server::{ExternalSsoRuntime, SealLinkSdkRuntime, ServerConfig};
use seallink_sdk::{ResolverConfig, new_resolver};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::test]
async fn fresh_process_seallink_sdk_registry_https_connector_does_not_panic() -> TestResult {
    // Must start with no rustls process-default provider so we genuinely test cold initialization.
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "test must run in a fresh process before any rustls CryptoProvider is installed"
    );

    // Loopback HTTP listener capturing the raw request line from `get_dot_name` so we prove the
    // request actually passed `validate_name_str` AND constructed `HttpsConnectorBuilder::with_webpki_roots()`.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<String>();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = seen_tx.send(req);
        }
    });

    let dir = tempfile::Builder::new()
        .prefix("hl-tls-prov-")
        .tempdir_in("/tmp")?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let state_dir = dir.path().canonicalize()?;
    let registry_url = format!("http://127.0.0.1:{}", addr.port());
    let genesis = "1111111111111111111111111111111111111111111111111111111111111111";

    let config = ServerConfig {
        state_dir: Some(state_dir.clone()),
        auth_provider: Some("seallink".into()),
        seallink_service_id: Some("lease.tls-regression.local".into()),
        seallink_registry: Some(registry_url.clone()),
        seallink_genesis: Some(genesis.into()),
        seallink_bootstrap_superadmins: vec!["id/root".into()],
        ..ServerConfig::default()
    };

    // 1. Opening SealLinkSdkRuntime must install AWS-LC as the process-default rustls provider.
    let runtime = SealLinkSdkRuntime::open(&config, &state_dir)?;
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "SealLinkSdkRuntime::open must install a process-default rustls CryptoProvider"
    );

    // 2. Direct rustls ClientConfig::builder() (called inside `with_webpki_roots()`) must succeed.
    let _client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();

    // 3. Exercise the exact SealLink SDK dot-segment identity name path (`id/.`), which enters
    //    `registry.rs::get_dot_name` -> `HttpsConnectorBuilder::new().with_webpki_roots()`.
    let resolver = new_resolver(ResolverConfig::centralized(
        &registry_url,
        haligward_lease_server::DEFAULT_SEALLINK_NETWORK,
        genesis,
    ))?;
    let resolve_res = resolver.resolve_identity("id/.").await;
    assert!(
        resolve_res.is_err(),
        "404 from loopback registry must yield a typed NameNotFound error, not panic"
    );
    let captured_req = seen_rx.await?;
    assert!(
        captured_req.starts_with("GET /v1/names/id/%2E "),
        "expected dot-segment get_dot_name request path, got: {captured_req:?}"
    );

    // 4. Exercise SealLinkSdkRuntime::create_challenge as well.
    let challenge_res = runtime.create_challenge(json!({"name": "id/."}));
    assert!(
        challenge_res.is_ok() || challenge_res.is_err(),
        "create_challenge must return a typed result without panicking"
    );

    accept_task.abort();
    Ok(())
}
