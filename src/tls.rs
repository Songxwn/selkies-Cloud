use crate::config::Config;
use crate::db::Db;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use rustls_acme::caches::DirCache;
use rustls_acme::{AcmeConfig, EventOk, UseChallenge};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use futures_util::StreamExt;

pub async fn ensure_certificate(cfg: &Config) -> anyhow::Result<()> {
    let cert = cfg.cert_path();
    let key = cfg.key_path();
    if cert.exists() && key.exists() {
        return Ok(());
    }
    if cert.exists() != key.exists() {
        anyhow::bail!(
            "only one of TLS certificate/key exists ({} / {}); provide both or neither",
            cert.display(),
            key.display()
        );
    }
    if let Some(parent) = cert.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = key.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut sans: Vec<String> = cfg.tls_sans.clone();
    sans.sort();
    sans.dedup();
    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|e| anyhow::anyhow!("generating self-signed certificate: {e}"))?;
    std::fs::write(&cert, certified.cert.pem())?;
    std::fs::write(&key, certified.key_pair.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644));
    }
    tracing::info!(
        cert = %cert.display(),
        key = %key.display(),
        "generated self-signed TLS certificate"
    );
    Ok(())
}

pub async fn load_config(cfg: &Config, db: &Db) -> anyhow::Result<RustlsConfig> {
    if cfg.tls_cert.is_some() || cfg.tls_key.is_some() {
        tracing::info!("using TLS certificate/key from SC_TLS_CERT / SC_TLS_KEY");
        return static_config(cfg).await;
    }
    if db.setting_bool("acme_enabled", false) {
        match acme_config(cfg, db).await {
            Ok(config) => return Ok(config),
            Err(e) => {
                tracing::error!(error = %e, "ACME certificate acquisition failed; falling back to self-signed TLS");
            }
        }
    }
    static_config(cfg).await
}

async fn static_config(cfg: &Config) -> anyhow::Result<RustlsConfig> {
    ensure_certificate(cfg).await?;
    let config = RustlsConfig::from_pem_file(cfg.cert_path(), cfg.key_path())
        .await
        .map_err(|e| anyhow::anyhow!("loading TLS certificate: {e}"))?;
    Ok(config)
}

async fn acme_config(cfg: &Config, db: &Db) -> anyhow::Result<RustlsConfig> {
    let mut domains: Vec<String> = db
        .setting("acme_domains", "")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_domain)
        .filter(|s| !s.is_empty())
        .collect();
    if domains.is_empty() {
        let host = normalize_domain(&db.setting("public_host", &cfg.public_host));
        if !host.is_empty() && host != "localhost" && host != "127.0.0.1" {
            domains.push(host);
        }
    }
    if domains.is_empty() {
        anyhow::bail!("ACME is enabled but acme_domains is empty");
    }
    let email = db.setting("acme_email", "");
    let staging = db.setting_bool("acme_staging", true);
    let directory = db.setting("acme_directory", "");
    let insecure = db.setting_bool("acme_insecure", false);
    let http_port = db
        .setting_i64("acme_http_port", 80)
        .clamp(1, 65535) as u16;
    let cache_dir = cfg.data_dir.join("acme");
    std::fs::create_dir_all(&cache_dir)?;

    tracing::info!(
        domains = %domains.join(","),
        staging,
        http_port,
        "starting ACME HTTP-01 certificate acquisition"
    );

    let client_config = acme_client_config(insecure)?;
    let mut builder = AcmeConfig::new_with_client_config(domains.clone(), client_config)
        .cache_option(Some(DirCache::new(cache_dir)))
        .challenge_type(UseChallenge::Http01);
    builder = if directory.trim().is_empty() {
        builder.directory_lets_encrypt(!staging)
    } else {
        builder.directory(directory.trim())
    };
    if !email.trim().is_empty() {
        builder = builder.contact(vec![format!("mailto:{}", email.trim())]);
    }
    let state = builder.state();
    let resolver = state.resolver();
    let challenge_service = state.http01_challenge_tower_service();

    let challenge_app = Router::new()
        .route_service(
            "/.well-known/acme-challenge/{challenge_token}",
            challenge_service,
        )
        .fallback(get(|| async { (StatusCode::NOT_FOUND, "not found") }));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", http_port))
        .await
        .map_err(|e| anyhow::anyhow!("binding ACME HTTP-01 challenge port {http_port}: {e}"))?;
    let challenge_task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, challenge_app.into_make_service()).await {
            tracing::error!(error = %e, "ACME HTTP-01 challenge server stopped");
        }
    });

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let acme_task = tokio::spawn(async move {
        let mut state = state;
        let mut ready_tx = Some(ready_tx);
        while let Some(event) = state.next().await {
            match event {
                Ok(EventOk::DeployedCachedCert) => {
                    tracing::info!("ACME certificate loaded from cache");
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                }
                Ok(EventOk::DeployedNewCert) => {
                    tracing::info!("ACME certificate issued successfully");
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                }
                Ok(other) => tracing::debug!(event = ?other, "ACME event"),
                Err(e) => tracing::warn!(error = %e, "ACME error"),
            }
        }
    });

    // The first order can take a few seconds. Keep the control plane from accepting
    // TLS with an empty resolver while it is in flight, but do not block startup forever.
    let acquired = tokio::time::timeout(Duration::from_secs(90), ready_rx)
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    if !acquired {
        acme_task.abort();
        challenge_task.abort();
        anyhow::bail!(
            "ACME did not obtain a certificate within 90 seconds; check DNS, port {http_port} reachability, and logs"
        );
    }

    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(server_config)))
}

fn normalize_domain(raw: &str) -> String {
    let host = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_end_matches('/');
    if host.matches(':').count() == 1 {
        if let Some((name, port)) = host.rsplit_once(':') {
            if port.parse::<u16>().is_ok() {
                return name.to_ascii_lowercase();
            }
        }
    }
    host.to_ascii_lowercase()
}

fn acme_client_config(insecure: bool) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let config = if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(dead_code)]
pub fn is_certificate(path: &Path) -> bool {
    path.is_file()
}