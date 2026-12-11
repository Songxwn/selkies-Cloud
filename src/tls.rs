use crate::config::Config;
use axum_server::tls_rustls::RustlsConfig;
use std::path::Path;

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

pub async fn load_config(cfg: &Config) -> anyhow::Result<RustlsConfig> {
    ensure_certificate(cfg).await?;
    let config = RustlsConfig::from_pem_file(cfg.cert_path(), cfg.key_path())
        .await
        .map_err(|e| anyhow::anyhow!("loading TLS certificate: {e}"))?;
    Ok(config)
}

#[allow(dead_code)]
pub fn is_certificate(path: &Path) -> bool {
    path.is_file()
}