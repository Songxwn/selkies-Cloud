mod auth;
mod config;
mod db;
mod error;
mod gateway;
mod instances;
mod ldap;
mod models;
mod provider;
mod routes;
mod state;
mod tls;

use crate::config::Config;
use crate::db::Db;
use crate::models::{TemplateInput, User};
use crate::state::AppState;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{any, get};
use axum::Router;
use include_dir::{include_dir, Dir};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

static WEB: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/web");

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("selkies_cloud=info,tower_http=warn")),
        )
        .init();

    let cfg = Arc::new(Config::from_env());
    std::fs::create_dir_all(&cfg.data_dir)?;
    let db = Db::open(&cfg.data_dir.join("selkies-cloud.db"))?;
    seed_settings(&cfg, &db)?;
    db.seed_admin(&cfg.admin_user, &cfg.admin_password)?;
    if cfg.admin_password == "admin" {
        tracing::warn!(
            "SC_ADMIN_PASSWORD is using the default value; change it immediately in production"
        );
    }
    seed_templates(&cfg, &db)?;

    let jwt_secret = match cfg.jwt_secret_env.clone().or_else(|| {
        db.get_setting("jwt_secret")
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
    }) {
        Some(secret) => secret,
        None => {
            let secret = uuid::Uuid::new_v4().to_string() + &uuid::Uuid::new_v4().to_string();
            db.set_setting("jwt_secret", &secret)?;
            secret
        }
    };

    let tls_config = tls::load_config(&cfg, &db).await?;
    let providers = Arc::new(provider::Providers::new(cfg.clone(), db.clone()));
    let activity = Arc::new(state::ActivityTracker::default());
    let gateway_http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()?;
    let state = AppState {
        cfg: cfg.clone(),
        db: db.clone(),
        jwt_secret: Arc::new(jwt_secret.into_bytes()),
        providers: providers.clone(),
        activity: activity.clone(),
        tls: tls_config.clone(),
        gateway_http,
        started_at: chrono::Utc::now(),
    };

    let recovery_state = state.clone();
    tokio::spawn(async move {
        if tokio::time::timeout(
            Duration::from_secs(120),
            instances::recover_running(&recovery_state),
        )
        .await
        .is_err()
        {
            tracing::warn!("instance recovery timed out; control plane remains available");
        }
    });
    spawn_reaper(state.clone());
    spawn_ldap_sync(state.clone());

    let app = routes::router()
        .route("/", get(index))
        .route("/favicon.svg", get(favicon))
        .route("/d", get(desktop_redirect))
        .route("/d/", get(desktop_redirect))
        .route("/d/{*rest}", any(gateway::handler))
        .fallback(get(static_fallback))
        .with_state(state.clone());

    let addr = cfg.bind_addr()?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        addr = %addr,
        data = %cfg.data_dir.display(),
        provider = %db.setting("default_provider", &cfg.default_provider),
        "Selkies Cloud starting"
    );
    if let Ok(ip) = public_ip_hint() {
        tracing::info!("open https://{ip}:{} (accept the self-signed certificate)", cfg.port);
    }

    if cfg.http_port > 0 {
        let http_addr: SocketAddr = format!("{}:{}", cfg.bind, cfg.http_port)
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid SC_HTTP_PORT: {e}"))?;
        let redirect_state = state.clone();
        tokio::spawn(async move {
            let router = Router::new()
                .fallback(redirect_https)
                .with_state(redirect_state);
            if let Err(e) = axum_server::bind(http_addr)
                .serve(router.into_make_service())
                .await
            {
                tracing::error!(error = %e, "HTTP redirect listener failed");
            }
        });
        tracing::info!("HTTP -> HTTPS redirect listening on {http_addr}");
    }

    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("shutting down");
            shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
        }
    });

    tracing::info!(addr = %addr, "control plane TLS listener starting");
    axum_server::bind_rustls(addr, tls_config)
        .handle(handle)
        .serve(app.into_make_service())
        .await?;

    Ok(())
}

async fn index() -> Response {
    match WEB.get_file("index.html") {
        Some(file) => Html(file.contents_utf8().unwrap_or("").to_string()).into_response(),
        None => (StatusCode::NOT_FOUND, "web/index.html missing").into_response(),
    }
}

async fn desktop_redirect() -> Redirect {
    Redirect::to("/")
}

async fn favicon() -> Response {
    let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#12203f"/><path d="M14 42c4-2 6-9 10-11 5-3 8 8 13 5 4-3 6-10 13-9" fill="none" stroke="#5eead4" stroke-width="5" stroke-linecap="round"/><circle cx="20" cy="22" r="5" fill="#8bd450"/></svg>"##;
    (
        [(header::CONTENT_TYPE, "image/svg+xml")],
        svg.to_string(),
    )
        .into_response()
}

async fn static_fallback(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    if let Some(file) = WEB.get_file(path) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        return (
            [(header::CONTENT_TYPE, mime.as_ref())],
            file.contents().to_vec(),
        )
            .into_response();
    }
    // Single-page app: return the shell for browser routes.
    index().await
}

async fn redirect_https(State(state): State<AppState>, headers: HeaderMap, uri: Uri) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let host = host
        .rsplit_once(':')
        .map(|(h, _)| h)
        .filter(|h| !h.is_empty())
        .unwrap_or(host);
    let path = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    Redirect::permanent(&format!(
        "https://{host}:{}{path}",
        state.cfg.port
    ))
    .into_response()
}

fn seed_settings(cfg: &Config, db: &Db) -> anyhow::Result<()> {
    let defaults = [
        ("site_name", "Selkies Cloud".to_string()),
        ("public_host", cfg.public_host.clone()),
        ("desktop_basic_user", "selkies".to_string()),
        ("default_provider", cfg.default_provider.clone()),
        ("docker_bin", cfg.docker_bin.clone()),
        (
            "docker_storage_opt",
            cfg.docker_storage_opt.to_string(),
        ),
        (
            "proxy_sidecar_image",
            "alpine/socat:latest".to_string(),
        ),
        ("kubectl_bin", cfg.kubectl_bin.clone()),
        (
            "kubeconfig",
            cfg.kubeconfig
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        ),
        ("kube_namespace", cfg.kube_namespace.clone()),
        ("kube_storage_class", String::new()),
        ("idle_timeout_min", "0".to_string()),
        ("ldap_enabled", "false".to_string()),
        ("ldap_url", "ldap://127.0.0.1:389".to_string()),
        ("ldap_starttls", "false".to_string()),
        ("ldap_insecure", "false".to_string()),
        ("ldap_bind_dn", String::new()),
        ("ldap_bind_password", String::new()),
        ("ldap_base_dn", String::new()),
        (
            "ldap_user_filter",
            "(&(objectClass=person)(uid={username}))".to_string(),
        ),
        (
            "ldap_user_sync_filter",
            "(objectClass=person)".to_string(),
        ),
        ("ldap_group_filter", "(objectClass=group)".to_string()),
        ("ldap_username_attr", "uid".to_string()),
        ("ldap_display_name_attr", "cn".to_string()),
        ("ldap_email_attr", "mail".to_string()),
        ("ldap_admin_group", "Domain Admins".to_string()),
        ("ldap_sync_interval_min", "30".to_string()),
        (
            "acme_enabled",
            std::env::var("SC_ACME_ENABLED").unwrap_or_else(|_| "false".into()),
        ),
        (
            "acme_domains",
            std::env::var("SC_ACME_DOMAINS").unwrap_or_default(),
        ),
        (
            "acme_email",
            std::env::var("SC_ACME_EMAIL").unwrap_or_default(),
        ),
        (
            "acme_staging",
            std::env::var("SC_ACME_STAGING").unwrap_or_else(|_| "true".into()),
        ),
        (
            "acme_http_port",
            std::env::var("SC_ACME_HTTP_PORT").unwrap_or_else(|_| "80".into()),
        ),
        (
            "acme_directory",
            std::env::var("SC_ACME_DIRECTORY").unwrap_or_default(),
        ),
        (
            "acme_insecure",
            std::env::var("SC_ACME_INSECURE").unwrap_or_else(|_| "false".into()),
        ),
    ];
    for (k, v) in defaults {
        db.seed_setting(k, &v)?;
    }
    Ok(())
}

fn seed_templates(cfg: &Config, db: &Db) -> anyhow::Result<()> {
    if !db.list_templates()?.is_empty() {
        return Ok(());
    }
    let base = TemplateInput {
        name: "Ubuntu 26.04 Desktop".into(),
        description: "Selkies 官方 Ubuntu 桌面，CPU 软件编码，适合通用办公与开发。".into(),
        image: "ghcr.io/selkies-project/selkies/desktop:main-ubuntu26.04".into(),
        provider: cfg.default_provider.clone(),
        cpu: 2.0,
        memory_mb: 4096,
        shm_mb: 2048,
        storage_gb: 20,
        gpu: false,
        gpu_type: String::new(),
        packages: String::new(),
        wallpaper: None,
        timezone: "Asia/Shanghai".into(),
        locale: "zh_CN.UTF-8".into(),
        resolution_w: 0,
        resolution_h: 0,
        framerate: 60,
        selkies_json: "{\"SELKIES_ENCODER\":\"h264enc\"}".into(),
        env_json: "{}".into(),
        idle_timeout_min: 0,
        network_mode: "open".into(),
        egress_json: "[]".into(),
        persist_home: true,
    };
    db.insert_template(&base)?;

    let mut gpu = base.clone();
    gpu.name = "Ubuntu 26.04 GPU Desktop".into();
    gpu.description = "NVIDIA GPU 加速桌面，使用 NVENC 硬件编码。".into();
    gpu.gpu = true;
    gpu.gpu_type = "nvidia".into();
    gpu.cpu = 4.0;
    gpu.memory_mb = 8192;
    gpu.shm_mb = 4096;
    db.insert_template(&gpu)?;

    let mut isolated = base.clone();
    isolated.name = "Debian Trixie Isolated Desktop".into();
    isolated.description = "RKE2 网络隔离桌面，仅允许 DNS，适合安全隔离场景。".into();
    isolated.image = "ghcr.io/selkies-project/selkies/desktop:main-debiantrixie".into();
    isolated.provider = "kubernetes".into();
    isolated.network_mode = "isolated".into();
    db.insert_template(&isolated)?;
    Ok(())
}

fn spawn_reaper(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        loop {
            ticker.tick().await;
            instances::reap_idle(&state).await;
        }
    });
}

fn spawn_ldap_sync(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        loop {
            let cfg = ldap::LdapConfig::from_db(&state.db);
            if cfg.enabled {
                match ldap::sync(&state.db, &cfg).await {
                    Ok(result) => tracing::info!(
                        users = result.users,
                        groups = result.groups,
                        "LDAP background sync completed"
                    ),
                    Err(e) => tracing::warn!(error = %e, "LDAP background sync failed"),
                }
            }
            let minutes = cfg.sync_interval_min.clamp(5, 24 * 60);
            tokio::time::sleep(Duration::from_secs(minutes as u64 * 60)).await;
        }
    });
}

fn public_ip_hint() -> anyhow::Result<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("8.8.8.8:80")?;
    Ok(socket.local_addr()?.ip().to_string())
}

#[allow(dead_code)]
fn current_user_name(user: &User) -> String {
    user.username.clone()
}