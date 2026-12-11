use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub bind: String,
    pub port: u16,
    pub http_port: u16,
    pub public_host: String,
    pub admin_user: String,
    pub admin_password: String,
    pub jwt_secret_env: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_sans: Vec<String>,
    pub insecure_http: bool,
    pub docker_bin: String,
    pub docker_storage_opt: bool,
    pub kubectl_bin: String,
    pub kubeconfig: Option<PathBuf>,
    pub kube_namespace: String,
    pub default_provider: String,
    pub port_start: u16,
    pub port_end: u16,
}

impl Config {
    pub fn from_env() -> Self {
        let data_dir = std::env::var("SC_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));
        let hostname = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "localhost".to_string());
        let public_host = normalize_san(
            &std::env::var("SC_PUBLIC_HOST").unwrap_or_else(|_| "localhost".into()),
        )
        .unwrap_or_else(|| "localhost".into());
        let tls_sans = std::env::var("SC_TLS_SANS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter_map(normalize_san)
            .chain(std::iter::once("localhost".to_string()))
            .chain(std::iter::once("127.0.0.1".to_string()))
            .chain(normalize_san(&public_host))
            .chain(std::iter::once(hostname))
            .collect();

        Self {
            data_dir,
            bind: std::env::var("SC_BIND").unwrap_or_else(|_| "0.0.0.0".into()),
            port: env_u16("SC_PORT", 8443),
            http_port: env_u16("SC_HTTP_PORT", 0),
            public_host,
            admin_user: std::env::var("SC_ADMIN_USER").unwrap_or_else(|_| "admin".into()),
            admin_password: std::env::var("SC_ADMIN_PASSWORD").unwrap_or_else(|_| "admin".into()),
            jwt_secret_env: std::env::var("SC_JWT_SECRET").ok().filter(|s| !s.is_empty()),
            tls_cert: std::env::var("SC_TLS_CERT").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
            tls_key: std::env::var("SC_TLS_KEY").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
            tls_sans,
            insecure_http: env_bool("SC_INSECURE_HTTP", false),
            docker_bin: std::env::var("SC_DOCKER_BIN").unwrap_or_else(|_| "docker".into()),
            docker_storage_opt: env_bool("SC_DOCKER_STORAGE_OPT", false),
            kubectl_bin: std::env::var("SC_KUBECTL_BIN").unwrap_or_else(|_| "kubectl".into()),
            kubeconfig: std::env::var("SC_KUBECONFIG").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
            kube_namespace: std::env::var("SC_KUBE_NAMESPACE").unwrap_or_else(|_| "selkies-cloud".into()),
            default_provider: std::env::var("SC_DEFAULT_PROVIDER").unwrap_or_else(|_| "docker".into()),
            port_start: env_u16("SC_PORT_START", 20000),
            port_end: env_u16("SC_PORT_END", 40000),
        }
    }

    pub fn bind_addr(&self) -> anyhow::Result<SocketAddr> {
        let raw = format!("{}:{}", self.bind, self.port);
        raw.parse::<SocketAddr>()
            .map_err(|e| anyhow::anyhow!("invalid SC_BIND/SC_PORT ({raw}): {e}"))
    }

    pub fn public_base(&self) -> String {
        format!("https://{}:{}", self.public_host, self.port)
    }

    pub fn cert_path(&self) -> PathBuf {
        self.tls_cert
            .clone()
            .unwrap_or_else(|| self.data_dir.join("tls").join("server.crt"))
    }

    pub fn key_path(&self) -> PathBuf {
        self.tls_key
            .clone()
            .unwrap_or_else(|| self.data_dir.join("tls").join("server.key"))
    }
}

fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(default)
}

fn normalize_san(raw: &str) -> Option<String> {
    let value = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let host = value.split('/').next().unwrap_or(value).trim();
    if host.is_empty() {
        return None;
    }
    let host = if let Some(inner) = host.strip_prefix('[') {
        inner.split(']').next().unwrap_or(inner)
    } else {
        host
    };
    // A SAN is a host name or IP, never host:port.
    if host.matches(':').count() == 1 {
        if let Some((name, port)) = host.rsplit_once(':') {
            if port.parse::<u16>().is_ok() {
                return Some(name.to_string());
            }
        }
    }
    Some(host.to_string())
}