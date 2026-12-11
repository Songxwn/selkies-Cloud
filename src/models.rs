use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub is_admin: bool,
    pub is_active: bool,
    pub source: String,
    pub groups: Vec<String>,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub source: String,
    pub is_admin: bool,
    pub member_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub description: String,
    pub image: String,
    pub provider: String,
    pub cpu: f64,
    pub memory_mb: i64,
    pub shm_mb: i64,
    pub storage_gb: i64,
    pub gpu: bool,
    pub gpu_type: String,
    pub packages: String,
    pub wallpaper: Option<String>,
    pub timezone: String,
    pub locale: String,
    pub resolution_w: i64,
    pub resolution_h: i64,
    pub framerate: i64,
    pub selkies_json: String,
    pub env_json: String,
    pub idle_timeout_min: i64,
    pub network_mode: String,
    pub egress_json: String,
    pub persist_home: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub image: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default = "default_cpu")]
    pub cpu: f64,
    #[serde(default = "default_memory")]
    pub memory_mb: i64,
    #[serde(default = "default_shm")]
    pub shm_mb: i64,
    #[serde(default = "default_storage")]
    pub storage_gb: i64,
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub gpu_type: String,
    #[serde(default)]
    pub packages: String,
    #[serde(default)]
    pub wallpaper: Option<String>,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default)]
    pub resolution_w: i64,
    #[serde(default)]
    pub resolution_h: i64,
    #[serde(default = "default_framerate")]
    pub framerate: i64,
    #[serde(default = "default_empty_object")]
    pub selkies_json: String,
    #[serde(default = "default_empty_object")]
    pub env_json: String,
    #[serde(default = "default_idle")]
    pub idle_timeout_min: i64,
    #[serde(default = "default_network")]
    pub network_mode: String,
    #[serde(default = "default_empty_array")]
    pub egress_json: String,
    #[serde(default = "default_true")]
    pub persist_home: bool,
}

fn default_provider() -> String {
    "docker".into()
}
fn default_cpu() -> f64 {
    2.0
}
fn default_memory() -> i64 {
    4096
}
fn default_shm() -> i64 {
    2048
}
fn default_storage() -> i64 {
    20
}
fn default_timezone() -> String {
    "Asia/Shanghai".into()
}
fn default_locale() -> String {
    "zh_CN.UTF-8".into()
}
fn default_framerate() -> i64 {
    60
}
fn default_idle() -> i64 {
    30
}
fn default_network() -> String {
    "open".into()
}
fn default_true() -> bool {
    true
}
fn default_empty_object() -> String {
    "{}".into()
}
fn default_empty_array() -> String {
    "[]".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct Instance {
    pub id: String,
    pub name: String,
    pub template_id: String,
    pub template_name: String,
    pub owner_id: String,
    pub owner_name: String,
    pub provider: String,
    pub container_id: Option<String>,
    pub container_name: String,
    pub status: String,
    pub host_port: Option<u16>,
    pub upstream_port: Option<u16>,
    pub upstream: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub last_active_at: Option<String>,
    pub stopped_at: Option<String>,
    pub error: Option<String>,
    pub cpu: f64,
    pub memory_mb: i64,
    pub gpu: bool,
    pub idle_timeout_min: i64,
    pub connect_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateInstanceInput {
    pub template_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub owner_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub ip: String,
}

#[derive(Debug, Clone)]
pub struct InstanceRecord {
    pub id: String,
    pub name: String,
    pub template_id: String,
    pub owner_id: String,
    pub provider: String,
    pub container_id: Option<String>,
    pub container_name: String,
    pub status: String,
    pub host_port: Option<u16>,
    pub upstream_port: Option<u16>,
    pub upstream: Option<String>,
    pub access_token: String,
    pub wallpaper_path: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub last_active_at: Option<String>,
    pub stopped_at: Option<String>,
    pub error: Option<String>,
    pub spec_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceSpec {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub provider: String,
    pub image: String,
    pub cpu: f64,
    pub memory_mb: i64,
    pub shm_mb: i64,
    pub storage_gb: i64,
    pub gpu: bool,
    pub gpu_type: String,
    pub packages: String,
    pub env: Vec<(String, String)>,
    pub wallpaper_path: Option<String>,
    pub network_mode: String,
    pub egress: Vec<EgressRule>,
    pub persist_home: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressRule {
    pub cidr: String,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub user: User,
    pub expires_in: u64,
    pub server_name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LocalUserInput {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: String,
    pub password: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_true")]
    pub is_active: bool,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub provider: String,
    pub available: bool,
    pub version: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardSummary {
    pub instances_total: i64,
    pub instances_running: i64,
    pub users_total: i64,
    pub templates_total: i64,
    pub provider: ProviderStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectResponse {
    pub url: String,
    pub instance: Instance,
}

#[derive(Debug, Clone, Serialize)]
pub struct LdapSyncResult {
    pub ok: bool,
    pub users: usize,
    pub groups: usize,
    pub message: String,
}