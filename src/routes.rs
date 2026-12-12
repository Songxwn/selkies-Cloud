use crate::auth::{
    clear_session_cookie, client_ip, issue_session, session_cookie, AdminUser, AuthUser,
};
use crate::db::{hash_password, verify_password};
use crate::error::{AppError, AppResult};
use crate::instances;
use crate::ldap;
use crate::models::*;
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn router() -> Router<AppState> {
    let public = Router::new()
        .route("/api/health", get(health))
        .route("/api/meta", get(meta))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout));

    let user = Router::new()
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", post(change_password))
        .route("/api/instances", get(list_instances).post(create_instance))
        .route("/api/instances/{id}", get(get_instance).delete(delete_instance))
        .route("/api/instances/{id}/logs", get(instance_logs))
        .route("/api/instances/{id}/{action}", post(instance_action))
        .route("/api/templates", get(list_templates));

    let admin = Router::new()
        .route("/api/admin/summary", get(summary))
        .route(
            "/api/admin/templates",
            get(admin_templates).post(admin_create_template),
        )
        .route(
            "/api/admin/templates/{id}",
            put(admin_update_template).delete(admin_delete_template),
        )
        .route("/api/admin/users", get(admin_users).post(admin_create_user))
        .route(
            "/api/admin/users/{id}",
            put(admin_update_user).delete(admin_delete_user),
        )
        .route("/api/admin/groups", get(admin_groups))
        .route("/api/admin/ldap/sync", post(admin_ldap_sync))
        .route("/api/admin/ldap/test", post(admin_ldap_test))
        .route("/api/admin/settings", get(admin_settings).put(admin_update_settings))
        .route("/api/admin/audit", get(admin_audit))
        .route("/api/admin/providers", get(admin_providers))
        .route(
            "/api/admin/wallpapers",
            get(admin_wallpapers).post(admin_upload_wallpaper),
        )
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024));

    Router::new()
        .merge(public)
        .merge(user)
        .merge(admin)
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "selkies-cloud",
        "version": env!("CARGO_PKG_VERSION"),
        "time": chrono::Utc::now().to_rfc3339()
    }))
}

async fn meta(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "site_name": state.db.setting("site_name", "Selkies Cloud"),
        "version": env!("CARGO_PKG_VERSION"),
        "ldap_enabled": state.db.setting_bool("ldap_enabled", false),
        "default_provider": state.db.setting("default_provider", &state.cfg.default_provider),
    }))
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<LoginRequest>,
) -> AppResult<Response> {
    let username = input.username.trim();
    if username.is_empty() || input.password.is_empty() {
        return Err(AppError::BadRequest("请输入用户名和密码".into()));
    }

    let mut user = None;
    if let Some((found, hash)) = state.db.find_user_with_hash(username)? {
        if found.source == "local" && found.is_active {
            if let Some(hash) = hash {
                if verify_password(&hash, &input.password) {
                    user = Some(found);
                }
            }
        } else if found.source == "local" && !found.is_active {
            return Err(AppError::Forbidden("账号已禁用".into()));
        }
    }

    if user.is_none() {
        let cfg = ldap::LdapConfig::from_db(&state.db);
        if cfg.enabled {
            match ldap::authenticate(&cfg, username, &input.password).await {
                Ok(ldap_user) => {
                    let id = state.db.upsert_ldap_user(
                        &ldap_user.username,
                        &ldap_user.display_name,
                        &ldap_user.email,
                        &ldap_user.groups,
                        ldap_user.is_admin,
                    )?;
                    let _ = state.db.audit(
                        &ldap_user.username,
                        "auth.ldap_login",
                        &ldap_user.dn,
                        "LDAP authentication",
                        &client_ip(&headers),
                    );
                    user = state.db.find_user_by_id(&id)?;
                }
                Err(e) => {
                    tracing::debug!(username, error = %e, "LDAP login failed");
                }
            }
        }
    }

    let user = user.ok_or_else(|| AppError::Unauthorized("用户名或密码错误".into()))?;
    if !user.is_active {
        return Err(AppError::Forbidden("账号已禁用".into()));
    }
    let (token, ttl) = issue_session(&user, &state.jwt_secret, 12)?;
    state.db.touch_login(&user.id)?;
    state.db.audit(
        &user.username,
        "auth.login",
        &user.id,
        if user.source == "ldap" { "ldap" } else { "local" },
        &client_ip(&headers),
    );
    let cookie = session_cookie(&token, ttl, !state.cfg.insecure_http);
    let body = Json(LoginResponse {
        token,
        user,
        expires_in: ttl,
        server_name: state.db.setting("site_name", "Selkies Cloud"),
    });
    Ok(([(header::SET_COOKIE, cookie)], body).into_response())
}

async fn logout(State(_state): State<AppState>) -> Response {
    (
        [(header::SET_COOKIE, clear_session_cookie())],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

async fn me(AuthUser(user): AuthUser) -> Json<User> {
    Json(user)
}

async fn change_password(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(input): Json<ChangePasswordRequest>,
) -> AppResult<Json<Value>> {
    if input.new_password.len() < 8 {
        return Err(AppError::BadRequest("新密码至少 8 个字符".into()));
    }
    if user.source != "local" {
        return Err(AppError::BadRequest(
            "LDAP/AD 用户请在目录服务中修改密码".into(),
        ));
    }
    let (_, hash) = state
        .db
        .find_user_with_hash(&user.username)?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    let hash = hash.ok_or_else(|| AppError::Internal("missing password hash".into()))?;
    if !verify_password(&hash, &input.current_password) {
        return Err(AppError::BadRequest("当前密码不正确".into()));
    }
    state.db.set_local_password(&user.id, &input.new_password)?;
    state
        .db
        .audit(&user.username, "auth.password_change", &user.id, "", "");
    Ok(Json(json!({ "ok": true })))
}

async fn list_instances(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(query): Query<HashMap<String, String>>,
) -> AppResult<Json<Vec<Instance>>> {
    let all = query
        .get("all")
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
        && user.is_admin;
    let instances = state
        .db
        .list_instances(if all { None } else { Some(&user.id) })?;
    let mut out = Vec::new();
    for inst in instances {
        if let Some(mut full) = instances::get_instance_for(&state, &inst.id)? {
            if inst.status == "running" {
                full.connect_url = inst.connect_url.clone();
            }
            out.push(full);
        }
    }
    Ok(Json(out))
}

async fn create_instance(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(input): Json<CreateInstanceInput>,
) -> AppResult<Json<Instance>> {
    let inst = instances::create_instance(&state, &user, input, &client_ip(&headers)).await?;
    Ok(Json(inst))
}

async fn get_instance(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Instance>> {
    let inst = instances::get_instance_for(&state, &id)?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    if !user.is_admin && inst.owner_id != user.id {
        return Err(AppError::Forbidden("instance belongs to another user".into()));
    }
    Ok(Json(inst))
}

async fn delete_instance(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    instances::delete_instance(&state, &user, &id, &client_ip(&headers)).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn instance_logs(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> AppResult<Json<Value>> {
    let rec = state
        .db
        .get_instance_record(&id)?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    if !user.is_admin && rec.owner_id != user.id {
        return Err(AppError::Forbidden("instance belongs to another user".into()));
    }
    let tail = query.get("tail").and_then(|v| v.parse().ok()).unwrap_or(200);
    let logs = state
        .providers
        .logs(&rec, tail)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!({ "logs": logs })))
}

async fn instance_action(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((id, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let ip = client_ip(&headers);
    match action.as_str() {
        "start" => Ok(Json(
            instances::start_instance(&state, &user, &id, &ip).await?,
        )
        .into_response()),
        "stop" => Ok(Json(instances::stop_instance(&state, &user, &id, &ip).await?).into_response()),
        "restart" => Ok(
            Json(instances::restart_instance(&state, &user, &id, &ip).await?).into_response(),
        ),
        "connect" => Ok(
            Json(instances::connect_instance(&state, &user, &id, &ip).await?).into_response(),
        ),
        _ => Err(AppError::NotFound("unknown action".into())),
    }
}

async fn list_templates(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> AppResult<Json<Vec<Template>>> {
    Ok(Json(state.db.allowed_templates(&user)?))
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TemplateUpsert {
    #[serde(flatten)]
    input: TemplateInput,
    #[serde(default)]
    groups: Vec<String>,
}

async fn admin_templates(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Vec<Value>>> {
    let templates = state.db.list_templates()?;
    let mut out = Vec::new();
    for t in templates {
        let groups = state.db.template_group_ids(&t.id)?;
        out.push(json!({ "template": t, "groups": groups }));
    }
    Ok(Json(out))
}

async fn admin_create_template(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(payload): Json<TemplateUpsert>,
) -> AppResult<Json<Template>> {
    validate_template(&state, &payload.input)?;
    let id = state.db.insert_template(&payload.input)?;
    state.db.set_template_groups(&id, &payload.groups)?;
    state
        .db
        .audit(&admin.username, "template.create", &id, &payload.input.name, "");
    let t = state
        .db
        .get_template(&id)?
        .ok_or_else(|| AppError::Internal("template disappeared".into()))?;
    Ok(Json(t))
}

async fn admin_update_template(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(payload): Json<TemplateUpsert>,
) -> AppResult<Json<Template>> {
    if state.db.get_template(&id)?.is_none() {
        return Err(AppError::NotFound("template not found".into()));
    }
    validate_template(&state, &payload.input)?;
    state.db.update_template(&id, &payload.input)?;
    state.db.set_template_groups(&id, &payload.groups)?;
    state
        .db
        .audit(&admin.username, "template.update", &id, &payload.input.name, "");
    let t = state
        .db
        .get_template(&id)?
        .ok_or_else(|| AppError::Internal("template disappeared".into()))?;
    Ok(Json(t))
}

async fn admin_delete_template(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let related: Vec<Instance> = state
        .db
        .list_instances(None)?
        .into_iter()
        .filter(|i| i.template_id == id)
        .collect();
    for inst in related {
        instances::delete_instance(&state, &admin, &inst.id, "").await?;
    }
    state.db.delete_template(&id)?;
    state.db.audit(&admin.username, "template.delete", &id, "", "");
    Ok(Json(json!({ "ok": true })))
}

async fn admin_users(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Vec<User>>> {
    Ok(Json(state.db.list_users()?))
}

async fn admin_create_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(input): Json<LocalUserInput>,
) -> AppResult<Json<User>> {
    validate_local_user(&input)?;
    if state.db.find_user_by_username(&input.username)?.is_some() {
        return Err(AppError::Conflict("用户名已存在".into()));
    }
    let user = state.db.create_local_user(&input)?;
    state
        .db
        .audit(&admin.username, "user.create", &user.id, &user.username, "");
    Ok(Json(user))
}

async fn admin_update_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(input): Json<LocalUserInput>,
) -> AppResult<Json<User>> {
    validate_local_user(&input)?;
    let target = state
        .db
        .find_user_by_id(&id)?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    if target.source != "local" {
        return Err(AppError::BadRequest(
            "LDAP/AD 用户由目录同步管理，不能在此修改".into(),
        ));
    }
    if target.id == admin.id && !input.is_admin {
        return Err(AppError::BadRequest("不能移除自己的管理员权限".into()));
    }
    if target.id == admin.id && !input.is_active {
        return Err(AppError::BadRequest("不能禁用自己的账号".into()));
    }
    state.db.update_local_user(&id, &input)?;
    state
        .db
        .audit(&admin.username, "user.update", &id, &input.username, "");
    let user = state
        .db
        .find_user_by_id(&id)?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    Ok(Json(user))
}

async fn admin_delete_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    if id == admin.id {
        return Err(AppError::BadRequest("不能删除自己的账号".into()));
    }
    let owned = state.db.list_instances(Some(&id))?;
    for inst in owned {
        instances::delete_instance(&state, &admin, &inst.id, "").await?;
    }
    state.db.delete_user(&id)?;
    state.db.audit(&admin.username, "user.delete", &id, "", "");
    Ok(Json(json!({ "ok": true })))
}

async fn admin_groups(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Vec<Group>>> {
    Ok(Json(state.db.list_groups()?))
}

async fn admin_ldap_sync(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
) -> AppResult<Json<LdapSyncResult>> {
    let cfg = ldap::LdapConfig::from_db(&state.db);
    let result = ldap::sync(&state.db, &cfg)
        .await
        .map_err(|e| AppError::Internal(format!("LDAP 同步失败: {e}")))?;
    state
        .db
        .audit(&admin.username, "ldap.sync", "ldap", &result.message, "");
    Ok(Json(result))
}

async fn admin_ldap_test(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Value>> {
    let cfg = ldap::LdapConfig::from_db(&state.db);
    let message = ldap::test(&cfg)
        .await
        .map_err(|e| AppError::BadRequest(format!("LDAP 连接失败: {e}")))?;
    Ok(Json(json!({ "ok": true, "message": message })))
}

async fn admin_settings(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Value>> {
    let mut map = serde_json::Map::new();
    for (k, v) in state.db.all_settings()? {
        if k == "jwt_secret" {
            continue;
        }
        if k == "ldap_bind_password" && !v.is_empty() {
            map.insert(k, Value::String("********".into()));
        } else {
            map.insert(k, Value::String(v));
        }
    }
    Ok(Json(Value::Object(map)))
}

async fn admin_update_settings(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(input): Json<HashMap<String, Value>>,
) -> AppResult<Json<Value>> {
    let allowed = [
        "site_name",
        "public_host",
        "desktop_basic_user",
        "default_provider",
        "docker_bin",
        "docker_storage_opt",
        "proxy_sidecar_image",
        "kubectl_bin",
        "kubeconfig",
        "kube_namespace",
        "kube_storage_class",
        "idle_timeout_min",
        "ldap_enabled",
        "ldap_url",
        "ldap_starttls",
        "ldap_insecure",
        "ldap_bind_dn",
        "ldap_bind_password",
        "ldap_base_dn",
        "ldap_user_filter",
        "ldap_user_sync_filter",
        "ldap_group_filter",
        "ldap_username_attr",
        "ldap_display_name_attr",
        "ldap_email_attr",
        "ldap_admin_group",
        "ldap_sync_interval_min",
        "acme_enabled",
        "acme_domains",
        "acme_email",
        "acme_staging",
        "acme_http_port",
        "acme_directory",
        "acme_insecure",
    ];
    for (key, value) in input {
        if !allowed.contains(&key.as_str()) {
            continue;
        }
        let text = match value {
            Value::String(s) => s,
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Null => String::new(),
            _ => return Err(AppError::BadRequest(format!("invalid value for {key}"))),
        };
        if key == "ldap_bind_password" && (text.is_empty() || text == "********") {
            continue;
        }
        state.db.set_setting(&key, &text)?;
    }
    state
        .db
        .audit(&admin.username, "settings.update", "settings", "", "");
    Ok(Json(json!({ "ok": true })))
}

async fn admin_audit(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
    Query(query): Query<HashMap<String, String>>,
) -> AppResult<Json<Vec<AuditEntry>>> {
    let limit = query
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(200)
        .clamp(1, 2000);
    Ok(Json(state.db.audit_entries(limit)?))
}

async fn admin_providers(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Vec<ProviderStatus>>> {
    Ok(Json(vec![
        state.providers.status("docker").await,
        state.providers.status("kubernetes").await,
    ]))
}

async fn admin_wallpapers(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<Vec<String>>> {
    let dir = state.cfg.data_dir.join("wallpapers");
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                out.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    out.sort();
    Ok(Json(out))
}

async fn admin_upload_wallpaper(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> AppResult<Json<Value>> {
    if body.len() > 20 * 1024 * 1024 {
        return Err(AppError::BadRequest("壁纸文件不能超过 20 MB".into()));
    }
    let raw_name = query
        .get("name")
        .ok_or_else(|| AppError::BadRequest("missing ?name=".into()))?;
    let base = std::path::Path::new(raw_name)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| AppError::BadRequest("invalid file name".into()))?;
    let ext = base.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if !["png", "jpg", "jpeg"].contains(&ext.as_str()) {
        return Err(AppError::BadRequest(
            "only png, jpg and jpeg wallpapers are supported".into(),
        ));
    }
    let dir = state.cfg.data_dir.join("wallpapers");
    std::fs::create_dir_all(&dir)?;
    let name = format!("{}-{}", uuid::Uuid::new_v4(), base);
    std::fs::write(dir.join(&name), &body)?;
    state.db.audit(
        &admin.username,
        "wallpaper.upload",
        &name,
        &format!("{} bytes", body.len()),
        "",
    );
    Ok(Json(json!({ "ok": true, "name": name })))
}

async fn summary(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> AppResult<Json<DashboardSummary>> {
    let (total, running, users, templates) = state.db.summary()?;
    Ok(Json(DashboardSummary {
        instances_total: total,
        instances_running: running,
        users_total: users,
        templates_total: templates,
        provider: state.providers.status("docker").await,
    }))
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn validate_template(state: &AppState, input: &TemplateInput) -> AppResult<()> {
    if input.name.trim().is_empty() {
        return Err(AppError::BadRequest("模板名称不能为空".into()));
    }
    if input.image.trim().is_empty() {
        return Err(AppError::BadRequest("镜像地址不能为空".into()));
    }
    if !input
        .image
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '@'))
    {
        return Err(AppError::BadRequest("镜像地址包含非法字符".into()));
    }
    if input.cpu <= 0.0 || input.cpu > 256.0 {
        return Err(AppError::BadRequest("CPU 必须在 0-256 之间".into()));
    }
    if input.memory_mb < 256 {
        return Err(AppError::BadRequest("内存至少 256 MB".into()));
    }
    if input.shm_mb < 64 {
        return Err(AppError::BadRequest("/dev/shm 至少 64 MB".into()));
    }
    if input.storage_gb < 1 {
        return Err(AppError::BadRequest("存储至少 1 GB".into()));
    }
    if input.framerate < 1 || input.framerate > 240 {
        return Err(AppError::BadRequest("帧率必须在 1-240 之间".into()));
    }
    if input.resolution_w < 0 || input.resolution_h < 0 || input.resolution_w > 16384 || input.resolution_h > 16384 {
        return Err(AppError::BadRequest("分辨率无效".into()));
    }
    if input.idle_timeout_min < 0 {
        return Err(AppError::BadRequest("空闲关机时间不能为负数（0 表示不自动关机）".into()));
    }
    if !["open", "isolated", "allowlist"].contains(&input.network_mode.as_str()) {
        return Err(AppError::BadRequest("网络模式无效".into()));
    }
    if input.network_mode == "allowlist" && input.provider != "kubernetes" && input.provider != "rke2" {
        return Err(AppError::BadRequest(
            "CIDR 出网白名单仅在 RKE2/Kubernetes 提供程序下可用".into(),
        ));
    }
    if !["docker", "kubernetes", "rke2"].contains(&input.provider.as_str()) {
        return Err(AppError::BadRequest("提供程序无效".into()));
    }
    if !input.selkies_json.trim().is_empty() {
        let value: Value = serde_json::from_str(&input.selkies_json)
            .map_err(|_| AppError::BadRequest("Selkies 自定义参数必须是 JSON 对象".into()))?;
        if !value.is_object() {
            return Err(AppError::BadRequest("Selkies 自定义参数必须是 JSON 对象".into()));
        }
    }
    if !input.env_json.trim().is_empty() {
        let value: Value = serde_json::from_str(&input.env_json)
            .map_err(|_| AppError::BadRequest("环境变量必须是 JSON 对象".into()))?;
        if !value.is_object() {
            return Err(AppError::BadRequest("环境变量必须是 JSON 对象".into()));
        }
    }
    if !input.egress_json.trim().is_empty() {
        let value: Value = serde_json::from_str(&input.egress_json)
            .map_err(|_| AppError::BadRequest("出网规则必须是 JSON 数组".into()))?;
        if !value.is_array() {
            return Err(AppError::BadRequest("出网规则必须是 JSON 数组".into()));
        }
    }
    if input
        .packages
        .chars()
        .any(|c| matches!(c, ';' | '&' | '|' | '$' | '`' | '<' | '>' | '\\' | '\'' | '"'))
    {
        return Err(AppError::BadRequest("软件包列表包含非法字符".into()));
    }
    let _ = state;
    Ok(())
}

fn validate_local_user(input: &LocalUserInput) -> AppResult<()> {
    if input.username.trim().is_empty()
        || !input
            .username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::BadRequest(
            "用户名只能包含字母、数字、点、下划线和连字符".into(),
        ));
    }
    if input.username.len() > 64 {
        return Err(AppError::BadRequest("用户名过长".into()));
    }
    if let Some(p) = input.password.as_ref().filter(|p| !p.is_empty()) {
        if p.len() < 8 {
            return Err(AppError::BadRequest("密码至少 8 个字符".into()));
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn normalize_password(password: &str) -> AppResult<String> {
    if password.len() < 8 {
        Err(AppError::BadRequest("密码至少 8 个字符".into()))
    } else {
        Ok(hash_password(password)?)
    }
}

pub fn status_code_for(err: &AppError) -> StatusCode {
    err.status()
}