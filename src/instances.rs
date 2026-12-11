use crate::auth::issue_desktop_ticket;
use crate::error::{AppError, AppResult};
use crate::models::*;
use crate::state::AppState;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::net::TcpListener;
use std::path::Path;
use uuid::Uuid;

pub async fn create_instance(
    state: &AppState,
    user: &User,
    input: CreateInstanceInput,
    ip: &str,
) -> AppResult<Instance> {
    let template = state
        .db
        .get_template(&input.template_id)?
        .ok_or_else(|| AppError::NotFound("template not found".into()))?;
    if !state.db.can_use_template(user, &template.id)? {
        return Err(AppError::Forbidden(
            "you are not allowed to use this template".into(),
        ));
    }
    let owner_id = if user.is_admin {
        input.owner_id.unwrap_or_else(|| user.id.clone())
    } else {
        user.id.clone()
    };
    let owner = state
        .db
        .find_user_by_id(&owner_id)?
        .ok_or_else(|| AppError::BadRequest("owner not found".into()))?;
    if !owner.is_active {
        return Err(AppError::BadRequest("owner account is disabled".into()));
    }

    let id = Uuid::new_v4().to_string();
    let short = id.replace('-', "");
    let container_name = format!("sc-{}", &short[..12]);
    let name = input
        .name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}-{}",
                template.name,
                Utc::now().format("%m%d-%H%M")
            )
        });
    let access_token = random_token(24);
    let host_port = allocate_port(state, &[])?;
    let upstream_port = allocate_port(state, &[host_port])?;
    let spec = build_spec(state, &template, &owner, &id, &name, &access_token)?;
    let now = chrono::Utc::now().to_rfc3339();

    let rec = InstanceRecord {
        id: id.clone(),
        name: name.clone(),
        template_id: template.id.clone(),
        owner_id: owner.id.clone(),
        provider: template.provider.clone(),
        container_id: None,
        container_name: container_name.clone(),
        status: "creating".into(),
        host_port: Some(host_port),
        upstream_port: Some(upstream_port),
        upstream: None,
        access_token,
        wallpaper_path: spec.wallpaper_path.clone(),
        created_at: now.clone(),
        started_at: None,
        last_active_at: None,
        stopped_at: None,
        error: None,
        spec_json: serde_json::to_string(&spec).unwrap_or_else(|_| "{}".into()),
    };
    state.db.insert_instance(&rec)?;
    state.db.audit(
        &user.username,
        "instance.create",
        &id,
        &format!("template={} provider={}", template.name, template.provider),
        ip,
    );

    match start_inner(state, &rec, &spec, true).await {
        Ok(_) => {}
        Err(e) => {
            let _ = state.providers.remove(&rec).await;
            state
                .db
                .update_instance_status(&id, "error", Some(&e.to_string()))?;
            return Err(AppError::Internal(format!(
                "desktop instance created but failed to start: {e}"
            )));
        }
    }
    get_instance_for(state, &id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::Internal("instance disappeared".into()))
}

pub async fn start_instance(state: &AppState, user: &User, id: &str, ip: &str) -> AppResult<Instance> {
    let rec = load_record_authorized(state, user, id)?;
    let spec = parse_spec(&rec)?;
    if rec.status == "running" {
        ensure_proxy(state, &rec, rec.host_port.unwrap_or(0)).await?;
        return get_instance_for(state, id)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .ok_or_else(|| AppError::NotFound("instance not found".into()));
    }
    start_inner(state, &rec, &spec, false).await?;
    state
        .db
        .audit(&user.username, "instance.start", id, "", ip);
    get_instance_for(state, id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))
}

pub async fn stop_instance(state: &AppState, user: &User, id: &str, ip: &str) -> AppResult<Instance> {
    let rec = load_record_authorized(state, user, id)?;
    stop_inner(state, &rec).await?;
    state
        .db
        .audit(&user.username, "instance.stop", id, "", ip);
    get_instance_for(state, id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))
}

pub async fn restart_instance(
    state: &AppState,
    user: &User,
    id: &str,
    ip: &str,
) -> AppResult<Instance> {
    let rec = load_record_authorized(state, user, id)?;
    let spec = parse_spec(&rec)?;
    state.proxies.stop(&rec.id).await;
    state.activity.forget(&rec.id).await;
    state
        .db
        .update_instance_status(&rec.id, "restarting", None)?;
    let host_port = rec.host_port.unwrap_or_else(|| allocate_port(state, &[]).unwrap_or(20000));
    let upstream_port = rec
        .upstream_port
        .unwrap_or_else(|| allocate_port(state, &[host_port]).unwrap_or(20001));
    let runtime = state
        .providers
        .restart(&rec, &spec, host_port, upstream_port)
        .await
        .map_err(|e| {
            let _ = state
                .db
                .update_instance_status(&rec.id, "error", Some(&e.to_string()));
            AppError::Internal(format!("restart failed: {e}"))
        })?;
    state
        .db
        .update_instance_runtime(
            &rec.id,
            runtime.container_id.as_deref(),
            Some(&runtime.upstream),
            Some(runtime.host_port),
            runtime.upstream_port,
        )
        .map_err(|e| AppError::Internal(e.to_string()))?;
    state
        .db
        .mark_started(&rec.id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let rec2 = state
        .db
        .get_instance_record(&rec.id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    ensure_proxy(state, &rec2, runtime.host_port).await?;
    state
        .db
        .audit(&user.username, "instance.restart", id, "", ip);
    get_instance_for(state, id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))
}

pub async fn delete_instance(state: &AppState, user: &User, id: &str, ip: &str) -> AppResult<()> {
    let rec = load_record_authorized(state, user, id)?;
    state.proxies.stop(&rec.id).await;
    state.activity.forget(&rec.id).await;
    let _ = state.providers.remove(&rec).await;
    state.db.delete_instance_record(&rec.id)?;
    state
        .db
        .audit(&user.username, "instance.delete", id, "", ip);
    Ok(())
}

pub async fn connect_instance(
    state: &AppState,
    user: &User,
    id: &str,
    ip: &str,
) -> AppResult<ConnectResponse> {
    let inst = load_instance_authorized(state, user, id)?;
    if inst.status != "running" {
        start_instance(state, user, id, ip).await?;
    }
    let rec = state
        .db
        .get_instance_record(id)?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    let host_port = rec
        .host_port
        .ok_or_else(|| AppError::Internal("instance has no proxy port".into()))?;
    ensure_proxy(state, &rec, host_port).await?;
    let ticket = issue_desktop_ticket(&user.id, &user.username, id, &state.jwt_secret, 120)?;
    let host = public_host(state);
    let url = format!("https://{host}:{host_port}/?ticket={ticket}");
    state
        .db
        .touch_instance(id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    state
        .db
        .audit(&user.username, "instance.connect", id, "", ip);
    let instance = get_instance_for(state, id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    Ok(ConnectResponse { url, instance })
}

async fn start_inner(
    state: &AppState,
    rec: &InstanceRecord,
    spec: &InstanceSpec,
    creating: bool,
) -> AppResult<()> {
    state
        .db
        .update_instance_status(&rec.id, "starting", None)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let host_port = rec
        .host_port
        .unwrap_or_else(|| allocate_port(state, &[]).unwrap_or(20000));
    let upstream_port = rec
        .upstream_port
        .unwrap_or_else(|| allocate_port(state, &[host_port]).unwrap_or(20001));
    let runtime = if creating {
        state
            .providers
            .create(rec, spec, host_port, upstream_port)
            .await
    } else {
        state
            .providers
            .start(rec, spec, host_port, upstream_port)
            .await
    }
    .map_err(|e| {
        let _ = state
            .db
            .update_instance_status(&rec.id, "error", Some(&e.to_string()));
        AppError::Internal(format!("starting desktop: {e}"))
    })?;
    state
        .db
        .update_instance_runtime(
            &rec.id,
            runtime.container_id.as_deref(),
            Some(&runtime.upstream),
            Some(runtime.host_port),
            runtime.upstream_port,
        )
        .map_err(|e| AppError::Internal(e.to_string()))?;
    state
        .db
        .mark_started(&rec.id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let updated = state
        .db
        .get_instance_record(&rec.id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    ensure_proxy(state, &updated, runtime.host_port).await?;
    Ok(())
}

async fn stop_inner(state: &AppState, rec: &InstanceRecord) -> AppResult<()> {
    state.proxies.stop(&rec.id).await;
    state.activity.forget(&rec.id).await;
    state
        .db
        .update_instance_status(&rec.id, "stopping", None)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    state.providers.stop(rec).await.map_err(|e| {
        let _ = state
            .db
            .update_instance_status(&rec.id, "error", Some(&e.to_string()));
        AppError::Internal(format!("stopping desktop: {e}"))
    })?;
    state
        .db
        .mark_stopped(&rec.id, "stopped")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

async fn ensure_proxy(state: &AppState, rec: &InstanceRecord, host_port: u16) -> AppResult<()> {
    if host_port == 0 {
        return Err(AppError::Internal("invalid desktop proxy port".into()));
    }
    state
        .proxies
        .ensure(
            rec,
            state.tls.clone(),
            state.jwt_secret.clone(),
            state.db.clone(),
            state.activity.clone(),
            &state.cfg.bind,
            host_port,
        )
        .await
        .map_err(|e| AppError::Internal(format!("starting desktop proxy: {e}")))
}

pub async fn recover_running(state: &AppState) {
    let instances = match state.db.list_running_instances() {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "could not list running instances for recovery");
            return;
        }
    };
    for inst in instances {
        let Ok(Some(rec)) = state.db.get_instance_record(&inst.id) else {
            continue;
        };
        let Ok(spec) = parse_spec(&rec) else {
            continue;
        };
        let phase = state.providers.inspect_status(&rec).await.unwrap_or_default();
        let is_running = matches!(phase.as_str(), "running" | "Running");
        if !is_running {
            let _ = state.db.mark_stopped(&rec.id, "stopped");
            continue;
        }
        let host_port = rec.host_port.unwrap_or(20000);
        let upstream_port = rec.upstream_port.unwrap_or(20001);
        match state
            .providers
            .resume(&rec, &spec, host_port, upstream_port)
            .await
        {
            Ok(runtime) => {
                let _ = state.db.update_instance_runtime(
                    &rec.id,
                    runtime.container_id.as_deref(),
                    Some(&runtime.upstream),
                    Some(runtime.host_port),
                    runtime.upstream_port,
                );
                let updated = state.db.get_instance_record(&rec.id).ok().flatten();
                if let Some(updated) = updated {
                    if let Err(e) = ensure_proxy(state, &updated, runtime.host_port).await {
                        tracing::warn!(instance = %rec.id, error = %e, "could not restore desktop proxy");
                    }
                }
            }
            Err(e) => {
                tracing::warn!(instance = %rec.id, error = %e, "could not resume instance");
                let _ = state.db.update_instance_status(&rec.id, "error", Some(&e.to_string()));
            }
        }
    }
}

pub async fn reap_idle(state: &AppState) {
    let instances = match state.db.list_running_instances() {
        Ok(v) => v,
        Err(_) => return,
    };
    let now = Utc::now();
    for inst in instances {
        let timeout = state
            .db
            .setting_i64("idle_timeout_min", 0)
            .max(inst.idle_timeout_min);
        if timeout <= 0 {
            continue;
        }
        let active = state.activity.active(&inst.id).await;
        if active > 0 {
            continue;
        }
        let last = state
            .activity
            .last_active(&inst.id)
            .await
            .or_else(|| parse_time(inst.last_active_at.as_deref()))
            .or_else(|| parse_time(inst.started_at.as_deref()));
        let Some(last) = last else { continue };
        if now - last > Duration::minutes(timeout) {
            tracing::info!(instance = %inst.id, timeout, "stopping idle desktop");
            if let Ok(Some(rec)) = state.db.get_instance_record(&inst.id) {
                let _ = stop_inner(state, &rec).await;
                state.db.audit(
                    "system",
                    "instance.idle_stop",
                    &inst.id,
                    &format!("idle for more than {timeout} minutes"),
                    "",
                );
            }
        }
    }
}

fn parse_spec(rec: &InstanceRecord) -> AppResult<InstanceSpec> {
    serde_json::from_str(&rec.spec_json)
        .map_err(|e| AppError::Internal(format!("stored instance specification is invalid: {e}")))
}

fn load_record_authorized(
    state: &AppState,
    user: &User,
    id: &str,
) -> AppResult<InstanceRecord> {
    let rec = state
        .db
        .get_instance_record(id)?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    if !user.is_admin && rec.owner_id != user.id {
        return Err(AppError::Forbidden("instance belongs to another user".into()));
    }
    Ok(rec)
}

fn load_instance_authorized(state: &AppState, user: &User, id: &str) -> AppResult<Instance> {
    let inst = get_instance_for(state, id)?
        .ok_or_else(|| AppError::NotFound("instance not found".into()))?;
    if !user.is_admin && inst.owner_id != user.id {
        return Err(AppError::Forbidden("instance belongs to another user".into()));
    }
    Ok(inst)
}

pub fn get_instance_for(state: &AppState, id: &str) -> anyhow::Result<Option<Instance>> {
    let Some(mut inst) = state.db.get_instance(id)? else {
        return Ok(None);
    };
    if inst.status == "running" {
        if let Some(port) = state.db.get_instance_record(id)?.and_then(|r| r.host_port) {
            let host = public_host(state);
            inst.connect_url = Some(format!("https://{host}:{port}/"));
        }
    }
    Ok(Some(inst))
}

fn public_host(state: &AppState) -> String {
    let raw = state.db.setting("public_host", &state.cfg.public_host);
    let host = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .split('/')
        .next()
        .unwrap_or("localhost");
    // Accept "cloud.example.com:8443" as a host setting and drop the UI port:
    // each desktop uses its own port.
    if let Some((name, port)) = host.rsplit_once(':') {
        if !name.contains(':') && port.parse::<u16>().is_ok() {
            return name.to_string();
        }
    }
    host.to_string()
}

fn allocate_port(state: &AppState, exclude: &[u16]) -> AppResult<u16> {
    let start = state.cfg.port_start.max(1024);
    let end = state.cfg.port_end.max(start + 10);
    let mut used: HashSet<u16> = HashSet::new();
    for i in state.db.list_instances(None).unwrap_or_default() {
        if let Some(p) = i.host_port {
            used.insert(p);
        }
        if let Some(p) = i.upstream_port {
            used.insert(p);
        }
    }
    for p in exclude {
        used.insert(*p);
    }
    let mut rng = rand::thread_rng();
    for _ in 0..300 {
        let port = rng.gen_range(start..=end);
        if used.contains(&port) {
            continue;
        }
        if TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(AppError::Internal(
        "could not allocate a free port for the desktop proxy".into(),
    ))
}

fn build_spec(
    state: &AppState,
    template: &Template,
    owner: &User,
    instance_id: &str,
    instance_name: &str,
    access_token: &str,
) -> AppResult<InstanceSpec> {
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    merge_json_env(&mut env, &template.env_json);
    merge_json_env(&mut env, &template.selkies_json);

    let site_name = state.db.setting("site_name", "Selkies Cloud");
    let desktop_title = format!("{site_name} / {instance_name}");
    let core = [
        ("SELKIES_ENABLE_HTTPS", "false".to_string()),
        ("SELKIES_PORT", "8080".to_string()),
        ("SELKIES_MODE", "websockets".to_string()),
        ("SELKIES_ENABLE_DUAL_MODE", "false".to_string()),
        ("SELKIES_ENABLE_INTERNAL_TURN", "false".to_string()),
        ("SELKIES_BASIC_AUTH_USER", state.db.setting("desktop_basic_user", "selkies")),
        ("SELKIES_BASIC_AUTH_PASSWORD", access_token.to_string()),
        ("PASSWD", access_token.to_string()),
        ("SELKIES_UI_TITLE", desktop_title),
        ("SELKIES_ENABLE_SHARING", "false".to_string()),
        ("SELKIES_ENABLE_SHARED", "false".to_string()),
        ("SELKIES_ENABLE_COLLAB", "false".to_string()),
        ("SELKIES_ENABLE_PLAYER2", "false".to_string()),
        ("SELKIES_ENABLE_PLAYER3", "false".to_string()),
        ("SELKIES_ENABLE_PLAYER4", "false".to_string()),
        ("SELKIES_COMMAND_ENABLED", "false".to_string()),
        ("SELKIES_QUARANTINE_XDG", "off".to_string()),
        ("SELKIES_DESKTOP", "true".to_string()),
        ("TZ", template.timezone.clone()),
        ("LANG", template.locale.clone()),
        ("LC_ALL", template.locale.clone()),
        ("LANGUAGE", format!("{}:{}", template.locale, "en_US:en")),
        ("SELKIES_FRAMERATE", template.framerate.to_string()),
    ];
    for (k, v) in core {
        env.insert(k.into(), v);
    }
    if template.resolution_w > 0 && template.resolution_h > 0 {
        env.insert("SELKIES_MANUAL_RESOLUTION".into(), "true".into());
        env.insert("SELKIES_MANUAL_WIDTH".into(), template.resolution_w.to_string());
        env.insert("SELKIES_MANUAL_HEIGHT".into(), template.resolution_h.to_string());
    }
    env.insert("SC_OWNER".into(), owner.username.clone());
    env.insert("SC_INSTANCE_NAME".into(), instance_name.to_string());

    let packages = sanitize_packages(&template.packages);
    let wallpaper_path = template.wallpaper.as_ref().and_then(|name| {
        let base = Path::new(name).file_name()?.to_string_lossy().to_string();
        let allowed = ["png", "jpg", "jpeg"];
        let ext = base.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if !allowed.contains(&ext.as_str()) {
            return None;
        }
        let path = state.cfg.data_dir.join("wallpapers").join(base);
        path.is_file().then(|| path.display().to_string())
    });
    if wallpaper_path.is_some() {
        env.insert(
            "SELKIES_DESKTOP_WALLPAPER".into(),
            "~/.config/selkies-desktop/wallpaper.png".into(),
        );
        env.insert("SELKIES_DESKTOP_WALLPAPER_MODE".into(), "fill".into());
    }
    let lang_code = template
        .locale
        .split(['.', '_'])
        .next()
        .unwrap_or("en")
        .to_string();
    env.insert("SELKIES_DESKTOP_LANGUAGE".into(), lang_code);

    let network_mode = match template.network_mode.as_str() {
        "open" | "isolated" | "allowlist" => template.network_mode.clone(),
        _ => "open".to_string(),
    };
    let egress: Vec<EgressRule> =
        serde_json::from_str(&template.egress_json).unwrap_or_default();
    if network_mode == "allowlist" && egress.is_empty() {
        return Err(AppError::BadRequest(
            "egress allowlist mode needs at least one CIDR rule".into(),
        ));
    }

    Ok(InstanceSpec {
        id: instance_id.to_string(),
        name: instance_name.to_string(),
        owner_id: owner.id.clone(),
        provider: template.provider.clone(),
        image: template.image.clone(),
        cpu: template.cpu,
        memory_mb: template.memory_mb,
        shm_mb: template.shm_mb,
        storage_gb: template.storage_gb,
        gpu: template.gpu,
        gpu_type: if template.gpu_type.is_empty() {
            "nvidia".into()
        } else {
            template.gpu_type.clone()
        },
        packages,
        env: env.into_iter().collect(),
        wallpaper_path,
        network_mode,
        egress,
        persist_home: template.persist_home,
    })
}

fn merge_json_env(env: &mut BTreeMap<String, String>, json: &str) {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(json) else {
        return;
    };
    for (key, value) in map {
        if !safe_env_key(&key) {
            continue;
        }
        let value = match value {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        env.insert(key, value);
    }
}

fn safe_env_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 128 {
        return false;
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return false;
    }
    key.starts_with("SELKIES_")
        || key.starts_with("NVIDIA_")
        || key.starts_with("QT_")
        || key.starts_with("XDG_")
        || key == "TZ"
        || key == "LANG"
        || key == "LANGUAGE"
        || key.starts_with("LC_")
        || key == "PASSWD"
        || key.starts_with("SC_")
}

fn sanitize_packages(raw: &str) -> String {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            !p.starts_with('-')
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | ':'))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn random_token(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    rand::thread_rng().fill(&mut data[..]);
    hex::encode(data)
}

fn parse_time(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
}