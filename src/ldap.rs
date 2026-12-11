use crate::db::Db;
use crate::models::LdapSyncResult;
use anyhow::{anyhow, Context};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub enabled: bool,
    pub url: String,
    pub starttls: bool,
    pub insecure: bool,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    pub user_filter: String,
    pub group_filter: String,
    pub username_attr: String,
    pub display_name_attr: String,
    pub email_attr: String,
    pub admin_group: String,
    pub sync_interval_min: i64,
}

impl LdapConfig {
    pub fn from_db(db: &Db) -> Self {
        Self {
            enabled: db.setting_bool("ldap_enabled", false),
            url: db.setting("ldap_url", "ldap://127.0.0.1:389"),
            starttls: db.setting_bool("ldap_starttls", false),
            insecure: db.setting_bool("ldap_insecure", false),
            bind_dn: db.setting("ldap_bind_dn", ""),
            bind_password: db.setting("ldap_bind_password", ""),
            base_dn: db.setting("ldap_base_dn", ""),
            user_filter: db.setting(
                "ldap_user_filter",
                "(&(objectClass=person)(uid={username}))",
            ),
            group_filter: db.setting("ldap_group_filter", "(objectClass=group)"),
            username_attr: db.setting("ldap_username_attr", "uid"),
            display_name_attr: db.setting("ldap_display_name_attr", "cn"),
            email_attr: db.setting("ldap_email_attr", "mail"),
            admin_group: db.setting("ldap_admin_group", "Domain Admins"),
            sync_interval_min: db.setting_i64("ldap_sync_interval_min", 30),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LdapUser {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub dn: String,
    pub groups: Vec<String>,
    pub is_admin: bool,
}

pub async fn authenticate(
    cfg: &LdapConfig,
    username: &str,
    password: &str,
) -> anyhow::Result<LdapUser> {
    if !cfg.enabled {
        return Err(anyhow!("LDAP authentication is disabled"));
    }
    if username.trim().is_empty() || password.is_empty() {
        return Err(anyhow!("username and password are required"));
    }
    let settings = connection_settings(cfg);
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .context("connecting to LDAP server")?;
    tokio::spawn(async move {
        if let Err(e) = conn.drive().await {
            tracing::debug!(error = %e, "LDAP connection closed");
        }
    });

    if !cfg.bind_dn.is_empty() {
        ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
            .await?
            .success()
            .context("LDAP service account bind failed")?;
    }

    let filter = cfg
        .user_filter
        .replace("{username}", &escape_filter(username));
    let attrs = vec![
        cfg.username_attr.as_str(),
        cfg.display_name_attr.as_str(),
        cfg.email_attr.as_str(),
        "memberOf",
        "dn",
    ];
    let (entries, _result) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &filter, attrs)
        .await?
        .success()
        .context("LDAP user search failed")?;
    let entry = entries
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("user not found in LDAP"))?;
    let entry = SearchEntry::construct(entry);
    let user_dn = entry.dn.clone();

    let (conn2, mut ldap2) = LdapConnAsync::with_settings(connection_settings(cfg), &cfg.url)
        .await
        .context("connecting to LDAP server for user bind")?;
    tokio::spawn(async move {
        if let Err(e) = conn2.drive().await {
            tracing::debug!(error = %e, "LDAP user connection closed");
        }
    });
    let bind = ldap2.simple_bind(&user_dn, password).await?;
    if bind.success().is_err() {
        return Err(anyhow!("invalid LDAP credentials"));
    }

    let groups = groups_for_entry(cfg, &entry, &mut ldap)
        .await
        .unwrap_or_default();
    let is_admin = cfg
        .admin_group
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|admin| groups.iter().any(|g| g.eq_ignore_ascii_case(admin)));

    Ok(LdapUser {
        username: attr(&entry, &cfg.username_attr).unwrap_or_else(|| username.to_string()),
        display_name: attr(&entry, &cfg.display_name_attr).unwrap_or_else(|| username.to_string()),
        email: attr(&entry, &cfg.email_attr).unwrap_or_default(),
        dn: user_dn,
        groups,
        is_admin,
    })
}

pub async fn sync(db: &Db, cfg: &LdapConfig) -> anyhow::Result<LdapSyncResult> {
    if !cfg.enabled {
        return Ok(LdapSyncResult {
            ok: false,
            users: 0,
            groups: 0,
            message: "LDAP is disabled".into(),
        });
    }
    if cfg.base_dn.trim().is_empty() {
        return Err(anyhow!("LDAP base DN is empty"));
    }
    let settings = connection_settings(cfg);
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .context("connecting to LDAP server")?;
    tokio::spawn(async move {
        if let Err(e) = conn.drive().await {
            tracing::debug!(error = %e, "LDAP connection closed");
        }
    });
    if !cfg.bind_dn.is_empty() {
        ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
            .await?
            .success()
            .context("LDAP service account bind failed")?;
    }

    // Pull all groups first so both group->member and memberOf schemes work.
    let group_attrs = vec!["cn", "member", "memberUid", "description"];
    let (group_entries, _) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &cfg.group_filter, group_attrs)
        .await?
        .success()
        .context("LDAP group search failed")?;

    let mut by_dn: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_uid: HashMap<String, Vec<String>> = HashMap::new();
    let mut group_names = HashSet::new();
    for raw in group_entries {
        let entry = SearchEntry::construct(raw);
        let Some(name) = attr(&entry, "cn") else { continue };
        group_names.insert(name.clone());
        for member in entry.attrs.get("member").cloned().unwrap_or_default() {
            by_dn.entry(member.to_ascii_lowercase()).or_default().push(name.clone());
        }
        for member in entry.attrs.get("memberUid").cloned().unwrap_or_default() {
            by_uid.entry(member.to_ascii_lowercase()).or_default().push(name.clone());
        }
    }

    let user_attrs = vec![
        cfg.username_attr.as_str(),
        cfg.display_name_attr.as_str(),
        cfg.email_attr.as_str(),
        "memberOf",
    ];
    let user_sync_filter = db.setting("ldap_user_sync_filter", "(objectClass=person)");
    let (user_entries, _) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &user_sync_filter, user_attrs)
        .await?
        .success()
        .context("LDAP user enumeration failed")?;

    let mut seen = Vec::new();
    let mut imported_groups = HashSet::new();
    let mut imported_users = 0usize;
    let admin_names: Vec<&str> = cfg
        .admin_group
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    for raw in user_entries {
        let entry = SearchEntry::construct(raw);
        let Some(username) = attr(&entry, &cfg.username_attr) else {
            continue;
        };
        // objectClass=* also returns groups, computers and OUs. Keep entries
        // that expose the configured username attribute and at least one name.
        if attr(&entry, &cfg.display_name_attr).is_none() {
            continue;
        }
        let display_name = attr(&entry, &cfg.display_name_attr).unwrap_or_else(|| username.clone());
        let email = attr(&entry, &cfg.email_attr).unwrap_or_default();

        let mut groups: Vec<String> = entry
            .attrs
            .get("memberof")
            .cloned()
            .or_else(|| entry.attrs.get("memberOf").cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|dn| cn_from_dn(&dn))
            .collect();
        if let Some(g) = by_dn.get(&entry.dn.to_ascii_lowercase()) {
            groups.extend(g.clone());
        }
        if let Some(g) = by_uid.get(&username.to_ascii_lowercase()) {
            groups.extend(g.clone());
        }
        groups.sort();
        groups.dedup();
        for g in &groups {
            imported_groups.insert(g.clone());
        }
        let admin = groups
            .iter()
            .any(|g| admin_names.iter().any(|a| g.eq_ignore_ascii_case(a)))
            || group_names.contains("ldap-admins");
        seen.push(username.clone());
        db.upsert_ldap_user(&username, &display_name, &email, &groups, admin)?;
        imported_users += 1;
    }

    for g in group_names.iter().chain(imported_groups.iter()) {
        let admin = admin_names.iter().any(|a| g.eq_ignore_ascii_case(a));
        db.ensure_group(g, "ldap", admin)?;
    }
    db.deactivate_missing_ldap_users(&seen)?;
    db.audit(
        "system",
        "ldap.sync",
        "ldap",
        &format!("{} users, {} groups", imported_users, group_names.len()),
        "",
    );

    Ok(LdapSyncResult {
        ok: true,
        users: imported_users,
        groups: group_names.len(),
        message: format!(
            "同步完成：{} 个用户，{} 个组（当前搜索结果）",
            imported_users,
            group_names.len()
        ),
    })
}

pub async fn test(cfg: &LdapConfig) -> anyhow::Result<String> {
    let (conn, mut ldap) = LdapConnAsync::with_settings(connection_settings(cfg), &cfg.url)
        .await
        .context("connecting to LDAP server")?;
    tokio::spawn(async move {
        let _ = conn.drive().await;
    });
    if !cfg.bind_dn.is_empty() {
        ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
            .await?
            .success()
            .context("LDAP bind failed")?;
    }
    let (entries, _) = ldap
        .search(&cfg.base_dn, Scope::Base, "(objectClass=*)", vec!["namingContexts"])
        .await?
        .success()
        .context("LDAP base search failed")?;
    Ok(format!("连接成功，根条目数：{}", entries.len()))
}

fn connection_settings(cfg: &LdapConfig) -> LdapConnSettings {
    LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(cfg.starttls)
        .set_no_tls_verify(cfg.insecure)
}

fn attr(entry: &SearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .get(name)
        .or_else(|| entry.attrs.get(&name.to_ascii_lowercase()))
        .and_then(|v| v.first())
        .cloned()
}

async fn groups_for_entry(
    cfg: &LdapConfig,
    entry: &SearchEntry,
    ldap: &mut ldap3::Ldap,
) -> anyhow::Result<Vec<String>> {
    let username = attr(entry, &cfg.username_attr).unwrap_or_default();
    let mut groups: Vec<String> = entry
        .attrs
        .get("memberof")
        .or_else(|| entry.attrs.get("memberOf"))
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|dn| cn_from_dn(&dn))
        .collect();
    if groups.is_empty() {
        let filter = format!(
            "(&(objectClass=*)(|(member={})(memberUid={})))",
            escape_filter(&entry.dn),
            escape_filter(&username)
        );
        let (entries, _) = ldap
            .search(&cfg.base_dn, Scope::Subtree, &filter, vec!["cn"])
            .await?
            .success()?;
        for raw in entries {
            let e = SearchEntry::construct(raw);
            if let Some(cn) = attr(&e, "cn") {
                groups.push(cn);
            }
        }
    }
    groups.sort();
    groups.dedup();
    Ok(groups)
}

fn cn_from_dn(dn: &str) -> Option<String> {
    let first = dn.split(',').next()?;
    let (key, value) = first.split_once('=')?;
    if key.eq_ignore_ascii_case("cn") {
        Some(value.replace("\\,", ","))
    } else {
        None
    }
}

fn escape_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
}