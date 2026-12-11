use crate::models::*;
use anyhow::Context;
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use chrono::Utc;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::path::Path;
use uuid::Uuid;

pub type Pool = r2d2::Pool<SqliteConnectionManager>;

const SCHEMA: &str = include_str!("../migrations.sql");

#[derive(Clone)]
pub struct Db {
    pub pool: Pool,
}

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let manager = SqliteConnectionManager::file(path).with_init(|c| {
            c.execute_batch(
                "PRAGMA journal_mode=WAL;\n\
                 PRAGMA foreign_keys=ON;\n\
                 PRAGMA busy_timeout=5000;\n\
                 PRAGMA synchronous=NORMAL;",
            )
        });
        let pool = r2d2::Pool::builder()
            .max_size(12)
            .build(manager)
            .context("opening sqlite database")?;
        let db = Self { pool };
        db.migrate()?;
        Ok(db)
    }

    fn conn(&self) -> anyhow::Result<r2d2::PooledConnection<SqliteConnectionManager>> {
        self.pool.get().context("getting database connection")
    }

    fn migrate(&self) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute_batch(SCHEMA)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Settings
    // ------------------------------------------------------------------

    pub fn seed_setting(&self, key: &str, value: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO NOTHING",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> anyhow::Result<Option<String>> {
        let conn = self.conn()?;
        let value = conn
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| {
                r.get::<_, String>(0)
            })
            .optional()?;
        Ok(value)
    }

    pub fn setting(&self, key: &str, default: &str) -> String {
        self.get_setting(key)
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_string())
    }

    pub fn setting_bool(&self, key: &str, default: bool) -> bool {
        self.get_setting(key)
            .ok()
            .flatten()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(default)
    }

    pub fn setting_i64(&self, key: &str, default: i64) -> i64 {
        self.get_setting(key)
            .ok()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn all_settings(&self) -> anyhow::Result<Vec<(String, String)>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT key, value FROM settings ORDER BY key")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------------
    // Users & groups
    // ------------------------------------------------------------------

    pub fn seed_admin(&self, username: &str, password: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        let exists: Option<String> = conn
            .query_row("SELECT id FROM users WHERE username = ?1", params![username], |r| r.get(0))
            .optional()?;
        if exists.is_none() {
            let hash = hash_password(password)?;
            conn.execute(
                "INSERT INTO users(id, username, display_name, email, password_hash, source, is_admin, is_active, created_at)
                 VALUES(?1, ?2, ?3, '', ?4, 'local', 1, 1, ?5)",
                params![
                    Uuid::new_v4().to_string(),
                    username,
                    "Administrator",
                    hash,
                    now()
                ],
            )?;
            tracing::warn!(username = %username, "seeded initial local administrator");
        }
        Ok(())
    }

    pub fn find_user_by_username(&self, username: &str) -> anyhow::Result<Option<User>> {
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT id, username, COALESCE(display_name,''), COALESCE(email,''), is_admin,
                        is_active, source, created_at, last_login_at
                 FROM users WHERE lower(username) = lower(?1)",
                params![username],
                user_row,
            )
            .optional()?;
        match row {
            Some(mut user) => {
                user.groups = self.groups_for_user(&user.id)?;
                Ok(Some(user))
            }
            None => Ok(None),
        }
    }

    pub fn find_user_by_id(&self, id: &str) -> anyhow::Result<Option<User>> {
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT id, username, COALESCE(display_name,''), COALESCE(email,''), is_admin,
                        is_active, source, created_at, last_login_at
                 FROM users WHERE id = ?1",
                params![id],
                user_row,
            )
            .optional()?;
        match row {
            Some(mut user) => {
                user.groups = self.groups_for_user(&user.id)?;
                Ok(Some(user))
            }
            None => Ok(None),
        }
    }

    pub fn find_user_with_hash(
        &self,
        username: &str,
    ) -> anyhow::Result<Option<(User, Option<String>)>> {
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT id, username, COALESCE(display_name,''), COALESCE(email,''), is_admin,
                        is_active, source, created_at, last_login_at, password_hash
                 FROM users WHERE lower(username) = lower(?1)",
                params![username],
                |r| {
                    let user = user_row(r)?;
                    let hash: Option<String> = r.get(9)?;
                    Ok((user, hash))
                },
            )
            .optional()?;
        match row {
            Some((mut user, hash)) => {
                user.groups = self.groups_for_user(&user.id)?;
                Ok(Some((user, hash)))
            }
            None => Ok(None),
        }
    }

    pub fn list_users(&self) -> anyhow::Result<Vec<User>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, username, COALESCE(display_name,''), COALESCE(email,''), is_admin,
                    is_active, source, created_at, last_login_at
             FROM users ORDER BY username",
        )?;
        let mut rows = stmt
            .query_map([], user_row)?
            .collect::<Result<Vec<_>, _>>()?;
        for user in &mut rows {
            user.groups = self.groups_for_user(&user.id)?;
        }
        Ok(rows)
    }

    pub fn create_local_user(&self, input: &LocalUserInput) -> anyhow::Result<User> {
        let password = input
            .password
            .clone()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let hash = hash_password(&password)?;
        let id = Uuid::new_v4().to_string();
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO users(id, username, display_name, email, password_hash, source, is_admin, is_active, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, 'local', ?6, ?7, ?8)",
            params![
                id,
                input.username.trim(),
                input.display_name.trim(),
                input.email.trim(),
                hash,
                input.is_admin as i64,
                input.is_active as i64,
                now()
            ],
        )?;
        drop(conn);
        self.set_user_group_names(&id, &input.groups, "local")?;
        self.find_user_by_id(&id)?.context("user disappeared after creation")
    }

    pub fn update_local_user(&self, id: &str, input: &LocalUserInput) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE users SET display_name = ?1, email = ?2, is_admin = ?3, is_active = ?4
             WHERE id = ?5 AND source = 'local'",
            params![
                input.display_name.trim(),
                input.email.trim(),
                input.is_admin as i64,
                input.is_active as i64,
                id
            ],
        )?;
        if let Some(password) = input.password.as_ref().filter(|p| !p.is_empty()) {
            let hash = hash_password(password)?;
            conn.execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2 AND source = 'local'",
                params![hash, id],
            )?;
        }
        drop(conn);
        self.set_user_group_names(id, &input.groups, "local")?;
        Ok(())
    }

    pub fn set_local_password(&self, id: &str, password: &str) -> anyhow::Result<()> {
        let hash = hash_password(password)?;
        let conn = self.conn()?;
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2 AND source = 'local'",
            params![hash, id],
        )?;
        Ok(())
    }

    pub fn delete_user(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM users WHERE id = ?1 AND source = 'local'", params![id])?;
        Ok(())
    }

    pub fn touch_login(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
            params![now(), id],
        )?;
        Ok(())
    }

    pub fn groups_for_user(&self, user_id: &str) -> anyhow::Result<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT g.name FROM groups g JOIN user_groups ug ON ug.group_id = g.id
             WHERE ug.user_id = ?1 ORDER BY g.name",
        )?;
        let names = stmt
            .query_map(params![user_id], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    }

    pub fn list_groups(&self) -> anyhow::Result<Vec<Group>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT g.id, g.name, COALESCE(g.description,''), g.source, g.is_admin,
                    (SELECT COUNT(*) FROM user_groups ug WHERE ug.group_id = g.id), g.created_at
             FROM groups g ORDER BY g.name",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Group {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    description: r.get(2)?,
                    source: r.get(3)?,
                    is_admin: r.get::<_, i64>(4)? != 0,
                    member_count: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn ensure_group(&self, name: &str, source: &str, is_admin: bool) -> anyhow::Result<String> {
        let conn = self.conn()?;
        let existing: Option<String> = conn
            .query_row("SELECT id FROM groups WHERE name = ?1", params![name], |r| r.get(0))
            .optional()?;
        if let Some(id) = existing {
            if is_admin {
                conn.execute("UPDATE groups SET is_admin = 1 WHERE id = ?1", params![id])?;
            }
            return Ok(id);
        }
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO groups(id, name, description, source, is_admin, created_at)
             VALUES(?1, ?2, '', ?3, ?4, ?5)",
            params![id, name, source, is_admin as i64, now()],
        )?;
        Ok(id)
    }

    pub fn set_user_group_names(
        &self,
        user_id: &str,
        names: &[String],
        source: &str,
    ) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM user_groups WHERE user_id = ?1", params![user_id])?;
        for name in names {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let id = self.ensure_group(name, source, false)?;
            conn.execute(
                "INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?1, ?2)",
                params![user_id, id],
            )?;
        }
        Ok(())
    }

    pub fn set_user_group_ids(&self, user_id: &str, ids: &[String]) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM user_groups WHERE user_id = ?1", params![user_id])?;
        for id in ids {
            conn.execute(
                "INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES(?1, ?2)",
                params![user_id, id],
            )?;
        }
        Ok(())
    }

    pub fn upsert_ldap_user(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
        group_names: &[String],
        admin: bool,
    ) -> anyhow::Result<String> {
        let conn = self.conn()?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM users WHERE lower(username) = lower(?1)",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => {
                conn.execute(
                    "UPDATE users SET display_name = ?1, email = ?2, source = 'ldap',
                            is_active = 1, is_admin = ?3 WHERE id = ?4",
                    params![display_name, email, admin as i64, id],
                )?;
                id
            }
            None => {
                let id = Uuid::new_v4().to_string();
                conn.execute(
                    "INSERT INTO users(id, username, display_name, email, password_hash, source, is_admin, is_active, created_at)
                     VALUES(?1, ?2, ?3, ?4, NULL, 'ldap', ?5, 1, ?6)",
                    params![id, username, display_name, email, admin as i64, now()],
                )?;
                id
            }
        };
        drop(conn);
        self.set_user_group_names(&id, group_names, "ldap")?;
        if admin {
            let _ = self.ensure_group("ldap-admins", "ldap", true);
        }
        Ok(id)
    }

    pub fn deactivate_missing_ldap_users(&self, keep_usernames: &[String]) -> anyhow::Result<()> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT id, username FROM users WHERE source = 'ldap'")?;
        let users = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        for (id, username) in users {
            if !keep_usernames.iter().any(|u| u.eq_ignore_ascii_case(&username)) {
                conn.execute("UPDATE users SET is_active = 0 WHERE id = ?1", params![id])?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Templates
    // ------------------------------------------------------------------

    pub fn list_templates(&self) -> anyhow::Result<Vec<Template>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, COALESCE(description,''), image, provider, cpu, memory_mb, shm_mb,
                    storage_gb, gpu, COALESCE(gpu_type,''), COALESCE(packages,''), wallpaper,
                    COALESCE(timezone,'UTC'), COALESCE(locale,'en_US.UTF-8'), resolution_w,
                    resolution_h, framerate, COALESCE(selkies_json,'{}'), COALESCE(env_json,'{}'),
                    idle_timeout_min, COALESCE(network_mode,'open'), COALESCE(egress_json,'[]'),
                    persist_home, created_at, updated_at
             FROM templates ORDER BY name",
        )?;
        let rows = stmt
            .query_map([], template_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_template(&self, id: &str) -> anyhow::Result<Option<Template>> {
        let conn = self.conn()?;
        let t = conn
            .query_row(
                "SELECT id, name, COALESCE(description,''), image, provider, cpu, memory_mb, shm_mb,
                        storage_gb, gpu, COALESCE(gpu_type,''), COALESCE(packages,''), wallpaper,
                        COALESCE(timezone,'UTC'), COALESCE(locale,'en_US.UTF-8'), resolution_w,
                        resolution_h, framerate, COALESCE(selkies_json,'{}'), COALESCE(env_json,'{}'),
                        idle_timeout_min, COALESCE(network_mode,'open'), COALESCE(egress_json,'[]'),
                        persist_home, created_at, updated_at
                 FROM templates WHERE id = ?1",
                params![id],
                template_row,
            )
            .optional()?;
        Ok(t)
    }

    pub fn insert_template(&self, input: &TemplateInput) -> anyhow::Result<String> {
        let id = Uuid::new_v4().to_string();
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO templates(id, name, description, image, provider, cpu, memory_mb, shm_mb,
             storage_gb, gpu, gpu_type, packages, wallpaper, timezone, locale, resolution_w,
             resolution_h, framerate, selkies_json, env_json, idle_timeout_min, network_mode,
             egress_json, persist_home, created_at, updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?25)",
            params![
                id,
                input.name.trim(),
                input.description.trim(),
                input.image.trim(),
                input.provider,
                input.cpu,
                input.memory_mb,
                input.shm_mb,
                input.storage_gb,
                input.gpu as i64,
                input.gpu_type,
                input.packages,
                input.wallpaper,
                input.timezone,
                input.locale,
                input.resolution_w,
                input.resolution_h,
                input.framerate,
                input.selkies_json,
                input.env_json,
                input.idle_timeout_min,
                input.network_mode,
                input.egress_json,
                input.persist_home as i64,
                now()
            ],
        )?;
        Ok(id)
    }

    pub fn update_template(&self, id: &str, input: &TemplateInput) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE templates SET name=?1, description=?2, image=?3, provider=?4, cpu=?5,
             memory_mb=?6, shm_mb=?7, storage_gb=?8, gpu=?9, gpu_type=?10, packages=?11,
             wallpaper=?12, timezone=?13, locale=?14, resolution_w=?15, resolution_h=?16,
             framerate=?17, selkies_json=?18, env_json=?19, idle_timeout_min=?20,
             network_mode=?21, egress_json=?22, persist_home=?23, updated_at=?24
             WHERE id=?25",
            params![
                input.name.trim(),
                input.description.trim(),
                input.image.trim(),
                input.provider,
                input.cpu,
                input.memory_mb,
                input.shm_mb,
                input.storage_gb,
                input.gpu as i64,
                input.gpu_type,
                input.packages,
                input.wallpaper,
                input.timezone,
                input.locale,
                input.resolution_w,
                input.resolution_h,
                input.framerate,
                input.selkies_json,
                input.env_json,
                input.idle_timeout_min,
                input.network_mode,
                input.egress_json,
                input.persist_home as i64,
                now(),
                id
            ],
        )?;
        Ok(())
    }

    pub fn delete_template(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM templates WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn set_template_groups(&self, template_id: &str, group_ids: &[String]) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM template_groups WHERE template_id = ?1",
            params![template_id],
        )?;
        for gid in group_ids {
            conn.execute(
                "INSERT OR IGNORE INTO template_groups(template_id, group_id) VALUES(?1, ?2)",
                params![template_id, gid],
            )?;
        }
        Ok(())
    }

    pub fn template_group_ids(&self, template_id: &str) -> anyhow::Result<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare("SELECT group_id FROM template_groups WHERE template_id = ?1")?;
        let ids = stmt
            .query_map(params![template_id], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    pub fn can_use_template(&self, user: &User, template_id: &str) -> anyhow::Result<bool> {
        if user.is_admin {
            return Ok(true);
        }
        let conn = self.conn()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM templates WHERE id = ?1",
            params![template_id],
            |r| r.get(0),
        )?;
        if count == 0 {
            return Ok(false);
        }
        let restrictions: i64 = conn.query_row(
            "SELECT COUNT(*) FROM template_groups WHERE template_id = ?1",
            params![template_id],
            |r| r.get(0),
        )?;
        if restrictions == 0 {
            return Ok(true);
        }
        let allowed: i64 = conn.query_row(
            "SELECT COUNT(*) FROM template_groups tg
             JOIN user_groups ug ON ug.group_id = tg.group_id
             WHERE tg.template_id = ?1 AND ug.user_id = ?2",
            params![template_id, user.id],
            |r| r.get(0),
        )?;
        Ok(allowed > 0)
    }

    pub fn allowed_templates(&self, user: &User) -> anyhow::Result<Vec<Template>> {
        let all = self.list_templates()?;
        if user.is_admin {
            return Ok(all);
        }
        let mut out = Vec::new();
        for t in all {
            if self.can_use_template(user, &t.id)? {
                out.push(t);
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Instances
    // ------------------------------------------------------------------

    pub fn insert_instance(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO instances(id, name, template_id, owner_id, provider, container_id,
             container_name, status, host_port, upstream_port, upstream, access_token,
             wallpaper_path, created_at, started_at, last_active_at, stopped_at, error, spec_json)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            params![
                rec.id,
                rec.name,
                rec.template_id,
                rec.owner_id,
                rec.provider,
                rec.container_id,
                rec.container_name,
                rec.status,
                rec.host_port,
                rec.upstream_port,
                rec.upstream,
                rec.access_token,
                rec.wallpaper_path,
                rec.created_at,
                rec.started_at,
                rec.last_active_at,
                rec.stopped_at,
                rec.error,
                rec.spec_json
            ],
        )?;
        Ok(())
    }

    pub fn get_instance(&self, id: &str) -> anyhow::Result<Option<Instance>> {
        let conn = self.conn()?;
        let instance = conn
            .query_row(
                "SELECT i.id, i.name, i.template_id, COALESCE(t.name,'(deleted template)'),
                        i.owner_id, COALESCE(u.username,'(deleted)'), i.provider,
                        i.container_id, i.container_name, i.status, i.host_port, i.upstream_port,
                        i.upstream, i.created_at, i.started_at, i.last_active_at, i.stopped_at,
                        i.error, COALESCE(t.cpu,0), COALESCE(t.memory_mb,0), COALESCE(t.gpu,0),
                        COALESCE(t.idle_timeout_min,30)
                 FROM instances i
                 LEFT JOIN templates t ON t.id = i.template_id
                 LEFT JOIN users u ON u.id = i.owner_id
                 WHERE i.id = ?1",
                params![id],
                instance_row,
            )
            .optional()?;
        Ok(instance)
    }

    pub fn get_instance_record(&self, id: &str) -> anyhow::Result<Option<InstanceRecord>> {
        let conn = self.conn()?;
        let rec = conn
            .query_row(
                "SELECT id, name, template_id, owner_id, provider, container_id, container_name,
                        status, host_port, upstream_port, upstream, access_token, wallpaper_path,
                        created_at, started_at, last_active_at, stopped_at, error, spec_json
                 FROM instances WHERE id = ?1",
                params![id],
                instance_record_row,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn list_instances(&self, owner: Option<&str>) -> anyhow::Result<Vec<Instance>> {
        let conn = self.conn()?;
        let sql = "SELECT i.id, i.name, i.template_id, COALESCE(t.name,'(deleted template)'),
                          i.owner_id, COALESCE(u.username,'(deleted)'), i.provider,
                          i.container_id, i.container_name, i.status, i.host_port, i.upstream_port,
                          i.upstream, i.created_at, i.started_at, i.last_active_at, i.stopped_at,
                          i.error, COALESCE(t.cpu,0), COALESCE(t.memory_mb,0), COALESCE(t.gpu,0),
                          COALESCE(t.idle_timeout_min,30)
                   FROM instances i
                   LEFT JOIN templates t ON t.id = i.template_id
                   LEFT JOIN users u ON u.id = i.owner_id";
        let mut out = Vec::new();
        if let Some(owner) = owner {
            let mut stmt = conn.prepare(&format!("{sql} WHERE i.owner_id = ?1 ORDER BY i.created_at DESC"))?;
            let rows = stmt.query_map(params![owner], instance_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(&format!("{sql} ORDER BY i.created_at DESC"))?;
            let rows = stmt.query_map([], instance_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn list_running_instances(&self) -> anyhow::Result<Vec<Instance>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT i.id, i.name, i.template_id, COALESCE(t.name,'(deleted template)'),
                    i.owner_id, COALESCE(u.username,'(deleted)'), i.provider,
                    i.container_id, i.container_name, i.status, i.host_port, i.upstream_port,
                    i.upstream, i.created_at, i.started_at, i.last_active_at, i.stopped_at,
                    i.error, COALESCE(t.cpu,0), COALESCE(t.memory_mb,0), COALESCE(t.gpu,0),
                    COALESCE(t.idle_timeout_min,30)
             FROM instances i
             LEFT JOIN templates t ON t.id = i.template_id
             LEFT JOIN users u ON u.id = i.owner_id
             WHERE i.status IN ('running','starting','restarting')",
        )?;
        let rows = stmt
            .query_map([], instance_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn update_instance_status(
        &self,
        id: &str,
        status: &str,
        error: Option<&str>,
    ) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE instances SET status = ?1, error = ?2 WHERE id = ?3",
            params![status, error, id],
        )?;
        Ok(())
    }

    pub fn update_instance_runtime(
        &self,
        id: &str,
        container_id: Option<&str>,
        upstream: Option<&str>,
        host_port: Option<u16>,
        upstream_port: Option<u16>,
    ) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE instances SET container_id = COALESCE(?1, container_id),
                    upstream = ?2, host_port = COALESCE(?3, host_port),
                    upstream_port = COALESCE(?4, upstream_port)
             WHERE id = ?5",
            params![container_id, upstream, host_port, upstream_port, id],
        )?;
        Ok(())
    }

    pub fn mark_started(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE instances SET status='running', started_at=?1, last_active_at=?1,
                    stopped_at=NULL, error=NULL WHERE id=?2",
            params![now(), id],
        )?;
        Ok(())
    }

    pub fn mark_stopped(&self, id: &str, status: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE instances SET status=?1, stopped_at=?2, upstream=NULL WHERE id=?3",
            params![status, now(), id],
        )?;
        Ok(())
    }

    pub fn touch_instance(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE instances SET last_active_at=?1 WHERE id=?2",
            params![now(), id],
        )?;
        Ok(())
    }

    pub fn delete_instance_record(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM instances WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn summary(&self) -> anyhow::Result<(i64, i64, i64, i64)> {
        let conn = self.conn()?;
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM instances", [], |r| r.get(0))?;
        let running: i64 = conn.query_row(
            "SELECT COUNT(*) FROM instances WHERE status='running'",
            [],
            |r| r.get(0),
        )?;
        let users: i64 = conn.query_row("SELECT COUNT(*) FROM users WHERE is_active=1", [], |r| r.get(0))?;
        let templates: i64 = conn.query_row("SELECT COUNT(*) FROM templates", [], |r| r.get(0))?;
        Ok((total, running, users, templates))
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: &str) {
        if let Ok(conn) = self.conn() {
            let _ = conn.execute(
                "INSERT INTO audit_log(ts, actor, action, target, detail, ip)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![now(), actor, action, target, detail, ip],
            );
        }
    }

    pub fn audit_entries(&self, limit: i64) -> anyhow::Result<Vec<AuditEntry>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, ts, actor, action, target, detail, ip
             FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail: r.get(5)?,
                    ip: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

fn now() -> String {
    Utc::now().to_rfc3339()
}

fn user_row(r: &Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        display_name: r.get(2)?,
        email: r.get(3)?,
        is_admin: r.get::<_, i64>(4)? != 0,
        is_active: r.get::<_, i64>(5)? != 0,
        source: r.get(6)?,
        created_at: r.get(7)?,
        last_login_at: r.get(8)?,
        groups: Vec::new(),
    })
}

fn template_row(r: &Row<'_>) -> rusqlite::Result<Template> {
    Ok(Template {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        image: r.get(3)?,
        provider: r.get(4)?,
        cpu: r.get(5)?,
        memory_mb: r.get(6)?,
        shm_mb: r.get(7)?,
        storage_gb: r.get(8)?,
        gpu: r.get::<_, i64>(9)? != 0,
        gpu_type: r.get(10)?,
        packages: r.get(11)?,
        wallpaper: r.get(12)?,
        timezone: r.get(13)?,
        locale: r.get(14)?,
        resolution_w: r.get(15)?,
        resolution_h: r.get(16)?,
        framerate: r.get(17)?,
        selkies_json: r.get(18)?,
        env_json: r.get(19)?,
        idle_timeout_min: r.get(20)?,
        network_mode: r.get(21)?,
        egress_json: r.get(22)?,
        persist_home: r.get::<_, i64>(23)? != 0,
        created_at: r.get(24)?,
        updated_at: r.get(25)?,
    })
}

fn instance_row(r: &Row<'_>) -> rusqlite::Result<Instance> {
    Ok(Instance {
        id: r.get(0)?,
        name: r.get(1)?,
        template_id: r.get(2)?,
        template_name: r.get(3)?,
        owner_id: r.get(4)?,
        owner_name: r.get(5)?,
        provider: r.get(6)?,
        container_id: r.get(7)?,
        container_name: r.get(8)?,
        status: r.get(9)?,
        host_port: r.get::<_, Option<i64>>(10)?.map(|v| v as u16),
        upstream_port: r.get::<_, Option<i64>>(11)?.map(|v| v as u16),
        upstream: r.get(12)?,
        created_at: r.get(13)?,
        started_at: r.get(14)?,
        last_active_at: r.get(15)?,
        stopped_at: r.get(16)?,
        error: r.get(17)?,
        cpu: r.get(18)?,
        memory_mb: r.get(19)?,
        gpu: r.get::<_, i64>(20)? != 0,
        idle_timeout_min: r.get(21)?,
        connect_url: None,
    })
}

fn instance_record_row(r: &Row<'_>) -> rusqlite::Result<InstanceRecord> {
    Ok(InstanceRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        template_id: r.get(2)?,
        owner_id: r.get(3)?,
        provider: r.get(4)?,
        container_id: r.get(5)?,
        container_name: r.get(6)?,
        status: r.get(7)?,
        host_port: r.get::<_, Option<i64>>(8)?.map(|v| v as u16),
        upstream_port: r.get::<_, Option<i64>>(9)?.map(|v| v as u16),
        upstream: r.get(10)?,
        access_token: r.get(11)?,
        wallpaper_path: r.get(12)?,
        created_at: r.get(13)?,
        started_at: r.get(14)?,
        last_active_at: r.get(15)?,
        stopped_at: r.get(16)?,
        error: r.get(17)?,
        spec_json: r.get(18)?,
    })
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

#[allow(dead_code)]
pub fn table_exists(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        params![name],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}