CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    password_hash TEXT,
    source TEXT NOT NULL DEFAULT 'local',
    is_admin INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_users_source ON users(source);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'local',
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_groups (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups(group_id);

CREATE TABLE IF NOT EXISTS templates (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    image TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'docker',
    cpu REAL NOT NULL DEFAULT 2.0,
    memory_mb INTEGER NOT NULL DEFAULT 4096,
    shm_mb INTEGER NOT NULL DEFAULT 2048,
    storage_gb INTEGER NOT NULL DEFAULT 20,
    gpu INTEGER NOT NULL DEFAULT 0,
    gpu_type TEXT NOT NULL DEFAULT '',
    packages TEXT NOT NULL DEFAULT '',
    wallpaper TEXT,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    locale TEXT NOT NULL DEFAULT 'en_US.UTF-8',
    resolution_w INTEGER NOT NULL DEFAULT 0,
    resolution_h INTEGER NOT NULL DEFAULT 0,
    framerate INTEGER NOT NULL DEFAULT 60,
    selkies_json TEXT NOT NULL DEFAULT '{}',
    env_json TEXT NOT NULL DEFAULT '{}',
    idle_timeout_min INTEGER NOT NULL DEFAULT 30,
    network_mode TEXT NOT NULL DEFAULT 'open',
    egress_json TEXT NOT NULL DEFAULT '[]',
    persist_home INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS template_groups (
    template_id TEXT NOT NULL REFERENCES templates(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (template_id, group_id)
);

CREATE TABLE IF NOT EXISTS instances (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    template_id TEXT NOT NULL REFERENCES templates(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    container_id TEXT,
    container_name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'created',
    host_port INTEGER,
    upstream_port INTEGER,
    upstream TEXT,
    access_token TEXT NOT NULL,
    wallpaper_path TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    last_active_at TEXT,
    stopped_at TEXT,
    error TEXT,
    spec_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_instances_owner ON instances(owner_id);
CREATE INDEX IF NOT EXISTS idx_instances_status ON instances(status);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);