use crate::config::Config;
use crate::db::Db;
use crate::provider::Providers;
use crate::proxy::ProxyManager;
use axum_server::tls_rustls::RustlsConfig;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: Db,
    pub jwt_secret: Arc<Vec<u8>>,
    pub providers: Arc<Providers>,
    pub proxies: Arc<ProxyManager>,
    pub activity: Arc<ActivityTracker>,
    pub tls: RustlsConfig,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct Activity {
    active: AtomicUsize,
    last: Mutex<DateTime<Utc>>,
}

impl Default for Activity {
    fn default() -> Self {
        Self {
            active: AtomicUsize::new(0),
            last: Mutex::new(Utc::now()),
        }
    }
}

pub struct ActivityTracker {
    map: RwLock<HashMap<String, Arc<Activity>>>,
}

impl Default for ActivityTracker {
    fn default() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
        }
    }
}

impl ActivityTracker {
    pub async fn touch(&self, instance_id: &str) {
        let entry = {
            let map = self.map.read().await;
            map.get(instance_id).cloned()
        };
        let entry = match entry {
            Some(e) => e,
            None => {
                let mut map = self.map.write().await;
                map.entry(instance_id.to_string())
                    .or_insert_with(|| Arc::new(Activity::default()))
                    .clone()
            }
        };
        *entry.last.lock().unwrap() = Utc::now();
    }

    pub async fn begin(&self, instance_id: &str) {
        let entry = {
            let mut map = self.map.write().await;
            map.entry(instance_id.to_string())
                .or_insert_with(|| Arc::new(Activity::default()))
                .clone()
        };
        entry.active.fetch_add(1, Ordering::SeqCst);
        *entry.last.lock().unwrap() = Utc::now();
    }

    pub async fn end(&self, instance_id: &str) {
        let entry = {
            let map = self.map.read().await;
            map.get(instance_id).cloned()
        };
        if let Some(entry) = entry {
            let prev = entry.active.load(Ordering::SeqCst);
            if prev > 0 {
                entry.active.fetch_sub(1, Ordering::SeqCst);
            }
            *entry.last.lock().unwrap() = Utc::now();
        }
    }

    pub async fn active(&self, instance_id: &str) -> usize {
        let map = self.map.read().await;
        map.get(instance_id)
            .map(|a| a.active.load(Ordering::SeqCst))
            .unwrap_or(0)
    }

    pub async fn last_active(&self, instance_id: &str) -> Option<DateTime<Utc>> {
        let map = self.map.read().await;
        map.get(instance_id).map(|a| *a.last.lock().unwrap())
    }

    pub async fn forget(&self, instance_id: &str) {
        self.map.write().await.remove(instance_id);
    }
}