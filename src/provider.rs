use crate::config::Config;
use crate::db::Db;
use crate::models::{InstanceRecord, InstanceSpec, ProviderStatus};
use anyhow::{anyhow, Context};
use base64::Engine;
use serde_json::json;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct RuntimeInfo {
    pub container_id: Option<String>,
    pub upstream: String,
    pub host_port: u16,
    pub upstream_port: Option<u16>,
}

pub struct Providers {
    cfg: Arc<Config>,
    db: Db,
    forwards: Mutex<HashMap<String, Child>>,
}

impl Providers {
    pub fn new(cfg: Arc<Config>, db: Db) -> Self {
        Self {
            cfg,
            db,
            forwards: Mutex::new(HashMap::new()),
        }
    }

    fn docker_bin(&self) -> String {
        self.db.setting("docker_bin", &self.cfg.docker_bin)
    }

    fn kubectl_bin(&self) -> String {
        self.db.setting("kubectl_bin", &self.cfg.kubectl_bin)
    }

    fn namespace(&self) -> String {
        self.db
            .setting("kube_namespace", &self.cfg.kube_namespace)
    }

    fn kubeconfig(&self) -> Option<String> {
        self.db
            .get_setting("kubeconfig")
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
            .or_else(|| self.cfg.kubeconfig.as_ref().map(|p| p.display().to_string()))
    }

    fn kubectl_command(&self) -> Command {
        let mut cmd = Command::new(self.kubectl_bin());
        if let Some(kubeconfig) = self.kubeconfig() {
            cmd.arg("--kubeconfig").arg(kubeconfig);
        }
        cmd
    }

    pub async fn status(&self, provider: &str) -> ProviderStatus {
        match provider {
            "kubernetes" | "rke2" => self.k8s_status().await,
            _ => self.docker_status().await,
        }
    }

    async fn docker_status(&self) -> ProviderStatus {
        let output = Command::new(self.docker_bin())
            .args(["info", "--format", "{{.ServerVersion}}"])
            .output()
            .await;
        match output {
            Ok(out) if out.status.success() => ProviderStatus {
                provider: "docker".into(),
                available: true,
                version: String::from_utf8_lossy(&out.stdout).trim().to_string(),
                message: "Docker Engine 可用".into(),
            },
            Ok(out) => ProviderStatus {
                provider: "docker".into(),
                available: false,
                version: String::new(),
                message: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            },
            Err(e) => ProviderStatus {
                provider: "docker".into(),
                available: false,
                version: String::new(),
                message: e.to_string(),
            },
        }
    }

    async fn k8s_status(&self) -> ProviderStatus {
        let output = self
            .kubectl_command()
            .args(["version", "--client=true", "-o", "yaml"])
            .output()
            .await;
        match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let version = text
                    .lines()
                    .find(|l| l.trim_start().starts_with("gitVersion:"))
                    .map(|l| l.trim().trim_start_matches("gitVersion:").trim().to_string())
                    .unwrap_or_else(|| "unknown".into());
                let cluster = self
                    .kubectl_command()
                    .args(["cluster-info", "--request-timeout=5s"])
                    .output()
                    .await;
                let reachable = cluster.map(|c| c.status.success()).unwrap_or(false);
                ProviderStatus {
                    provider: "kubernetes".into(),
                    available: reachable,
                    version,
                    message: if reachable {
                        "RKE2 / Kubernetes 集群可用".into()
                    } else {
                        "kubectl 已安装，但无法连接集群".into()
                    },
                }
            }
            Ok(out) => ProviderStatus {
                provider: "kubernetes".into(),
                available: false,
                version: String::new(),
                message: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            },
            Err(e) => ProviderStatus {
                provider: "kubernetes".into(),
                available: false,
                version: String::new(),
                message: e.to_string(),
            },
        }
    }

    pub async fn create(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
        upstream_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        match spec.provider.as_str() {
            "kubernetes" | "rke2" => self.k8s_create(rec, spec, host_port, upstream_port).await,
            _ => self.docker_create(rec, spec, host_port).await,
        }
    }

    pub async fn start(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
        upstream_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        match spec.provider.as_str() {
            "kubernetes" | "rke2" => self.k8s_resume_or_create(rec, spec, host_port, upstream_port).await,
            _ => self.docker_start(rec, spec, host_port).await,
        }
    }

    pub async fn resume(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
        upstream_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        match spec.provider.as_str() {
            "kubernetes" | "rke2" => self.k8s_resume_or_create(rec, spec, host_port, upstream_port).await,
            _ => self.docker_resume(rec, spec, host_port).await,
        }
    }

    pub async fn restart(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
        upstream_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        match spec.provider.as_str() {
            "kubernetes" | "rke2" => {
                self.k8s_stop(rec).await?;
                self.k8s_create(rec, spec, host_port, upstream_port).await
            }
            _ => self.docker_restart(rec, spec, host_port).await,
        }
    }

    pub async fn stop(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        match rec.provider.as_str() {
            "kubernetes" | "rke2" => self.k8s_stop(rec).await,
            _ => self.docker_stop(rec).await,
        }
    }

    pub async fn remove(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        match rec.provider.as_str() {
            "kubernetes" | "rke2" => self.k8s_remove(rec).await,
            _ => self.docker_remove(rec).await,
        }
    }

    pub async fn inspect_status(&self, rec: &InstanceRecord) -> anyhow::Result<String> {
        match rec.provider.as_str() {
            "kubernetes" | "rke2" => {
                let out = self
                    .kubectl_command()
                    .args([
                        "-n",
                        &self.namespace(),
                        "get",
                        "pod",
                        &rec.container_name,
                        "-o",
                        "jsonpath={.status.phase}",
                    ])
                    .output()
                    .await?;
                if out.status.success() {
                    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
                } else {
                    Ok("Missing".into())
                }
            }
            _ => {
                let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
                let out = Command::new(self.docker_bin())
                    .args(["inspect", "-f", "{{.State.Status}}", &id])
                    .output()
                    .await?;
                if out.status.success() {
                    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
                } else {
                    Ok("missing".into())
                }
            }
        }
    }

    pub async fn logs(&self, rec: &InstanceRecord, tail: u32) -> anyhow::Result<String> {
        let tail = tail.clamp(1, 5000).to_string();
        match rec.provider.as_str() {
            "kubernetes" | "rke2" => {
                let out = self
                    .kubectl_command()
                    .args([
                        "-n",
                        &self.namespace(),
                        "logs",
                        &rec.container_name,
                        "--tail",
                        &tail,
                    ])
                    .output()
                    .await?;
                Ok(if out.status.success() {
                    String::from_utf8_lossy(&out.stdout).to_string()
                } else {
                    String::from_utf8_lossy(&out.stderr).to_string()
                })
            }
            _ => {
                let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
                let out = Command::new(self.docker_bin())
                    .args(["logs", "--tail", &tail, &id])
                    .output()
                    .await?;
                Ok(if out.status.success() {
                    String::from_utf8_lossy(&out.stdout).to_string()
                } else {
                    String::from_utf8_lossy(&out.stderr).to_string()
                })
            }
        }
    }

    // ------------------------------------------------------------------
    // Docker
    // ------------------------------------------------------------------

    async fn docker_create(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        let network = format!("sc-{}", rec.id);
        let internal = spec.network_mode == "isolated";
        if spec.network_mode == "allowlist" {
            return Err(anyhow!(
                "Docker provider cannot enforce domain/CIDR egress allowlists; use RKE2 provider"
            ));
        }
        self.docker_ensure_network(&network, internal).await?;
        if internal {
            self.docker_ensure_network("sc-mgmt", false).await?;
        }

        let existing = Command::new(self.docker_bin())
            .args(["rm", "-f", &rec.container_name])
            .output()
            .await;
        if let Ok(out) = existing {
            if !out.status.success() {
                tracing::debug!(
                    container = %rec.container_name,
                    stderr = %String::from_utf8_lossy(&out.stderr),
                    "no previous container to remove"
                );
            }
        }

        let script = bootstrap_script(spec.wallpaper_path.is_some());
        let mut args: Vec<String> = vec![
            "create".into(),
            "--name".into(),
            rec.container_name.clone(),
            "--hostname".into(),
            format!("desktop-{}", &rec.id[..8.min(rec.id.len())]),
            "--network".into(),
            network,
            "--label".into(),
            "io.selkies-cloud.managed=true".into(),
            "--label".into(),
            format!("io.selkies-cloud.instance={}", rec.id),
            "--label".into(),
            format!("io.selkies-cloud.owner={}", rec.owner_id),
            "--cpus".into(),
            format!("{:.2}", spec.cpu),
            "--memory".into(),
            format!("{}m", spec.memory_mb),
            "--memory-swap".into(),
            format!("{}m", spec.memory_mb),
            "--shm-size".into(),
            format!("{}m", spec.shm_mb),
            "--pids-limit".into(),
            "4096".into(),
            "--restart".into(),
            "no".into(),
            "--entrypoint".into(),
            "/bin/bash".into(),
        ];

        if self.cfg.docker_storage_opt || self.db.setting_bool("docker_storage_opt", false) {
            if spec.storage_gb > 0 {
                args.push("--storage-opt".into());
                args.push(format!("size={}G", spec.storage_gb));
            }
        }

        if spec.persist_home {
            args.push("--mount".into());
            args.push(format!(
                "type=volume,source=sc-{}-home,target=/home/ubuntu",
                rec.id
            ));
        }

        if spec.gpu {
            if spec.gpu_type.eq_ignore_ascii_case("nvidia") {
                args.push("--gpus".into());
                args.push("all".into());
            } else {
                args.push("--device".into());
                args.push("/dev/dri".into());
                #[cfg(unix)]
                if let Ok(meta) = std::fs::metadata("/dev/dri/renderD128") {
                    use std::os::unix::fs::MetadataExt;
                    args.push("--group-add".into());
                    args.push(meta.gid().to_string());
                }
            }
        }

        for (key, value) in &spec.env {
            args.push("--env".into());
            args.push(format!("{key}={value}"));
        }
        args.push("--env".into());
        args.push(format!("SC_PACKAGES={}", spec.packages));
        args.push("--env".into());
        args.push(format!("SC_CLOUD_INSTANCE={}", rec.id));

        args.push(spec.image.clone());
        args.push("-lc".into());
        args.push(script);

        let output = Command::new(self.docker_bin())
            .args(&args)
            .output()
            .await
            .context("executing docker create")?;
        if !output.status.success() {
            return Err(anyhow!(
                "docker create failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();

        if let Some(wallpaper) = &spec.wallpaper_path {
            if std::path::Path::new(wallpaper).is_file() {
                let copy = Command::new(self.docker_bin())
                    .args([
                        "cp",
                        wallpaper,
                        &format!("{container_id}:/tmp/selkies-cloud-wallpaper.png"),
                    ])
                    .output()
                    .await;
                match copy {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => tracing::warn!(
                        stderr = %String::from_utf8_lossy(&out.stderr),
                        "could not copy wallpaper into desktop container"
                    ),
                    Err(e) => tracing::warn!(error = %e, "docker cp wallpaper failed"),
                }
            }
        }

        let start = Command::new(self.docker_bin())
            .args(["start", &container_id])
            .output()
            .await
            .context("executing docker start")?;
        if !start.status.success() {
            return Err(anyhow!(
                "docker start failed: {}",
                String::from_utf8_lossy(&start.stderr).trim()
            ));
        }

        let desktop_ip = self.docker_wait_ip(&container_id).await?;
        let upstream = if internal {
            self.docker_start_gateway(rec, &desktop_ip).await?
        } else {
            self.docker_remove_gateway(rec).await;
            format!("{desktop_ip}:8080")
        };
        Ok(RuntimeInfo {
            container_id: Some(container_id),
            upstream,
            host_port,
            upstream_port: None,
        })
    }

    async fn docker_start(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
        let exists = Command::new(self.docker_bin())
            .args(["inspect", "-f", "{{.Id}}", &id])
            .output()
            .await;
        let exists = exists.map(|o| o.status.success()).unwrap_or(false);
        if !exists {
            tracing::warn!(instance = %rec.id, container = %id, "container missing; recreating");
            return self.docker_create(rec, spec, host_port).await;
        }
        let start = Command::new(self.docker_bin())
            .args(["start", &id])
            .output()
            .await?;
        if !start.status.success() {
            let stderr = String::from_utf8_lossy(&start.stderr);
            if stderr.contains("No such container") {
                tracing::warn!(instance = %rec.id, "container disappeared during start; recreating");
                return self.docker_create(rec, spec, host_port).await;
            }
            return Err(anyhow!("docker start failed: {}", stderr.trim()));
        }
        let ip = self.docker_wait_ip(&id).await?;
        let upstream = self.docker_upstream(rec, spec, &ip).await?;
        Ok(RuntimeInfo {
            container_id: Some(id),
            upstream,
            host_port,
            upstream_port: None,
        })
    }

    async fn docker_restart(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
        let exists = Command::new(self.docker_bin())
            .args(["inspect", "-f", "{{.Id}}", &id])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !exists {
            tracing::warn!(instance = %rec.id, container = %id, "container missing; recreating instead of restarting");
            return self.docker_create(rec, spec, host_port).await;
        }
        self.docker_remove_gateway(rec).await;
        let out = Command::new(self.docker_bin())
            .args(["restart", "-t", "15", &id])
            .output()
            .await?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("No such container") {
                tracing::warn!(instance = %rec.id, "container disappeared during restart; recreating");
                return self.docker_create(rec, spec, host_port).await;
            }
            return Err(anyhow!("docker restart failed: {}", stderr.trim()));
        }
        let ip = self.docker_wait_ip(&id).await?;
        let upstream = self.docker_upstream(rec, spec, &ip).await?;
        Ok(RuntimeInfo {
            container_id: Some(id),
            upstream,
            host_port,
            upstream_port: None,
        })
    }

    async fn docker_resume(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
        let status = Command::new(self.docker_bin())
            .args(["inspect", "-f", "{{.State.Status}}", &id])
            .output()
            .await?;
        if !status.status.success() {
            return Err(anyhow!("container no longer exists"));
        }
        let state = String::from_utf8_lossy(&status.stdout).trim().to_string();
        if state != "running" {
            let out = Command::new(self.docker_bin())
                .args(["start", &id])
                .output()
                .await?;
            if !out.status.success() {
                return Err(anyhow!(
                    "docker start failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        let ip = self.docker_wait_ip(&id).await?;
        let upstream = self.docker_upstream(rec, spec, &ip).await?;
        Ok(RuntimeInfo {
            container_id: Some(id),
            upstream,
            host_port,
            upstream_port: None,
        })
    }

    async fn docker_upstream(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        desktop_ip: &str,
    ) -> anyhow::Result<String> {
        if spec.network_mode == "isolated" {
            self.docker_start_gateway(rec, desktop_ip).await
        } else {
            self.docker_remove_gateway(rec).await;
            Ok(format!("{desktop_ip}:8080"))
        }
    }

    async fn docker_start_gateway(
        &self,
        rec: &InstanceRecord,
        desktop_ip: &str,
    ) -> anyhow::Result<String> {
        self.docker_ensure_network("sc-mgmt", false).await?;
        let name = format!("{}-gw", rec.container_name);
        let isolated = format!("sc-{}", rec.id);
        self.docker_remove_gateway(rec).await;
        let image = self
            .db
            .setting("proxy_sidecar_image", "alpine/socat:latest");
        let target = format!("TCP:{desktop_ip}:8080");
        let out = Command::new(self.docker_bin())
            .args([
                "create",
                "--name",
                &name,
                "--label",
                "io.selkies-cloud.managed=true",
                "--label",
                &format!("io.selkies-cloud.gateway={}", rec.id),
                "--network",
                "sc-mgmt",
                "--restart",
                "no",
                "--cpus",
                "0.10",
                "--memory",
                "64m",
                "--pids-limit",
                "64",
                "--security-opt",
                "no-new-privileges",
                "--entrypoint",
                "/usr/bin/socat",
                &image,
                "TCP-LISTEN:8080,fork,reuseaddr",
                &target,
            ])
            .output()
            .await
            .context("creating isolated-network gateway container")?;
        if !out.status.success() {
            return Err(anyhow!(
                "isolated gateway create failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let connect = Command::new(self.docker_bin())
            .args(["network", "connect", &isolated, &name])
            .output()
            .await?;
        if !connect.status.success() {
            self.docker_remove_gateway(rec).await;
            return Err(anyhow!(
                "could not attach gateway to isolated network: {}",
                String::from_utf8_lossy(&connect.stderr).trim()
            ));
        }
        let start = Command::new(self.docker_bin())
            .args(["start", &name])
            .output()
            .await?;
        if !start.status.success() {
            self.docker_remove_gateway(rec).await;
            return Err(anyhow!(
                "isolated gateway start failed: {}",
                String::from_utf8_lossy(&start.stderr).trim()
            ));
        }
        let ip = self.docker_wait_ip_on(&name, "sc-mgmt").await?;
        Ok(format!("{ip}:8080"))
    }

    async fn docker_remove_gateway(&self, rec: &InstanceRecord) {
        let name = format!("{}-gw", rec.container_name);
        let _ = Command::new(self.docker_bin())
            .args(["rm", "-f", &name])
            .output()
            .await;
    }

    async fn docker_stop(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        self.docker_remove_gateway(rec).await;
        let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
        let out = Command::new(self.docker_bin())
            .args(["stop", "-t", "15", &id])
            .output()
            .await?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("No such container") {
                return Err(anyhow!("docker stop failed: {}", stderr.trim()));
            }
        }
        Ok(())
    }

    async fn docker_remove(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        self.docker_remove_gateway(rec).await;
        let id = rec.container_id.clone().unwrap_or(rec.container_name.clone());
        let _ = Command::new(self.docker_bin())
            .args(["rm", "-f", &id])
            .output()
            .await;
        if id != rec.container_name {
            let _ = Command::new(self.docker_bin())
                .args(["rm", "-f", &rec.container_name])
                .output()
                .await;
        }
        let _ = Command::new(self.docker_bin())
            .args(["volume", "rm", "-f", &format!("sc-{}-home", rec.id)])
            .output()
            .await;
        let _ = Command::new(self.docker_bin())
            .args(["network", "rm", &format!("sc-{}", rec.id)])
            .output()
            .await;
        Ok(())
    }

    async fn docker_ensure_network(&self, name: &str, internal: bool) -> anyhow::Result<()> {
        let inspect = Command::new(self.docker_bin())
            .args(["network", "inspect", name])
            .output()
            .await?;
        if inspect.status.success() {
            return Ok(());
        }
        let mut args = vec!["network", "create", "--label", "io.selkies-cloud.managed=true"];
        if internal {
            args.push("--internal");
        }
        args.push(name);
        let out = Command::new(self.docker_bin())
            .args(&args)
            .output()
            .await?;
        if !out.status.success() {
            return Err(anyhow!(
                "docker network create failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    async fn docker_wait_ip(&self, container_id: &str) -> anyhow::Result<String> {
        for _ in 0..40 {
            let out = Command::new(self.docker_bin())
                .args([
                    "inspect",
                    "-f",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                    container_id,
                ])
                .output()
                .await?;
            let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ip.is_empty() {
                return Ok(ip);
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Err(anyhow!("container did not receive an IP address"))
    }

    async fn docker_wait_ip_on(&self, container_id: &str, network: &str) -> anyhow::Result<String> {
        let template = format!(
            "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
            network
        );
        for _ in 0..40 {
            let out = Command::new(self.docker_bin())
                .args(["inspect", "-f", &template, container_id])
                .output()
                .await?;
            let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ip.is_empty() && ip != "<no value>" {
                return Ok(ip);
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Err(anyhow!(
            "container did not receive an IP address on network {network}"
        ))
    }

    // ------------------------------------------------------------------
    // Kubernetes / RKE2
    // ------------------------------------------------------------------

    async fn k8s_create(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
        upstream_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        self.k8s_ensure_namespace().await?;
        self.k8s_stop_forward(&rec.id).await;

        let manifest = k8s_manifest(rec, spec, &self.namespace(), &self.db.setting("kube_storage_class", ""));
        self.kubectl_apply(&manifest).await?;

        let wait = self
            .kubectl_command()
            .args([
                "-n",
                &self.namespace(),
                "wait",
                "--for=condition=Ready",
                &format!("pod/{}", rec.container_name),
                "--timeout=240s",
            ])
            .output()
            .await?;
        if !wait.status.success() {
            let describe = self
                .kubectl_command()
                .args([
                    "-n",
                    &self.namespace(),
                    "describe",
                    &format!("pod/{}", rec.container_name),
                ])
                .output()
                .await
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let tail: String = describe.lines().rev().take(20).collect::<Vec<_>>().join("\n");
            return Err(anyhow!(
                "pod did not become Ready: {}\n{}",
                String::from_utf8_lossy(&wait.stderr).trim(),
                tail
            ));
        }

        self.k8s_start_forward(&rec.id, &rec.container_name, upstream_port)
            .await?;
        Ok(RuntimeInfo {
            container_id: Some(rec.container_name.clone()),
            upstream: format!("127.0.0.1:{upstream_port}"),
            host_port,
            upstream_port: Some(upstream_port),
        })
    }

    async fn k8s_resume_or_create(
        &self,
        rec: &InstanceRecord,
        spec: &InstanceSpec,
        host_port: u16,
        upstream_port: u16,
    ) -> anyhow::Result<RuntimeInfo> {
        let phase = self.inspect_status(rec).await.unwrap_or_default();
        match phase.as_str() {
            "Running" => {
                self.k8s_ensure_namespace().await?;
                self.k8s_start_forward(&rec.id, &rec.container_name, upstream_port)
                    .await?;
                Ok(RuntimeInfo {
                    container_id: Some(rec.container_name.clone()),
                    upstream: format!("127.0.0.1:{upstream_port}"),
                    host_port,
                    upstream_port: Some(upstream_port),
                })
            }
            "Pending" => {
                let wait = self
                    .kubectl_command()
                    .args([
                        "-n",
                        &self.namespace(),
                        "wait",
                        "--for=condition=Ready",
                        &format!("pod/{}", rec.container_name),
                        "--timeout=120s",
                    ])
                    .output()
                    .await?;
                if !wait.status.success() {
                    return Err(anyhow!("existing pod did not become Ready"));
                }
                self.k8s_start_forward(&rec.id, &rec.container_name, upstream_port)
                    .await?;
                Ok(RuntimeInfo {
                    container_id: Some(rec.container_name.clone()),
                    upstream: format!("127.0.0.1:{upstream_port}"),
                    host_port,
                    upstream_port: Some(upstream_port),
                })
            }
            _ => self.k8s_create(rec, spec, host_port, upstream_port).await,
        }
    }

    async fn k8s_stop(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        self.k8s_stop_forward(&rec.id).await;
        let _ = self
            .kubectl_command()
            .args([
                "-n",
                &self.namespace(),
                "delete",
                "pod",
                &rec.container_name,
                "--ignore-not-found",
                "--wait=true",
                "--timeout=60s",
            ])
            .output()
            .await;
        let _ = self
            .kubectl_command()
            .args([
                "-n",
                &self.namespace(),
                "delete",
                "networkpolicy",
                &rec.container_name,
                "--ignore-not-found",
            ])
            .output()
            .await;
        Ok(())
    }

    async fn k8s_remove(&self, rec: &InstanceRecord) -> anyhow::Result<()> {
        self.k8s_stop(rec).await?;
        let _ = self
            .kubectl_command()
            .args([
                "-n",
                &self.namespace(),
                "delete",
                "pvc",
                &format!("{}-home", rec.container_name),
                "--ignore-not-found",
            ])
            .output()
            .await;
        let _ = self
            .kubectl_command()
            .args([
                "-n",
                &self.namespace(),
                "delete",
                "configmap",
                &format!("{}-wallpaper", rec.container_name),
                "--ignore-not-found",
            ])
            .output()
            .await;
        Ok(())
    }

    async fn k8s_ensure_namespace(&self) -> anyhow::Result<()> {
        let ns = self.namespace();
        let out = self
            .kubectl_command()
            .args(["create", "namespace", &ns])
            .output()
            .await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.contains("AlreadyExists") && !err.contains("already exists") {
                return Err(anyhow!("creating namespace failed: {}", err.trim()));
            }
        }
        Ok(())
    }

    async fn kubectl_apply(&self, manifest: &str) -> anyhow::Result<()> {
        let mut child = self
            .kubectl_command()
            .args(["apply", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting kubectl apply")?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(manifest.as_bytes()).await?;
        }
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            return Err(anyhow!(
                "kubectl apply failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    async fn k8s_start_forward(
        &self,
        instance_id: &str,
        pod: &str,
        port: u16,
    ) -> anyhow::Result<()> {
        let namespace = self.namespace();
        let mut cmd = self.kubectl_command();
        cmd.args([
            "-n",
            &namespace,
            "port-forward",
            "--address",
            "127.0.0.1",
            &format!("pod/{pod}"),
            &format!("{port}:8080"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
        let child = cmd.spawn().context("starting kubectl port-forward")?;
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let mut child = child;
        if let Some(status) = child.try_wait()? {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                use tokio::io::AsyncReadExt;
                let _ = pipe.read_to_string(&mut stderr).await;
            }
            return Err(anyhow!(
                "kubectl port-forward exited immediately: {status}: {}",
                stderr.trim()
            ));
        }
        {
            let mut forwards = self.forwards.lock().await;
            forwards.insert(instance_id.to_string(), child);
        }
        Ok(())
    }

    async fn k8s_stop_forward(&self, instance_id: &str) {
        let mut forwards = self.forwards.lock().await;
        if let Some(mut child) = forwards.remove(instance_id) {
            let _ = child.kill().await;
        }
    }
}

fn bootstrap_script(has_wallpaper: bool) -> String {
    let mut script = String::from(
        "set -u\n\
         if [ -n \"${SC_PACKAGES:-}\" ]; then\n\
           echo \"[selkies-cloud] installing packages: $SC_PACKAGES\"\n\
           sudo apt-get update && sudo apt-get install -y --no-install-recommends $SC_PACKAGES || echo \"[selkies-cloud] package installation failed, continuing\"\n\
         fi\n",
    );
    if has_wallpaper {
        script.push_str(
            "WALL=\"\"\n\
             if [ -f /tmp/selkies-cloud-wallpaper.png ]; then WALL=/tmp/selkies-cloud-wallpaper.png; fi\n\
             if [ -z \"$WALL\" ] && [ -f /opt/selkies-cloud/wallpaper.png ]; then WALL=/opt/selkies-cloud/wallpaper.png; fi\n\
             if [ -n \"$WALL\" ]; then\n\
               mkdir -p \"$HOME/.config/selkies-desktop\" 2>/dev/null || true\n\
               cp \"$WALL\" \"$HOME/.config/selkies-desktop/wallpaper.png\" 2>/dev/null || true\n\
               rm -f /usr/share/selkies/wallpaper 2>/dev/null || true\n\
               ln -s \"$HOME/.config/selkies-desktop/wallpaper.png\" /usr/share/selkies/wallpaper 2>/dev/null || true\n\
             fi\n",
        );
    }
    script.push_str("exec /etc/container-entrypoint.sh\n");
    script
}

fn k8s_manifest(rec: &InstanceRecord, spec: &InstanceSpec, namespace: &str, storage_class: &str) -> String {
    let script = bootstrap_script(spec.wallpaper_path.is_some());
    let mut env_yaml = String::new();
    for (k, v) in &spec.env {
        env_yaml.push_str(&format!(
            "            - name: {}\n              value: {}\n",
            yaml_str(k),
            yaml_str(v)
        ));
    }
    env_yaml.push_str(&format!(
        "            - name: SC_CLOUD_INSTANCE\n              value: {}\n",
        yaml_str(&rec.id)
    ));
    env_yaml.push_str(&format!(
        "            - name: SC_PACKAGES\n              value: {}\n",
        yaml_str(&spec.packages)
    ));

    let mut resources = format!(
        "        requests:\n          cpu: {}\n          memory: {}Mi\n        limits:\n          cpu: {}\n          memory: {}Mi\n          ephemeral-storage: {}Gi\n",
        yaml_str(&format!("{:.2}", (spec.cpu / 2.0).max(0.1))),
        (spec.memory_mb / 2).max(128),
        yaml_str(&format!("{:.2}", spec.cpu)),
        spec.memory_mb,
        spec.storage_gb.max(1)
    );
    if spec.gpu {
        resources.push_str("          nvidia.com/gpu: \"1\"\n");
    }

    let mut volumes = String::new();
    let mut mounts = String::new();
    volumes.push_str(
        "      - name: shm\n        emptyDir:\n          medium: Memory\n          sizeLimit: ",
    );
    volumes.push_str(&format!("{}Mi\n", spec.shm_mb.max(64)));
    mounts.push_str(
        "          - name: shm\n            mountPath: /dev/shm\n",
    );
    if spec.persist_home {
        volumes.push_str(&format!(
            "      - name: home\n        persistentVolumeClaim:\n          claimName: {}-home\n",
            rec.container_name
        ));
        mounts.push_str("          - name: home\n            mountPath: /home/ubuntu\n");
    }
    if spec.wallpaper_path.is_some() {
        volumes.push_str(&format!(
            "      - name: wallpaper\n        configMap:\n          name: {}-wallpaper\n",
            rec.container_name
        ));
        mounts.push_str("          - name: wallpaper\n            mountPath: /opt/selkies-cloud\n");
    }

    let runtime = if spec.gpu {
        "  runtimeClassName: nvidia\n"
    } else {
        ""
    };

    let mut doc = String::new();
    doc.push_str("apiVersion: v1\nkind: Pod\nmetadata:\n");
    doc.push_str(&format!("  name: {}\n  namespace: {}\n", rec.container_name, namespace));
    doc.push_str("  labels:\n    app: selkies-cloud\n");
    doc.push_str(&format!("    sc.instance: {}\n", yaml_str(&rec.id)));
    doc.push_str(&format!("    sc.owner: {}\n", yaml_str(&rec.owner_id)));
    doc.push_str("spec:\n  restartPolicy: Never\n");
    doc.push_str(runtime);
    doc.push_str(
        "  securityContext:\n    runAsUser: 1000\n    runAsGroup: 1000\n    fsGroup: 1000\n    seccompProfile:\n      type: RuntimeDefault\n",
    );
    doc.push_str("  containers:\n    - name: desktop\n");
    doc.push_str(&format!("      image: {}\n", yaml_str(&spec.image)));
    doc.push_str("      imagePullPolicy: IfNotPresent\n");
    doc.push_str("      command: [\"/bin/bash\", \"-lc\"]\n");
    doc.push_str(&format!("      args: [{}]\n", yaml_str(&script)));
    doc.push_str("      ports:\n        - containerPort: 8080\n");
    doc.push_str("      env:\n");
    doc.push_str(&env_yaml);
    doc.push_str("      resources:\n");
    doc.push_str(&resources);
    doc.push_str("      volumeMounts:\n");
    if mounts.is_empty() {
        doc.push_str("          []\n");
    } else {
        doc.push_str(&mounts);
    }
    doc.push_str("  volumes:\n");
    doc.push_str(&volumes);
    doc.push_str("---\n");

    if spec.persist_home {
        doc.push_str("apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n");
        doc.push_str(&format!(
            "  name: {}-home\n  namespace: {}\n",
            rec.container_name, namespace
        ));
        doc.push_str("spec:\n  accessModes: [ReadWriteOnce]\n  resources:\n    requests:\n");
        doc.push_str(&format!("      storage: {}Gi\n", spec.storage_gb.max(1)));
        if !storage_class.trim().is_empty() {
            doc.push_str(&format!(
                "  storageClassName: {}\n",
                yaml_str(storage_class.trim())
            ));
        }
        doc.push_str("---\n");
    }

    if let Some(wallpaper) = &spec.wallpaper_path {
        if let Ok(bytes) = std::fs::read(wallpaper) {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            doc.push_str("apiVersion: v1\nkind: ConfigMap\nmetadata:\n");
            doc.push_str(&format!(
                "  name: {}-wallpaper\n  namespace: {}\n",
                rec.container_name, namespace
            ));
            doc.push_str("binaryData:\n  wallpaper.png: ");
            doc.push_str(&yaml_str(&b64));
            doc.push('\n');
            doc.push_str("---\n");
        }
    }

    doc.push_str(network_policy(rec, spec, namespace).as_str());
    doc
}

fn network_policy(rec: &InstanceRecord, spec: &InstanceSpec, namespace: &str) -> String {
    let mut doc = String::new();
    doc.push_str("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n");
    doc.push_str(&format!(
        "  name: {}\n  namespace: {}\n",
        rec.container_name, namespace
    ));
    doc.push_str("spec:\n  podSelector:\n    matchLabels:\n");
    doc.push_str(&format!("      sc.instance: {}\n", yaml_str(&rec.id)));
    doc.push_str("  policyTypes: [\"Ingress\", \"Egress\"]\n  ingress: []\n");
    match spec.network_mode.as_str() {
        "isolated" => {
            doc.push_str("  egress:\n");
            doc.push_str(&dns_egress());
        }
        "allowlist" => {
            doc.push_str("  egress:\n");
            doc.push_str(&dns_egress());
            for rule in &spec.egress {
                if rule.cidr.trim().is_empty() {
                    continue;
                }
                doc.push_str("    - to:\n        - ipBlock:\n");
                doc.push_str(&format!("            cidr: {}\n", yaml_str(&rule.cidr)));
                if !rule.ports.is_empty() {
                    doc.push_str("      ports:\n");
                    for port in &rule.ports {
                        doc.push_str(&format!(
                            "        - protocol: TCP\n          port: {}\n",
                            port
                        ));
                    }
                }
            }
        }
        _ => {
            doc.push_str("  egress:\n    - {}\n");
        }
    }
    doc
}

fn dns_egress() -> String {
    "    - to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: kube-system\n      ports:\n        - protocol: UDP\n          port: 53\n        - protocol: TCP\n          port: 53\n".to_string()
}

fn yaml_str(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into())
}

#[allow(dead_code)]
fn json_string(value: &str) -> String {
    json!(value).to_string()
}