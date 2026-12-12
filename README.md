# Selkies Cloud

基于 [selkies-project/selkies](https://github.com/selkies-project/selkies) 的自托管 Linux 容器桌面云。

- **服务器端：** `selkies-Cloud`（Rust / Axum）——Web 控制台、AD/LDAP、模板、实例生命周期、HTTPS 自签证书、Docker CE 与 RKE2 调度、按实例的 TLS 反向代理、空闲自动关机。
- **客户端：** [`selkies-Cloud-nsh`](https://github.com/Songxwn/selkies-Cloud-nsh)（Rust / NSH）——原生 WebView 外壳、本地回环 HTTP、TLS 隧道、桌面管理。

> 项目在 GitHub Actions 中编译：服务器只构建 Linux `amd64` + `arm64`，客户端构建 Windows / macOS / Linux 全平台。本机不参与编译。

---

## 已验证

GitHub Actions 每次提交都会执行：

- 启动真实二进制、自动生成自签证书、登录、JWT/Cookie、模板与实例 API；
- 创建 Docker 容器、资源限制、卷、代理端口、桌面 HTTPS 票据、HTTP 与 WebSocket 转发、停止与删除清理；
- Docker `internal` 隔离网络 + `socat` 网关仍可连接桌面；
- 启动 OpenLDAP，执行测试连接、用户/组同步、LDAP 登录、管理员组映射；
- 启动 Pebble ACME 测试 CA，验证自动签发证书、动态 TLS 配置切换；
- 启动 k3s（RKE2 同源），创建 Pod/PVC/NetworkPolicy，验证 `kubectl port-forward`、代理、DNS 放行与直接出网被拒绝；
- 客户端在 Linux x86_64/aarch64、Windows x86_64、macOS x86_64/aarch64、Android arm64/x86_64 编译并打包。

## 功能

| 能力 | 实现 |
| --- | --- |
| 容器桌面 | 基于 Selkies 官方桌面镜像，WebSocket 传输，单端口 8080 |
| 默认 HTTPS | 首次启动自动生成自签证书（`rcgen`），可替换为正式证书；支持 Let's Encrypt ACME 自动申请/续期 |
| 登录认证 | 本地账号 + AD/LDAP 绑定登录，JWT + HttpOnly Cookie |
| 用户/组同步 | 定时/手动同步 LDAP 用户、组、`memberOf`/`member`/`memberUid` |
| 实例权限 | 实例仅所有者与管理员可见；模板可选用户组 ACL |
| 模板 | 镜像、CPU、内存、/dev/shm、存储、GPU、软件包、壁纸、时区、语言、分辨率、帧率、Selkies 环境变量、网络模式 |
| 批量创建 | 模板 + 一键创建，可指定显示名与所有者 |
| GPU | Docker：`--gpus all` 或 `/dev/dri`；RKE2：`nvidia.com/gpu` + `runtimeClassName: nvidia` |
| 自助开机/重启/关机 | 用户在前台操作自己的桌面 |
| 空闲关机 | 基于 WebSocket 活跃连接数与最近活动时间；默认关闭（0=不自动关机），可在模板或全局设置中启用 |
| 资源限制 | CPU / 内存 / shm / 存储（Docker `--storage-opt` 可选；RKE2 使用 requests/limits + PVC） |
| 网络隔离 | Docker `internal` 网络 + `socat` 网关容器；RKE2 每实例 NetworkPolicy，默认拒绝入站/出站，仅放行 DNS 与可选 CIDR 白名单 |
| 审计 | 登录、实例生命周期、模板/用户/设置变更、LDAP 同步 |
| 客户端 | 原生窗口、服务器配置、登录、桌面列表、开机/重启/关机、内嵌桌面会话 |

壁纸由控制面上传后，启动时复制到桌面的 `~/.config/selkies-desktop/wallpaper.png`，同时通过 `SELKIES_DESKTOP_WALLPAPER` 指定；时区/语言通过 `TZ`、`LANG`、`SELKIES_DESKTOP_LANGUAGE` 注入。

## 架构

```text
Browser / NSH client
        │  HTTPS (self-signed or real cert)
        ▼
┌──────────────────────────────────────────────┐
│ selkies-Cloud (Rust)                         │
│  :8443  Web UI + REST + JWT/LDAP             │
│         /d/<instance-id>/  web gateway       │
│           ├─ HTTP  (Authorization injected)  │
│           └─ WebSocket (Selkies stream)      │
└───────────────┬──────────────────────────────┘
                │ docker CLI / kubectl
        ┌───────┴────────┐
        ▼                ▼
   Docker CE         RKE2 / Kubernetes
   container          Pod + NetworkPolicy
   Selkies :8080      Selkies :8080 (port-forward)
```

所有桌面都通过同一个 `8443` Web 网关访问，路径为 `/d/<instance-id>/`。容器内的 Selkies 启动时设置 `SELKIES_SUBFOLDER=/d/<instance-id>/`，因此它自己生成的 API、静态资源和 WebSocket 都带同一前缀。访问时先校验短期票据，随后写入实例专属 Cookie，再把 HTTP/WebSocket 转发到容器内的 Selkies。这样：

- 只需要开放一个 HTTPS 端口，不再需要每个容器一个端口；
- 浏览器只面对控制面的证书，不需要再接受容器自签证书；
- Selkies Basic Auth 由代理注入，用户不需要二次登录；
- 空闲检测可以准确统计 WebSocket 连接；
- RKE2 下通过 `kubectl port-forward` 访问 Pod，NetworkPolicy 仍然可以拒绝所有入站。

## 快速开始（Docker CE）

```bash
git clone https://github.com/Songxwn/selkies-Cloud.git
cd selkies-Cloud
cp .env.example .env
# 修改 SC_PUBLIC_HOST / SC_ADMIN_PASSWORD
docker compose up -d --build
```

打开 `https://<服务器IP>:8443`，接受自签证书，使用 `admin` 和 `SC_ADMIN_PASSWORD` 登录。默认密码是 `admin`，生产环境必须修改。

服务器需要能访问 Docker socket。`docker-compose.yml` 使用 host 网络，8443 直接监听宿主机；所有桌面都通过该端口的 `/d/<id>/` 网关访问。

### 使用 RKE2

1. 在控制面安装 `kubectl`，或挂载 RKE2 的 kubeconfig：

```yaml
volumes:
  - /etc/rancher/rke2/rke2.yaml:/etc/rancher/rke2/rke2.yaml:ro
environment:
  SC_KUBECONFIG: /etc/rancher/rke2/rke2.yaml
```

2. 在管理后台把某个模板的「提供程序」设为 `RKE2 / Kubernetes`。
3. 选择网络模式：
   - `open`：允许全部出网；
   - `isolated`：默认拒绝全部入站/出站，仅放行 kube-system DNS；
   - `allowlist`：在 `isolated` 基础上放行 `egress_json` 中的 CIDR/端口，例如：

```json
[
  { "cidr": "10.0.0.0/8", "ports": [443, 80] },
  { "cidr": "172.16.0.0/12", "ports": [5432] }
]
```

注意：`allowlist` 只支持 RKE2/Kubernetes；Docker 无法按域名/CIDR 做可靠的出站白名单，选择该模式会拒绝创建。

RKE2 需要可用的默认 StorageClass 来创建 10-20 GiB 的 `/home/ubuntu` PVC；也可在系统设置中填写 `kube_storage_class`。

## 自动 HTTPS 证书（Let's Encrypt）

控制面支持 ACME HTTP-01 自动申请与续期，失败时自动回退到自签证书。

前置条件：

- 域名 A/AAAA 记录解析到服务器；
- 公网或内网 ACME 服务能访问服务器的 **80/TCP**（`SC_ACME_HTTP_PORT`，默认 80）；
- 若 80 已被反向代理占用，将 `/.well-known/acme-challenge/` 转发到控制面，或临时停用占用 80 的服务。

后台「系统设置 → 自动 HTTPS 证书」或环境变量启用：

```bash
SC_ACME_ENABLED=true
SC_ACME_DOMAINS=cloud.example.com
SC_ACME_EMAIL=admin@example.com
SC_ACME_STAGING=false   # 正式证书；测试时保持 true
SC_ACME_HTTP_PORT=80
```

保存后重启容器。首次签发通常需要数秒到一分钟；证书缓存在 `$SC_DATA_DIR/acme`，之后自动续期。控制面 Web 网关和所有桌面路径共用同一张证书。

优先级：

1. `SC_TLS_CERT` / `SC_TLS_KEY` 手工证书；
2. 启用 ACME 且签发成功；
3. 自签证书。

> 只申请域名证书；如果用户用 IP 访问，浏览器仍会警告。启用 ACME 后请通过域名访问控制面和桌面端口。

## 配置

所有配置都可通过环境变量初始化，之后可在管理后台修改并存入 SQLite。

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `SC_DATA_DIR` | `./data` | 数据库、证书、壁纸目录 |
| `SC_BIND` / `SC_PORT` | `0.0.0.0` / `8443` | 控制面监听地址 |
| `SC_HTTP_PORT` | `0` | 可选 HTTP 端口，自动 308 跳转到 HTTPS |
| `SC_PUBLIC_HOST` | `localhost` | 浏览器访问控制面使用的主机名/IP |
| `SC_ADMIN_USER` / `SC_ADMIN_PASSWORD` | `admin` / `admin` | 首次启动创建的管理员 |
| `SC_JWT_SECRET` | 自动生成 | JWT 密钥，留空则持久化到数据库 |
| `SC_TLS_CERT` / `SC_TLS_KEY` | 自动生成 | 正式证书路径；不填则生成自签证书 |
| `SC_TLS_SANS` | 主机名/localhost/127.0.0.1 | 自签证书额外 SAN，逗号分隔 |
| `SC_ACME_ENABLED` | `false` | 启用 Let's Encrypt 自动证书 |
| `SC_ACME_DOMAINS` | 空 | 证书域名，逗号分隔；留空使用 `SC_PUBLIC_HOST` |
| `SC_ACME_EMAIL` | 空 | ACME 联系邮箱 |
| `SC_ACME_STAGING` | `true` | 使用 Let's Encrypt Staging；正式部署设为 `false` |
| `SC_ACME_HTTP_PORT` | `80` | HTTP-01 challenge 监听端口 |
| `SC_ACME_DIRECTORY` | 空 | 自定义 ACME Directory（私有 CA / Pebble）；留空使用 Let's Encrypt |
| `SC_ACME_INSECURE` | `false` | 跳过 ACME API 的 TLS 校验；仅私有 CA/测试环境 |
| `SC_DEFAULT_PROVIDER` | `docker` | `docker` / `kubernetes` |
| `SC_DOCKER_BIN` | `docker` | Docker CLI |
| `SC_DOCKER_STORAGE_OPT` | `false` | 是否启用 `--storage-opt size=NG`（要求 overlay2 + XFS pquota） |
| `proxy_sidecar_image`（后台设置） | `alpine/socat:latest` | Docker 隔离网络的转发网关镜像 |
| `SC_KUBECTL_BIN` / `SC_KUBECONFIG` | `kubectl` / 空 | RKE2 访问方式 |
| `SC_KUBE_NAMESPACE` | `selkies-cloud` | 实例 Pod 命名空间 |
| `SC_PORT_START` / `SC_PORT_END` | `20000` / `40000` | 仅 RKE2 port-forward 内部端口范围；不再对用户暴露 |

`SC_PUBLIC_HOST` 只影响浏览器控制台返回的桌面 URL。NSH 客户端会用自己配置的服务器地址替换主机部分，所以服务器在 NAT 后也能使用。

## AD / LDAP

在「系统设置 → AD/LDAP」填写：

- `LDAP URL`：`ldaps://dc.example.com:636` 或 `ldap://...` + StartTLS；
- `Base DN`：`DC=example,DC=com`；
- `Bind DN` / `Bind 密码`：用于搜索的服务账号；
- 用户过滤器：AD 示例 `(&(objectClass=user)(sAMAccountName={username}))`，OpenLDAP 示例 `(&(objectClass=person)(uid={username}))`；
- 组过滤器：AD `(objectClass=group)`，OpenLDAP `(objectClass=posixGroup)`；
- 用户名/显示名/邮箱属性：AD 常用 `sAMAccountName` / `displayName` / `mail`；
- 管理员组：`Domain Admins` 或 `CN=...` 的 CN 名称，多个用逗号分隔。

保存后可点「测试连接」「立即同步」。后台每 N 分钟自动同步一次。同步会：

- 创建/更新 LDAP 用户与组；
- 将 LDAP 组映射到本地组，用于模板 ACL；
- 管理员组成员自动获得管理员权限；
- 目录中消失的用户会被停用（不会物理删除）。

LDAP 密码以明文形式存放在 SQLite 中；生产环境请限制数据目录权限，或通过外部 secret 管理挂载。

## 客户端（NSH）

`selkies-Cloud-nsh` 采用 **Native Shell** 架构：

- Rust + `wry`/`tao` 原生窗口，内嵌系统 WebView；
- 本地 `127.0.0.1` 上运行一个 Axum 应用服务器，UI 不直接接触自签 HTTPS；
- 所有 API 调用由 Rust `reqwest` 完成，可配置是否校验自签证书；
- 打开桌面时启动**本地 TCP → 远端 TLS 隧道**，WebView 访问 `http://127.0.0.1:<随机端口>`，因此不需要在浏览器中接受容器/控制面证书；
- 桌面在独立原生窗口中打开，管理窗口保留；
- 配置保存在系统配置目录，不保存密码。

## 构建

### 服务器

只构建 Linux：

```bash
cargo build --release
```

CI 在 Ubuntu 24.04 上编译，因此发布的二进制需要 glibc 2.39+（Ubuntu 24.04 或更新）。容器镜像使用 Ubuntu 24.04 作为运行时，与该二进制匹配。

GitHub Actions：

- `ubuntu-24.04` → `x86_64-unknown-linux-gnu`
- `ubuntu-24.04-arm` → `aarch64-unknown-linux-gnu`
- 多架构镜像推送到 `ghcr.io/<owner>/selkies-cloud`

### 客户端

```bash
cargo build --release
```

Actions 矩阵：Windows x64、macOS x64/arm64、Linux x64/arm64。Linux 需要 `libwebkit2gtk-4.1-dev`、`libgtk-3-dev`、`libssl-dev`。

## 安全说明

- 首次启动务必修改 `SC_ADMIN_PASSWORD`；
- 生产环境建议使用正式证书并设置 `SC_TLS_CERT` / `SC_TLS_KEY`；
- 控制面需要挂载 Docker socket，等同于宿主机 root 权限，请只部署在受信主机；
- 每个桌面路径 `/d/<id>/` 都要求有效票据/Cookie；票据默认 120 秒，Cookie 12 小时；
- Selkies 容器使用非 root 用户（uid 1000）；RKE2 额外启用 `seccompProfile: RuntimeDefault`；
- Docker 无法提供细粒度出站白名单；需要严格隔离时请使用 RKE2；
- 审计日志默认保留在 SQLite 中，未实现自动轮转。

## 目录

```
src/            Rust 服务器
  provider.rs   Docker / RKE2 驱动
  proxy.rs      每实例 TLS/HTTP/WebSocket 反向代理
  auth.rs       JWT 与提取器
  ldap.rs       AD/LDAP 登录与同步
  instances.rs  生命周期、资源规格、空闲回收
web/            内嵌管理 UI
migrations.sql  SQLite schema
Dockerfile      多阶段镜像
docker-compose.yml
```

## License

MIT. Selkies 本身为 MPL-2.0，桌面镜像与上游组件遵循其各自许可证。