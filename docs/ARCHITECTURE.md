# Architecture

## Components

`selkies-cloud` is a single Rust binary with an embedded web UI. It owns:

1. **Control plane HTTP(S)** on `:8443` (default) — REST API, login, admin UI, per-user desktop listing, and the single desktop web gateway.
2. **Web gateway** — all desktops live under `/d/<instance-id>/` on the same port.
3. **Scheduler** — talks to Docker Engine through the `docker` CLI, or to RKE2 through `kubectl`.
4. **Reaper** — every 30 seconds checks active WebSocket sessions and stops desktops idle past their template timeout.
5. **Directory sync** — periodic AD/LDAP import.

```
Browser / NSH
   │
   └─ :8443  UI + REST + cookies/JWT
        │
        └─ /d/<id>/  single web gateway
             ├─ validates sc_d_<id> JWT / one-time ticket
             ├─ injects Selkies Basic Auth
             ├─ forwards HTTP with reqwest
             └─ forwards WebSocket with tokio-tungstenite
                       │
                       ▼
                Selkies :8080 (plain HTTP inside the container,
                started with SELKIES_SUBFOLDER=/d/<id>/)
```

### Why a subfolder gateway?

Selkies supports a deployment subfolder (`SELKIES_SUBFOLDER`); its client derives the prefix from the document path, so all assets, API calls, and WebSockets stay under `/d/<id>/`. The gateway forwards the path unchanged, and one HTTPS listener serves every desktop.

A short-lived signed ticket is accepted only on the first request:

1. `/api/instances/:id/connect` issues a 120-second JWT (`kind=desktop`, `ins=<id>`).
2. The browser opens `https://host:8443/d/<id>/?ticket=...`.
3. The gateway validates it, sets an HttpOnly, path-scoped `sc_d_<id>` cookie (12 hours), and redirects to `/d/<id>/`.
4. All subsequent HTTP and WebSocket requests use the cookie.

Every token is bound to an instance id, and the cookie is scoped to `/d/<id>/`, so desktops cannot read each other's session cookie.

### WebSocket activity and idle shutdown

The proxy increments an in-memory counter when a Selkies WebSocket connects and decrements it on close. Idle shutdown is **disabled by default** (`idle_timeout_min = 0`). When enabled, the reaper only stops an instance when:

- the effective timeout is greater than 0,
- the active WebSocket count is 0, and
- `last_active_at` (updated on start, connect, and disconnect) is older than the instance timeout.

## Data

SQLite (`selkies-cloud.db`) stores:

- settings, users, groups, group membership;
- templates and template-to-group ACLs;
- instances, their provider ids, ports, upstream addresses, and serialized spec;
- audit log.

Passwords are Argon2id. LDAP bind passwords are stored in the settings table (protect the data directory or use OS-level secrets).

## Providers

### Docker

- One Docker network per instance (`sc-<uuid>`), `--internal` when the template uses `isolated`.
- For `isolated`, a small `alpine/socat` gateway is attached to the internal network and to a shared `sc-mgmt` bridge. The control plane reaches the gateway on `sc-mgmt`; the desktop itself has no route out. The gateway only forwards TCP 8080 to that one desktop.
- Container name `sc-<12 hex>`, labels `io.selkies-cloud.*`.
- CPU, memory, swap, `/dev/shm`, pids, GPU, optional storage quota.
- A named volume `sc-<id>-home` for `/home/ubuntu` when persistence is on.
- Wallpaper is copied into the created container with `docker cp` (the control plane may itself run in a container, so host bind paths are unreliable).
- The upstream is the container IP on port 8080, so no host port publishing is required.

### RKE2 / Kubernetes

- Shared namespace (`SC_KUBE_NAMESPACE`, default `selkies-cloud`).
- One Pod, optional PVC, optional wallpaper ConfigMap, and a per-Pod NetworkPolicy.
- `kubectl port-forward` provides the control plane's upstream; the public TLS proxy still binds host ports.
- GPU: `runtimeClassName: nvidia` + `nvidia.com/gpu: 1`.
- Isolation:
  - `open`: egress allowed.
  - `isolated`: ingress denied, egress only DNS to kube-system.
  - `allowlist`: DNS + configured CIDRs/ports.
- No privileged containers, no hostPath.

## Client (NSH)

The client never loads the remote server into the WebView:

- A local Axum server on `127.0.0.1:<random>` serves the UI.
- Rust performs login and API calls with `reqwest`, optionally accepting self-signed certificates.
- To open a desktop, the client starts a local TCP listener and pipes bytes to the server's desktop TLS port (`native-tls`, optionally accepting the self-signed certificate).
- The WebView loads `http://127.0.0.1:<tunnel>/?ticket=...`; the ticket flows through the tunnel to the server proxy.
- Each desktop opens in its own native window; closing it does not close the management window.
- A random UI token protects the loopback API from other local processes.

## Failure behavior

- Provider operations return errors with stderr; the instance is marked `error` and the message is visible in the UI.
- If the control plane restarts, it scans running instances and re-establishes Docker upstreams / Kubernetes port-forwards and TLS proxies.
- If a container/pod disappeared, the instance is marked `stopped`.
- `delete` best-effort removes provider resources, then the DB row.