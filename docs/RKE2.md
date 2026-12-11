# RKE2 deployment and network isolation

## Requirements

- RKE2 cluster with a default StorageClass for `/home/ubuntu` PVCs.
- `kubectl` on the control plane host, or deploy the control plane inside the cluster with the manifest below.
- NVIDIA GPU Operator / device plugin if GPU templates are used.

## Control plane on RKE2

`deploy/rke2-control-plane.yaml` runs `selkies-cloud` as a single-replica Deployment with `hostNetwork: true`. Host networking is deliberate:

- the control plane must bind desktop proxy ports (20000-40000) on the node;
- `kubectl port-forward` binds loopback ports that the proxy then reaches.

Build/publish the image first:

```bash
docker build -t ghcr.io/<owner>/selkies-cloud:latest .
docker push ghcr.io/<owner>/selkies-cloud:latest
```

Edit the image, `SC_PUBLIC_HOST`, secret, and storage class, then:

```bash
kubectl apply -f deploy/rke2-control-plane.yaml
```

The ServiceAccount gets a ClusterRole for the resources the scheduler manages. The kubeconfig is a ConfigMap pointing at the mounted service-account token and CA.

Open `https://<node-ip>:8443`.

### Security notes

- The control plane is cluster-admin-ish for pods/PVCs/NetworkPolicies in its namespace. Treat it as infrastructure.
- `hostNetwork` exposes 8443 and 20000-40000 on that node. Firewall them to your users.
- The pod does not need a Docker socket when using the RKE2 provider.

## Network isolation semantics

Each instance gets a NetworkPolicy named after the Pod:

```yaml
policyTypes: ["Ingress", "Egress"]
ingress: []
```

- **open**: `egress: [{}]` (all destinations).
- **isolated**: only UDP/TCP 53 to `kube-system`.
- **allowlist**: DNS plus `egress_json` entries.

Example allowlist:

```json
[
  {"cidr": "10.20.0.0/16", "ports": [443, 5432]},
  {"cidr": "192.168.50.10/32", "ports": [22]}
]
```

Ports are emitted as TCP. If you need UDP or all ports, add an empty `ports` array to omit the port restriction.

### Port-forward and NetworkPolicy

`kubectl port-forward` goes through the kubelet/API server rather than a normal Pod ingress path. Depending on the CNI, default-deny ingress may still block it. If a desktop never becomes reachable:

1. Check `kubectl -n selkies-cloud logs deploy/selkies-cloud`.
2. Test `kubectl -n selkies-cloud port-forward pod/<pod> 18080:8080`.
3. If the CNI enforces policy on kubelet traffic, add an ingress rule allowing TCP 8080 from the node/control-plane CIDR. This is deployment-specific; do not open ingress to all pods blindly.

## Docker vs RKE2 isolation

Docker's bridge driver can provide **open** or **internal** (no egress) networks. For `internal`, Selkies Cloud attaches a tiny `alpine/socat` gateway to the internal network and a shared management bridge so the control plane can still reach TCP 8080; the desktop keeps no route out. It cannot express a reliable CIDR/port allowlist per container without extra tooling. Templates using `allowlist` are rejected for the Docker provider.

For strict tenant isolation, use RKE2 and the NetworkPolicy modes.

## Storage

- Persistence uses a PVC named `<pod>-home` mounted at `/home/ubuntu`.
- Size is the template's `storage_gb`.
- Deleting an instance deletes the PVC (data is intentionally lost).
- Set `kube_storage_class` in the UI if the default StorageClass is not appropriate; the manifest support is wired through the template renderer.

## Cleanup

Stopping an instance deletes the Pod and NetworkPolicy but keeps the PVC (the definition of "关机"). Starting it recreates the Pod with the same PVC. Deleting the instance deletes the PVC and ConfigMap.