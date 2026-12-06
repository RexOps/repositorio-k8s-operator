# repositorio-k8s Helm Chart

Helm chart for deploying `repositorio-k8s` (the Kubernetes Service Tree controller and/or the per-node Syft SBOM agent) into a Kubernetes cluster.

## Prerequisites

- Kubernetes >= 1.24
- Helm >= 3.x
- A running Repositorio server and an `infrastructure`-scoped JWT API token (or admin credentials)

## Installation Examples

### 1. Recommended: Pre-existing Secret (`auth.existingSecret`)

Create the credentials Secret first, then install the chart:

```sh
kubectl create namespace repositorio-k8s
kubectl -n repositorio-k8s create secret generic repositorio-k8s-credentials \
  --from-literal=REPOSITORIO_API_TOKEN="<jwt-token>"

helm upgrade --install repositorio-k8s charts/repositorio-k8s \
  --namespace repositorio-k8s \
  --set repositorio.apiUrl="https://repositorio.example.net" \
  --set repositorio.clusterName="k8s-prod" \
  --set auth.existingSecret="repositorio-k8s-credentials"
```

### 2. Chart-Managed Secret (`auth.apiToken`)

Let Helm create and manage the credentials Secret:

```sh
helm upgrade --install repositorio-k8s charts/repositorio-k8s \
  --namespace repositorio-k8s \
  --create-namespace \
  --set repositorio.apiUrl="https://repositorio.example.net" \
  --set repositorio.clusterName="k8s-prod" \
  --set auth.apiToken="<jwt-token>"
```

### 3. Rotatable Token File (`auth.tokenFile`)

Mount a token Secret as a read-only file so pods pick up rotated tokens without restarting:

```sh
kubectl -n repositorio-k8s create secret generic repositorio-k8s-token-file \
  --from-literal=token="<jwt-token>"

helm upgrade --install repositorio-k8s charts/repositorio-k8s \
  --namespace repositorio-k8s \
  --set repositorio.apiUrl="https://repositorio.example.net" \
  --set repositorio.clusterName="k8s-prod" \
  --set auth.tokenFile.enabled=true \
  --set auth.tokenFile.secretName="repositorio-k8s-token-file"
```

### 4. Controller-Only Deployment

Deploy only the Service Tree controller without the DaemonSet node agent:

```sh
helm upgrade --install repositorio-k8s charts/repositorio-k8s \
  --namespace repositorio-k8s \
  --set repositorio.apiUrl="https://repositorio.example.net" \
  --set repositorio.clusterName="k8s-prod" \
  --set auth.existingSecret="repositorio-k8s-credentials" \
  --set agent.enabled=false
```

### 5. Custom Container Runtime Socket (e.g. k3s)

Override `agent.runtimeSocket.hostPath` when containerd runs at a non-default socket path:

```sh
helm upgrade --install repositorio-k8s charts/repositorio-k8s \
  --namespace repositorio-k8s \
  --set repositorio.apiUrl="https://repositorio.example.net" \
  --set repositorio.clusterName="k8s-k3s" \
  --set auth.existingSecret="repositorio-k8s-credentials" \
  --set agent.runtimeSocket.hostPath="/run/k3s/containerd/containerd.sock"
```

## Key Configuration Parameters

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/rexops/repositorio-k8s` | Container image repository |
| `image.tag` | `"latest"` | Container image tag |
| `image.pullPolicy` | `IfNotPresent` | Container image pull policy |
| `rbac.create` | `true` | Create RBAC Roles, ClusterRoles, and Bindings |
| `repositorio.apiUrl` | `https://repositorio.example.net` | Base URL of the Repositorio server |
| `repositorio.clusterName` | `k8s-prod` | Cluster name mapped to the Service Tree `group` |
| `repositorio.environment` | `Produktion` | Environment label assigned to compute node `system` entries |
| `repositorio.orphanPolicy` | `delete` | Orphan handling policy (`keep`, `unassign`, or `delete`) |
| `repositorio.includeNamespaces` | `[]` | Optional namespace allowlist |
| `repositorio.excludeNamespaces` | `["kube-system","kube-public","kube-node-lease"]` | Optional namespace denylist |
| `repositorio.resyncInterval` | `5m` | Informer resync and reconciliation interval |
| `repositorio.debounceInterval` | `2s` | Event coalescing window |
| `repositorio.healthAddr` | `:8081` | Health server bind address (`disabled` turns off probes) |
| `auth.existingSecret` | `""` | Existing Secret name for `envFrom` credentials |
| `auth.apiToken` | `""` | Inline JWT API token for chart-managed Secret |
| `auth.sessionToken` | `""` | Inline 64-hex session token for chart-managed Secret |
| `auth.user` / `auth.password` | `""` | Inline admin credentials for chart-managed Secret |
| `auth.tokenFile.enabled` | `false` | Enable rotatable `REPOSITORIO_TOKEN_FILE` mode |
| `controller.enabled` | `true` | Enable controller Deployment |
| `controller.replicas` | `1` | Controller replica count |
| `controller.leaderElection.enabled` | `true` | Enable Lease-based leader election |
| `controller.podDisruptionBudget.enabled` | `false` | Create a PodDisruptionBudget for the controller |
| `agent.enabled` | `true` | Enable node agent DaemonSet |
| `agent.nodeScanInterval` | `1h` | Periodic host OS SBOM scan interval |
| `agent.imageSourceScheme` | `containerd` | Syft image pull source (`containerd`, `docker`, `registry`) |
| `agent.imageCacheSize` | `256` | Max cached image SBOMs per agent |
| `agent.runtimeSocket.hostPath` | `/run/containerd/containerd.sock` | Host container runtime socket path |

See [values.yaml](values.yaml) for the complete list of supported values.
