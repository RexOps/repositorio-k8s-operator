# repositorio-k8s

[![CI](https://github.com/rexops/repositorio-k8s/actions/workflows/ci.yml/badge.svg)](https://github.com/rexops/repositorio-k8s/actions/workflows/ci.yml)
[![Release](https://github.com/rexops/repositorio-k8s/actions/workflows/release.yml/badge.svg)](https://github.com/rexops/repositorio-k8s/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Kubernetes controller and node agent that continuously synchronize cluster topology, host OS SBOMs, and container image SBOMs into Repositorio's Service Tree for vulnerability scanning.

## Architecture

`repositorio-k8s` compiles into a single static Go binary with two runtime modes and requires no Custom Resource Definitions (CRDs):

- **Controller (`repositorio-k8s controller`)**: Runs as a central `Deployment` with optional `Lease`-based leader election. It watches Kubernetes `Node`, `Pod`, and `ReplicaSet` resources in real time and reconciles Repositorio's `group` (cluster) -> `system` (compute node) -> `service` (pod/container) hierarchy, updating existing nodes in place across pod migrations and deployment rollouts.
- **Node Agent (`repositorio-k8s agent`)**: Runs as a `DaemonSet` on every compute node (including control-plane nodes). It uses Syft as an embedded Go library (`github.com/anchore/syft`) to generate deterministic CycloneDX JSON SBOMs for both the host root filesystem (`/host` read-only) and locally running container images, deduplicating uploads by SHA-256 digest.

See [docs/architecture.md](docs/architecture.md) for full design details.

## Development

All tools (`go`, `golangci-lint`, `gopls`, `kubectl`, `kustomize`, `helm`, `kind`, `trivy`) are managed with [devenv](https://devenv.sh/).

```sh
devenv shell -- go build ./cmd/repositorio-k8s
devenv shell -- go test -race ./...
devenv test
devenv shell -- kustomize build deploy/base
devenv shell -- helm lint charts/repositorio-k8s
```

## Configuration

| Variable | Mode | Default | Description |
| --- | --- | --- | --- |
| `REPOSITORIO_API_URL` | Both | — | Base URL of the Repositorio server (for example `https://repositorio.example.net`). |
| `REPOSITORIO_API_TOKEN` | Both | — | Recommended: `infrastructure`-scoped JWT API token (alternative to user/password or token file). |
| `REPOSITORIO_TOKEN_FILE` | Both | — | Path to a file containing a bearer/JWT token (reloaded automatically on rotation). |
| `REPOSITORIO_USER` | Both | — | Repositorio admin username (alternative to `REPOSITORIO_API_TOKEN` / `REPOSITORIO_SESSION_TOKEN`). |
| `REPOSITORIO_PASSWORD` | Both | — | Repositorio admin password. |
| `REPOSITORIO_SESSION_TOKEN` | Both | — | Existing 64-hex Repositorio session token (alternative to `REPOSITORIO_API_TOKEN`). |
| `REPOSITORIO_K8S_CLUSTER_NAME` | Both | — | Cluster name mapped to the top-level Service Tree `group`. |
| `REPOSITORIO_K8S_ENVIRONMENT` | Controller | `Produktion` | Environment label assigned to compute node `system` entries. |
| `REPOSITORIO_K8S_ORPHAN_POLICY` | Controller | `keep` | How to handle removed workloads and nodes (`keep`, `unassign`, or `delete`). |
| `REPOSITORIO_K8S_INCLUDE_NAMESPACES` | Both | — | Optional comma-separated namespace allowlist. |
| `REPOSITORIO_K8S_EXCLUDE_NAMESPACES` | Both | — | Optional comma-separated namespace denylist. |
| `REPOSITORIO_K8S_RESYNC_INTERVAL` | Both | `5m` | Informer resync and periodic reconciliation interval. |
| `REPOSITORIO_K8S_DEBOUNCE_INTERVAL` | Both | `2s` | Coalescing window for bursty Kubernetes events. |
| `REPOSITORIO_K8S_LEADER_ELECT` | Controller | `false` | Enable `coordination.k8s.io/v1` `Lease` leader election. |
| `REPOSITORIO_K8S_NODE_NAME` | Agent | — | Compute node name (populated via Downward API `spec.nodeName`). |
| `REPOSITORIO_K8S_HOST_ROOT` | Agent | `/host` | Host root filesystem mount path scanned by the agent. |
| `REPOSITORIO_K8S_NODE_SCAN_INTERVAL` | Agent | `1h` | Periodic host OS SBOM scan interval. |
| `REPOSITORIO_K8S_IMAGE_SOURCE_SCHEME` | Agent | `containerd` | Default Syft image pull source (`containerd`, `docker`, `registry`). |
| `REPOSITORIO_K8S_IMAGE_CACHE_SIZE` | Agent | `256` | Maximum number of image SBOMs cached in memory per agent. |
| `REPOSITORIO_K8S_MISSING_RETRY_INTERVAL` | Agent | `10s` | Initial retry delay when target Service Tree nodes are not created yet. |
| `REPOSITORIO_K8S_HEALTH_ADDR` | Both | `:8081` | Listen address for `/healthz` and `/readyz` HTTP probes (`disabled` to turn off). |

## Build and Deploy

Build the container image:

```sh
docker build -t ghcr.io/rexops/repositorio-k8s:latest .
```

Create a scoped `infrastructure` JWT API token in Repositorio (`Admin UI -> API-Tokens` or `repositorio --token-create`), create the credentials secret (see [deploy/base/secret.example.yaml](deploy/base/secret.example.yaml)), and apply the Kustomize manifests after updating [deploy/base/configmap.yaml](deploy/base/configmap.yaml):

```sh
kubectl create namespace repositorio-k8s
kubectl -n repositorio-k8s create secret generic repositorio-k8s-credentials \
  --from-literal=REPOSITORIO_API_TOKEN="<jwt-token>"
kubectl apply -k deploy/base
```

For automated token rotation without restarting pods, mount the token file into both the controller and agent containers and set `REPOSITORIO_TOKEN_FILE=/var/run/secrets/repositorio/token`. Alternatively, `REPOSITORIO_USER` and `REPOSITORIO_PASSWORD` remain supported for session-based login.

### Deploy with Helm

Install or upgrade `repositorio-k8s` using the Helm chart under [charts/repositorio-k8s](charts/repositorio-k8s/README.md):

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

To deploy only the controller without the node agent DaemonSet, pass `--set agent.enabled=false`. See [charts/repositorio-k8s/README.md](charts/repositorio-k8s/README.md) for all chart values and authentication options (including inline tokens and rotatable `tokenFile` mounts).

## Local Testing with kind

Build the local container image and load it into a 3-node `kind` cluster:

```sh
docker build -t repositorio-k8s:kind .
devenv shell -- kind create cluster --name repositorio-e2e --config deploy/overlays/kind/kind-config.yaml
devenv shell -- kind load docker-image repositorio-k8s:kind --name repositorio-e2e
```

Create the credentials secret using an `infrastructure`-scoped JWT token, deploy the `kind` overlay and sample workload, and verify pods:

```sh
kubectl create namespace repositorio-k8s
kubectl -n repositorio-k8s create secret generic repositorio-k8s-credentials \
  --from-literal=REPOSITORIO_API_TOKEN="<jwt-token>"
kubectl apply -k deploy/overlays/kind
kubectl apply -f deploy/overlays/kind/sample-workload.yaml
kubectl -n repositorio-k8s get pods -o wide
```

Verify dynamic Service Tree reconciliation (in-place rollout update, node migration, and orphan deletion):

```sh
kubectl -n demo rollout restart deployment/web
kubectl cordon repositorio-e2e-worker && kubectl -n demo delete pod -l app=web
kubectl uncordon repositorio-e2e-worker
kubectl -n demo scale deployment/web --replicas=0
```

Clean up the local cluster:

```sh
devenv shell -- kind delete cluster --name repositorio-e2e
```

## Contributing

Contributions are welcome! Please read the [Contributing Guide](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening an issue or pull request.

## Security

Please do not open public issues for security vulnerabilities. Review [SECURITY.md](SECURITY.md) for private reporting instructions.

## License

`repositorio-k8s` is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution details.
