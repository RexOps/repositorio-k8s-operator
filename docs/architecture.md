# Architecture

## Overview

`repositorio-k8s` continuously synchronizes Kubernetes cluster topology, host OS SBOMs, and container image SBOMs into Repositorio's Service Tree for continuous vulnerability tracking and CVE scanning.

The project compiles into a single static Go binary (`CGO_ENABLED=0`, packaged in `gcr.io/distroless/static-debian12`), embeds `modernc.org/sqlite` for pure-Go RPM and package database inspection without CGO, emits structured JSON logs via `log/slog` to `stderr`, and requires no Custom Resource Definitions (CRDs). The CLI exposes three subcommands (`controller`, `agent`, `version`):

1. **Controller (`repositorio-k8s controller`)** — deployed as a central `Deployment` (with optional `coordination.k8s.io/v1` `Lease` leader election). It watches Kubernetes `Node`, `Pod`, and `ReplicaSet` resources and reconciles Repositorio's Service Tree in real time.
2. **Node Agent (`repositorio-k8s agent`)** — deployed as a `DaemonSet` on every compute node (including control-plane nodes via an `operator: Exists` toleration). It watches only node-local `Pod` objects (`spec.nodeName=<node>`) and generates deterministic CycloneDX 1.6 JSON SBOMs locally using Syft as an embedded Go library (`github.com/anchore/syft`), requiring no external Trivy binary inside the cluster.

```mermaid
flowchart LR
    K8s["Kubernetes API Server"]
    Ctrl["Controller Deployment (repositorio-k8s controller)"]
    Agent["Node Agent DaemonSet (repositorio-k8s agent)"]
    HostFS["Host RootFS (/host, read-only)"]
    CRI["Container Runtime Socket (/run/containerd/containerd.sock)"]
    Syft["Embedded Syft + LRU Cache"]
    RepoAPI["Repositorio Admin API (/_repositorio/admin/*)"]
    Trivy["Repositorio Async Worker (trivy sbom --scanners vuln --offline-scan)"]

    K8s -->|"Watch Nodes, Pods, ReplicaSets, Leases"| Ctrl
    K8s -->|"Watch Pods (spec.nodeName)"| Agent
    HostFS -->|"Host OS scan"| Syft
    CRI -->|"Local image scan"| Syft
    Syft --- Agent
    Ctrl -->|"Reconcile group / system / service nodes"| RepoAPI
    Agent -->|"Upload or rescan CycloneDX 1.6 JSON SBOMs"| RepoAPI
    RepoAPI --> Trivy
```

## Service Tree Mapping & Identity Model

Kubernetes resources map onto Repositorio's `group` → `system` → `service` hierarchy:

- **`group`**: Kubernetes cluster (`REPOSITORIO_K8S_CLUSTER_NAME`), with deterministic `externalId` `k8s:<cluster>:group`.
- **`system`** (child of `group`, requires `environment` via `REPOSITORIO_K8S_ENVIRONMENT`, default `Produktion`, max 60 characters): compute node (`node.Name`), receiving the host OS SBOM, with deterministic `externalId` `k8s:<cluster>:node:<node>`.
- **`service`** (child of `system`): running pod or container workload, receiving the container image SBOM:
  - Single-container pods map to `<namespace>/<pod>`.
  - Multi-container pods map to `<namespace>/<pod>/<container>`.
  - Active containers include both `spec.containers` and Kubernetes native sidecar init containers (`spec.initContainers` with `restartPolicy: Always`).
  - Pod eligibility excludes unscheduled pods (`spec.nodeName == ""`), terminating pods (`deletionTimestamp != nil`), terminal pods (`Succeeded` or `Failed`), and namespaces filtered out by `REPOSITORIO_K8S_INCLUDE_NAMESPACES` / `REPOSITORIO_K8S_EXCLUDE_NAMESPACES`.

### Deterministic Sanitization & External IDs

All labels and identifiers are normalized in `internal/repositorio/sanitize.go`:

- ASCII control characters (`< 0x20`, `0x7f`) are stripped and leading/trailing whitespace is trimmed.
- Repositorio field limits are enforced: `MaxNameLength = 120`, `MaxEnvironmentLength = 60`, `MaxExternalIDLength = 255`, and `MaxFilenameLength = 255` (preserving short filename extensions up to 32 runes).
- Over-length names, external IDs, and filenames are deterministically truncated with a `-<16-hex-sha256>` suffix to prevent collisions.
- For each pod container, the controller resolves a logical `workloadKey` from `OwnerReferences` (`Pod` → `ReplicaSet` → owning controller such as `Deployment`, or direct owner such as `StatefulSet`, `DaemonSet`, or `Job`, falling back to `Pod/<namespace>/<pod>`). The reconciler assigns per-replica slot identifiers of the form `k8s:<cluster>:wl:<workloadKey>:<container>#<slot>` (starting at `#0`), preserving service identity across controller restarts and manual UI renames.

## Controller & Dynamic Reconciliation

The controller uses a `SharedInformerFactory` watching `Node`, `Pod`, and `ReplicaSet` objects (higher-level controllers such as `Deployment`, `StatefulSet`, and `DaemonSet` are inferred via `OwnerReferences` without requiring extra RBAC permissions). Informer events are coalesced through a debounce window (`REPOSITORIO_K8S_DEBOUNCE_INTERVAL`, default `2s`) alongside a periodic full resync (`REPOSITORIO_K8S_RESYNC_INTERVAL`, default `5m`), with snapshot reconciliations serialized under `reconcileMu`.

### Multi-Tier Service Matching

`WorkloadTracker` (`internal/controller/tracker.go`) tracks active `serviceKey → repositorioID` mappings in memory and pairs departed entries with successor pods sharing the same `(workloadKey, containerName)` slot. During reconciliation (`internal/repositorio/reconciler.go`), `matchService` resolves existing Repositorio service nodes in five stages:

1. `KnownNodeID` retained by `WorkloadTracker`.
2. Unclaimed `service` with a matching name under the target `system`.
3. Unclaimed `service` with a matching name anywhere in the cluster — handles **pod migration** (`Node A` → `Node B`) by updating `parentId` via `PUT /_repositorio/admin/infrastructure/nodes/:id`, preserving node IDs, links, and scan history.
4. Unclaimed `service` matching `PreviousName` in the cluster — handles **rollouts and pod renames** by updating `name` and `parentId` via `PUT` instead of creating orphaned entries.
5. Unclaimed `service` matching the workload `externalId` prefix (`<prefix>#*`, ordered deterministically) — handles **controller restarts and manual UI renames**.

`group` and `system` nodes match by `externalId` first and fall back to case-insensitive name matching, backfilling `externalId` when missing. If a `POST` encounters `HTTP 409 Conflict`, the reconciler refreshes the overview index and re-resolves the existing node.

### Orphan Handling & Leader Election

- **Orphan policy (`REPOSITORIO_K8S_ORPHAN_POLICY`)**:
  - `keep` (binary default): leaves removed workloads and nodes attached to their last parent.
  - `unassign`: detaches removed cluster services by setting `parentId: null` via `PUT` (skipping `409` conflicts).
  - `delete` (default in Kustomize/Helm manifests): deletes orphan `service` nodes first and then orphan `system` nodes via `DELETE /_repositorio/admin/infrastructure/nodes/:id` (treating `404` as already deleted and skipping `409` conflicts).
- **Leader election (`REPOSITORIO_K8S_LEADER_ELECT`)**: optional `coordination.k8s.io/v1` `Lease` lock (`false` by default in the binary, `true` in deployment manifests), configured with `15s` lease duration, `10s` renew deadline, `2s` retry period, and `ReleaseOnCancel: true`.

## Node Agent & Native SBOM Generation (Syft)

Each node agent runs a node-scoped Pod Informer (`FieldSelector: spec.nodeName=<REPOSITORIO_K8S_NODE_NAME>`) and serializes two synchronization loops under `syncMu`:

- **Host OS SBOMs:** Scanned at startup and every `REPOSITORIO_K8S_NODE_SCAN_INTERVAL` (default `1h`) from `REPOSITORIO_K8S_HOST_ROOT` (default `/host`, mounted read-only). Virtual, temporary, and runtime paths are excluded by default (`./proc/**`, `./sys/**`, `./dev/**`, `./tmp/**`, `./run/**`, `./var/lib/containerd/**`, `./var/lib/kubelet/**`, `./var/lib/docker/**`, `./var/lib/cni/**`, `./var/log/**`, `./mnt/**`, `./media/**`).
- **Container Image SBOMs:** Triggered by debounced pod events (`2s`) and periodic resyncs (`5m`). Images are scanned directly via the local container runtime store (default `REPOSITORIO_K8S_IMAGE_SOURCE_SCHEME=containerd`, socket `/run/containerd/containerd.sock`, namespace `k8s.io`), avoiding registry pull-secret duplication. Syft source resolution also supports `docker`, `registry` (`oci-registry`), `podman`, `docker-archive`, `oci-archive`, `oci-dir`, and `docker-pullable://` translation.
- **Image Reference Fallback:** `internal/agent/pods.go` orders candidate references as `status.imageID` → `status.image` → `spec.image`. For synthetic containerd import references (`import-*`, such as images loaded via `kind load` or `ctr import`), `status.image` and `spec.image` are tried before stripped or raw `imageID`.
- **Fast Retry Backoff:** When the controller has not yet created the target `system` or `service` node in Repositorio, host and pod syncs independently schedule exponential retries starting at `REPOSITORIO_K8S_MISSING_RETRY_INTERVAL` (default `10s`) up to `min(60s, ResyncInterval)`.
- **Deterministic CycloneDX 1.6 Output:** `internal/sbom/syft_generator.go` encodes compact CycloneDX JSON (`specVersion` `1.6`, `Pretty: false`), strips `metadata.timestamp` and `serialNumber` for deterministic SHA-256 digests, and validates the CycloneDX header, non-empty component count, unique `bom-ref` identifiers, and Repositorio's 10 MiB payload limit (`MaxSBOMBytes`).
- **Caching & Upload Deduplication:** `CachedGenerator` (`internal/sbom/cache.go`) wraps image SBOM generation with an in-memory LRU cache (`REPOSITORIO_K8S_IMAGE_CACHE_SIZE`, default `256`) and single-flight deduplication across concurrent calls (host scans bypass the cache). Before uploading, `repositorio.EvaluateSBOMAction` compares the SBOM SHA-256 digest against the node's latest Repositorio import:
  - Unchanged digest in state `scanned` or `scanning` → `skip`
  - Unchanged digest in state `failed` or `interrupted` → `rescan` (`POST /_repositorio/admin/infrastructure/imports/:id/rescan`)
  - Missing or changed digest → `upload` (`POST /_repositorio/admin/infrastructure/imports`), which Repositorio scans asynchronously with `trivy sbom --scanners vuln --offline-scan`.

## Repositorio API Integration & Authentication

`HTTPClient` (`internal/repositorio/http_client.go`) supports four authentication mechanisms in order of precedence:

1. **`REPOSITORIO_TOKEN_FILE`**: Reads a JWT or 64-hex token from a mounted file, caches it by `(modTime, size)`, reloads automatically on file rotation, and forces a file reload + single retry on `HTTP 401`.
2. **`REPOSITORIO_API_TOKEN`** *(recommended)*: Static `infrastructure`-scoped JWT API token.
3. **`REPOSITORIO_SESSION_TOKEN`**: Static 64-hex session token.
4. **`REPOSITORIO_USER` + `REPOSITORIO_PASSWORD`**: Session login via `POST /_repositorio/admin/session` with proactive refresh `60s` before the 8-hour TTL, mutex-coordinated refresh on `HTTP 401`, and `DELETE /_repositorio/admin/session` on shutdown.

### Repositorio Endpoints Used

| Method & Path | Purpose |
| --- | --- |
| `GET /_repositorio/admin/infrastructure` | Fetch Service Tree nodes, links, and latest SBOM import summaries. |
| `POST /_repositorio/admin/infrastructure/nodes` | Create `group`, `system`, or `service` nodes. |
| `PUT /_repositorio/admin/infrastructure/nodes/:id` | Update node name, `parentId`, `environment`, or `externalId` (re-parenting, renaming, unassigning). |
| `DELETE /_repositorio/admin/infrastructure/nodes/:id` | Delete orphan `service` and `system` nodes (`?cascade=1` optional). |
| `POST /_repositorio/admin/infrastructure/imports` | Upload CycloneDX JSON SBOM (`?target=<nodeID>&filename=<name>`, `HTTP 202`). |
| `POST /_repositorio/admin/infrastructure/imports/:id/rescan` | Re-trigger Trivy scan for a failed or interrupted import with matching digest (`HTTP 202`). |
| `POST /_repositorio/admin/session` | Authenticate with username/password when using session login. |
| `DELETE /_repositorio/admin/session` | Revoke client-managed session token on graceful shutdown. |

## Health Probes, Security & RBAC

- **HTTP Health Server (`internal/health/server.go`):** Both modes serve `/healthz` (`200 OK`) and `/readyz` (`200 OK` once informer caches sync or leader election is active; `503 Service Unavailable` beforehand and during shutdown) on `REPOSITORIO_K8S_HEALTH_ADDR` (default `:8081`; set to `disabled` to turn off).
- **Minimal RBAC:**
  - Controller `ClusterRole`: `get`, `list`, `watch` on `nodes`, `pods`, and `apps/replicasets`.
  - Controller namespaced `Role`: `get`, `list`, `watch`, `create`, `update`, `patch` on `coordination.k8s.io/leases`.
  - Agent `ClusterRole`: `get`, `list`, `watch` on `pods`.
- **Container Security Contexts:**
  - Both containers run on `gcr.io/distroless/static-debian12` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: [ALL]`.
  - The controller runs non-root (`runAsNonRoot: true`, `UID/GID 65532`, `seccompProfile: RuntimeDefault`).
  - The agent runs as `UID 0` solely to read `/host` and `/run/containerd/containerd.sock` (both mounted read-only), mounts an `emptyDir` at `/tmp`, and tolerates all taints (`operator: Exists`).

## Deployment & Repository Layout

`repositorio-k8s` supports two deployment workflows:

- **Helm Chart (`charts/repositorio-k8s/`):** Parameterized chart with `values.schema.json` validation, independent toggles for `controller.enabled` and `agent.enabled`, optional `PodDisruptionBudget`, `existingSecret` / inline credentials / rotatable `tokenFile` mounts (including CSI or Vault sidecars via `extraVolumes`), and configurable container runtime socket paths (e.g., `/run/k3s/containerd/containerd.sock`).
- **Kustomize (`deploy/base/` & `deploy/overlays/kind/`):** Base manifests for standard clusters plus a 3-node `kind` overlay and sample workload for local end-to-end verification.

### Package Structure

- `cmd/repositorio-k8s/` — CLI entry point (`controller`, `agent`, `version`) and signal handling.
- `internal/config/` — Environment variable parsing and mode-specific validation.
- `internal/repositorio/` — Domain types, deterministic sanitization, HTTP client with token/session handling, and Service Tree reconciler.
- `internal/sbom/` — Native Syft CycloneDX 1.6 generator, deterministic normalizer/validator, and LRU/single-flight image cache.
- `internal/controller/` — Kubernetes client loader, `SharedInformerFactory` loop, `WorkloadTracker`, and lease leader election.
- `internal/agent/` — Node-scoped pod informer, host/container SBOM sync loops, fallback image resolver, and exponential retry backoff.
- `internal/health/` — `/healthz` and `/readyz` HTTP probe server.
- `deploy/` — Kustomize base manifests and `kind` local testing overlay.
- `charts/repositorio-k8s/` — Helm chart templates, defaults, schema, and chart documentation.
- `docs/` — Architecture documentation.
