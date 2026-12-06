# Architecture

## Overview

`repositorio-k8s` synchronizes Kubernetes cluster topology and SBOMs into Repositorio's Service Tree so workloads and compute nodes can be tracked and scanned for CVEs continuously.

The project compiles into a single static Go binary with two runtime modes and requires no Custom Resource Definitions (CRDs):

1. **Controller (`repositorio-k8s controller`)** — deployed as a central Deployment (1 replica with leader election), configured via `ConfigMap` and `Secret`. It watches Kubernetes API resources (`Node`, `Pod`, `ReplicaSet`, `Deployment`, `StatefulSet`, `DaemonSet`) and reconciles the Repositorio Service Tree in real time.
2. **Node Agent (`repositorio-k8s agent`)** — deployed as a DaemonSet on every compute node. It generates CycloneDX JSON SBOMs locally using Syft as a native Go library (`github.com/anchore/syft`), requiring no external Trivy binary inside the cluster.

## Native SBOM Generation (Syft)

- **Host OS SBOMs:** The agent mounts the host root filesystem read-only at `/host` and generates a CycloneDX JSON SBOM excluding virtual/runtime paths (`/proc`, `/sys`, `/dev`, `/tmp`, `/var/lib/containerd`, `/var/lib/kubelet`) to stay under Repositorio's 10 MiB upload limit.
- **Container Image SBOMs:** The agent scans container images directly via the local CRI/containerd runtime store, avoiding registry pull-secret duplication and deduplicating scans by `imageID` digest.
- **Server-Side Scanning:** Uploaded CycloneDX JSON SBOMs are scanned asynchronously by Repositorio's `trivy sbom --scanners vuln --offline-scan` worker.

## Service Tree Mapping

Kubernetes resources map to Repositorio's `group` → `system` → `service` hierarchy:

- `group`: Kubernetes cluster (e.g., `k8s-prod`).
- `system` (child of `group`, requires `environment`): compute node (`node.Name`), receiving the host OS SBOM.
- `service` (child of `system`): pod or container workload (`<namespace>/<pod>` or `<namespace>/<pod>/<container>`), deterministically truncated to Repositorio's 120-character name limit when necessary.

## Dynamic Reconciliation

- **Pod migration (Node A → Node B):** The controller updates the existing service node's `parentId` via `PUT /_repositorio/admin/infrastructure/nodes/:id`, preserving node IDs, links, and SBOM scan history.
- **Deployment rollouts & pod renames:** The controller tracks successor pods via `OwnerReferences` and updates the existing service node name and parent via `PUT` rather than accumulating orphaned nodes.
- **Image updates:** A new SBOM is uploaded via `POST /_repositorio/admin/infrastructure/imports` only when the image or SBOM SHA-256 digest changes.

## Planned Repositorio Backend Extensions

The following enhancements are tracked separately in `/Users/jgehring/p/r/repositorio`:

- `DELETE /_repositorio/admin/infrastructure/nodes/:id` for clean scale-down and node deprovisioning.
- Optional `external_id` / metadata fields on `repositorio_infrastructure_nodes` for resilient matching across manual UI renames.
- Optional long-lived API tokens in addition to 8-hour admin session tokens.

## Implementation Roadmap

- **Phase 1:** `internal/repositorio` — HTTP client, automatic session re-authentication, service tree reconciliation, and unit tests.
- **Phase 2:** `internal/sbom` — native Syft CycloneDX generator for host rootfs and container images, plus compatibility tests against `trivy sbom`.
- **Phase 3:** `internal/controller` — Kubernetes Informers/workqueue controller for nodes, pods, and workloads with dynamic updates.
- **Phase 4:** `internal/agent` — DaemonSet agent, Kustomize deployment manifests (`deploy/`), and end-to-end verification on `kind`.
