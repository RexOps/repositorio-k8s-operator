# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Kubernetes controller (`repositorio-k8s controller`) watching `Node`, `Pod`, and `ReplicaSet` resources with `coordination.k8s.io/v1` `Lease` leader election and multi-tier Service Tree reconciliation (`group` -> `system` -> `service`).
- Deterministic `externalId` tracking, name/filename sanitization, and configurable orphan policies (`keep`, `unassign`, `delete`).
- DaemonSet node agent (`repositorio-k8s agent`) generating deterministic CycloneDX 1.6 JSON SBOMs via embedded Syft (`github.com/anchore/syft`) for host OS root filesystems and container images with an in-memory LRU cache and fast retry backoff.
- Authentication support for `infrastructure`-scoped JWT API tokens (`REPOSITORIO_API_TOKEN`), auto-reloaded token files (`REPOSITORIO_TOKEN_FILE`), session tokens, and username/password login.
- HTTP `/healthz` and `/readyz` health probe endpoints.
- Kustomize manifests (`deploy/base`) and a 3-node `kind` local testing overlay (`deploy/overlays/kind`).
- Helm chart (`charts/repositorio-k8s`) supporting controller-only or full deployment, `existingSecret`, inline secret creation, and rotatable `tokenFile` mounts.
- Apache License 2.0, `NOTICE`, community health files, GitHub issue/PR templates, Dependabot configuration, and CI/release workflows.

[Unreleased]: https://github.com/rexops/repositorio-k8s/commits/main
