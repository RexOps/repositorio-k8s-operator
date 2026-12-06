# Security Policy

## Supported Versions

The following versions of `repositorio-k8s` currently receive security updates:

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |
| `main` (unreleased) | Yes |

## Security Model Context

`repositorio-k8s` runs two components with distinct privilege boundaries:

- **Controller (`repositorio-k8s controller`)**: Runs as a non-root container (`65532:65532`, read-only root filesystem, all Linux capabilities dropped) with read-only cluster RBAC permissions on `nodes`, `pods`, and `replicasets` plus `coordination.k8s.io` `leases` when leader election is enabled.
- **Node Agent (`repositorio-k8s agent`)**: Runs as a `DaemonSet` with read-only access to the host root filesystem (`/host`) and container runtime socket (e.g. `/run/containerd/containerd.sock`) to generate CycloneDX SBOMs locally.

Because of these permissions and Repositorio API credentials (`REPOSITORIO_API_TOKEN`, `REPOSITORIO_TOKEN_FILE`, `REPOSITORIO_SESSION_TOKEN`, `REPOSITORIO_USER`/`REPOSITORIO_PASSWORD`), we treat security reports with high priority.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred)**:
   Submit a confidential advisory at [https://github.com/rexops/repositorio-k8s/security/advisories/new](https://github.com/rexops/repositorio-k8s/security/advisories/new).
2. **Email**:
   Send an email to `security@dunkel.tech` with the subject prefix `[repositorio-k8s security]`.

Please include as much of the following information as possible:

- Affected component (`controller`, `agent`, Helm chart, or Kustomize manifests) and version/commit
- Description of the vulnerability and potential impact (for example, privilege escalation, RBAC bypass, token disclosure, or SBOM/image parsing issue)
- Step-by-step reproduction instructions or a minimal proof of concept
- Any suggested remediation or mitigation, if known

## Response & Disclosure Process

- **Acknowledgement**: We aim to acknowledge receipt of your report within **3 business days**.
- **Triage & Updates**: We will evaluate the severity, confirm reproducibility, and share an initial assessment and timeline with you.
- **Coordinated Disclosure**: We will work on a fix and coordinate a release and security advisory with you before public disclosure.
