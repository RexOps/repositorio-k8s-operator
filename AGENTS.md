# Agent Guidelines

## Language

- All source code, comments, identifiers, log messages, tests, and documentation must be written in English.

## Commit Messages

- Use the Conventional Commits format (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`, etc.).
- Every commit message must be strictly single-line (subject line only, no multi-line body or footers).
- Write commit messages in Simple Technical English.

Examples:
- `chore: initialize Go project with devenv and agent guidelines`
- `feat: add Repositorio HTTP client for service tree updates`
- `fix: handle pod rename during deployment rollout`

## Development Environment

- All tools and dependencies (`go`, `golangci-lint`, `gopls`, `kubectl`, `kustomize`, `helm`, `kind`, `trivy`) are managed via `devenv` (`devenv.nix`, `devenv.yaml`).
- Run Go, linter, and Kubernetes commands through `devenv shell -- <command>`.
- Run `devenv test` before committing changes to verify `go vet`, `go test`, and `golangci-lint`.

## Project Structure

- `cmd/repositorio-k8s/` — CLI entry point for the `controller` and `agent` subcommands.
- `internal/config/` — configuration loading and validation from environment variables.
- `internal/repositorio/` — Repositorio HTTP API client and service tree domain types.
- `internal/sbom/` — native Syft CycloneDX SBOM generation interfaces and logic.
- `internal/controller/` — Kubernetes cluster watch and service tree reconciliation.
- `internal/agent/` — DaemonSet node agent for host OS and local container image SBOM collection.
- `charts/repositorio-k8s/` — Helm chart for deploying the controller and node agent into Kubernetes.
- `docs/architecture.md` — target architecture and implementation roadmap.
