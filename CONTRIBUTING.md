# Contributing to repositorio-k8s

Thank you for your interest in contributing to `repositorio-k8s`! We welcome bug reports, feature proposals, documentation improvements, and pull requests.

## Code of Conduct

This project adheres to the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior to `security@dunkel.tech`.

## Getting Started

### Prerequisites

All development tools and dependencies (`go`, `golangci-lint`, `gopls`, `kubectl`, `kustomize`, `helm`, `kind`, `trivy`) are managed with [devenv](https://devenv.sh/).

### Local Development Workflow

1. Fork the repository and create a feature or fix branch from `main`:

   ```sh
   git checkout -b feat/my-change
   ```

2. Build and run unit tests with the race detector:

   ```sh
   devenv shell -- go build ./cmd/repositorio-k8s
   devenv shell -- go test -race ./...
   ```

3. Run the full verification suite (`go vet`, `go test`, `golangci-lint`, `helm lint`, and `helm template` checks):

   ```sh
   devenv test
   ```

4. Validate Kustomize manifests when changing deployment resources:

   ```sh
   devenv shell -- kustomize build deploy/base >/dev/null
   devenv shell -- kustomize build deploy/overlays/kind >/dev/null
   ```

## Coding & Commit Standards

- **Language**: All source code, comments, identifiers, log messages, tests, and documentation must be written in English.
- **Formatting & Linting**: Code must pass `go vet ./...` and `golangci-lint run` using the repository's `.golangci.yml` configuration.
- **Commit Messages**: Use the [Conventional Commits](https://www.conventionalcommits.org/) format (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`, `ci:`). Every commit message must be strictly **single-line** (subject line only, no multi-line body or footers) in clear, simple technical English, for example:
  - `feat: add Repositorio HTTP client for service tree updates`
  - `fix: handle pod rename during deployment rollout`
  - `docs: clarify token file rotation setup`

## Pull Request Process

1. Keep pull requests focused on a single topic or issue.
2. Add or update unit tests for any behavioral changes.
3. Keep `README.md`, `docs/architecture.md`, `charts/repositorio-k8s/`, and `deploy/` manifests synchronized when configuration options or RBAC permissions change.
4. Ensure `devenv test` and manifest builds pass locally before requesting review.
5. Open a pull request against `main` using the repository's pull request template.

## Reporting Bugs & Suggesting Features

- For bugs and feature requests, please use the [GitHub Issue Templates](https://github.com/rexops/repositorio-k8s/issues/new/choose).
- Do **not** report security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md) instead.

## License

By contributing to `repositorio-k8s`, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE) (Section 5, Submission of Contributions).
