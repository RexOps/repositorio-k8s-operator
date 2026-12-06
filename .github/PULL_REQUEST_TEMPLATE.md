## Summary

<!-- Describe what this pull request changes and why. -->

## Related Issues

<!-- Link related issues, e.g. Closes #123 -->

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Refactoring (`refactor:`)
- [ ] Helm chart or Kustomize manifests
- [ ] Documentation (`docs:`)
- [ ] CI / build / dependencies (`ci:` / `chore:`)

## Checklist

- [ ] `devenv test` passes (`go vet`, `go test`, `golangci-lint`, `helm lint`, `helm template`)
- [ ] Unit tests added or updated for behavioral changes (`go test -race ./...`)
- [ ] Kustomize manifests validated (`kustomize build deploy/base` and `deploy/overlays/kind`) if touched
- [ ] Documentation (`README.md`, `docs/architecture.md`, `charts/repositorio-k8s/README.md`, `CHANGELOG.md`) updated if needed
- [ ] All code, comments, logs, tests, and documentation are in English
- [ ] Commit messages use single-line Conventional Commits format (subject line only)
