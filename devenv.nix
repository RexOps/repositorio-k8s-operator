{ pkgs, ... }:

{
  languages.go = {
    enable = true;
    package = pkgs.go;
  };

  packages = with pkgs; [
    git
    golangci-lint
    gopls
    kind
    kubectl
    kubernetes-helm
    kustomize
    trivy
  ];

  enterTest = ''
    go version
    go vet ./...
    go test ./...
    golangci-lint run
    helm version
    helm lint charts/repositorio-k8s
    helm template test charts/repositorio-k8s >/dev/null
    helm template test charts/repositorio-k8s --set agent.enabled=false --set auth.existingSecret=my-creds >/dev/null
    helm template test charts/repositorio-k8s --set auth.apiToken=test-token >/dev/null
    helm template test charts/repositorio-k8s --set auth.tokenFile.enabled=true --set auth.tokenFile.secretName=rotatable-token >/dev/null
    helm template test charts/repositorio-k8s --set repositorio.healthAddr=disabled >/dev/null
  '';
}
