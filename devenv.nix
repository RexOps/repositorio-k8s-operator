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
    kustomize
    trivy
  ];

  enterTest = ''
    go version
    go vet ./...
    go test ./...
    golangci-lint run
  '';
}
