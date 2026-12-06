FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/repositorio-k8s ./cmd/repositorio-k8s

FROM gcr.io/distroless/static-debian12

LABEL org.opencontainers.image.title="repositorio-k8s" \
      org.opencontainers.image.description="Kubernetes controller and node agent that synchronize cluster topology and SBOMs into Repositorio" \
      org.opencontainers.image.source="https://github.com/rexops/repositorio-k8s" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/repositorio-k8s /repositorio-k8s

ENTRYPOINT ["/repositorio-k8s"]
