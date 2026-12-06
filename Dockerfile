FROM golang:1.27-alpine AS builder

ARG VERSION=dev

WORKDIR /src

COPY go.mod go.sum ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/repositorio-k8s ./cmd/repositorio-k8s

FROM gcr.io/distroless/static-debian12

COPY --from=builder /out/repositorio-k8s /repositorio-k8s

ENTRYPOINT ["/repositorio-k8s"]
