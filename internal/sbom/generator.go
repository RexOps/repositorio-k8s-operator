// Package sbom defines interfaces and Syft-backed implementations for CycloneDX SBOM generation.
package sbom

import (
	"context"
	"errors"
)

// Format identifies the serialized SBOM document format.
type Format string

const (
	// FormatCycloneDXJSON represents CycloneDX JSON output compatible with Repositorio.
	FormatCycloneDXJSON Format = "cyclonedx-json"
)

// ErrEmptySBOM indicates that SBOM generation produced no components.
var ErrEmptySBOM = errors.New("generated SBOM contains no components")

// DefaultHostExcludes lists filesystem paths excluded when scanning a Kubernetes compute node rootfs.
var DefaultHostExcludes = []string{
	"./proc/**",
	"./sys/**",
	"./dev/**",
	"./tmp/**",
	"./run/**",
	"./var/lib/containerd/**",
	"./var/lib/kubelet/**",
	"./var/lib/docker/**",
	"./var/lib/cni/**",
	"./var/log/**",
	"./mnt/**",
	"./media/**",
}

// Result contains a generated SBOM document and its content digest.
type Result struct {
	Document []byte
	SHA256   string
	Filename string
	Format   Format
}

// Generator creates SBOMs for host root filesystems and container images.
type Generator interface {
	GenerateHostSBOM(ctx context.Context, rootPath string) (Result, error)
	GenerateImageSBOM(ctx context.Context, imageRef string) (Result, error)
}
