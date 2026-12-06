// Package sbom defines interfaces for generating CycloneDX SBOMs natively with Syft.
package sbom

import "context"

// Format identifies the serialized SBOM document format.
type Format string

const (
	// FormatCycloneDXJSON represents CycloneDX JSON output compatible with Repositorio.
	FormatCycloneDXJSON Format = "cyclonedx-json"
)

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
