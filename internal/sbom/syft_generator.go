package sbom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	syftsbom "github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	_ "modernc.org/sqlite"

	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

const defaultCycloneDXVersion = "1.6"

type schemeMapping struct {
	prefix   string
	provider string
}

var schemeMappings = []schemeMapping{
	{prefix: "containerd://", provider: "containerd"},
	{prefix: "containerd:", provider: "containerd"},
	{prefix: "docker://", provider: "docker"},
	{prefix: "docker:", provider: "docker"},
	{prefix: "docker-archive:", provider: "docker-archive"},
	{prefix: "oci-archive:", provider: "oci-archive"},
	{prefix: "oci-dir:", provider: "oci-dir"},
	{prefix: "podman:", provider: "podman"},
	{prefix: "registry:", provider: "oci-registry"},
	{prefix: "singularity:", provider: "singularity"},
	{prefix: "dir:", provider: "local-directory"},
	{prefix: "file:", provider: "local-file"},
}

// SyftOptions configures the native Syft CycloneDX SBOM generator.
type SyftOptions struct {
	HostExcludes       []string
	DefaultImageScheme string
	CycloneDXVersion   string
	MaxSBOMBytes       int
	Deterministic      *bool
}

// ImageSourceSpec describes how a container image reference maps to Syft source provider options.
type ImageSourceSpec struct {
	Target     string
	Provider   string
	PullSource string
}

// SyftGenerator generates CycloneDX JSON SBOMs using Syft as an embedded Go library.
type SyftGenerator struct {
	hostExcludes       []string
	defaultImageScheme string
	encoder            syftsbom.FormatEncoder
	maxSBOMBytes       int
	deterministic      bool
}

// NewSyftGenerator validates options and constructs a SyftGenerator.
func NewSyftGenerator(opts SyftOptions) (*SyftGenerator, error) {
	cdxVersion := strings.TrimSpace(opts.CycloneDXVersion)
	if cdxVersion == "" {
		cdxVersion = defaultCycloneDXVersion
	}

	encoder, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.EncoderConfig{
		Version: cdxVersion,
		Pretty:  false,
	})
	if err != nil {
		return nil, fmt.Errorf("create cyclonedx json encoder: %w", err)
	}

	var excludes []string
	if opts.HostExcludes == nil {
		excludes = slices.Clone(DefaultHostExcludes)
	} else {
		excludes = slices.Clone(opts.HostExcludes)
	}

	maxBytes := opts.MaxSBOMBytes
	if maxBytes <= 0 {
		maxBytes = repositorio.MaxSBOMBytes
	}

	deterministic := true
	if opts.Deterministic != nil {
		deterministic = *opts.Deterministic
	}

	return &SyftGenerator{
		hostExcludes:       excludes,
		defaultImageScheme: normalizePullSource(opts.DefaultImageScheme),
		encoder:            encoder,
		maxSBOMBytes:       maxBytes,
		deterministic:      deterministic,
	}, nil
}

// ResolveImageSource translates Kubernetes image references and scheme prefixes into Syft source settings.
func ResolveImageSource(imageRef, defaultPullSource string) ImageSourceSpec {
	trimmed := strings.TrimSpace(imageRef)
	if trimmed == "" {
		return ImageSourceSpec{}
	}

	pullSource := normalizePullSource(defaultPullSource)

	for _, mapping := range schemeMappings {
		if strings.HasPrefix(trimmed, mapping.prefix) {
			target := strings.TrimPrefix(trimmed, mapping.prefix)
			if target == "" {
				return ImageSourceSpec{}
			}
			return ImageSourceSpec{
				Target:   target,
				Provider: mapping.provider,
			}
		}
	}

	if strings.HasPrefix(trimmed, "docker-pullable://") {
		target := strings.TrimPrefix(trimmed, "docker-pullable://")
		if target == "" {
			return ImageSourceSpec{}
		}
		return ImageSourceSpec{
			Target:     target,
			PullSource: pullSource,
		}
	}

	return ImageSourceSpec{
		Target:     trimmed,
		PullSource: pullSource,
	}
}

func normalizePullSource(scheme string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(scheme), ":")
	if trimmed == "registry" {
		return "oci-registry"
	}
	return trimmed
}

// GenerateHostSBOM scans a host root filesystem directory and returns a validated CycloneDX JSON SBOM.
func (g *SyftGenerator) GenerateHostSBOM(ctx context.Context, rootPath string) (Result, error) {
	cleaned := strings.TrimSpace(rootPath)
	if cleaned == "" {
		return Result{}, errors.New("host root path must not be empty")
	}

	info, err := os.Stat(cleaned)
	if err != nil {
		return Result{}, fmt.Errorf("stat host root %q: %w", cleaned, err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("host root %q is not a directory", cleaned)
	}

	sourceCfg := syft.DefaultGetSourceConfig().
		WithSources("local-directory").
		WithExcludeConfig(source.ExcludeConfig{Paths: slices.Clone(g.hostExcludes)})

	src, err := syft.GetSource(ctx, cleaned, sourceCfg)
	if err != nil {
		return Result{}, fmt.Errorf("resolve host root source %q: %w", cleaned, err)
	}
	defer func() { _ = src.Close() }()

	filename := hostFilename(cleaned)
	return g.buildSBOM(ctx, src, filename)
}

// GenerateImageSBOM scans a container image reference and returns a validated CycloneDX JSON SBOM.
func (g *SyftGenerator) GenerateImageSBOM(ctx context.Context, imageRef string) (Result, error) {
	spec := ResolveImageSource(imageRef, g.defaultImageScheme)
	if spec.Target == "" {
		return Result{}, errors.New("image reference must not be empty")
	}

	sourceCfg := syft.DefaultGetSourceConfig()
	if spec.Provider != "" {
		sourceCfg = sourceCfg.WithSources(spec.Provider)
	} else if spec.PullSource != "" {
		sourceCfg = sourceCfg.WithDefaultImagePullSource(spec.PullSource)
	}

	src, err := syft.GetSource(ctx, spec.Target, sourceCfg)
	if err != nil {
		return Result{}, fmt.Errorf("resolve image source %q: %w", imageRef, err)
	}
	defer func() { _ = src.Close() }()

	filename := imageFilename(imageRef)
	return g.buildSBOM(ctx, src, filename)
}

func (g *SyftGenerator) buildSBOM(ctx context.Context, src source.Source, filename string) (Result, error) {
	doc, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return Result{}, fmt.Errorf("create SBOM: %w", err)
	}
	if doc == nil {
		return Result{}, ErrEmptySBOM
	}

	raw, err := format.Encode(*doc, g.encoder)
	if err != nil {
		return Result{}, fmt.Errorf("encode CycloneDX JSON: %w", err)
	}

	encoded, digest, err := normalizeAndValidateCycloneDX(raw, g.deterministic, g.maxSBOMBytes)
	if err != nil {
		return Result{}, err
	}

	return Result{
		Document: encoded,
		SHA256:   digest,
		Filename: filename,
		Format:   FormatCycloneDXJSON,
	}, nil
}

func normalizeAndValidateCycloneDX(raw []byte, deterministic bool, maxBytes int) ([]byte, string, error) {
	if len(raw) == 0 {
		return nil, "", ErrEmptySBOM
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, "", fmt.Errorf("parse generated CycloneDX JSON: %w", err)
	}

	bomFormat, _ := doc["bomFormat"].(string)
	specVersion, _ := doc["specVersion"].(string)
	if bomFormat != "CycloneDX" || !strings.HasPrefix(specVersion, "1.") {
		return nil, "", fmt.Errorf("unexpected CycloneDX header: bomFormat=%q specVersion=%q", bomFormat, specVersion)
	}

	seenRefs := make(map[string]struct{})
	totalComponents := 0

	if meta, ok := doc["metadata"].(map[string]any); ok {
		if metaComp, ok := meta["component"].(map[string]any); ok {
			count, err := validateComponentTree(metaComp, seenRefs)
			if err != nil {
				return nil, "", err
			}
			totalComponents += count
		}
		if deterministic {
			delete(meta, "timestamp")
		}
	}

	if rawComponents, exists := doc["components"]; exists && rawComponents != nil {
		list, ok := rawComponents.([]any)
		if !ok {
			return nil, "", errors.New("invalid CycloneDX components array")
		}
		for _, item := range list {
			comp, ok := item.(map[string]any)
			if !ok {
				continue
			}
			count, err := validateComponentTree(comp, seenRefs)
			if err != nil {
				return nil, "", err
			}
			totalComponents += count
		}
	}

	if totalComponents == 0 {
		return nil, "", ErrEmptySBOM
	}

	out := raw
	if deterministic {
		delete(doc, "serialNumber")
		var err error
		out, err = json.Marshal(doc)
		if err != nil {
			return nil, "", fmt.Errorf("re-encode deterministic CycloneDX JSON: %w", err)
		}
	}

	if len(out) > maxBytes {
		return nil, "", fmt.Errorf("%w: SBOM size %d exceeds %d bytes", repositorio.ErrPayloadTooLarge, len(out), maxBytes)
	}

	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

func validateComponentTree(comp map[string]any, seenRefs map[string]struct{}) (int, error) {
	count := 0
	if name, _ := comp["name"].(string); strings.TrimSpace(name) != "" {
		count++
	}
	if ref, _ := comp["bom-ref"].(string); ref != "" {
		if _, dup := seenRefs[ref]; dup {
			return 0, fmt.Errorf("duplicate CycloneDX bom-ref %q", ref)
		}
		seenRefs[ref] = struct{}{}
	}
	if nested, ok := comp["components"].([]any); ok {
		for _, child := range nested {
			childMap, ok := child.(map[string]any)
			if !ok {
				continue
			}
			subCount, err := validateComponentTree(childMap, seenRefs)
			if err != nil {
				return 0, err
			}
			count += subCount
		}
	}
	return count, nil
}

func hostFilename(rootPath string) string {
	base := filepath.Base(filepath.Clean(rootPath))
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "host"
	}
	name := repositorio.SanitizeFilename(base + ".cdx.json")
	if name == "" {
		return "host.cdx.json"
	}
	return name
}

func imageFilename(imageRef string) string {
	cleaned := strings.TrimSpace(imageRef)
	replacer := strings.NewReplacer("/", "-", ":", "-", "@", "-")
	base := strings.Trim(replacer.Replace(cleaned), "-")
	if base == "" {
		base = "image"
	}
	name := repositorio.SanitizeFilename(base + ".cdx.json")
	if name == "" {
		return "image.cdx.json"
	}
	return name
}
