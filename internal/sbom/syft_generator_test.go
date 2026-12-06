package sbom

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

const (
	testOSRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n" +
		"NAME=\"Debian GNU/Linux\"\n" +
		"VERSION_ID=\"12\"\n" +
		"ID=debian\n"

	testDpkgStatus = "Package: zlib1g\n" +
		"Status: install ok installed\n" +
		"Architecture: amd64\n" +
		"Version: 1:1.2.13.dfsg-1\n" +
		"Description: compression library - runtime\n\n" +
		"Package: openssl\n" +
		"Status: install ok installed\n" +
		"Architecture: amd64\n" +
		"Version: 3.0.11-1~deb12u2\n" +
		"Description: Secure Sockets Layer toolkit\n\n"

	excludedDpkgStatus = "Package: excluded-container-pkg\n" +
		"Status: install ok installed\n" +
		"Architecture: amd64\n" +
		"Version: 9.9.9\n" +
		"Description: should be ignored by host excludes\n\n"
)

func createSyntheticHostRoot(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	files := map[string]string{
		"etc/os-release":     testOSRelease,
		"var/lib/dpkg/status": testDpkgStatus,
		"var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/var/lib/dpkg/status": excludedDpkgStatus,
		"proc/1/status": "Name:\tinit\n",
	}

	for relPath, content := range files {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q) error = %v", fullPath, err)
		}
		if err := os.WriteFile(fullPath, []byte(content), 0o644); err != nil {
			t.Fatalf("WriteFile(%q) error = %v", fullPath, err)
		}
	}
	return root
}

func TestSyftGeneratorHostSBOM(t *testing.T) {
	t.Parallel()

	root := createSyntheticHostRoot(t)
	gen, err := NewSyftGenerator(SyftOptions{})
	if err != nil {
		t.Fatalf("NewSyftGenerator() error = %v", err)
	}

	res1, err := gen.GenerateHostSBOM(context.Background(), root)
	if err != nil {
		t.Fatalf("GenerateHostSBOM() #1 error = %v", err)
	}

	if res1.Format != FormatCycloneDXJSON {
		t.Errorf("Format = %q, want %q", res1.Format, FormatCycloneDXJSON)
	}
	if len(res1.SHA256) != 64 {
		t.Errorf("SHA256 = %q, want 64 hex chars", res1.SHA256)
	}
	if !strings.HasSuffix(res1.Filename, ".cdx.json") {
		t.Errorf("Filename = %q, expected .cdx.json suffix", res1.Filename)
	}

	var parsed struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
		} `json:"metadata"`
		Components []struct {
			BOMRef  string `json:"bom-ref"`
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(res1.Document, &parsed); err != nil {
		t.Fatalf("unmarshal CycloneDX JSON: %v", err)
	}
	if parsed.BOMFormat != "CycloneDX" || !strings.HasPrefix(parsed.SpecVersion, "1.") {
		t.Fatalf("unexpected header: bomFormat=%q specVersion=%q", parsed.BOMFormat, parsed.SpecVersion)
	}
	if parsed.SerialNumber != "" || parsed.Metadata.Timestamp != "" {
		t.Errorf("expected deterministic normalization to clear serialNumber and metadata.timestamp")
	}

	foundPkgs := make(map[string]string)
	seenRefs := make(map[string]struct{})
	for _, c := range parsed.Components {
		foundPkgs[c.Name] = c.Version
		if c.BOMRef != "" {
			if _, dup := seenRefs[c.BOMRef]; dup {
				t.Errorf("duplicate bom-ref %q", c.BOMRef)
			}
			seenRefs[c.BOMRef] = struct{}{}
		}
	}
	if foundPkgs["zlib1g"] != "1:1.2.13.dfsg-1" {
		t.Errorf("expected zlib1g package, got components=%v", foundPkgs)
	}
	if foundPkgs["openssl"] != "3.0.11-1~deb12u2" {
		t.Errorf("expected openssl package, got components=%v", foundPkgs)
	}
	if _, leaked := foundPkgs["excluded-container-pkg"]; leaked {
		t.Errorf("excluded containerd path was not ignored by host excludes")
	}

	res2, err := gen.GenerateHostSBOM(context.Background(), root)
	if err != nil {
		t.Fatalf("GenerateHostSBOM() #2 error = %v", err)
	}
	if res1.SHA256 != res2.SHA256 || !bytes.Equal(res1.Document, res2.Document) {
		t.Errorf("expected deterministic SBOM output across scans: sha1=%s sha2=%s", res1.SHA256, res2.SHA256)
	}
}

func TestSyftGeneratorPayloadLimit(t *testing.T) {
	t.Parallel()

	root := createSyntheticHostRoot(t)
	gen, err := NewSyftGenerator(SyftOptions{MaxSBOMBytes: 64})
	if err != nil {
		t.Fatalf("NewSyftGenerator() error = %v", err)
	}

	_, err = gen.GenerateHostSBOM(context.Background(), root)
	if !errors.Is(err, repositorio.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
}

func TestResolveImageSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		ref           string
		defaultScheme string
		want          ImageSourceSpec
	}{
		{
			ref:           "containerd://sha256:abc",
			defaultScheme: "docker",
			want:          ImageSourceSpec{Target: "sha256:abc", Provider: "containerd"},
		},
		{
			ref:           "docker://sha256:def",
			defaultScheme: "containerd",
			want:          ImageSourceSpec{Target: "sha256:def", Provider: "docker"},
		},
		{
			ref:           "docker-pullable://ghcr.io/org/app@sha256:123",
			defaultScheme: "containerd",
			want:          ImageSourceSpec{Target: "ghcr.io/org/app@sha256:123", PullSource: "containerd"},
		},
		{
			ref:           "docker-pullable://ghcr.io/org/app@sha256:123",
			defaultScheme: "",
			want:          ImageSourceSpec{Target: "ghcr.io/org/app@sha256:123"},
		},
		{
			ref:           "oci-dir:/tmp/layout",
			defaultScheme: "containerd",
			want:          ImageSourceSpec{Target: "/tmp/layout", Provider: "oci-dir"},
		},
		{
			ref:           "registry:ghcr.io/org/app:1.0",
			defaultScheme: "containerd",
			want:          ImageSourceSpec{Target: "ghcr.io/org/app:1.0", Provider: "oci-registry"},
		},
		{
			ref:           "nginx:1.27",
			defaultScheme: "registry",
			want:          ImageSourceSpec{Target: "nginx:1.27", PullSource: "oci-registry"},
		},
		{
			ref:           "   ",
			defaultScheme: "containerd",
			want:          ImageSourceSpec{},
		},
	}

	for _, tc := range tests {
		if got := ResolveImageSource(tc.ref, tc.defaultScheme); got != tc.want {
			t.Errorf("ResolveImageSource(%q, %q) = %+v, want %+v", tc.ref, tc.defaultScheme, got, tc.want)
		}
	}
}

func TestSyftGeneratorImageSBOMFromOCIDir(t *testing.T) {
	t.Parallel()

	ociDir := createSyntheticOCIDir(t)
	gen, err := NewSyftGenerator(SyftOptions{})
	if err != nil {
		t.Fatalf("NewSyftGenerator() error = %v", err)
	}

	res, err := gen.GenerateImageSBOM(context.Background(), "oci-dir:"+ociDir)
	if err != nil {
		t.Fatalf("GenerateImageSBOM() error = %v", err)
	}
	if !bytes.Contains(res.Document, []byte(`"zlib1g"`)) || !bytes.Contains(res.Document, []byte(`"openssl"`)) {
		t.Errorf("expected dpkg packages in image SBOM, got: %s", res.Document)
	}
}

func TestSyftCycloneDXCompatibleWithTrivy(t *testing.T) {
	t.Parallel()

	trivyPath, err := exec.LookPath("trivy")
	if err != nil {
		t.Skip("trivy binary not present in PATH")
	}

	root := createSyntheticHostRoot(t)
	gen, err := NewSyftGenerator(SyftOptions{})
	if err != nil {
		t.Fatalf("NewSyftGenerator() error = %v", err)
	}

	res, err := gen.GenerateHostSBOM(context.Background(), root)
	if err != nil {
		t.Fatalf("GenerateHostSBOM() error = %v", err)
	}

	tmpDir := t.TempDir()
	sbomPath := filepath.Join(tmpDir, "host.cdx.json")
	outPath := filepath.Join(tmpDir, "trivy-out.cdx.json")
	if err := os.WriteFile(sbomPath, res.Document, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Using --scanners license validates full Trivy CycloneDX decoding and package extraction
	// completely offline without requiring a downloaded vulnerability database.
	cmd := exec.CommandContext(
		context.Background(),
		trivyPath,
		"sbom",
		"--scanners", "license",
		"--offline-scan",
		"--cache-dir", filepath.Join(tmpDir, "trivy-cache"),
		"--format", "json",
		"--exit-code", "0",
		"--output", outPath,
		sbomPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("trivy sbom failed: %v\noutput: %s", err, string(output))
	}

	reportBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read trivy output: %v", err)
	}
	var report struct {
		SchemaVersion int    `json:"SchemaVersion"`
		ArtifactType  string `json:"ArtifactType"`
		Results       []struct {
			Packages []struct {
				Name    string `json:"Name"`
				Version string `json:"Version"`
			} `json:"Packages"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		t.Fatalf("decode trivy JSON report: %v", err)
	}
	if report.SchemaVersion == 0 || report.ArtifactType != "cyclonedx" {
		t.Errorf("unexpected Trivy report metadata: %+v", report)
	}

	decodedPkgs := make(map[string]string)
	for _, r := range report.Results {
		for _, p := range r.Packages {
			decodedPkgs[p.Name] = p.Version
		}
	}
	if decodedPkgs["zlib1g"] == "" || decodedPkgs["openssl"] == "" {
		t.Errorf("expected Trivy to decode zlib1g and openssl from Syft SBOM, got %v", decodedPkgs)
	}
}

func createSyntheticOCIDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	var layerBuf bytes.Buffer
	tw := tar.NewWriter(&layerBuf)
	layerFiles := map[string]string{
		"etc/os-release":      testOSRelease,
		"var/lib/dpkg/status": testDpkgStatus,
	}
	for name, content := range layerFiles {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%q): %v", name, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("tar Write(%q): %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close(): %v", err)
	}

	layerDigest, layerSize := writeOCIBlob(t, blobsDir, layerBuf.Bytes())

	configJSON := fmt.Sprintf(
		`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`,
		layerDigest,
	)
	configDigest, configSize := writeOCIBlob(t, blobsDir, []byte(configJSON))

	manifestJSON := fmt.Sprintf(
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%s","size":%d}]}`,
		configDigest, configSize, layerDigest, layerSize,
	)
	manifestDigest, manifestSize := writeOCIBlob(t, blobsDir, []byte(manifestJSON))

	indexJSON := fmt.Sprintf(
		`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","size":%d}]}`,
		manifestDigest, manifestSize,
	)
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644); err != nil {
		t.Fatalf("write oci-layout: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte(indexJSON), 0o644); err != nil {
		t.Fatalf("write index.json: %v", err)
	}
	return dir
}

func writeOCIBlob(t *testing.T, blobsDir string, data []byte) (string, int) {
	t.Helper()
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(blobsDir, digest), data, 0o644); err != nil {
		t.Fatalf("write blob %s: %v", digest, err)
	}
	return digest, len(data)
}
