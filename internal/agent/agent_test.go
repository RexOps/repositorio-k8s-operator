package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/rexops/repositorio-k8s/internal/config"
	"github.com/rexops/repositorio-k8s/internal/controller"
	"github.com/rexops/repositorio-k8s/internal/repositorio"
	"github.com/rexops/repositorio-k8s/internal/sbom"
)

type stubRepoClient struct {
	mu           sync.Mutex
	overview     repositorio.Overview
	uploads      []uploadCall
	rescans      []string
	nextImportID int
}

type uploadCall struct {
	targetID string
	filename string
	doc      []byte
}

func (s *stubRepoClient) Overview(_ context.Context) (repositorio.Overview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nodes := make([]repositorio.Node, len(s.overview.Nodes))
	copy(nodes, s.overview.Nodes)
	latest := make([]repositorio.ImportSummary, len(s.overview.Latest))
	copy(latest, s.overview.Latest)
	return repositorio.Overview{Nodes: nodes, Latest: latest}, nil
}

func (s *stubRepoClient) SaveNode(_ context.Context, node repositorio.Node) (repositorio.Node, error) {
	return node, nil
}

func (s *stubRepoClient) DeleteNode(_ context.Context, _ string, _ bool) error {
	return nil
}

func (s *stubRepoClient) UploadSBOM(_ context.Context, targetNodeID, filename string, document []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextImportID++
	id := fmt.Sprintf("%d", s.nextImportID)
	s.uploads = append(s.uploads, uploadCall{
		targetID: targetNodeID,
		filename: filename,
		doc:      bytes.Clone(document),
	})

	sum := sha256.Sum256(document)
	digest := hex.EncodeToString(sum[:])

	updated := false
	for i := range s.overview.Latest {
		if s.overview.Latest[i].NodeID == targetNodeID {
			s.overview.Latest[i].ID = id
			s.overview.Latest[i].Digest = digest
			s.overview.Latest[i].State = "scanned"
			updated = true
			break
		}
	}
	if !updated {
		s.overview.Latest = append(s.overview.Latest, repositorio.ImportSummary{
			ID:     id,
			NodeID: targetNodeID,
			Digest: digest,
			State:  "scanned",
		})
	}
	return id, nil
}

func (s *stubRepoClient) RescanImport(_ context.Context, importID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.rescans = append(s.rescans, importID)
	return importID, nil
}

type stubSBOMGen struct {
	hostRes  sbom.Result
	imageRes map[string]sbom.Result
	imageErr map[string]error
}

func (g *stubSBOMGen) GenerateHostSBOM(_ context.Context, _ string) (sbom.Result, error) {
	return g.hostRes, nil
}

func (g *stubSBOMGen) GenerateImageSBOM(_ context.Context, imageRef string) (sbom.Result, error) {
	if err, ok := g.imageErr[imageRef]; ok {
		return sbom.Result{}, err
	}
	if res, ok := g.imageRes[imageRef]; ok {
		return res, nil
	}
	return sbom.Result{}, fmt.Errorf("unexpected image %q", imageRef)
}

func strPtr(s string) *string {
	return &s
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestExtractNodeContainers(t *testing.T) {
	t.Parallel()

	always := corev1.ContainerRestartPolicyAlways
	now := metav1.Now()
	filter := controller.NewNamespaceFilter(nil, []string{"kube-system"})

	pods := []*corev1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "prod"},
			Spec: corev1.PodSpec{
				NodeName: "node-a",
				InitContainers: []corev1.Container{
					{Name: "init-once", Image: "busybox:1"},
					{Name: "sidecar", Image: "envoy:1.30", RestartPolicy: &always},
				},
				Containers: []corev1.Container{
					{Name: "app", Image: "nginx:1.27"},
				},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", Image: "nginx:1.27", ImageID: "containerd://sha256:app123"},
				},
				InitContainerStatuses: []corev1.ContainerStatus{
					{Name: "sidecar", Image: "envoy:1.30", ImageID: "containerd://sha256:sidecar456"},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "single-1", Namespace: "prod"},
			Spec: corev1.PodSpec{
				NodeName:   "node-a",
				Containers: []corev1.Container{{Name: "worker", Image: "worker:v2"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "other-node", Namespace: "prod"},
			Spec: corev1.PodSpec{
				NodeName:   "node-b",
				Containers: []corev1.Container{{Name: "api", Image: "api:v1"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: "kube-system"},
			Spec: corev1.PodSpec{
				NodeName:   "node-a",
				Containers: []corev1.Container{{Name: "coredns", Image: "coredns:1"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "done", Namespace: "prod"},
			Spec: corev1.PodSpec{
				NodeName:   "node-a",
				Containers: []corev1.Container{{Name: "job", Image: "job:1"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "terminating", Namespace: "prod", DeletionTimestamp: &now},
			Spec: corev1.PodSpec{
				NodeName:   "node-a",
				Containers: []corev1.Container{{Name: "app", Image: "app:1"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "kind-imported", Namespace: "prod"},
			Spec: corev1.PodSpec{
				NodeName:   "node-a",
				Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27-alpine"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{
						Name:    "web",
						Image:   "docker.io/library/nginx:1.27-alpine",
						ImageID: "docker.io/library/import-2026-12-06@sha256:deadbeef",
					},
				},
			},
		},
	}

	got := ExtractNodeContainers(pods, "node-a", filter)
	if len(got) != 4 {
		t.Fatalf("len(ExtractNodeContainers) = %d, want 4: %+v", len(got), got)
	}

	if got[0].ServiceName != "prod/kind-imported" || got[0].ImageRef != "docker.io/library/nginx:1.27-alpine" ||
		!slices.Equal(got[0].FallbackImageRefs, []string{"nginx:1.27-alpine", "import-2026-12-06@sha256:deadbeef", "docker.io/library/import-2026-12-06@sha256:deadbeef"}) {
		t.Errorf("got[0] = %+v, want prod/kind-imported with status.Image primary and stripped/original import fallbacks", got[0])
	}
	if got[1].ServiceName != "prod/single-1" || got[1].ImageRef != "worker:v2" || len(got[1].FallbackImageRefs) != 0 {
		t.Errorf("got[1] = %+v, want prod/single-1 with worker:v2 and no fallbacks", got[1])
	}
	if got[2].ServiceName != "prod/web-1/app" || got[2].ImageRef != "containerd://sha256:app123" || !slices.Equal(got[2].FallbackImageRefs, []string{"nginx:1.27"}) {
		t.Errorf("got[2] = %+v, want prod/web-1/app with ImageID and nginx:1.27 fallback", got[2])
	}
	if got[3].ServiceName != "prod/web-1/sidecar" || got[3].ImageRef != "containerd://sha256:sidecar456" || !slices.Equal(got[3].FallbackImageRefs, []string{"envoy:1.30"}) {
		t.Errorf("got[3] = %+v, want prod/web-1/sidecar with ImageID and envoy:1.30 fallback", got[3])
	}
}

func TestAgentSyncHostAndPodsDeduplication(t *testing.T) {
	t.Parallel()

	hostDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"bash"}]}`)
	hostSum := sha256.Sum256(hostDoc)
	hostSHA := hex.EncodeToString(hostSum[:])

	appDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"app"}]}`)
	appSum := sha256.Sum256(appDoc)
	appSHA := hex.EncodeToString(appSum[:])

	failedDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"retry"}]}`)
	failedSum := sha256.Sum256(failedDoc)
	failedSHA := hex.EncodeToString(failedSum[:])

	cfg := config.Config{
		ClusterName:      "k8s-prod",
		NodeName:         "node-a",
		HostRootPath:     "/host",
		DebounceInterval: 20 * time.Millisecond,
		ResyncInterval:   time.Hour,
		NodeScanInterval: time.Hour,
	}

	t.Run("handles missing system target gracefully", func(t *testing.T) {
		kube := fake.NewClientset(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "prod"},
			Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "api", Image: "api:1"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		})
		repo := &stubRepoClient{}
		ag := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo), WithSBOMGenerator(&stubSBOMGen{}))

		hostStats, err := ag.SyncHostOnce(context.Background())
		if err != nil || hostStats.MissingTargets != 1 {
			t.Fatalf("SyncHostOnce() = %+v, err=%v", hostStats, err)
		}
		podStats, err := ag.SyncPodsOnce(context.Background())
		if err != nil || podStats.MissingTargets != 1 {
			t.Fatalf("SyncPodsOnce() = %+v, err=%v", podStats, err)
		}
	})

	t.Run("uploads new SBOMs, rescans failed ones, skips unchanged, and isolates errors", func(t *testing.T) {
		kube := fake.NewClientset(
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "prod"},
				Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "api", Image: "api:1"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "retry-1", Namespace: "prod"},
				Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "retry", Image: "retry:1"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "broken-1", Namespace: "prod"},
				Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "broken", Image: "broken:1"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "unreconciled-1", Namespace: "prod"},
				Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "x", Image: "x:1"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
		)

		repo := &stubRepoClient{
			overview: repositorio.Overview{
				Nodes: []repositorio.Node{
					{ID: "1", Kind: repositorio.NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
					{ID: "2", Kind: repositorio.NodeKindSystem, ParentID: strPtr("1"), Name: "node-a"},
					{ID: "10", Kind: repositorio.NodeKindService, ParentID: strPtr("2"), Name: "prod/api-1"},
					{ID: "11", Kind: repositorio.NodeKindService, ParentID: strPtr("2"), Name: "prod/retry-1"},
					{ID: "12", Kind: repositorio.NodeKindService, ParentID: strPtr("2"), Name: "prod/broken-1"},
				},
				Latest: []repositorio.ImportSummary{
					{ID: "90", NodeID: "11", Digest: failedSHA, State: "failed"},
				},
			},
		}

		gen := &stubSBOMGen{
			hostRes: sbom.Result{Document: hostDoc, SHA256: hostSHA, Filename: "node-a.cdx.json", Format: sbom.FormatCycloneDXJSON},
			imageRes: map[string]sbom.Result{
				"api:1":   {Document: appDoc, SHA256: appSHA, Filename: "api.cdx.json", Format: sbom.FormatCycloneDXJSON},
				"retry:1": {Document: failedDoc, SHA256: failedSHA, Filename: "retry.cdx.json", Format: sbom.FormatCycloneDXJSON},
			},
			imageErr: map[string]error{
				"broken:1": errors.New("image layer corrupt"),
			},
		}

		ag := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo), WithSBOMGenerator(gen))

		hostStats, err := ag.SyncHostOnce(context.Background())
		if err != nil || hostStats.Uploaded != 1 {
			t.Fatalf("first SyncHostOnce() = %+v, err=%v", hostStats, err)
		}
		hostStats2, err := ag.SyncHostOnce(context.Background())
		if err != nil || hostStats2.Skipped != 1 || hostStats2.Uploaded != 0 {
			t.Fatalf("second SyncHostOnce() = %+v, err=%v", hostStats2, err)
		}

		podStats, err := ag.SyncPodsOnce(context.Background())
		if err != nil {
			t.Fatalf("SyncPodsOnce() error = %v", err)
		}
		if podStats.Uploaded != 1 || podStats.Rescanned != 1 || podStats.Failed != 1 || podStats.MissingTargets != 1 {
			t.Errorf("unexpected podStats: %+v", podStats)
		}
		if len(repo.rescans) != 1 || repo.rescans[0] != "90" {
			t.Errorf("rescans = %v, want [90]", repo.rescans)
		}

		// Repeat pod sync: api-1 is now scanned with identical digest -> skipped.
		podStats2, err := ag.SyncPodsOnce(context.Background())
		if err != nil {
			t.Fatalf("second SyncPodsOnce() error = %v", err)
		}
		if podStats2.Skipped != 1 {
			t.Errorf("expected api-1 to be skipped on second sync, got %+v", podStats2)
		}
	})
}

func TestAgentImageFallback(t *testing.T) {
	t.Parallel()

	fallbackDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"nginx"}]}`)
	fallbackSum := sha256.Sum256(fallbackDoc)
	fallbackSHA := hex.EncodeToString(fallbackSum[:])

	kube := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "prod"},
		Spec: corev1.PodSpec{
			NodeName:   "node-a",
			Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "web", Image: "nginx:1.27", ImageID: "containerd://sha256:unresolved"},
			},
		},
	})

	repo := &stubRepoClient{
		overview: repositorio.Overview{
			Nodes: []repositorio.Node{
				{ID: "1", Kind: repositorio.NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
				{ID: "2", Kind: repositorio.NodeKindSystem, ParentID: strPtr("1"), Name: "node-a"},
				{ID: "10", Kind: repositorio.NodeKindService, ParentID: strPtr("2"), Name: "prod/web-1"},
			},
		},
	}

	gen := &stubSBOMGen{
		imageErr: map[string]error{
			"containerd://sha256:unresolved": errors.New("not found in containerd store"),
		},
		imageRes: map[string]sbom.Result{
			"nginx:1.27": {
				Document: fallbackDoc,
				SHA256:   fallbackSHA,
				Filename: "nginx.cdx.json",
				Format:   sbom.FormatCycloneDXJSON,
			},
		},
	}

	ag := New(
		config.Config{
			ClusterName:          "k8s-prod",
			NodeName:             "node-a",
			HostRootPath:         "/host",
			DebounceInterval:     20 * time.Millisecond,
			ResyncInterval:       time.Hour,
			NodeScanInterval:     time.Hour,
			MissingRetryInterval: 25 * time.Millisecond,
		},
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
		WithSBOMGenerator(gen),
	)

	stats, err := ag.SyncPodsOnce(context.Background())
	if err != nil {
		t.Fatalf("SyncPodsOnce() error = %v", err)
	}
	if stats.Uploaded != 1 || stats.Failed != 0 {
		t.Errorf("expected Uploaded=1 Failed=0 via fallback image ref, got %+v", stats)
	}
}

func TestAgentMissingTargetFastRetry(t *testing.T) {
	t.Parallel()

	hostDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"bash"}]}`)
	hostSum := sha256.Sum256(hostDoc)
	podDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"web"}]}`)
	podSum := sha256.Sum256(podDoc)

	kube := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default"},
		Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "web", Image: "web:1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	})

	// Start with an empty Repositorio Service Tree (controller has not reconciled yet).
	repo := &stubRepoClient{}
	gen := &stubSBOMGen{
		hostRes: sbom.Result{Document: hostDoc, SHA256: hex.EncodeToString(hostSum[:]), Filename: "node-a.cdx.json", Format: sbom.FormatCycloneDXJSON},
		imageRes: map[string]sbom.Result{
			"web:1": {Document: podDoc, SHA256: hex.EncodeToString(podSum[:]), Filename: "web.cdx.json", Format: sbom.FormatCycloneDXJSON},
		},
	}

	ag := New(
		config.Config{
			ClusterName:          "k8s-prod",
			NodeName:             "node-a",
			HostRootPath:         "/host",
			DebounceInterval:     20 * time.Millisecond,
			ResyncInterval:       time.Hour,
			NodeScanInterval:     time.Hour,
			MissingRetryInterval: 25 * time.Millisecond,
			HealthAddr:           "127.0.0.1:0",
		},
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
		WithSBOMGenerator(gen),
	)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ag.Run(ctx)
	}()

	// Wait briefly so initial host/pod sync runs while overview is still empty.
	time.Sleep(60 * time.Millisecond)

	// Populate the Service Tree as the controller would.
	repo.mu.Lock()
	repo.overview.Nodes = []repositorio.Node{
		{ID: "1", Kind: repositorio.NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
		{ID: "2", Kind: repositorio.NodeKindSystem, ParentID: strPtr("1"), Name: "node-a"},
		{ID: "10", Kind: repositorio.NodeKindService, ParentID: strPtr("2"), Name: "default/web-1"},
	}
	repo.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		repo.mu.Lock()
		var gotHost, gotPod bool
		for _, u := range repo.uploads {
			if u.targetID == "2" {
				gotHost = true
			}
			if u.targetID == "10" {
				gotPod = true
			}
		}
		repo.mu.Unlock()
		if gotHost && gotPod {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	repo.mu.Lock()
	var gotHost, gotPod bool
	for _, u := range repo.uploads {
		if u.targetID == "2" {
			gotHost = true
		}
		if u.targetID == "10" {
			gotPod = true
		}
	}
	repo.mu.Unlock()
	if !gotHost || !gotPod {
		t.Fatalf("expected fast retry to upload both host and pod SBOMs, gotHost=%v gotPod=%v", gotHost, gotPod)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Agent.Run() returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Agent.Run() did not exit after cancel")
	}
}

func TestAgentInformerLoop(t *testing.T) {
	t.Parallel()

	hostDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"bash"}]}`)
	hostSum := sha256.Sum256(hostDoc)
	podDoc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"web"}]}`)
	podSum := sha256.Sum256(podDoc)

	kube := fake.NewClientset()
	repo := &stubRepoClient{
		overview: repositorio.Overview{
			Nodes: []repositorio.Node{
				{ID: "1", Kind: repositorio.NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
				{ID: "2", Kind: repositorio.NodeKindSystem, ParentID: strPtr("1"), Name: "node-a"},
				{ID: "10", Kind: repositorio.NodeKindService, ParentID: strPtr("2"), Name: "default/web-1"},
			},
		},
	}
	gen := &stubSBOMGen{
		hostRes: sbom.Result{Document: hostDoc, SHA256: hex.EncodeToString(hostSum[:]), Filename: "node-a.cdx.json", Format: sbom.FormatCycloneDXJSON},
		imageRes: map[string]sbom.Result{
			"web:1": {Document: podDoc, SHA256: hex.EncodeToString(podSum[:]), Filename: "web.cdx.json", Format: sbom.FormatCycloneDXJSON},
		},
	}

	ag := New(
		config.Config{
			ClusterName:      "k8s-prod",
			NodeName:         "node-a",
			HostRootPath:     "/host",
			DebounceInterval: 20 * time.Millisecond,
			ResyncInterval:   time.Hour,
			NodeScanInterval: time.Hour,
		},
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
		WithSBOMGenerator(gen),
	)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ag.Run(ctx)
	}()

	waitForUpload := func(targetID string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			repo.mu.Lock()
			found := false
			for _, u := range repo.uploads {
				if u.targetID == targetID {
					found = true
					break
				}
			}
			repo.mu.Unlock()
			if found {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for upload to target node %q", targetID)
	}

	waitForUpload("2")

	if _, err := kube.CoreV1().Pods("default").Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "default"},
		Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "web", Image: "web:1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Create(pod) error = %v", err)
	}

	waitForUpload("10")

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Agent.Run() returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Agent.Run() did not exit after cancel")
	}
}

func TestEndToEndControllerAndAgent(t *testing.T) {
	t.Parallel()

	// Spin up an in-memory Repositorio HTTP server implementing session auth and /infrastructure endpoints.
	repoSrv := newE2ERepositorioServer()
	srv := httptest.NewServer(repoSrv)
	defer srv.Close()

	// Create synthetic host rootfs and synthetic OCI image directory for real Syft SBOM generation.
	hostRoot := createSyntheticRootFS(t, "zlib1g", "1:1.2.13.dfsg-1")
	ociDir := createSyntheticOCIDir(t, "openssl", "3.0.11-1~deb12u2")

	isController := true
	rs1 := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-rs1",
			Namespace: "prod",
			OwnerReferences: []metav1.OwnerReference{
				{Kind: "Deployment", Name: "api", Controller: &isController},
			},
		},
	}
	rs2 := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-rs2",
			Namespace: "prod",
			OwnerReferences: []metav1.OwnerReference{
				{Kind: "Deployment", Name: "api", Controller: &isController},
			},
		},
	}
	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-v1-aaa",
			Namespace:       "prod",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", Controller: &isController}},
		},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Containers: []corev1.Container{
				{Name: "api", Image: "oci-dir:" + ociDir},
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	kube := fake.NewClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-b"}},
		rs1,
		rs2,
		pod1,
	)

	httpClient, err := repositorio.NewHTTPClient(repositorio.HTTPClientOptions{
		BaseURL:  srv.URL,
		Username: "admin",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}
	defer func() { _ = httpClient.Close(context.Background()) }()

	syftGen, err := sbom.NewSyftGenerator(sbom.SyftOptions{})
	if err != nil {
		t.Fatalf("NewSyftGenerator() error = %v", err)
	}
	cachedGen, err := sbom.NewCachedGenerator(syftGen, 16)
	if err != nil {
		t.Fatalf("NewCachedGenerator() error = %v", err)
	}

	cfg := config.Config{
		ClusterName:         "k8s-e2e",
		Environment:         "Staging",
		RepositorioURL:      srv.URL,
		RepositorioUser:     "admin",
		RepositorioPassword: "secret",
		OrphanPolicy:        "delete",
		NodeName:            "node-a",
		HostRootPath:        hostRoot,
		ImageCacheSize:      16,
		DebounceInterval:    50 * time.Millisecond,
		ResyncInterval:      time.Hour,
		NodeScanInterval:    time.Hour,
	}

	ctrl := controller.New(
		cfg,
		discardLogger(),
		controller.WithKubernetesClient(kube),
		controller.WithRepositorioClient(httpClient),
	)
	ag := New(
		cfg,
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(httpClient),
		WithSBOMGenerator(cachedGen),
	)

	// 1. Controller reconciles group, systems, and service.
	reconcileRes, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("Controller.ReconcileOnce() error = %v", err)
	}
	if reconcileRes.Created != 4 {
		t.Fatalf("Created = %d, want 4 (1 group + 2 systems + 1 service)", reconcileRes.Created)
	}
	serviceID := reconcileRes.ServiceIDs["prod/api-v1-aaa/api"]
	nodeAID := reconcileRes.SystemIDs["node-a"]
	nodeBID := reconcileRes.SystemIDs["node-b"]

	// 2. Agent on node-a generates real Syft CycloneDX SBOMs and uploads them over HTTP.
	hostStats, err := ag.SyncHostOnce(context.Background())
	if err != nil || hostStats.Uploaded != 1 {
		t.Fatalf("Agent.SyncHostOnce() = %+v, err=%v", hostStats, err)
	}
	podStats, err := ag.SyncPodsOnce(context.Background())
	if err != nil || podStats.Uploaded != 1 {
		t.Fatalf("Agent.SyncPodsOnce() = %+v, err=%v", podStats, err)
	}

	if !repoSrv.hasImportContaining(nodeAID, "zlib1g") {
		t.Errorf("expected uploaded host SBOM on node-a to contain zlib1g")
	}
	if !repoSrv.hasImportContaining(serviceID, "openssl") {
		t.Errorf("expected uploaded service SBOM to contain openssl")
	}

	// 3. Re-running host and pod sync deduplicates both uploads.
	hostStats2, err := ag.SyncHostOnce(context.Background())
	if err != nil || hostStats2.Skipped != 1 || hostStats2.Uploaded != 0 {
		t.Fatalf("expected host SBOM skipped on repeat, got %+v err=%v", hostStats2, err)
	}
	podStats2, err := ag.SyncPodsOnce(context.Background())
	if err != nil || podStats2.Skipped != 1 || podStats2.Uploaded != 0 {
		t.Fatalf("expected pod SBOM skipped on repeat, got %+v err=%v", podStats2, err)
	}

	// 4. Simulate Deployment rollout replacing prod/api-v1-aaa on node-a with prod/api-v2-bbb on node-b.
	if err := kube.CoreV1().Pods("prod").Delete(context.Background(), "api-v1-aaa", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(pod1) error = %v", err)
	}
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-v2-bbb",
			Namespace:       "prod",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs2", Controller: &isController}},
		},
		Spec: corev1.PodSpec{
			NodeName:   "node-b",
			Containers: []corev1.Container{{Name: "api", Image: "oci-dir:" + ociDir}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if _, err := kube.CoreV1().Pods("prod").Create(context.Background(), pod2, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Create(pod2) error = %v", err)
	}

	reconcileRes2, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("rollout ReconcileOnce() error = %v", err)
	}
	if reconcileRes2.ServiceIDs["prod/api-v2-bbb/api"] != serviceID {
		t.Fatalf("expected rollout to preserve service node ID %q, got %q", serviceID, reconcileRes2.ServiceIDs["prod/api-v2-bbb/api"])
	}
	svcNode, ok := repoSrv.node(serviceID)
	if !ok || svcNode.Name != "prod/api-v2-bbb" || svcNode.ParentID == nil || *svcNode.ParentID != nodeBID {
		t.Errorf("unexpected rolled-out service node: %+v (want name prod/api-v2-bbb under %s)", svcNode, nodeBID)
	}

	// 5. Scale down deployment and remove node-a -> delete orphan policy removes both cleanly.
	if err := kube.CoreV1().Pods("prod").Delete(context.Background(), "api-v2-bbb", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(pod2) error = %v", err)
	}
	if err := kube.CoreV1().Nodes().Delete(context.Background(), "node-a", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(node-a) error = %v", err)
	}
	reconcileRes3, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("scale-down ReconcileOnce() error = %v", err)
	}
	if reconcileRes3.Deleted != 2 {
		t.Errorf("Deleted = %d, want 2 (service + node-a)", reconcileRes3.Deleted)
	}
	if _, ok := repoSrv.node(serviceID); ok {
		t.Errorf("expected scaled-down service %q to be deleted", serviceID)
	}
	if _, ok := repoSrv.node(nodeAID); ok {
		t.Errorf("expected removed node-a %q to be deleted", nodeAID)
	}
}

type e2eRepositorioServer struct {
	mu      sync.Mutex
	token   string
	nodes   map[string]repositorio.Node
	latest  map[string]repositorio.ImportSummary
	docs    map[string][]byte
	nextID  int
	nextImp int
}

func newE2ERepositorioServer() *e2eRepositorioServer {
	return &e2eRepositorioServer{
		token:  strings.Repeat("a", 64),
		nodes:  make(map[string]repositorio.Node),
		latest: make(map[string]repositorio.ImportSummary),
		docs:   make(map[string][]byte),
	}
}

func (s *e2eRepositorioServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/session" {
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":%q,"expiresIn":3600}`, s.token)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"Authentication required"}`)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case r.Method == http.MethodDelete && r.URL.Path == "/_repositorio/admin/session":
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && r.URL.Path == "/_repositorio/admin/infrastructure":
		nodes := make([]repositorio.Node, 0, len(s.nodes))
		for _, n := range s.nodes {
			nodes = append(nodes, n)
		}
		latest := make([]repositorio.ImportSummary, 0, len(s.latest))
		for _, l := range s.latest {
			latest = append(latest, l)
		}
		_ = json.NewEncoder(w).Encode(repositorio.Overview{Nodes: nodes, Latest: latest})

	case r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/infrastructure/nodes":
		var n repositorio.Node
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.nextID++
		n.ID = fmt.Sprintf("%d", s.nextID)
		s.nodes[n.ID] = n
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(n)

	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/_repositorio/admin/infrastructure/nodes/"):
		id := strings.TrimPrefix(r.URL.Path, "/_repositorio/admin/infrastructure/nodes/")
		var n repositorio.Node
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n.ID = id
		s.nodes[id] = n
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(n)

	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/_repositorio/admin/infrastructure/nodes/"):
		id := strings.TrimPrefix(r.URL.Path, "/_repositorio/admin/infrastructure/nodes/")
		if _, exists := s.nodes[id]; !exists {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Eintrag nicht gefunden."}`)
			return
		}
		cascade := r.URL.Query().Get("cascade") == "1"
		var children []string
		for childID, node := range s.nodes {
			if node.ParentID != nil && *node.ParentID == id {
				children = append(children, childID)
			}
		}
		if len(children) > 0 && !cascade {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"Der Eintrag enthält noch untergeordnete Einträge."}`)
			return
		}
		for _, childID := range children {
			delete(s.nodes, childID)
			delete(s.latest, childID)
			delete(s.docs, childID)
		}
		delete(s.nodes, id)
		delete(s.latest, id)
		delete(s.docs, id)
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && r.URL.Path == "/_repositorio/admin/infrastructure/imports":
		target := r.URL.Query().Get("target")
		filename := r.URL.Query().Get("filename")
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		s.nextImp++
		impID := fmt.Sprintf("%d", s.nextImp)
		s.docs[target] = body
		s.latest[target] = repositorio.ImportSummary{
			ID:       impID,
			NodeID:   target,
			Filename: filename,
			Format:   "CycloneDX",
			Digest:   hex.EncodeToString(sum[:]),
			State:    "scanned",
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"id":%q}`, impID)

	default:
		http.NotFound(w, r)
	}
}

func (s *e2eRepositorioServer) hasImportContaining(nodeID, substr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Contains(s.docs[nodeID], []byte(substr))
}

func (s *e2eRepositorioServer) node(id string) (repositorio.Node, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.nodes[id]
	return n, ok
}

func createSyntheticRootFS(t *testing.T, pkgName, pkgVersion string) string {
	t.Helper()

	dir := t.TempDir()
	osRelease := "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"
	dpkg := fmt.Sprintf("Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\nDescription: test pkg\n\n", pkgName, pkgVersion)

	for rel, data := range map[string]string{
		"etc/os-release":      osRelease,
		"var/lib/dpkg/status": dpkg,
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", p, err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatalf("WriteFile(%q): %v", p, err)
		}
	}
	return dir
}

func createSyntheticOCIDir(t *testing.T, pkgName, pkgVersion string) string {
	t.Helper()

	dir := t.TempDir()
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	osRelease := "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"
	dpkg := fmt.Sprintf("Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\nDescription: test pkg\n\n", pkgName, pkgVersion)

	var layerBuf bytes.Buffer
	tw := tar.NewWriter(&layerBuf)
	for name, content := range map[string]string{
		"etc/os-release":      osRelease,
		"var/lib/dpkg/status": dpkg,
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("Close tar: %v", err)
	}

	writeBlob := func(data []byte) (string, int) {
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(blobsDir, digest), data, 0o644); err != nil {
			t.Fatalf("write blob: %v", err)
		}
		return digest, len(data)
	}

	layerDigest, layerSize := writeBlob(layerBuf.Bytes())
	cfgJSON := fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`, layerDigest)
	cfgDigest, cfgSize := writeBlob([]byte(cfgJSON))
	manifestJSON := fmt.Sprintf(
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%s","size":%d}]}`,
		cfgDigest, cfgSize, layerDigest, layerSize,
	)
	manifestDigest, manifestSize := writeBlob([]byte(manifestJSON))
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
