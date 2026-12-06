package controller

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/rexops/repositorio-k8s/internal/config"
	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

type threadSafeFakeRepo struct {
	mu     sync.Mutex
	nodes  map[string]repositorio.Node
	nextID int
}

func newThreadSafeFakeRepo() *threadSafeFakeRepo {
	return &threadSafeFakeRepo{
		nodes:  make(map[string]repositorio.Node),
		nextID: 1,
	}
}

func (f *threadSafeFakeRepo) Overview(_ context.Context) (repositorio.Overview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	nodes := make([]repositorio.Node, 0, len(f.nodes))
	for _, n := range f.nodes {
		nodes = append(nodes, n)
	}
	return repositorio.Overview{Nodes: nodes}, nil
}

func (f *threadSafeFakeRepo) SaveNode(_ context.Context, node repositorio.Node) (repositorio.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if node.ID == "" {
		node.ID = fmt.Sprintf("%d", f.nextID)
		f.nextID++
	}
	f.nodes[node.ID] = node
	return node, nil
}

func (f *threadSafeFakeRepo) DeleteNode(_ context.Context, nodeID string, cascade bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.deleteLocked(nodeID, cascade)
}

func (f *threadSafeFakeRepo) deleteLocked(nodeID string, cascade bool) error {
	if _, ok := f.nodes[nodeID]; !ok {
		return &repositorio.APIError{Method: "DELETE", Path: "/infrastructure/nodes/" + nodeID, StatusCode: 404}
	}
	var children []string
	for id, n := range f.nodes {
		if n.ParentID != nil && *n.ParentID == nodeID {
			children = append(children, id)
		}
	}
	if len(children) > 0 && !cascade {
		return &repositorio.APIError{Method: "DELETE", Path: "/infrastructure/nodes/" + nodeID, StatusCode: 409}
	}
	for _, childID := range children {
		_ = f.deleteLocked(childID, true)
	}
	delete(f.nodes, nodeID)
	return nil
}

func (f *threadSafeFakeRepo) UploadSBOM(_ context.Context, _, _ string, _ []byte) (string, error) {
	return "1", nil
}

func (f *threadSafeFakeRepo) RescanImport(_ context.Context, id string) (string, error) {
	return id, nil
}

func (f *threadSafeFakeRepo) snapshotNodes() map[string]repositorio.Node {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make(map[string]repositorio.Node, len(f.nodes))
	for k, v := range f.nodes {
		out[k] = v
	}
	return out
}

func (f *threadSafeFakeRepo) findByName(name string) (repositorio.Node, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, n := range f.nodes {
		if strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return repositorio.Node{}, false
}

func testControllerConfig() config.Config {
	return config.Config{
		ClusterName:      "k8s-test",
		Environment:      "Staging",
		OrphanPolicy:     string(repositorio.OrphanPolicyUnassign),
		DebounceInterval: 20 * time.Millisecond,
		ResyncInterval:   time.Hour,
		ExcludeNamespaces: []string{
			"kube-system",
		},
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func makeNode(name string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func makePod(ns, name, nodeName string, phase corev1.PodPhase, containers ...string) *corev1.Pod {
	specs := make([]corev1.Container, 0, len(containers))
	for _, c := range containers {
		specs = append(specs, corev1.Container{Name: c, Image: "busybox:latest"})
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
		},
		Spec: corev1.PodSpec{
			NodeName:   nodeName,
			Containers: specs,
		},
		Status: corev1.PodStatus{Phase: phase},
	}
}

func TestControllerReconcileOnceInitialAndFiltering(t *testing.T) {
	t.Parallel()

	now := metav1.Now()
	terminatingPod := makePod("default", "terminating", "node-a", corev1.PodRunning, "app")
	terminatingPod.DeletionTimestamp = &now

	objects := []runtime.Object{
		makeNode("node-a"),
		makeNode("node-b"),
		makePod("default", "web-1", "node-a", corev1.PodRunning, "nginx"),
		makePod("default", "multi-1", "node-b", corev1.PodRunning, "app", "proxy"),
		makePod("kube-system", "coredns-1", "node-a", corev1.PodRunning, "coredns"),
		makePod("default", "completed-job", "node-a", corev1.PodSucceeded, "job"),
		makePod("default", "pending-pod", "", corev1.PodPending, "app"),
		terminatingPod,
	}

	kube := fake.NewClientset(objects...)
	repo := newThreadSafeFakeRepo()
	ctrl := New(
		testControllerConfig(),
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
	)

	res, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ReconcileOnce() error = %v", err)
	}

	if res.GroupID == "" || len(res.SystemIDs) != 2 {
		t.Fatalf("unexpected group/systems: group=%q systems=%v", res.GroupID, res.SystemIDs)
	}
	if len(res.ServiceIDs) != 3 {
		t.Fatalf("len(ServiceIDs) = %d, want 3 (web-1 + 2 containers in multi-1)", len(res.ServiceIDs))
	}
	if _, ok := repo.findByName("default/web-1"); !ok {
		t.Errorf("expected service default/web-1 in Repositorio")
	}
	if _, ok := repo.findByName("default/multi-1/app"); !ok {
		t.Errorf("expected service default/multi-1/app in Repositorio")
	}
	if _, ok := repo.findByName("default/multi-1/proxy"); !ok {
		t.Errorf("expected service default/multi-1/proxy in Repositorio")
	}
	if _, ok := repo.findByName("kube-system/coredns-1"); ok {
		t.Errorf("excluded namespace pod must not be synced")
	}
	if _, ok := repo.findByName("default/completed-job"); ok {
		t.Errorf("completed pod must not be synced")
	}
}

func TestControllerPodMigration(t *testing.T) {
	t.Parallel()

	kube := fake.NewClientset(
		makeNode("node-a"),
		makeNode("node-b"),
		makePod("default", "cache-0", "node-a", corev1.PodRunning, "redis"),
	)
	repo := newThreadSafeFakeRepo()
	ctrl := New(
		testControllerConfig(),
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
	)

	res1, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("initial ReconcileOnce() error = %v", err)
	}
	origServiceID := res1.ServiceIDs["default/cache-0/redis"]
	nodeBID := res1.SystemIDs["node-b"]

	// Move pod from node-a to node-b.
	pod, err := kube.CoreV1().Pods("default").Get(context.Background(), "cache-0", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get(pod) error = %v", err)
	}
	pod.Spec.NodeName = "node-b"
	if _, err := kube.CoreV1().Pods("default").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("Update(pod) error = %v", err)
	}

	res2, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("second ReconcileOnce() error = %v", err)
	}
	if res2.Reparented != 1 {
		t.Errorf("Reparented = %d, want 1", res2.Reparented)
	}
	if res2.ServiceIDs["default/cache-0/redis"] != origServiceID {
		t.Errorf("expected service ID %q preserved on migration, got %q", origServiceID, res2.ServiceIDs["default/cache-0/redis"])
	}
	svc := repo.snapshotNodes()[origServiceID]
	if svc.ParentID == nil || *svc.ParentID != nodeBID {
		t.Errorf("expected ParentID = %q after migration, got %v", nodeBID, svc.ParentID)
	}
}

func TestControllerDeploymentRollout(t *testing.T) {
	t.Parallel()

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
	pod1 := makePod("prod", "api-rs1-aaa", "node-a", corev1.PodRunning, "api")
	pod1.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", Controller: &isController}}

	kube := fake.NewClientset(makeNode("node-a"), makeNode("node-b"), rs1, rs2, pod1)
	repo := newThreadSafeFakeRepo()
	ctrl := New(
		testControllerConfig(),
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
	)

	res1, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("initial ReconcileOnce() error = %v", err)
	}
	origServiceID := res1.ServiceIDs["prod/api-rs1-aaa/api"]

	// Replace pod1 with pod2 owned by api-rs2 on node-b.
	if err := kube.CoreV1().Pods("prod").Delete(context.Background(), "api-rs1-aaa", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(pod1) error = %v", err)
	}
	pod2 := makePod("prod", "api-rs2-bbb", "node-b", corev1.PodRunning, "api")
	pod2.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs2", Controller: &isController}}
	if _, err := kube.CoreV1().Pods("prod").Create(context.Background(), pod2, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Create(pod2) error = %v", err)
	}

	res2, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("rollout ReconcileOnce() error = %v", err)
	}
	if res2.ServiceIDs["prod/api-rs2-bbb/api"] != origServiceID {
		t.Fatalf("expected rollout pod to reuse node ID %q, got %q", origServiceID, res2.ServiceIDs["prod/api-rs2-bbb/api"])
	}
	if res2.Updated != 1 || res2.Reparented != 1 {
		t.Errorf("expected Updated=1 Reparented=1, got %+v", res2)
	}
	updatedNode := repo.snapshotNodes()[origServiceID]
	if updatedNode.Name != "prod/api-rs2-bbb" {
		t.Errorf("updated node name = %q, want prod/api-rs2-bbb", updatedNode.Name)
	}
}

func TestControllerInformerWatchLoop(t *testing.T) {
	t.Parallel()

	kube := fake.NewClientset(
		makeNode("node-a"),
		makeNode("node-b"),
	)
	repo := newThreadSafeFakeRepo()
	ctrl := New(
		testControllerConfig(),
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
	)

	ctx, cancel := context.WithCancel(context.Background())
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- ctrl.Run(ctx)
	}()

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s; nodes=%+v", desc, repo.snapshotNodes())
	}

	// Wait for initial group + 2 nodes.
	waitFor("initial cluster group and nodes", func() bool {
		_, okCluster := repo.findByName("k8s-test")
		_, okA := repo.findByName("node-a")
		_, okB := repo.findByName("node-b")
		return okCluster && okA && okB
	})

	// Add a pod on node-a and verify informer triggers creation.
	if _, err := kube.CoreV1().Pods("default").Create(
		ctx,
		makePod("default", "worker-1", "node-a", corev1.PodRunning, "worker"),
		metav1.CreateOptions{},
	); err != nil {
		t.Fatalf("Create(pod) error = %v", err)
	}

	waitFor("worker-1 created under node-a", func() bool {
		svc, okSvc := repo.findByName("default/worker-1")
		nodeA, okNodeA := repo.findByName("node-a")
		return okSvc && okNodeA && svc.ParentID != nil && *svc.ParentID == nodeA.ID
	})

	// Delete the pod and verify OrphanPolicyUnassign sets ParentID to nil.
	if err := kube.CoreV1().Pods("default").Delete(ctx, "worker-1", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(pod) error = %v", err)
	}

	waitFor("worker-1 unassigned after deletion", func() bool {
		svc, okSvc := repo.findByName("default/worker-1")
		return okSvc && svc.ParentID == nil
	})

	cancel()
	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("Run() returned unexpected error after cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Controller.Run() did not stop after context cancellation")
	}
}

func TestControllerHealthServerLifecycle(t *testing.T) {
	t.Parallel()

	kube := fake.NewClientset(makeNode("node-a"))
	repo := newThreadSafeFakeRepo()
	cfg := testControllerConfig()
	cfg.HealthAddr = "127.0.0.1:0"

	ctrl := New(
		cfg,
		discardLogger(),
		WithKubernetesClient(kube),
		WithRepositorioClient(repo),
	)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := repo.findByName("node-a"); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run() with health server returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Controller.Run() did not exit after cancel")
	}
}

func TestControllerOrphanDeleteAndNodeRemoval(t *testing.T) {
	t.Parallel()

	kube := fake.NewClientset(
		makeNode("node-a"),
		makeNode("node-b"),
		makePod("prod", "web-1", "node-a", corev1.PodRunning, "web"),
	)
	repo := newThreadSafeFakeRepo()
	cfg := testControllerConfig()
	cfg.OrphanPolicy = string(repositorio.OrphanPolicyDelete)

	ctrl := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo))

	res1, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("initial ReconcileOnce() error = %v", err)
	}
	if len(res1.SystemIDs) != 2 || len(res1.ServiceIDs) != 1 {
		t.Fatalf("unexpected initial result: %+v", res1)
	}
	nodeBID := res1.SystemIDs["node-b"]
	webID := res1.ServiceIDs["prod/web-1/web"]

	// Scale down pod and delete node-b.
	if err := kube.CoreV1().Pods("prod").Delete(context.Background(), "web-1", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(pod) error = %v", err)
	}
	if err := kube.CoreV1().Nodes().Delete(context.Background(), "node-b", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(node-b) error = %v", err)
	}

	res2, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("second ReconcileOnce() error = %v", err)
	}
	if res2.Deleted != 2 {
		t.Errorf("Deleted = %d, want 2 (pod web-1 + node-b)", res2.Deleted)
	}
	snap := repo.snapshotNodes()
	if _, exists := snap[webID]; exists {
		t.Errorf("expected deleted service %q to be removed", webID)
	}
	if _, exists := snap[nodeBID]; exists {
		t.Errorf("expected deleted node %q to be removed", nodeBID)
	}
}

func TestControllerRollingUpdateSurgeCleanup(t *testing.T) {
	t.Parallel()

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
	podOld := makePod("prod", "api-rs1-old", "node-a", corev1.PodRunning, "api")
	podOld.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", Controller: &isController}}
	podNew := makePod("prod", "api-rs2-new", "node-a", corev1.PodRunning, "api")
	podNew.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs2", Controller: &isController}}

	kube := fake.NewClientset(makeNode("node-a"), rs1, rs2, podOld)
	repo := newThreadSafeFakeRepo()
	cfg := testControllerConfig()
	cfg.OrphanPolicy = string(repositorio.OrphanPolicyDelete)

	ctrl := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo))
	res1, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ReconcileOnce #1 error = %v", err)
	}
	oldID := res1.ServiceIDs["prod/api-rs1-old/api"]

	// During maxSurge rollout, both pods are briefly running at the same time.
	if _, err := kube.CoreV1().Pods("prod").Create(context.Background(), podNew, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Create(podNew) error = %v", err)
	}
	res2, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ReconcileOnce #2 (surge) error = %v", err)
	}
	newID := res2.ServiceIDs["prod/api-rs2-new/api"]
	if newID == oldID {
		t.Fatalf("expected distinct service IDs while both surge pods run")
	}

	// Old pod finishes terminating -> delete policy removes oldID cleanly.
	if err := kube.CoreV1().Pods("prod").Delete(context.Background(), "api-rs1-old", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(podOld) error = %v", err)
	}
	res3, err := ctrl.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ReconcileOnce #3 (post-surge) error = %v", err)
	}
	if res3.Deleted != 1 {
		t.Errorf("Deleted = %d, want 1", res3.Deleted)
	}
	snap := repo.snapshotNodes()
	if _, exists := snap[oldID]; exists {
		t.Errorf("expected old surge pod %q to be deleted", oldID)
	}
	if _, exists := snap[newID]; !exists {
		t.Errorf("expected new pod %q to remain", newID)
	}
}

func TestControllerRestartMidRolloutPreservesNodeByExternalID(t *testing.T) {
	t.Parallel()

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
	pod1 := makePod("prod", "api-rs1-aaa", "node-a", corev1.PodRunning, "api")
	pod1.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", Controller: &isController}}

	kube := fake.NewClientset(makeNode("node-a"), makeNode("node-b"), rs1, rs2, pod1)
	repo := newThreadSafeFakeRepo()
	cfg := testControllerConfig()
	cfg.OrphanPolicy = string(repositorio.OrphanPolicyDelete)

	ctrl1 := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo))
	res1, err := ctrl1.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ctrl1.ReconcileOnce() error = %v", err)
	}
	origID := res1.ServiceIDs["prod/api-rs1-aaa/api"]

	// Pod restarts with new name on node-b while a brand-new Controller instance takes over.
	if err := kube.CoreV1().Pods("prod").Delete(context.Background(), "api-rs1-aaa", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Delete(pod1) error = %v", err)
	}
	pod2 := makePod("prod", "api-rs2-bbb", "node-b", corev1.PodRunning, "api")
	pod2.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs2", Controller: &isController}}
	if _, err := kube.CoreV1().Pods("prod").Create(context.Background(), pod2, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Create(pod2) error = %v", err)
	}

	ctrl2 := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo))
	res2, err := ctrl2.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ctrl2.ReconcileOnce() error = %v", err)
	}
	if res2.ServiceIDs["prod/api-rs2-bbb/api"] != origID {
		t.Fatalf("expected restarted controller to reuse service ID %q via externalId, got %q", origID, res2.ServiceIDs["prod/api-rs2-bbb/api"])
	}
	if res2.Deleted != 0 {
		t.Errorf("expected 0 deletions when externalId matched across restart, got %d", res2.Deleted)
	}
}

func TestControllerStandbyMarksReadyWhenLeaderObserved(t *testing.T) {
	t.Parallel()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	readyAddr := ln.Addr().String()
	_ = ln.Close()

	now := metav1.NowMicro()
	holder := "other-controller-pod"
	leaseDuration := int32(60)
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "repositorio-k8s-controller",
			Namespace: "repositorio-k8s",
		},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       &holder,
			LeaseDurationSeconds: &leaseDuration,
			AcquireTime:          &now,
			RenewTime:            &now,
		},
	}

	kube := fake.NewClientset(lease)
	repo := newThreadSafeFakeRepo()
	cfg := testControllerConfig()
	cfg.LeaderElect = true
	cfg.LeaseName = "repositorio-k8s-controller"
	cfg.LeaseNamespace = "repositorio-k8s"
	cfg.LeaseIdentity = "standby-controller-pod"
	cfg.HealthAddr = readyAddr

	ctrl := New(cfg, discardLogger(), WithKubernetesClient(kube), WithRepositorioClient(repo))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ctrl.Run(ctx)
	}()

	httpClient := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+readyAddr+"/readyz", nil)
		if reqErr == nil {
			resp, getErr := httpClient.Do(req)
			if getErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					cancel()
					if runErr := <-errCh; runErr != nil {
						t.Fatalf("ctrl.Run() returned unexpected error: %v", runErr)
					}
					return
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Logf("ctrl.Run() returned error: %v", runErr)
	}
	t.Fatalf("standby controller never reported /readyz 200 OK (addr=%q)", readyAddr)
}
