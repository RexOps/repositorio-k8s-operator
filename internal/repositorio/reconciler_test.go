package repositorio

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type fakeRepositorio struct {
	nodes          map[string]Node
	latest         []ImportSummary
	nextID         int
	overviewCalls  int
	saveCalls      int
	injectConflict map[string]Node
}

func newFakeRepositorio(initial ...Node) *fakeRepositorio {
	nodes := make(map[string]Node, len(initial))
	maxID := 0
	for _, n := range initial {
		nodes[n.ID] = n
		var num int
		_, _ = fmt.Sscanf(n.ID, "%d", &num)
		if num > maxID {
			maxID = num
		}
	}
	return &fakeRepositorio{
		nodes:          nodes,
		nextID:         maxID + 1,
		injectConflict: make(map[string]Node),
	}
}

func (f *fakeRepositorio) Overview(_ context.Context) (Overview, error) {
	f.overviewCalls++
	out := make([]Node, 0, len(f.nodes))
	for _, n := range f.nodes {
		out = append(out, n)
	}
	return Overview{
		Nodes:  out,
		Latest: f.latest,
	}, nil
}

func (f *fakeRepositorio) SaveNode(_ context.Context, node Node) (Node, error) {
	f.saveCalls++

	if injected, ok := f.injectConflict[node.Name]; ok && node.ID == "" {
		delete(f.injectConflict, node.Name)
		f.nodes[injected.ID] = injected
		return Node{}, &APIError{Method: "POST", Path: "/infrastructure/nodes", StatusCode: 409, Message: "conflict"}
	}

	// Enforce Repositorio uniqueness: (coalesce(parent_id, -1/0), lower(name)) and external_id.
	for _, existing := range f.nodes {
		if existing.ID == node.ID {
			continue
		}
		if sameParent(existing.ParentID, node.ParentID) && strings.EqualFold(existing.Name, node.Name) {
			if existing.ParentID != nil || existing.Kind == node.Kind {
				return Node{}, &APIError{Method: "SAVE", Path: "/infrastructure/nodes", StatusCode: 409, Message: "duplicate"}
			}
		}
		if node.ExternalID != nil && *node.ExternalID != "" && existing.ExternalID != nil && *existing.ExternalID == *node.ExternalID {
			return Node{}, &APIError{Method: "SAVE", Path: "/infrastructure/nodes", StatusCode: 409, Message: "duplicate externalId"}
		}
	}

	if node.ID == "" {
		node.ID = fmt.Sprintf("%d", f.nextID)
		f.nextID++
	}
	f.nodes[node.ID] = node
	return node, nil
}

func (f *fakeRepositorio) DeleteNode(_ context.Context, nodeID string, cascade bool) error {
	if _, ok := f.nodes[nodeID]; !ok {
		return &APIError{Method: "DELETE", Path: "/infrastructure/nodes/" + nodeID, StatusCode: 404, Message: "not found"}
	}
	var children []string
	for id, n := range f.nodes {
		if n.ParentID != nil && *n.ParentID == nodeID {
			children = append(children, id)
		}
	}
	if len(children) > 0 && !cascade {
		return &APIError{Method: "DELETE", Path: "/infrastructure/nodes/" + nodeID, StatusCode: 409, Message: "has children"}
	}
	for _, childID := range children {
		_ = f.DeleteNode(context.Background(), childID, true)
	}
	delete(f.nodes, nodeID)
	return nil
}

func (f *fakeRepositorio) UploadSBOM(_ context.Context, _, _ string, _ []byte) (string, error) {
	return "1", nil
}

func (f *fakeRepositorio) RescanImport(_ context.Context, id string) (string, error) {
	return id, nil
}

func sameParent(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func strPtr(s string) *string {
	return &s
}

func TestReconcilerCreateAndIdempotency(t *testing.T) {
	t.Parallel()

	fake := newFakeRepositorio()
	reconciler := NewReconciler(fake, OrphanPolicyKeep)

	desired := DesiredClusterState{
		ClusterName: "k8s-prod",
		Environment: "Produktion",
		Nodes:       []DesiredNode{{Name: "node-a"}, {Name: "node-b"}},
		Services: []DesiredService{
			{Key: "default/api", Name: "default/api-123", NodeName: "node-a"},
			{Key: "default/worker", Name: "default/worker-456", NodeName: "node-b"},
		},
	}

	res, err := reconciler.Reconcile(context.Background(), desired)
	if err != nil {
		t.Fatalf("first Reconcile() error = %v", err)
	}
	if res.Created != 5 {
		t.Errorf("Created = %d, want 5 (1 group + 2 systems + 2 services)", res.Created)
	}
	if len(res.SystemIDs) != 2 || len(res.ServiceIDs) != 2 {
		t.Fatalf("unexpected resolved IDs: systems=%v services=%v", res.SystemIDs, res.ServiceIDs)
	}

	savesBeforeSecond := fake.saveCalls
	res2, err := reconciler.Reconcile(context.Background(), desired)
	if err != nil {
		t.Fatalf("second Reconcile() error = %v", err)
	}
	if fake.saveCalls != savesBeforeSecond {
		t.Errorf("expected 0 SaveNode calls on idempotent reconcile, got %d", fake.saveCalls-savesBeforeSecond)
	}
	if res2.Created != 0 || res2.Updated != 0 || res2.Reparented != 0 {
		t.Errorf("expected zero mutations on idempotent reconcile, got %+v", res2)
	}
}

func TestReconcilerPodMigrationAndDeploymentRollout(t *testing.T) {
	t.Parallel()

	fake := newFakeRepositorio(
		Node{ID: "1", Kind: NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
		Node{ID: "2", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-a", Environment: strPtr("OldEnv")},
		Node{ID: "3", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-b", Environment: strPtr("Produktion")},
		Node{ID: "10", Kind: NodeKindService, ParentID: strPtr("2"), Name: "default/api-old-abc"},
		Node{ID: "11", Kind: NodeKindService, ParentID: strPtr("2"), Name: "default/cache-xyz"},
	)

	reconciler := NewReconciler(fake, OrphanPolicyKeep)
	res, err := reconciler.Reconcile(context.Background(), DesiredClusterState{
		ClusterName: "k8s-prod",
		Environment: "Produktion",
		Nodes:       []DesiredNode{{Name: "node-a"}, {Name: "node-b"}},
		Services: []DesiredService{
			// Deployment rollout: new pod name on node-b, matching previous pod name.
			{Key: "pod-1", Name: "default/api-new-def", NodeName: "node-b", PreviousName: "default/api-old-abc"},
			// Pod migration: same name moved from node-a to node-b without KnownNodeID.
			{Key: "pod-2", Name: "default/cache-xyz", NodeName: "node-b"},
		},
	})
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	if res.ServiceIDs["pod-1"] != "10" {
		t.Errorf("expected rollout to reuse node ID 10, got %q", res.ServiceIDs["pod-1"])
	}
	if res.ServiceIDs["pod-2"] != "11" {
		t.Errorf("expected migration to reuse node ID 11, got %q", res.ServiceIDs["pod-2"])
	}
	if res.Reparented != 2 {
		t.Errorf("Reparented = %d, want 2", res.Reparented)
	}
	// Group, node-a (env + externalId), node-b (externalId backfill), and pod-1 (rename) were updated.
	if res.Updated != 4 {
		t.Errorf("Updated = %d, want 4", res.Updated)
	}
	if got := fake.nodes["1"].ExternalID; got == nil || *got != ClusterExternalID("k8s-prod") {
		t.Errorf("expected group externalId backfilled, got %v", got)
	}
	if got := fake.nodes["10"]; got.Name != "default/api-new-def" || got.ParentID == nil || *got.ParentID != "3" {
		t.Errorf("unexpected updated node 10: %+v", got)
	}
	if got := fake.nodes["11"]; got.ParentID == nil || *got.ParentID != "3" {
		t.Errorf("unexpected migrated node 11: %+v", got)
	}
}

func TestReconcilerConflictResolutionAndOrphanPolicies(t *testing.T) {
	t.Parallel()

	t.Run("resolves 409 conflict during creation", func(t *testing.T) {
		fake := newFakeRepositorio()
		fake.injectConflict["node-a"] = Node{
			ID:          "42",
			Kind:        NodeKindSystem,
			ParentID:    strPtr("1"),
			Name:        "node-a",
			Environment: strPtr("Produktion"),
		}

		reconciler := NewReconciler(fake, OrphanPolicyKeep)
		res, err := reconciler.Reconcile(context.Background(), DesiredClusterState{
			ClusterName: "k8s-prod",
			Environment: "Produktion",
			Nodes:       []DesiredNode{{Name: "node-a"}},
		})
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if res.SystemIDs["node-a"] != "42" {
			t.Errorf("SystemIDs[node-a] = %q, want 42", res.SystemIDs["node-a"])
		}
	})

	t.Run("unassign policy detaches removed services and skips collisions", func(t *testing.T) {
		fake := newFakeRepositorio(
			Node{ID: "1", Kind: NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
			Node{ID: "2", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-a", Environment: strPtr("Produktion")},
			Node{ID: "10", Kind: NodeKindService, ParentID: strPtr("2"), Name: "default/active"},
			Node{ID: "11", Kind: NodeKindService, ParentID: strPtr("2"), Name: "default/gone"},
			Node{ID: "12", Kind: NodeKindService, ParentID: strPtr("2"), Name: "default/collides"},
			// Already unassigned service with same name causes 409 when unassigning node 12.
			Node{ID: "13", Kind: NodeKindService, ParentID: nil, Name: "default/collides"},
		)

		reconciler := NewReconciler(fake, OrphanPolicyUnassign)
		res, err := reconciler.Reconcile(context.Background(), DesiredClusterState{
			ClusterName: "k8s-prod",
			Environment: "Produktion",
			Nodes:       []DesiredNode{{Name: "node-a"}},
			Services: []DesiredService{
				{Key: "active", Name: "default/active", NodeName: "node-a"},
			},
		})
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if res.Unassigned != 1 || res.SkippedOrphans != 1 {
			t.Errorf("Unassigned=%d SkippedOrphans=%d, want 1 and 1", res.Unassigned, res.SkippedOrphans)
		}
		if fake.nodes["11"].ParentID != nil {
			t.Errorf("expected node 11 parentId to be nil, got %v", *fake.nodes["11"].ParentID)
		}
	})

	t.Run("delete policy removes orphaned services and systems while protecting systems with unmanaged children", func(t *testing.T) {
		fake := newFakeRepositorio(
			Node{ID: "1", Kind: NodeKindGroup, ParentID: nil, Name: "k8s-prod"},
			Node{ID: "2", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-a", Environment: strPtr("Produktion")},
			Node{ID: "3", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-removed", Environment: strPtr("Produktion")},
			Node{ID: "4", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-has-project", Environment: strPtr("Produktion")},
			Node{ID: "10", Kind: NodeKindService, ParentID: strPtr("2"), Name: "default/active"},
			Node{ID: "11", Kind: NodeKindService, ParentID: strPtr("3"), Name: "default/gone"},
			Node{ID: "12", Kind: NodeKindProject, ParentID: strPtr("4"), Name: "manual-project"},
		)

		reconciler := NewReconciler(fake, OrphanPolicyDelete)
		res, err := reconciler.Reconcile(context.Background(), DesiredClusterState{
			ClusterName: "k8s-prod",
			Environment: "Produktion",
			Nodes:       []DesiredNode{{Name: "node-a"}},
			Services: []DesiredService{
				{Key: "active", Name: "default/active", NodeName: "node-a"},
			},
		})
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if res.Deleted != 2 || res.SkippedOrphans != 1 {
			t.Errorf("Deleted=%d SkippedOrphans=%d, want 2 (service 11 + system 3) and 1 (system 4)", res.Deleted, res.SkippedOrphans)
		}
		if _, exists := fake.nodes["11"]; exists {
			t.Errorf("expected orphan service 11 to be deleted")
		}
		if _, exists := fake.nodes["3"]; exists {
			t.Errorf("expected orphan system 3 to be deleted")
		}
		if _, exists := fake.nodes["4"]; !exists {
			t.Errorf("expected system 4 with unmanaged child project to be preserved")
		}
	})

	t.Run("externalId matches renamed nodes and workload prefix survives controller restart", func(t *testing.T) {
		prefix := ServiceWorkloadPrefix("k8s-prod", "Deployment/prod/api", "api")
		slot0 := ServiceSlotExternalID(prefix, 0)
		fake := newFakeRepositorio(
			Node{ID: "1", Kind: NodeKindGroup, ParentID: nil, Name: "Manually Renamed Cluster", ExternalID: strPtr(ClusterExternalID("k8s-prod"))},
			Node{ID: "2", Kind: NodeKindSystem, ParentID: strPtr("1"), Name: "node-a", Environment: strPtr("Produktion"), ExternalID: strPtr(NodeExternalID("k8s-prod", "node-a"))},
			Node{ID: "10", Kind: NodeKindService, ParentID: strPtr("2"), Name: "prod/api-old-111", ExternalID: strPtr(slot0)},
		)

		reconciler := NewReconciler(fake, OrphanPolicyDelete)
		res, err := reconciler.Reconcile(context.Background(), DesiredClusterState{
			ClusterName: "k8s-prod",
			Environment: "Produktion",
			Nodes:       []DesiredNode{{Name: "node-a"}},
			Services: []DesiredService{
				// Simulates fresh controller with no KnownNodeID or PreviousName, only WorkloadExternalPrefix.
				{Key: "prod/api-new-222/api", Name: "prod/api-new-222", NodeName: "node-a", WorkloadExternalPrefix: prefix},
			},
		})
		if err != nil {
			t.Fatalf("Reconcile() error = %v", err)
		}
		if res.GroupID != "1" || res.SystemIDs["node-a"] != "2" || res.ServiceIDs["prod/api-new-222/api"] != "10" {
			t.Errorf("expected externalId matching to reuse group=1 system=2 service=10, got %+v", res)
		}
		if fake.nodes["10"].Name != "prod/api-new-222" {
			t.Errorf("expected node 10 renamed to prod/api-new-222, got %q", fake.nodes["10"].Name)
		}
	})
}

func TestEvaluateSBOMAction(t *testing.T) {
	latest := []ImportSummary{
		{ID: "100", NodeID: "10", Digest: "abcdef1234", State: "scanned"},
		{ID: "101", NodeID: "11", Digest: "1111aaaa", State: "scanning"},
		{ID: "102", NodeID: "12", Digest: "2222bbbb", State: "failed"},
		{ID: "103", NodeID: "13", Digest: "3333cccc", State: "interrupted"},
	}

	tests := []struct {
		name       string
		nodeID     string
		digest     string
		wantAction SBOMAction
		wantID     string
	}{
		{name: "no prior import", nodeID: "99", digest: "abcdef1234", wantAction: SBOMActionUpload},
		{name: "digest changed", nodeID: "10", digest: "ffff0000", wantAction: SBOMActionUpload},
		{name: "matching scanned case-insensitive", nodeID: "10", digest: "ABCDEF1234", wantAction: SBOMActionSkip, wantID: "100"},
		{name: "matching scanning", nodeID: "11", digest: "1111aaaa", wantAction: SBOMActionSkip, wantID: "101"},
		{name: "matching failed", nodeID: "12", digest: "2222bbbb", wantAction: SBOMActionRescan, wantID: "102"},
		{name: "matching interrupted", nodeID: "13", digest: "3333cccc", wantAction: SBOMActionRescan, wantID: "103"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			action, id := EvaluateSBOMAction(latest, tc.nodeID, tc.digest)
			if action != tc.wantAction || id != tc.wantID {
				t.Errorf("EvaluateSBOMAction() = (%q, %q), want (%q, %q)", action, id, tc.wantAction, tc.wantID)
			}
		})
	}
}
