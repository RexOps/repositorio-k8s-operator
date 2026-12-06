package repositorio

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// OrphanPolicy defines how the reconciler handles existing services that are no longer running.
type OrphanPolicy string

const (
	// OrphanPolicyKeep leaves removed services attached to their last node.
	OrphanPolicyKeep OrphanPolicy = "keep"
	// OrphanPolicyUnassign detaches removed services by setting parentId to null.
	OrphanPolicyUnassign OrphanPolicy = "unassign"
)

// SBOMAction describes whether a newly generated SBOM should be uploaded, skipped, or rescanned.
type SBOMAction string

const (
	// SBOMActionUpload indicates a new SBOM document should be uploaded.
	SBOMActionUpload SBOMAction = "upload"
	// SBOMActionSkip indicates the node already has a scanned or in-progress import for the same digest.
	SBOMActionSkip SBOMAction = "skip"
	// SBOMActionRescan indicates the latest import has the same digest but failed or was interrupted.
	SBOMActionRescan SBOMAction = "rescan"
)

// DesiredNode represents a Kubernetes compute node to map as a Repositorio system.
type DesiredNode struct {
	Name string
}

// DesiredService represents a running Kubernetes pod or container to map as a Repositorio service.
type DesiredService struct {
	Key          string
	Name         string
	NodeName     string
	KnownNodeID  string
	PreviousName string
}

// DesiredClusterState describes the target Service Tree topology for one Kubernetes cluster.
type DesiredClusterState struct {
	ClusterName string
	Environment string
	Nodes       []DesiredNode
	Services    []DesiredService
}

// ReconcileResult reports resolved Repositorio IDs and mutation counts from a reconciliation pass.
type ReconcileResult struct {
	GroupID        string
	SystemIDs      map[string]string
	ServiceIDs     map[string]string
	LatestImports  map[string]ImportSummary
	Created        int
	Updated        int
	Reparented     int
	Unassigned     int
	SkippedOrphans int
}

// Reconciler synchronizes a desired cluster state into Repositorio's Service Tree.
type Reconciler struct {
	client Client
	policy OrphanPolicy
}

// NewReconciler creates a Reconciler using the given Client and orphan handling policy.
func NewReconciler(client Client, policy OrphanPolicy) *Reconciler {
	if policy == "" {
		policy = OrphanPolicyKeep
	}
	return &Reconciler{
		client: client,
		policy: policy,
	}
}

// Reconcile converges the Repositorio Service Tree toward desired and returns the resolved node IDs.
func (r *Reconciler) Reconcile(ctx context.Context, desired DesiredClusterState) (ReconcileResult, error) {
	if r.client == nil {
		return ReconcileResult{}, errors.New("repositorio client must not be nil")
	}

	clusterName := SanitizeName(desired.ClusterName)
	if clusterName == "" {
		return ReconcileResult{}, errors.New("cluster name must not be empty")
	}

	environment := SanitizeEnvironment(desired.Environment)
	if environment == "" {
		return ReconcileResult{}, errors.New("environment must not be empty")
	}

	nodeNames, services, err := prepareDesired(desired)
	if err != nil {
		return ReconcileResult{}, err
	}

	overview, err := r.client.Overview(ctx)
	if err != nil {
		return ReconcileResult{}, fmt.Errorf("fetch overview: %w", err)
	}

	idx := newTreeIndex(overview.Nodes)
	result := ReconcileResult{
		SystemIDs:     make(map[string]string, len(nodeNames)),
		ServiceIDs:    make(map[string]string, len(services)),
		LatestImports: make(map[string]ImportSummary, len(overview.Latest)),
	}

	groupNode, created, err := r.ensureGroup(ctx, &idx, clusterName)
	if err != nil {
		return ReconcileResult{}, err
	}
	if created {
		result.Created++
	}
	result.GroupID = groupNode.ID

	for _, nodeName := range nodeNames {
		sysNode, createdSys, updatedSys, err := r.ensureSystem(ctx, &idx, groupNode.ID, nodeName, environment)
		if err != nil {
			return ReconcileResult{}, err
		}
		if createdSys {
			result.Created++
		}
		if updatedSys {
			result.Updated++
		}
		result.SystemIDs[nodeName] = sysNode.ID
	}

	clusterSystemIDs := idx.systemIDsForGroup(groupNode.ID)
	claimedServiceIDs := make(map[string]bool, len(services))

	for _, svc := range services {
		targetSystemID := result.SystemIDs[svc.nodeName]
		saved, stats, err := r.ensureService(ctx, &idx, targetSystemID, clusterSystemIDs, claimedServiceIDs, svc)
		if err != nil {
			return ReconcileResult{}, err
		}
		result.Created += stats.created
		result.Updated += stats.updated
		result.Reparented += stats.reparented
		claimedServiceIDs[saved.ID] = true
		result.ServiceIDs[svc.key] = saved.ID
	}

	if r.policy == OrphanPolicyUnassign {
		unassigned, skipped, err := r.unassignOrphans(ctx, &idx, clusterSystemIDs, claimedServiceIDs)
		if err != nil {
			return ReconcileResult{}, err
		}
		result.Unassigned = unassigned
		result.SkippedOrphans = skipped
	}

	for _, imp := range overview.Latest {
		result.LatestImports[imp.NodeID] = imp
	}

	return result, nil
}

// EvaluateSBOMAction determines whether a node needs an upload, rescan, or can skip based on its SHA-256 digest.
func EvaluateSBOMAction(latest []ImportSummary, nodeID, sha256Hex string) (SBOMAction, string) {
	digest := strings.TrimSpace(sha256Hex)
	if nodeID == "" || digest == "" {
		return SBOMActionUpload, ""
	}
	for _, imp := range latest {
		if imp.NodeID != nodeID {
			continue
		}
		if !strings.EqualFold(imp.Digest, digest) {
			return SBOMActionUpload, ""
		}
		switch imp.State {
		case "scanned", "scanning":
			return SBOMActionSkip, imp.ID
		case "failed", "interrupted":
			return SBOMActionRescan, imp.ID
		default:
			return SBOMActionUpload, ""
		}
	}
	return SBOMActionUpload, ""
}

type preparedService struct {
	key          string
	name         string
	nodeName     string
	knownNodeID  string
	previousName string
}

func prepareDesired(desired DesiredClusterState) ([]string, []preparedService, error) {
	nodeSet := make(map[string]struct{}, len(desired.Nodes)+len(desired.Services))
	for _, n := range desired.Nodes {
		name := SanitizeName(n.Name)
		if name == "" {
			return nil, nil, errors.New("desired node name must not be empty")
		}
		nodeSet[name] = struct{}{}
	}

	services := make([]preparedService, 0, len(desired.Services))
	for _, svc := range desired.Services {
		name := SanitizeName(svc.Name)
		if name == "" {
			return nil, nil, errors.New("desired service name must not be empty")
		}
		nodeName := SanitizeName(svc.NodeName)
		if nodeName == "" {
			return nil, nil, fmt.Errorf("desired service %q must specify a node name", name)
		}
		nodeSet[nodeName] = struct{}{}

		key := strings.TrimSpace(svc.Key)
		if key == "" {
			key = name
		}
		services = append(services, preparedService{
			key:          key,
			name:         name,
			nodeName:     nodeName,
			knownNodeID:  strings.TrimSpace(svc.KnownNodeID),
			previousName: SanitizeName(svc.PreviousName),
		})
	}

	nodeNames := make([]string, 0, len(nodeSet))
	for name := range nodeSet {
		nodeNames = append(nodeNames, name)
	}
	slices.Sort(nodeNames)

	return nodeNames, services, nil
}

func (r *Reconciler) ensureGroup(ctx context.Context, idx *treeIndex, clusterName string) (Node, bool, error) {
	if existing, ok := idx.findGroup(clusterName); ok {
		return existing, false, nil
	}

	saved, err := r.client.SaveNode(ctx, Node{
		Kind:     NodeKindGroup,
		ParentID: nil,
		Name:     clusterName,
	})
	if err == nil {
		idx.upsert(saved)
		return saved, true, nil
	}
	if !errors.Is(err, ErrConflict) {
		return Node{}, false, fmt.Errorf("create group %q: %w", clusterName, err)
	}

	if refreshErr := r.refreshIndex(ctx, idx); refreshErr != nil {
		return Node{}, false, refreshErr
	}
	existing, ok := idx.findGroup(clusterName)
	if !ok {
		return Node{}, false, fmt.Errorf("create group %q: conflict without matching group: %w", clusterName, err)
	}
	return existing, false, nil
}

func (r *Reconciler) ensureSystem(ctx context.Context, idx *treeIndex, groupID, nodeName, environment string) (Node, bool, bool, error) {
	if existing, ok := idx.findSystem(groupID, nodeName); ok {
		envMatches := existing.Environment != nil && *existing.Environment == environment
		if envMatches && existing.Name == nodeName {
			return existing, false, false, nil
		}
		updated, err := r.client.SaveNode(ctx, Node{
			ID:          existing.ID,
			Kind:        NodeKindSystem,
			ParentID:    &groupID,
			Name:        nodeName,
			Environment: &environment,
		})
		if err != nil {
			return Node{}, false, false, fmt.Errorf("update system %q (%s): %w", nodeName, existing.ID, err)
		}
		idx.upsert(updated)
		return updated, false, true, nil
	}

	saved, err := r.client.SaveNode(ctx, Node{
		Kind:        NodeKindSystem,
		ParentID:    &groupID,
		Name:        nodeName,
		Environment: &environment,
	})
	if err == nil {
		idx.upsert(saved)
		return saved, true, false, nil
	}
	if !errors.Is(err, ErrConflict) {
		return Node{}, false, false, fmt.Errorf("create system %q: %w", nodeName, err)
	}

	if refreshErr := r.refreshIndex(ctx, idx); refreshErr != nil {
		return Node{}, false, false, refreshErr
	}
	existing, ok := idx.findSystem(groupID, nodeName)
	if !ok {
		return Node{}, false, false, fmt.Errorf("create system %q: conflict without matching system: %w", nodeName, err)
	}
	return existing, false, false, nil
}

type serviceMutationStats struct {
	created    int
	updated    int
	reparented int
}

func (r *Reconciler) ensureService(
	ctx context.Context,
	idx *treeIndex,
	targetSystemID string,
	clusterSystemIDs map[string]bool,
	claimed map[string]bool,
	svc preparedService,
) (Node, serviceMutationStats, error) {
	var stats serviceMutationStats

	if existing, ok := idx.matchService(targetSystemID, clusterSystemIDs, claimed, svc); ok {
		parentChanged := existing.ParentID == nil || *existing.ParentID != targetSystemID
		nameChanged := existing.Name != svc.name
		if !parentChanged && !nameChanged {
			return existing, stats, nil
		}

		updated, err := r.client.SaveNode(ctx, Node{
			ID:       existing.ID,
			Kind:     NodeKindService,
			ParentID: &targetSystemID,
			Name:     svc.name,
		})
		if err != nil {
			return Node{}, stats, fmt.Errorf("update service %q (%s): %w", svc.name, existing.ID, err)
		}
		idx.upsert(updated)
		if parentChanged {
			stats.reparented++
		}
		if nameChanged {
			stats.updated++
		}
		return updated, stats, nil
	}

	saved, err := r.client.SaveNode(ctx, Node{
		Kind:     NodeKindService,
		ParentID: &targetSystemID,
		Name:     svc.name,
	})
	if err == nil {
		idx.upsert(saved)
		stats.created++
		return saved, stats, nil
	}
	if !errors.Is(err, ErrConflict) {
		return Node{}, stats, fmt.Errorf("create service %q: %w", svc.name, err)
	}

	if refreshErr := r.refreshIndex(ctx, idx); refreshErr != nil {
		return Node{}, stats, refreshErr
	}
	existing, ok := idx.findUnclaimedServiceUnderParent(targetSystemID, svc.name, claimed)
	if !ok {
		return Node{}, stats, fmt.Errorf("create service %q: conflict without matching service: %w", svc.name, err)
	}
	return existing, stats, nil
}

func (r *Reconciler) unassignOrphans(
	ctx context.Context,
	idx *treeIndex,
	clusterSystemIDs map[string]bool,
	claimed map[string]bool,
) (int, int, error) {
	orphans := make([]Node, 0)
	for _, n := range idx.nodes {
		if n.Kind != NodeKindService || claimed[n.ID] {
			continue
		}
		if n.ParentID != nil && clusterSystemIDs[*n.ParentID] {
			orphans = append(orphans, n)
		}
	}
	slices.SortFunc(orphans, func(a, b Node) int {
		return strings.Compare(a.ID, b.ID)
	})

	var unassigned, skipped int
	for _, orphan := range orphans {
		saved, err := r.client.SaveNode(ctx, Node{
			ID:       orphan.ID,
			Kind:     NodeKindService,
			ParentID: nil,
			Name:     orphan.Name,
		})
		if err != nil {
			if errors.Is(err, ErrConflict) {
				skipped++
				continue
			}
			return unassigned, skipped, fmt.Errorf("unassign service %q (%s): %w", orphan.Name, orphan.ID, err)
		}
		idx.upsert(saved)
		unassigned++
	}
	return unassigned, skipped, nil
}

func (r *Reconciler) refreshIndex(ctx context.Context, idx *treeIndex) error {
	overview, err := r.client.Overview(ctx)
	if err != nil {
		return fmt.Errorf("refresh overview: %w", err)
	}
	*idx = newTreeIndex(overview.Nodes)
	return nil
}

type treeIndex struct {
	nodes []Node
	byID  map[string]Node
}

func newTreeIndex(nodes []Node) treeIndex {
	byID := make(map[string]Node, len(nodes))
	copied := make([]Node, len(nodes))
	copy(copied, nodes)
	for _, n := range copied {
		byID[n.ID] = n
	}
	return treeIndex{nodes: copied, byID: byID}
}

func (idx *treeIndex) upsert(node Node) {
	if _, exists := idx.byID[node.ID]; exists {
		for i := range idx.nodes {
			if idx.nodes[i].ID == node.ID {
				idx.nodes[i] = node
				break
			}
		}
	} else {
		idx.nodes = append(idx.nodes, node)
	}
	idx.byID[node.ID] = node
}

func (idx *treeIndex) findGroup(name string) (Node, bool) {
	for _, n := range idx.nodes {
		if n.Kind == NodeKindGroup && strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return Node{}, false
}

func (idx *treeIndex) findSystem(groupID, name string) (Node, bool) {
	for _, n := range idx.nodes {
		if n.Kind == NodeKindSystem && n.ParentID != nil && *n.ParentID == groupID && strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return Node{}, false
}

func (idx *treeIndex) systemIDsForGroup(groupID string) map[string]bool {
	ids := make(map[string]bool)
	for _, n := range idx.nodes {
		if n.Kind == NodeKindSystem && n.ParentID != nil && *n.ParentID == groupID {
			ids[n.ID] = true
		}
	}
	return ids
}

func (idx *treeIndex) matchService(
	targetSystemID string,
	clusterSystemIDs map[string]bool,
	claimed map[string]bool,
	svc preparedService,
) (Node, bool) {
	if svc.knownNodeID != "" && !claimed[svc.knownNodeID] {
		if n, ok := idx.byID[svc.knownNodeID]; ok && n.Kind == NodeKindService {
			return n, true
		}
	}

	if n, ok := idx.findUnclaimedServiceUnderParent(targetSystemID, svc.name, claimed); ok {
		return n, true
	}

	if n, ok := idx.findUnclaimedServiceInCluster(clusterSystemIDs, svc.name, claimed); ok {
		return n, true
	}

	if svc.previousName != "" {
		if n, ok := idx.findUnclaimedServiceInCluster(clusterSystemIDs, svc.previousName, claimed); ok {
			return n, true
		}
	}

	return Node{}, false
}

func (idx *treeIndex) findUnclaimedServiceUnderParent(parentID, name string, claimed map[string]bool) (Node, bool) {
	for _, n := range idx.nodes {
		if n.Kind != NodeKindService || claimed[n.ID] {
			continue
		}
		if n.ParentID != nil && *n.ParentID == parentID && strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return Node{}, false
}

func (idx *treeIndex) findUnclaimedServiceInCluster(clusterSystemIDs map[string]bool, name string, claimed map[string]bool) (Node, bool) {
	for _, n := range idx.nodes {
		if n.Kind != NodeKindService || claimed[n.ID] {
			continue
		}
		if n.ParentID != nil && clusterSystemIDs[*n.ParentID] && strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return Node{}, false
}
