package repositorio

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// OrphanPolicy defines how the reconciler handles existing services or nodes that are no longer running.
type OrphanPolicy string

const (
	// OrphanPolicyKeep leaves removed services attached to their last node.
	OrphanPolicyKeep OrphanPolicy = "keep"
	// OrphanPolicyUnassign detaches removed services by setting parentId to null.
	OrphanPolicyUnassign OrphanPolicy = "unassign"
	// OrphanPolicyDelete deletes removed cluster services and compute node systems from Repositorio.
	OrphanPolicyDelete OrphanPolicy = "delete"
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
	Key                    string
	Name                   string
	NodeName               string
	KnownNodeID            string
	PreviousName           string
	WorkloadExternalPrefix string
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
	Deleted        int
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

	groupNode, created, updatedGroup, err := r.ensureGroup(ctx, &idx, clusterName)
	if err != nil {
		return ReconcileResult{}, err
	}
	if created {
		result.Created++
	}
	if updatedGroup {
		result.Updated++
	}
	result.GroupID = groupNode.ID

	activeSystemIDs := make(map[string]bool, len(nodeNames))
	for _, nodeName := range nodeNames {
		sysNode, createdSys, updatedSys, err := r.ensureSystem(ctx, &idx, groupNode.ID, clusterName, nodeName, environment)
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
		activeSystemIDs[sysNode.ID] = true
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

	switch r.policy {
	case OrphanPolicyUnassign:
		unassigned, skipped, err := r.unassignOrphans(ctx, &idx, clusterSystemIDs, claimedServiceIDs)
		if err != nil {
			return ReconcileResult{}, err
		}
		result.Unassigned = unassigned
		result.SkippedOrphans = skipped
	case OrphanPolicyDelete:
		deletedServices, skippedServices, err := r.deleteOrphanServices(ctx, &idx, clusterSystemIDs, claimedServiceIDs)
		if err != nil {
			return ReconcileResult{}, err
		}
		deletedSystems, skippedSystems, err := r.deleteOrphanSystems(ctx, &idx, groupNode.ID, activeSystemIDs)
		if err != nil {
			return ReconcileResult{}, err
		}
		result.Deleted = deletedServices + deletedSystems
		result.SkippedOrphans = skippedServices + skippedSystems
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
	key            string
	name           string
	nodeName       string
	knownNodeID    string
	previousName   string
	workloadPrefix string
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
			key:            key,
			name:           name,
			nodeName:       nodeName,
			knownNodeID:    strings.TrimSpace(svc.KnownNodeID),
			previousName:   SanitizeName(svc.PreviousName),
			workloadPrefix: cleanLabel(svc.WorkloadExternalPrefix),
		})
	}

	nodeNames := make([]string, 0, len(nodeSet))
	for name := range nodeSet {
		nodeNames = append(nodeNames, name)
	}
	slices.Sort(nodeNames)

	return nodeNames, services, nil
}

func (r *Reconciler) ensureGroup(ctx context.Context, idx *treeIndex, clusterName string) (Node, bool, bool, error) {
	extID := ClusterExternalID(clusterName)
	if existing, ok := idx.findGroup(clusterName, extID); ok {
		extMatches := extID == "" || (existing.ExternalID != nil && *existing.ExternalID == extID)
		if existing.Name == clusterName && extMatches {
			return existing, false, false, nil
		}
		var extPtr *string
		if extID != "" {
			extPtr = &extID
		}
		updated, err := r.client.SaveNode(ctx, Node{
			ID:         existing.ID,
			Kind:       NodeKindGroup,
			ParentID:   nil,
			Name:       clusterName,
			ExternalID: extPtr,
		})
		if err != nil {
			return Node{}, false, false, fmt.Errorf("update group %q (%s): %w", clusterName, existing.ID, err)
		}
		idx.upsert(updated)
		return updated, false, true, nil
	}

	var extPtr *string
	if extID != "" {
		extPtr = &extID
	}
	saved, err := r.client.SaveNode(ctx, Node{
		Kind:       NodeKindGroup,
		ParentID:   nil,
		Name:       clusterName,
		ExternalID: extPtr,
	})
	if err == nil {
		idx.upsert(saved)
		return saved, true, false, nil
	}
	if !errors.Is(err, ErrConflict) {
		return Node{}, false, false, fmt.Errorf("create group %q: %w", clusterName, err)
	}

	if refreshErr := r.refreshIndex(ctx, idx); refreshErr != nil {
		return Node{}, false, false, refreshErr
	}
	existing, ok := idx.findGroup(clusterName, extID)
	if !ok {
		return Node{}, false, false, fmt.Errorf("create group %q: conflict without matching group: %w", clusterName, err)
	}
	return existing, false, false, nil
}

func (r *Reconciler) ensureSystem(ctx context.Context, idx *treeIndex, groupID, clusterName, nodeName, environment string) (Node, bool, bool, error) {
	extID := NodeExternalID(clusterName, nodeName)
	if existing, ok := idx.findSystem(groupID, nodeName, extID); ok {
		envMatches := existing.Environment != nil && *existing.Environment == environment
		extMatches := extID == "" || (existing.ExternalID != nil && *existing.ExternalID == extID)
		if envMatches && existing.Name == nodeName && extMatches {
			return existing, false, false, nil
		}
		var extPtr *string
		if extID != "" {
			extPtr = &extID
		}
		updated, err := r.client.SaveNode(ctx, Node{
			ID:          existing.ID,
			Kind:        NodeKindSystem,
			ParentID:    &groupID,
			Name:        nodeName,
			Environment: &environment,
			ExternalID:  extPtr,
		})
		if err != nil {
			return Node{}, false, false, fmt.Errorf("update system %q (%s): %w", nodeName, existing.ID, err)
		}
		idx.upsert(updated)
		return updated, false, true, nil
	}

	var extPtr *string
	if extID != "" {
		extPtr = &extID
	}
	saved, err := r.client.SaveNode(ctx, Node{
		Kind:        NodeKindSystem,
		ParentID:    &groupID,
		Name:        nodeName,
		Environment: &environment,
		ExternalID:  extPtr,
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
	existing, ok := idx.findSystem(groupID, nodeName, extID)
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
		extPtr := desiredServiceExternalID(idx, svc.workloadPrefix, &existing)
		parentChanged := existing.ParentID == nil || *existing.ParentID != targetSystemID
		nameChanged := existing.Name != svc.name
		extChanged := extPtr != nil && (existing.ExternalID == nil || *existing.ExternalID != *extPtr)
		if !parentChanged && !nameChanged && !extChanged {
			return existing, stats, nil
		}

		updated, err := r.client.SaveNode(ctx, Node{
			ID:         existing.ID,
			Kind:       NodeKindService,
			ParentID:   &targetSystemID,
			Name:       svc.name,
			ExternalID: extPtr,
		})
		if err != nil {
			return Node{}, stats, fmt.Errorf("update service %q (%s): %w", svc.name, existing.ID, err)
		}
		idx.upsert(updated)
		if parentChanged {
			stats.reparented++
		}
		if nameChanged || extChanged {
			stats.updated++
		}
		return updated, stats, nil
	}

	extPtr := desiredServiceExternalID(idx, svc.workloadPrefix, nil)
	saved, err := r.client.SaveNode(ctx, Node{
		Kind:       NodeKindService,
		ParentID:   &targetSystemID,
		Name:       svc.name,
		ExternalID: extPtr,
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
	if !ok && extPtr != nil {
		existing, ok = idx.findUnclaimedServiceByExternalID(*extPtr, claimed)
	}
	if !ok {
		return Node{}, stats, fmt.Errorf("create service %q: conflict without matching service: %w", svc.name, err)
	}
	return existing, stats, nil
}

func desiredServiceExternalID(idx *treeIndex, prefix string, existing *Node) *string {
	if prefix == "" {
		if existing != nil {
			return existing.ExternalID
		}
		return nil
	}
	if existing != nil && existing.ExternalID != nil && strings.HasPrefix(*existing.ExternalID, prefix+"#") {
		val := *existing.ExternalID
		return &val
	}
	allocated := idx.allocateSlotExternalID(prefix)
	if allocated == "" {
		return nil
	}
	return &allocated
}

func (r *Reconciler) unassignOrphans(
	ctx context.Context,
	idx *treeIndex,
	clusterSystemIDs map[string]bool,
	claimed map[string]bool,
) (int, int, error) {
	orphans := collectOrphanServices(idx, clusterSystemIDs, claimed)

	var unassigned, skipped int
	for _, orphan := range orphans {
		saved, err := r.client.SaveNode(ctx, Node{
			ID:         orphan.ID,
			Kind:       NodeKindService,
			ParentID:   nil,
			Name:       orphan.Name,
			ExternalID: orphan.ExternalID,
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

func (r *Reconciler) deleteOrphanServices(
	ctx context.Context,
	idx *treeIndex,
	clusterSystemIDs map[string]bool,
	claimed map[string]bool,
) (int, int, error) {
	orphans := collectOrphanServices(idx, clusterSystemIDs, claimed)

	var deleted, skipped int
	for _, orphan := range orphans {
		err := r.client.DeleteNode(ctx, orphan.ID, false)
		if err == nil {
			idx.remove(orphan.ID)
			deleted++
			continue
		}
		if errors.Is(err, ErrNotFound) {
			idx.remove(orphan.ID)
			continue
		}
		if errors.Is(err, ErrConflict) {
			skipped++
			continue
		}
		return deleted, skipped, fmt.Errorf("delete orphan service %q (%s): %w", orphan.Name, orphan.ID, err)
	}
	return deleted, skipped, nil
}

func (r *Reconciler) deleteOrphanSystems(
	ctx context.Context,
	idx *treeIndex,
	groupID string,
	activeSystemIDs map[string]bool,
) (int, int, error) {
	orphans := make([]Node, 0)
	for _, n := range idx.nodes {
		if n.Kind != NodeKindSystem || activeSystemIDs[n.ID] {
			continue
		}
		if n.ParentID != nil && *n.ParentID == groupID {
			orphans = append(orphans, n)
		}
	}
	slices.SortFunc(orphans, func(a, b Node) int {
		return strings.Compare(a.ID, b.ID)
	})

	var deleted, skipped int
	for _, orphan := range orphans {
		err := r.client.DeleteNode(ctx, orphan.ID, false)
		if err == nil {
			idx.remove(orphan.ID)
			deleted++
			continue
		}
		if errors.Is(err, ErrNotFound) {
			idx.remove(orphan.ID)
			continue
		}
		if errors.Is(err, ErrConflict) {
			skipped++
			continue
		}
		return deleted, skipped, fmt.Errorf("delete orphan system %q (%s): %w", orphan.Name, orphan.ID, err)
	}
	return deleted, skipped, nil
}

func collectOrphanServices(idx *treeIndex, clusterSystemIDs map[string]bool, claimed map[string]bool) []Node {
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
	return orphans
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
	nodes  []Node
	byID   map[string]Node
	extIDs map[string]string
}

func newTreeIndex(nodes []Node) treeIndex {
	byID := make(map[string]Node, len(nodes))
	extIDs := make(map[string]string, len(nodes))
	copied := make([]Node, len(nodes))
	copy(copied, nodes)
	for _, n := range copied {
		byID[n.ID] = n
		if n.ExternalID != nil && *n.ExternalID != "" {
			extIDs[*n.ExternalID] = n.ID
		}
	}
	return treeIndex{nodes: copied, byID: byID, extIDs: extIDs}
}

func (idx *treeIndex) upsert(node Node) {
	if prev, exists := idx.byID[node.ID]; exists {
		if prev.ExternalID != nil && *prev.ExternalID != "" {
			delete(idx.extIDs, *prev.ExternalID)
		}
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
	if node.ExternalID != nil && *node.ExternalID != "" {
		idx.extIDs[*node.ExternalID] = node.ID
	}
}

func (idx *treeIndex) remove(id string) {
	prev, exists := idx.byID[id]
	if !exists {
		return
	}
	if prev.ExternalID != nil && *prev.ExternalID != "" {
		delete(idx.extIDs, *prev.ExternalID)
	}
	delete(idx.byID, id)
	for i := range idx.nodes {
		if idx.nodes[i].ID == id {
			idx.nodes = slices.Delete(idx.nodes, i, i+1)
			break
		}
	}
}

func (idx *treeIndex) allocateSlotExternalID(prefix string) string {
	for slot := 0; ; slot++ {
		candidate := ServiceSlotExternalID(prefix, slot)
		if candidate == "" {
			return ""
		}
		if _, used := idx.extIDs[candidate]; !used {
			return candidate
		}
	}
}

func (idx *treeIndex) findGroup(name, extID string) (Node, bool) {
	if extID != "" {
		if id, ok := idx.extIDs[extID]; ok {
			if n, exists := idx.byID[id]; exists && n.Kind == NodeKindGroup {
				return n, true
			}
		}
	}
	for _, n := range idx.nodes {
		if n.Kind == NodeKindGroup && strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return Node{}, false
}

func (idx *treeIndex) findSystem(groupID, name, extID string) (Node, bool) {
	if extID != "" {
		if id, ok := idx.extIDs[extID]; ok {
			if n, exists := idx.byID[id]; exists && n.Kind == NodeKindSystem && n.ParentID != nil && *n.ParentID == groupID {
				return n, true
			}
		}
	}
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

	if svc.workloadPrefix != "" {
		if n, ok := idx.findUnclaimedServiceByPrefix(clusterSystemIDs, svc.workloadPrefix, claimed); ok {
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

func (idx *treeIndex) findUnclaimedServiceByExternalID(extID string, claimed map[string]bool) (Node, bool) {
	if extID == "" {
		return Node{}, false
	}
	id, ok := idx.extIDs[extID]
	if !ok || claimed[id] {
		return Node{}, false
	}
	n, exists := idx.byID[id]
	if !exists || n.Kind != NodeKindService {
		return Node{}, false
	}
	return n, true
}

func (idx *treeIndex) findUnclaimedServiceByPrefix(clusterSystemIDs map[string]bool, prefix string, claimed map[string]bool) (Node, bool) {
	matchPrefix := prefix + "#"
	var matches []Node
	for _, n := range idx.nodes {
		if n.Kind != NodeKindService || claimed[n.ID] {
			continue
		}
		if n.ParentID == nil || !clusterSystemIDs[*n.ParentID] {
			continue
		}
		if n.ExternalID != nil && strings.HasPrefix(*n.ExternalID, matchPrefix) {
			matches = append(matches, n)
		}
	}
	if len(matches) == 0 {
		return Node{}, false
	}
	slices.SortFunc(matches, func(a, b Node) int {
		if cmp := strings.Compare(*a.ExternalID, *b.ExternalID); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})
	return matches[0], true
}
