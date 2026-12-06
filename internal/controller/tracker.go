package controller

import (
	"slices"
	"strings"
	"sync"

	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

type workloadSlot struct {
	workloadKey   string
	containerName string
}

type trackedEntry struct {
	serviceKey    string
	serviceName   string
	workloadKey   string
	containerName string
	nodeName      string
	repositorioID string
}

// WorkloadTracker maps running pod containers to previously reconciled Repositorio service IDs
// so pod migrations and deployment rollouts update existing Service Tree entries cleanly.
type WorkloadTracker struct {
	mu      sync.Mutex
	entries map[string]trackedEntry
}

// NewWorkloadTracker constructs an empty WorkloadTracker.
func NewWorkloadTracker() *WorkloadTracker {
	return &WorkloadTracker{
		entries: make(map[string]trackedEntry),
	}
}

// PrepareDesiredServices enriches observed services with KnownNodeID, PreviousName,
// and WorkloadExternalPrefix hints from previously reconciled workloads.
func (t *WorkloadTracker) PrepareDesiredServices(clusterName string, observed []ObservedService) []repositorio.DesiredService {
	t.mu.Lock()
	defer t.mu.Unlock()

	retained := make(map[string]bool, len(observed))
	for _, obs := range observed {
		if _, ok := t.entries[obs.ServiceKey]; ok {
			retained[obs.ServiceKey] = true
		}
	}

	departedBySlot := make(map[workloadSlot][]trackedEntry)
	for key, entry := range t.entries {
		if retained[key] || entry.repositorioID == "" {
			continue
		}
		slot := workloadSlot{workloadKey: entry.workloadKey, containerName: entry.containerName}
		departedBySlot[slot] = append(departedBySlot[slot], entry)
	}
	for slot := range departedBySlot {
		slices.SortFunc(departedBySlot[slot], func(a, b trackedEntry) int {
			return strings.Compare(a.serviceKey, b.serviceKey)
		})
	}

	claimedDeparted := make(map[string]bool)
	desired := make([]repositorio.DesiredService, 0, len(observed))
	for _, obs := range observed {
		item := repositorio.DesiredService{
			Key:                    obs.ServiceKey,
			Name:                   obs.ServiceName,
			NodeName:               obs.NodeName,
			WorkloadExternalPrefix: repositorio.ServiceWorkloadPrefix(clusterName, obs.WorkloadKey, obs.ContainerName),
		}

		if prev, ok := t.entries[obs.ServiceKey]; ok && prev.repositorioID != "" {
			item.KnownNodeID = prev.repositorioID
			desired = append(desired, item)
			continue
		}

		slot := workloadSlot{workloadKey: obs.WorkloadKey, containerName: obs.ContainerName}
		if match, ok := claimDepartedEntry(departedBySlot[slot], obs.ServiceName, claimedDeparted); ok {
			claimedDeparted[match.serviceKey] = true
			item.KnownNodeID = match.repositorioID
			item.PreviousName = match.serviceName
		}

		desired = append(desired, item)
	}

	return desired
}

// RecordResult stores the resolved Repositorio service IDs after a successful reconciliation pass.
func (t *WorkloadTracker) RecordResult(observed []ObservedService, serviceIDs map[string]string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	next := make(map[string]trackedEntry, len(observed))
	for _, obs := range observed {
		id := serviceIDs[obs.ServiceKey]
		if id == "" {
			continue
		}
		next[obs.ServiceKey] = trackedEntry{
			serviceKey:    obs.ServiceKey,
			serviceName:   obs.ServiceName,
			workloadKey:   obs.WorkloadKey,
			containerName: obs.ContainerName,
			nodeName:      obs.NodeName,
			repositorioID: id,
		}
	}
	t.entries = next
}

func claimDepartedEntry(candidates []trackedEntry, preferredName string, claimed map[string]bool) (trackedEntry, bool) {
	for _, candidate := range candidates {
		if claimed[candidate.serviceKey] {
			continue
		}
		if strings.EqualFold(candidate.serviceName, preferredName) {
			return candidate, true
		}
	}
	for _, candidate := range candidates {
		if !claimed[candidate.serviceKey] {
			return candidate, true
		}
	}
	return trackedEntry{}, false
}
