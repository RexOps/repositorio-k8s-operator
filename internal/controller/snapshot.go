package controller

import (
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

// NamespaceFilter determines which Kubernetes namespaces are synchronized.
type NamespaceFilter struct {
	include map[string]struct{}
	exclude map[string]struct{}
}

// NewNamespaceFilter builds a filter from optional include and exclude namespace lists.
func NewNamespaceFilter(include, exclude []string) NamespaceFilter {
	var inc map[string]struct{}
	if len(include) > 0 {
		inc = make(map[string]struct{}, len(include))
		for _, ns := range include {
			if trimmed := strings.TrimSpace(ns); trimmed != "" {
				inc[trimmed] = struct{}{}
			}
		}
	}

	var exc map[string]struct{}
	if len(exclude) > 0 {
		exc = make(map[string]struct{}, len(exclude))
		for _, ns := range exclude {
			if trimmed := strings.TrimSpace(ns); trimmed != "" {
				exc[trimmed] = struct{}{}
			}
		}
	}

	return NamespaceFilter{include: inc, exclude: exc}
}

// Allows reports whether namespace should be watched and reconciled.
func (f NamespaceFilter) Allows(namespace string) bool {
	if len(f.include) > 0 {
		if _, ok := f.include[namespace]; !ok {
			return false
		}
	}
	if _, excluded := f.exclude[namespace]; excluded {
		return false
	}
	return true
}

// ObservedService describes a running Kubernetes pod container mapped to Repositorio metadata.
type ObservedService struct {
	ServiceKey    string
	ServiceName   string
	NodeName      string
	WorkloadKey   string
	ContainerName string
}

// PodContainers returns the container names to track for pod, including native sidecar init containers.
func PodContainers(pod *corev1.Pod) []string {
	if pod == nil {
		return nil
	}
	names := make([]string, 0, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))
	for _, c := range pod.Spec.Containers {
		if c.Name != "" {
			names = append(names, c.Name)
		}
	}
	for _, ic := range pod.Spec.InitContainers {
		if ic.Name != "" && ic.RestartPolicy != nil && *ic.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			names = append(names, ic.Name)
		}
	}
	return names
}

// ResolveWorkloadKey derives a stable logical workload identifier across pod rollouts and restarts.
func ResolveWorkloadKey(pod *corev1.Pod, rsByKey map[string]*appsv1.ReplicaSet) string {
	if pod == nil {
		return ""
	}
	owner := primaryOwner(pod.OwnerReferences)
	if owner == nil {
		return "Pod/" + pod.Namespace + "/" + pod.Name
	}

	if owner.Kind == "ReplicaSet" {
		if rs, ok := rsByKey[pod.Namespace+"/"+owner.Name]; ok && rs != nil {
			if rsOwner := primaryOwner(rs.OwnerReferences); rsOwner != nil {
				return rsOwner.Kind + "/" + pod.Namespace + "/" + rsOwner.Name
			}
		}
		return "ReplicaSet/" + pod.Namespace + "/" + owner.Name
	}

	return owner.Kind + "/" + pod.Namespace + "/" + owner.Name
}

func primaryOwner(refs []metav1.OwnerReference) *metav1.OwnerReference {
	for i := range refs {
		if refs[i].Controller != nil && *refs[i].Controller {
			return &refs[i]
		}
	}
	if len(refs) > 0 {
		return &refs[0]
	}
	return nil
}

// BuildObservedState converts Kubernetes Nodes, Pods, and ReplicaSets into sorted desired nodes and observed services.
func BuildObservedState(
	nodes []*corev1.Node,
	pods []*corev1.Pod,
	replicaSets []*appsv1.ReplicaSet,
	filter NamespaceFilter,
) ([]repositorio.DesiredNode, []ObservedService) {
	desiredNodes := make([]repositorio.DesiredNode, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || node.Name == "" {
			continue
		}
		desiredNodes = append(desiredNodes, repositorio.DesiredNode{Name: node.Name})
	}
	slices.SortFunc(desiredNodes, func(a, b repositorio.DesiredNode) int {
		return strings.Compare(a.Name, b.Name)
	})

	rsByKey := make(map[string]*appsv1.ReplicaSet, len(replicaSets))
	for _, rs := range replicaSets {
		if rs == nil || rs.Namespace == "" || rs.Name == "" {
			continue
		}
		rsByKey[rs.Namespace+"/"+rs.Name] = rs
	}

	services := make([]ObservedService, 0, len(pods))
	for _, pod := range pods {
		if !isEligiblePod(pod, filter) {
			continue
		}
		containers := PodContainers(pod)
		if len(containers) == 0 {
			continue
		}
		workloadKey := ResolveWorkloadKey(pod, rsByKey)
		multiContainer := len(containers) > 1
		for _, containerName := range containers {
			serviceName := pod.Namespace + "/" + pod.Name
			if multiContainer {
				serviceName += "/" + containerName
			}
			services = append(services, ObservedService{
				ServiceKey:    pod.Namespace + "/" + pod.Name + "/" + containerName,
				ServiceName:   serviceName,
				NodeName:      pod.Spec.NodeName,
				WorkloadKey:   workloadKey,
				ContainerName: containerName,
			})
		}
	}

	slices.SortFunc(services, func(a, b ObservedService) int {
		return strings.Compare(a.ServiceKey, b.ServiceKey)
	})

	return desiredNodes, services
}

func isEligiblePod(pod *corev1.Pod, filter NamespaceFilter) bool {
	if pod == nil {
		return false
	}
	if !filter.Allows(pod.Namespace) {
		return false
	}
	if pod.Spec.NodeName == "" {
		return false
	}
	if pod.DeletionTimestamp != nil {
		return false
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return false
	}
	return true
}
