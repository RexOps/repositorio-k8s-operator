package agent

import (
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/rexops/repositorio-k8s/internal/controller"
	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

// LocalContainer represents a running container scheduled on the agent's compute node.
type LocalContainer struct {
	ServiceName       string
	ContainerName     string
	ImageRef          string
	FallbackImageRefs []string
}

// ExtractNodeContainers filters pods for nodeName and resolves each active container's Service Tree name and image references.
func ExtractNodeContainers(pods []*corev1.Pod, nodeName string, filter controller.NamespaceFilter) []LocalContainer {
	out := make([]LocalContainer, 0, len(pods))

	for _, pod := range pods {
		if !isLocalEligiblePod(pod, nodeName, filter) {
			continue
		}

		containers := controller.PodContainers(pod)
		if len(containers) == 0 {
			continue
		}

		candidates := resolvePodImageCandidates(pod)
		multiContainer := len(containers) > 1

		for _, containerName := range containers {
			refs := candidates[containerName]
			if len(refs) == 0 {
				continue
			}
			serviceName := pod.Namespace + "/" + pod.Name
			if multiContainer {
				serviceName += "/" + containerName
			}
			var fallbacks []string
			if len(refs) > 1 {
				fallbacks = refs[1:]
			}
			out = append(out, LocalContainer{
				ServiceName:       serviceName,
				ContainerName:     containerName,
				ImageRef:          refs[0],
				FallbackImageRefs: fallbacks,
			})
		}
	}

	slices.SortFunc(out, func(a, b LocalContainer) int {
		return strings.Compare(a.ServiceName, b.ServiceName)
	})

	return out
}

// FindNodeTargetIDs locates the Repositorio system ID for nodeName and its child service IDs keyed by lowercase name.
func FindNodeTargetIDs(overview repositorio.Overview, clusterName, nodeName string) (string, map[string]string) {
	sanitizedCluster := repositorio.SanitizeName(clusterName)
	sanitizedNode := repositorio.SanitizeName(nodeName)
	if sanitizedCluster == "" || sanitizedNode == "" {
		return "", nil
	}

	clusterExtID := repositorio.ClusterExternalID(sanitizedCluster)
	var groupID string
	for _, n := range overview.Nodes {
		if n.Kind == repositorio.NodeKindGroup && clusterExtID != "" && n.ExternalID != nil && *n.ExternalID == clusterExtID {
			groupID = n.ID
			break
		}
	}
	if groupID == "" {
		for _, n := range overview.Nodes {
			if n.Kind == repositorio.NodeKindGroup && strings.EqualFold(n.Name, sanitizedCluster) {
				groupID = n.ID
				break
			}
		}
	}
	if groupID == "" {
		return "", nil
	}

	nodeExtID := repositorio.NodeExternalID(sanitizedCluster, sanitizedNode)
	var systemID string
	for _, n := range overview.Nodes {
		if n.Kind == repositorio.NodeKindSystem && n.ParentID != nil && *n.ParentID == groupID &&
			nodeExtID != "" && n.ExternalID != nil && *n.ExternalID == nodeExtID {
			systemID = n.ID
			break
		}
	}
	if systemID == "" {
		for _, n := range overview.Nodes {
			if n.Kind == repositorio.NodeKindSystem && n.ParentID != nil && *n.ParentID == groupID && strings.EqualFold(n.Name, sanitizedNode) {
				systemID = n.ID
				break
			}
		}
	}
	if systemID == "" {
		return "", nil
	}

	serviceIDs := make(map[string]string)
	for _, n := range overview.Nodes {
		if n.Kind == repositorio.NodeKindService && n.ParentID != nil && *n.ParentID == systemID {
			serviceIDs[strings.ToLower(n.Name)] = n.ID
		}
	}
	return systemID, serviceIDs
}

func isLocalEligiblePod(pod *corev1.Pod, nodeName string, filter controller.NamespaceFilter) bool {
	if pod == nil {
		return false
	}
	if pod.Spec.NodeName == "" || pod.Spec.NodeName != nodeName {
		return false
	}
	if !filter.Allows(pod.Namespace) {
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

func resolvePodImageCandidates(pod *corev1.Pod) map[string][]string {
	specImages := make(map[string]string, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))
	for _, c := range pod.Spec.Containers {
		if trimmed := strings.TrimSpace(c.Image); trimmed != "" {
			specImages[c.Name] = trimmed
		}
	}
	for _, ic := range pod.Spec.InitContainers {
		if trimmed := strings.TrimSpace(ic.Image); trimmed != "" {
			specImages[ic.Name] = trimmed
		}
	}

	statusByName := make(map[string]corev1.ContainerStatus, len(pod.Status.ContainerStatuses)+len(pod.Status.InitContainerStatuses))
	for _, st := range pod.Status.ContainerStatuses {
		statusByName[st.Name] = st
	}
	for _, st := range pod.Status.InitContainerStatuses {
		statusByName[st.Name] = st
	}

	candidates := make(map[string][]string, len(specImages)+len(statusByName))
	addCandidate := func(name, ref string) {
		trimmed := strings.TrimSpace(ref)
		if trimmed == "" || slices.Contains(candidates[name], trimmed) {
			return
		}
		candidates[name] = append(candidates[name], trimmed)
	}

	for name, st := range statusByName {
		if isSyntheticImportRef(st.ImageID) {
			addCandidate(name, st.Image)
			addCandidate(name, specImages[name])
			if stripped, ok := stripDefaultLibraryPrefix(st.ImageID); ok {
				addCandidate(name, stripped)
			}
			addCandidate(name, st.ImageID)
			continue
		}
		addCandidate(name, st.ImageID)
		addCandidate(name, st.Image)
	}
	for name, img := range specImages {
		addCandidate(name, img)
	}
	return candidates
}

func isSyntheticImportRef(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	trimmed = strings.TrimPrefix(trimmed, "containerd://")
	trimmed = strings.TrimPrefix(trimmed, "docker.io/library/")
	return strings.HasPrefix(trimmed, "import-")
}

func stripDefaultLibraryPrefix(ref string) (string, bool) {
	trimmed := strings.TrimSpace(ref)
	stripped := strings.TrimPrefix(trimmed, "docker.io/library/")
	return stripped, stripped != trimmed && stripped != ""
}
