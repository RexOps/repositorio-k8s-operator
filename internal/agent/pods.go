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
	ServiceName   string
	ContainerName string
	ImageRef      string
}

// ExtractNodeContainers filters pods for nodeName and resolves each active container's Service Tree name and image reference.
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

		images := resolvePodImages(pod)
		multiContainer := len(containers) > 1

		for _, containerName := range containers {
			imageRef := strings.TrimSpace(images[containerName])
			if imageRef == "" {
				continue
			}
			serviceName := pod.Namespace + "/" + pod.Name
			if multiContainer {
				serviceName += "/" + containerName
			}
			out = append(out, LocalContainer{
				ServiceName:   serviceName,
				ContainerName: containerName,
				ImageRef:      imageRef,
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

	var groupID string
	for _, n := range overview.Nodes {
		if n.Kind == repositorio.NodeKindGroup && strings.EqualFold(n.Name, sanitizedCluster) {
			groupID = n.ID
			break
		}
	}
	if groupID == "" {
		return "", nil
	}

	var systemID string
	for _, n := range overview.Nodes {
		if n.Kind == repositorio.NodeKindSystem && n.ParentID != nil && *n.ParentID == groupID && strings.EqualFold(n.Name, sanitizedNode) {
			systemID = n.ID
			break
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

func resolvePodImages(pod *corev1.Pod) map[string]string {
	images := make(map[string]string, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))
	for _, c := range pod.Spec.Containers {
		if c.Image != "" {
			images[c.Name] = c.Image
		}
	}
	for _, ic := range pod.Spec.InitContainers {
		if ic.Image != "" {
			images[ic.Name] = ic.Image
		}
	}
	applyStatusImages(images, pod.Status.ContainerStatuses)
	applyStatusImages(images, pod.Status.InitContainerStatuses)
	return images
}

func applyStatusImages(images map[string]string, statuses []corev1.ContainerStatus) {
	for _, st := range statuses {
		if id := strings.TrimSpace(st.ImageID); id != "" {
			images[st.Name] = id
		} else if img := strings.TrimSpace(st.Image); img != "" {
			images[st.Name] = img
		}
	}
}
