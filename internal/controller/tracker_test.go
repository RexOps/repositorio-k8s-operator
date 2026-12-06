package controller

import (
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNamespaceFilter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		include []string
		exclude []string
		ns      string
		want    bool
	}{
		{name: "empty allows all", ns: "default", want: true},
		{name: "include allows listed", include: []string{"prod", "staging"}, ns: "prod", want: true},
		{name: "include blocks unlisted", include: []string{"prod"}, ns: "default", want: false},
		{name: "exclude blocks listed", exclude: []string{"kube-system"}, ns: "kube-system", want: false},
		{name: "exclude allows others", exclude: []string{"kube-system"}, ns: "apps", want: true},
		{name: "exclude overrides include", include: []string{"apps", "kube-system"}, exclude: []string{"kube-system"}, ns: "kube-system", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			filter := NewNamespaceFilter(tc.include, tc.exclude)
			if got := filter.Allows(tc.ns); got != tc.want {
				t.Errorf("Allows(%q) = %v, want %v", tc.ns, got, tc.want)
			}
		})
	}
}

func TestResolveWorkloadKey(t *testing.T) {
	t.Parallel()

	isController := true
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-7f9b8",
			Namespace: "prod",
			OwnerReferences: []metav1.OwnerReference{
				{Kind: "Deployment", Name: "api", Controller: &isController},
			},
		},
	}
	rsByKey := map[string]*appsv1.ReplicaSet{
		"prod/api-7f9b8": rs,
	}

	tests := []struct {
		name string
		pod  *corev1.Pod
		want string
	}{
		{
			name: "pod owned by deployment via replicaset",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "api-7f9b8-abc",
					Namespace: "prod",
					OwnerReferences: []metav1.OwnerReference{
						{Kind: "ReplicaSet", Name: "api-7f9b8", Controller: &isController},
					},
				},
			},
			want: "Deployment/prod/api",
		},
		{
			name: "pod owned by statefulset",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "db-0",
					Namespace: "prod",
					OwnerReferences: []metav1.OwnerReference{
						{Kind: "StatefulSet", Name: "db", Controller: &isController},
					},
				},
			},
			want: "StatefulSet/prod/db",
		},
		{
			name: "pod owned by daemonset",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "node-exporter-x1",
					Namespace: "monitoring",
					OwnerReferences: []metav1.OwnerReference{
						{Kind: "DaemonSet", Name: "node-exporter", Controller: &isController},
					},
				},
			},
			want: "DaemonSet/monitoring/node-exporter",
		},
		{
			name: "pod owned by standalone replicaset",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "rs-pod-1",
					Namespace: "prod",
					OwnerReferences: []metav1.OwnerReference{
						{Kind: "ReplicaSet", Name: "standalone-rs", Controller: &isController},
					},
				},
			},
			want: "ReplicaSet/prod/standalone-rs",
		},
		{
			name: "standalone pod",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "debug-pod",
					Namespace: "default",
				},
			},
			want: "Pod/default/debug-pod",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveWorkloadKey(tc.pod, rsByKey); got != tc.want {
				t.Errorf("ResolveWorkloadKey() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPodContainers(t *testing.T) {
	t.Parallel()

	always := corev1.ContainerRestartPolicyAlways
	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{Name: "init-db"},
				{Name: "envoy-sidecar", RestartPolicy: &always},
			},
			Containers: []corev1.Container{
				{Name: "app"},
			},
		},
	}

	got := PodContainers(pod)
	want := []string{"app", "envoy-sidecar"}
	if !slices.Equal(got, want) {
		t.Errorf("PodContainers() = %v, want %v", got, want)
	}
}

func TestWorkloadTrackerRolloutAndMigration(t *testing.T) {
	t.Parallel()

	tracker := NewWorkloadTracker()

	initial := []ObservedService{
		{
			ServiceKey:    "prod/api-v1-a/api",
			ServiceName:   "prod/api-v1-a",
			NodeName:      "node-1",
			WorkloadKey:   "Deployment/prod/api",
			ContainerName: "api",
		},
		{
			ServiceKey:    "prod/cache-0/redis",
			ServiceName:   "prod/cache-0",
			NodeName:      "node-1",
			WorkloadKey:   "StatefulSet/prod/cache",
			ContainerName: "redis",
		},
	}

	firstDesired := tracker.PrepareDesiredServices("k8s-prod", initial)
	if len(firstDesired) != 2 || firstDesired[0].KnownNodeID != "" || firstDesired[1].KnownNodeID != "" {
		t.Fatalf("unexpected initial desired services: %+v", firstDesired)
	}
	if firstDesired[0].WorkloadExternalPrefix == "" || firstDesired[1].WorkloadExternalPrefix == "" {
		t.Errorf("expected WorkloadExternalPrefix populated on desired services: %+v", firstDesired)
	}
	tracker.RecordResult(initial, map[string]string{
		"prod/api-v1-a/api":  "101",
		"prod/cache-0/redis": "102",
	})

	// Simulate rollout of api (new pod name on node-2), migration of cache-0 to node-2,
	// and scale-up adding a second api replica (must not reuse ID 101 twice).
	next := []ObservedService{
		{
			ServiceKey:    "prod/api-v2-b/api",
			ServiceName:   "prod/api-v2-b",
			NodeName:      "node-2",
			WorkloadKey:   "Deployment/prod/api",
			ContainerName: "api",
		},
		{
			ServiceKey:    "prod/api-v2-c/api",
			ServiceName:   "prod/api-v2-c",
			NodeName:      "node-1",
			WorkloadKey:   "Deployment/prod/api",
			ContainerName: "api",
		},
		{
			ServiceKey:    "prod/cache-0/redis",
			ServiceName:   "prod/cache-0",
			NodeName:      "node-2",
			WorkloadKey:   "StatefulSet/prod/cache",
			ContainerName: "redis",
		},
	}

	desired := tracker.PrepareDesiredServices("k8s-prod", next)
	if len(desired) != 3 {
		t.Fatalf("len(desired) = %d, want 3", len(desired))
	}

	if desired[0].KnownNodeID != "101" || desired[0].PreviousName != "prod/api-v1-a" {
		t.Errorf("expected first rollout replica to inherit ID 101 and PreviousName prod/api-v1-a, got %+v", desired[0])
	}
	if desired[1].KnownNodeID != "" || desired[1].PreviousName != "" {
		t.Errorf("expected second replica (scale-up) to create a new node, got %+v", desired[1])
	}
	if desired[2].KnownNodeID != "102" {
		t.Errorf("expected retained StatefulSet pod to keep KnownNodeID 102, got %+v", desired[2])
	}
}
