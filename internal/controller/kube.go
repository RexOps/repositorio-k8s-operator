package controller

import (
	"errors"
	"fmt"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// NewKubernetesClient builds a Kubernetes clientset from an explicit kubeconfig path,
// in-cluster service account credentials, or standard local kubeconfig loading rules.
func NewKubernetesClient(kubeconfigPath string) (kubernetes.Interface, error) {
	var (
		restCfg *rest.Config
		err     error
	)

	if kubeconfigPath != "" {
		restCfg, err = clientcmd.BuildConfigFromFlags("", kubeconfigPath)
		if err != nil {
			return nil, fmt.Errorf("load kubeconfig %q: %w", kubeconfigPath, err)
		}
	} else {
		restCfg, err = rest.InClusterConfig()
		if err != nil {
			if !errors.Is(err, rest.ErrNotInCluster) {
				return nil, fmt.Errorf("load in-cluster config: %w", err)
			}
			loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
			restCfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
				loadingRules,
				&clientcmd.ConfigOverrides{},
			).ClientConfig()
			if err != nil {
				return nil, fmt.Errorf("load default kubeconfig: %w", err)
			}
		}
	}

	client, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	return client, nil
}
