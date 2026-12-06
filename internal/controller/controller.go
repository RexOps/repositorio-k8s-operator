// Package controller implements the Kubernetes watch loop and Repositorio Service Tree reconciliation.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	appslisters "k8s.io/client-go/listers/apps/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/rexops/repositorio-k8s/internal/config"
	"github.com/rexops/repositorio-k8s/internal/health"
	"github.com/rexops/repositorio-k8s/internal/repositorio"
)

const (
	defaultLeaseDuration = 15 * time.Second
	defaultRenewDeadline = 10 * time.Second
	defaultRetryPeriod   = 2 * time.Second
	closeSessionTimeout  = 5 * time.Second
)

// Option customizes a Controller instance (primarily for testing).
type Option func(*Controller)

// WithKubernetesClient injects a pre-built Kubernetes clientset.
func WithKubernetesClient(client kubernetes.Interface) Option {
	return func(c *Controller) {
		c.kube = client
	}
}

// WithRepositorioClient injects a pre-built Repositorio client.
func WithRepositorioClient(client repositorio.Client) Option {
	return func(c *Controller) {
		c.repoClient = client
	}
}

// Controller watches Kubernetes cluster resources and synchronizes the Repositorio Service Tree.
type Controller struct {
	cfg        config.Config
	logger     *slog.Logger
	kube       kubernetes.Interface
	repoClient repositorio.Client
	reconciler *repositorio.Reconciler
	filter       NamespaceFilter
	tracker      *WorkloadTracker
	policy       repositorio.OrphanPolicy
	healthServer *health.Server

	reconcileMu sync.Mutex
}

// New constructs a Controller with the given configuration, logger, and optional dependencies.
func New(cfg config.Config, logger *slog.Logger, opts ...Option) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	policy := repositorio.OrphanPolicy(cfg.OrphanPolicy)
	if policy == "" {
		policy = repositorio.OrphanPolicyKeep
	}

	c := &Controller{
		cfg:     cfg,
		logger:  logger,
		filter:  NewNamespaceFilter(cfg.IncludeNamespaces, cfg.ExcludeNamespaces),
		tracker: NewWorkloadTracker(),
		policy:  policy,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Run starts the Kubernetes controller until ctx is cancelled.
func (c *Controller) Run(ctx context.Context) error {
	cleanup, err := c.ensureClients(ctx)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	if c.cfg.HealthAddr != "" && !strings.EqualFold(c.cfg.HealthAddr, "disabled") {
		srv := health.New(c.cfg.HealthAddr, c.logger)
		stopHealth, err := srv.Start(ctx)
		if err != nil {
			return err
		}
		c.healthServer = srv
		defer func() {
			c.setReady(false)
			stopHealth()
			c.healthServer = nil
		}()
	}

	c.logger.Info(
		"starting kubernetes controller",
		"cluster", c.cfg.ClusterName,
		"environment", c.cfg.Environment,
		"repositorio_url", c.cfg.RepositorioURL,
		"orphan_policy", c.policy,
		"leader_elect", c.cfg.LeaderElect,
	)

	if c.cfg.LeaderElect {
		return c.runWithLeaderElection(ctx)
	}
	return c.runInformerLoop(ctx)
}

// ReconcileOnce lists current cluster objects directly and executes one reconciliation pass.
func (c *Controller) ReconcileOnce(ctx context.Context) (repositorio.ReconcileResult, error) {
	cleanup, err := c.ensureClients(ctx)
	if err != nil {
		return repositorio.ReconcileResult{}, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	nodeList, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return repositorio.ReconcileResult{}, fmt.Errorf("list nodes: %w", err)
	}
	podList, err := c.kube.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return repositorio.ReconcileResult{}, fmt.Errorf("list pods: %w", err)
	}
	rsList, err := c.kube.AppsV1().ReplicaSets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return repositorio.ReconcileResult{}, fmt.Errorf("list replicasets: %w", err)
	}

	nodes := make([]*corev1.Node, len(nodeList.Items))
	for i := range nodeList.Items {
		nodes[i] = &nodeList.Items[i]
	}
	pods := make([]*corev1.Pod, len(podList.Items))
	for i := range podList.Items {
		pods[i] = &podList.Items[i]
	}
	replicaSets := make([]*appsv1.ReplicaSet, len(rsList.Items))
	for i := range rsList.Items {
		replicaSets[i] = &rsList.Items[i]
	}

	return c.reconcileSnapshot(ctx, nodes, pods, replicaSets)
}

func (c *Controller) ensureClients(ctx context.Context) (func(), error) {
	if c.kube == nil {
		client, err := NewKubernetesClient(c.cfg.Kubeconfig)
		if err != nil {
			return nil, err
		}
		c.kube = client
	}

	var cleanup func()
	if c.repoClient == nil {
		httpClient, err := repositorio.NewHTTPClient(repositorio.HTTPClientOptions{
			BaseURL:      c.cfg.RepositorioURL,
			Username:     c.cfg.RepositorioUser,
			Password:     c.cfg.RepositorioPassword,
			APIToken:     c.cfg.RepositorioAPIToken,
			TokenFile:    c.cfg.RepositorioTokenFile,
			SessionToken: c.cfg.RepositorioSessionToken,
		})
		if err != nil {
			return nil, fmt.Errorf("create repositorio client: %w", err)
		}
		c.repoClient = httpClient
		cleanup = func() {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeSessionTimeout)
			defer cancel()
			if closeErr := httpClient.Close(closeCtx); closeErr != nil {
				c.logger.Warn("failed to close repositorio session", "error", closeErr)
			}
		}
	}

	if c.reconciler == nil {
		c.reconciler = repositorio.NewReconciler(c.repoClient, c.policy)
	}
	return cleanup, nil
}

func (c *Controller) runWithLeaderElection(ctx context.Context) error {
	identity := c.cfg.LeaseIdentity
	if identity == "" {
		identity = c.cfg.LeaseName
	}

	lock := &resourcelock.LeaseLock{
		LeaseMeta: metav1.ObjectMeta{
			Name:      c.cfg.LeaseName,
			Namespace: c.cfg.LeaseNamespace,
		},
		Client: c.kube.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{
			Identity: identity,
		},
	}

	electCtx, electCancel := context.WithCancel(ctx)
	defer electCancel()

	loopErrCh := make(chan error, 1)
	stoppedLeading := make(chan struct{})

	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   defaultLeaseDuration,
		RenewDeadline:   defaultRenewDeadline,
		RetryPeriod:     defaultRetryPeriod,
		ReleaseOnCancel: true,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(leadCtx context.Context) {
				loopErr := c.runInformerLoop(leadCtx)
				select {
				case loopErrCh <- loopErr:
				default:
				}
				electCancel()
			},
			OnStoppedLeading: func() {
				c.logger.Info("stopped leading", "identity", identity)
				close(stoppedLeading)
			},
			OnNewLeader: func(newLeader string) {
				if newLeader != "" {
					c.setReady(true)
				}
				if newLeader != identity {
					c.logger.Info("leader elected", "leader", newLeader)
				}
			},
		},
	})
	if err != nil {
		return fmt.Errorf("create leader elector: %w", err)
	}

	defer c.setReady(false)
	elector.Run(electCtx)
	<-stoppedLeading

	select {
	case loopErr := <-loopErrCh:
		return loopErr
	default:
		return nil
	}
}

func (c *Controller) runInformerLoop(ctx context.Context) error {
	factory := informers.NewSharedInformerFactory(c.kube, c.cfg.ResyncInterval)
	nodeInformer := factory.Core().V1().Nodes()
	podInformer := factory.Core().V1().Pods()
	rsInformer := factory.Apps().V1().ReplicaSets()

	triggerCh := make(chan struct{}, 1)
	enqueue := func() {
		select {
		case triggerCh <- struct{}{}:
		default:
		}
	}

	handlers := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(_ any) { enqueue() },
		UpdateFunc: func(_, _ any) { enqueue() },
		DeleteFunc: func(_ any) { enqueue() },
	}

	if _, err := nodeInformer.Informer().AddEventHandler(handlers); err != nil {
		return fmt.Errorf("register node event handler: %w", err)
	}
	if _, err := podInformer.Informer().AddEventHandler(handlers); err != nil {
		return fmt.Errorf("register pod event handler: %w", err)
	}
	if _, err := rsInformer.Informer().AddEventHandler(handlers); err != nil {
		return fmt.Errorf("register replicaset event handler: %w", err)
	}

	factory.Start(ctx.Done())
	defer factory.Shutdown()

	if !cache.WaitForCacheSync(
		ctx.Done(),
		nodeInformer.Informer().HasSynced,
		podInformer.Informer().HasSynced,
		rsInformer.Informer().HasSynced,
	) {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("failed to sync Kubernetes informer caches")
	}

	nodeLister := nodeInformer.Lister()
	podLister := podInformer.Lister()
	rsLister := rsInformer.Lister()

	c.setReady(true)
	defer c.setReady(false)

	c.tryReconcileFromListers(ctx, nodeLister, podLister, rsLister)

	resyncTicker := time.NewTicker(c.cfg.ResyncInterval)
	defer resyncTicker.Stop()

	var (
		debounceTimer  *time.Timer
		debounceCh     <-chan time.Time
		debounceActive bool
	)
	defer func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-triggerCh:
			if !debounceActive {
				if debounceTimer == nil {
					debounceTimer = time.NewTimer(c.cfg.DebounceInterval)
				} else {
					debounceTimer.Reset(c.cfg.DebounceInterval)
				}
				debounceCh = debounceTimer.C
				debounceActive = true
			}
		case <-debounceCh:
			debounceActive = false
			debounceCh = nil
			c.tryReconcileFromListers(ctx, nodeLister, podLister, rsLister)
		case <-resyncTicker.C:
			c.tryReconcileFromListers(ctx, nodeLister, podLister, rsLister)
		}
	}
}

func (c *Controller) tryReconcileFromListers(
	ctx context.Context,
	nodeLister corelisters.NodeLister,
	podLister corelisters.PodLister,
	rsLister appslisters.ReplicaSetLister,
) {
	if ctx.Err() != nil {
		return
	}

	nodes, err := nodeLister.List(labels.Everything())
	if err != nil {
		c.logger.Error("list cached nodes failed", "error", err)
		return
	}
	pods, err := podLister.List(labels.Everything())
	if err != nil {
		c.logger.Error("list cached pods failed", "error", err)
		return
	}
	replicaSets, err := rsLister.List(labels.Everything())
	if err != nil {
		c.logger.Error("list cached replicasets failed", "error", err)
		return
	}

	res, err := c.reconcileSnapshot(ctx, nodes, pods, replicaSets)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		c.logger.Error("service tree reconciliation failed", "error", err)
		return
	}

	if res.Created > 0 || res.Updated > 0 || res.Reparented > 0 || res.Unassigned > 0 || res.Deleted > 0 || res.SkippedOrphans > 0 {
		c.logger.Info(
			"reconciled service tree",
			"group_id", res.GroupID,
			"systems", len(res.SystemIDs),
			"services", len(res.ServiceIDs),
			"created", res.Created,
			"updated", res.Updated,
			"reparented", res.Reparented,
			"unassigned", res.Unassigned,
			"deleted", res.Deleted,
			"skipped_orphans", res.SkippedOrphans,
		)
	}
}

func (c *Controller) reconcileSnapshot(
	ctx context.Context,
	nodes []*corev1.Node,
	pods []*corev1.Pod,
	replicaSets []*appsv1.ReplicaSet,
) (repositorio.ReconcileResult, error) {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()

	desiredNodes, observedServices := BuildObservedState(nodes, pods, replicaSets, c.filter)
	desiredServices := c.tracker.PrepareDesiredServices(c.cfg.ClusterName, observedServices)

	res, err := c.reconciler.Reconcile(ctx, repositorio.DesiredClusterState{
		ClusterName: c.cfg.ClusterName,
		Environment: c.cfg.Environment,
		Nodes:       desiredNodes,
		Services:    desiredServices,
	})
	if err != nil {
		return repositorio.ReconcileResult{}, err
	}

	c.tracker.RecordResult(observedServices, res.ServiceIDs)
	return res, nil
}

func (c *Controller) setReady(ready bool) {
	if c.healthServer != nil {
		c.healthServer.SetReady(ready)
	}
}
