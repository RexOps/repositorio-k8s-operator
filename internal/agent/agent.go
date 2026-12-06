// Package agent implements the per-node DaemonSet collector for host and container SBOMs.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/rexops/repositorio-k8s/internal/config"
	"github.com/rexops/repositorio-k8s/internal/controller"
	"github.com/rexops/repositorio-k8s/internal/health"
	"github.com/rexops/repositorio-k8s/internal/repositorio"
	"github.com/rexops/repositorio-k8s/internal/sbom"
)

const (
	closeSessionTimeout         = 5 * time.Second
	defaultMissingRetryInterval = 10 * time.Second
	maxMissingRetryInterval     = 60 * time.Second
)

// Option customizes an Agent instance (primarily for testing).
type Option func(*Agent)

// WithKubernetesClient injects a pre-built Kubernetes clientset.
func WithKubernetesClient(client kubernetes.Interface) Option {
	return func(a *Agent) {
		a.kube = client
	}
}

// WithRepositorioClient injects a pre-built Repositorio client.
func WithRepositorioClient(client repositorio.Client) Option {
	return func(a *Agent) {
		a.repoClient = client
	}
}

// WithSBOMGenerator injects a custom SBOM generator implementation.
func WithSBOMGenerator(gen sbom.Generator) Option {
	return func(a *Agent) {
		a.sbomGen = gen
	}
}

// SyncStats summarizes the outcomes of a host or pod SBOM synchronization pass.
type SyncStats struct {
	Uploaded       int
	Rescanned      int
	Skipped        int
	MissingTargets int
	Failed         int
}

// Agent collects host OS and local container image SBOMs on a Kubernetes compute node.
type Agent struct {
	cfg          config.Config
	logger       *slog.Logger
	kube         kubernetes.Interface
	repoClient   repositorio.Client
	sbomGen      sbom.Generator
	filter       controller.NamespaceFilter
	healthServer *health.Server

	syncMu sync.Mutex
}

// New constructs an Agent with the given configuration, logger, and optional dependencies.
func New(cfg config.Config, logger *slog.Logger, opts ...Option) *Agent {
	if logger == nil {
		logger = slog.Default()
	}

	a := &Agent{
		cfg:    cfg,
		logger: logger,
		filter: controller.NewNamespaceFilter(cfg.IncludeNamespaces, cfg.ExcludeNamespaces),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Run watches pods scheduled on the agent's node and periodically uploads host and container SBOMs.
func (a *Agent) Run(ctx context.Context) error {
	cleanup, err := a.ensureDependencies(ctx)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	if a.cfg.HealthAddr != "" && !strings.EqualFold(a.cfg.HealthAddr, "disabled") {
		srv := health.New(a.cfg.HealthAddr, a.logger)
		stopHealth, err := srv.Start(ctx)
		if err != nil {
			return err
		}
		a.healthServer = srv
		defer func() {
			a.setReady(false)
			stopHealth()
			a.healthServer = nil
		}()
	}

	a.logger.Info(
		"starting node agent",
		"cluster", a.cfg.ClusterName,
		"node", a.cfg.NodeName,
		"host_root", a.cfg.HostRootPath,
		"repositorio_url", a.cfg.RepositorioURL,
	)

	nodeSelector := fields.OneTermEqualSelector("spec.nodeName", a.cfg.NodeName).String()
	factory := informers.NewSharedInformerFactoryWithOptions(
		a.kube,
		a.cfg.ResyncInterval,
		informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.FieldSelector = nodeSelector
		}),
	)

	podInformer := factory.Core().V1().Pods()
	triggerCh := make(chan struct{}, 1)
	enqueue := func() {
		select {
		case triggerCh <- struct{}{}:
		default:
		}
	}

	if _, err := podInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(_ any) { enqueue() },
		UpdateFunc: func(_, _ any) { enqueue() },
		DeleteFunc: func(_ any) { enqueue() },
	}); err != nil {
		return fmt.Errorf("register pod event handler: %w", err)
	}

	factory.Start(ctx.Done())
	defer factory.Shutdown()

	if !cache.WaitForCacheSync(ctx.Done(), podInformer.Informer().HasSynced) {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("failed to sync Kubernetes pod informer cache")
	}

	a.setReady(true)
	defer a.setReady(false)

	podLister := podInformer.Lister()

	baseRetry, maxRetry := a.retryBounds()
	hostRetry := newRetryBackoff(baseRetry, maxRetry)
	podRetry := newRetryBackoff(baseRetry, maxRetry)
	defer hostRetry.stop()
	defer podRetry.stop()

	if stats := a.trySyncHost(ctx); stats.MissingTargets > 0 {
		hostRetry.schedule()
	}
	if stats := a.trySyncPodsFromLister(ctx, podLister); stats.MissingTargets > 0 {
		podRetry.schedule()
	}

	podResyncTicker := time.NewTicker(a.cfg.ResyncInterval)
	defer podResyncTicker.Stop()

	hostScanTicker := time.NewTicker(a.cfg.NodeScanInterval)
	defer hostScanTicker.Stop()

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

	reconcilePods := func() {
		if stats := a.trySyncPodsFromLister(ctx, podLister); stats.MissingTargets > 0 {
			podRetry.schedule()
		} else {
			podRetry.reset()
		}
	}

	reconcileHost := func() {
		if stats := a.trySyncHost(ctx); stats.MissingTargets > 0 {
			hostRetry.schedule()
		} else {
			hostRetry.reset()
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-triggerCh:
			podRetry.reset()
			if !debounceActive {
				if debounceTimer == nil {
					debounceTimer = time.NewTimer(a.cfg.DebounceInterval)
				} else {
					debounceTimer.Reset(a.cfg.DebounceInterval)
				}
				debounceCh = debounceTimer.C
				debounceActive = true
			}
		case <-debounceCh:
			debounceActive = false
			debounceCh = nil
			reconcilePods()
		case <-podRetry.ch:
			podRetry.fired()
			reconcilePods()
		case <-podResyncTicker.C:
			reconcilePods()
		case <-hostRetry.ch:
			hostRetry.fired()
			reconcileHost()
		case <-hostScanTicker.C:
			reconcileHost()
		}
	}
}

// SyncHostOnce generates and uploads the host filesystem SBOM for the agent's compute node.
func (a *Agent) SyncHostOnce(ctx context.Context) (SyncStats, error) {
	cleanup, err := a.ensureDependencies(ctx)
	if err != nil {
		return SyncStats{}, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	a.syncMu.Lock()
	defer a.syncMu.Unlock()

	return a.syncHost(ctx)
}

// SyncPodsOnce lists pods on the agent's node and synchronizes container image SBOMs.
func (a *Agent) SyncPodsOnce(ctx context.Context) (SyncStats, error) {
	cleanup, err := a.ensureDependencies(ctx)
	if err != nil {
		return SyncStats{}, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	podList, err := a.kube.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("spec.nodeName", a.cfg.NodeName).String(),
	})
	if err != nil {
		return SyncStats{}, fmt.Errorf("list node pods: %w", err)
	}

	pods := make([]*corev1.Pod, len(podList.Items))
	for i := range podList.Items {
		pods[i] = &podList.Items[i]
	}

	a.syncMu.Lock()
	defer a.syncMu.Unlock()

	return a.syncPods(ctx, pods)
}

func (a *Agent) ensureDependencies(ctx context.Context) (func(), error) {
	if a.kube == nil {
		client, err := controller.NewKubernetesClient(a.cfg.Kubeconfig)
		if err != nil {
			return nil, err
		}
		a.kube = client
	}

	var cleanup func()
	if a.repoClient == nil {
		httpClient, err := repositorio.NewHTTPClient(repositorio.HTTPClientOptions{
			BaseURL:      a.cfg.RepositorioURL,
			Username:     a.cfg.RepositorioUser,
			Password:     a.cfg.RepositorioPassword,
			APIToken:     a.cfg.RepositorioAPIToken,
			TokenFile:    a.cfg.RepositorioTokenFile,
			SessionToken: a.cfg.RepositorioSessionToken,
		})
		if err != nil {
			return nil, fmt.Errorf("create repositorio client: %w", err)
		}
		a.repoClient = httpClient
		cleanup = func() {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeSessionTimeout)
			defer cancel()
			if closeErr := httpClient.Close(closeCtx); closeErr != nil {
				a.logger.Warn("failed to close repositorio session", "error", closeErr)
			}
		}
	}

	if a.sbomGen == nil {
		rawGen, err := sbom.NewSyftGenerator(sbom.SyftOptions{
			DefaultImageScheme: a.cfg.ImageSourceScheme,
		})
		if err != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, fmt.Errorf("create syft generator: %w", err)
		}
		cachedGen, err := sbom.NewCachedGenerator(rawGen, a.cfg.ImageCacheSize)
		if err != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, fmt.Errorf("create sbom cache: %w", err)
		}
		a.sbomGen = cachedGen
	}

	return cleanup, nil
}

func (a *Agent) retryBounds() (time.Duration, time.Duration) {
	base := a.cfg.MissingRetryInterval
	if base <= 0 {
		base = defaultMissingRetryInterval
	}
	maxDelay := maxMissingRetryInterval
	if a.cfg.ResyncInterval > 0 && a.cfg.ResyncInterval < maxDelay {
		maxDelay = a.cfg.ResyncInterval
	}
	if maxDelay < base {
		maxDelay = base
	}
	return base, maxDelay
}

func (a *Agent) setReady(ready bool) {
	if a.healthServer != nil {
		a.healthServer.SetReady(ready)
	}
}

func (a *Agent) trySyncHost(ctx context.Context) SyncStats {
	if ctx.Err() != nil {
		return SyncStats{}
	}
	a.syncMu.Lock()
	stats, err := a.syncHost(ctx)
	a.syncMu.Unlock()
	if err != nil {
		if ctx.Err() != nil {
			return SyncStats{}
		}
		a.logger.Error("host SBOM synchronization failed", "node", a.cfg.NodeName, "error", err)
		return stats
	}
	if stats.Uploaded > 0 || stats.Rescanned > 0 || stats.MissingTargets > 0 || stats.Failed > 0 {
		a.logger.Info(
			"synchronized host SBOM",
			"node", a.cfg.NodeName,
			"uploaded", stats.Uploaded,
			"rescanned", stats.Rescanned,
			"skipped", stats.Skipped,
			"missing_targets", stats.MissingTargets,
			"failed", stats.Failed,
		)
	}
	return stats
}

func (a *Agent) trySyncPodsFromLister(ctx context.Context, podLister corelisters.PodLister) SyncStats {
	if ctx.Err() != nil {
		return SyncStats{}
	}
	pods, err := podLister.List(labels.Everything())
	if err != nil {
		a.logger.Error("list cached node pods failed", "node", a.cfg.NodeName, "error", err)
		return SyncStats{}
	}

	a.syncMu.Lock()
	stats, err := a.syncPods(ctx, pods)
	a.syncMu.Unlock()
	if err != nil {
		if ctx.Err() != nil {
			return SyncStats{}
		}
		a.logger.Error("pod SBOM synchronization failed", "node", a.cfg.NodeName, "error", err)
		return stats
	}
	if stats.Uploaded > 0 || stats.Rescanned > 0 || stats.MissingTargets > 0 || stats.Failed > 0 {
		a.logger.Info(
			"synchronized container SBOMs",
			"node", a.cfg.NodeName,
			"uploaded", stats.Uploaded,
			"rescanned", stats.Rescanned,
			"skipped", stats.Skipped,
			"missing_targets", stats.MissingTargets,
			"failed", stats.Failed,
		)
	}
	return stats
}

func (a *Agent) syncHost(ctx context.Context) (SyncStats, error) {
	overview, err := a.repoClient.Overview(ctx)
	if err != nil {
		return SyncStats{}, fmt.Errorf("fetch repositorio overview: %w", err)
	}

	systemID, _ := FindNodeTargetIDs(overview, a.cfg.ClusterName, a.cfg.NodeName)
	if systemID == "" {
		a.logger.Info("system node not yet present in service tree", "cluster", a.cfg.ClusterName, "node", a.cfg.NodeName)
		return SyncStats{MissingTargets: 1}, nil
	}

	res, err := a.sbomGen.GenerateHostSBOM(ctx, a.cfg.HostRootPath)
	if err != nil {
		return SyncStats{Failed: 1}, fmt.Errorf("generate host SBOM: %w", err)
	}

	filename := repositorio.SanitizeFilename(a.cfg.NodeName + ".cdx.json")
	if filename == "" {
		filename = res.Filename
	}

	var stats SyncStats
	a.submitSBOM(ctx, overview.Latest, systemID, filename, res, &stats, "host", a.cfg.NodeName)
	return stats, nil
}

func (a *Agent) syncPods(ctx context.Context, pods []*corev1.Pod) (SyncStats, error) {
	containers := ExtractNodeContainers(pods, a.cfg.NodeName, a.filter)
	if len(containers) == 0 {
		return SyncStats{}, nil
	}

	overview, err := a.repoClient.Overview(ctx)
	if err != nil {
		return SyncStats{}, fmt.Errorf("fetch repositorio overview: %w", err)
	}

	systemID, serviceIDs := FindNodeTargetIDs(overview, a.cfg.ClusterName, a.cfg.NodeName)
	if systemID == "" {
		return SyncStats{MissingTargets: len(containers)}, nil
	}

	var stats SyncStats
	for _, c := range containers {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}

		targetKey := strings.ToLower(repositorio.SanitizeName(c.ServiceName))
		targetID := serviceIDs[targetKey]
		if targetID == "" {
			stats.MissingTargets++
			continue
		}

		res, err := a.generateContainerSBOM(ctx, c)
		if err != nil {
			a.logger.Warn("generate container SBOM failed", "service", c.ServiceName, "image", c.ImageRef, "error", err)
			stats.Failed++
			continue
		}

		filename := res.Filename
		if filename == "" {
			filename = repositorio.SanitizeFilename(strings.ReplaceAll(c.ServiceName, "/", "-") + ".cdx.json")
		}
		a.submitSBOM(ctx, overview.Latest, targetID, filename, res, &stats, "service", c.ServiceName)
	}

	return stats, nil
}

func (a *Agent) generateContainerSBOM(ctx context.Context, c LocalContainer) (sbom.Result, error) {
	res, err := a.sbomGen.GenerateImageSBOM(ctx, c.ImageRef)
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil || len(c.FallbackImageRefs) == 0 {
		return sbom.Result{}, err
	}

	firstErr := err
	for _, fallback := range c.FallbackImageRefs {
		if ctx.Err() != nil {
			return sbom.Result{}, ctx.Err()
		}
		a.logger.Warn(
			"primary container image scan failed, trying fallback reference",
			"service", c.ServiceName,
			"primary_image", c.ImageRef,
			"fallback_image", fallback,
			"error", err,
		)
		res, err = a.sbomGen.GenerateImageSBOM(ctx, fallback)
		if err == nil {
			return res, nil
		}
	}

	return sbom.Result{}, firstErr
}

func (a *Agent) submitSBOM(
	ctx context.Context,
	latest []repositorio.ImportSummary,
	targetID string,
	filename string,
	res sbom.Result,
	stats *SyncStats,
	targetKind string,
	targetLabel string,
) {
	action, existingID := repositorio.EvaluateSBOMAction(latest, targetID, res.SHA256)
	switch action {
	case repositorio.SBOMActionSkip:
		stats.Skipped++
	case repositorio.SBOMActionRescan:
		if _, err := a.repoClient.RescanImport(ctx, existingID); err != nil {
			a.logger.Warn("rescan SBOM failed", "kind", targetKind, "target", targetLabel, "import_id", existingID, "error", err)
			stats.Failed++
			return
		}
		stats.Rescanned++
	case repositorio.SBOMActionUpload:
		if _, err := a.repoClient.UploadSBOM(ctx, targetID, filename, res.Document); err != nil {
			a.logger.Warn("upload SBOM failed", "kind", targetKind, "target", targetLabel, "node_id", targetID, "error", err)
			stats.Failed++
			return
		}
		stats.Uploaded++
	}
}

type retryBackoff struct {
	base    time.Duration
	max     time.Duration
	current time.Duration
	timer   *time.Timer
	ch      <-chan time.Time
}

func newRetryBackoff(base, maxDelay time.Duration) *retryBackoff {
	return &retryBackoff{
		base:    base,
		max:     maxDelay,
		current: base,
	}
}

func (b *retryBackoff) schedule() {
	if b.ch != nil {
		return
	}
	delay := b.current
	if delay <= 0 {
		delay = b.base
	}
	next := delay * 2
	if next > b.max {
		next = b.max
	}
	b.current = next
	b.timer = time.NewTimer(delay)
	b.ch = b.timer.C
}

func (b *retryBackoff) fired() {
	b.timer = nil
	b.ch = nil
}

func (b *retryBackoff) reset() {
	b.stop()
	b.current = b.base
}

func (b *retryBackoff) stop() {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	b.ch = nil
}
