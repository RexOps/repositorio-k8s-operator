// Package agent implements the per-node DaemonSet collector for host and container SBOMs.
package agent

import (
	"context"
	"errors"
	"log/slog"

	"github.com/rexops/repositorio-k8s/internal/config"
)

// ErrNotImplemented is returned until the DaemonSet node agent is implemented.
var ErrNotImplemented = errors.New("agent mode is not implemented yet")

// Agent collects host OS and local container image SBOMs on a Kubernetes compute node.
type Agent struct {
	cfg    config.Config
	logger *slog.Logger
}

// New constructs an Agent with the given configuration and logger.
func New(cfg config.Config, logger *slog.Logger) *Agent {
	if logger == nil {
		logger = slog.Default()
	}
	return &Agent{
		cfg:    cfg,
		logger: logger,
	}
}

// Run starts the node agent loop until ctx is cancelled.
func (a *Agent) Run(_ context.Context) error {
	a.logger.Info(
		"agent startup requested",
		"node", a.cfg.NodeName,
		"host_root", a.cfg.HostRootPath,
		"repositorio_url", a.cfg.RepositorioURL,
	)
	return ErrNotImplemented
}
