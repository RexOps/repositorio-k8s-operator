// Package controller implements the Kubernetes watch loop and Repositorio Service Tree reconciliation.
package controller

import (
	"context"
	"errors"
	"log/slog"

	"github.com/rexops/repositorio-k8s/internal/config"
)

// ErrNotImplemented is returned until the Kubernetes controller loop is implemented.
var ErrNotImplemented = errors.New("controller mode is not implemented yet")

// Controller watches Kubernetes cluster resources and synchronizes the Repositorio Service Tree.
type Controller struct {
	cfg    config.Config
	logger *slog.Logger
}

// New constructs a Controller with the given configuration and logger.
func New(cfg config.Config, logger *slog.Logger) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	return &Controller{
		cfg:    cfg,
		logger: logger,
	}
}

// Run starts the Kubernetes controller until ctx is cancelled.
func (c *Controller) Run(_ context.Context) error {
	c.logger.Info(
		"controller startup requested",
		"cluster", c.cfg.ClusterName,
		"environment", c.cfg.Environment,
		"repositorio_url", c.cfg.RepositorioURL,
	)
	return ErrNotImplemented
}
