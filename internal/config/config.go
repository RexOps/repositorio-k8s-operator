// Package config loads and validates runtime configuration for controller and agent modes.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Mode identifies the runtime mode of the binary.
type Mode string

const (
	// ModeController runs the central Kubernetes watch and reconciliation loop.
	ModeController Mode = "controller"
	// ModeAgent runs the per-node DaemonSet SBOM collector.
	ModeAgent Mode = "agent"

	defaultEnvironment      = "Produktion"
	defaultHostRootPath     = "/host"
	defaultResyncInterval   = 5 * time.Minute
	defaultNodeScanInterval = time.Hour
)

// Config holds settings shared by the controller and node agent.
type Config struct {
	ClusterName         string
	Environment         string
	RepositorioURL      string
	RepositorioUser     string
	RepositorioPassword string
	NodeName            string
	HostRootPath        string
	IncludeNamespaces   []string
	ExcludeNamespaces   []string
	ResyncInterval      time.Duration
	NodeScanInterval    time.Duration
}

// LoadFromEnv reads configuration from REPOSITORIO_K8S_* and REPOSITORIO_* environment variables.
func LoadFromEnv() (Config, error) {
	cfg := Config{
		ClusterName:         strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_CLUSTER_NAME")),
		Environment:         defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_ENVIRONMENT"), defaultEnvironment),
		RepositorioURL:      strings.TrimRight(strings.TrimSpace(os.Getenv("REPOSITORIO_API_URL")), "/"),
		RepositorioUser:     strings.TrimSpace(os.Getenv("REPOSITORIO_USER")),
		RepositorioPassword: os.Getenv("REPOSITORIO_PASSWORD"),
		NodeName:            strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_NODE_NAME")),
		HostRootPath:        defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_HOST_ROOT"), defaultHostRootPath),
		IncludeNamespaces:   parseCSV(os.Getenv("REPOSITORIO_K8S_INCLUDE_NAMESPACES")),
		ExcludeNamespaces:   parseCSV(os.Getenv("REPOSITORIO_K8S_EXCLUDE_NAMESPACES")),
		ResyncInterval:      defaultResyncInterval,
		NodeScanInterval:    defaultNodeScanInterval,
	}

	if raw := strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_RESYNC_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse REPOSITORIO_K8S_RESYNC_INTERVAL: %w", err)
		}
		cfg.ResyncInterval = d
	}

	if raw := strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_NODE_SCAN_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse REPOSITORIO_K8S_NODE_SCAN_INTERVAL: %w", err)
		}
		cfg.NodeScanInterval = d
	}

	return cfg, nil
}

// Validate checks that required fields are present and well-formed for the given mode.
func (c Config) Validate(mode Mode) error {
	var errs []error

	if err := validateHTTPURL(c.RepositorioURL); err != nil {
		errs = append(errs, fmt.Errorf("REPOSITORIO_API_URL: %w", err))
	}
	if c.ResyncInterval <= 0 {
		errs = append(errs, errors.New("REPOSITORIO_K8S_RESYNC_INTERVAL must be positive"))
	}
	if c.NodeScanInterval <= 0 {
		errs = append(errs, errors.New("REPOSITORIO_K8S_NODE_SCAN_INTERVAL must be positive"))
	}

	switch mode {
	case ModeController:
		if c.ClusterName == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_CLUSTER_NAME is required"))
		}
		if c.Environment == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_ENVIRONMENT is required"))
		}
		if c.RepositorioUser == "" {
			errs = append(errs, errors.New("REPOSITORIO_USER is required"))
		}
		if c.RepositorioPassword == "" {
			errs = append(errs, errors.New("REPOSITORIO_PASSWORD is required"))
		}
	case ModeAgent:
		if c.NodeName == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_NODE_NAME is required"))
		}
		if c.HostRootPath == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_HOST_ROOT is required"))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown mode %q", mode))
	}

	return errors.Join(errs...)
}

func validateHTTPURL(raw string) error {
	if raw == "" {
		return errors.New("must not be empty")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return errors.New("host must not be empty")
	}
	return nil
}

func defaultIfEmpty(value, fallback string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}
