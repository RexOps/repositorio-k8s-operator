// Package config loads and validates runtime configuration for controller and agent modes.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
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
	defaultDebounceInterval = 2 * time.Second
	defaultOrphanPolicy     = "keep"
	defaultLeaseNamespace   = "default"
	defaultLeaseName        = "repositorio-k8s-controller"
	defaultImageScheme         = "containerd"
	defaultImageCacheSize      = 256
	defaultMissingRetryInterval = 10 * time.Second
	defaultHealthAddr          = ":8081"
)

// Config holds settings shared by the controller and node agent.
type Config struct {
	ClusterName             string
	Environment             string
	RepositorioURL          string
	RepositorioUser         string
	RepositorioPassword     string
	RepositorioAPIToken     string
	RepositorioTokenFile    string
	RepositorioSessionToken string
	Kubeconfig              string
	OrphanPolicy            string
	DebounceInterval        time.Duration
	LeaderElect             bool
	LeaseNamespace          string
	LeaseName               string
	LeaseIdentity           string
	NodeName                string
	HostRootPath            string
	ImageSourceScheme       string
	ImageCacheSize          int
	IncludeNamespaces       []string
	ExcludeNamespaces       []string
	ResyncInterval          time.Duration
	NodeScanInterval        time.Duration
	MissingRetryInterval    time.Duration
	HealthAddr              string
}

// LoadFromEnv reads configuration from REPOSITORIO_K8S_* and REPOSITORIO_* environment variables.
func LoadFromEnv() (Config, error) {
	hostname, _ := os.Hostname()
	cfg := Config{
		ClusterName:             strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_CLUSTER_NAME")),
		Environment:             defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_ENVIRONMENT"), defaultEnvironment),
		RepositorioURL:          strings.TrimRight(strings.TrimSpace(os.Getenv("REPOSITORIO_API_URL")), "/"),
		RepositorioUser:         strings.TrimSpace(os.Getenv("REPOSITORIO_USER")),
		RepositorioPassword:     os.Getenv("REPOSITORIO_PASSWORD"),
		RepositorioAPIToken:     strings.TrimSpace(os.Getenv("REPOSITORIO_API_TOKEN")),
		RepositorioTokenFile:    strings.TrimSpace(os.Getenv("REPOSITORIO_TOKEN_FILE")),
		RepositorioSessionToken: strings.TrimSpace(os.Getenv("REPOSITORIO_SESSION_TOKEN")),
		Kubeconfig:              firstNonEmpty(os.Getenv("REPOSITORIO_K8S_KUBECONFIG"), os.Getenv("KUBECONFIG")),
		OrphanPolicy:            strings.ToLower(defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_ORPHAN_POLICY"), defaultOrphanPolicy)),
		DebounceInterval:        defaultDebounceInterval,
		LeaseNamespace:          firstNonEmpty(os.Getenv("REPOSITORIO_K8S_LEASE_NAMESPACE"), os.Getenv("POD_NAMESPACE"), defaultLeaseNamespace),
		LeaseName:               defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_LEASE_NAME"), defaultLeaseName),
		LeaseIdentity:           firstNonEmpty(os.Getenv("REPOSITORIO_K8S_LEASE_IDENTITY"), os.Getenv("POD_NAME"), hostname),
		NodeName:                strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_NODE_NAME")),
		HostRootPath:            defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_HOST_ROOT"), defaultHostRootPath),
		ImageSourceScheme:       defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_IMAGE_SOURCE_SCHEME"), defaultImageScheme),
		ImageCacheSize:          defaultImageCacheSize,
		IncludeNamespaces:       parseCSV(os.Getenv("REPOSITORIO_K8S_INCLUDE_NAMESPACES")),
		ExcludeNamespaces:       parseCSV(os.Getenv("REPOSITORIO_K8S_EXCLUDE_NAMESPACES")),
		ResyncInterval:          defaultResyncInterval,
		NodeScanInterval:        defaultNodeScanInterval,
		MissingRetryInterval:    defaultMissingRetryInterval,
		HealthAddr:              defaultIfEmpty(os.Getenv("REPOSITORIO_K8S_HEALTH_ADDR"), defaultHealthAddr),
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

	if raw := strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_DEBOUNCE_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse REPOSITORIO_K8S_DEBOUNCE_INTERVAL: %w", err)
		}
		cfg.DebounceInterval = d
	}

	if raw := strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_LEADER_ELECT")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse REPOSITORIO_K8S_LEADER_ELECT: %w", err)
		}
		cfg.LeaderElect = v
	}

	if raw := strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_IMAGE_CACHE_SIZE")); raw != "" {
		size, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse REPOSITORIO_K8S_IMAGE_CACHE_SIZE: %w", err)
		}
		cfg.ImageCacheSize = size
	}

	if raw := strings.TrimSpace(os.Getenv("REPOSITORIO_K8S_MISSING_RETRY_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse REPOSITORIO_K8S_MISSING_RETRY_INTERVAL: %w", err)
		}
		cfg.MissingRetryInterval = d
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
	if c.DebounceInterval <= 0 {
		errs = append(errs, errors.New("REPOSITORIO_K8S_DEBOUNCE_INTERVAL must be positive"))
	}
	if c.MissingRetryInterval <= 0 {
		errs = append(errs, errors.New("REPOSITORIO_K8S_MISSING_RETRY_INTERVAL must be positive"))
	}
	if c.OrphanPolicy != "keep" && c.OrphanPolicy != "unassign" && c.OrphanPolicy != "delete" {
		errs = append(errs, fmt.Errorf("REPOSITORIO_K8S_ORPHAN_POLICY must be \"keep\", \"unassign\", or \"delete\", got %q", c.OrphanPolicy))
	}
	if c.ImageCacheSize <= 0 {
		errs = append(errs, errors.New("REPOSITORIO_K8S_IMAGE_CACHE_SIZE must be positive"))
	}

	hasCreds := c.RepositorioUser != "" && c.RepositorioPassword != ""
	hasToken := c.RepositorioAPIToken != "" || c.RepositorioTokenFile != "" || c.RepositorioSessionToken != ""

	switch mode {
	case ModeController:
		if c.ClusterName == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_CLUSTER_NAME is required"))
		}
		if c.Environment == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_ENVIRONMENT is required"))
		}
		if !hasCreds && !hasToken {
			errs = append(errs, errors.New("REPOSITORIO_API_TOKEN, REPOSITORIO_TOKEN_FILE, REPOSITORIO_SESSION_TOKEN, or REPOSITORIO_USER and REPOSITORIO_PASSWORD are required"))
		}
		if c.LeaderElect {
			if c.LeaseNamespace == "" {
				errs = append(errs, errors.New("REPOSITORIO_K8S_LEASE_NAMESPACE is required when leader election is enabled"))
			}
			if c.LeaseName == "" {
				errs = append(errs, errors.New("REPOSITORIO_K8S_LEASE_NAME is required when leader election is enabled"))
			}
		}
	case ModeAgent:
		if c.ClusterName == "" {
			errs = append(errs, errors.New("REPOSITORIO_K8S_CLUSTER_NAME is required"))
		}
		if !hasCreds && !hasToken {
			errs = append(errs, errors.New("REPOSITORIO_API_TOKEN, REPOSITORIO_TOKEN_FILE, REPOSITORIO_SESSION_TOKEN, or REPOSITORIO_USER and REPOSITORIO_PASSWORD are required"))
		}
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
	return firstNonEmpty(value, fallback)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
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
