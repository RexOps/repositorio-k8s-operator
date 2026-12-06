package config

import (
	"slices"
	"testing"
	"time"
)

func TestLoadFromEnvDefaults(t *testing.T) {
	t.Setenv("REPOSITORIO_K8S_CLUSTER_NAME", "")
	t.Setenv("REPOSITORIO_K8S_ENVIRONMENT", "")
	t.Setenv("REPOSITORIO_API_URL", "")
	t.Setenv("REPOSITORIO_USER", "")
	t.Setenv("REPOSITORIO_PASSWORD", "")
	t.Setenv("REPOSITORIO_K8S_NODE_NAME", "")
	t.Setenv("REPOSITORIO_K8S_HOST_ROOT", "")
	t.Setenv("REPOSITORIO_K8S_INCLUDE_NAMESPACES", "")
	t.Setenv("REPOSITORIO_K8S_EXCLUDE_NAMESPACES", "")
	t.Setenv("REPOSITORIO_K8S_RESYNC_INTERVAL", "")
	t.Setenv("REPOSITORIO_K8S_NODE_SCAN_INTERVAL", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv() returned unexpected error: %v", err)
	}

	if cfg.Environment != "Produktion" {
		t.Errorf("Environment = %q, want %q", cfg.Environment, "Produktion")
	}
	if cfg.HostRootPath != "/host" {
		t.Errorf("HostRootPath = %q, want %q", cfg.HostRootPath, "/host")
	}
	if cfg.ResyncInterval != 5*time.Minute {
		t.Errorf("ResyncInterval = %v, want %v", cfg.ResyncInterval, 5*time.Minute)
	}
	if cfg.NodeScanInterval != time.Hour {
		t.Errorf("NodeScanInterval = %v, want %v", cfg.NodeScanInterval, time.Hour)
	}
}

func TestLoadFromEnvOverrides(t *testing.T) {
	t.Setenv("REPOSITORIO_K8S_CLUSTER_NAME", "prod-eu-1")
	t.Setenv("REPOSITORIO_K8S_ENVIRONMENT", "Staging")
	t.Setenv("REPOSITORIO_API_URL", "https://repositorio.example.net/")
	t.Setenv("REPOSITORIO_USER", "admin")
	t.Setenv("REPOSITORIO_PASSWORD", "secret")
	t.Setenv("REPOSITORIO_K8S_NODE_NAME", "worker-01")
	t.Setenv("REPOSITORIO_K8S_HOST_ROOT", "/mnt/host")
	t.Setenv("REPOSITORIO_K8S_INCLUDE_NAMESPACES", " app-a , app-b , ")
	t.Setenv("REPOSITORIO_K8S_EXCLUDE_NAMESPACES", "kube-system,kube-public")
	t.Setenv("REPOSITORIO_K8S_RESYNC_INTERVAL", "2m")
	t.Setenv("REPOSITORIO_K8S_NODE_SCAN_INTERVAL", "30m")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv() returned unexpected error: %v", err)
	}

	if cfg.ClusterName != "prod-eu-1" {
		t.Errorf("ClusterName = %q, want %q", cfg.ClusterName, "prod-eu-1")
	}
	if cfg.RepositorioURL != "https://repositorio.example.net" {
		t.Errorf("RepositorioURL = %q, want trailing slash trimmed", cfg.RepositorioURL)
	}
	if !slices.Equal(cfg.IncludeNamespaces, []string{"app-a", "app-b"}) {
		t.Errorf("IncludeNamespaces = %v, want [app-a app-b]", cfg.IncludeNamespaces)
	}
	if !slices.Equal(cfg.ExcludeNamespaces, []string{"kube-system", "kube-public"}) {
		t.Errorf("ExcludeNamespaces = %v, want [kube-system kube-public]", cfg.ExcludeNamespaces)
	}
	if cfg.ResyncInterval != 2*time.Minute {
		t.Errorf("ResyncInterval = %v, want 2m", cfg.ResyncInterval)
	}
	if cfg.NodeScanInterval != 30*time.Minute {
		t.Errorf("NodeScanInterval = %v, want 30m", cfg.NodeScanInterval)
	}
}

func TestLoadFromEnvInvalidDurations(t *testing.T) {
	tests := []struct {
		name   string
		envKey string
	}{
		{name: "invalid resync interval", envKey: "REPOSITORIO_K8S_RESYNC_INTERVAL"},
		{name: "invalid node scan interval", envKey: "REPOSITORIO_K8S_NODE_SCAN_INTERVAL"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.envKey, "not-a-duration")
			if _, err := LoadFromEnv(); err == nil {
				t.Fatalf("expected error for %s", tc.envKey)
			}
		})
	}
}

func TestConfigValidate(t *testing.T) {
	validController := Config{
		ClusterName:         "k8s-prod",
		Environment:         "Produktion",
		RepositorioURL:      "http://127.0.0.1:3002",
		RepositorioUser:     "admin",
		RepositorioPassword: "secret",
		ResyncInterval:      5 * time.Minute,
		NodeScanInterval:    time.Hour,
	}

	validAgent := Config{
		RepositorioURL:   "https://repositorio.example.net",
		NodeName:         "node-01",
		HostRootPath:     "/host",
		ResyncInterval:   5 * time.Minute,
		NodeScanInterval: time.Hour,
	}

	tests := []struct {
		name    string
		mode    Mode
		mutate  func(*Config)
		wantErr bool
	}{
		{
			name:    "valid controller",
			mode:    ModeController,
			wantErr: false,
		},
		{
			name:    "valid agent",
			mode:    ModeAgent,
			wantErr: false,
		},
		{
			name: "controller missing cluster name",
			mode: ModeController,
			mutate: func(c *Config) {
				c.ClusterName = ""
			},
			wantErr: true,
		},
		{
			name: "controller missing credentials",
			mode: ModeController,
			mutate: func(c *Config) {
				c.RepositorioPassword = ""
			},
			wantErr: true,
		},
		{
			name: "invalid url scheme",
			mode: ModeController,
			mutate: func(c *Config) {
				c.RepositorioURL = "ftp://repositorio.example.net"
			},
			wantErr: true,
		},
		{
			name: "non-positive interval",
			mode: ModeController,
			mutate: func(c *Config) {
				c.ResyncInterval = 0
			},
			wantErr: true,
		},
		{
			name: "agent missing node name",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.NodeName = ""
			},
			wantErr: true,
		},
		{
			name: "agent missing host root",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.HostRootPath = ""
			},
			wantErr: true,
		},
		{
			name:    "unknown mode",
			mode:    Mode("invalid"),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validController
			if tc.mode == ModeAgent {
				cfg = validAgent
			}
			if tc.mutate != nil {
				tc.mutate(&cfg)
			}
			err := cfg.Validate(tc.mode)
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate(%q) error = %v, wantErr = %v", tc.mode, err, tc.wantErr)
			}
		})
	}
}
