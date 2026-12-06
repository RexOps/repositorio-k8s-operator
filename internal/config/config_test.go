package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadFromEnvDefaults(t *testing.T) {
	t.Setenv("REPOSITORIO_K8S_CLUSTER_NAME", "")
	t.Setenv("REPOSITORIO_K8S_ENVIRONMENT", "")
	t.Setenv("REPOSITORIO_API_URL", "")
	t.Setenv("REPOSITORIO_USER", "")
	t.Setenv("REPOSITORIO_PASSWORD", "")
	t.Setenv("REPOSITORIO_API_TOKEN", "")
	t.Setenv("REPOSITORIO_TOKEN_FILE", "")
	t.Setenv("REPOSITORIO_SESSION_TOKEN", "")
	t.Setenv("REPOSITORIO_K8S_KUBECONFIG", "")
	t.Setenv("KUBECONFIG", "")
	t.Setenv("REPOSITORIO_K8S_ORPHAN_POLICY", "")
	t.Setenv("REPOSITORIO_K8S_DEBOUNCE_INTERVAL", "")
	t.Setenv("REPOSITORIO_K8S_LEADER_ELECT", "")
	t.Setenv("REPOSITORIO_K8S_LEASE_NAMESPACE", "")
	t.Setenv("POD_NAMESPACE", "")
	t.Setenv("REPOSITORIO_K8S_LEASE_NAME", "")
	t.Setenv("REPOSITORIO_K8S_LEASE_IDENTITY", "")
	t.Setenv("POD_NAME", "")
	t.Setenv("REPOSITORIO_K8S_NODE_NAME", "")
	t.Setenv("REPOSITORIO_K8S_HOST_ROOT", "")
	t.Setenv("REPOSITORIO_K8S_IMAGE_SOURCE_SCHEME", "")
	t.Setenv("REPOSITORIO_K8S_IMAGE_CACHE_SIZE", "")
	t.Setenv("REPOSITORIO_K8S_INCLUDE_NAMESPACES", "")
	t.Setenv("REPOSITORIO_K8S_EXCLUDE_NAMESPACES", "")
	t.Setenv("REPOSITORIO_K8S_RESYNC_INTERVAL", "")
	t.Setenv("REPOSITORIO_K8S_NODE_SCAN_INTERVAL", "")
	t.Setenv("REPOSITORIO_K8S_MISSING_RETRY_INTERVAL", "")
	t.Setenv("REPOSITORIO_K8S_HEALTH_ADDR", "")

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
	if cfg.DebounceInterval != 2*time.Second {
		t.Errorf("DebounceInterval = %v, want 2s", cfg.DebounceInterval)
	}
	if cfg.OrphanPolicy != "keep" {
		t.Errorf("OrphanPolicy = %q, want keep", cfg.OrphanPolicy)
	}
	if cfg.LeaderElect {
		t.Errorf("LeaderElect = true, want false")
	}
	if cfg.LeaseNamespace != "default" {
		t.Errorf("LeaseNamespace = %q, want default", cfg.LeaseNamespace)
	}
	if cfg.LeaseName != "repositorio-k8s-controller" {
		t.Errorf("LeaseName = %q, want repositorio-k8s-controller", cfg.LeaseName)
	}
	if cfg.ImageSourceScheme != "containerd" {
		t.Errorf("ImageSourceScheme = %q, want containerd", cfg.ImageSourceScheme)
	}
	if cfg.ImageCacheSize != 256 {
		t.Errorf("ImageCacheSize = %d, want 256", cfg.ImageCacheSize)
	}
	if cfg.MissingRetryInterval != 10*time.Second {
		t.Errorf("MissingRetryInterval = %v, want 10s", cfg.MissingRetryInterval)
	}
	if cfg.HealthAddr != ":8081" {
		t.Errorf("HealthAddr = %q, want :8081", cfg.HealthAddr)
	}
}

func TestLoadFromEnvOverrides(t *testing.T) {
	t.Setenv("REPOSITORIO_K8S_CLUSTER_NAME", "prod-eu-1")
	t.Setenv("REPOSITORIO_K8S_ENVIRONMENT", "Staging")
	t.Setenv("REPOSITORIO_API_URL", "https://repositorio.example.net/")
	t.Setenv("REPOSITORIO_USER", "admin")
	t.Setenv("REPOSITORIO_PASSWORD", "secret")
	t.Setenv("REPOSITORIO_API_TOKEN", "hdr.pay.sig")
	t.Setenv("REPOSITORIO_TOKEN_FILE", "/var/run/secrets/repositorio/token")
	t.Setenv("REPOSITORIO_SESSION_TOKEN", strings.Repeat("a", 64))
	t.Setenv("REPOSITORIO_K8S_KUBECONFIG", "/etc/kube/config")
	t.Setenv("REPOSITORIO_K8S_ORPHAN_POLICY", "UNASSIGN")
	t.Setenv("REPOSITORIO_K8S_DEBOUNCE_INTERVAL", "500ms")
	t.Setenv("REPOSITORIO_K8S_LEADER_ELECT", "true")
	t.Setenv("REPOSITORIO_K8S_LEASE_NAMESPACE", "repositorio-system")
	t.Setenv("REPOSITORIO_K8S_LEASE_NAME", "custom-lease")
	t.Setenv("REPOSITORIO_K8S_LEASE_IDENTITY", "ctrl-0")
	t.Setenv("REPOSITORIO_K8S_NODE_NAME", "worker-01")
	t.Setenv("REPOSITORIO_K8S_HOST_ROOT", "/mnt/host")
	t.Setenv("REPOSITORIO_K8S_IMAGE_SOURCE_SCHEME", "docker")
	t.Setenv("REPOSITORIO_K8S_IMAGE_CACHE_SIZE", "512")
	t.Setenv("REPOSITORIO_K8S_INCLUDE_NAMESPACES", " app-a , app-b , ")
	t.Setenv("REPOSITORIO_K8S_EXCLUDE_NAMESPACES", "kube-system,kube-public")
	t.Setenv("REPOSITORIO_K8S_RESYNC_INTERVAL", "2m")
	t.Setenv("REPOSITORIO_K8S_NODE_SCAN_INTERVAL", "30m")
	t.Setenv("REPOSITORIO_K8S_MISSING_RETRY_INTERVAL", "15s")
	t.Setenv("REPOSITORIO_K8S_HEALTH_ADDR", "127.0.0.1:9090")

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
	if cfg.RepositorioAPIToken != "hdr.pay.sig" {
		t.Errorf("RepositorioAPIToken = %q, want hdr.pay.sig", cfg.RepositorioAPIToken)
	}
	if cfg.RepositorioTokenFile != "/var/run/secrets/repositorio/token" {
		t.Errorf("RepositorioTokenFile = %q, want /var/run/secrets/repositorio/token", cfg.RepositorioTokenFile)
	}
	if cfg.Kubeconfig != "/etc/kube/config" {
		t.Errorf("Kubeconfig = %q, want /etc/kube/config", cfg.Kubeconfig)
	}
	if cfg.OrphanPolicy != "unassign" {
		t.Errorf("OrphanPolicy = %q, want unassign", cfg.OrphanPolicy)
	}
	if cfg.DebounceInterval != 500*time.Millisecond {
		t.Errorf("DebounceInterval = %v, want 500ms", cfg.DebounceInterval)
	}
	if !cfg.LeaderElect || cfg.LeaseNamespace != "repositorio-system" || cfg.LeaseName != "custom-lease" || cfg.LeaseIdentity != "ctrl-0" {
		t.Errorf("unexpected leader election settings: %+v", cfg)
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
	if cfg.ImageSourceScheme != "docker" {
		t.Errorf("ImageSourceScheme = %q, want docker", cfg.ImageSourceScheme)
	}
	if cfg.ImageCacheSize != 512 {
		t.Errorf("ImageCacheSize = %d, want 512", cfg.ImageCacheSize)
	}
	if cfg.MissingRetryInterval != 15*time.Second {
		t.Errorf("MissingRetryInterval = %v, want 15s", cfg.MissingRetryInterval)
	}
	if cfg.HealthAddr != "127.0.0.1:9090" {
		t.Errorf("HealthAddr = %q, want 127.0.0.1:9090", cfg.HealthAddr)
	}
}

func TestLoadFromEnvInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		envKey string
		value  string
	}{
		{name: "invalid resync interval", envKey: "REPOSITORIO_K8S_RESYNC_INTERVAL", value: "not-a-duration"},
		{name: "invalid node scan interval", envKey: "REPOSITORIO_K8S_NODE_SCAN_INTERVAL", value: "not-a-duration"},
		{name: "invalid debounce interval", envKey: "REPOSITORIO_K8S_DEBOUNCE_INTERVAL", value: "not-a-duration"},
		{name: "invalid leader elect bool", envKey: "REPOSITORIO_K8S_LEADER_ELECT", value: "maybe"},
		{name: "invalid image cache size", envKey: "REPOSITORIO_K8S_IMAGE_CACHE_SIZE", value: "abc"},
		{name: "invalid missing retry interval", envKey: "REPOSITORIO_K8S_MISSING_RETRY_INTERVAL", value: "not-a-duration"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.envKey, tc.value)
			if _, err := LoadFromEnv(); err == nil {
				t.Fatalf("expected error for %s=%q", tc.envKey, tc.value)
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
		OrphanPolicy:        "keep",
		ImageSourceScheme:   "containerd",
		ImageCacheSize:      256,
		DebounceInterval:     2 * time.Second,
		ResyncInterval:       5 * time.Minute,
		NodeScanInterval:     time.Hour,
		MissingRetryInterval: 10 * time.Second,
	}

	validAgent := Config{
		ClusterName:          "k8s-prod",
		RepositorioURL:       "https://repositorio.example.net",
		RepositorioUser:      "admin",
		RepositorioPassword:  "secret",
		NodeName:             "node-01",
		HostRootPath:         "/host",
		OrphanPolicy:         "keep",
		ImageSourceScheme:    "containerd",
		ImageCacheSize:       256,
		DebounceInterval:     2 * time.Second,
		ResyncInterval:       5 * time.Minute,
		NodeScanInterval:     time.Hour,
		MissingRetryInterval: 10 * time.Second,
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
			name: "valid controller with session token",
			mode: ModeController,
			mutate: func(c *Config) {
				c.RepositorioUser = ""
				c.RepositorioPassword = ""
				c.RepositorioSessionToken = strings.Repeat("a", 64)
			},
			wantErr: false,
		},
		{
			name: "valid controller with api token",
			mode: ModeController,
			mutate: func(c *Config) {
				c.RepositorioUser = ""
				c.RepositorioPassword = ""
				c.RepositorioAPIToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig"
			},
			wantErr: false,
		},
		{
			name: "valid controller with token file",
			mode: ModeController,
			mutate: func(c *Config) {
				c.RepositorioUser = ""
				c.RepositorioPassword = ""
				c.RepositorioTokenFile = "/var/run/secrets/repositorio/token"
			},
			wantErr: false,
		},
		{
			name: "valid agent with token file",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.RepositorioUser = ""
				c.RepositorioPassword = ""
				c.RepositorioTokenFile = "/var/run/secrets/repositorio/token"
			},
			wantErr: false,
		},
		{
			name: "valid agent with api token",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.RepositorioUser = ""
				c.RepositorioPassword = ""
				c.RepositorioAPIToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig"
			},
			wantErr: false,
		},
		{
			name: "valid controller with delete orphan policy",
			mode: ModeController,
			mutate: func(c *Config) {
				c.OrphanPolicy = "delete"
			},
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
			name: "controller missing credentials and token",
			mode: ModeController,
			mutate: func(c *Config) {
				c.RepositorioPassword = ""
			},
			wantErr: true,
		},
		{
			name: "invalid orphan policy",
			mode: ModeController,
			mutate: func(c *Config) {
				c.OrphanPolicy = "invalid"
			},
			wantErr: true,
		},
		{
			name: "non-positive debounce interval",
			mode: ModeController,
			mutate: func(c *Config) {
				c.DebounceInterval = 0
			},
			wantErr: true,
		},
		{
			name: "leader election missing lease name",
			mode: ModeController,
			mutate: func(c *Config) {
				c.LeaderElect = true
				c.LeaseNamespace = "default"
				c.LeaseName = ""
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
			name: "agent missing cluster name",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.ClusterName = ""
			},
			wantErr: true,
		},
		{
			name: "agent missing credentials and token",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.RepositorioPassword = ""
			},
			wantErr: true,
		},
		{
			name: "non-positive image cache size",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.ImageCacheSize = 0
			},
			wantErr: true,
		},
		{
			name: "non-positive missing retry interval",
			mode: ModeAgent,
			mutate: func(c *Config) {
				c.MissingRetryInterval = 0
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
