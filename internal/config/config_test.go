package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func loadText(t *testing.T, text string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const minimal = "broker:\n  enabled: true\n  audience: vault\ntenant:\n  workspaces: [{workspace: tenant, sa: vault-sa, role: tenant-role}]\nvault:\n  address: https://vault.example.com\n"

func TestLoadDefaultsAndOverrides(t *testing.T) {
	t.Parallel()
	cfg, err := loadText(t, minimal)
	if err != nil {
		t.Fatal(err)
	}
	want := defaults()
	want.Vault.Address = "https://vault.example.com"
	want.Broker = Broker{Enabled: true, Audience: "vault"}
	want.Tenant.Workspaces = []Workspace{{Workspace: "tenant", SA: "vault-sa", Role: "tenant-role"}}
	want.Broker.Bindings = map[string]Binding{"tenant": {SA: "vault-sa", Role: "tenant-role"}}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("defaults mismatch: got %#v, want %#v", cfg, want)
	}
	cfg, err = loadText(t, minimal+"  namespace: engineering/team-a\n  timeout: 2s\n  tls:\n    caFile: /etc/vault/ca.pem\nserver:\n  socketPath: /run/driver.sock\nstorage:\n  allowManaged: true\n  sqlite: {path: /var/data/bridge.db}\n  encryption: {kekFile: /etc/private/key, kekId: qa}\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Vault.Namespace != "engineering/team-a" || cfg.Vault.Timeout != 2*time.Second || cfg.Vault.TLS.CAFile != "/etc/vault/ca.pem" || cfg.Server.SocketPath != "/run/driver.sock" ||
		!cfg.Storage.AllowManaged || cfg.Storage.SQLite.Path != "/var/data/bridge.db" ||
		cfg.Storage.Encryption != (Encryption{KEKFile: "/etc/private/key", KEKID: "qa"}) {
		t.Fatalf("overrides lost: %#v", cfg)
	}
}

func TestLogLevels(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"debug", "info", "warn", "error"} {
		t.Run(level, func(t *testing.T) {
			cfg, err := loadText(t, minimal+"server:\n  logLevel: "+level+"\n")
			if err != nil || cfg.Server.LogLevel != level {
				t.Fatalf("log level lost: %v", err)
			}
		})
	}
}

func TestStartupPolicyAndRetryOverrides(t *testing.T) {
	t.Parallel()
	cfg, err := loadText(t, minimal+"  failFast: true\n  retry:\n    initialInterval: 10ms\n    maxInterval: 1s\n    multiplier: 3\n    jitter: 0\nserver:\n  metricsAddress: \"\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Vault.FailFast || cfg.Vault.Retry != (Retry{InitialInterval: 10 * time.Millisecond, MaxInterval: time.Second, Multiplier: 3}) || cfg.Server.MetricsAddress != "" {
		t.Fatal("startup policy, numeric retry overrides, or metrics disable lost")
	}
}

func TestLoadRejectsInvalidDocuments(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, text string }{
		{"unknown root", minimal + "token: accidental-secret\n"},
		{"removed privatejwt workspaces", minimal + "privateKeyJWT:\n  workspaces: []\n"},
		{"unknown nested", minimal + "  tls:\n    skipVerify: true\n"},
		{"unknown auth", "vault:\n  address: https://vault.example.com\n  auth:\n    role: tenant\n    token: accidental-secret\n"},
		{"second document", minimal + "---\ncache:\n  ttl: 0s\n"},
		{"empty second document", minimal + "---\n"},
		{"bad timeout", minimal + "  timeout: soon\n"},
		{"numeric timeout", minimal + "  timeout: 1000\n"},
		{"bad cache duration", minimal + "cache:\n  ttl: tomorrow\n"},
		{"duration overflow", minimal + "cache:\n  ttl: 99999999999999999999h\n"},
		{"fractional entries", minimal + "cache:\n  maxEntries: 1.5\n"},
		{"string failFast", minimal + "  failFast: 'false'\n"},
		{"numeric failFast", minimal + "  failFast: 1\n"},
		{"zero retry", minimal + "  retry:\n    initialInterval: 0s\n"},
		{"negative retry", minimal + "  retry:\n    maxInterval: -1s\n"},
		{"retry order", minimal + "  retry:\n    initialInterval: 2m\n"},
		{"retry multiplier", minimal + "  retry:\n    multiplier: 0.5\n"},
		{"retry infinite", minimal + "  retry:\n    multiplier: .inf\n"},
		{"retry NaN", minimal + "  retry:\n    jitter: .nan\n"},
		{"retry jitter range", minimal + "  retry:\n    jitter: 1\n"},
		{"retry jitter negative", minimal + "  retry:\n    jitter: -0.1\n"},
		{"retry unknown", minimal + "  retry:\n    attempts: 5\n"},
		{"metrics hostname", minimal + "server:\n  metricsAddress: public.example.com:9090\n"},
		{"metrics bad port", minimal + "server:\n  metricsAddress: 127.0.0.1:0\n"},
		{"wrong scope shape", minimal + "  allowedPrefixes: {mount: secret, prefix: team/}\n"},
		{"unsafe scope", minimal + "  allowedPrefixes: [{mount: secret, prefix: team/../other/}]\n"},
		{"unbounded scope", minimal + "  allowedPrefixes: [{mount: secret, prefix: '/'}]\n"},
		{"partial wildcard scope", minimal + "  allowedPrefixes: [{mount: secret, prefix: 'team/*'}]\n"},
		{"embedded wildcard scope", minimal + "  allowedPrefixes: [{mount: secret, prefix: 'key*'}]\n"},
		{"missing scope prefix", minimal + "  allowedPrefixes: [{mount: secret}]\n"},
		{"null scope prefix", minimal + "  allowedPrefixes: [{mount: secret, prefix: null}]\n"},
		{"unquoted star scope", minimal + "  allowedPrefixes: [{mount: secret, prefix: *}]\n"},
		{"secret as YAML", minimal + "storage:\n  encryption: {kek: accidental-secret}\n"},
		{"numeric role", "vault:\n  address: https://vault.example.com\n  auth:\n    role: 123\n"},
		{"null timeout", minimal + "  timeout: null\n"},
		{"null cache", minimal + "cache: null\n"},
		{"alias", minimal + "cache: &cache {}\nserver: *cache\n"},
		{"merge", minimal + "cache:\n  <<: {ttl: 1s}\n"},
		{"duplicate field", minimal + "  address: https://other.example.com\n"},
		{"missing address", "vault:\n  auth:\n    role: tenant\n"},
		{"wrong root", "- one\n- two\n"},
		{"malformed yaml", "vault: [accidental-secret\n"},
		{"invalid log level", minimal + "server:\n  logLevel: accidental-secret\n"},
		{"numeric log level", minimal + "server:\n  logLevel: 1\n"},
		{"null log level", minimal + "server:\n  logLevel: null\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := loadText(t, tc.text)
			if err == nil {
				t.Fatal("accepted invalid configuration")
			}
			if strings.Contains(err.Error(), "accidental-secret") {
				t.Fatal("configuration error exposed YAML values")
			}
		})
	}
}

func TestValidateRejectsUnsafeParameters(t *testing.T) {
	t.Parallel()
	base := defaults()
	base.Vault.Address = "https://vault.example.com"
	base.Broker = Broker{Enabled: true, Audience: "vault"}
	base.Tenant.Workspaces = []Workspace{{Workspace: "tenant", SA: "vault-sa", Role: "reader"}}
	base.Vault.Auth.Role = "tenant"
	cases := []struct {
		name   string
		change func(*Config)
	}{
		{"remote http", func(c *Config) { c.Vault.Address = "http://vault.example.com" }},
		{"url credentials", func(c *Config) { c.Vault.Address = "https://user:accidental-secret@vault.example.com" }},
		{"url query", func(c *Config) { c.Vault.Address = "https://vault.example.com?token=accidental-secret" }},
		{"empty url query", func(c *Config) { c.Vault.Address = "https://vault.example.com?" }},
		{"url fragment", func(c *Config) { c.Vault.Address = "https://vault.example.com#accidental-secret" }},
		{"empty url fragment", func(c *Config) { c.Vault.Address = "https://vault.example.com#" }},
		{"url path", func(c *Config) { c.Vault.Address = "https://vault.example.com/v1" }},
		{"scheme", func(c *Config) { c.Vault.Address = "ftp://vault.example.com" }},
		{"empty host", func(c *Config) { c.Vault.Address = "https:///" }},
		{"invalid IPv6", func(c *Config) { c.Vault.Address = "https://[not-an-ip]" }},
		{"invalid hostname", func(c *Config) { c.Vault.Address = "https://vault..example.com" }},
		{"invalid hostname label", func(c *Config) { c.Vault.Address = "https://-vault.example.com" }},
		{"bad port", func(c *Config) { c.Vault.Address = "https://vault.example.com:65536" }},
		{"empty port", func(c *Config) { c.Vault.Address = "https://vault.example.com:" }},
		{"zero port", func(c *Config) { c.Vault.Address = "https://vault.example.com:0" }},
		{"namespace traversal", func(c *Config) { c.Vault.Namespace = "tenant/../admin" }},
		{"namespace header injection", func(c *Config) { c.Vault.Namespace = "tenant\r\nX-Token: bad" }},
		{"namespace query", func(c *Config) { c.Vault.Namespace = "tenant?admin" }},
		{"namespace slash", func(c *Config) { c.Vault.Namespace = "/tenant" }},
		{"auth traversal", func(c *Config) { c.Vault.Auth.Mount = "kubernetes/../token" }},
		{"auth encoded slash", func(c *Config) { c.Vault.Auth.Mount = "kubernetes%2Ftoken" }},
		{"auth method", func(c *Config) { c.Vault.Auth.Method = "token" }},
		{"unsupported storage", func(c *Config) { c.Storage.Backend = "mysql" }},
		{"relative database path", func(c *Config) { c.Storage.SQLite.Path = "bridge.db" }},
		{"unsafe key ID", func(c *Config) { c.Storage.Encryption.KEKID = "one/two" }},
		{"zero timeout", func(c *Config) { c.Vault.Timeout = 0 }},
		{"negative timeout", func(c *Config) { c.Vault.Timeout = -time.Second }},
		{"ca relative", func(c *Config) { c.Vault.TLS.CAFile = "ca.pem" }},
		{"socket relative", func(c *Config) { c.Server.SocketPath = "driver.sock" }},
		{"socket traversal", func(c *Config) { c.Server.SocketPath = "/run/../driver.sock" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base
			tc.change(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("accepted unsafe configuration")
			}
			if strings.Contains(err.Error(), "accidental-secret") {
				t.Fatal("error exposed configured value")
			}
		})
	}
}

func TestPostgresStorageConfiguration(t *testing.T) {
	t.Parallel()
	cfg, err := loadText(t, minimal+"storage:\n  backend: postgres\n  postgres:\n    dsnFile: /etc/credentials/postgres-dsn\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Backend != "postgres" || cfg.Storage.Postgres.DSNFile != "/etc/credentials/postgres-dsn" {
		t.Fatalf("unexpected postgres config: %+v", cfg.Storage)
	}
	cfg.Storage.Postgres.DSNFile = "relative"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative postgres DSN file succeeded")
	}
}

func TestLoopbackHTTP(t *testing.T) {
	t.Parallel()
	for _, address := range []string{"http://127.0.0.1:8200", "http://[::1]:8200", "http://localhost:8200"} {
		t.Run(address, func(t *testing.T) {
			cfg := defaults()
			cfg.Vault.Address = address
			cfg.Vault.Auth.Role = "tenant"
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
