package config

import (
	"strings"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func validPrivateKeyJWTConfig() Config {
	cfg := defaults()
	cfg.Vault.Address = "https://vault.example.com"
	cfg.Vault.Auth.Role = "bridge"
	cfg.Vault.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "keys/"}}
	cfg.Vault.WriteAllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "tokens/"}}
	cfg.PrivateKeyJWT = PrivateKeyJWTConfig{
		GatewayCredentialDriver:  "credential-bridge",
		GatewayCredentialRuntime: true,
		Registrations: []PrivateKeyJWTRegistration{{
			RegistrationID: "service-auth",
			Source:         "vault",
			PrivateKeyRef:  "hcv:secret/data/keys/service#private_key",
			AccessTokenRef: "hcv:secret/data/tokens/service#access_token",
		}},
		Workspaces: []PrivateKeyJWTWorkspace{{
			Name: "team-a",
			Gateway: PrivateKeyJWTGateway{
				Target: "https://gateway.example.com:443", BearerTokenFile: "/run/secrets/gateway-token",
			},
		}},
	}
	cfg.PrivateKeyJWT.applyDefaults()
	return cfg
}

func TestPrivateKeyJWTFileSourceRequiresExactMapping(t *testing.T) {
	cfg := validPrivateKeyJWTConfig()
	cfg.Reader.Backend = "files"
	cfg.PrivateKeyJWT.Registrations[0].Source = "files"
	cfg.Reader.Files = FilesReader{
		MountRoots: []string{"/tmp/credential-bridge-root"},
		Mappings:   []FileMapping{{Mount: "secret", Path: "keys/service", Key: "private_key", File: "/tmp/credential-bridge-root/private-key"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Reader.Files.Mappings[0].Key = "other"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "not mapped") {
		t.Fatalf("error = %v, want unmapped file reference", err)
	}
}

func TestPrivateKeyJWTOutputReferenceSafety(t *testing.T) {
	cfg := validPrivateKeyJWTConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"same-field", func(cfg *Config) {
			cfg.PrivateKeyJWT.Registrations[0].AccessTokenRef = "hcv:secret/data/tokens/service#private_key"
		}, "fields must differ"},
		{"outside-write-allowlist", func(cfg *Config) {
			cfg.PrivateKeyJWT.Registrations[0].AccessTokenRef = "hcv:secret/data/other#access_token"
		}, "not write-allowed"},
		{"managed-storage", func(cfg *Config) {
			cfg.Storage.AllowManaged = true
		}, "allowManaged"},
		{"missing-runtime-declaration", func(cfg *Config) {
			cfg.PrivateKeyJWT.GatewayCredentialRuntime = false
		}, "gatewayCredentialRuntime"},
		{"source-backend-mismatch", func(cfg *Config) {
			cfg.PrivateKeyJWT.Registrations[0].Source = "files"
		}, "must match reader.backend"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			broken := cfg
			tt.edit(&broken)
			err := broken.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}
