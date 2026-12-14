package config

import (
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func validPrivateKeyJWTConfig() Config {
	cfg := defaults()
	cfg.Vault.Address = "https://vault.example.com"
	cfg.Vault.Auth.Role = "bridge"
	cfg.Vault.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "keys/"}, {Mount: "secret", Prefix: "tokens/"}}
	cfg.Gateway = GatewayClientConfig{
		Target: "https://127.0.0.1:8080", CAFile: "/run/secrets/gateway/ca.crt",
		ClientCertFile: "/run/secrets/bridge/tls.crt", ClientKeyFile: "/run/secrets/bridge/tls.key",
		ServerName: "gateway.local", Timeout: 5 * time.Second,
	}
	cfg.PrivateKeyJWT = PrivateKeyJWTConfig{
		GatewayCredentialDriver:  "credential-bridge",
		GatewayCredentialRuntime: true,
		Profiles: []PrivateKeyJWTProfile{{
			ProfileID:      "profile",
			RegistrationID: "service-auth",
			Source:         "vault",
			PrivateKeyRef:  "hcv:secret/data/keys/service#private_key",
			TokenEndpoint:  "https://issuer.example.com/token",
			ClientID:       "client",
			Audience:       "https://issuer.example.com/token",
			Scopes:         []string{"scope.read"},
			CredentialKey:  "ACCESS_TOKEN",
			AccessTokenRef: "hcv:secret/data/tokens/service#access_token",
		}},
	}
	cfg.PrivateKeyJWT.applyDefaults()
	return cfg
}

func TestPrivateKeyJWTFileSourceRequiresExactMapping(t *testing.T) {
	cfg := validPrivateKeyJWTConfig()
	cfg.Reader.Backend = "files"
	cfg.PrivateKeyJWT.Profiles[0].Source = "files"
	cfg.Reader.Files = FilesReader{
		MountRoots: []string{"/tmp/credential-bridge-root"},
		Mappings: []FileMapping{
			{Mount: "secret", Path: "keys/service", Key: "private_key", File: "/tmp/credential-bridge-root/private-key"},
			{Mount: "secret", Path: "tokens/service", Key: "access_token", File: "/tmp/credential-bridge-root/access-token"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Reader.Files.Mappings[0].Key = "other"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "not mapped") {
		t.Fatalf("error = %v, want unmapped file reference", err)
	}
	cfg = validPrivateKeyJWTConfig()
	cfg.Reader.Backend = "files"
	cfg.PrivateKeyJWT.Profiles[0].Source = "files"
	cfg.Reader.Files = FilesReader{
		MountRoots: []string{"/tmp/credential-bridge-root"},
		Mappings:   []FileMapping{{Mount: "secret", Path: "keys/service", Key: "private_key", File: "/tmp/credential-bridge-root/private-key"}},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "accessTokenRef is not mapped") {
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
			cfg.PrivateKeyJWT.Profiles[0].AccessTokenRef = "hcv:secret/data/tokens/service#private_key"
		}, "fields must differ"},
		{"outside-read-allowlist", func(cfg *Config) {
			cfg.PrivateKeyJWT.Profiles[0].AccessTokenRef = "hcv:secret/data/other#access_token"
		}, "not read-allowed"},
		{"duplicate-output-reference", func(cfg *Config) {
			profile := cfg.PrivateKeyJWT.Profiles[0]
			profile.ProfileID = "other-profile"
			profile.RegistrationID = "other-auth"
			cfg.PrivateKeyJWT.Profiles = append(cfg.PrivateKeyJWT.Profiles, profile)
		}, "shared across profiles"},
		{"missing-runtime-declaration", func(cfg *Config) {
			cfg.PrivateKeyJWT.GatewayCredentialRuntime = false
		}, "gatewayCredentialRuntime"},
		{"source-backend-mismatch", func(cfg *Config) {
			cfg.PrivateKeyJWT.Profiles[0].Source = "files"
		}, "must match reader.backend"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			broken := cfg
			broken.PrivateKeyJWT.Profiles = append([]PrivateKeyJWTProfile(nil), cfg.PrivateKeyJWT.Profiles...)
			tt.edit(&broken)
			err := broken.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
	cfg.Storage.AllowManaged = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("allowManaged=true must coexist with privateKeyJWT: %v", err)
	}
}
