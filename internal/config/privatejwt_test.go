package config

import (
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func enabledPrivateKeyJWTConfig() Config {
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
		Enabled:                  true,
		GatewayCredentialDriver:  "credential-bridge",
		GatewayCredentialRuntime: true,
	}
	cfg.PrivateKeyJWT.applyDefaults()
	return cfg
}

func TestPrivateKeyJWTEnabledWithoutStaticProfiles(t *testing.T) {
	cfg := enabledPrivateKeyJWTConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Storage.AllowManaged = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("allowManaged=true must coexist with privateKeyJWT: %v", err)
	}
}

func TestPrivateKeyJWTRejectsLegacyProfilesField(t *testing.T) {
	text := `vault:
  address: https://vault.example.com
  auth:
    role: bridge
  allowedPrefixes: [{mount: secret, prefix: keys/}]
server:
  socketPath: /run/openshell/credential-bridge.sock
storage:
  encryption:
    kekFile: /etc/credentials/kek
privateKeyJWT:
  enabled: true
  gatewayCredentialDriver: credential-bridge
  gatewayCredentialRuntime: true
  profiles: []
`
	_, err := loadText(t, text)
	if err == nil {
		t.Fatal("expected rejection of privateKeyJWT.profiles")
	}
}

func TestPrivateKeyJWTEnabledRequiresRuntimeDeclaration(t *testing.T) {
	cfg := enabledPrivateKeyJWTConfig()
	cfg.PrivateKeyJWT.GatewayCredentialRuntime = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "gatewayCredentialRuntime") {
		t.Fatalf("error = %v, want runtime declaration", err)
	}
}

func TestVaultInjectRequiresValidGatewayClient(t *testing.T) {
	cfg := defaults()
	cfg.Vault.Address = "https://vault.example.com"
	cfg.Vault.Auth.Role = "bridge"
	cfg.Vault.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "app/"}}
	cfg.VaultInject.Enabled = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("error = %v, want gateway validation", err)
	}
	cfg.Gateway = GatewayClientConfig{
		Target: "https://127.0.0.1:8080", CAFile: "/run/secrets/gateway/ca.crt",
		ClientCertFile: "/run/secrets/bridge/tls.crt", ClientKeyFile: "/run/secrets/bridge/tls.key",
		ServerName: "gateway.local", Timeout: 5 * time.Second,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestVaultInjectRejectsFilesReader(t *testing.T) {
	cfg := defaults()
	cfg.Reader = Reader{Backend: "files", Files: FilesReader{
		MountRoots: []string{"/run/credentials"},
		Mappings:   []FileMapping{{Mount: "secret", Path: "app/db", Key: "password", File: "/run/credentials/db"}},
	}}
	cfg.Vault.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "app/"}}
	cfg.VaultInject.Enabled = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "vaultInject.enabled requires reader.backend vault") {
		t.Fatalf("error = %v, want reader backend requirement", err)
	}
}
