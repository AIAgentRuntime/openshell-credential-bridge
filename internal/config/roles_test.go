package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeDoc writes a config document with the given vault.auth block.
func writeDoc(t *testing.T, auth string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	text := "vault:\n" +
		"  address: https://vault.example.internal:8200\n" +
		"  timeout: \"5s\"\n" +
		"  auth:\n" + auth +
		"  allowedPrefixes: [{mount: secret, prefix: \"tenant-a/\"}]\n" +
		"storage:\n" +
		"  sqlite: {path: " + filepath.Join(dir, "db") + "}\n" +
		"  encryption: {kekFile: " + filepath.Join(dir, "kek") + "}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const baseAuth = "    method: kubernetes\n    mount: kubernetes\n    role: default-role\n    jwtPath: /var/run/secrets/token\n"

func TestWorkspaceRolesLoad(t *testing.T) {
	path := writeDoc(t, baseAuth+"    roles:\n      tenant-a: role-a\n      tenant-b: role-b\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got := cfg.Vault.Auth.Roles["tenant-a"]; got != "role-a" {
		t.Fatalf("tenant-a role = %q, want role-a", got)
	}
	if got := cfg.Vault.Auth.Roles["tenant-b"]; got != "role-b" {
		t.Fatalf("tenant-b role = %q, want role-b", got)
	}
	if cfg.Vault.Auth.Role != "default-role" {
		t.Fatalf("the default role must survive: %q", cfg.Vault.Auth.Role)
	}
}

func TestWorkspaceRolesRejected(t *testing.T) {
	for _, c := range []struct {
		name string
		auth string
	}{
		{"empty role", "    roles:\n      tenant-a: \"\"\n"},
		{"padded role", "    roles:\n      tenant-a: \" role-a \"\n"},
		{"empty workspace", "    roles:\n      \"\": role-a\n"},
		{"role is a mapping", "    roles:\n      tenant-a: {role: role-a}\n"},
		{"roles is a list", "    roles: [role-a]\n"},
		{"roles is a scalar", "    roles: role-a\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := writeDoc(t, baseAuth+c.auth)
			cfg, err := Load(path)
			if err == nil {
				err = cfg.Validate()
			}
			if err == nil {
				t.Fatal("accepted an invalid workspace role map")
			}
		})
	}
}

// A document without roles must keep working exactly as before.
func TestRolesAreOptional(t *testing.T) {
	cfg, err := Load(writeDoc(t, baseAuth))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(cfg.Vault.Auth.Roles) != 0 {
		t.Fatalf("expected no roles, got %v", cfg.Vault.Auth.Roles)
	}
	if !strings.Contains(cfg.Vault.Auth.Role, "default-role") {
		t.Fatal("default role lost")
	}
}
