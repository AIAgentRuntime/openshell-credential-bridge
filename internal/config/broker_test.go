package config

import (
	"fmt"
	"go.yaml.in/yaml/v3"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBrokerBoundary(t *testing.T) {
	c := defaults()
	c.Vault.Address = "https://vault.example.com"
	c.Broker = Broker{Enabled: true, Audience: "vault"}
	c.Tenant.Workspaces = []Workspace{{Workspace: "team-a", SA: "vault-sa", Role: "reader"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Config){
		"workspaces":        func(c *Config) { c.Tenant.Workspaces = nil },
		"audience":          func(c *Config) { c.Broker.Audience = "" },
		"workspace":         func(c *Config) { c.Tenant.Workspaces[0].Workspace = "../bad" },
		"role":              func(c *Config) { c.Tenant.Workspaces[0].Role = "" },
		"SA":                func(c *Config) { c.Tenant.Workspaces[0].SA = "../bad" },
		"duplicate":         func(c *Config) { c.Tenant.Workspaces = append(c.Tenant.Workspaces, c.Tenant.Workspaces[0]) },
		"disabled":          func(c *Config) { c.Broker.Enabled = false },
		"stale without ttl": func(c *Config) { c.Broker.StaleIfError = time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			v := c
			v.Tenant.Workspaces = append([]Workspace(nil), c.Tenant.Workspaces...)
			edit(&v)
			if v.Validate() == nil {
				t.Fatal("unsafe Broker configuration accepted")
			}
			if v.Broker.Bindings != nil {
				t.Fatal("failed validation retained derived bindings")
			}
		})
	}
}

func TestRemovedHCVConfigurationIsRejected(t *testing.T) {
	for _, doc := range []string{"vault: {writeAllowedPrefixes: []}", "vault: {allowedPrefixes: []}", "vault: {auth: {role: ambient}}", "vault: {auth: {roles: {a: ambient}}}", "vault: {auth: {jwtPath: /run/jwt}}", "reader: {backend: files}", "vaultInject: {enabled: true}", "broker: {policyOnly: true}", "broker: {tokenDirectory: /run/tokens}", "server: {adminAddress: '127.0.0.1:9092'}", "tenant: {mappings: []}", "tenant: {admin: {existingSecret: token}}", "broker: {bindings: {team-a: {sa: sa, role: r}}}"} {
		if _, err := loadText(t, doc); err == nil {
			t.Fatalf("removed contract accepted: %s", doc)
		}
	}
	if _, err := loadText(t, "storage: {allowManaged: true}"); err != nil {
		t.Fatal("non-HCV managed mode rejected", err)
	}
}

func TestTenantWorkspacesSingleSource(t *testing.T) {
	doc := "broker: {enabled: true, audience: vault}\ntenant: {workspaces: [{workspace: team-a, sa: vault-app, role: team-a-reader}]}\nvault: {address: https://vault.example.com}\n"
	cfg, err := loadText(t, doc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Broker.Bindings["team-a"] != (Binding{SA: "vault-app", Role: "team-a-reader"}) {
		t.Fatal("identity not compiled")
	}
	cfg.Broker.Bindings["team-a"] = Binding{SA: "foreign", Role: "foreign"}
	if err := cfg.Validate(); err != nil || cfg.Broker.Bindings["team-a"].Role != "team-a-reader" {
		t.Fatal("derived map overrode tenant list", err)
	}
	encoded, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "bindings:") || !strings.Contains(string(encoded), "workspaces:") {
		t.Fatal("derived identity map serialized as a second input")
	}
	roundtrip, err := loadText(t, string(encoded))
	if err != nil || roundtrip.Broker.Bindings["team-a"].Role != "team-a-reader" {
		t.Fatal("single-source round trip", err)
	}
	for _, bad := range []string{
		doc + "broker: {bindings: {team-a: {sa: sa, role: r}}}\n",
		"broker: {enabled: true, bindings: {team-a: {sa: sa, role: r}}}\ntenant: {workspaces: [{workspace: team-a, sa: sa, role: r}]}",
		"broker: {enabled: true}\ntenant: {workspaces: [{workspace: team-a, sa: sa, role: r}, {workspace: team-a, sa: sa, role: other}]}",
		"broker: {enabled: true}\ntenant: {workspaces: [{workspace: Team_A, sa: sa, role: r}]}",
		"broker: {enabled: true}\ntenant: {workspaces: [{workspace: team-a, sa: sa, role: ' '}]}",
		"broker: {enabled: false}\ntenant: {workspaces: [{workspace: team-a, sa: sa, role: r}]}",
	} {
		if _, err := loadText(t, bad); err == nil {
			t.Fatal("invalid/mixed input accepted")
		}
	}
}

func TestTenantWorkspaceCapacity(t *testing.T) {
	c := defaults()
	c.Broker = Broker{Enabled: true, Audience: "vault"}
	for i := 0; i < 257; i++ {
		c.Tenant.Workspaces = append(c.Tenant.Workspaces, Workspace{Workspace: fmt.Sprintf("ws-%d", i), SA: "sa", Role: "r"})
	}
	if c.Validate() == nil || c.Broker.Bindings != nil {
		t.Fatal("oversized tenant input compiled")
	}
}

func TestDeploymentConfigExample(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.yaml"))
	if err != nil {
		t.Fatal("documented hand-written config is invalid", err)
	}
	if len(cfg.Tenant.Workspaces) != 1 || cfg.Tenant.Workspaces[0] != (Workspace{Workspace: "tenant-a", SA: "vault-sa", Role: "tenant-a-reader"}) || cfg.Broker.Bindings["tenant-a"] != (Binding{SA: "vault-sa", Role: "tenant-a-reader"}) {
		t.Fatal("deployment example did not compile the sole identity input")
	}
}
