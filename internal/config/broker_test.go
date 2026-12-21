package config

import (
	"testing"
	"time"
)

func TestBrokerBoundary(t *testing.T) {
	c := defaults()
	c.Vault.Address = "https://vault.example.com"
	c.Broker = Broker{Enabled: true, Audience: "vault", Bindings: map[string]Binding{"team-a": {SA: "vault-sa", Role: "reader"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Config){"bindings": func(c *Config) { c.Broker.Bindings = nil }, "audience": func(c *Config) { c.Broker.Audience = "" }, "workspace": func(c *Config) { c.Broker.Bindings = map[string]Binding{"../bad": {SA: "sa", Role: "r"}} }, "role": func(c *Config) { c.Broker.Bindings = map[string]Binding{"team-a": {SA: "sa"}} }, "SA": func(c *Config) { c.Broker.Bindings = map[string]Binding{"team-a": {SA: "../bad", Role: "r"}} }, "stale without ttl": func(c *Config) { c.Broker.StaleIfError = time.Second }} {
		t.Run(name, func(t *testing.T) {
			v := c
			edit(&v)
			if v.Validate() == nil {
				t.Fatal("unsafe Broker configuration accepted")
			}
		})
	}
}
func TestRemovedHCVConfigurationIsRejected(t *testing.T) {
	for _, doc := range []string{"vault: {writeAllowedPrefixes: []}", "vault: {allowedPrefixes: []}", "vault: {auth: {role: ambient}}", "vault: {auth: {roles: {a: ambient}}}", "vault: {auth: {jwtPath: /run/jwt}}", "reader: {backend: files}", "vaultInject: {enabled: true}", "broker: {policyOnly: true}", "broker: {tokenDirectory: /run/tokens}", "server: {adminAddress: '127.0.0.1:9092'}", "tenant: {mappings: []}"} {
		if _, err := loadText(t, doc); err == nil {
			t.Fatalf("removed contract accepted: %s", doc)
		}
	}
	if _, err := loadText(t, "storage: {allowManaged: true}"); err != nil {
		t.Fatal("non-HCV managed mode rejected", err)
	}
}
