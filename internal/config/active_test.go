package config

import (
	"testing"
	"time"
)

func TestActiveHCVRequiresPolicyOnlyVaultScope(t *testing.T) {
	c := enabledPrivateKeyJWTConfig()
	c.PrivateKeyJWT.Enabled = false
	c.ActiveHCV = ActiveHCVConfig{Enabled: true, PollInterval: time.Second}
	c.Broker = Broker{Enabled: true, PolicyOnly: true, Audience: "vault", Bindings: map[string]Binding{"ws": {SA: "vault", Role: "reader"}}}
	if c.Broker.RequestTTL != 0 {
		t.Fatal("broker default request TTL is not strict")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Vault.AllowedPrefixes = nil
	c.Broker.RequestTTL = time.Minute
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Broker.PolicyOnly = false },
		func(c *Config) { c.Broker.Enabled = false },
		func(c *Config) { c.VaultInject.Enabled = true },
		func(c *Config) { c.ActiveHCV.PollInterval = 0 },
		func(c *Config) { c.Broker.RequestTTL = -time.Second },
		func(c *Config) { c.Gateway.ClientCertFile = "" },
	} {
		clone := c
		mutate(&clone)
		if clone.Validate() == nil {
			t.Fatal("unsafe active HCV configuration accepted")
		}
	}
}
