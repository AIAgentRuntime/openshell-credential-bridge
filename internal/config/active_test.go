package config

import (
	"testing"
	"time"
)

func TestActiveHCVRequiresWorkspaceBroker(t *testing.T) {
	c := enabledPrivateKeyJWTConfig()
	c.PrivateKeyJWT.Enabled = false
	c.ActiveHCV = ActiveHCVConfig{PollInterval: time.Second}
	c.Broker = Broker{Enabled: true, Audience: "vault"}
	c.Tenant.Workspaces = []Workspace{{Workspace: "ws", SA: "vault", Role: "reader"}}
	if c.Broker.RequestTTL != 0 {
		t.Fatal("broker default request TTL is not strict")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Broker.RequestTTL = time.Minute
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Broker.Enabled = false },
		func(c *Config) { c.ActiveHCV.PollInterval = -time.Second },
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

func TestRefreshConfigurationRejectsRetiredKnobs(t *testing.T) {
	for _, field := range []string{
		"broker: {staleIfError: 1s}",
		"activeHCV: {enabled: true}",
		"privateKeyJWT: {providerPollInterval: 10s}",
	} {
		if _, err := loadText(t, field+"\n"); err == nil {
			t.Fatalf("retired field accepted: %s", field)
		}
	}
}

func TestZeroActiveCadenceNeedsNoGateway(t *testing.T) {
	c := enabledPrivateKeyJWTConfig()
	c.PrivateKeyJWT.Enabled = false
	c.ActiveHCV.PollInterval = 0
	c.Gateway = GatewayClientConfig{}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{-time.Nanosecond, time.Second - time.Nanosecond, 24*time.Hour + time.Nanosecond} {
		c.ActiveHCV.PollInterval = d
		if err := c.Validate(); err == nil {
			t.Fatal("invalid cadence accepted", d)
		}
	}
}
