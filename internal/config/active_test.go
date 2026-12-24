package config

import (
	"strings"
	"testing"
	"time"
)

func TestActiveHCVRequiresWorkspaceBroker(t *testing.T) {
	c := enabledPrivateKeyJWTConfig()
	c.PrivateKeyJWT.Enabled = false
	c.Broker = Broker{Enabled: true, Audience: "vault", CheckInterval: time.Second}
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
		func(c *Config) { c.Broker.CheckInterval = -time.Second },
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
		"activeHCV: {pollInterval: 10s}",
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
	c.Broker.CheckInterval = 0
	c.Broker.RequestTTL = time.Minute
	c.Gateway = GatewayClientConfig{}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{-time.Nanosecond, time.Second - time.Nanosecond, 24*time.Hour + time.Nanosecond} {
		c.Broker.CheckInterval = d
		if err := c.Validate(); err == nil {
			t.Fatal("invalid cadence accepted", d)
		}
	}
}

func TestGroupedHCVRefreshInputsLoadWithoutAlternateConfig(t *testing.T) {
	requestOnly := strings.Replace(minimal, "  audience: vault", "  audience: vault\n  requestTTL: 2m", 1)
	c, err := loadText(t, requestOnly)
	if err != nil || c.Broker.RequestTTL != 2*time.Minute || c.Broker.CheckInterval != 0 {
		t.Fatal("request TTL alone must need no Gateway", err)
	}
	background := strings.Replace(requestOnly, "  requestTTL: 2m", "  requestTTL: 2m\n  checkInterval: 10s", 1)
	if _, err := loadText(t, background); err == nil {
		t.Fatal("background checks accepted without Gateway mTLS")
	}
	background += `gateway:
  target: https://gateway.example.com:443
  caFile: /run/gateway/ca.crt
  clientCertFile: /run/gateway/tls.crt
  clientKeyFile: /run/gateway/tls.key
  serverName: gateway.example.com
  timeout: 5s
`
	c, err = loadText(t, background)
	if err != nil || c.Broker.RequestTTL != 2*time.Minute || c.Broker.CheckInterval != 10*time.Second || c.PrivateKeyJWT.Enabled {
		t.Fatal("grouped background configuration did not load", err)
	}
}
