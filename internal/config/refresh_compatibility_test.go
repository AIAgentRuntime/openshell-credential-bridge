package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCheckIntervalBounds(t *testing.T) {
	for _, interval := range []time.Duration{-time.Second, time.Nanosecond, 25 * time.Hour} {
		c := enabledPrivateKeyJWTConfig()
		c.Broker.CheckInterval = interval
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "broker.checkInterval") {
			t.Fatalf("bad cadence accepted: %v", err)
		}
	}
	for _, interval := range []time.Duration{time.Second, time.Hour, 24 * time.Hour} {
		c := enabledPrivateKeyJWTConfig()
		c.Broker.CheckInterval = interval
		if err := c.Validate(); err != nil {
			t.Fatal(err)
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

func TestRequestTTLAndZeroCheckIntervalNeedNoGateway(t *testing.T) {
	for _, field := range []string{"", "  checkInterval: 0s\n", "  checkInterval: 0h\n", "  checkInterval: 0m0s\n", "  checkInterval: '0'\n"} {
		t.Run(fmt.Sprintf("field=%q", field), func(t *testing.T) {
			input := strings.Replace(minimal, "  audience: vault\n", "  audience: vault\n  requestTTL: 2m\n"+field, 1)
			c, err := loadText(t, input)
			if err != nil || c.Broker.RequestTTL != 2*time.Minute || c.Broker.CheckInterval != 0 || c.PrivateKeyJWT.Enabled {
				t.Fatal("request-only compatibility lost", err)
			}
		})
	}
}

func TestCheckIntervalRequiresGatewayMTLS(t *testing.T) {
	input := strings.Replace(minimal, "  audience: vault\n", "  audience: vault\n  checkInterval: 10s\n", 1)
	gateway := `gateway:
  target: https://gateway.example.com:443
  caFile: /run/gateway/ca.crt
  clientCertFile: /run/gateway/tls.crt
  clientKeyFile: /run/gateway/tls.key
  serverName: gateway.example.com
  timeout: 5s
`
	if _, err := loadText(t, input); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatal("missing Gateway accepted", err)
	}
	c, err := loadText(t, input+gateway)
	if err != nil || c.Broker.CheckInterval != 10*time.Second || c.PrivateKeyJWT.Enabled {
		t.Fatal("official metadata watcher rejected", err)
	}
}
