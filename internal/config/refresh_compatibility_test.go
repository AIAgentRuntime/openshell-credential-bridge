package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestOfficialOpenShellRejectsNonzeroCheckInterval(t *testing.T) {
	for _, interval := range []time.Duration{-time.Second, time.Nanosecond, time.Second, time.Hour, 25 * time.Hour} {
		t.Run(interval.String(), func(t *testing.T) {
			c := enabledPrivateKeyJWTConfig()
			c.Broker.CheckInterval = interval
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), "broker.checkInterval") || !strings.Contains(err.Error(), "official OpenShell v0.1.11") || !strings.Contains(err.Error(), "committed HCV binding inventory") {
				t.Fatalf("nonzero interval accepted or reason missing: %v", err)
			}
		})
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

func TestOfficialCheckIntervalRejectedEvenWithGatewayMTLS(t *testing.T) {
	input := strings.Replace(minimal, "  audience: vault\n", "  audience: vault\n  checkInterval: 10s\n", 1)
	gateway := `gateway:
  target: https://gateway.example.com:443
  caFile: /run/gateway/ca.crt
  clientCertFile: /run/gateway/tls.crt
  clientKeyFile: /run/gateway/tls.key
  serverName: gateway.example.com
  timeout: 5s
`
	for _, connection := range []string{"", gateway} {
		_, err := loadText(t, input+connection)
		if err == nil || !strings.Contains(err.Error(), "official OpenShell v0.1.11") {
			t.Fatal("unavailable background checks accepted", err)
		}
	}
}
