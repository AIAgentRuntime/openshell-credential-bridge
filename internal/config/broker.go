package config

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// Broker is an exclusive alternative to the static Gateway Vault identity.
// Each binding key is both the Gateway workspace and the target Kubernetes NS.
type Broker struct {
	StaleIfError   time.Duration      `yaml:"staleIfError"`
	RequestTTL     time.Duration      `yaml:"requestTTL"`
	PolicyOnly     bool               `yaml:"policyOnly"`
	Enabled        bool               `yaml:"enabled"`
	Audience       string             `yaml:"audience"`
	Bindings       map[string]Binding `yaml:"bindings"`
	TokenDirectory string             `yaml:"tokenDirectory"`
}

type Binding struct {
	SA   string `yaml:"sa"`
	Role string `yaml:"role"`
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")

func (c Config) validateBroker() error {
	b := c.Broker
	if b.StaleIfError < 0 || b.StaleIfError > 24*time.Hour || (b.StaleIfError > 0 && b.RequestTTL <= 0) {
		return errors.New("broker.staleIfError requires positive requestTTL and a window between 0 and 24h")
	}
	if b.RequestTTL < 0 || b.RequestTTL > 24*time.Hour {
		return errors.New("broker.requestTTL must be between 0 and 24h")
	}
	if !b.Enabled {
		if b.PolicyOnly || len(b.Bindings) > 0 || b.TokenDirectory != "" || b.RequestTTL != 0 || b.StaleIfError != 0 {
			return errors.New("broker bindings and tokens require broker.enabled")
		}
		return nil
	}
	if c.Reader.Backend != "vault" || len(c.Vault.Auth.Roles) > 0 {
		return errors.New("broker requires Vault without static workspace roles")
	}
	if c.PrivateKeyJWT.Enabled && !b.PolicyOnly {
		return errors.New("broker privateKeyJWT requires explicit policyOnly mode")
	}
	if b.PolicyOnly {
		if c.Server.AdminAddress != "" || b.TokenDirectory != "" {
			return errors.New("policy-only broker cannot use a management API or registration tokens")
		}
	} else if c.Server.AdminAddress == "" {
		return errors.New("mapping broker requires management API")
	}
	if !validIdentity(b.Audience) || len(b.Bindings) == 0 || len(b.Bindings) > maxWorkspaceRoles {
		return errors.New("broker requires audience and 1-256 bindings")
	}
	if b.TokenDirectory != "" && !absoluteFile(b.TokenDirectory) {
		return errors.New("broker.tokenDirectory must be absolute")
	}
	for ws, binding := range b.Bindings {
		if len(ws) > 63 || !dnsLabel.MatchString(ws) || len(binding.SA) > 253 || !validIdentity(binding.Role) {
			return errors.New("invalid broker workspace, service account or role")
		}
		for _, label := range strings.Split(binding.SA, ".") {
			if len(label) > 63 || !dnsLabel.MatchString(label) {
				return errors.New("invalid broker service account")
			}
		}
	}
	return nil
}
