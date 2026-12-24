package config

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// Broker is the only HCV authentication mode; no default Vault identity exists.
// Each binding key is both the Gateway workspace and the target Kubernetes NS.
type Broker struct {
	CheckInterval time.Duration      `yaml:"checkInterval"`
	RequestTTL    time.Duration      `yaml:"requestTTL"`
	Enabled       bool               `yaml:"enabled"`
	Audience      string             `yaml:"audience"`
	Bindings      map[string]Binding `yaml:"-"`
}

type Binding struct {
	SA   string `yaml:"sa"`
	Role string `yaml:"role"`
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")

// Tenant is only the static workspace identity input, not a management API.
type Tenant struct {
	Workspaces []Workspace `yaml:"workspaces"`
}

type Workspace struct {
	Workspace string `yaml:"workspace"`
	SA        string `yaml:"sa"`
	Role      string `yaml:"role"`
}

// Compile only validated input. Clear any previously derived map before failure;
// repeated validation always rebuilds from the single user-facing list.
func (c *Config) validateBroker() error {
	c.Broker.Bindings = nil
	bindings := make(map[string]Binding, len(c.Tenant.Workspaces))
	for _, w := range c.Tenant.Workspaces {
		if _, exists := bindings[w.Workspace]; exists {
			return errors.New("duplicate tenant workspace")
		}
		bindings[w.Workspace] = Binding{SA: w.SA, Role: w.Role}
	}
	broker := c.Broker
	broker.Bindings = bindings
	if err := broker.Validate(); err != nil {
		return err
	}
	c.Broker.Bindings = bindings
	return nil
}

func (b Broker) Validate() error {
	if b.CheckInterval < 0 || b.CheckInterval > 24*time.Hour || (b.CheckInterval > 0 && b.CheckInterval < time.Second) {
		return errors.New("broker.checkInterval must be 0 (off) or between 1s and 24h")
	}
	if b.RequestTTL < 0 || b.RequestTTL > 24*time.Hour {
		return errors.New("broker.requestTTL must be between 0 and 24h")
	}
	if !b.Enabled {
		if len(b.Bindings) > 0 || b.RequestTTL != 0 || b.CheckInterval != 0 {
			return errors.New("broker bindings and tokens require broker.enabled")
		}
		return nil
	}
	if !validIdentity(b.Audience) || len(b.Bindings) == 0 || len(b.Bindings) > maxWorkspaceRoles {
		return errors.New("broker requires audience and 1-256 bindings")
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
