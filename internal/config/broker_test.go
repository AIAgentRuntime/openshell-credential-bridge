package config

import "testing"

func TestBrokerBoundary(t *testing.T) {
	c := defaults()
	c.Reader.Backend = "vault"
	c.Server.AdminAddress = "127.0.0.1:9092"
	c.Broker = Broker{Enabled: true, Audience: "vault", Bindings: map[string]Binding{"team-a": {SA: "vault-sa", Role: "team-a-reader"}}}
	if err := c.validateBroker(); err != nil {
		t.Fatal(err)
	}
	c.PrivateKeyJWT.Enabled = true
	if c.validateBroker() == nil {
		t.Fatal("mapping broker accepted PKJWT")
	}
	c.Broker.PolicyOnly = true
	c.Server.AdminAddress = ""
	if err := c.validateBroker(); err != nil {
		t.Fatal(err)
	}
	c.PrivateKeyJWT.Enabled = false
	c.Broker.PolicyOnly = false
	c.Server.AdminAddress = "127.0.0.1:9092"
	for name, change := range map[string]func(*Config){
		"files":            func(v *Config) { v.Reader.Backend = "files" },
		"fallback":         func(v *Config) { v.Vault.Auth.Roles = map[string]string{"team-a": "another"} },
		"unbound":          func(v *Config) { v.Broker.Bindings = nil },
		"missing audience": func(v *Config) { v.Broker.Audience = "" },
		"invalid target":   func(v *Config) { v.Broker.Bindings = map[string]Binding{"../x": {SA: "vault-sa", Role: "reader"}} },
		"invalid SA":       func(v *Config) { v.Broker.Bindings = map[string]Binding{"team-a": {SA: "../default", Role: "reader"}} },
		"no role":          func(v *Config) { v.Broker.Bindings = map[string]Binding{"team-a": {SA: "vault-sa"}} },
		"directory":        func(v *Config) { v.Broker.TokenDirectory = "tokens" },
		"no admin":         func(v *Config) { v.Server.AdminAddress = "" },
	} {
		t.Run(name, func(t *testing.T) {
			v := c
			change(&v)
			if v.validateBroker() == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}
