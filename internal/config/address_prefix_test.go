package config

import "testing"

// An enterprise Vault behind an extra API path prefix is configured by putting
// the prefix in the address; the SDK joins it ahead of the /v1 it adds itself.
func TestAddressPrefixAccepted(t *testing.T) {
	for _, address := range []string{
		"https://vault.example.com:8200/lob",
		"https://vault.example.com:8200/bu-a",
		"https://vault.example.com:8200/lob/",
		"https://vault.example.com:8200/business/unit-a",
		"https://vault.example.com:8200",
		"https://vault.example.com:8200/",
	} {
		t.Run(address, func(t *testing.T) {
			cfg := defaults()
			cfg.Vault.Address = address
			cfg.Vault.Auth.Role = "tenant"
			if err := cfg.Validate(); err != nil {
				t.Fatalf("rejected a usable address: %v", err)
			}
		})
	}
}

func TestAddressPrefixRejected(t *testing.T) {
	for _, address := range []string{
		"https://vault.example.com:8200/v1",     // the client adds /v1 itself
		"https://vault.example.com:8200/v1/lob", // same trap, with a prefix after it
		"https://vault.example.com:8200/../etc",
		"https://vault.example.com:8200/lob/..",
		"https://vault.example.com:8200/.",
		"https://vault.example.com:8200/lob//x",
	} {
		t.Run(address, func(t *testing.T) {
			cfg := defaults()
			cfg.Vault.Address = address
			cfg.Vault.Auth.Role = "tenant"
			if err := cfg.Validate(); err == nil {
				t.Fatal("accepted an unsafe or doubling address prefix")
			}
		})
	}
}
