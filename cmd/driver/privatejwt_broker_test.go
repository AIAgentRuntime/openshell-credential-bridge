package main

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
)

type sourceResolver struct {
	fresh bool
	value string
}

func (r *sourceResolver) Forget(backend.Reference) {}
func (r *sourceResolver) Resolve(ctx context.Context, _ []backend.Reference) ([]string, error) {
	r.fresh = true
	return []string{r.value}, nil
}
func TestPrivateJWTRequiresWorkspaceBrokerAndVaultSource(t *testing.T) {
	role := &sourceResolver{value: "first"}
	reader := privateJWTReader{resolvers: func(ws string) driver.Resolver {
		if ws == "team-a" {
			return role
		}
		return nil
	}}
	for _, want := range []string{"first", "rotated"} {
		role.value = want
		got, err := reader.Read(t.Context(), "team-a", "vault", "hcv:secret/data/granted#pem")
		if err != nil || got != want || !role.fresh {
			t.Fatal("fresh workspace input failed", err)
		}
	}
	for _, ws := range []string{"", "unknown", "default", "system"} {
		if _, err := reader.Read(t.Context(), ws, "vault", "hcv:secret/data/granted#pem"); err == nil {
			t.Fatal("workspace fallback allowed")
		}
	}
	for _, mode := range []string{"files", "static", ""} {
		if _, err := reader.Read(t.Context(), "team-a", mode, "hcv:secret/data/granted#pem"); err == nil {
			t.Fatal("non-Broker source allowed")
		}
	}
	if _, err := (privateJWTReader{}).Read(t.Context(), "team-a", "vault", "hcv:secret/data/granted#pem"); err == nil {
		t.Fatal("missing Broker fallback allowed")
	}
}
func TestPrivateJWTFreshReadBypassesTTL(t *testing.T) {
	value := "first"
	r, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		return map[string]any{"pem": value}, nil
	}), "", cache.Options{TTL: 100000000000, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	reader := privateJWTReader{resolvers: func(string) driver.Resolver { return r }}
	ref := "hcv:secret/data/granted#pem"
	if _, err := reader.Read(t.Context(), "team-a", "vault", ref); err != nil {
		t.Fatal(err)
	}
	value = "rotated"
	got, err := reader.Read(t.Context(), "team-a", "vault", ref)
	if err != nil || got != value {
		t.Fatal("PKJWT reused request cache", err)
	}
}

type readerFunc func(context.Context, string, string) (map[string]any, error)

func (f readerFunc) Read(ctx context.Context, m, p string) (map[string]any, error) {
	return f(ctx, m, p)
}

func TestPrivateJWTEncodedBrokerSource(t *testing.T) {
	for _, encoding := range []struct {
		name string
		enc  *base64.Encoding
	}{
		{"base64", base64.StdEncoding}, {"base64url", base64.RawURLEncoding}, {"base64url", base64.URLEncoding},
	} {
		role := &sourceResolver{}
		reader := privateJWTReader{resolvers: func(ws string) driver.Resolver {
			if ws == "team-a" {
				return role
			}
			return nil
		}}
		locator := "hcv:secret/data/granted#" + encoding.name + "(pem)"
		for _, pem := range []string{"first PEM\n", "rotated PEM\n"} {
			role.value = encoding.enc.EncodeToString([]byte(pem))
			got, err := reader.Read(t.Context(), "team-a", "vault", locator)
			if err != nil || got != pem {
				t.Fatal("explicit encoded source failed", err)
			}
		}
		for _, ws := range []string{"", "unknown", "default", "system", "team-b"} {
			if _, err := reader.Read(t.Context(), ws, "vault", locator); err == nil {
				t.Fatal("encoded owner fallback")
			}
		}
		for _, mode := range []string{"files", "static", ""} {
			if _, err := reader.Read(t.Context(), "team-a", mode, locator); err == nil {
				t.Fatal("encoded non-Broker source")
			}
		}
		role.value = "!invalid!"
		if _, err := reader.Read(t.Context(), "team-a", "vault", locator); err == nil {
			t.Fatal("invalid encoding accepted")
		}
	}
}
