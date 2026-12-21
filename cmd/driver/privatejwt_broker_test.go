package main

import (
	"context"
	"sync"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tenants"
)

type pkBrokerIdentity struct {
	mu    sync.Mutex
	value string
}

func (*pkBrokerIdentity) ID() string { return "fixture" }
func (i *pkBrokerIdentity) Read(context.Context, string, string) (map[string]any, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return map[string]any{"pem": i.value, "other": "hidden"}, nil
}

type pkBrokerEnsurer struct{ id *pkBrokerIdentity }

func (e pkBrokerEnsurer) Ensure(_ context.Context, s identity.Spec) (tenants.Identity, error) {
	return e.id, nil
}
func (pkBrokerEnsurer) Revoke(string) error { return nil }

func TestPrivateJWTUpstreamBrokerRouting(t *testing.T) {
	for _, policy := range []bool{false, true} {
		t.Run(map[bool]string{false: "mapping", true: "policy"}[policy], func(t *testing.T) {
			ctx := t.Context()
			store, err := gormstore.OpenMemory(ctx, []byte("fixture"), true)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			id := &pkBrokerIdentity{value: "first"}
			m := tenants.New(store, pkBrokerEnsurer{id}, identity.Spec{})
			m.EnableBroker(config.Broker{Enabled: true, PolicyOnly: policy, Bindings: map[string]config.Binding{"team-a": {SA: "sa", Role: "reader"}}})
			if err := m.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer m.CloseBroker()
			if !policy {
				if err := m.Upsert(ctx, tenants.Tenant{Namespace: "team-a", Mapping: []tenants.Entry{{Path: "/v1/secret/data/team-a/key", Key: "pem", Rotation: "60s"}}}); err != nil {
					t.Fatal(err)
				}
			}
			r := privateJWTReader{broker: true, policyOnlyBroker: policy, authorizeField: m.Allows, allowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team-a/"}}, resolvers: func(ws string) driver.Resolver { return tenants.WorkspaceResolver{Manager: m, Workspace: ws} }}
			ref := "hcv:secret/data/team-a/key#pem"
			for _, want := range []string{"first", "rotated"} {
				id.mu.Lock()
				id.value = want
				id.mu.Unlock()
				got, err := r.Read(ctx, "team-a", "vault", ref)
				if err != nil || got != want {
					t.Fatalf("fresh source: %q %v", got, err)
				}
			}
			if !policy {
				if _, err := r.Read(ctx, "team-a", "vault", "hcv:secret/data/team-a/key#other"); err == nil {
					t.Fatal("unmapped sibling allowed")
				}
			}
			for _, ws := range []string{"", "unknown", "team-b"} {
				if _, err := r.Read(ctx, ws, "vault", ref); err == nil {
					t.Fatal("unknown owner allowed")
				}
			}
			if _, err := r.Read(ctx, "team-a", "vault", "hcv:secret/data/outside/key#pem"); (err == nil) != policy {
				t.Fatal("policy-only role authority or mapping prefix boundary incorrect")
			}
			if _, err := r.Read(ctx, "team-a", "files", ref); err == nil {
				t.Fatal("broker switched to files")
			}
			r.resolvers = func(string) driver.Resolver { return nil }
			r.defaultResolver = denyResolver{}
			if _, err := r.Read(ctx, "team-a", "vault", ref); err == nil {
				t.Fatal("missing broker resolver fell back")
			}
		})
	}
}

type pkLegacyResolver struct{ forgotten bool }

func (r *pkLegacyResolver) Forget(backend.Reference) { r.forgotten = true }
func (r *pkLegacyResolver) Resolve(context.Context, []backend.Reference) ([]string, error) {
	return []string{"fixture"}, nil
}
func TestPrivateJWTLegacySourceCompatibility(t *testing.T) {
	ref := backend.Reference{Mount: "secret", Path: "team-a/key", Key: "pem"}
	for _, mode := range []string{"vault", "files"} {
		t.Run(mode, func(t *testing.T) {
			resolver := &pkLegacyResolver{}
			r := privateJWTReader{policyOnlyBroker: true, defaultResolver: resolver, allowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team-a/"}}, fileReferences: map[backend.Reference]struct{}{ref: {}}}
			got, err := r.Read(t.Context(), "team-a", mode, "hcv:secret/data/team-a/key#pem")
			if err != nil || got != "fixture" || !resolver.forgotten {
				t.Fatalf("legacy read: %q %v", got, err)
			}
			if _, err := r.Read(t.Context(), "team-a", mode, "hcv:secret/data/outside/key#pem"); err == nil {
				t.Fatal("source constraint bypassed")
			}
		})
	}
}
