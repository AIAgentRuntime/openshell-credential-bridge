package privatejwt

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
)

type ioGate struct {
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	first   string
}

func newIOGate() *ioGate {
	return &ioGate{started: make(chan struct{}), release: make(chan struct{})}
}

func (g *ioGate) enter(id string) {
	g.mu.Lock()
	if g.first != "" {
		g.mu.Unlock()
		return
	}
	g.first = id
	close(g.started)
	g.mu.Unlock()
	<-g.release
}

func (g *ioGate) firstID() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.first
}

type gatedMinter struct {
	gate  *ioGate
	id    string
	inner labeledMinter
}

func (m gatedMinter) Mint(ctx context.Context, key string) (Token, error) {
	m.gate.enter(m.id)
	return m.inner.Mint(ctx, key)
}

type gatedPublishGateway struct {
	*fakeControllerGateway
	gate *ioGate
}

func (g *gatedPublishGateway) PublishGeneration(ctx context.Context, target gateway.Target, expiresAt time.Time) error {
	g.gate.enter(target.CredentialKey)
	return g.fakeControllerGateway.PublishGeneration(ctx, target, expiresAt)
}

type locatorReader struct {
	mu         sync.Mutex
	keys       map[string]string
	calls      []string
	denyPrefix string
}

func (r *locatorReader) Read(_ context.Context, _, _, locator string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, locator)
	if r.denyPrefix != "" && strings.HasPrefix(locator, r.denyPrefix) {
		return "", errors.New("no output file mapping")
	}
	value, ok := r.keys[locator]
	if !ok {
		return "", errors.New("unmapped locator")
	}
	return value, nil
}

func (r *locatorReader) tokenRefCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, call := range r.calls {
		if strings.HasPrefix(call, r.denyPrefix) {
			n++
		}
	}
	return n
}

type installedBinding struct {
	name, key, ref string
}

func twoManagedBindings() []installedBinding {
	return []installedBinding{
		{name: "api_token", key: "ACCESS_TOKEN", ref: "hcv:secret/data/tokens/api#access_token"},
		{name: "api_token", key: "API_TOKEN", ref: "hcv:secret/data/tokens/api#access_token"},
		{name: "billing_token", key: "BILLING_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token"},
	}
}

func rotateBothOAuthContracts(profile *openshell.ProviderProfile) {
	profile.Annotations[credentialAnnotation("api_token", "client_id")] = "api-client-rotated"
	profile.Annotations[credentialAnnotation("billing_token", "client_id")] = "billing-client-rotated"
}

func skipBinding(first, name, key string) bool {
	switch first {
	case "", name, key:
		return true
	case "api_token", "ACCESS_TOKEN":
		return name == "api_token"
	case "billing_token", "BILLING_TOKEN":
		return name == "billing_token"
	default:
		return false
	}
}

// TestControllerInstallsAllMemoryBindingsBeforeBlockedIO records the P2 gap on
// df439a6: two-phase retire is followed by per-item register+I/O, so a blocked
// first exchange or Gateway publish leaves the sibling unregistered and the
// driver would fall back to the ordinary store. Expected to fail before the
// install-then-I/O production fix.
func TestControllerInstallsAllMemoryBindingsBeforeBlockedIO(t *testing.T) {
	tests := []struct {
		name         string
		filesSource  bool
		blockMint    bool
		blockPublish bool
	}{
		{name: "blocked token exchange still has sibling memory binding", blockMint: true},
		{name: "blocked gateway publish still has sibling memory binding", blockPublish: true},
		{name: "files source without output mapping does not fall back during blocked exchange", filesSource: true, blockMint: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := testTwoCredentialProfile()
			for _, credential := range profile.Credentials {
				name := credential.GetName()
				if profile.Annotations[credentialAnnotation(name, "kind")] != KindPrivateJWTRefresh {
					continue
				}
				profile.Annotations[credentialAnnotation(name, "source_poll_interval")] = "1ns"
				if tt.filesSource {
					profile.Annotations[credentialAnnotation(name, "source")] = "files"
				}
			}
			innerGateway := &fakeControllerGateway{
				providers: []*datamodel.Provider{testProviderType("p1", "one", "billing-oidc")},
				profiles:  map[string]*openshell.ProviderProfile{"billing-oidc": profile},
			}
			gate := newIOGate()
			reader := Reader(&fakeControllerReader{values: []string{"key-a", "key-b", "key-c", "key-d"}})
			var loc *locatorReader
			if tt.filesSource {
				loc = &locatorReader{
					keys: map[string]string{
						"hcv:secret/data/keys/api#private_key":     "key-a",
						"hcv:secret/data/keys/billing#private_key": "key-b",
					},
					denyPrefix: "hcv:secret/data/tokens/",
				}
				reader = loc
			}
			controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: innerGateway}}, reader, &fakeControllerWriter{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			controller.minterFactory = func(contract Contract) (Minter, error) {
				return labeledMinter{label: contract.CredentialName + "/" + contract.ClientID}, nil
			}
			controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
			controller.minterFactory = func(contract Contract) (Minter, error) {
				inner := labeledMinter{label: contract.CredentialName + "/" + contract.ClientID}
				if tt.blockMint {
					return gatedMinter{gate: gate, id: contract.CredentialName, inner: inner}, nil
				}
				return inner, nil
			}
			if tt.blockPublish {
				controller.workspaces[0].Gateway = &gatedPublishGateway{fakeControllerGateway: innerGateway, gate: gate}
			}
			rotateBothOAuthContracts(profile)

			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(gate.release) }) }
			t.Cleanup(release)

			done := make(chan struct{})
			go func() {
				defer close(done)
				controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
			}()
			<-gate.started
			first := gate.firstID()
			checked := 0
			for _, binding := range twoManagedBindings() {
				if skipBinding(first, binding.name, binding.key) {
					continue
				}
				_, matched, lookupErr := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{
					Workspace: "team-a", ProviderID: "p1", Provider: "one", CredentialKey: binding.key,
				}, binding.ref)
				if lookupErr != nil || !matched {
					t.Fatalf("first IO %q: sibling %s %s matched=%v err=%v (would fall back to ordinary store)", first, binding.key, binding.ref, matched, lookupErr)
				}
				checked++
			}
			if checked == 0 {
				t.Fatalf("first IO %q left no sibling binding to observe", first)
			}
			if loc != nil {
				if n := loc.tokenRefCalls(); n != 0 {
					t.Fatalf("files mode read access_token_ref %d times without an output mapping", n)
				}
			}
			release()
			<-done
		})
	}
}
