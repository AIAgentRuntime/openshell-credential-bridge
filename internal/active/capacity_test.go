package active

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"testing"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
)

type capacityGateway struct {
	fakeGateway
	bindings map[string][]*pb.ActiveCredentialBinding
}

func (f *capacityGateway) ListActiveBindings(_ context.Context, workspace, _, _ string) (*pb.ListActiveCredentialBindingsResponse, error) {
	return &pb.ListActiveCredentialBindingsResponse{Bindings: f.bindings[workspace]}, nil
}
func (*capacityGateway) GetProvider(_ context.Context, workspace, name string) (*model.Provider, error) {
	return &model.Provider{Metadata: &model.ObjectMeta{Id: name, Name: name, Workspace: workspace, ResourceVersion: 1}, Type: "profile"}, nil
}
func capacityBinding(workspace string, i int) *pb.ActiveCredentialBinding {
	name := fmt.Sprint("provider-", i)
	return &pb.ActiveCredentialBinding{Workspace: workspace, ProviderId: name, Provider: name, CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: name}}
}
func TestPublicationCapacityIndependentWorkspacesAndDistinctKeys(t *testing.T) {
	for _, overlap := range []bool{false, true} {
		t.Run(fmt.Sprint("overlap=", overlap), func(t *testing.T) {
			g := &capacityGateway{bindings: map[string][]*pb.ActiveCredentialBinding{}}
			d := &fakeDriver{value: "A"}
			c := &Controller{PolicyOnlyBroker: true, Gateway: g, Driver: d, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), published: map[string][32]byte{}, pending: map[string]pendingPublication{}}
			digest := sha256.Sum256([]byte("A"))
			add := func(ws string, n int, published bool) {
				for i := 0; i < n; i++ {
					b := capacityBinding(ws, i)
					g.bindings[ws] = append(g.bindings[ws], b)
					if published {
						key := bindingKey(b)
						c.published[key] = digest
						if overlap {
							c.pending[key] = pendingPublication{revision: 1, generation: "uncertain", digest: digest}
						}
					}
				}
				c.Workspaces = append(c.Workspaces, ws)
			}
			if overlap {
				// 19,999 distinct keys occupy both maps; the final admitted key must fit.
				add("a", 19999, true)
				b := capacityBinding("a", 19999)
				g.bindings["a"] = append(g.bindings["a"], b)
			} else {
				add("a", 20000, true)
				add("b", 20000, true)
				add("c", 1, false)
			}
			c.Reconcile(t.Context())
			if g.writes != 1 {
				t.Fatalf("cold publications=%d, want 1 independently of other state", g.writes)
			}
			for _, ws := range c.Workspaces {
				for _, b := range g.bindings[ws] {
					if c.published[bindingKey(b)] != digest {
						t.Fatal("admitted binding did not publish")
					}
				}
			}
			c.Reconcile(t.Context())
			if g.writes != 1 {
				t.Fatal("unchanged full snapshots republished")
			}
		})
	}
}
func TestOversizedWorkspaceSnapshotPreservesPublicationState(t *testing.T) {
	g := &capacityGateway{bindings: map[string][]*pb.ActiveCredentialBinding{}}
	for i := 0; i < 20001; i++ {
		g.bindings["a"] = append(g.bindings["a"], capacityBinding("a", i))
	}
	d := &fakeDriver{value: "A"}
	key := bindingKey(capacityBinding("a", 30000))
	c := &Controller{PolicyOnlyBroker: true, Gateway: g, Driver: d, Workspaces: []string{"a"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), published: map[string][32]byte{key: {}}, pending: map[string]pendingPublication{key: {generation: "uncertain"}}}
	c.Reconcile(t.Context())
	if d.reads != 0 || g.writes != 0 || len(c.published) != 1 || len(c.pending) != 1 {
		t.Fatal("oversized snapshot read, published or pruned prior state")
	}
}
