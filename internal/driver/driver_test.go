package driver

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	ext "github.com/AIAgentRuntime/openshell-credential-bridge/gen/extension/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type readerFunc func(context.Context, string, string) (map[string]any, error)

func (f readerFunc) Read(ctx context.Context, m, p string) (map[string]any, error) {
	return f(ctx, m, p)
}

func gateway() *ext.PeerMetadata {
	return &ext.PeerMetadata{ProtocolVersion: &ext.ProtocolVersion{Major: 1}, ImplementationName: "openshell/gateway", ImplementationVersion: "0.1.11", SupportedCapabilities: []string{contract}, RequiredCapabilities: []string{contract}}
}

func TestNegotiation(t *testing.T) {
	t.Parallel()
	d := new(Driver)
	cases := []struct {
		name    string
		gateway *ext.PeerMetadata
		code    codes.Code
	}{
		{"compatible", gateway(), codes.OK}, {"missing", nil, codes.FailedPrecondition},
		{"major", func() *ext.PeerMetadata { g := gateway(); g.ProtocolVersion.Major = 2; return g }(), codes.FailedPrecondition},
		{"future-minor", func() *ext.PeerMetadata { g := gateway(); g.ProtocolVersion.Minor = 99; return g }(), codes.OK},
		{"unsupported-required", func() *ext.PeerMetadata {
			g := gateway()
			g.RequiredCapabilities = append(g.RequiredCapabilities, "openshell.credentials.other")
			return g
		}(), codes.FailedPrecondition},
		{"missing-contract", func() *ext.PeerMetadata { g := gateway(); g.SupportedCapabilities = nil; return g }(), codes.FailedPrecondition},
		{"duplicate", func() *ext.PeerMetadata {
			g := gateway()
			g.SupportedCapabilities = append(g.SupportedCapabilities, contract)
			return g
		}(), codes.InvalidArgument},
		{"invalid-capability", func() *ext.PeerMetadata {
			g := gateway()
			g.RequiredCapabilities = []string{"not.namespaced"}
			return g
		}(), codes.InvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := d.GetCapabilities(t.Context(), &pb.GetCredentialDriverCapabilitiesRequest{Gateway: tc.gateway})
			if status.Code(err) != tc.code {
				t.Fatalf("got %v want %v", status.Code(err), tc.code)
			}
			if err == nil && (resp.DriverName != Name || resp.BackendKind != "composite" || resp.Extension.ProtocolVersion.Major != 1 || resp.SupportsList || resp.SupportsExpiresAt || resp.Extension.SupportedCapabilities[0] != contract) {
				t.Fatal("invalid capabilities")
			}
		})
	}
	if _, err := d.ListCredentials(t.Context(), &pb.ListCredentialsRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatal("listing must not enumerate Vault")
	}
}

func testDriver(t *testing.T, r Resolver, allowManaged bool) *Driver {
	t.Helper()
	codec, err := crypto.New(make([]byte, 32), "exercise")
	if err != nil {
		t.Fatal(err)
	}
	db, err := gormstore.Open(t.Context(), filepath.Join(t.TempDir(), "credentials.db"), codec.Tag("storage-key-check", "exercise"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return New(r, db, codec, Options{AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}}, AllowManaged: allowManaged})
}

func stored(t *testing.T, d *Driver, key, reference string) *pb.ResolveCredentialRequest {
	t.Helper()
	resp, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: key, Value: reference})
	if err != nil {
		t.Fatal(err)
	}
	return &pb.ResolveCredentialRequest{RequestId: key, Workspace: "tenant", ProviderId: "uuid", Provider: "provider", CredentialKey: key, Handle: resp.Handle}
}

func TestReferenceLifecycle(t *testing.T) {
	t.Parallel()
	reads := 0
	r, err := cache.New(readerFunc(func(_ context.Context, m, p string) (map[string]any, error) {
		reads++
		if m != "secret" {
			t.Fatal("wrong mount")
		}
		switch p {
		case "team/a":
			return map[string]any{"pat": "sentinel-secret", "username": "user", "unrelated": "never-requested"}, nil
		case "team/b":
			return map[string]any{"api_key": "key"}, nil
		default:
			return map[string]any{"new": "dynamic"}, nil
		}
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, r, false)
	a := stored(t, d, "TOKEN", "hcv:secret/data/team/a#pat")
	b := stored(t, d, "USER", "hcv:secret/data/team/a#username")
	c := stored(t, d, "API", "hcv:secret/data/team/b#api_key")
	if reads != 0 {
		t.Fatal("store must not read or write Vault")
	}
	if strings.Contains(a.Handle.Handle, "sentinel-secret") || len(a.Handle.Metadata) != 0 {
		t.Fatal("handle contains secret or unexpected metadata")
	}
	resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a, b, c}})
	if err != nil {
		t.Fatal(err)
	}
	if reads != 2 {
		t.Fatalf("reads=%d want2", reads)
	}
	for i, want := range []string{"sentinel-secret", "user", "key"} {
		if resp.Credentials[i].Value != want || resp.Credentials[i].RequestId != []string{"TOKEN", "USER", "API"}[i] {
			t.Fatal("incorrect batch correlation")
		}
	}
	newRef := stored(t, d, "NEW", "hcv:secret/data/team/new-path#new")
	if got, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{newRef}}); err != nil || got.Credentials[0].Value != "dynamic" {
		t.Fatalf("dynamic reference failed: %v", err)
	}
	before := reads
	for range 2 {
		if _, err := d.DeleteCredential(t.Context(), &pb.DeleteCredentialRequest{Workspace: a.Workspace, ProviderId: a.ProviderId, Provider: a.Provider, CredentialKey: a.CredentialKey, Handle: a.Handle}); err != nil {
			t.Fatal(err)
		}
	}
	if reads != before {
		t.Fatal("delete performed Vault I/O")
	}
	if resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a}}); status.Code(err) != codes.NotFound || resp != nil {
		t.Fatalf("deleted reference still resolves: %v", err)
	}
	overwrite := &pb.StoreCredentialRequest{Workspace: a.Workspace, ProviderId: a.ProviderId, Provider: a.Provider, CredentialKey: a.CredentialKey, Value: "raw-sentinel-secret", ExistingHandle: a.Handle}
	if _, err := d.StoreCredential(t.Context(), overwrite); status.Code(err) != codes.PermissionDenied || strings.Contains(err.Error(), overwrite.Value) {
		t.Fatal("raw secret accepted or leaked")
	}
	overwrite.Value = "hcv:secret/data/team/a#pat"
	overwrite.ProviderId = "other"
	if _, err := d.StoreCredential(t.Context(), overwrite); status.Code(err) != codes.PermissionDenied {
		t.Fatal("foreign existing handle accepted")
	}
}

func TestBatchValidationAndErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		code codes.Code
	}{
		{"forbidden", backend.ErrForbidden, codes.PermissionDenied}, {"missing", backend.ErrNotFound, codes.NotFound},
		{"transient", backend.ErrTransient, codes.Unavailable}, {"auth", backend.ErrUnauthenticated, codes.Unauthenticated},
		{"tls", backend.ErrTLS, codes.FailedPrecondition}, {"type", backend.ErrInvalidData, codes.FailedPrecondition},
		{"unexpected", errors.New("secret-must-not-leak"), codes.Unavailable},
		{"canceled", context.Canceled, codes.Canceled}, {"timeout", context.DeadlineExceeded, codes.DeadlineExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) { return nil, tc.err }), "", cache.Options{TTL: time.Second, MaxEntries: 1})
			if err != nil {
				t.Fatal(err)
			}
			d := testDriver(t, r, false)
			a := stored(t, d, "TOKEN", "hcv:secret/data/team/a#pat")
			resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a}})
			if resp != nil || status.Code(err) != tc.code || strings.Contains(err.Error(), "secret-must-not-leak") {
				t.Fatalf("code=%v want=%v, partial=%t", status.Code(err), tc.code, resp != nil)
			}
		})
	}
	reads := 0
	r, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		reads++
		return map[string]any{"pat": "value"}, nil
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, r, false)
	a := stored(t, d, "TOKEN", "hcv:secret/data/team/a#pat")
	foreign := proto.Clone(a).(*pb.ResolveCredentialRequest)
	foreign.RequestId = "foreign"
	foreign.Workspace = "other"
	if _, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a, foreign}}); status.Code(err) != codes.PermissionDenied || reads != 0 {
		t.Fatal("batch performed I/O before ownership validation")
	}
	for _, items := range [][]*pb.ResolveCredentialRequest{{a, a}, {nil}, make([]*pb.ResolveCredentialRequest, 257)} {
		if _, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: items}); err == nil {
			t.Fatal("invalid batch accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.ResolveCredentials(ctx, &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a}}); status.Code(err) != codes.Canceled {
		t.Fatal("ignored cancellation")
	}
	if resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{}); err != nil || len(resp.Credentials) != 0 {
		t.Fatal("empty batch failed")
	}
}
