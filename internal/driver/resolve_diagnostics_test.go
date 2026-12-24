package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/privatejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func diagnosticVault(t *testing.T, missingField bool) (*cache.Resolver, *atomic.Int64) {
	t.Helper()
	reads := new(atomic.Int64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/auth/kubernetes/login" {
			json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "VAULT-TOKEN-CANARY", "lease_duration": 3600, "renewable": false}})
			return
		}
		reads.Add(1)
		if !missingField {
			w.WriteHeader(404)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"https://secret.invalid/path?token=BODY-CANARY"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"other": "SECRET-VALUE-CANARY"}, "metadata": map[string]any{"version": 1}}})
	}))
	t.Cleanup(server.Close)
	client, err := vault.New(config.Vault{Address: server.URL, Timeout: time.Second, Auth: config.Auth{Method: "kubernetes", Mount: "kubernetes", Role: "fixture", JWTPath: "/unused-fixture"}}, vault.WithServiceAccountJWT("JWT-SECRET-CANARY"))
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := cache.New(client, "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return resolver, reads
}

func resolveRecords(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var result []map[string]any
	decoder := json.NewDecoder(strings.NewReader(logs.String()))
	for decoder.More() {
		var r map[string]any
		if err := decoder.Decode(&r); err != nil {
			t.Fatal(err)
		}
		result = append(result, r)
	}
	for _, secret := range []string{"SECRET-VALUE-CANARY", "EXPIRED-TOKEN-CANARY", "BODY-CANARY", "VAULT-TOKEN-CANARY", "JWT-SECRET-CANARY", "RAW-ERROR-CANARY", "https://secret.invalid", "hcv:", `"sandbox_id"`} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("sensitive or invented metadata: %s", secret)
		}
	}
	return result
}

func TestMatchedMemoryFailureReportsOutputUnavailableWithoutFallback(t *testing.T) {
	for _, expired := range []bool{false, true} {
		for _, cause := range []string{"untyped", "vault404", "tokenEndpoint404"} {
			t.Run(fmt.Sprintf("expired=%v/%s", expired, cause), func(t *testing.T) {
				var logs bytes.Buffer
				var fallbackReads atomic.Int64
				fallback, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
					fallbackReads.Add(1)
					return nil, backend.ErrNotFound
				}), "", cache.Options{})
				if err != nil {
					t.Fatal(err)
				}
				d := testDriver(t, fallback, true)
				d.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
				registry := tokenregistry.New()
				d.options.MemoryTokens = registry
				now := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
				registry.SetNowForTest(func() time.Time { return now })
				ref := "hcv:secret/data/team/output#access.token"
				req := stored(t, d, "TOKEN", ref)
				req.RequestId = "REQ-memory-1"
				source, sourceReads := diagnosticVault(t, false)
				refreshCalls := 0
				owner := tokenregistry.Owner{Workspace: req.Workspace, ProviderID: req.ProviderId, Provider: req.Provider, CredentialKey: req.CredentialKey}
				err = registry.Register(owner, "entra-profile", "fingerprint", ref, func(ctx context.Context) (tokenregistry.Value, error) {
					refreshCalls++
					switch cause {
					case "vault404":
						_, err := source.Resolve(ctx, []backend.Reference{{Mount: "secret", Path: "team/source", Key: "ado_key.key"}})
						return tokenregistry.Value{}, fmt.Errorf("RAW-ERROR-CANARY: %w", err)
					case "tokenEndpoint404":
						return tokenregistry.Value{}, &privatejwt.TokenEndpointError{Category: "status", StatusCode: 404}
					default:
						return tokenregistry.Value{}, errors.New("RAW-ERROR-CANARY https://secret.invalid")
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				state := "missing"
				if expired {
					state = "expired"
					registry.SetForProfile(req.Workspace, "entra-profile", "fingerprint", ref, "EXPIRED-TOKEN-CANARY", now.Add(-time.Second))
				}
				_, err = d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{req}})
				if status.Code(err) != codes.Unavailable || fallbackReads.Load() != 0 || refreshCalls != 1 {
					t.Fatalf("error=%v fallback=%d refresh=%d", err, fallbackReads.Load(), refreshCalls)
				}
				records := resolveRecords(t, &logs)
				if len(records) != 1 {
					t.Fatal(logs.String())
				}
				r := records[0]
				for key, want := range map[string]any{"resolve_origin": "gateway_rpc", "input_phase": "memory_binding_lookup", "memory_binding": "matched", "memory_state_at_lookup": state, "fallback": false, "grpc_code": "Unavailable", "request_id": "REQ-memory-1", "profile_id": "entra-profile"} {
					if r[key] != want {
						t.Fatalf("wrong %s: %v", key, r)
					}
				}
				if cause == "vault404" {
					if r["upstream_vault_http_status"] != float64(404) || sourceReads.Load() != 1 {
						t.Fatal(r)
					}
				} else {
					if _, ok := r["upstream_vault_http_status"]; ok {
						t.Fatal("invented Vault status")
					}
					if sourceReads.Load() != 0 {
						t.Fatal("extra source read")
					}
				}
				if _, ok := r["vault_http_status"]; ok {
					t.Fatal("ordinary Vault fallback mislabeled")
				}
			})
		}
	}
}

func TestOrdinaryResolveReportsActualVaultVsMissingFieldAndDisabledRegistry(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, kind := range []string{"vault404", "fieldMissing", "untypedFileNotFound"} {
			t.Run(fmt.Sprintf("enabled=%v/%s", enabled, kind), func(t *testing.T) {
				var logs bytes.Buffer
				resolver, reads := diagnosticVault(t, kind == "fieldMissing")
				if kind == "untypedFileNotFound" {
					var err error
					resolver, err = cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
						reads.Add(1)
						return nil, fmt.Errorf("RAW-ERROR-CANARY: %w", backend.ErrNotFound)
					}), "", cache.Options{})
					if err != nil {
						t.Fatal(err)
					}
				}
				d := testDriver(t, resolver, true)
				d.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
				if enabled {
					d.options.MemoryTokens = tokenregistry.New()
				}
				a := stored(t, d, "TOKEN", "hcv:secret/data/team/doc#base64(ado_key.key)")
				b := stored(t, d, "OTHER", "hcv:secret/data/team/doc#other.key")
				a.RequestId = "REQ-a"
				b.RequestId = "https://secret.invalid/?token=SECRET-VALUE-CANARY"
				_, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a, b}})
				if status.Code(err) != codes.NotFound || reads.Load() != 1 {
					t.Fatalf("status=%v reads=%d", err, reads.Load())
				}
				records := resolveRecords(t, &logs)
				if len(records) != 2 {
					t.Fatal(logs.String())
				}
				binding := "disabled"
				if enabled {
					binding = "unmatched"
				}
				for i, r := range records {
					field := "ado_key.key"
					requestID := "REQ-a"
					if i == 1 {
						field = "other.key"
						requestID = safeRequestID(b.RequestId)
					}
					for key, want := range map[string]any{"resolve_origin": "gateway_rpc", "input_phase": "ordinary_resolver", "memory_binding": binding, "fallback": enabled, "grpc_code": "NotFound", "failure_scope": "batch", "batch_size": float64(2), "request_id": requestID, "candidate_field": field} {
						if r[key] != want {
							t.Fatalf("wrong %s: %v", key, r)
						}
					}
					suffix := "_direct"
					if enabled {
						suffix = "_fallback"
					}
					if kind == "vault404" {
						if r["vault_http_status"] != float64(404) || r["resolve_path"] != "vault"+suffix {
							t.Fatal(r)
						}
					} else {
						if _, ok := r["vault_http_status"]; ok {
							t.Fatal("invented HTTP status")
						}
						if r["resolve_path"] != "hcv"+suffix {
							t.Fatal(r)
						}
					}
					if kind == "fieldMissing" && r["read_reason"] != "field_missing" {
						t.Fatal(r)
					}
					if _, ok := r["field"]; ok {
						t.Fatal("batch attributed to an exact field")
					}
					if strings.Contains(r["msg"].(string), "private_key_jwt") {
						t.Fatal("ordinary reference claimed as PKJWT")
					}
				}
			})
		}
	}
}

func TestMissingStoredHandleIsNotVaultOrMemoryFailure(t *testing.T) {
	var logs bytes.Buffer
	reads := 0
	resolver, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		reads++
		return nil, backend.ErrNotFound
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, resolver, true)
	d.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	d.options.MemoryTokens = tokenregistry.New()
	req := stored(t, d, "TOKEN", "hcv:secret/data/team/output#token")
	_, err = d.DeleteCredential(t.Context(), &pb.DeleteCredentialRequest{Workspace: req.Workspace, ProviderId: req.ProviderId, Provider: req.Provider, CredentialKey: req.CredentialKey, Handle: req.Handle})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{req}})
	if status.Code(err) != codes.NotFound || reads != 0 {
		t.Fatal(err)
	}
	records := resolveRecords(t, &logs)
	if len(records) != 1 {
		t.Fatal(logs.String())
	}
	r := records[0]
	for key, want := range map[string]any{"input_phase": "stored_handle_lookup", "memory_binding": "not_checked", "fallback": false, "grpc_code": "NotFound"} {
		if r[key] != want {
			t.Fatal(r)
		}
	}
	if _, ok := r["vault_http_status"]; ok {
		t.Fatal("invented Vault response")
	}
}

func TestResolveDiagnosticsRejectWrongOwnerBeforeAnyLookup(t *testing.T) {
	var logs bytes.Buffer
	reads := 0
	r, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		reads++
		return nil, backend.ErrNotFound
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, r, true)
	d.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	d.options.MemoryTokens = tokenregistry.New()
	original := stored(t, d, "TOKEN", "hcv:secret/data/OWNER-LOCATOR-CANARY#key")
	refreshes := 0
	owner := tokenregistry.Owner{Workspace: original.Workspace, ProviderID: original.ProviderId, Provider: original.Provider, CredentialKey: original.CredentialKey}
	if err := d.options.MemoryTokens.Register(owner, "OWNER-PROFILE-CANARY", "fingerprint", "hcv:secret/data/OWNER-LOCATOR-CANARY#key", func(context.Context) (tokenregistry.Value, error) {
		refreshes++
		return tokenregistry.Value{}, errors.New("SECRET-ERROR-CANARY")
	}); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*pb.ResolveCredentialRequest){
		func(q *pb.ResolveCredentialRequest) { q.Workspace = "foreign" },
		func(q *pb.ResolveCredentialRequest) { q.ProviderId = "foreign" },
		func(q *pb.ResolveCredentialRequest) { q.Provider = "foreign" },
		func(q *pb.ResolveCredentialRequest) { q.CredentialKey = "foreign" },
	} {
		q := proto.Clone(original).(*pb.ResolveCredentialRequest)
		mutate(q)
		response, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{q}})
		if err == nil || response != nil || reads != 0 || refreshes != 0 || logs.Len() != 0 {
			t.Fatal("wrong owner disclosed or invoked stored binding")
		}
	}
}
