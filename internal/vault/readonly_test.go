package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/kubejwt"
)

// Keep the SDK, request instrumentation and lifecycle intact. Only replace
// the network exchange so no Vault credentials or listening port are needed.
type readOnlyEndpoint http.HandlerFunc

func (h readOnlyEndpoint) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	w := httptest.NewRecorder()
	h(w, r)
	resp := w.Result()
	resp.Request = r
	return resp, nil
}

func TestKubernetesReadOnlyRole(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		name := "health_allowed"
		if blocked {
			name = "health_blocked"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("VAULT_TOKEN", "unused-environment-token")
			cfg := testConfig(t, "https://vault.invalid")
			c := newClient(t, cfg)
			now := time.Now()
			c.now = func() time.Time { return now }
			var logins, reads, renewals, lookups, probes int
			jwt, token := "projected-jwt-one", ""
			transport := c.http.Transport.(*observedTransport).base
			transport.ForceAttemptHTTP2 = false
			transport.RegisterProtocol("https", readOnlyEndpoint(func(w http.ResponseWriter, r *http.Request) {
				deny := func() {
					writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
				}
				route := r.Method + " " + r.URL.Path
				if route == "GET /v1/sys/health" {
					probes++
					if r.Header.Get("X-Vault-Namespace") != "" {
						t.Error("health must target the root namespace")
					}
					if blocked {
						deny()
					} else {
						healthyJSON(t, w, false)
					}
					return
				}
				if r.Header.Get("X-Vault-Namespace") != cfg.Namespace {
					t.Error("wrong enterprise namespace")
				}
				if route == "PUT /v1/auth/custom/kubernetes/login" {
					var body map[string]string
					if r.Header.Get("X-Vault-Token") != "" || json.NewDecoder(r.Body).Decode(&body) != nil ||
						body["jwt"] != jwt || body["role"] != cfg.Auth.Role {
						t.Error("expected only the configured Kubernetes identity")
						deny()
						return
					}
					logins++
					token = fmt.Sprintf("session-%d", logins)
					authJSON(t, w, token, 60, true)
					return
				}
				if r.Header.Get("X-Vault-Token") != token {
					t.Error("wrong session")
					deny()
					return
				}
				switch route {
				case "GET /v1/platform/secret/data/team/path":
					reads++
					dataJSON(t, w)
					return
				case "GET /v1/platform/secret/data/other/path":
					// Explicitly outside the role's policy.
				case "PUT /v1/auth/token/renew-self":
					renewals++
				case "GET /v1/auth/token/lookup-self":
					lookups++
				default:
					t.Errorf("unexpected Vault request %s", route)
				}
				deny()
			}))
			ctx := t.Context()
			if err := c.Check(ctx); err != nil {
				t.Fatal(err)
			}
			_, probeErr := c.maintain(ctx, ctx, nil, true)
			if probes != 1 {
				t.Fatal("missing worker probe")
			}
			if blocked {
				_, err := c.Read(ctx, "platform/secret", "team/path")
				if probeErr == nil || err == nil || reads != 0 {
					t.Fatal("expected a failed health probe to block reads during cooldown")
				}
				return
			}
			if probeErr != nil {
				t.Fatal(probeErr)
			}
			verifyReadOnlyFields(t, c, backend.Reference{Mount: "platform/secret", Path: "team/path", Key: "api_key"},
				backend.Reference{Mount: "platform/secret", Path: "other/path", Key: "api_key"})
			beforeRenewal := logins
			jwt = "projected-jwt-two"
			if err := os.WriteFile(cfg.Auth.JWTPath, []byte(jwt), 0600); err != nil {
				t.Fatal(err)
			}
			now = now.Add(41 * time.Second)
			readOK(t, c)
			if renewals != 1 || logins != beforeRenewal+1 {
				t.Fatal("renewal denial must lead to a fresh Kubernetes login")
			}
			data, err := c.Read(ctx, "platform/secret", "other/path")
			if !errors.Is(err, backend.ErrForbidden) || data != nil || lookups == 0 {
				t.Fatal("expected ACL rejection despite unavailable lookup-self")
			}
			readOK(t, c)
		})
	}
}

// Both canaries reach the selected role so a local Bridge restriction cannot
// masquerade as a successful Vault document-isolation check.
func verifyReadOnlyFields(t *testing.T, c *Client, allowed, denied backend.Reference) {
	t.Helper()
	resolver, err := cache.New(c, c.cfg.Namespace, cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	values, err := resolver.Resolve(t.Context(), []backend.Reference{allowed})
	if err != nil || len(values) != 1 || values[0] == "" {
		t.Fatal("uncached field resolution failed")
	}
	data, err := c.Read(t.Context(), denied.Mount, denied.Path)
	if !errors.Is(err, backend.ErrForbidden) || data != nil {
		t.Fatal("expected explicit Vault denial for the negative control")
	}
}

// Run only with an approved, mounted deployment config and synthetic canaries.
func TestLiveKubernetesReadOnlyRole(t *testing.T) {
	path := os.Getenv("OCB_LIVE_CONFIG")
	if path == "" {
		t.Skip("requires mounted OCB_LIVE_CONFIG")
	}
	cfg, err := config.Load(path)
	if err != nil || !cfg.Broker.Enabled {
		t.Fatal("expected an explicit workspace Broker configuration")
	}
	workspace := os.Getenv("OCB_LIVE_WORKSPACE")
	if workspace == "" {
		t.Fatal("OCB_LIVE_WORKSPACE required")
	}
	binding, ok := cfg.Broker.Bindings[workspace]
	if !ok {
		t.Fatal("workspace Broker binding required")
	}
	cfg.Vault.Auth.Role = binding.Role
	issuer, err := kubejwt.New(cfg.Broker.Audience)
	if err != nil {
		t.Fatal("Broker TokenRequest caller unavailable")
	}
	ref := func(name string) backend.Reference {
		r, err := hcv.ParseReference(os.Getenv(name))
		if err != nil {
			t.Fatalf("%s must be a canonical HCV locator", name)
		}
		return r
	}
	allowed, denied := ref("OCB_LIVE_ALLOW"), ref("OCB_LIVE_DENY")
	if allowed.Mount == denied.Mount && allowed.Path == denied.Path {
		t.Fatal("canaries must use distinct documents")
	}
	c, err := New(cfg.Vault, WithJWTSource(func(ctx context.Context) (string, error) { return issuer.Token(ctx, workspace, binding.SA) }))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(t.Context()); err != nil {
		t.Fatalf("Kubernetes login failed: %v", err)
	}
	if _, err := c.maintain(t.Context(), t.Context(), nil, true); err != nil {
		t.Fatalf("worker health check failed: %v", err)
	}
	verifyReadOnlyFields(t, c, allowed, denied)
}

func TestDelegatedJWTReauthentication(t *testing.T) {
	cfg := testConfig(t, "https://vault.invalid")
	now := time.Now()
	requests, logins := 0, 0
	c, err := New(cfg, WithJWTSource(func(context.Context) (string, error) {
		requests++
		if requests > 2 {
			return "", errors.New("sensitive failure")
		}
		return fmt.Sprintf("delegated-%d", requests), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return now }
	transport := c.http.Transport.(*observedTransport).base
	transport.ForceAttemptHTTP2 = false
	transport.RegisterProtocol("https", readOnlyEndpoint(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/custom/kubernetes/login" {
			t.Fatal("unexpected path including renew-self")
		}
		var body map[string]string
		logins++
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["jwt"] != fmt.Sprintf("delegated-%d", logins) {
			t.Fatal("unexpected login identity")
		}
		authJSON(t, w, "session", 3600, true)
	}))
	for range 2 {
		if err := c.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		now = now.Add(10 * time.Minute)
	}
	if err := c.Check(t.Context()); !errors.Is(err, backend.ErrUnauthenticated) || strings.Contains(err.Error(), "sensitive") {
		t.Fatal("delegation failure did not fail closed")
	}
	if requests != 3 || logins != 2 {
		t.Fatal("unexpected fallback to local credentials")
	}
}
