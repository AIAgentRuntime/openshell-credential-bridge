package vault

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
)

func testConfig(t *testing.T, address string) config.Vault {
	t.Helper()
	jwt := filepath.Join(t.TempDir(), "jwt")
	if err := os.WriteFile(jwt, []byte("projected-jwt-one"), 0600); err != nil {
		t.Fatal(err)
	}
	return config.Vault{Address: address, Namespace: "engineering/team-a", Timeout: time.Second,
		Auth: config.Auth{Method: "kubernetes", Mount: "custom/kubernetes", Role: "tenant-role", JWTPath: jwt}}
}

func newClient(t *testing.T, cfg config.Vault) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.http.CloseIdleConnections)
	return c
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Error("fixture response failed")
	}
}

func authJSON(t *testing.T, w http.ResponseWriter, token string, ttl int, renewable bool) {
	t.Helper()
	writeJSON(t, w, 200, map[string]any{"auth": map[string]any{"client_token": token, "lease_duration": ttl, "renewable": renewable}})
}

func dataJSON(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	writeJSON(t, w, 200, map[string]any{"data": map[string]any{"data": map[string]any{"api_key": "fixture-value", "other": "unrequested-value"}, "metadata": map[string]any{"version": 1, "deletion_time": "", "destroyed": false}}})
}

func readOK(t *testing.T, c *Client) {
	t.Helper()
	data, err := c.Read(t.Context(), "platform/secret", "team/path")
	if err != nil {
		t.Fatal(err)
	}
	if data["api_key"] != "fixture-value" {
		t.Fatal("KV data was not returned")
	}
}

func TestSDKPathsNamespaceAndTokenReuse(t *testing.T) {
	var logins, reads atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/custom/kubernetes/login":
			if r.URL.RawQuery != "" {
				t.Error("unexpected login query")
			}
			if r.Header.Get("X-Vault-Namespace") != "engineering/team-a" {
				t.Error("namespace not applied to login")
			}
			if r.Method != "PUT" {
				t.Error("unexpected login method")
			}
			if r.Header.Get("X-Vault-Token") != "" {
				t.Error("login inherited a token")
			}
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error("invalid login body")
			}
			if payload["role"] != "tenant-role" || payload["jwt"] != "projected-jwt-one" {
				t.Error("wrong Kubernetes login identity")
			}
			logins.Add(1)
			authJSON(t, w, "vault-token-one", 3600, true)
		case "/v1/platform/secret/data/team/path":
			if r.URL.RawQuery != "" {
				t.Error("unexpected version or metadata query")
			}
			if r.Header.Get("X-Vault-Namespace") != "engineering/team-a" {
				t.Error("namespace not applied to KV read")
			}
			if r.Method != "GET" || r.Header.Get("X-Vault-Token") != "vault-token-one" {
				t.Error("incorrect authenticated KV read")
			}
			reads.Add(1)
			dataJSON(t, w)
		case "/v1/sys/health":
			if r.Header.Get("X-Vault-Namespace") != "" {
				t.Error("namespace applied to global health endpoint")
			}
			healthyJSON(t, w, false)
		default:
			t.Error("unexpected Vault endpoint")
			writeJSON(t, w, 400, map[string]any{"errors": []string{"unexpected"}})
		}
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	readOK(t, c)
	readOK(t, c)
	if _, err := c.maintain(t.Context(), t.Context(), nil, true); err != nil {
		t.Fatalf("health probe failed: %v", err)
	}
	if logins.Load() != 1 || reads.Load() != 2 {
		t.Fatal("token was not reused independently of secret reads")
	}
}

func TestEnvironmentCannotOverrideDeploymentIdentity(t *testing.T) {
	for key, value := range map[string]string{
		"VAULT_ADDR": "https://wrong.invalid", "VAULT_AGENT_ADDR": "http://wrong.invalid", "VAULT_TOKEN": "environment-root-token",
		"VAULT_NAMESPACE": "admin", "VAULT_SKIP_VERIFY": "true", "VAULT_MAX_RETRIES": "99", "VAULT_CLIENT_TIMEOUT": "1h",
		"VAULT_HEADERS":    `{"Authorization":"Bearer environment-root-token","X-Other":"inherited"}`,
		"VAULT_PROXY_ADDR": "http://127.0.0.1:1", "VAULT_HTTP_PROXY": "http://127.0.0.1:1",
		"VAULT_WRAP_TTL": "5m",
	} {
		t.Setenv(key, value)
	}
	var logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Other") != "" {
			t.Error("SDK environment headers were inherited")
		}
		if r.Header.Get("X-Vault-Namespace") != "engineering/team-a" {
			t.Error("SDK environment namespace was inherited")
		}
		if r.Header.Get("X-Vault-Wrap-TTL") != "" {
			t.Error("SDK environment response wrapping was inherited")
		}
		if strings.HasSuffix(r.URL.Path, "/login") {
			if r.Header.Get("X-Vault-Token") != "" {
				t.Error("environment token used for auth")
			}
			logins.Add(1)
			authJSON(t, w, "vault-token", 60, false)
		} else {
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	readOK(t, newClient(t, testConfig(t, s.URL)))
	if logins.Load() != 1 {
		t.Fatal("configured identity did not authenticate")
	}
}

func TestProjectedJWTRereadAfterTokenExpiry(t *testing.T) {
	var logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			n := logins.Add(1)
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error("invalid login payload")
			}
			want := "projected-jwt-one"
			if n == 2 {
				want = "projected-jwt-two"
			}
			if payload["jwt"] != want {
				t.Error("projected JWT was not reread")
			}
			authJSON(t, w, want, 60, false)
		} else {
			want := "projected-jwt-one"
			if logins.Load() == 2 {
				want = "projected-jwt-two"
			}
			if r.Header.Get("X-Vault-Token") != want {
				t.Error("expired token used")
			}
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	cfg := testConfig(t, s.URL)
	c := newClient(t, cfg)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	readOK(t, c)
	if err := os.WriteFile(cfg.Auth.JWTPath, []byte("projected-jwt-two"), 0600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	readOK(t, c)
	if logins.Load() != 2 {
		t.Fatal("expired nonrenewable token was not replaced")
	}
}

func TestOnDemandRenewalAndDeniedRenewalRelogin(t *testing.T) {
	for _, denied := range []bool{false, true} {
		name := "renewal"
		if denied {
			name = "renewal denied"
		}
		t.Run(name, func(t *testing.T) {
			var logins, renewals atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/login"):
					logins.Add(1)
					authJSON(t, w, "login-token", 60, true)
				case r.URL.Path == "/v1/auth/token/renew-self":
					if r.Method != "PUT" || r.Header.Get("X-Vault-Token") != "login-token" {
						t.Error("incorrect renewal request")
					}
					renewals.Add(1)
					if denied {
						writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
					} else {
						authJSON(t, w, "renewed-token", 120, true)
					}
				default:
					want := "login-token"
					if renewals.Load() > 0 && !denied {
						want = "renewed-token"
					}
					if r.Header.Get("X-Vault-Token") != want {
						t.Error("renewed token was not published")
					}
					dataJSON(t, w)
				}
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			c.now = func() time.Time { return now }
			readOK(t, c)
			now = now.Add(41 * time.Second)
			readOK(t, c)
			readOK(t, c)
			wantLogins := int32(1)
			if denied {
				wantLogins = 2
			}
			if renewals.Load() != 1 || logins.Load() != wantLogins {
				t.Fatal("renewal/relogin policy not respected")
			}
		})
	}
}

func TestRead403DoesNotRepeatedlyAuthenticate(t *testing.T) {
	cases := []struct {
		name, message string
		status        int
		recover       bool
		want          error
		logins, reads int32
	}{
		{"ACL forbidden", "permission denied", 403, false, backend.ErrForbidden, 1, 2},
		{"invalid token recovers", "invalid token", 403, true, nil, 2, 3},
		{"unauthorized recovers", "unauthorized", 401, true, nil, 2, 3},
		{"invalid token retries once", "invalid token", 403, false, backend.ErrForbidden, 2, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logins, reads atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/login") {
					logins.Add(1)
					authJSON(t, w, "token", 60, false)
					return
				}
				if r.URL.Path == "/v1/auth/token/lookup-self" {
					writeJSON(t, w, 200, map[string]any{"data": map[string]any{"ttl": 60}})
					return
				}
				reads.Add(1)
				if tc.recover && logins.Load() > 1 {
					dataJSON(t, w)
					return
				}
				writeJSON(t, w, tc.status, map[string]any{"errors": []string{tc.message}})
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			calls := 2
			if tc.name == "invalid token retries once" {
				calls = 1
			}
			for range calls {
				_, err := c.Read(t.Context(), "platform/secret", "team/path")
				if !errors.Is(err, tc.want) {
					t.Fatalf("unexpected classification: %v", err)
				}
			}
			if logins.Load() != tc.logins || reads.Load() != tc.reads {
				t.Fatal("unexpected repeated authentication or unbounded retry")
			}
		})
	}
}

func TestReadFailureClassificationAndRedaction(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   any
		want   error
	}{
		{"forbidden", 403, map[string]any{"errors": []string{"permission denied: accidental-secret"}}, backend.ErrForbidden},
		{"missing", 404, map[string]any{"errors": []string{"accidental-secret"}}, backend.ErrNotFound},
		{"deleted", 404, map[string]any{"data": map[string]any{"data": nil, "metadata": map[string]any{"deletion_time": "2026-01-01T00:00:00Z", "destroyed": false}}}, backend.ErrNotFound},
		{"destroyed", 200, map[string]any{"data": map[string]any{"data": nil, "metadata": map[string]any{"deletion_time": "", "destroyed": true}}}, backend.ErrNotFound},
		{"malformed data", 200, map[string]any{"data": map[string]any{"data": "accidental-secret"}}, backend.ErrInvalidData},
		{"bad gateway", 502, map[string]any{"errors": []string{"accidental-secret"}}, backend.ErrTransient},
		{"unavailable", 503, map[string]any{"errors": []string{"accidental-secret"}}, backend.ErrTransient},
		{"timeout", 504, map[string]any{"errors": []string{"accidental-secret"}}, backend.ErrTransient},
		{"sealed", 503, map[string]any{"errors": []string{"Vault is sealed: accidental-secret"}}, backend.ErrUnavailable},
		{"rate limit", 429, map[string]any{"errors": []string{"accidental-secret"}}, backend.ErrUnavailable},
		{"server error", 500, map[string]any{"errors": []string{"accidental-secret"}}, backend.ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/login") {
					authJSON(t, w, "token", 60, false)
					return
				}
				if r.URL.Path == "/v1/auth/token/lookup-self" {
					writeJSON(t, w, 200, map[string]any{"data": map[string]any{"ttl": 60}})
					return
				}
				reads.Add(1)
				writeJSON(t, w, tc.status, tc.body)
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			_, err := c.Read(t.Context(), "platform/secret", "team/path")
			if !errors.Is(err, tc.want) {
				t.Fatalf("unexpected classification: %v", err)
			}
			if strings.Contains(err.Error(), "accidental-secret") || strings.Contains(err.Error(), "team/path") {
				t.Fatal("SDK error was not redacted")
			}
			if reads.Load() != 1 {
				t.Fatal("SDK retried a failed request")
			}
		})
	}
}

func TestConcurrentAuthenticationAndWaiterCancellation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			if logins.Add(1) == 1 {
				close(entered)
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			authJSON(t, w, "token", 60, false)
		} else {
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	var wg sync.WaitGroup
	results := make(chan error, 16)
	wg.Go(func() { _, err := c.Read(t.Context(), "platform/secret", "team/path"); results <- err })
	<-entered
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Read(ctx, "platform/secret", "team/path"); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled waiter did not return promptly")
	}
	for range 15 {
		wg.Go(func() { _, err := c.Read(t.Context(), "platform/secret", "team/path"); results <- err })
	}
	close(release)
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if logins.Load() != 1 {
		t.Fatal("concurrent readers performed duplicate authentication")
	}
}

func TestCanceledAuthenticationCanBeRetried(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			if logins.Add(1) == 1 {
				close(entered)
				<-release
				return
			}
			authJSON(t, w, "token", 60, false)
		} else {
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	defer close(release)
	c := newClient(t, testConfig(t, s.URL))
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { _, err := c.Read(ctx, "platform/secret", "team/path"); result <- err }()
	<-entered
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("authentication did not preserve cancellation: %v", err)
	}
	readOK(t, c)
	if logins.Load() != 2 {
		t.Fatal("canceled authentication poisoned later reads")
	}
}

func TestRequestCancellationAndNetworkFailure(t *testing.T) {
	entered := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			authJSON(t, w, "token", 60, false)
			return
		}
		close(entered)
		<-r.Context().Done()
	}))
	c := newClient(t, testConfig(t, s.URL))
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { _, err := c.Read(ctx, "platform/secret", "team/path"); result <- err }()
	<-entered
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("KV read did not preserve cancellation: %v", err)
	}
	s.Close()
	_, err := c.Read(t.Context(), "platform/secret", "team/path")
	if !errors.Is(err, backend.ErrTransient) {
		t.Fatalf("connection failure not transient: %v", err)
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	_, err = c.Read(ctx, "platform/secret", "team/path")
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, backend.ErrTransient) {
		t.Fatal("caller deadline was not preserved")
	}
}

func TestTLSVerificationAndCustomCA(t *testing.T) {
	t.Setenv("VAULT_SKIP_VERIFY", "true")
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.HasSuffix(r.URL.Path, "/login") {
			authJSON(t, w, "token", 60, false)
		} else {
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	cfg := testConfig(t, s.URL)
	c := newClient(t, cfg)
	_, err := c.Read(t.Context(), "platform/secret", "team/path")
	if !errors.Is(err, backend.ErrTLS) || errors.Is(err, backend.ErrTransient) {
		t.Fatalf("untrusted certificate did not fail closed: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatal("unverified TLS reached Vault application")
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.CAFile = ca
	readOK(t, newClient(t, cfg))
	cfg.TLS.CAFile = filepath.Join(t.TempDir(), "missing-ca.pem")
	if _, err := New(cfg); !errors.Is(err, backend.ErrTLS) {
		t.Fatal("missing CA was accepted")
	}
	if err := os.WriteFile(ca, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.CAFile = ca
	if _, err := New(cfg); !errors.Is(err, backend.ErrTLS) {
		t.Fatal("malformed CA was accepted")
	}
}

func TestRedirectCannotLeakIdentity(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1); dataJSON(t, w) }))
	defer target.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			authJSON(t, w, "token", 60, false)
			return
		}
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	_, err := newClient(t, testConfig(t, s.URL)).Read(t.Context(), "platform/secret", "team/path")
	if err == nil || errors.Is(err, backend.ErrTransient) {
		t.Fatal("redirect was not rejected")
	}
	if leaked.Load() != 0 {
		t.Fatal("Vault identity was forwarded to a redirect destination")
	}
}

func TestAuthenticationFailuresAreRedacted(t *testing.T) {
	for _, status := range []int{403, 404, 200} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(t, w, status, map[string]any{"errors": []string{"accidental-secret"}})
			}))
			defer s.Close()
			_, err := newClient(t, testConfig(t, s.URL)).Read(t.Context(), "platform/secret", "team/path")
			if !errors.Is(err, backend.ErrUnauthenticated) {
				t.Fatalf("unexpected auth failure: %v", err)
			}
			if strings.Contains(err.Error(), "accidental-secret") {
				t.Fatal("authentication leaked response body")
			}
		})
	}
}

func TestReadRejectsUnsafePathsBeforeAuthentication(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); dataJSON(t, w) }))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	for _, path := range []string{"", "../token", "team/../token", "/team", "team//path", "team?version=1", "team%2Fpath", "team\\path"} {
		if _, err := c.Read(t.Context(), "secret", path); !errors.Is(err, backend.ErrInvalidData) {
			t.Fatal("unsafe KV path accepted")
		}
	}
	if requests.Load() != 0 {
		t.Fatal("unsafe path reached Vault")
	}
}

type observedContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func TestLiveAuthenticationWaiterSurvivesLeaderCancellation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			if logins.Add(1) == 1 {
				close(entered)
				<-release
				return
			}
			authJSON(t, w, "token", 60, false)
		} else {
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	defer close(release)
	c := newClient(t, testConfig(t, s.URL))
	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	defer cancelLeader()
	leader := make(chan error, 1)
	go func() { _, err := c.authenticate(leaderCtx, nil); leader <- err }()
	<-entered
	waiterCtx := &observedContext{Context: t.Context(), observed: make(chan struct{})}
	waiter := make(chan error, 1)
	go func() { _, err := c.authenticate(waiterCtx, nil); waiter <- err }()
	<-waiterCtx.observed
	cancelLeader()
	if err := <-leader; !errors.Is(err, context.Canceled) {
		t.Fatal("leader cancellation not preserved")
	}
	if err := <-waiter; err != nil {
		t.Fatalf("live waiter inherited leader cancellation: %v", err)
	}
	readOK(t, c)
	if logins.Load() != 2 {
		t.Fatal("live waiter did not replace canceled auth operation")
	}
}

func TestConfiguredTimeoutBoundsVaultRequest(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			authJSON(t, w, "token", 60, false)
			return
		}
		<-release
	}))
	defer s.Close()
	defer close(release)
	cfg := testConfig(t, s.URL)
	cfg.Timeout = 25 * time.Millisecond
	_, err := newClient(t, cfg).Read(t.Context(), "platform/secret", "team/path")
	if !errors.Is(err, backend.ErrTransient) || errors.Is(err, context.DeadlineExceeded) || t.Context().Err() != nil {
		t.Fatalf("local timeout was confused with caller deadline: %v", err)
	}
}

func TestEmptyOrMissingProjectedJWTDoesNotFallBack(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); authJSON(t, w, "token", 60, false) }))
	defer s.Close()
	cfg := testConfig(t, s.URL)
	if err := os.WriteFile(cfg.Auth.JWTPath, []byte(" \n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, cfg)
	if _, err := c.Read(t.Context(), "secret", "path"); !errors.Is(err, backend.ErrUnauthenticated) {
		t.Fatal("empty projected JWT was accepted")
	}
	if err := os.Remove(cfg.Auth.JWTPath); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(t.Context(), "secret", "path"); !errors.Is(err, backend.ErrUnauthenticated) {
		t.Fatal("missing projected JWT was accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("configured projected JWT fell back to another identity")
	}
}

func TestJWTSourceFailureDoesNotReadMountedFile(t *testing.T) {
	cfg := testConfig(t, "https://vault.invalid")
	if err := os.WriteFile(cfg.Auth.JWTPath, []byte("mounted-file-must-not-be-used"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg, WithJWTSource(func(context.Context) (string, error) {
		return "", errors.New("token request denied")
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.http.CloseIdleConnections)
	_, err = c.login(t.Context())
	var detail *diagnosticError
	if !errors.As(err, &detail) || detail.reason != "token_request_failed" || strings.Contains(err.Error(), "mounted-file-must-not-be-used") {
		t.Fatal(err)
	}
}

func TestGenericRevokedTokenRecoversWithoutBodyMarkers(t *testing.T) {
	var logins, lookups atomic.Int32
	var revoked atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/login"):
			logins.Add(1)
			revoked.Store(false)
			authJSON(t, w, "token", 3600, false)
		case r.URL.Path == "/v1/auth/token/lookup-self":
			lookups.Add(1)
			if revoked.Load() {
				writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
			} else {
				writeJSON(t, w, 200, map[string]any{"data": map[string]any{"ttl": 3600}})
			}
		default:
			if revoked.Load() {
				writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
			} else {
				dataJSON(t, w)
			}
		}
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	readOK(t, c)
	revoked.Store(true)
	readOK(t, c)
	revoked.Store(true)
	readOK(t, c)
	if logins.Load() != 3 || lookups.Load() != 2 {
		t.Fatal("generic token revocation was not recovered once per invalid token")
	}
}

func TestMissingLookupPolicyDoesNotRepeatedlyLogin(t *testing.T) {
	var logins, lookups, reads atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			logins.Add(1)
			authJSON(t, w, "token", 3600, false)
			return
		}
		if r.URL.Path == "/v1/auth/token/lookup-self" {
			lookups.Add(1)
		} else {
			reads.Add(1)
		}
		writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	for range 3 {
		_, err := c.Read(t.Context(), "platform/secret", "team/path")
		if !errors.Is(err, backend.ErrForbidden) || errors.Is(err, backend.ErrTransient) {
			t.Fatal("ACL denial did not fail closed")
		}
	}
	if logins.Load() != 2 || lookups.Load() != 2 || reads.Load() != 4 {
		t.Fatal("missing lookup policy caused repeated authentication")
	}
}

func TestUnavailableLookupCannotTurnACLFailureTransient(t *testing.T) {
	for _, status := range []int{404, 405, 500, 502, 503, 504} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var logins atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/login") {
					logins.Add(1)
					authJSON(t, w, "token", 3600, false)
					return
				}
				if r.URL.Path == "/v1/auth/token/lookup-self" {
					writeJSON(t, w, status, map[string]any{"errors": []string{"lookup unavailable"}})
					return
				}
				writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			for range 2 {
				_, err := c.Read(t.Context(), "platform/secret", "team/path")
				if !errors.Is(err, backend.ErrForbidden) || errors.Is(err, backend.ErrTransient) {
					t.Fatal("lookup failure enabled stale fallback for ACL denial")
				}
			}
			if logins.Load() != 1 {
				t.Fatal("unavailable lookup caused unnecessary authentication")
			}
		})
	}
}

func TestCallerDeadlineDuringVaultRequestIsNotTransient(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			authJSON(t, w, "token", 60, false)
			return
		}
		<-release
	}))
	defer s.Close()
	defer close(release)
	c := newClient(t, testConfig(t, s.URL))
	caller, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	_, err := c.Read(caller, "platform/secret", "team/path")
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, backend.ErrTransient) || caller.Err() == nil {
		t.Fatal("caller deadline was confused with Vault-local timeout")
	}
}

func TestFailedRecoveryCannotEnableStaleAfterAuthorizationDenial(t *testing.T) {
	cases := []struct {
		name        string
		failLogin   bool
		retryStatus int
		want        error
	}{
		{"reauth unavailable", true, 0, backend.ErrForbidden},
		{"retry unavailable", false, 503, backend.ErrForbidden},
		{"retry missing", false, 404, backend.ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logins, reads atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/login"):
					if logins.Add(1) == 2 && tc.failLogin {
						writeJSON(t, w, 503, map[string]any{"errors": []string{"temporarily unavailable"}})
						return
					}
					authJSON(t, w, "token", 3600, false)
				case r.URL.Path == "/v1/auth/token/lookup-self":
					writeJSON(t, w, 403, map[string]any{"errors": []string{"permission denied"}})
				default:
					status := tc.retryStatus
					if reads.Add(1) == 1 {
						status = 403
					}
					writeJSON(t, w, status, map[string]any{"errors": []string{"permission denied"}})
				}
			}))
			defer s.Close()
			c := newClient(t, testConfig(t, s.URL))
			data, err := c.Read(t.Context(), "platform/secret", "team/path")
			if !errors.Is(err, tc.want) || errors.Is(err, backend.ErrTransient) || data != nil {
				t.Fatalf("failed authorization recovery permitted stale fallback: %v", err)
			}
			wantReads := int32(2)
			if tc.failLogin {
				wantReads = 1
			}
			if logins.Load() != 2 || reads.Load() != wantReads {
				t.Fatal("expected bounded authorization recovery was not attempted")
			}
		})
	}
}
