package kubejwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testAudience = "test-audience"

// newTestCertPair returns a server certificate for 127.0.0.1 signed by a fresh
// throwaway CA, plus the CA PEM bundle.
func newTestCertPair(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kubejwt-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "kubejwt-test-api"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"kubernetes.default.svc"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}, caPEM
}

// startTestAPIServer starts a TLS test server with the given handler and
// returns it together with the PEM of the CA that signed its certificate.
func startTestAPIServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, []byte) {
	t.Helper()
	srvCert, caPEM := newTestCertPair(t)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, caPEM
}

// startTestAPIStatus starts a server that always answers with the given status
// and body.
func startTestAPIStatus(t *testing.T, status int, body string) (*httptest.Server, []byte) {
	t.Helper()
	return startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
}

// newTestClient wires New() against a local TLS test server by overriding the
// CA and caller-token mount paths and the service environment. It returns the
// client and the path of the writable caller-token file.
func newTestClient(t *testing.T, srv *httptest.Server, caPEM []byte) (*Client, string) {
	t.Helper()
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("caller-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	host, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", port)

	origCA, origToken := caCertFile, callerTokenFile
	t.Cleanup(func() { caCertFile, callerTokenFile = origCA, origToken })
	caCertFile, callerTokenFile = caPath, tokenPath

	c, err := New(testAudience)
	if err != nil {
		t.Fatal(err)
	}
	return c, tokenPath
}

func tokenResponseJSON(token string, exp time.Time) string {
	body, _ := json.Marshal(map[string]any{
		"status": map[string]any{
			"token":               token,
			"expirationTimestamp": exp.Format(time.RFC3339),
			"audiences":           []string{testAudience},
		},
	})
	return string(body)
}

// --- success and rotation -------------------------------------------------------

type recordedRequest struct {
	method      string
	path        string
	auth        string
	contentType string
	body        tokenRequest
}

func TestTokenSuccess(t *testing.T) {
	var got recordedRequest
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = json.Unmarshal(body, &got.body)
		got.method, got.path = r.Method, r.URL.Path
		got.auth = r.Header.Get("Authorization")
		got.contentType = r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, tokenResponseJSON("issued.jwt.token", time.Now().Add(15*time.Minute)))
	})
	c, _ := newTestClient(t, srv, caPEM)

	tok, err := c.Token(context.Background(), "kube-system", "worker")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != "issued.jwt.token" {
		t.Errorf("token = %q", tok)
	}
	if got.method != http.MethodPost {
		t.Errorf("method = %q", got.method)
	}
	if want := "/api/v1/namespaces/kube-system/serviceaccounts/worker/token"; got.path != want {
		t.Errorf("path = %q, want %q", got.path, want)
	}
	if got.auth != "Bearer caller-token" {
		t.Errorf("auth = %q", got.auth)
	}
	if got.contentType != "application/json" {
		t.Errorf("content-type = %q", got.contentType)
	}
	if got.body.APIVersion != "authentication.k8s.io/v1" || got.body.Kind != "TokenRequest" {
		t.Errorf("body = %+v", got.body)
	}
	if len(got.body.Spec.Audiences) != 1 || got.body.Spec.Audiences[0] != testAudience {
		t.Errorf("audiences = %v", got.body.Spec.Audiences)
	}
	if got.body.Spec.ExpirationSeconds != 900 {
		t.Errorf("expirationSeconds = %d", got.body.Spec.ExpirationSeconds)
	}
}

func TestTokenAllowsSubdomainServiceAccount(t *testing.T) {
	var path string
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, tokenResponseJSON("tok", time.Now().Add(15*time.Minute)))
	})
	c, _ := newTestClient(t, srv, caPEM)

	if _, err := c.Token(context.Background(), "ns", "system.service.account"); err != nil {
		t.Fatal(err)
	}
	if want := "/api/v1/namespaces/ns/serviceaccounts/system.service.account/token"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
}

func TestTokenReloadsCallerTokenEveryCall(t *testing.T) {
	var auths []string
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, tokenResponseJSON("tok", time.Now().Add(15*time.Minute)))
	})
	c, tokenPath := newTestClient(t, srv, caPEM)

	if _, err := c.Token(context.Background(), "ns1", "sa1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("rotated-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Token(context.Background(), "ns1", "sa1"); err != nil {
		t.Fatal(err)
	}
	if len(auths) != 2 || auths[0] != "Bearer caller-token" || auths[1] != "Bearer rotated-token" {
		t.Errorf("auths = %v", auths)
	}
}

// --- error paths ------------------------------------------------------------------

func TestTokenForbidden(t *testing.T) {
	srv, caPEM := startTestAPIStatus(t, http.StatusForbidden, "cluster-internal-secret")
	c, _ := newTestClient(t, srv, caPEM)

	_, err := c.Token(context.Background(), "ns1", "sa1")
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
	if strings.Contains(err.Error(), "cluster-internal-secret") {
		t.Errorf("error leaks response body: %v", err)
	}
}

func TestTokenServerOtherErrorIsGeneric(t *testing.T) {
	srv, caPEM := startTestAPIStatus(t, http.StatusInternalServerError, "internal-detail")
	c, _ := newTestClient(t, srv, caPEM)

	_, err := c.Token(context.Background(), "ns1", "sa1")
	if err == nil || errors.Is(err, ErrForbidden) {
		t.Fatalf("err = %v, want generic error", err)
	}
	if strings.Contains(err.Error(), "internal-detail") {
		t.Errorf("error leaks response body: %v", err)
	}
}

func TestTokenInvalidIdentities(t *testing.T) {
	hits := 0
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	})
	c, _ := newTestClient(t, srv, caPEM)

	cases := []struct{ namespace, sa string }{
		{"", "sa"},
		{"Default", "sa"},
		{"a_b", "sa"},
		{"-sa", "sa"},
		{"sa-", "sa"},
		{"ns.name", "sa"}, // namespace must be a DNS label, not a subdomain
		{strings.Repeat("a", 64), "sa"},
		{"ns", ""},
		{"ns", "Sa"},
		{"ns", "a..b"},
		{"ns", ".a"},
		{"ns", "a."},
		{"ns", "a b"},
		{"ns", strings.Repeat("a", 254)},
	}
	for _, tc := range cases {
		_, err := c.Token(context.Background(), tc.namespace, tc.sa)
		if !errors.Is(err, ErrInvalidIdentity) {
			t.Errorf("Token(%q, %q): err = %v, want ErrInvalidIdentity", tc.namespace, tc.sa, err)
		}
	}
	if hits != 0 {
		t.Errorf("server was called %d times for invalid identities", hits)
	}
}

func TestTokenRejectsBadCallerTokenFile(t *testing.T) {
	hits := 0
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
	})
	c, tokenPath := newTestClient(t, srv, caPEM)

	for _, content := range []string{"", "  \n", "tok en", "tok\nwith space"} {
		if err := os.WriteFile(tokenPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Token(context.Background(), "ns", "sa"); err == nil {
			t.Errorf("content %q: expected error", content)
		}
	}
	if hits != 0 {
		t.Errorf("server was called %d times for invalid caller tokens", hits)
	}
}

func TestTokenRejectsBadResponses(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"expired", `{"status":{"token":"tok","expirationTimestamp":"` + time.Now().Add(-time.Hour).Format(time.RFC3339) + `"}}`},
		{"empty token", `{"status":{"token":"","expirationTimestamp":"` + time.Now().Add(time.Hour).Format(time.RFC3339) + `"}}`},
		{"token with whitespace", `{"status":{"token":"bad token","expirationTimestamp":"` + time.Now().Add(time.Hour).Format(time.RFC3339) + `"}}`},
		{"missing expiration", `{"status":{"token":"tok"}}`},
		{"not json", `nope`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, caPEM := startTestAPIStatus(t, http.StatusOK, tc.body)
			c, _ := newTestClient(t, srv, caPEM)
			if _, err := c.Token(context.Background(), "ns", "sa"); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestTokenDoesNotFollowRedirects(t *testing.T) {
	hits := 0
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "https://evil.example.invalid/steal", http.StatusFound)
	})
	c, _ := newTestClient(t, srv, caPEM)

	if _, err := c.Token(context.Background(), "ns", "sa"); err == nil {
		t.Fatal("expected error on redirect")
	}
	if hits != 1 {
		t.Errorf("handler hit %d times, redirect must not be followed", hits)
	}
}

func TestTokenRejectsOversizedResponse(t *testing.T) {
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write(make([]byte, maxResponseBytes+10))
	})
	c, _ := newTestClient(t, srv, caPEM)

	_, err := c.Token(context.Background(), "ns", "sa")
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v, want too-large error", err)
	}
}

func TestTokenCancelledContext(t *testing.T) {
	srv, caPEM := startTestAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	c, _ := newTestClient(t, srv, caPEM)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Token(ctx, "ns", "sa"); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

// --- New() validation ----------------------------------------------------------------

func TestNewValidation(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")

	t.Run("missing audience", func(t *testing.T) {
		if _, err := New(""); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("missing host", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		if _, err := New(testAudience); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("host with path", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1/x")
		if _, err := New(testAudience); err == nil {
			t.Fatal("expected error")
		}
	})
	for _, port := range []string{"abc", "0", "70000", "-1"} {
		t.Run("invalid port "+port, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
			t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", port)
			if _, err := New(testAudience); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	t.Run("missing CA file", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
		t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", "6443")
		orig := caCertFile
		t.Cleanup(func() { caCertFile = orig })
		caCertFile = filepath.Join(dir, "does-not-exist.crt")
		if _, err := New(testAudience); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("invalid CA content", func(t *testing.T) {
		if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
		t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", "6443")
		orig := caCertFile
		t.Cleanup(func() { caCertFile = orig })
		caCertFile = caPath
		if _, err := New(testAudience); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("default port", func(t *testing.T) {
		_, caPEM := newTestCertPair(t)
		if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
		t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", "")
		orig := caCertFile
		t.Cleanup(func() { caCertFile = orig })
		caCertFile = caPath
		c, err := New(testAudience)
		if err != nil {
			t.Fatal(err)
		}
		if want := "https://10.0.0.1:443"; c.baseURL != want {
			t.Errorf("baseURL = %q, want %q", c.baseURL, want)
		}
	})
}

func TestDNSValidation(t *testing.T) {
	if !validDNSLabel("abc-1") || validDNSLabel("") || validDNSLabel("A") || validDNSLabel("-a") || validDNSLabel("a-") || validDNSLabel(strings.Repeat("a", 64)) {
		t.Error("validDNSLabel mismatch")
	}
	if !validDNSSubdomain("system.service.account") || validDNSSubdomain("a..b") || validDNSSubdomain(".a") || validDNSSubdomain("a.") || validDNSSubdomain("") {
		t.Error("validDNSSubdomain mismatch")
	}
}
