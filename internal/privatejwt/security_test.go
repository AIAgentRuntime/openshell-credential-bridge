package privatejwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPMinterDisablesRedirects(t *testing.T) {
	keyPEM, _ := makeRSAKey(t)
	var finalCalls atomic.Int32
	final := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		finalCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "should-not-be-used", "expires_in": 60})
	}))
	defer final.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	}))
	defer redirect.Close()
	cfg := Config{
		TokenEndpoint: redirect.URL,
		ClientID:      "client",
		AssertionTTL:  120 * time.Second,
		TokenTimeout:  5 * time.Second,
	}
	minter, err := NewHTTPMinter(cfg, redirect.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := minter.Mint(context.Background(), keyPEM); err == nil {
		t.Fatal("redirect unexpectedly succeeded")
	}
	if finalCalls.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func makeRSAKey(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), key
}

func TestHTTPMinterUsesIssuerLifetimeNotUnsignedTokenClaims(t *testing.T) {
	key, _ := makeRSAKey(t)
	now := time.Unix(1700000000, 0)
	unsigned := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":9999999999}`)) + "."
	for _, accessToken := range []string{"opaque-access-token", unsigned} {
		t.Run(accessToken, func(t *testing.T) {
			lifetime := int64(30)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": accessToken, "expires_in": lifetime})
			}))
			defer server.Close()
			m, err := NewHTTPMinter(Config{TokenEndpoint: server.URL, ClientID: "client", AssertionTTL: 120 * time.Second, TokenTimeout: time.Second}, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			m.clock = func() time.Time { return now }
			token, err := m.Mint(t.Context(), key)
			if err != nil || token.AccessToken != accessToken || !token.ExpiresAt.Equal(now.Add(30*time.Second)) {
				t.Fatal("issuer lifetime not used", err)
			}
			lifetime = 0
			if _, err := m.Mint(t.Context(), key); err == nil {
				t.Fatal("unverified JWT supplied missing issuer expiry")
			}
		})
	}
}
