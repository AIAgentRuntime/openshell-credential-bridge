package privatejwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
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
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, nil, final.URL, http.StatusFound)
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
