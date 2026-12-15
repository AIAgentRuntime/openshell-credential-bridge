package privatejwt

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/mountedfile"
)

func TestHTTPMinterSelfSignedRequiresInsecureSkipVerify(t *testing.T) {
	keyPEM, priv := makeRSAKey(t)
	var gotForm atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotForm.Store(string(body))
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-a", "expires_in": 60})
	}))
	defer server.Close()
	cfg := Config{TokenEndpoint: server.URL, ClientID: "client", AssertionTTL: 120 * time.Second, TokenTimeout: 5 * time.Second}
	secure, err := NewHTTPMinter(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer secure.Close()
	if _, err := secure.Mint(context.Background(), keyPEM); err == nil {
		t.Fatal("default TLS verification unexpectedly accepted a self-signed endpoint")
	}
	cfg.InsecureSkipVerify = true
	insecure, err := NewHTTPMinter(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer insecure.Close()
	token, err := insecure.Mint(context.Background(), keyPEM)
	if err != nil || token.AccessToken != "tok-a" {
		t.Fatalf("insecure mint = %#v err=%v", token, err)
	}
	form, _ := gotForm.Load().(string)
	values, err := url.ParseQuery(form)
	if err != nil {
		t.Fatal(err)
	}
	if values.Get("grant_type") != "client_credentials" || values.Get("client_assertion_type") != clientAssertionType {
		t.Fatalf("form = %q", form)
	}
	verifyRS256(t, values.Get("client_assertion"), priv)
}

func TestHTTPMinterTrustedCASucceedsWithVerifyEnabled(t *testing.T) {
	keyPEM, _ := makeRSAKey(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-b", "expires_in": 60})
	}))
	defer server.Close()
	cfg := Config{TokenEndpoint: server.URL, ClientID: "client", AssertionTTL: 120 * time.Second, TokenTimeout: 5 * time.Second}
	minter, err := NewHTTPMinter(cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer minter.Close()
	token, err := minter.Mint(context.Background(), keyPEM)
	if err != nil || token.AccessToken != "tok-b" {
		t.Fatalf("trusted mint = %#v err=%v", token, err)
	}
}

func TestHTTPMinterInsecureSkipVerifyDoesNotMutateDefaultTransportOrSibling(t *testing.T) {
	keyPEM, _ := makeRSAKey(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-c", "expires_in": 60})
	}))
	defer server.Close()
	defaultTransport := http.DefaultTransport
	cfg := Config{TokenEndpoint: server.URL, ClientID: "client", AssertionTTL: 120 * time.Second, TokenTimeout: 5 * time.Second, InsecureSkipVerify: true}
	insecure, err := NewHTTPMinter(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer insecure.Close()
	cfg.InsecureSkipVerify = false
	secure, err := NewHTTPMinter(cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer secure.Close()
	if insecure.http.Transport == secure.http.Transport || insecure.http.Transport == http.DefaultTransport {
		t.Fatal("token HTTP transports were shared")
	}
	if _, err := insecure.Mint(context.Background(), keyPEM); err != nil {
		t.Fatal(err)
	}
	if http.DefaultTransport != defaultTransport {
		t.Fatal("http.DefaultTransport was replaced")
	}
	if transport, ok := http.DefaultTransport.(*http.Transport); ok && transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("http.DefaultTransport TLS verification was mutated")
	}
	if _, err := secure.Mint(context.Background(), keyPEM); err != nil {
		t.Fatal(err)
	}
}

func TestFilesSourceSelfSignedTokenEndpointHonorsInsecureSkipVerify(t *testing.T) {
	keyPEM, _ := makeRSAKey(t)
	root := t.TempDir()
	keyFile := filepath.Join(root, "private_key")
	if err := os.WriteFile(keyFile, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := mountedfile.New(config.FilesReader{
		MountRoots: []string{root},
		Mappings:   []config.FileMapping{{Mount: "secret", Path: "keys/service", Key: "private_key", File: keyFile}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ref, err := hcv.ParseReference("hcv:secret/data/keys/service#private_key")
	if err != nil {
		t.Fatal(err)
	}
	pem, err := reader.ReadField(context.Background(), ref)
	if err != nil || pem != keyPEM {
		t.Fatalf("mapped file read = %q err=%v", pem, err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-files", "expires_in": 60})
	}))
	defer server.Close()
	cfg := Config{TokenEndpoint: server.URL, ClientID: "client", AssertionTTL: 120 * time.Second, TokenTimeout: 5 * time.Second}
	secure, err := NewHTTPMinter(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer secure.Close()
	if _, err := secure.Mint(context.Background(), pem); err == nil {
		t.Fatal("files source default TLS unexpectedly succeeded")
	}
	cfg.InsecureSkipVerify = true
	insecure, err := NewHTTPMinter(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer insecure.Close()
	token, err := insecure.Mint(context.Background(), pem)
	if err != nil || token.AccessToken != "tok-files" {
		t.Fatalf("files source insecure mint = %#v err=%v", token, err)
	}
}

func verifyRS256(t *testing.T, assertion string, key *rsa.PrivateKey) {
	t.Helper()
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatalf("assertion = %q", assertion)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("RS256 verify: %v", err)
	}
}
