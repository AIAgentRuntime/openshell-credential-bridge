package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	ext "github.com/AIAgentRuntime/openshell-credential-bridge/gen/extension/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestPrivateJWTGatewayUnavailableStillServesUDS(t *testing.T) {
	cfg := privateJWTUnreachableConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewJSONHandler(&logBuffer{}, nil))) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("driver did not stop")
		}
	}()
	eventually(t, func() bool {
		probe, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer stop()
		return server.Probe(probe, cfg.Server.SocketPath) == nil
	})
	conn, err := grpc.NewClient("unix://"+cfg.Server.SocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	resp, err := pb.NewCredentialDriverClient(conn).GetCapabilities(t.Context(), &pb.GetCredentialDriverCapabilitiesRequest{
		Gateway: &ext.PeerMetadata{
			ProtocolVersion:       &ext.ProtocolVersion{Major: 1},
			ImplementationName:    "openshell/gateway",
			ImplementationVersion: "0.1.11",
			SupportedCapabilities: []string{"openshell.credentials.contract"},
			RequiredCapabilities:  []string{"openshell.credentials.contract"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetDriverName() != driver.Name {
		t.Fatalf("driver name = %q", resp.GetDriverName())
	}
}

func privateJWTUnreachableConfig(t *testing.T) config.Config {
	t.Helper()
	dir, err := os.MkdirTemp("", "hcv-pjwt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	caPEM, caKeyPEM := issueTestCert(t, "ca", true, nil, nil)
	clientPEM, clientKeyPEM := issueTestCert(t, "bridge", false, mustParseCert(t, caPEM), mustParseKey(t, caKeyPEM))
	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	kek := filepath.Join(dir, "kek")
	mappedKey := filepath.Join(dir, "rsa.pem")
	mappedToken := filepath.Join(dir, "token")
	writeFile(t, kek, bytes.Repeat([]byte{1}, 32))
	writeFile(t, caFile, caPEM)
	writeFile(t, certFile, clientPEM)
	writeFile(t, keyFile, clientKeyPEM)
	writeFile(t, mappedKey, []byte("placeholder-key\n"))
	writeFile(t, mappedToken, []byte("placeholder-token\n"))
	path := filepath.Join(dir, "config.yaml")
	text := fmt.Sprintf(`reader:
  backend: files
  files:
    mountRoots: [%s]
    mappings:
      - {mount: secret, path: keys/service, key: private_key, file: %s}
      - {mount: secret, path: tokens/service, key: access_token, file: %s}
vault:
  allowedPrefixes:
    - {mount: secret, prefix: keys/}
    - {mount: secret, prefix: tokens/}
server:
  socketPath: %s
  metricsAddress: ""
cache:
  ttl: 1h
  maxEntries: 8
storage:
  sqlite: {path: %s}
  encryption: {kekFile: %s}
gateway:
  target: https://127.0.0.1:1
  caFile: %s
  clientCertFile: %s
  clientKeyFile: %s
  serverName: openshell-gateway
  timeout: 100ms
privateKeyJWT:
  gatewayCredentialDriver: credential-bridge
  gatewayCredentialRuntime: true
  providerPollInterval: 1h
  profiles:
    - profileID: profile
      registrationID: service-auth
      source: files
      privateKeyRef: hcv:secret/data/keys/service#private_key
      tokenEndpoint: https://issuer.example.com/token
      clientID: service-client
      audience: https://issuer.example.com/token
      credentialKey: ACCESS_TOKEN
      accessTokenRef: hcv:secret/data/tokens/service#access_token
      assertionTTL: 120s
      refreshBefore: 60s
      sourcePollInterval: 60s
      tokenTimeout: 5s
`, dir, mappedKey, mappedToken, filepath.Join(dir, "driver.sock"), filepath.Join(dir, "db"), kek, caFile, certFile, keyFile)
	writeFile(t, path, []byte(text))
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	db, _, err := openStorage(t.Context(), cfg.Storage, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func issueTestCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *rsa.PrivateKey) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
		parent = template
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func mustParseCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func mustParseKey(t *testing.T, pemBytes []byte) *rsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
