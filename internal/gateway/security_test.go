package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDialRejectsInsecureTarget(t *testing.T) {
	t.Parallel()
	_, err := Dial(context.Background(), Config{
		Target:     "http://gateway.example.com:443",
		ServerName: "gateway.example.com",
		Timeout:    time.Second,
	})
	if err == nil || !errors.Is(err, ErrBinding) {
		t.Fatalf("error = %v, want ErrBinding", err)
	}
}

func TestLoadRootsRejectsPrivateKeyMaterial(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := loadRoots(path)
	if err == nil || err.Error() != "gateway CA file must not contain private keys" {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadOperatorCertificateRequiresDedicatedClientIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPEM, keyPEM := testCertificate(t, "openshell-user", false)
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := loadOperatorCertificate(certPath, keyPath)
	if err == nil || err.Error() != "gateway client certificate must have exact OU=operator" {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadOperatorCertificateRequiresClientAuthUsage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPEM, keyPEM := testCertificate(t, "operator", true)
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := loadOperatorCertificate(certPath, keyPath)
	if err == nil || err.Error() != "gateway client certificate must allow client authentication" {
		t.Fatalf("error = %v", err)
	}
}

func testCertificate(t *testing.T, ou string, serverOnly bool) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bridge", OrganizationalUnit: []string{ou}},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if !serverOnly {
		template.ExtKeyUsage = nil
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}
