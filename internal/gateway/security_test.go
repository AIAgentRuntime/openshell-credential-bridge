package gateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDialRejectsInsecureTarget(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Dial(context.Background(), Config{
		Target:          "http://gateway.example.com:443",
		BearerTokenFile: path,
		Timeout:         time.Second,
	}, "workspace")
	if err == nil || !errors.Is(err, ErrBinding) {
		t.Fatalf("error = %v, want ErrBinding", err)
	}
}

func TestReadBearerTokenRejectsControlCharacters(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("token\nwith-control"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := readBearerToken(path)
	if err == nil || !strings.Contains(err.Error(), "invalid gateway bearer token file") {
		t.Fatalf("error = %v", err)
	}
}
