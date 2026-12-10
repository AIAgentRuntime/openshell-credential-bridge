package gormstore_test

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/storetest"
)

func TestObjectStoreContract(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) storage.ObjectStore {
		return openStore(t, filepath.Join(t.TempDir(), "credentials.db"), []byte("test verifier"), true)
	})
}

func TestEncryptedDatabaseRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "credentials ? data.db")
	const keyID = "test-key-v1"
	codec, err := crypto.New(bytes.Repeat([]byte{0x2e}, 32), keyID)
	if err != nil {
		t.Fatal(err)
	}
	verifier := codec.Tag("sqlite-key-verifier", keyID)
	s := openStore(t, path, verifier, true)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("database mode = %o, want 600", got)
	}

	const secret = "bridge-test-managed-secret-should-never-touch-disk"
	key := storage.Key{ObjectType: storage.TypeManaged, ID: "encrypted-id"}
	owner := storage.Owner{Workspace: "ws", ProviderID: "p-id", Provider: "p", CredentialKey: "token", ObjectID: "staged"}
	sealed, err := codec.Seal(key, owner, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(t.Context(), storage.Write{
		Object:    storage.Object{Key: key, Owner: owner, Payload: sealed},
		Condition: storage.Condition{MustCreate: true},
	}); err != nil {
		t.Fatal(err)
	}
	assertNoPlaintext(t, path, secret)
	assertNoPlaintext(t, path+"-wal", secret)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoPlaintext(t, path, secret)

	wrongKey, err := crypto.New(bytes.Repeat([]byte{0xb2}, 32), keyID)
	if err != nil {
		t.Fatal(err)
	}
	wrongVerifier := wrongKey.Tag("sqlite-key-verifier", keyID)
	for _, initialize := range []bool{false, true} {
		assertUnavailable(t, path, wrongVerifier, initialize)
	}

	// An explicit initialization against a valid existing database is also
	// non-destructive; it does not reset the objects or their key verifier.
	initializer := openStore(t, path, verifier, true)
	if err := initializer.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path, verifier, false)
	object, err := reopened.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if object.Owner != owner || object.ResourceVersion != 1 {
		t.Fatalf("restart changed owner or version: owner=%v version=%d", object.Owner, object.ResourceVersion)
	}
	value, err := codec.Open(object.Key, object.Owner, object.Payload)
	if err != nil || value != secret {
		t.Fatalf("credential did not survive restart: %v", err)
	}
}

func TestStartupRejectsMissingOrInvalidDatabase(t *testing.T) {
	t.Parallel()
	verifier := []byte("test verifier")
	t.Run("missing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		assertUnavailable(t, path, verifier, false)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("normal startup created a replacement database: %v", err)
		}
	})
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "empty"},
		{name: "corrupt", data: []byte("invalid SQLite data that must not be overwritten")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "existing.db")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			assertUnavailable(t, path, verifier, false)
			assertUnavailable(t, path, verifier, true)
			actual, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, tc.data) {
				t.Fatal("startup modified the invalid database")
			}
		})
	}

	t.Run("unsupported schema", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "version.db")
		s := openStore(t, path, verifier, true)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.ExecContext(t.Context(), `UPDATE bridge_metadata SET schema_version = 999`); err != nil {
			t.Fatal(err)
		}
		assertUnavailable(t, path, verifier, true)
		assertUnavailable(t, path, verifier, false)
	})
}

func openStore(t *testing.T, path string, verifier []byte, initialize bool) *gormstore.Store {
	t.Helper()
	s, err := gormstore.Open(t.Context(), path, verifier, initialize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func assertUnavailable(t *testing.T, path string, verifier []byte, initialize bool) {
	t.Helper()
	s, err := gormstore.Open(t.Context(), path, verifier, initialize)
	if !errors.Is(err, storage.ErrUnavailable) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("open invalid database (initialize=%v) = %v, want unavailable", initialize, err)
	}
}

func assertNoPlaintext(t *testing.T, path, secret string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(secret)) {
		t.Fatalf("plaintext credential present in %s", filepath.Base(path))
	}
}
