//go:build integration

package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"gorm.io/gorm"
)

func TestPostgresRuntimeUsesStartupSchemaAfterSearchPathChange(t *testing.T) {
	base := os.Getenv("POSTGRES_TEST_DSN")
	if base == "" {
		t.Skip("POSTGRES_TEST_DSN is not set")
	}
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	primary := fmt.Sprintf("schema_primary_%d", time.Now().UnixNano())
	fallback := primary + "_old"
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{primary, fallback} {
		if _, err := admin.ExecContext(t.Context(), `CREATE SCHEMA `+schema); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, `DROP SCHEMA `+primary+` CASCADE`); err != nil {
			t.Errorf("drop primary schema: %v", err)
		}
		if _, err := admin.ExecContext(ctx, `DROP SCHEMA `+fallback+` CASCADE`); err != nil {
			t.Errorf("drop fallback schema: %v", err)
		}
		if err := admin.Close(); err != nil {
			t.Errorf("close admin pool: %v", err)
		}
	})
	query := parsed.Query()
	query.Set("search_path", primary)
	parsed.RawQuery = query.Encode()
	primaryDSN := parsed.String()
	store, err := OpenPostgres(t.Context(), primaryDSN, []byte("primary verifier"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key := storage.Key{ObjectType: storage.TypeManaged, ID: "schema-bound"}
	owner := storage.Owner{Workspace: "w", ProviderID: "p", Provider: "p", CredentialKey: "k", ObjectID: "o"}
	if err := store.Put(t.Context(), storage.Write{Object: storage.Object{Key: key, Owner: owner, Payload: []byte("primary")}, Condition: storage.Condition{MustCreate: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `CREATE TABLE `+fallback+`.credential_objects (LIKE `+primary+`.credential_objects INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `CREATE TABLE `+fallback+`.bridge_metadata (LIKE `+primary+`.bridge_metadata INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `INSERT INTO `+fallback+`.bridge_metadata (singleton, schema_version, key_verifier) VALUES (1, 1, 'wrong verifier')`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `INSERT INTO `+fallback+`.credential_objects (object_type, id, name, workspace, provider_id, provider, credential_key, object_id, payload, resource_version) VALUES ('bridge.credential.gateway-encrypted', 'schema-bound', 'schema-bound', 'w', 'p', 'p', 'k', 'o', 'fallback', 1)`); err != nil {
		t.Fatal(err)
	}
	store.pool.SetMaxOpenConns(1)
	store.pool.SetMaxIdleConns(1)
	if err := store.db.Connection(func(conn *gorm.DB) error {
		return conn.Exec(`SET search_path TO ` + fallback).Error
	}); err != nil {
		t.Fatal(err)
	}
	object, err := store.Get(t.Context(), key)
	if err != nil || string(object.Payload) != "primary" {
		t.Fatalf("schema-bound Get = payload %q, err %v; want primary", object.Payload, err)
	}
	if _, err := admin.ExecContext(t.Context(), `DROP TABLE `+primary+`.credential_objects`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(t.Context(), key); !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("partial restore Get = %v, want unavailable", err)
	}
}
