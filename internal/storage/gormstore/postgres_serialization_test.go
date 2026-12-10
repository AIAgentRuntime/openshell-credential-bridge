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
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresRepeatableReadSerializationFailure(t *testing.T) {
	base := os.Getenv("POSTGRES_TEST_DSN")
	if base == "" {
		t.Skip("POSTGRES_TEST_DSN is not set")
	}
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("serialization_test_%d", time.Now().UnixNano())
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop temporary schema %s: %v", schema, err)
		}
		var exists bool
		if err := admin.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, schema).Scan(&exists); err != nil {
			t.Errorf("verify temporary schema %s cleanup: %v", schema, err)
		} else if exists {
			t.Errorf("temporary schema %s still exists after cleanup", schema)
		}
		if err := admin.Close(); err != nil {
			t.Errorf("close temporary admin pool: %v", err)
		}
	})
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	dsn := parsed.String()
	store, err := OpenPostgres(t.Context(), dsn, []byte("serialization verifier"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO credential_objects
		(object_type, id, name, workspace, provider_id, provider, credential_key, object_id, payload, resource_version)
		VALUES ('bridge.credential.gateway-encrypted', 'serialization', 'serialization', 'w', 'p', 'p', 'k', 'o', 'initial', 1)`); err != nil {
		t.Fatal(err)
	}
	tx1, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback()
	defer tx2.Rollback()
	for _, tx := range []*sql.Tx{tx1, tx2} {
		var version int
		if err := tx.QueryRowContext(t.Context(), `SELECT resource_version FROM credential_objects WHERE id = 'serialization'`).Scan(&version); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx1.ExecContext(t.Context(), `UPDATE credential_objects SET payload = 'winner', resource_version = resource_version + 1 WHERE id = 'serialization' AND resource_version = 1`); err != nil {
		t.Fatal(err)
	}
	tx2Result := make(chan error, 1)
	go func() {
		_, err := tx2.ExecContext(t.Context(), `UPDATE credential_objects SET payload = 'loser', resource_version = resource_version + 1 WHERE id = 'serialization' AND resource_version = 1`)
		tx2Result <- err
	}()
	if err := tx1.Commit(); err != nil {
		t.Fatal(err)
	}
	serializationErr := <-tx2Result
	var pgErr *pgconn.PgError
	if !errors.As(serializationErr, &pgErr) || pgErr.Code != "40001" {
		t.Fatalf("repeatable-read second update = %v, want SQLSTATE 40001", serializationErr)
	}
	if mapped := databaseError(t.Context(), serializationErr); !errors.Is(mapped, storage.ErrConflict) {
		t.Fatalf("SQLSTATE 40001 mapped to %v, want conflict", mapped)
	}
	var payload string
	var version int
	if err := db.QueryRowContext(t.Context(), `SELECT payload, resource_version FROM credential_objects WHERE id = 'serialization'`).Scan(&payload, &version); err != nil {
		t.Fatal(err)
	}
	if payload != "winner" || version != 2 {
		t.Fatalf("final object = payload %q version %d, want winner/2", payload, version)
	}
}
