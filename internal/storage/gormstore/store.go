package gormstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"github.com/fourhu/openshell-credential-bridge/internal/storage"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	schemaVersion = 1
	createObjects = `CREATE TABLE credential_objects (
		object_type TEXT NOT NULL,
		id TEXT NOT NULL,
		name TEXT NOT NULL,
		workspace TEXT NOT NULL,
		provider_id TEXT NOT NULL,
		provider TEXT NOT NULL,
		credential_key TEXT NOT NULL,
		object_id TEXT NOT NULL,
		payload BLOB NOT NULL,
		labels BLOB,
		resource_version INTEGER NOT NULL DEFAULT 1 CHECK (typeof(resource_version) = 'integer' AND resource_version > 0),
		created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (object_type, id)
	)`
	createMetadata = `CREATE TABLE bridge_metadata (
		singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
		schema_version INTEGER NOT NULL,
		key_verifier BLOB NOT NULL
	)`
)

var errInvalidCondition = errors.New("invalid credential storage write condition")

type Store struct {
	db   *gorm.DB
	pool *sql.DB
}

var _ storage.ObjectStore = (*Store)(nil)

// Open opens an initialized database. Only initialize may create a new database;
// neither mode changes the schema or verifier of a pre-existing file.
func Open(ctx context.Context, path string, verifier []byte, initialize bool) (*Store, error) {
	if len(verifier) == 0 {
		return nil, storage.ErrUnavailable
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, storage.ErrUnavailable
	}
	created, err := prepareFile(path, initialize)
	if err != nil {
		return nil, err
	}

	// mode=rw prevents SQLite from silently creating a replacement file.
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=5000&_synchronous=FULL"}
	pool, err := sql.Open(sqlite.DriverName, dsn.String())
	if err != nil {
		return nil, storage.ErrUnavailable
	}
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	db, err := gorm.Open(sqlite.Dialector{Conn: pool}, &gorm.Config{
		Logger:               logger.Default.LogMode(logger.Silent),
		TranslateError:       true,
		DisableAutomaticPing: true,
	})
	store := &Store{db: db, pool: pool}
	if err == nil {
		err = store.start(ctx, verifier, created)
	}
	if err != nil {
		_ = pool.Close()
		return nil, storage.ErrUnavailable
	}
	return store, nil
}

func prepareFile(path string, initialize bool) (bool, error) {
	if initialize {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			if err := file.Close(); err != nil {
				return false, storage.ErrUnavailable
			}
			return true, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return false, storage.ErrUnavailable
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false, storage.ErrUnavailable
	}
	return false, nil
}

func (s *Store) start(ctx context.Context, verifier []byte, created bool) error {
	db := s.db.WithContext(ctx)
	if !created {
		var version int
		var storedVerifier []byte
		err := db.Raw(`SELECT schema_version, key_verifier FROM bridge_metadata WHERE singleton = 1`).
			Row().Scan(&version, &storedVerifier)
		if err != nil || version != schemaVersion || subtle.ConstantTimeCompare(verifier, storedVerifier) != 1 {
			return storage.ErrUnavailable
		}
		// Validate the expected table even if it has no rows.
		err = db.Raw(`SELECT object_type, id, name, workspace, provider_id, provider, credential_key, object_id,
			payload, labels, resource_version, created_at, updated_at FROM credential_objects WHERE 0`).
			Row().Scan()
		if !errors.Is(err, sql.ErrNoRows) {
			return storage.ErrUnavailable
		}
		var integrity string
		if err := db.Raw(`PRAGMA integrity_check(1)`).Row().Scan(&integrity); err != nil || integrity != "ok" {
			return storage.ErrUnavailable
		}
	}

	var journal string
	if err := db.Raw(`PRAGMA journal_mode = WAL`).Row().Scan(&journal); err != nil || journal != "wal" {
		return storage.ErrUnavailable
	}
	if !created {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(createObjects).Error; err != nil {
			return err
		}
		if err := tx.Exec(createMetadata).Error; err != nil {
			return err
		}
		return tx.Exec(`INSERT INTO bridge_metadata (singleton, schema_version, key_verifier) VALUES (1, ?, ?)`,
			schemaVersion, verifier).Error
	})
}

func (s *Store) Close() error {
	if err := s.pool.Close(); err != nil {
		return storage.ErrUnavailable
	}
	return nil
}

func (s *Store) Get(ctx context.Context, key storage.Key) (storage.Object, error) {
	object := storage.Object{Key: key}
	owner := &object.Owner
	err := s.db.WithContext(ctx).Raw(`SELECT workspace, provider_id, provider, credential_key, object_id, payload, resource_version
		FROM credential_objects WHERE object_type = ? AND id = ?`, key.ObjectType, key.ID).Row().
		Scan(&owner.Workspace, &owner.ProviderID, &owner.Provider, &owner.CredentialKey, &owner.ObjectID,
			&object.Payload, &object.ResourceVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return storage.Object{}, storage.ErrNotFound
	case err != nil:
		return storage.Object{}, databaseError(ctx, err)
	default:
		return object, nil
	}
}

func (s *Store) Put(ctx context.Context, write storage.Write) error {
	condition := write.Condition
	if condition.MustCreate == (condition.ExpectedResourceVersion != nil) {
		return errInvalidCondition
	}

	db := s.db.WithContext(ctx)
	owner := write.Owner
	if condition.MustCreate {
		err := db.Exec(`INSERT INTO credential_objects (object_type, id, name, workspace, provider_id, provider, credential_key, object_id, payload)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, write.ObjectType, write.ID, write.ID,
			owner.Workspace, owner.ProviderID, owner.Provider, owner.CredentialKey, owner.ObjectID, write.Payload).Error
		switch {
		case errors.Is(err, gorm.ErrDuplicatedKey):
			return storage.ErrAlreadyExists
		case err != nil:
			return databaseError(ctx, err)
		default:
			return nil
		}
	}

	// SQLite INTEGERs are signed; unsigned values outside the column's range
	// become negative here and cannot match a positive resource version.
	result := db.Exec(`UPDATE credential_objects SET payload = ?, resource_version = resource_version + 1, updated_at = CURRENT_TIMESTAMP
		WHERE object_type = ? AND id = ? AND resource_version = ?
		AND workspace = ? AND provider_id = ? AND provider = ? AND credential_key = ? AND object_id = ?`,
		write.Payload, write.ObjectType, write.ID, int64(*condition.ExpectedResourceVersion),
		owner.Workspace, owner.ProviderID, owner.Provider, owner.CredentialKey, owner.ObjectID)
	if result.Error != nil {
		return databaseError(ctx, result.Error)
	}
	if result.RowsAffected != 1 {
		return storage.ErrConflict
	}
	return nil
}

func (s *Store) Delete(ctx context.Context, key storage.Key, expected uint64) error {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Exec(`DELETE FROM credential_objects WHERE object_type = ? AND id = ? AND resource_version = ?`,
			key.ObjectType, key.ID, int64(expected))
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 1 {
			return nil
		}
		// No match is idempotent only if the object is absent. Check under the
		// same transaction so this classification cannot race another mutation.
		var found int
		err := tx.Raw(`SELECT 1 FROM credential_objects WHERE object_type = ? AND id = ?`, key.ObjectType, key.ID).
			Row().Scan(&found)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil
		case err != nil:
			return err
		default:
			return storage.ErrConflict
		}
	})
	if err != nil && !errors.Is(err, storage.ErrConflict) {
		return databaseError(ctx, err)
	}
	return err
}

func databaseError(ctx context.Context, err error) error {
	for _, cause := range [...]error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return storage.ErrUnavailable
}
