package gormstore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	schemaVersion             = 1
	postgresInitLock    int64 = 0x4352454442524944
	createSQLiteObjects       = `CREATE TABLE credential_objects (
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
	createPostgresObjects = `CREATE TABLE credential_objects (
		object_type TEXT NOT NULL,
		id TEXT NOT NULL,
		name TEXT NOT NULL,
		workspace TEXT NOT NULL,
		provider_id TEXT NOT NULL,
		provider TEXT NOT NULL,
		credential_key TEXT NOT NULL,
		object_id TEXT NOT NULL,
		payload BYTEA NOT NULL,
		labels BYTEA,
		resource_version BIGINT NOT NULL DEFAULT 1 CHECK (resource_version > 0),
		created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (object_type, id)
	)`
	createSQLiteMetadata = `CREATE TABLE bridge_metadata (
		singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
		schema_version INTEGER NOT NULL,
		key_verifier BLOB NOT NULL
	)`
	createPostgresMetadata = `CREATE TABLE bridge_metadata (
		singleton SMALLINT PRIMARY KEY CHECK (singleton = 1),
		schema_version INTEGER NOT NULL,
		key_verifier BYTEA NOT NULL
	)`
)

var errInvalidCondition = errors.New("invalid credential storage write condition")

type Store struct {
	db     *gorm.DB
	pool   *sql.DB
	schema string
}

var _ storage.ObjectStore = (*Store)(nil)

// Open opens an initialized SQLite database. Only initialize may create a new
// database; neither mode changes a pre-existing schema or verifier.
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
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=5000&_synchronous=FULL"}
	pool, err := sql.Open(sqlite.DriverName, dsn.String())
	if err != nil {
		return nil, storage.ErrUnavailable
	}
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	store, err := open(pool, sqlite.Dialector{Conn: pool})
	if err == nil {
		err = store.startSQLite(ctx, verifier, created)
	}
	if err != nil {
		_ = pool.Close()
		return nil, storage.ErrUnavailable
	}
	return store, nil
}

// OpenMemory opens an in-process SQLite store. Every start begins empty: the
// pool is pinned to one connection so all queries share the same heap database.
func OpenMemory(ctx context.Context, verifier []byte, initialize bool) (*Store, error) {
	if len(verifier) == 0 {
		return nil, storage.ErrUnavailable
	}
	pool, err := sql.Open(sqlite.DriverName, ":memory:")
	if err != nil {
		return nil, storage.ErrUnavailable
	}
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	store, err := open(pool, sqlite.Dialector{Conn: pool})
	if err == nil {
		// In-memory databases never report journal_mode=wal, so create the
		// schema directly instead of going through startSQLite.
		err = store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(createSQLiteObjects).Error; err != nil {
				return err
			}
			if err := tx.Exec(createSQLiteMetadata).Error; err != nil {
				return err
			}
			return insertMetadata(tx, verifier, "")
		})
	}
	if err != nil {
		_ = pool.Close()
		return nil, storage.ErrUnavailable
	}
	return store, nil
}

// OpenPostgres opens a PostgreSQL ObjectStore. Initialization is explicit and
// serialized inside PostgreSQL; normal runtime never creates or alters schema.
func OpenPostgres(ctx context.Context, dsn string, verifier []byte, initialize bool) (*Store, error) {
	if dsn == "" || len(verifier) == 0 {
		return nil, storage.ErrUnavailable
	}
	pool, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, storage.ErrUnavailable
	}
	pool.SetMaxOpenConns(10)
	pool.SetMaxIdleConns(2)
	store, err := open(pool, postgres.New(postgres.Config{Conn: pool}))
	if err == nil {
		err = store.startPostgres(ctx, verifier, initialize)
	}
	if err != nil {
		_ = pool.Close()
		return nil, storage.ErrUnavailable
	}
	return store, nil
}

func open(pool *sql.DB, dialector gorm.Dialector) (*Store, error) {
	db, err := gorm.Open(dialector, &gorm.Config{
		Logger:               logger.Default.LogMode(logger.Silent),
		TranslateError:       true,
		DisableAutomaticPing: true,
	})
	if err != nil {
		return nil, err
	}
	return &Store{db: db, pool: pool}, nil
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

func (s *Store) startSQLite(ctx context.Context, verifier []byte, created bool) error {
	db := s.db.WithContext(ctx)
	if !created {
		if err := validateSchema(db, verifier, ""); err != nil {
			return err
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
		if err := tx.Exec(createSQLiteObjects).Error; err != nil {
			return err
		}
		if err := tx.Exec(createSQLiteMetadata).Error; err != nil {
			return err
		}
		return insertMetadata(tx, verifier, "")
	})
}

func (s *Store) startPostgres(ctx context.Context, verifier []byte, initialize bool) error {
	db := s.db.WithContext(ctx)
	var selectedSchema string
	err := db.Connection(func(conn *gorm.DB) error {
		currentSchema, objectSchema, metadataSchema, err := postgresTableSchemas(conn)
		if err != nil {
			return err
		}
		if !initialize {
			if objectSchema != currentSchema || metadataSchema != currentSchema {
				return storage.ErrUnavailable
			}
			if err := validatePostgresSchema(conn, currentSchema); err != nil {
				return err
			}
			if err := validateSchema(conn, verifier, currentSchema); err != nil {
				return err
			}
			selectedSchema = currentSchema
			return nil
		}
		if err := conn.Exec(`SELECT pg_advisory_lock(?)`, postgresInitLock).Error; err != nil {
			return err
		}
		defer func() { _ = conn.Exec(`SELECT pg_advisory_unlock(?)`, postgresInitLock).Error }()
		return conn.Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(`SET TRANSACTION ISOLATION LEVEL READ COMMITTED`).Error; err != nil {
				return err
			}
			currentSchema, objectSchema, metadataSchema, err := postgresTableSchemas(tx)
			if err != nil {
				return err
			}
			selectedSchema = currentSchema
			switch {
			case objectSchema == "" && metadataSchema == "":
				if err := tx.Exec(createPostgresObjects).Error; err != nil {
					return err
				}
				if err := tx.Exec(createPostgresMetadata).Error; err != nil {
					return err
				}
				return insertMetadata(tx, verifier, currentSchema)
			case objectSchema == currentSchema && metadataSchema == currentSchema:
				if err := validatePostgresSchema(tx, currentSchema); err != nil {
					return err
				}
				return validateSchema(tx, verifier, currentSchema)
			default:
				return storage.ErrUnavailable
			}
		}, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	})
	if err == nil {
		s.schema = selectedSchema
	}
	return err
}

func postgresTableSchemas(db *gorm.DB) (current, objects, metadata string, err error) {
	err = db.Raw(`SELECT current_schema(),
		COALESCE((SELECT n.nspname FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.oid = to_regclass('credential_objects') AND c.relkind IN ('r', 'p')), ''),
		COALESCE((SELECT n.nspname FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.oid = to_regclass('bridge_metadata') AND c.relkind IN ('r', 'p')), '')`).
		Row().Scan(&current, &objects, &metadata)
	return
}

func validatePostgresSchema(db *gorm.DB, schema string) error {
	current, objects, metadata, err := postgresTableSchemas(db)
	if err != nil || current != schema || objects != schema || metadata != schema {
		return storage.ErrUnavailable
	}
	objectsPK, metadataPK, resourceVersionDefault, resourceVersionInteger, createdAtDefault, updatedAtDefault, createdAtTimestamp, updatedAtTimestamp, payloadBytea, err := postgresSchemaConstraints(db, schema)
	if err != nil || !objectsPK || !metadataPK || !resourceVersionDefault || !resourceVersionInteger || !createdAtDefault || !updatedAtDefault || !createdAtTimestamp || !updatedAtTimestamp || !payloadBytea {
		return storage.ErrUnavailable
	}
	return nil
}

func postgresSchemaConstraints(db *gorm.DB, schema string) (objects, metadata, resourceVersionDefault, resourceVersionInteger, createdAtDefault, updatedAtDefault, createdAtTimestamp, updatedAtTimestamp, payloadBytea bool, err error) {
	const timestampTypeCheck = `WITH RECURSIVE timestamp_types(attname, oid, basetype, typtype) AS (
		SELECT a.attname, ty.oid, ty.typbasetype, ty.typtype
		FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_class t ON t.oid = a.attrelid
		JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
		JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
		WHERE n.nspname = ? AND t.relname = 'credential_objects'
		AND a.attname IN ('created_at', 'updated_at') AND a.attnotnull AND NOT a.attisdropped
		UNION ALL
		SELECT child.attname, base.oid, base.typbasetype, base.typtype
		FROM pg_catalog.pg_type base
		JOIN timestamp_types child ON child.basetype = base.oid
		WHERE child.typtype = 'd'
	)
	SELECT 1 FROM timestamp_types WHERE attname = ? AND oid IN ('timestamp'::regtype, 'timestamptz'::regtype)`
	query := fmt.Sprintf(`SELECT
		EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class t ON t.oid = c.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace WHERE n.nspname = ? AND t.relname = 'credential_objects' AND c.contype = 'p' AND c.conkey = ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid = t.oid AND attname = 'object_type' AND NOT attisdropped),(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid = t.oid AND attname = 'id' AND NOT attisdropped)]::smallint[]),
		EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class t ON t.oid = c.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace WHERE n.nspname = ? AND t.relname = 'bridge_metadata' AND c.contype = 'p' AND c.conkey = ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid = t.oid AND attname = 'singleton' AND NOT attisdropped)]::smallint[]),
		EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_class t ON t.oid = d.adrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.adnum WHERE n.nspname = ? AND t.relname = 'credential_objects' AND a.attname = 'resource_version' AND a.attnotnull),
		EXISTS (WITH RECURSIVE version_types(oid, basetype, typtype) AS (SELECT ty.oid, ty.typbasetype, ty.typtype FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class t ON t.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid WHERE n.nspname = ? AND t.relname = 'credential_objects' AND a.attname = 'resource_version' AND a.attnotnull AND NOT a.attisdropped UNION ALL SELECT base.oid, base.typbasetype, base.typtype FROM pg_catalog.pg_type base JOIN version_types child ON child.basetype = base.oid WHERE child.typtype = 'd') SELECT 1 FROM version_types WHERE oid = 'int8'::regtype),
		EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_class t ON t.oid = d.adrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.adnum WHERE n.nspname = ? AND t.relname = 'credential_objects' AND a.attname = 'created_at' AND a.attnotnull),
		EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_class t ON t.oid = d.adrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.adnum WHERE n.nspname = ? AND t.relname = 'credential_objects' AND a.attname = 'updated_at' AND a.attnotnull),
		EXISTS (%s),
		EXISTS (%s),
		EXISTS (WITH RECURSIVE payload_types(oid, basetype, typtype) AS (SELECT ty.oid, ty.typbasetype, ty.typtype FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class t ON t.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid WHERE n.nspname = ? AND t.relname = 'credential_objects' AND a.attname = 'payload' AND a.attnotnull AND NOT a.attisdropped UNION ALL SELECT base.oid, base.typbasetype, base.typtype FROM pg_catalog.pg_type base JOIN payload_types child ON child.basetype = base.oid WHERE child.typtype = 'd') SELECT 1 FROM payload_types WHERE oid = 'bytea'::regtype)`, timestampTypeCheck, timestampTypeCheck)
	args := []any{schema, schema, schema, schema, schema, schema, schema, "created_at", schema, "updated_at", schema}
	err = db.Raw(query, args...).Row().Scan(&objects, &metadata, &resourceVersionDefault, &resourceVersionInteger, &createdAtDefault, &updatedAtDefault, &createdAtTimestamp, &updatedAtTimestamp, &payloadBytea)
	return
}

func postgresTable(schema, table string) string {
	if schema == "" {
		return table
	}
	quote := func(value string) string {
		return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
	}
	return quote(schema) + "." + quote(table)
}

func insertMetadata(db *gorm.DB, verifier []byte, schema string) error {
	metadata := postgresTable(schema, "bridge_metadata")
	return db.Exec(fmt.Sprintf(`INSERT INTO %s (singleton, schema_version, key_verifier) VALUES (1, ?, ?)`, metadata),
		schemaVersion, verifier).Error
}

func validateSchema(db *gorm.DB, verifier []byte, schema string) error {
	metadata := postgresTable(schema, "bridge_metadata")
	objects := postgresTable(schema, "credential_objects")
	var version int
	var storedVerifier []byte
	err := db.Raw(fmt.Sprintf(`SELECT schema_version, key_verifier FROM %s WHERE singleton = 1`, metadata)).
		Row().Scan(&version, &storedVerifier)
	if err != nil || version != schemaVersion || subtle.ConstantTimeCompare(verifier, storedVerifier) != 1 {
		return storage.ErrUnavailable
	}
	err = db.Raw(fmt.Sprintf(`SELECT object_type, id, name, workspace, provider_id, provider, credential_key, object_id,
		payload, labels, resource_version, created_at, updated_at FROM %s WHERE 1 = 0`, objects)).
		Row().Scan()
	if !errors.Is(err, sql.ErrNoRows) {
		return storage.ErrUnavailable
	}
	return nil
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
	objects := postgresTable(s.schema, "credential_objects")
	err := s.db.WithContext(ctx).Raw(fmt.Sprintf(`SELECT workspace, provider_id, provider, credential_key, object_id, payload, resource_version
		FROM %s WHERE object_type = ? AND id = ?`, objects), key.ObjectType, key.ID).Row().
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
	objects := postgresTable(s.schema, "credential_objects")
	owner := write.Owner
	if condition.MustCreate {
		err := db.Exec(fmt.Sprintf(`INSERT INTO %s (object_type, id, name, workspace, provider_id, provider, credential_key, object_id, payload, resource_version)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, objects), write.ObjectType, write.ID, write.ID,
			owner.Workspace, owner.ProviderID, owner.Provider, owner.CredentialKey, owner.ObjectID, write.Payload, int64(1)).Error
		switch {
		case errors.Is(err, gorm.ErrDuplicatedKey):
			return storage.ErrAlreadyExists
		case err != nil:
			return databaseError(ctx, err)
		default:
			return nil
		}
	}

	result := db.Exec(fmt.Sprintf(`UPDATE %s SET payload = ?, resource_version = resource_version + 1, updated_at = CURRENT_TIMESTAMP
		WHERE object_type = ? AND id = ? AND resource_version = ?
		AND workspace = ? AND provider_id = ? AND provider = ? AND credential_key = ? AND object_id = ?`, objects),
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
	objects := postgresTable(s.schema, "credential_objects")
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Exec(fmt.Sprintf(`DELETE FROM %s WHERE object_type = ? AND id = ? AND resource_version = ?`, objects),
			key.ObjectType, key.ID, int64(expected))
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 1 {
			return nil
		}
		var found int
		err := tx.Raw(fmt.Sprintf(`SELECT 1 FROM %s WHERE object_type = ? AND id = ?`, objects), key.ObjectType, key.ID).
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
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "40001" {
		return storage.ErrConflict
	}
	return storage.ErrUnavailable
}
