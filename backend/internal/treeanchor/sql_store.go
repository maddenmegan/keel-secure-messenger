package treeanchor

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

const (
	anchorSchemaVersion int64 = 1
	anchorSchemaName          = "001_global_tree_anchor"
	anchorMigrationLock int64 = 0x4b45454c414e4348 // "KEELANCH"
	anchorInstanceLock  int64 = 0x4b45454c414e4349 // "KEELANCI"
)

// SQLStore persists anchor state and history in the anchor service's own
// PostgreSQL database. Do not point it at the Witness database or the primary
// KEEL application database.
type SQLStore struct {
	db *sql.DB
}

func NewSQLStore(db *sql.DB) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("nil global anchor database")
	}
	return &SQLStore{db: db}, nil
}

var anchorSchemaStatements = []string{
	`CREATE TABLE public.keel_global_tree_anchor_state (
		singleton_id SMALLINT PRIMARY KEY CHECK (singleton_id = 1),
		log_id TEXT NOT NULL,
		witness_key_id TEXT NOT NULL,
		witness_public_key BYTEA NOT NULL CHECK (octet_length(witness_public_key) = 32),
		anchor_key_id TEXT NOT NULL,
		tree_size BIGINT NOT NULL CHECK (tree_size >= 0),
		root_hash BYTEA NOT NULL CHECK (octet_length(root_hash) = 32),
		tree_head_digest BYTEA NOT NULL CHECK (octet_length(tree_head_digest) = 32),
		witness_timestamp TIMESTAMPTZ NULL,
		witness_signature BYTEA NULL CHECK (witness_signature IS NULL OR octet_length(witness_signature) = 64),
		anchor_sequence BIGINT NOT NULL CHECK (anchor_sequence >= 0),
		anchored_at TIMESTAMPTZ NOT NULL,
		receipt_signature BYTEA NOT NULL CHECK (octet_length(receipt_signature) = 64),
		CHECK ((tree_size = 0 AND anchor_sequence = 0 AND witness_timestamp IS NULL AND witness_signature IS NULL)
			OR (tree_size > 0 AND anchor_sequence > 0 AND witness_timestamp IS NOT NULL AND octet_length(witness_signature) = 64))
	)`,
	`CREATE TABLE public.keel_global_tree_anchor_history (
		anchor_sequence BIGINT PRIMARY KEY CHECK (anchor_sequence >= 0),
		tree_size BIGINT NOT NULL UNIQUE CHECK (tree_size >= 0),
		root_hash BYTEA NOT NULL CHECK (octet_length(root_hash) = 32),
		tree_head_digest BYTEA NOT NULL CHECK (octet_length(tree_head_digest) = 32),
		witness_timestamp TIMESTAMPTZ NULL,
		witness_signature BYTEA NULL CHECK (witness_signature IS NULL OR octet_length(witness_signature) = 64),
		anchored_at TIMESTAMPTZ NOT NULL,
		receipt_signature BYTEA NOT NULL CHECK (octet_length(receipt_signature) = 64),
		previous_tree_head_digest BYTEA NULL CHECK (previous_tree_head_digest IS NULL OR octet_length(previous_tree_head_digest) = 32),
		consistency_proof BYTEA NOT NULL CHECK (octet_length(consistency_proof) <= 2048 AND octet_length(consistency_proof) % 32 = 0),
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		CHECK ((anchor_sequence = 0 AND tree_size = 0 AND previous_tree_head_digest IS NULL AND witness_timestamp IS NULL AND witness_signature IS NULL)
			OR (anchor_sequence > 0 AND tree_size > 0 AND previous_tree_head_digest IS NOT NULL AND witness_timestamp IS NOT NULL AND octet_length(witness_signature) = 64))
	)`,
	`REVOKE ALL ON public.keel_global_tree_anchor_state, public.keel_global_tree_anchor_history, public.keel_global_tree_anchor_schema_migrations FROM PUBLIC`,
	`REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
	`CREATE OR REPLACE FUNCTION public.keel_global_tree_anchor_history_immutable() RETURNS trigger
	LANGUAGE plpgsql AS $keel_anchor$
	BEGIN
		RAISE EXCEPTION 'global tree anchor history is append-only';
	END;
	$keel_anchor$`,
	`CREATE TRIGGER keel_global_tree_anchor_history_no_update_delete
	BEFORE UPDATE OR DELETE ON public.keel_global_tree_anchor_history
	FOR EACH ROW EXECUTE FUNCTION public.keel_global_tree_anchor_history_immutable()`,
	`CREATE TRIGGER keel_global_tree_anchor_history_no_truncate
	BEFORE TRUNCATE ON public.keel_global_tree_anchor_history
	FOR EACH STATEMENT EXECUTE FUNCTION public.keel_global_tree_anchor_history_immutable()`,
}

// MigrateSQLStore applies one immutable, checksum-tracked migration under a
// dedicated PostgreSQL advisory lock. Run it using a schema-owner role, then
// run the service with a separate least-privilege role that is not the table
// owner and cannot alter/drop the history triggers.
func MigrateSQLStore(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil global anchor database")
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin global anchor migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var lockValue int64
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS anchor_migration_lock`, anchorMigrationLock).Scan(&lockValue); err != nil {
		return fmt.Errorf("lock global anchor migration: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.keel_global_tree_anchor_schema_migrations (
		version BIGINT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		checksum BYTEA NOT NULL CHECK (octet_length(checksum) = 32),
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create global anchor migration ledger: %w", err)
	}
	checksum := anchorSchemaChecksum()
	rows, err := tx.QueryContext(ctx, `SELECT version, name, checksum FROM public.keel_global_tree_anchor_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read global anchor migration ledger: %w", err)
	}
	applied := false
	for rows.Next() {
		var version int64
		var name string
		var recorded []byte
		if err := rows.Scan(&version, &name, &recorded); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan global anchor migration ledger: %w", err)
		}
		if version != anchorSchemaVersion || name != anchorSchemaName || subtle.ConstantTimeCompare(recorded, checksum[:]) != 1 {
			_ = rows.Close()
			return errors.New("global anchor schema history differs from this binary; refusing automatic repair")
		}
		if applied {
			_ = rows.Close()
			return errors.New("duplicate global anchor migration state")
		}
		applied = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate global anchor migration ledger: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close global anchor migration ledger: %w", err)
	}
	if !applied {
		for index, statement := range anchorSchemaStatements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply global anchor schema statement %d: %w", index+1, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_global_tree_anchor_schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`, anchorSchemaVersion, anchorSchemaName, checksum[:]); err != nil {
			return fmt.Errorf("record global anchor schema migration: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit global anchor migration: %w", err)
	}
	return nil
}

func anchorSchemaChecksum() [32]byte {
	return sha256.Sum256([]byte(strings.Join(anchorSchemaStatements, "\n;\n")))
}

// VerifySQLStoreSchema checks the immutable migration fingerprint and required
// tables before the runtime process starts. The runtime database role should
// not own these tables; use the separate migration command with a schema-owner
// account and grant only the required DML rights to the service role.
func VerifySQLStoreSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil global anchor database")
	}
	rows, err := db.QueryContext(ctx, `SELECT version, name, checksum FROM public.keel_global_tree_anchor_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read global anchor schema migration: %w", err)
	}
	if !rows.Next() {
		_ = rows.Close()
		return errors.New("global anchor migration ledger is empty")
	}
	var version int64
	var name string
	var recorded []byte
	if err := rows.Scan(&version, &name, &recorded); err != nil {
		_ = rows.Close()
		return fmt.Errorf("scan global anchor schema migration: %w", err)
	}
	if rows.Next() {
		_ = rows.Close()
		return errors.New("global anchor migration ledger contains unexpected extra versions")
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate global anchor schema migration: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close global anchor schema migration: %w", err)
	}
	checksum := anchorSchemaChecksum()
	if version != anchorSchemaVersion || name != anchorSchemaName || subtle.ConstantTimeCompare(recorded, checksum[:]) != 1 {
		return errors.New("global anchor schema version or checksum does not match this binary")
	}
	var schemaObjectsReady bool
	if err := db.QueryRowContext(ctx, `SELECT
		to_regclass('public.keel_global_tree_anchor_state') IS NOT NULL AND
		to_regclass('public.keel_global_tree_anchor_history') IS NOT NULL AND
		to_regclass('public.keel_global_tree_anchor_schema_migrations') IS NOT NULL AND
		to_regprocedure('public.keel_global_tree_anchor_history_immutable()') IS NOT NULL AND
		(SELECT count(*) = 2 FROM pg_catalog.pg_trigger
		 WHERE tgrelid = 'public.keel_global_tree_anchor_history'::regclass
		 AND tgname IN ('keel_global_tree_anchor_history_no_update_delete', 'keel_global_tree_anchor_history_no_truncate')
		 AND tgenabled IN ('O', 'A') AND NOT tgisinternal)
		AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
		 WHERE tgrelid = 'public.keel_global_tree_anchor_history'::regclass
		 AND tgname = 'keel_global_tree_anchor_history_no_update_delete'
		 AND tgtype = 27 AND tgenabled IN ('O', 'A') AND NOT tgisinternal)
		AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
		 WHERE tgrelid = 'public.keel_global_tree_anchor_history'::regclass
		 AND tgname = 'keel_global_tree_anchor_history_no_truncate'
		 AND tgtype = 34 AND tgenabled IN ('O', 'A') AND NOT tgisinternal)`).Scan(&schemaObjectsReady); err != nil {
		return fmt.Errorf("verify global anchor schema objects and append-only triggers: %w", err)
	}
	if !schemaObjectsReady {
		return errors.New("global anchor schema objects or enabled append-only history triggers are missing")
	}
	return nil
}

// VerifySQLStoreRuntimeRole rejects a service account that owns any anchor
// table. Table ownership would allow the runtime process to disable append-only
// triggers or rewrite the history; migrations must run under a separate role.
func VerifySQLStoreRuntimeRole(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil global anchor database")
	}
	var invalidRole bool
	if err := db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = current_user), true)
		OR has_database_privilege(current_user,current_database(),'CREATE')
		OR has_database_privilege(current_user,current_database(),'TEMPORARY')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
			AND (d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,d.datdba,'MEMBER'))) 
		OR EXISTS (
			SELECT 1 FROM pg_catalog.pg_class AS relation
			JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
			JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
			WHERE namespace.nspname = 'public'
			AND relation.relname IN (
				'keel_global_tree_anchor_state',
				'keel_global_tree_anchor_history',
				'keel_global_tree_anchor_schema_migrations'
			)
			AND pg_has_role(current_user, owner.oid, 'MEMBER')
		)
		OR NOT has_schema_privilege(current_user, 'public', 'USAGE')
		OR has_schema_privilege(current_user, 'public', 'CREATE')
		OR NOT has_table_privilege(current_user, 'public.keel_global_tree_anchor_state', 'SELECT')
		OR NOT has_table_privilege(current_user, 'public.keel_global_tree_anchor_state', 'INSERT')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_state', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'tree_size', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'root_hash', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'tree_head_digest', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'witness_timestamp', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'witness_signature', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'anchor_sequence', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'anchored_at', 'UPDATE')
		OR NOT has_column_privilege(current_user, 'public.keel_global_tree_anchor_state', 'receipt_signature', 'UPDATE')
		OR EXISTS (
			SELECT 1 FROM pg_catalog.pg_attribute AS attribute
			WHERE attribute.attrelid = 'public.keel_global_tree_anchor_state'::regclass
			AND attribute.attnum > 0 AND NOT attribute.attisdropped
			AND attribute.attname NOT IN ('tree_size', 'root_hash', 'tree_head_digest', 'witness_timestamp', 'witness_signature', 'anchor_sequence', 'anchored_at', 'receipt_signature')
			AND has_column_privilege(current_user, attribute.attrelid, attribute.attname, 'UPDATE')
		)
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_state', 'DELETE')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_state', 'TRUNCATE')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_state', 'TRIGGER')
		OR NOT has_table_privilege(current_user, 'public.keel_global_tree_anchor_history', 'SELECT')
		OR NOT has_table_privilege(current_user, 'public.keel_global_tree_anchor_history', 'INSERT')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_history', 'UPDATE')
		OR EXISTS (
			SELECT 1 FROM pg_catalog.pg_attribute AS attribute
			WHERE attribute.attrelid = 'public.keel_global_tree_anchor_history'::regclass
			AND attribute.attnum > 0 AND NOT attribute.attisdropped
			AND has_column_privilege(current_user, attribute.attrelid, attribute.attname, 'UPDATE')
		)
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_history', 'DELETE')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_history', 'TRUNCATE')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_history', 'TRIGGER')
		OR NOT has_table_privilege(current_user, 'public.keel_global_tree_anchor_schema_migrations', 'SELECT')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_schema_migrations', 'INSERT')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_schema_migrations', 'UPDATE')
		OR EXISTS (
			SELECT 1 FROM pg_catalog.pg_attribute AS attribute
			WHERE attribute.attrelid = 'public.keel_global_tree_anchor_schema_migrations'::regclass
			AND attribute.attnum > 0 AND NOT attribute.attisdropped
			AND has_column_privilege(current_user, attribute.attrelid, attribute.attname, 'UPDATE')
		)
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_schema_migrations', 'DELETE')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_schema_migrations', 'TRUNCATE')
		OR has_table_privilege(current_user, 'public.keel_global_tree_anchor_schema_migrations', 'TRIGGER')`).Scan(&invalidRole); err != nil {
		return fmt.Errorf("verify Global Anchor runtime database role: %w", err)
	}
	if invalidRole {
		return errors.New("Global Anchor runtime role is over-privileged or missing required grants; it must not be a database owner/owner-role member or have database CREATE/TEMPORARY; state UPDATE must be limited to mutable head/receipt columns, and history and migration metadata must remain immutable to it")
	}
	return nil
}

// RuntimeLock holds a PostgreSQL session-level advisory lock on a dedicated
// connection for the lifetime of one Anchor process. It prevents two service
// instances from racing the startup history audit or serving the same anchor
// identity concurrently. The lock is released automatically if the DB session
// dies, and should also be released during graceful shutdown.
type RuntimeLock struct {
	conn *sql.Conn
}

func (s *SQLStore) AcquireRuntimeLock(ctx context.Context) (*RuntimeLock, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire dedicated Global Anchor lock connection: %w", err)
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, anchorInstanceLock).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("acquire Global Anchor singleton lock: %w", err)
	}
	if !acquired {
		_ = conn.Close()
		return nil, errors.New("another Global Anchor service instance already holds the database singleton lock")
	}
	return &RuntimeLock{conn: conn}, nil
}

func (l *RuntimeLock) Check(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return errors.New("Global Anchor singleton lock is not active")
	}
	var held bool
	if err := l.conn.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_locks
		WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted AND objsubid = 1
		AND classid = (($1::bigint >> 32) & 4294967295)::oid
		AND objid = ($1::bigint & 4294967295)::oid
	)`, anchorInstanceLock).Scan(&held); err != nil {
		return fmt.Errorf("check Global Anchor singleton lock session: %w", err)
	}
	if !held {
		return errors.New("Global Anchor singleton database lock was lost")
	}
	return nil
}

func (l *RuntimeLock) Release(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return nil
	}
	var unlocked bool
	err := l.conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock($1)`, anchorInstanceLock).Scan(&unlocked)
	closeErr := l.conn.Close()
	l.conn = nil
	if err != nil {
		return fmt.Errorf("release Global Anchor singleton lock: %w", err)
	}
	if !unlocked {
		return errors.New("Global Anchor singleton advisory lock was not held during release")
	}
	if closeErr != nil {
		return fmt.Errorf("close Global Anchor lock connection: %w", closeErr)
	}
	return nil
}

func (s *SQLStore) Initialize(ctx context.Context, binding Binding, initial Snapshot) error {
	if err := validateInitial(binding, initial); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin global anchor initialization: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	digest, _ := witnessmerkle.DigestTreeHead(initial.Head)
	result, err := tx.ExecContext(ctx, `INSERT INTO public.keel_global_tree_anchor_state
		(singleton_id, log_id, witness_key_id, witness_public_key, anchor_key_id, tree_size, root_hash, tree_head_digest,
		 witness_timestamp, witness_signature, anchor_sequence, anchored_at, receipt_signature)
		VALUES (1, $1, $2, $3, $4, 0, $5, $6, NULL, NULL, 0, $7, $8)
		ON CONFLICT (singleton_id) DO NOTHING`, binding.LogID, binding.WitnessKeyID, []byte(binding.WitnessPublicKey), binding.AnchorKeyID,
		initial.Head.RootHash[:], digest[:], initial.Receipt.AnchoredAt, initial.Receipt.Signature[:])
	if err != nil {
		return fmt.Errorf("create global anchor singleton: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check global anchor initialization: %w", err)
	}
	if inserted == 1 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_global_tree_anchor_history
			(anchor_sequence, tree_size, root_hash, tree_head_digest, witness_timestamp, witness_signature,
			 anchored_at, receipt_signature, previous_tree_head_digest, consistency_proof)
			VALUES (0, 0, $1, $2, NULL, NULL, $3, $4, NULL, $5)`, initial.Head.RootHash[:], digest[:], initial.Receipt.AnchoredAt, initial.Receipt.Signature[:], []byte{}); err != nil {
			return fmt.Errorf("append initial global anchor history: %w", err)
		}
	}
	snapshot, err := readSnapshotTx(ctx, tx, binding, true)
	if err != nil {
		return err
	}
	if err := verifySnapshotBinding(snapshot, binding); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit global anchor initialization: %w", err)
	}
	return nil
}

func (s *SQLStore) Ready(ctx context.Context, binding Binding) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("global anchor database ping: %w", err)
	}
	_, err := readSnapshot(ctx, s.db, binding)
	if err != nil {
		return fmt.Errorf("global anchor state/history integrity check: %w", err)
	}
	return nil
}

func (s *SQLStore) Current(ctx context.Context, binding Binding) (Snapshot, error) {
	return readSnapshot(ctx, s.db, binding)
}

func (s *SQLStore) Advance(ctx context.Context, binding Binding, expected recoverywitness.AnchoredTreeHead,
	next witnessmerkle.SignedTreeHead, proof []witnessmerkle.Hash, nextReceipt recoverywitness.AnchoredTreeHead,
) (recoverywitness.AnchoredTreeHead, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, fmt.Errorf("begin global anchor CAS: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	current, err := readSnapshotTx(ctx, tx, binding, true)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, err
	}
	if sameHead(current.Head, next) {
		if err := tx.Commit(); err != nil {
			return recoverywitness.AnchoredTreeHead{}, fmt.Errorf("commit idempotent global anchor read: %w", err)
		}
		return cloneReceipt(current.Receipt), nil
	}
	if !equalReceipt(current.Receipt, expected) || next.TreeSize <= current.Head.TreeSize || next.Timestamp.Before(current.Head.Timestamp) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if next.TreeSize > math.MaxInt64 || current.Receipt.Sequence >= math.MaxInt64 || nextReceipt.Sequence != current.Receipt.Sequence+1 {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if err := witnessmerkle.VerifyTreeHead(next, binding.WitnessPublicKey, binding.LogID, binding.WitnessKeyID, nextReceipt.AnchoredAt, 0); err != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if !witnessmerkle.VerifyConsistency(current.Head.TreeSize, next.TreeSize, current.Head.RootHash, next.RootHash, proof) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if nextReceipt.AnchoredAt.Before(current.Receipt.AnchoredAt) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if nextReceipt.ClientNonce != nil || nextReceipt.LogID != binding.LogID || nextReceipt.KeyID != binding.WitnessKeyID ||
		nextReceipt.AnchorKeyID != binding.AnchorKeyID || nextReceipt.TreeSize != next.TreeSize || nextReceipt.RootHash != next.RootHash {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	digest, err := witnessmerkle.DigestTreeHead(next)
	if err != nil || nextReceipt.TreeHeadDigest != digest || !nextReceipt.Timestamp.Equal(next.Timestamp) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(nextReceipt, next, binding.AnchorPublicKey,
		binding.AnchorKeyID, binding.WitnessPublicKey, nextReceipt.AnchoredAt); err != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	proofBytes := encodeProof(proof)
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_global_tree_anchor_history
		(anchor_sequence, tree_size, root_hash, tree_head_digest, witness_timestamp, witness_signature,
		 anchored_at, receipt_signature, previous_tree_head_digest, consistency_proof)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, int64(nextReceipt.Sequence), int64(next.TreeSize),
		next.RootHash[:], digest[:], next.Timestamp.UTC(), next.Signature, nextReceipt.AnchoredAt, nextReceipt.Signature[:], current.Receipt.TreeHeadDigest[:], proofBytes); err != nil {
		return recoverywitness.AnchoredTreeHead{}, fmt.Errorf("append global anchor audit history: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE public.keel_global_tree_anchor_state SET
		tree_size = $1, root_hash = $2, tree_head_digest = $3, witness_timestamp = $4, witness_signature = $5,
		anchor_sequence = $6, anchored_at = $7, receipt_signature = $8
		WHERE singleton_id = 1 AND anchor_sequence = $9 AND tree_head_digest = $10`, int64(next.TreeSize), next.RootHash[:], digest[:],
		next.Timestamp.UTC(), next.Signature, int64(nextReceipt.Sequence), nextReceipt.AnchoredAt, nextReceipt.Signature[:],
		int64(current.Receipt.Sequence), current.Receipt.TreeHeadDigest[:])
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, fmt.Errorf("update global anchor current state: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if err := tx.Commit(); err != nil {
		return recoverywitness.AnchoredTreeHead{}, fmt.Errorf("commit global anchor CAS: %w", err)
	}
	return cloneReceipt(nextReceipt), nil
}

func readSnapshot(ctx context.Context, db *sql.DB, binding Binding) (Snapshot, error) {
	return scanSnapshot(db.QueryRowContext(ctx, snapshotQuery, int64(1)), binding)
}

func readSnapshotTx(ctx context.Context, tx *sql.Tx, binding Binding, forUpdate bool) (Snapshot, error) {
	query := snapshotQuery
	if forUpdate {
		query += ` FOR UPDATE OF s`
	}
	return scanSnapshot(tx.QueryRowContext(ctx, query, int64(1)), binding)
}

const snapshotQuery = `SELECT
	s.log_id, s.witness_key_id, s.witness_public_key, s.anchor_key_id,
	s.tree_size, s.root_hash, s.tree_head_digest, s.witness_timestamp, s.witness_signature,
	s.anchor_sequence, s.anchored_at, s.receipt_signature
	FROM public.keel_global_tree_anchor_state AS s
	JOIN public.keel_global_tree_anchor_history AS h
		ON h.anchor_sequence = s.anchor_sequence AND h.tree_head_digest = s.tree_head_digest
	WHERE s.singleton_id = $1
		AND s.anchor_sequence = (SELECT COALESCE(MAX(anchor_sequence), -1) FROM public.keel_global_tree_anchor_history)`

func scanSnapshot(row *sql.Row, binding Binding) (Snapshot, error) {
	var logID, witnessKeyID, anchorKeyID string
	var witnessPublicKey, root, headDigest, witnessSignature, receiptSignature []byte
	var treeSize, sequence int64
	var witnessTimestamp sql.NullTime
	var anchoredAt time.Time
	if err := row.Scan(&logID, &witnessKeyID, &witnessPublicKey, &anchorKeyID, &treeSize, &root, &headDigest,
		&witnessTimestamp, &witnessSignature, &sequence, &anchoredAt, &receiptSignature); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Snapshot{}, ErrUnavailable
		}
		return Snapshot{}, fmt.Errorf("read global anchor singleton and latest audit row: %w", err)
	}
	if logID != binding.LogID || witnessKeyID != binding.WitnessKeyID || anchorKeyID != binding.AnchorKeyID ||
		subtle.ConstantTimeCompare(witnessPublicKey, binding.WitnessPublicKey) != 1 ||
		treeSize < 0 || sequence < 0 || len(root) != witnessmerkle.HashSize || len(headDigest) != witnessmerkle.HashSize || len(receiptSignature) != 64 {
		return Snapshot{}, ErrMismatch
	}
	head := witnessmerkle.SignedTreeHead{LogID: logID, KeyID: witnessKeyID, TreeSize: uint64(treeSize)}
	copy(head.RootHash[:], root)
	if witnessTimestamp.Valid {
		head.Timestamp = witnessTimestamp.Time.UTC()
	}
	if len(witnessSignature) != 0 {
		head.Signature = append([]byte(nil), witnessSignature...)
	}
	digest, err := witnessmerkle.DigestTreeHead(head)
	if err != nil || subtle.ConstantTimeCompare(digest[:], headDigest) != 1 {
		return Snapshot{}, ErrMismatch
	}
	receipt := recoverywitness.AnchoredTreeHead{
		LogID: logID, KeyID: witnessKeyID, AnchorKeyID: anchorKeyID,
		TreeSize: uint64(treeSize), RootHash: head.RootHash, Timestamp: head.Timestamp,
		TreeHeadDigest: digest, Sequence: uint64(sequence), AnchoredAt: anchoredAt.UTC(),
	}
	copy(receipt.Signature[:], receiptSignature)
	return Snapshot{Head: head, Receipt: receipt}, nil
}

func validateInitial(binding Binding, initial Snapshot) error {
	if binding.LogID == "" || binding.WitnessKeyID != recoverywitness.DeriveWitnessKeyID(binding.WitnessPublicKey) ||
		binding.AnchorKeyID != recoverywitness.DeriveTransparencyAnchorKeyID(binding.AnchorPublicKey) ||
		len(binding.WitnessPublicKey) != ed25519PublicKeySize || len(binding.AnchorPublicKey) != ed25519PublicKeySize {
		return ErrMismatch
	}
	if initial.Head.LogID != binding.LogID || initial.Head.KeyID != binding.WitnessKeyID || initial.Head.TreeSize != 0 ||
		initial.Head.RootHash != witnessmerkle.EmptyRoot() || !initial.Head.Timestamp.IsZero() || len(initial.Head.Signature) != 0 ||
		initial.Receipt.TreeSize != 0 || initial.Receipt.Sequence != 0 || initial.Receipt.LogID != binding.LogID ||
		initial.Receipt.KeyID != binding.WitnessKeyID || initial.Receipt.AnchorKeyID != binding.AnchorKeyID || len(initial.Receipt.ClientNonce) != 0 {
		return ErrMismatch
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(initial.Receipt, initial.Head,
		binding.AnchorPublicKey, binding.AnchorKeyID, binding.WitnessPublicKey, initial.Receipt.AnchoredAt); err != nil {
		return ErrMismatch
	}
	return nil
}

const ed25519PublicKeySize = 32

func verifySnapshotBinding(snapshot Snapshot, binding Binding) error {
	if snapshot.Head.LogID != binding.LogID || snapshot.Head.KeyID != binding.WitnessKeyID ||
		snapshot.Receipt.AnchorKeyID != binding.AnchorKeyID {
		return ErrMismatch
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(snapshot.Receipt, snapshot.Head,
		binding.AnchorPublicKey, binding.AnchorKeyID, binding.WitnessPublicKey, snapshot.Receipt.AnchoredAt); err != nil {
		return ErrMismatch
	}
	return nil
}

var _ Store = (*SQLStore)(nil)
