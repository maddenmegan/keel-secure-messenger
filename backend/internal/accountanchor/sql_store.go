package accountanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	schemaVersion int64 = 1
	schemaName          = "001_account_monotonic_anchor"
	migrationLock int64 = 0x4b45454c4143414d // "KEELACAM"
	instanceLock  int64 = 0x4b45454c41434149 // "KEELACAI"
	readBatchSize       = 256
)

// SQLStore persists account-root bindings and monotonic envelope heads in a
// dedicated PostgreSQL database. Never point it at the primary KEEL or Witness
// database: independent credentials, administration and backups are required.
type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("nil account anchor database")
	}
	return &SQLStore{db: db}, nil
}

var schemaStatements = []string{
	`CREATE TABLE public.keel_account_anchor_state (
		account_id TEXT PRIMARY KEY CHECK (account_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		root_public_key BYTEA NOT NULL CHECK (octet_length(root_public_key) = 32),
		bootstrap_event_id TEXT NOT NULL CHECK (bootstrap_event_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		attestation_digest BYTEA NOT NULL CHECK (octet_length(attestation_digest) = 32),
		envelope_version BIGINT NOT NULL CHECK (envelope_version >= 0),
		payload_digest BYTEA NOT NULL CHECK (octet_length(payload_digest) = 32),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`,
	`CREATE TABLE public.keel_account_anchor_history (
		account_id TEXT NOT NULL REFERENCES public.keel_account_anchor_state(account_id) ON DELETE RESTRICT
			CHECK (account_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		envelope_version BIGINT NOT NULL CHECK (envelope_version >= 0),
		event_type TEXT NOT NULL CHECK (event_type IN ('root_registered', 'envelope_advanced')),
		root_public_key BYTEA NOT NULL CHECK (octet_length(root_public_key) = 32),
		bootstrap_event_id TEXT NOT NULL CHECK (bootstrap_event_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		attestation_digest BYTEA NOT NULL CHECK (octet_length(attestation_digest) = 32),
		payload_digest BYTEA NOT NULL CHECK (octet_length(payload_digest) = 32),
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		PRIMARY KEY (account_id, envelope_version),
		CHECK ((envelope_version = 0 AND event_type = 'root_registered') OR
			(envelope_version > 0 AND event_type = 'envelope_advanced'))
	)`,
	`REVOKE ALL ON public.keel_account_anchor_state, public.keel_account_anchor_history, public.keel_account_anchor_schema_migrations FROM PUBLIC`,
	`REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
	`CREATE OR REPLACE FUNCTION public.keel_account_anchor_history_immutable() RETURNS trigger
	LANGUAGE plpgsql AS $keel_account_anchor$
	BEGIN
		RAISE EXCEPTION 'account anchor history is append-only';
	END;
	$keel_account_anchor$`,
	`CREATE TRIGGER keel_account_anchor_history_no_update_delete
	BEFORE UPDATE OR DELETE ON public.keel_account_anchor_history
	FOR EACH ROW EXECUTE FUNCTION public.keel_account_anchor_history_immutable()`,
	`CREATE TRIGGER keel_account_anchor_history_no_truncate
	BEFORE TRUNCATE ON public.keel_account_anchor_history
	FOR EACH STATEMENT EXECUTE FUNCTION public.keel_account_anchor_history_immutable()`,
}

func MigrateSQLStore(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil account anchor database")
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin account anchor migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS account_anchor_migration_lock`, migrationLock).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("migration lock not acquired")
		}
		return fmt.Errorf("lock account anchor migration: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.keel_account_anchor_schema_migrations (
		version BIGINT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
		checksum BYTEA NOT NULL CHECK (octet_length(checksum) = 32),
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("create account anchor migration ledger: %w", err)
	}
	checksum := schemaChecksum()
	rows, err := tx.QueryContext(ctx, `SELECT version, name, checksum FROM public.keel_account_anchor_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read account anchor migration ledger: %w", err)
	}
	applied := false
	for rows.Next() {
		var version int64
		var name string
		var recorded []byte
		if err := rows.Scan(&version, &name, &recorded); err != nil {
			_ = rows.Close()
			return err
		}
		if applied || version != schemaVersion || name != schemaName || subtle.ConstantTimeCompare(recorded, checksum[:]) != 1 {
			_ = rows.Close()
			return errors.New("account anchor schema history differs from this binary; refusing automatic repair")
		}
		applied = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !applied {
		for index, statement := range schemaStatements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply account anchor schema statement %d: %w", index+1, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_account_anchor_schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`, schemaVersion, schemaName, checksum[:]); err != nil {
			return fmt.Errorf("record account anchor migration: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit account anchor migration: %w", err)
	}
	return nil
}

func schemaChecksum() [32]byte { return sha256.Sum256([]byte(strings.Join(schemaStatements, "\n;\n"))) }

func VerifySQLStoreSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil account anchor database")
	}
	rows, err := db.QueryContext(ctx, `SELECT version, name, checksum FROM public.keel_account_anchor_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read account anchor schema version: %w", err)
	}
	if !rows.Next() {
		_ = rows.Close()
		return errors.New("account anchor migration ledger is empty")
	}
	var version int64
	var name string
	var checksum []byte
	if err := rows.Scan(&version, &name, &checksum); err != nil {
		_ = rows.Close()
		return fmt.Errorf("scan account anchor schema version: %w", err)
	}
	if rows.Next() {
		_ = rows.Close()
		return errors.New("account anchor migration ledger contains unexpected extra versions")
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate account anchor schema ledger: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close account anchor schema ledger: %w", err)
	}
	expected := schemaChecksum()
	if version != schemaVersion || name != schemaName || subtle.ConstantTimeCompare(checksum, expected[:]) != 1 {
		return errors.New("account anchor schema version or checksum does not match this binary")
	}
	var ready bool
	if err := db.QueryRowContext(ctx, `SELECT
		to_regclass('public.keel_account_anchor_state') IS NOT NULL AND
		to_regclass('public.keel_account_anchor_history') IS NOT NULL AND
		to_regprocedure('public.keel_account_anchor_history_immutable()') IS NOT NULL AND
		(SELECT count(*) = 2 FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.keel_account_anchor_history'::regclass
		 AND tgname IN ('keel_account_anchor_history_no_update_delete', 'keel_account_anchor_history_no_truncate')
		 AND tgenabled IN ('O','A') AND NOT tgisinternal)
		AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_account_anchor_history'::regclass
		 AND tgname='keel_account_anchor_history_no_update_delete' AND tgtype=27 AND tgenabled IN ('O','A') AND NOT tgisinternal)
		AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_account_anchor_history'::regclass
		 AND tgname='keel_account_anchor_history_no_truncate' AND tgtype=34 AND tgenabled IN ('O','A') AND NOT tgisinternal)`).Scan(&ready); err != nil {
		return fmt.Errorf("verify account anchor schema objects: %w", err)
	}
	if !ready {
		return errors.New("account anchor tables or enabled append-only history triggers are missing")
	}
	return nil
}

func VerifySQLStoreRuntimeRole(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil account anchor database")
	}
	var invalid bool
	err := db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = current_user), true)
		OR has_database_privilege(current_user,current_database(),'CREATE')
		OR has_database_privilege(current_user,current_database(),'TEMPORARY')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
			AND (d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,d.datdba,'MEMBER'))) 
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		 JOIN pg_catalog.pg_roles o ON o.oid=c.relowner WHERE n.nspname='public'
		 AND c.relname IN ('keel_account_anchor_state','keel_account_anchor_history','keel_account_anchor_schema_migrations')
		 AND pg_has_role(current_user, o.oid, 'MEMBER'))
		OR NOT has_schema_privilege(current_user,'public','USAGE') OR has_schema_privilege(current_user,'public','CREATE')
		OR NOT has_table_privilege(current_user,'public.keel_account_anchor_state','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_account_anchor_state','INSERT')
		OR has_table_privilege(current_user,'public.keel_account_anchor_state','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_account_anchor_state','envelope_version','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_account_anchor_state','payload_digest','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_account_anchor_state','updated_at','UPDATE')
		OR has_column_privilege(current_user,'public.keel_account_anchor_state','account_id','UPDATE')
		OR has_column_privilege(current_user,'public.keel_account_anchor_state','root_public_key','UPDATE')
		OR has_column_privilege(current_user,'public.keel_account_anchor_state','bootstrap_event_id','UPDATE')
		OR has_column_privilege(current_user,'public.keel_account_anchor_state','attestation_digest','UPDATE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_state','DELETE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_state','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_state','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_account_anchor_history','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_account_anchor_history','INSERT')
		OR has_table_privilege(current_user,'public.keel_account_anchor_history','UPDATE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_history','DELETE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_history','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_history','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_account_anchor_schema_migrations','SELECT')
		OR has_table_privilege(current_user,'public.keel_account_anchor_schema_migrations','INSERT')
		OR has_table_privilege(current_user,'public.keel_account_anchor_schema_migrations','UPDATE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_schema_migrations','DELETE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_schema_migrations','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_account_anchor_schema_migrations','TRIGGER')`).Scan(&invalid)
	if err != nil {
		return fmt.Errorf("verify account anchor runtime role: %w", err)
	}
	if invalid {
		return errors.New("account anchor runtime role is over-privileged or missing grants; it must not be a superuser, database owner or database-owner member, have database CREATE/TEMPORARY or schema CREATE, or own/member an anchor object; state updates are limited to envelope_version, payload_digest and updated_at; history/migration metadata must remain immutable to it")
	}
	return nil
}

// RuntimeLock enforces a singleton service process against this database.
type RuntimeLock struct{ conn *sql.Conn }

func (s *SQLStore) AcquireRuntimeLock(ctx context.Context) (*RuntimeLock, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("open account anchor lock connection: %w", err)
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, instanceLock).Scan(&acquired); err != nil || !acquired {
		_ = conn.Close()
		if err == nil {
			err = errors.New("another account anchor instance holds the singleton lock")
		}
		return nil, err
	}
	return &RuntimeLock{conn: conn}, nil
}

func (l *RuntimeLock) Check(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return errors.New("account anchor singleton lock is not active")
	}
	var held bool
	err := l.conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE locktype='advisory'
		AND pid=pg_backend_pid() AND granted AND objsubid=1
		AND classid=(($1::bigint >> 32) & 4294967295)::oid AND objid=($1::bigint & 4294967295)::oid)`, instanceLock).Scan(&held)
	if err != nil {
		return fmt.Errorf("check account anchor singleton lock: %w", err)
	}
	if !held {
		return errors.New("account anchor database singleton lock was lost")
	}
	return nil
}

func (l *RuntimeLock) Release(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return nil
	}
	var unlocked bool
	err := l.conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock($1)`, instanceLock).Scan(&unlocked)
	closeErr := l.conn.Close()
	l.conn = nil
	if err != nil {
		return err
	}
	if !unlocked {
		return errors.New("account anchor advisory lock was not held")
	}
	return closeErr
}

func (s *SQLStore) Ready(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("account anchor database ping: %w", err)
	}
	return nil
}

func (s *SQLStore) RegisterRoot(ctx context.Context, binding RootBinding) error {
	if !validBinding(binding) {
		return ErrMismatch
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin account root registration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO public.keel_account_anchor_state
		(account_id, root_public_key, bootstrap_event_id, attestation_digest, envelope_version, payload_digest)
		VALUES ($1,$2,$3,$4,0,$5) ON CONFLICT (account_id) DO NOTHING`, binding.AccountID, []byte(binding.RootPublicKey), binding.BootstrapEventID, binding.AttestationDigest[:], zeroDigest[:])
	if err != nil {
		return fmt.Errorf("insert account anchor root binding: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 1 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_account_anchor_history
			(account_id,envelope_version,event_type,root_public_key,bootstrap_event_id,attestation_digest,payload_digest)
			VALUES ($1,0,'root_registered',$2,$3,$4,$5)`, binding.AccountID, []byte(binding.RootPublicKey), binding.BootstrapEventID, binding.AttestationDigest[:], zeroDigest[:]); err != nil {
			return fmt.Errorf("append account root registration history: %w", err)
		}
	} else {
		current, err := readSnapshotTx(ctx, tx, binding.AccountID, true)
		if err != nil {
			return err
		}
		if !sameBinding(current.Binding, binding) {
			return ErrMismatch
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit account root registration: %w", err)
	}
	return nil
}

var zeroDigest [32]byte

func (s *SQLStore) AdvanceHead(ctx context.Context, binding RootBinding, version uint64, digest [32]byte) error {
	if !validBinding(binding) || version == 0 || version > math.MaxInt64 {
		return ErrMismatch
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin account anchor CAS: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	current, err := readSnapshotTx(ctx, tx, binding.AccountID, true)
	if err != nil {
		return err
	}
	if !sameBinding(current.Binding, binding) {
		return ErrMismatch
	}
	if version == current.EnvelopeVersion && digest == current.PayloadDigest {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit idempotent account anchor retry: %w", err)
		}
		return nil
	}
	if current.EnvelopeVersion >= math.MaxInt64 || version != current.EnvelopeVersion+1 {
		return ErrMismatch
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_account_anchor_history
		(account_id,envelope_version,event_type,root_public_key,bootstrap_event_id,attestation_digest,payload_digest)
		VALUES ($1,$2,'envelope_advanced',$3,$4,$5,$6)`, binding.AccountID, int64(version), []byte(binding.RootPublicKey), binding.BootstrapEventID, binding.AttestationDigest[:], digest[:]); err != nil {
		return fmt.Errorf("append account envelope history: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE public.keel_account_anchor_state SET envelope_version=$1,payload_digest=$2,updated_at=now()
		WHERE account_id=$3 AND envelope_version=$4 AND payload_digest=$5`, int64(version), digest[:], binding.AccountID, int64(current.EnvelopeVersion), current.PayloadDigest[:])
	if err != nil {
		return fmt.Errorf("advance account anchor state: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		return ErrMismatch
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit account anchor CAS: %w", err)
	}
	return nil
}

func (s *SQLStore) VerifyHead(ctx context.Context, binding RootBinding, version uint64, digest [32]byte) error {
	if !validBinding(binding) || version > math.MaxInt64 {
		return ErrMismatch
	}
	current, err := readSnapshot(ctx, s.db, binding.AccountID)
	if err != nil {
		return err
	}
	if !sameBinding(current.Binding, binding) || current.EnvelopeVersion != version || current.PayloadDigest != digest {
		return ErrMismatch
	}
	return nil
}

func readSnapshot(ctx context.Context, db *sql.DB, accountID string) (Snapshot, error) {
	return scanSnapshot(db.QueryRowContext(ctx, accountSnapshotQuery, accountID))
}
func readSnapshotTx(ctx context.Context, tx *sql.Tx, accountID string, lock bool) (Snapshot, error) {
	query := accountSnapshotQuery
	if lock {
		query += ` FOR UPDATE OF s`
	}
	return scanSnapshot(tx.QueryRowContext(ctx, query, accountID))
}

const accountSnapshotQuery = `SELECT s.account_id,s.root_public_key,s.bootstrap_event_id,s.attestation_digest,s.envelope_version,s.payload_digest
	FROM public.keel_account_anchor_state s
	JOIN public.keel_account_anchor_history h ON h.account_id=s.account_id AND h.envelope_version=s.envelope_version
		AND h.root_public_key=s.root_public_key AND h.bootstrap_event_id=s.bootstrap_event_id
		AND h.attestation_digest=s.attestation_digest AND h.payload_digest=s.payload_digest
	WHERE s.account_id=$1 AND s.envelope_version=(SELECT max(h2.envelope_version) FROM public.keel_account_anchor_history h2 WHERE h2.account_id=s.account_id)`

func scanSnapshot(row *sql.Row) (Snapshot, error) {
	var accountID, eventID string
	var rootKey, attestation, payload []byte
	var version int64
	if err := row.Scan(&accountID, &rootKey, &eventID, &attestation, &version, &payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Snapshot{}, ErrMismatch
		}
		return Snapshot{}, fmt.Errorf("read account anchor state and terminal history: %w", err)
	}
	if version < 0 || len(rootKey) != ed25519.PublicKeySize || len(attestation) != 32 || len(payload) != 32 {
		return Snapshot{}, ErrMismatch
	}
	result := Snapshot{Binding: RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootKey...), BootstrapEventID: eventID}}
	copy(result.Binding.AttestationDigest[:], attestation)
	copy(result.PayloadDigest[:], payload)
	result.EnvelopeVersion = uint64(version)
	return result, nil
}

// VerifyHistory scans the append-only history in bounded keyset batches and
// checks a contiguous 0..N version chain for every account, with an immutable
// root binding and the state row matching the final record.
func (s *SQLStore) VerifyHistory(ctx context.Context) error {
	var afterAccount string
	var afterVersion int64 = -1
	var activeAccount string
	var previousVersion int64 = -1
	var binding RootBinding
	var lastDigest [32]byte
	seenAccountCount := 0
	for {
		rows, err := s.db.QueryContext(ctx, `SELECT account_id,envelope_version,event_type,root_public_key,bootstrap_event_id,attestation_digest,payload_digest
			FROM public.keel_account_anchor_history
			WHERE (account_id > $1) OR (account_id=$1 AND envelope_version>$2)
			ORDER BY account_id,envelope_version LIMIT $3`, afterAccount, afterVersion, readBatchSize)
		if err != nil {
			return fmt.Errorf("read account anchor audit history: %w", err)
		}
		count := 0
		for rows.Next() {
			var account, eventType, eventID string
			var version int64
			var root, attestation, payload []byte
			if err := rows.Scan(&account, &version, &eventType, &root, &eventID, &attestation, &payload); err != nil {
				_ = rows.Close()
				return err
			}
			if version < 0 || len(root) != 32 || len(attestation) != 32 || len(payload) != 32 {
				_ = rows.Close()
				return ErrMismatch
			}
			currentBinding := RootBinding{AccountID: account, RootPublicKey: append(ed25519.PublicKey(nil), root...), BootstrapEventID: eventID}
			copy(currentBinding.AttestationDigest[:], attestation)
			if account != activeAccount {
				if activeAccount != "" {
					if err := s.verifyTerminalRecord(ctx, activeAccount, previousVersion, lastDigest, binding); err != nil {
						_ = rows.Close()
						return err
					}
				}
				activeAccount = account
				previousVersion = -1
				binding = cloneBinding(currentBinding)
				seenAccountCount++
			}
			if !validBinding(currentBinding) || !sameBinding(binding, currentBinding) || version != previousVersion+1 {
				_ = rows.Close()
				return fmt.Errorf("account anchor history chain mismatch for account %s at version %d", account, version)
			}
			if (version == 0 && (eventType != "root_registered" || !isZeroDigest(payload))) || (version > 0 && eventType != "envelope_advanced") {
				_ = rows.Close()
				return ErrMismatch
			}
			previousVersion = version
			copy(lastDigest[:], payload)
			afterAccount = account
			afterVersion = version
			count++
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if count < readBatchSize {
			break
		}
	}
	if activeAccount != "" {
		if err := s.verifyTerminalRecord(ctx, activeAccount, previousVersion, lastDigest, binding); err != nil {
			return err
		}
	}
	var stateCount int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_account_anchor_state`).Scan(&stateCount); err != nil {
		return err
	}
	if stateCount != seenAccountCount {
		return errors.New("account anchor state/history account count mismatch")
	}
	return nil
}

func isZeroDigest(value []byte) bool {
	if len(value) != 32 {
		return false
	}
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined == 0
}

func (s *SQLStore) verifyTerminalRecord(ctx context.Context, account string, version int64, digest [32]byte, binding RootBinding) error {
	state, err := readSnapshot(ctx, s.db, account)
	if err != nil {
		return err
	}
	if !sameBinding(state.Binding, binding) || state.EnvelopeVersion != uint64(version) || state.PayloadDigest != digest {
		return fmt.Errorf("account anchor terminal state mismatch for account %s", account)
	}
	return nil
}

var _ Store = (*SQLStore)(nil)
