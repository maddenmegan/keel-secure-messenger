package enrollmentauthority

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
)

const enrollmentMigrationLock int64 = 823945719211

var enrollmentSchemaStatements = []string{
	`CREATE TABLE public.keel_enrollment_reservations (
		idempotency_key_hash BYTEA PRIMARY KEY CHECK (octet_length(idempotency_key_hash) = 32),
		request_digest BYTEA NOT NULL CHECK (octet_length(request_digest) = 32),
		username TEXT NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
		account_id TEXT NOT NULL UNIQUE CHECK (account_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		bootstrap_event_id TEXT NOT NULL UNIQUE CHECK (bootstrap_event_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		attestation_json BYTEA NULL CHECK (attestation_json IS NULL OR octet_length(attestation_json) BETWEEN 1 AND 16384),
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		issued_at TIMESTAMPTZ NULL,
		CHECK ((attestation_json IS NULL AND issued_at IS NULL) OR (attestation_json IS NOT NULL AND issued_at IS NOT NULL))
	)`,
}

// SQLStore persists Enrollment Authority reservations in a database that is
// separate from the primary API and Witness databases. The idempotency key is
// stored only as SHA-256; immutable identity columns are changed only during
// INSERT, while the runtime role may update only the signed attestation fields.
type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("nil Enrollment Authority database")
	}
	return &SQLStore{db: db}, nil
}

func MigrateSQLStore(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil Enrollment Authority database")
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin Enrollment Authority migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS enrollment_schema_lock`, enrollmentMigrationLock).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("Enrollment Authority migration lock was not acquired")
		}
		return fmt.Errorf("lock Enrollment Authority schema migration: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.keel_enrollment_schema_migrations (
		version BIGINT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
		checksum BYTEA NOT NULL CHECK (octet_length(checksum)=32),
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("create Enrollment Authority migration ledger: %w", err)
	}
	checksum := enrollmentSchemaChecksum()
	rows, err := tx.QueryContext(ctx, `SELECT version,name,checksum FROM public.keel_enrollment_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read Enrollment Authority migration ledger: %w", err)
	}
	found := false
	for rows.Next() {
		var version int64
		var name string
		var recorded []byte
		if err := rows.Scan(&version, &name, &recorded); err != nil {
			_ = rows.Close()
			return err
		}
		if found || version != 1 || name != "001_enrollment_reservations" || subtle.ConstantTimeCompare(recorded, checksum[:]) != 1 {
			_ = rows.Close()
			return errors.New("Enrollment Authority schema history differs from this binary; refusing automatic repair")
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !found {
		var untracked bool
		if err := tx.QueryRowContext(ctx, `SELECT to_regclass('public.keel_enrollment_reservations') IS NOT NULL`).Scan(&untracked); err != nil {
			return fmt.Errorf("inspect untracked Enrollment Authority table: %w", err)
		}
		if untracked {
			return errors.New("untracked Enrollment Authority reservations table exists without a migration ledger")
		}
		for index, statement := range enrollmentSchemaStatements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply Enrollment Authority schema statement %d: %w", index+1, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_enrollment_schema_migrations(version,name,checksum)
			VALUES (1,'001_enrollment_reservations',$1)`, checksum[:]); err != nil {
			return fmt.Errorf("record Enrollment Authority schema migration: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Enrollment Authority migration: %w", err)
	}
	return nil
}

func VerifySQLStoreSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil Enrollment Authority database")
	}
	rows, err := db.QueryContext(ctx, `SELECT version,name,checksum FROM public.keel_enrollment_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read Enrollment Authority schema ledger: %w", err)
	}
	if !rows.Next() {
		_ = rows.Close()
		return errors.New("Enrollment Authority migration ledger is empty")
	}
	var version int64
	var name string
	var checksum []byte
	if err := rows.Scan(&version, &name, &checksum); err != nil {
		_ = rows.Close()
		return err
	}
	if rows.Next() {
		_ = rows.Close()
		return errors.New("Enrollment Authority migration ledger contains unexpected extra versions")
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	expected := enrollmentSchemaChecksum()
	if version != 1 || name != "001_enrollment_reservations" || subtle.ConstantTimeCompare(checksum, expected[:]) != 1 {
		return errors.New("Enrollment Authority schema version or checksum does not match this binary")
	}
	var ready bool
	if err := db.QueryRowContext(ctx, `SELECT
		to_regclass('public.keel_enrollment_reservations') IS NOT NULL
		AND (SELECT count(*) = 4 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid
			JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
			AND c.relname='keel_enrollment_reservations' AND i.indisunique)`).Scan(&ready); err != nil {
		return fmt.Errorf("verify Enrollment Authority schema objects: %w", err)
	}
	if !ready {
		return errors.New("Enrollment Authority reservations table or unique constraints are missing")
	}
	return nil
}

func VerifySQLStoreRuntimeRole(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("nil Enrollment Authority database")
	}
	var invalid bool
	err := db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user), true)
		OR has_database_privilege(current_user,current_database(),'CREATE')
		OR has_database_privilege(current_user,current_database(),'TEMPORARY')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
			AND (d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,d.datdba,'MEMBER'))) 
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			JOIN pg_catalog.pg_roles o ON o.oid=c.relowner WHERE n.nspname='public'
			AND c.relname IN ('keel_enrollment_reservations','keel_enrollment_schema_migrations')
			AND pg_has_role(current_user,o.oid,'MEMBER'))
		OR NOT has_schema_privilege(current_user,'public','USAGE') OR has_schema_privilege(current_user,'public','CREATE')
		OR NOT has_table_privilege(current_user,'public.keel_enrollment_reservations','SELECT')
		OR has_table_privilege(current_user,'public.keel_enrollment_reservations','INSERT')
		OR has_table_privilege(current_user,'public.keel_enrollment_reservations','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','idempotency_key_hash','INSERT')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','request_digest','INSERT')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','username','INSERT')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','account_id','INSERT')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','bootstrap_event_id','INSERT')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','attestation_json','INSERT')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','issued_at','INSERT')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','attestation_json','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_enrollment_reservations','issued_at','UPDATE')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','idempotency_key_hash','UPDATE')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','request_digest','UPDATE')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','username','UPDATE')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','account_id','UPDATE')
		OR has_column_privilege(current_user,'public.keel_enrollment_reservations','bootstrap_event_id','UPDATE')
		OR has_table_privilege(current_user,'public.keel_enrollment_reservations','DELETE')
		OR has_table_privilege(current_user,'public.keel_enrollment_reservations','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_enrollment_reservations','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_enrollment_schema_migrations','SELECT')
		OR has_table_privilege(current_user,'public.keel_enrollment_schema_migrations','INSERT')
		OR has_table_privilege(current_user,'public.keel_enrollment_schema_migrations','UPDATE')
		OR has_table_privilege(current_user,'public.keel_enrollment_schema_migrations','DELETE')
		OR has_table_privilege(current_user,'public.keel_enrollment_schema_migrations','TRUNCATE')`).Scan(&invalid)
	if err != nil {
		return fmt.Errorf("verify Enrollment Authority runtime role: %w", err)
	}
	if invalid {
		return errors.New("Enrollment Authority runtime role is over-privileged or missing grants; it must not be a superuser, role/database creator, database owner or database-owner member, have database CREATE/TEMPORARY or schema CREATE, or be an owner-role member; identity fields are insert-only and only attestation_json/issued_at may be updated")
	}
	return nil
}

func (s *SQLStore) Reserve(ctx context.Context, proposed Reservation) (Reservation, error) {
	if s == nil || s.db == nil || !validIdempotencyKey(proposed.IdempotencyKey) || !validUsername(proposed.Username) ||
		!validIdentifier(proposed.AccountID) || !validIdentifier(proposed.BootstrapEventID) || proposed.RequestDigest == ([32]byte{}) {
		return Reservation{}, errors.New("invalid Enrollment Authority reservation")
	}
	idempotencyHash := sha256.Sum256([]byte(proposed.IdempotencyKey))
	_, err := s.db.ExecContext(ctx, `INSERT INTO public.keel_enrollment_reservations
		(idempotency_key_hash,request_digest,username,account_id,bootstrap_event_id)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
		idempotencyHash[:], proposed.RequestDigest[:], proposed.Username, proposed.AccountID, proposed.BootstrapEventID)
	if err != nil {
		return Reservation{}, fmt.Errorf("reserve Enrollment Authority username: %w", err)
	}
	stored, err := s.getReservation(ctx, idempotencyHash)
	if err == nil {
		if subtle.ConstantTimeCompare(stored.RequestDigest[:], proposed.RequestDigest[:]) != 1 || stored.Username != proposed.Username {
			return Reservation{}, ErrIdempotencyConflict
		}
		return stored, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Reservation{}, err
	}
	var usernameExists bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.keel_enrollment_reservations WHERE username=$1)`, proposed.Username).Scan(&usernameExists); err != nil {
		return Reservation{}, fmt.Errorf("check Enrollment Authority username reservation: %w", err)
	}
	if usernameExists {
		return Reservation{}, ErrUsernameUnavailable
	}
	return Reservation{}, errors.New("Enrollment Authority reservation conflicted with an existing generated account or event identifier")
}

func (s *SQLStore) Complete(ctx context.Context, idempotencyKey string, requestDigest [32]byte, attestationJSON []byte) ([]byte, error) {
	if s == nil || s.db == nil || !validIdempotencyKey(idempotencyKey) || requestDigest == ([32]byte{}) || len(attestationJSON) == 0 || len(attestationJSON) > 16<<10 {
		return nil, errors.New("invalid Enrollment Authority attestation completion")
	}
	var attestation recoverywitness.BootstrapAttestation
	if err := json.Unmarshal(attestationJSON, &attestation); err != nil || attestation.IssuedAtUnix <= 0 || attestation.ExpiresAtUnix <= attestation.IssuedAtUnix {
		return nil, errors.New("invalid signed bootstrap attestation JSON")
	}
	if _, err := attestation.CanonicalPayload(); err != nil {
		return nil, errors.New("invalid signed bootstrap attestation payload")
	}
	idempotencyHash := sha256.Sum256([]byte(idempotencyKey))
	var stored []byte
	err := s.db.QueryRowContext(ctx, `UPDATE public.keel_enrollment_reservations
		SET attestation_json=$3,issued_at=$4
		WHERE idempotency_key_hash=$1 AND request_digest=$2 AND attestation_json IS NULL
		RETURNING attestation_json`, idempotencyHash[:], requestDigest[:], attestationJSON, time.Unix(attestation.IssuedAtUnix, 0).UTC()).Scan(&stored)
	if err == nil {
		return append([]byte(nil), stored...), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store signed Enrollment Authority attestation: %w", err)
	}
	reservation, lookupErr := s.getReservation(ctx, idempotencyHash)
	if errors.Is(lookupErr, sql.ErrNoRows) {
		return nil, ErrReservationMissing
	}
	if lookupErr != nil {
		return nil, lookupErr
	}
	if subtle.ConstantTimeCompare(reservation.RequestDigest[:], requestDigest[:]) != 1 {
		return nil, ErrIdempotencyConflict
	}
	if len(reservation.AttestationJSON) == 0 {
		return nil, errors.New("Enrollment Authority attestation completion did not persist")
	}
	return append([]byte(nil), reservation.AttestationJSON...), nil
}

func (s *SQLStore) getReservation(ctx context.Context, idempotencyHash [32]byte) (Reservation, error) {
	var result Reservation
	var requestDigest []byte
	err := s.db.QueryRowContext(ctx, `SELECT request_digest,username,account_id,bootstrap_event_id,attestation_json
		FROM public.keel_enrollment_reservations WHERE idempotency_key_hash=$1`, idempotencyHash[:]).
		Scan(&requestDigest, &result.Username, &result.AccountID, &result.BootstrapEventID, &result.AttestationJSON)
	if err != nil {
		return Reservation{}, err
	}
	if len(requestDigest) != 32 {
		return Reservation{}, errors.New("stored Enrollment Authority request fingerprint is malformed")
	}
	copy(result.RequestDigest[:], requestDigest)
	result.AttestationJSON = append([]byte(nil), result.AttestationJSON...)
	return result, nil
}

func enrollmentSchemaChecksum() [32]byte {
	return sha256.Sum256([]byte(strings.Join(enrollmentSchemaStatements, "\n;\n")))
}

func validUsername(value string) bool {
	if len(value) < 3 || len(value) > 32 || value != strings.ToLower(value) {
		return false
	}
	for index, char := range value {
		valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || index > 0 && (char == '.' || char == '_' || char == '-')
		if !valid {
			return false
		}
	}
	return true
}

// RuntimeLock prevents two Enrollment Authority processes from concurrently
// owning the same independent database. The lock is held on one pinned SQL
// connection for the lifetime of the process.
type RuntimeLock struct{ conn *sql.Conn }

const enrollmentInstanceLock int64 = 823945719212

func (s *SQLStore) AcquireRuntimeLock(ctx context.Context) (*RuntimeLock, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("Enrollment Authority database is not configured")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("open Enrollment Authority singleton-lock connection: %w", err)
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, enrollmentInstanceLock).Scan(&acquired); err != nil || !acquired {
		_ = conn.Close()
		if err == nil {
			err = errors.New("another Enrollment Authority process holds the singleton database lock")
		}
		return nil, err
	}
	return &RuntimeLock{conn: conn}, nil
}

func (l *RuntimeLock) Check(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return errors.New("Enrollment Authority singleton lock is not active")
	}
	var held bool
	err := l.conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE locktype='advisory'
		AND pid=pg_backend_pid() AND granted AND objsubid=1
		AND classid=(($1::bigint >> 32) & 4294967295)::oid AND objid=($1::bigint & 4294967295)::oid)`, enrollmentInstanceLock).Scan(&held)
	if err != nil {
		return fmt.Errorf("check Enrollment Authority singleton lock: %w", err)
	}
	if !held {
		return errors.New("Enrollment Authority database singleton lock was lost")
	}
	return nil
}

func (l *RuntimeLock) Release(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return nil
	}
	var unlocked bool
	err := l.conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock($1)`, enrollmentInstanceLock).Scan(&unlocked)
	closeErr := l.conn.Close()
	l.conn = nil
	if err != nil {
		return err
	}
	if !unlocked {
		return errors.New("Enrollment Authority advisory lock was not held")
	}
	return closeErr
}

func (s *SQLStore) Ready(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("Enrollment Authority database is not configured")
	}
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("Enrollment Authority database ping failed: %w", err)
	}
	return nil
}
