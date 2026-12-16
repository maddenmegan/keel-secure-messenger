package recoverywitness

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// witnessRuntimeLockID is intentionally distinct from migration and instance
// row locks. It is held as a session-level lock for the entire service life.
const witnessRuntimeLockID int64 = 823945719125

// VerifySQLWitnessSchema validates the exact four-step Witness migration chain
// and the security-critical tables/triggers. Runtime startup must call this
// rather than assuming a successful ping means the schema is safe.
func VerifySQLWitnessSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrInvalid
	}
	rows, err := db.QueryContext(ctx, `SELECT version, name, checksum
		FROM public.keel_witness_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read Witness migration ledger: %w", err)
	}
	type migration struct {
		version  int64
		name     string
		checksum []byte
	}
	var applied []migration
	for rows.Next() {
		var item migration
		if err := rows.Scan(&item.version, &item.name, &item.checksum); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan Witness migration ledger: %w", err)
		}
		applied = append(applied, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate Witness migration ledger: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close Witness migration ledger: %w", err)
	}
	checksums := [][32]byte{
		sha256.Sum256([]byte(strings.Join(witnessSchemaV1Statements, "\n;\n"))),
		sha256.Sum256([]byte(strings.Join(witnessSchemaV2Statements, "\n;\n"))),
		sha256.Sum256([]byte(strings.Join(witnessSchemaV3Statements, "\n;\n"))),
		sha256.Sum256([]byte(strings.Join(witnessSchemaV4Statements, "\n;\n"))),
	}
	names := []string{"001_witness_state", "002_witness_merkle_log", "003_witness_instance_binding", "004_issuer_trust_bundles"}
	if len(applied) != len(names) {
		return fmt.Errorf("Witness migration ledger must contain exactly %d known migrations; found %d", len(names), len(applied))
	}
	for i, item := range applied {
		if item.version != int64(i+1) || item.name != names[i] || len(item.checksum) != 32 || subtle.ConstantTimeCompare(item.checksum, checksums[i][:]) != 1 {
			return fmt.Errorf("Witness migration %d is unknown, out of order, or has a changed checksum", i+1)
		}
	}
	var ready bool
	if err := db.QueryRowContext(ctx, `SELECT
		to_regclass('public.keel_witness_accounts') IS NOT NULL AND
		to_regclass('public.keel_witness_events') IS NOT NULL AND
		to_regclass('public.keel_witness_merkle_state') IS NOT NULL AND
		to_regclass('public.keel_witness_merkle_leaves') IS NOT NULL AND
		to_regclass('public.keel_witness_merkle_nodes') IS NOT NULL AND
		to_regclass('public.keel_witness_merkle_frontier') IS NOT NULL AND
		to_regclass('public.keel_witness_merkle_heads') IS NOT NULL AND
		to_regclass('public.keel_witness_instance') IS NOT NULL AND
		to_regclass('public.keel_witness_issuer_trust_state') IS NOT NULL AND
		to_regclass('public.keel_witness_issuer_trust_history') IS NOT NULL AND
		to_regclass('public.keel_witness_schema_migrations') IS NOT NULL AND
		to_regclass('public.keel_witness_events_event_sequence_seq') IS NOT NULL AND
		to_regprocedure('public.keel_witness_issuer_trust_history_immutable()') IS NOT NULL AND
		(SELECT count(*) = 2 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_witness_issuer_trust_history'::regclass
		 AND tgname IN ('keel_witness_issuer_trust_history_no_update_delete','keel_witness_issuer_trust_history_no_truncate')
		 AND tgenabled IN ('O','A') AND NOT tgisinternal) AND
		EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_witness_issuer_trust_history'::regclass
		 AND tgname='keel_witness_issuer_trust_history_no_update_delete' AND tgtype=27 AND tgenabled IN ('O','A') AND NOT tgisinternal) AND
		EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_witness_issuer_trust_history'::regclass
		 AND tgname='keel_witness_issuer_trust_history_no_truncate' AND tgtype=34 AND tgenabled IN ('O','A') AND NOT tgisinternal)`).Scan(&ready); err != nil {
		return fmt.Errorf("verify Witness schema objects and append-only trigger: %w", err)
	}
	if !ready {
		return errors.New("Witness schema is missing required tables, event sequence, or enabled issuer-trust history protections")
	}
	return nil
}

// VerifySQLWitnessRuntimeRole rejects database/schema/table owners, owner-role
// members, superusers and broad mutation grants. The migration-owner role must
// never be used by the running Witness service.
func VerifySQLWitnessRuntimeRole(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrInvalid
	}
	var invalid bool
	err := db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user), true)
		OR NOT has_schema_privilege(current_user,'public','USAGE')
		OR has_schema_privilege(current_user,'public','CREATE')
		OR has_database_privilege(current_user,current_database(),'CREATE')
		OR has_database_privilege(current_user,current_database(),'TEMPORARY')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
			AND (d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,d.datdba,'MEMBER')))
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname='public'
			AND (n.nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,n.nspowner,'MEMBER')))
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='public' AND c.relname IN (
			'keel_witness_accounts','keel_witness_events','keel_witness_merkle_state','keel_witness_merkle_leaves',
			'keel_witness_merkle_nodes','keel_witness_merkle_frontier','keel_witness_merkle_heads','keel_witness_instance',
			'keel_witness_issuer_trust_state','keel_witness_issuer_trust_history','keel_witness_schema_migrations')
			AND (c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,c.relowner,'MEMBER')))
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='public' AND c.relname='keel_witness_events_event_sequence_seq'
			AND (c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
			OR pg_has_role(current_user,c.relowner,'MEMBER')))
		OR NOT has_table_privilege(current_user,'public.keel_witness_accounts','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_accounts','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_accounts','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_accounts','last_envelope_version','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_accounts','last_payload_digest','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_accounts','updated_at','UPDATE')
		OR has_column_privilege(current_user,'public.keel_witness_accounts','root_public_key','UPDATE')
		OR has_column_privilege(current_user,'public.keel_witness_accounts','bootstrap_event_id','UPDATE')
		OR has_column_privilege(current_user,'public.keel_witness_accounts','attestation_digest','UPDATE')
		OR has_column_privilege(current_user,'public.keel_witness_accounts','account_id','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_accounts'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE')
			AND a.attname NOT IN ('last_envelope_version','last_payload_digest','updated_at'))
		OR has_table_privilege(current_user,'public.keel_witness_accounts','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_accounts','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_accounts','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_events','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_events','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_events','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_events'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_events','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_events','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_events','TRIGGER')
		OR NOT has_sequence_privilege(current_user,'public.keel_witness_events_event_sequence_seq','USAGE')
		OR has_sequence_privilege(current_user,'public.keel_witness_events_event_sequence_seq','UPDATE')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_state','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_state','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_state','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_merkle_state','tree_size','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_merkle_state','root_hash','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_merkle_state','updated_at','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_merkle_state'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE')
			AND a.attname NOT IN ('tree_size','root_hash','updated_at'))
		OR has_table_privilege(current_user,'public.keel_witness_merkle_state','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_state','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_state','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_leaves','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_leaves','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_leaves','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_merkle_leaves'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_merkle_leaves','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_leaves','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_leaves','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_nodes','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_nodes','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_nodes','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_merkle_nodes'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_merkle_nodes','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_nodes','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_nodes','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_frontier','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_frontier','INSERT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_frontier','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_frontier','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_merkle_frontier'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_merkle_frontier','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_frontier','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_heads','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_merkle_heads','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_heads','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_merkle_heads'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_merkle_heads','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_heads','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_merkle_heads','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_instance','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_instance','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_instance','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_instance'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_instance','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_instance','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_instance','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_issuer_trust_state','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_issuer_trust_state','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_state','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_issuer_trust_state','bundle_version','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_issuer_trust_state','bundle_digest','UPDATE')
		OR NOT has_column_privilege(current_user,'public.keel_witness_issuer_trust_state','updated_at','UPDATE')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_state','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_state','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_state','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_issuer_trust_history','SELECT')
		OR NOT has_table_privilege(current_user,'public.keel_witness_issuer_trust_history','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_history','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_issuer_trust_history'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_history','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_history','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_issuer_trust_history','TRIGGER')
		OR NOT has_table_privilege(current_user,'public.keel_witness_schema_migrations','SELECT')
		OR has_table_privilege(current_user,'public.keel_witness_schema_migrations','INSERT')
		OR has_table_privilege(current_user,'public.keel_witness_schema_migrations','UPDATE')
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid='public.keel_witness_schema_migrations'::regclass
			AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege(current_user,a.attrelid,a.attname,'UPDATE'))
		OR has_table_privilege(current_user,'public.keel_witness_schema_migrations','DELETE')
		OR has_table_privilege(current_user,'public.keel_witness_schema_migrations','TRUNCATE')
		OR has_table_privilege(current_user,'public.keel_witness_schema_migrations','TRIGGER')`).Scan(&invalid)
	if err != nil {
		return fmt.Errorf("verify Witness runtime database role: %w", err)
	}
	if invalid {
		return errors.New("Witness runtime role is over-privileged or missing grants; use a separate non-owner role with only the documented column/table privileges")
	}
	return nil
}

// SQLWitnessRuntimeLock is a session-level PostgreSQL advisory lock. The lock
// connection remains reserved until Release; Check is monitored by the service.
type SQLWitnessRuntimeLock struct{ conn *sql.Conn }

func AcquireSQLWitnessRuntimeLock(ctx context.Context, db *sql.DB) (*SQLWitnessRuntimeLock, error) {
	if db == nil {
		return nil, ErrInvalid
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("open Witness singleton-lock connection: %w", err)
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, witnessRuntimeLockID).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("acquire Witness singleton lock: %w", err)
	}
	if !acquired {
		_ = conn.Close()
		return nil, errors.New("another Witness process already holds the database singleton lock")
	}
	return &SQLWitnessRuntimeLock{conn: conn}, nil
}

func (l *SQLWitnessRuntimeLock) Check(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return errors.New("Witness singleton lock connection is not active")
	}
	var held bool
	err := l.conn.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND objsubid=1
		AND classid=(($1::bigint >> 32) & 4294967295)::oid AND objid=($1::bigint & 4294967295)::oid
	)`, witnessRuntimeLockID).Scan(&held)
	if err != nil {
		return fmt.Errorf("check Witness singleton lock: %w", err)
	}
	if !held {
		return errors.New("Witness singleton database lock was lost")
	}
	return nil
}

func (l *SQLWitnessRuntimeLock) Release(ctx context.Context) error {
	if l == nil || l.conn == nil {
		return nil
	}
	var unlocked bool
	err := l.conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock($1)`, witnessRuntimeLockID).Scan(&unlocked)
	closeErr := l.conn.Close()
	l.conn = nil
	if err != nil {
		return fmt.Errorf("release Witness singleton lock: %w", err)
	}
	if !unlocked {
		return errors.New("Witness singleton advisory lock was not held during release")
	}
	if closeErr != nil {
		return fmt.Errorf("close Witness singleton lock connection: %w", closeErr)
	}
	return nil
}
