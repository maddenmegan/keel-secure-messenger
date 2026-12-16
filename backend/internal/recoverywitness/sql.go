package recoverywitness

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"example.org/keel/backend/internal/witnessmerkle"
)

const witnessMigrationLockID int64 = 823945719123
const witnessInstanceLockID int64 = 823945719124
const witnessAnchorTimeout = 3 * time.Second

var ErrWitnessInstanceMismatch = errors.New("Witness database is bound to a different log or signing key")

var witnessSchemaV2Statements = []string{
	`CREATE TABLE public.keel_witness_merkle_state (
		log_id TEXT PRIMARY KEY CHECK (log_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		tree_size BIGINT NOT NULL CHECK (tree_size >= 0),
		root_hash BYTEA NOT NULL CHECK (octet_length(root_hash) = 32),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`,
	`CREATE TABLE public.keel_witness_merkle_leaves (
		log_id TEXT NOT NULL REFERENCES public.keel_witness_merkle_state(log_id) ON DELETE RESTRICT,
		leaf_index BIGINT NOT NULL CHECK (leaf_index >= 0),
		event_sequence BIGINT NOT NULL REFERENCES public.keel_witness_events(event_sequence) ON DELETE RESTRICT,
		leaf_data BYTEA NOT NULL CHECK (octet_length(leaf_data) BETWEEN 1 AND 32768),
		leaf_hash BYTEA NOT NULL CHECK (octet_length(leaf_hash) = 32),
		PRIMARY KEY (log_id, leaf_index),
		UNIQUE (log_id, event_sequence)
	)`,
	`CREATE TABLE public.keel_witness_merkle_nodes (
		log_id TEXT NOT NULL REFERENCES public.keel_witness_merkle_state(log_id) ON DELETE RESTRICT,
		level SMALLINT NOT NULL CHECK (level BETWEEN 0 AND 62),
		node_index BIGINT NOT NULL CHECK (node_index >= 0),
		node_hash BYTEA NOT NULL CHECK (octet_length(node_hash) = 32),
		PRIMARY KEY (log_id, level, node_index)
	)`,
	`CREATE TABLE public.keel_witness_merkle_frontier (
		log_id TEXT NOT NULL REFERENCES public.keel_witness_merkle_state(log_id) ON DELETE RESTRICT,
		level SMALLINT NOT NULL CHECK (level BETWEEN 0 AND 62),
		node_hash BYTEA NOT NULL CHECK (octet_length(node_hash) = 32),
		PRIMARY KEY (log_id, level)
	)`,
	`CREATE TABLE public.keel_witness_merkle_heads (
		log_id TEXT NOT NULL REFERENCES public.keel_witness_merkle_state(log_id) ON DELETE RESTRICT,
		tree_size BIGINT NOT NULL CHECK (tree_size > 0),
		root_hash BYTEA NOT NULL CHECK (octet_length(root_hash) = 32),
		key_id TEXT NOT NULL CHECK (key_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		signed_at TIMESTAMPTZ NOT NULL,
		signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
		PRIMARY KEY (log_id, tree_size)
	)`,
	`CREATE INDEX keel_witness_merkle_leaves_event_sequence_idx ON public.keel_witness_merkle_leaves (event_sequence)`,
}

var witnessSchemaV3Statements = []string{
	`CREATE TABLE public.keel_witness_instance (
		singleton_id SMALLINT PRIMARY KEY CHECK (singleton_id = 1),
		log_id TEXT NOT NULL UNIQUE CHECK (log_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		witness_key_id TEXT NOT NULL CHECK (witness_key_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		witness_public_key BYTEA NOT NULL CHECK (octet_length(witness_public_key) = 32),
		created_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`,
}

var witnessSchemaV4Statements = []string{
	`CREATE TABLE public.keel_witness_issuer_trust_state (
		issuer_id TEXT NOT NULL CHECK (issuer_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		witness_id TEXT NOT NULL CHECK (witness_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		bundle_version BIGINT NOT NULL CHECK (bundle_version > 0),
		bundle_digest BYTEA NOT NULL CHECK (octet_length(bundle_digest) = 32),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		PRIMARY KEY (issuer_id, witness_id)
	)`,
	`CREATE TABLE public.keel_witness_issuer_trust_history (
		issuer_id TEXT NOT NULL CHECK (issuer_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		witness_id TEXT NOT NULL CHECK (witness_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		bundle_version BIGINT NOT NULL CHECK (bundle_version > 0),
		previous_digest BYTEA NOT NULL CHECK (octet_length(previous_digest) = 32),
		bundle_digest BYTEA NOT NULL CHECK (octet_length(bundle_digest) = 32),
		activated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		PRIMARY KEY (issuer_id, witness_id, bundle_version),
		UNIQUE (issuer_id, witness_id, bundle_digest)
	)`,
	`CREATE OR REPLACE FUNCTION public.keel_witness_issuer_trust_history_immutable() RETURNS trigger
	LANGUAGE plpgsql AS $keel_issuer_trust$
	BEGIN
		RAISE EXCEPTION 'Witness issuer trust history is append-only';
	END;
	$keel_issuer_trust$`,
	`CREATE TRIGGER keel_witness_issuer_trust_history_no_update_delete
	BEFORE UPDATE OR DELETE ON public.keel_witness_issuer_trust_history
	FOR EACH ROW EXECUTE FUNCTION public.keel_witness_issuer_trust_history_immutable()`,
	`CREATE TRIGGER keel_witness_issuer_trust_history_no_truncate
	BEFORE TRUNCATE ON public.keel_witness_issuer_trust_history
	FOR EACH STATEMENT EXECUTE FUNCTION public.keel_witness_issuer_trust_history_immutable()`,
}

var witnessSchemaV1Statements = []string{
	`CREATE TABLE public.keel_witness_accounts (
		account_id TEXT PRIMARY KEY CHECK (account_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		root_public_key BYTEA NOT NULL CHECK (octet_length(root_public_key) = 32),
		bootstrap_event_id TEXT NOT NULL UNIQUE CHECK (bootstrap_event_id ~ '^[A-Za-z0-9_-]{8,80}$'),
		attestation_digest BYTEA NOT NULL CHECK (octet_length(attestation_digest) = 32),
		last_envelope_version BIGINT NOT NULL DEFAULT 0 CHECK (last_envelope_version >= 0),
		last_payload_digest BYTEA NULL CHECK (last_payload_digest IS NULL OR octet_length(last_payload_digest) = 32),
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		CHECK ((last_envelope_version = 0 AND last_payload_digest IS NULL) OR (last_envelope_version > 0 AND last_payload_digest IS NOT NULL))
	)`,
	`CREATE TABLE public.keel_witness_events (
		event_sequence BIGSERIAL PRIMARY KEY,
		event_type TEXT NOT NULL CHECK (event_type IN ('account_root_registered', 'envelope_appended')),
		account_id TEXT NOT NULL REFERENCES public.keel_witness_accounts(account_id) ON DELETE RESTRICT,
		bootstrap_event_id TEXT UNIQUE,
		attestation_digest BYTEA CHECK (attestation_digest IS NULL OR octet_length(attestation_digest) = 32),
		envelope_version BIGINT CHECK (envelope_version IS NULL OR envelope_version > 0),
		payload_digest BYTEA CHECK (payload_digest IS NULL OR octet_length(payload_digest) = 32),
		occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		CHECK (
			(event_type = 'account_root_registered' AND bootstrap_event_id IS NOT NULL AND attestation_digest IS NOT NULL AND envelope_version IS NULL AND payload_digest IS NULL)
			OR
			(event_type = 'envelope_appended' AND bootstrap_event_id IS NULL AND attestation_digest IS NULL AND envelope_version IS NOT NULL AND payload_digest IS NOT NULL)
		)
	)`,
	`CREATE INDEX keel_witness_events_account_sequence_idx ON public.keel_witness_events (account_id, event_sequence)`,
}

// SQLWitness stores monotonic root/envelope state in a dedicated PostgreSQL
// database and delegates anti-rollback checks to an independent MonotonicAnchor.
// It accepts any crypto.Signer with an Ed25519 public key, allowing a KMS/HSM
// adapter to sign checkpoints without exporting the private key.
type SQLWitness struct {
	db                  *sql.DB
	logID               string
	keyID               string
	signer              crypto.Signer
	publicKey           ed25519.PublicKey
	anchor              MonotonicAnchor
	treeAnchor          TransparencyTreeAnchor
	treeAnchorPublicKey ed25519.PublicKey
	treeAnchorKeyID     string
	merkle              *witnessmerkle.SQLLog
	now                 func() time.Time
}

func NewSQLWitness(
	db *sql.DB,
	logID string,
	signer crypto.Signer,
	anchor MonotonicAnchor,
	treeAnchor TransparencyTreeAnchor,
	treeAnchorPublicKey ed25519.PublicKey,
	treeAnchorKeyID string,
	now func() time.Time,
) (*SQLWitness, error) {
	if db == nil || !validOpaque(logID) || signer == nil || anchor == nil || treeAnchor == nil ||
		len(treeAnchorPublicKey) != ed25519.PublicKeySize || treeAnchorKeyID != DeriveTransparencyAnchorKeyID(treeAnchorPublicKey) {
		return nil, ErrInvalid
	}
	publicKey, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	keyID := DeriveWitnessKeyID(publicKey)
	merkleLog, err := witnessmerkle.NewSQLLog(db, logID, keyID, signer, now)
	if err != nil {
		return nil, ErrInvalid
	}
	return &SQLWitness{
		db: db, logID: logID, keyID: keyID, signer: signer,
		publicKey: append(ed25519.PublicKey(nil), publicKey...),
		anchor:    anchor, treeAnchor: treeAnchor,
		treeAnchorPublicKey: append(ed25519.PublicKey(nil), treeAnchorPublicKey...),
		treeAnchorKeyID:     treeAnchorKeyID,
		merkle:              merkleLog, now: now,
	}, nil
}

func (w *SQLWitness) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), w.publicKey...)
}

func (w *SQLWitness) Ready(ctx context.Context) error {
	if err := w.db.PingContext(ctx); err != nil {
		return fmt.Errorf("witness database unavailable: %w", err)
	}
	if err := w.anchor.Ready(ctx); err != nil {
		return fmt.Errorf("witness account rollback anchor unavailable: %w", err)
	}
	if err := w.treeAnchor.Ready(ctx); err != nil {
		return fmt.Errorf("witness global transparency anchor unavailable: %w", err)
	}
	if _, _, err := w.ensureGlobalTreeHeadAnchored(ctx); err != nil {
		return fmt.Errorf("witness transparency log is not ready: %w", err)
	}
	return nil
}

// MigrateSQLWitness installs the versioned schema in a dedicated Witness
// database. It fails closed on an untracked pre-existing schema or a changed
// migration fingerprint. The application must not point this database at the
// primary KEEL API cluster.
func MigrateSQLWitness(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrInvalid
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return fmt.Errorf("begin witness schema migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var locked bool
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS witness_schema_lock`, witnessMigrationLockID).Scan(&locked); err != nil || !locked {
		if err == nil {
			err = errors.New("witness migration advisory lock was not acquired")
		}
		return fmt.Errorf("lock witness schema migration: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.keel_witness_schema_migrations (
		version BIGINT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		checksum BYTEA NOT NULL CHECK (octet_length(checksum) = 32),
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create witness migration ledger: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT version, name, checksum FROM public.keel_witness_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read witness migration ledger: %w", err)
	}
	type migrationRecord struct {
		version  int64
		name     string
		checksum []byte
	}
	var applied []migrationRecord
	for rows.Next() {
		var item migrationRecord
		if err := rows.Scan(&item.version, &item.name, &item.checksum); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan witness migration ledger: %w", err)
		}
		applied = append(applied, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate witness migration ledger: %w", err)
	}
	_ = rows.Close()

	fingerprintV1 := sha256.Sum256([]byte(strings.Join(witnessSchemaV1Statements, "\n;\n")))
	fingerprintV2 := sha256.Sum256([]byte(strings.Join(witnessSchemaV2Statements, "\n;\n")))
	fingerprintV3 := sha256.Sum256([]byte(strings.Join(witnessSchemaV3Statements, "\n;\n")))
	fingerprintV4 := sha256.Sum256([]byte(strings.Join(witnessSchemaV4Statements, "\n;\n")))
	if len(applied) == 0 {
		var untrackedTables bool
		if err := tx.QueryRowContext(ctx, `SELECT
			to_regclass('public.keel_witness_accounts') IS NOT NULL OR
			to_regclass('public.keel_witness_events') IS NOT NULL OR
			to_regclass('public.keel_witness_issuer_trust_state') IS NOT NULL OR
			to_regclass('public.keel_witness_issuer_trust_history') IS NOT NULL`).Scan(&untrackedTables); err != nil {
			return fmt.Errorf("inspect untracked witness tables: %w", err)
		}
		if untrackedTables {
			return errors.New("untracked Witness tables exist without a migration ledger; refusing to adopt them")
		}
		for _, statement := range witnessSchemaV1Statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply Witness schema v1: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_schema_migrations (version, name, checksum) VALUES (1, '001_witness_state', $1)`, fingerprintV1[:]); err != nil {
			return fmt.Errorf("record Witness schema v1: %w", err)
		}
		applied = append(applied, migrationRecord{version: 1, name: "001_witness_state", checksum: fingerprintV1[:]})
	}
	if len(applied) == 0 || applied[0].version != 1 || applied[0].name != "001_witness_state" || subtle.ConstantTimeCompare(applied[0].checksum, fingerprintV1[:]) != 1 {
		return errors.New("Witness schema v1 migration history is unknown or has changed; refusing startup")
	}
	if len(applied) >= 2 && (applied[1].version != 2 || applied[1].name != "002_witness_merkle_log" || subtle.ConstantTimeCompare(applied[1].checksum, fingerprintV2[:]) != 1) {
		return errors.New("Witness schema v2 migration history is unknown or has changed; refusing startup")
	}
	if len(applied) == 1 {
		for _, statement := range witnessSchemaV2Statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply Witness schema v2: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_schema_migrations (version, name, checksum) VALUES (2, '002_witness_merkle_log', $1)`, fingerprintV2[:]); err != nil {
			return fmt.Errorf("record Witness schema v2: %w", err)
		}
		applied = append(applied, migrationRecord{version: 2, name: "002_witness_merkle_log", checksum: fingerprintV2[:]})
	}
	if len(applied) == 2 {
		for _, statement := range witnessSchemaV3Statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply Witness schema v3: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_schema_migrations (version, name, checksum) VALUES (3, '003_witness_instance_binding', $1)`, fingerprintV3[:]); err != nil {
			return fmt.Errorf("record Witness schema v3: %w", err)
		}
		applied = append(applied, migrationRecord{version: 3, name: "003_witness_instance_binding", checksum: fingerprintV3[:]})
	}
	if len(applied) < 3 || applied[2].version != 3 || applied[2].name != "003_witness_instance_binding" || subtle.ConstantTimeCompare(applied[2].checksum, fingerprintV3[:]) != 1 {
		return errors.New("Witness schema v3 migration history is unknown or has changed; refusing startup")
	}
	if len(applied) == 3 {
		for _, statement := range witnessSchemaV4Statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply Witness schema v4: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_schema_migrations (version, name, checksum) VALUES (4, '004_issuer_trust_bundles', $1)`, fingerprintV4[:]); err != nil {
			return fmt.Errorf("record Witness schema v4: %w", err)
		}
		applied = append(applied, migrationRecord{version: 4, name: "004_issuer_trust_bundles", checksum: fingerprintV4[:]})
	} else if len(applied) != 4 || applied[3].version != 4 || applied[3].name != "004_issuer_trust_bundles" || subtle.ConstantTimeCompare(applied[3].checksum, fingerprintV4[:]) != 1 {
		return errors.New("Witness schema v4 migration history is unknown or has changed; refusing startup")
	}
	var missingTables bool
	if err := tx.QueryRowContext(ctx, `SELECT
		to_regclass('public.keel_witness_accounts') IS NULL OR
		to_regclass('public.keel_witness_events') IS NULL OR
		to_regclass('public.keel_witness_merkle_state') IS NULL OR
		to_regclass('public.keel_witness_merkle_leaves') IS NULL OR
		to_regclass('public.keel_witness_merkle_nodes') IS NULL OR
		to_regclass('public.keel_witness_merkle_frontier') IS NULL OR
		to_regclass('public.keel_witness_merkle_heads') IS NULL OR
		to_regclass('public.keel_witness_instance') IS NULL OR
		to_regclass('public.keel_witness_issuer_trust_state') IS NULL OR
		to_regclass('public.keel_witness_issuer_trust_history') IS NULL`).Scan(&missingTables); err != nil {
		return fmt.Errorf("verify Witness schema tables: %w", err)
	}
	if missingTables {
		return errors.New("Witness schema ledger exists but a required table is missing; refusing startup")
	}
	var issuerTrustHistoryReady bool
	if err := tx.QueryRowContext(ctx, `SELECT
		to_regprocedure('public.keel_witness_issuer_trust_history_immutable()') IS NOT NULL
		AND (SELECT count(*) = 2 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_witness_issuer_trust_history'::regclass
			AND tgname IN ('keel_witness_issuer_trust_history_no_update_delete','keel_witness_issuer_trust_history_no_truncate')
			AND tgenabled IN ('O','A') AND NOT tgisinternal)
		AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_witness_issuer_trust_history'::regclass
			AND tgname='keel_witness_issuer_trust_history_no_update_delete' AND tgtype=27 AND tgenabled IN ('O','A') AND NOT tgisinternal)
		AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='public.keel_witness_issuer_trust_history'::regclass
			AND tgname='keel_witness_issuer_trust_history_no_truncate' AND tgtype=34 AND tgenabled IN ('O','A') AND NOT tgisinternal)`).Scan(&issuerTrustHistoryReady); err != nil {
		return fmt.Errorf("verify Witness issuer-trust history triggers: %w", err)
	}
	if !issuerTrustHistoryReady {
		return errors.New("Witness issuer-trust history append-only triggers are missing or disabled; refusing startup")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Witness schema migration: %w", err)
	}
	return nil
}

func (w *SQLWitness) RegisterAccountRootAttestedContext(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	if !validOpaque(accountID) || !validOpaque(eventID) || len(rootPublicKey) != ed25519.PublicKeySize || attestationDigest == ([32]byte{}) {
		return ErrInvalid
	}
	if err := w.ensureMerkleBackfill(ctx); err != nil {
		return fmt.Errorf("ensure Witness Merkle history before registration: %w", err)
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Witness root registration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := w.merkle.LockTx(ctx, tx); err != nil {
		return err
	}
	if err := lockWitnessAccount(ctx, tx, accountID); err != nil {
		return err
	}
	var storedRoot, storedDigest []byte
	var storedEvent string
	// lockWitnessAccount holds the per-account transaction advisory lock, so
	// a row-level FOR UPDATE lock (and broad table UPDATE privilege) is not
	// required here.
	err = tx.QueryRowContext(ctx, `SELECT root_public_key, bootstrap_event_id, attestation_digest
		FROM public.keel_witness_accounts WHERE account_id = $1`, accountID).Scan(&storedRoot, &storedEvent, &storedDigest)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_accounts
			(account_id, root_public_key, bootstrap_event_id, attestation_digest)
			VALUES ($1, $2, $3, $4)`, accountID, []byte(rootPublicKey), eventID, attestationDigest[:]); err != nil {
			return mapWitnessSQLError("insert Witness root registration", err)
		}
		var eventSequence int64
		var occurredAt time.Time
		if err := tx.QueryRowContext(ctx, `INSERT INTO public.keel_witness_events
			(event_type, account_id, bootstrap_event_id, attestation_digest)
			VALUES ('account_root_registered', $1, $2, $3)
			RETURNING event_sequence, occurred_at`, accountID, eventID, attestationDigest[:]).Scan(&eventSequence, &occurredAt); err != nil {
			return mapWitnessSQLError("append Witness root registration event", err)
		}
		leaf, err := encodeRootRegistrationMerkleLeaf(eventSequence, accountID, eventID, attestationDigest, occurredAt)
		if err != nil {
			return err
		}
		if _, err := w.merkle.AppendTx(ctx, tx, uint64(eventSequence), leaf); err != nil {
			return fmt.Errorf("append Witness root-registration transparency leaf: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("read Witness root registration: %w", err)
	} else if subtle.ConstantTimeCompare(storedRoot, rootPublicKey) != 1 || storedEvent != eventID || subtle.ConstantTimeCompare(storedDigest, attestationDigest[:]) != 1 {
		return ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Witness root registration (outcome may be uncertain): %w", err)
	}
	anchorCtx, cancelAnchor := context.WithTimeout(ctx, witnessAnchorTimeout)
	defer cancelAnchor()
	if err := w.anchor.RegisterRoot(anchorCtx, accountID, rootPublicKey, eventID, attestationDigest); err != nil {
		return mapAnchorError("register root with independent account anchor", err)
	}
	if _, _, err := w.ensureGlobalTreeHeadAnchored(ctx); err != nil {
		return err
	}
	return nil
}

func (w *SQLWitness) AppendEnvelopeContext(ctx context.Context, accountID string, version uint64, canonicalPayload, rootSignature []byte) error {
	if !validOpaque(accountID) || version == 0 || version > math.MaxInt64 || len(canonicalPayload) == 0 || len(canonicalPayload) > 16*1024 || len(rootSignature) != ed25519.SignatureSize {
		return ErrInvalid
	}
	if err := w.ensureMerkleBackfill(ctx); err != nil {
		return fmt.Errorf("ensure Witness Merkle history before envelope append: %w", err)
	}
	payloadAccount, payloadVersion, ok := parseEnvelopePayload(canonicalPayload)
	if !ok || payloadAccount != accountID || payloadVersion != version {
		return ErrInvalid
	}
	payloadDigest := sha256.Sum256(canonicalPayload)
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Witness envelope append: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := w.merkle.LockTx(ctx, tx); err != nil {
		return err
	}
	if err := lockWitnessAccount(ctx, tx, accountID); err != nil {
		return err
	}
	var rootPublicKey, attestationBytes []byte
	var bootstrapEventID string
	var currentVersion int64
	var currentDigest []byte
	err = tx.QueryRowContext(ctx, `SELECT root_public_key, bootstrap_event_id, attestation_digest, last_envelope_version, last_payload_digest
		FROM public.keel_witness_accounts WHERE account_id = $1`, accountID).
		Scan(&rootPublicKey, &bootstrapEventID, &attestationBytes, &currentVersion, &currentDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotRegistered
	}
	if err != nil {
		return fmt.Errorf("read Witness envelope head: %w", err)
	}
	if len(rootPublicKey) != ed25519.PublicKeySize || len(attestationBytes) != sha256.Size || !ed25519.Verify(ed25519.PublicKey(rootPublicKey), canonicalPayload, rootSignature) || currentVersion < 0 {
		return ErrInvalid
	}

	if currentVersion == int64(version) {
		if len(currentDigest) != sha256.Size || subtle.ConstantTimeCompare(currentDigest, payloadDigest[:]) != 1 {
			return ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit idempotent Witness append (outcome may be uncertain): %w", err)
		}
		anchorCtx, cancelAnchor := context.WithTimeout(ctx, witnessAnchorTimeout)
		if err := w.anchor.AdvanceHead(anchorCtx, accountID, ed25519.PublicKey(rootPublicKey), bootstrapEventID, bytesToDigest(attestationBytes), version, payloadDigest); err != nil {
			cancelAnchor()
			return mapAnchorError("confirm idempotent Witness account head", err)
		}
		cancelAnchor()
		if _, _, err := w.ensureGlobalTreeHeadAnchored(ctx); err != nil {
			return err
		}
		return nil
	}
	if currentVersion == math.MaxInt64 || int64(version) != currentVersion+1 {
		return ErrRollback
	}
	var currentHeadDigest [32]byte
	if currentVersion > 0 {
		if len(currentDigest) != sha256.Size {
			return ErrInvalid
		}
		copy(currentHeadDigest[:], currentDigest)
	} else if len(currentDigest) != 0 {
		return ErrInvalid
	}
	anchorCtx, cancelAnchor := context.WithTimeout(ctx, witnessAnchorTimeout)
	if err := w.anchor.VerifyHead(anchorCtx, accountID, ed25519.PublicKey(rootPublicKey), bootstrapEventID, bytesToDigest(attestationBytes), uint64(currentVersion), currentHeadDigest); err != nil {
		cancelAnchor()
		return mapAnchorError("verify current head before append", err)
	}
	cancelAnchor()
	if _, err := tx.ExecContext(ctx, `UPDATE public.keel_witness_accounts
		SET last_envelope_version = $2, last_payload_digest = $3, updated_at = now()
		WHERE account_id = $1`, accountID, int64(version), payloadDigest[:]); err != nil {
		return mapWitnessSQLError("update Witness envelope head", err)
	}
	var eventSequence int64
	var occurredAt time.Time
	if err := tx.QueryRowContext(ctx, `INSERT INTO public.keel_witness_events
		(event_type, account_id, envelope_version, payload_digest)
		VALUES ('envelope_appended', $1, $2, $3)
		RETURNING event_sequence, occurred_at`, accountID, int64(version), payloadDigest[:]).Scan(&eventSequence, &occurredAt); err != nil {
		return mapWitnessSQLError("append Witness envelope event", err)
	}
	leaf, err := encodeEnvelopeMerkleLeaf(eventSequence, accountID, version, payloadDigest, occurredAt)
	if err != nil {
		return err
	}
	if _, err := w.merkle.AppendTx(ctx, tx, uint64(eventSequence), leaf); err != nil {
		return fmt.Errorf("append Witness envelope transparency leaf: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Witness envelope append (outcome may be uncertain): %w", err)
	}
	anchorCtx, cancelAnchor = context.WithTimeout(ctx, witnessAnchorTimeout)
	if err := w.anchor.AdvanceHead(anchorCtx, accountID, ed25519.PublicKey(rootPublicKey), bootstrapEventID, bytesToDigest(attestationBytes), version, payloadDigest); err != nil {
		cancelAnchor()
		return mapAnchorError("advance independent account Witness anchor", err)
	}
	cancelAnchor()
	if _, _, err := w.ensureGlobalTreeHeadAnchored(ctx); err != nil {
		return err
	}
	return nil
}

func (w *SQLWitness) LatestCheckpointContext(ctx context.Context, accountID string, nonce, rootSignature []byte) (Checkpoint, error) {
	if !validOpaque(accountID) || len(nonce) != 32 || len(rootSignature) != ed25519.SignatureSize {
		return Checkpoint{}, ErrInvalid
	}
	if err := w.ensureMerkleBackfill(ctx); err != nil {
		return Checkpoint{}, fmt.Errorf("ensure Witness Merkle history before checkpoint: %w", err)
	}
	// Keep a consistent lock order with append operations: global Merkle state
	// first, account row second. Locking the account first and then reconciling
	// the global anchor would invert AppendTx's lock order and could deadlock.
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("begin Witness checkpoint read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := w.merkle.LockReadTx(ctx, tx); err != nil {
		return Checkpoint{}, err
	}
	var rootPublicKey, attestationBytes, payloadDigest []byte
	var bootstrapEventID string
	var version int64
	// LockReadTx already holds the shared global-log advisory lock. All account
	// mutations acquire its exclusive counterpart before touching this row.
	err = tx.QueryRowContext(ctx, `SELECT root_public_key, bootstrap_event_id, attestation_digest, last_envelope_version, last_payload_digest
		FROM public.keel_witness_accounts WHERE account_id = $1`, accountID).
		Scan(&rootPublicKey, &bootstrapEventID, &attestationBytes, &version, &payloadDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return Checkpoint{}, ErrNotRegistered
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("read Witness checkpoint head: %w", err)
	}
	if version <= 0 || len(payloadDigest) != sha256.Size {
		return Checkpoint{}, ErrNoCheckpoint
	}
	if len(rootPublicKey) != ed25519.PublicKeySize || len(attestationBytes) != sha256.Size {
		return Checkpoint{}, ErrInvalid
	}
	requestPayload, err := CheckpointRequestPayload(accountID, nonce)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(rootPublicKey), requestPayload, rootSignature) {
		return Checkpoint{}, ErrInvalid
	}
	var attestationDigest [32]byte
	copy(attestationDigest[:], attestationBytes)
	var digest [32]byte
	copy(digest[:], payloadDigest)
	anchorCtx, cancelAnchor := context.WithTimeout(ctx, witnessAnchorTimeout)
	if err := w.anchor.VerifyHead(anchorCtx, accountID, ed25519.PublicKey(rootPublicKey), bootstrapEventID, attestationDigest, uint64(version), digest); err != nil {
		cancelAnchor()
		return Checkpoint{}, mapAnchorError("verify independent Witness head", err)
	}
	cancelAnchor()
	if _, _, err := w.ensureGlobalTreeHeadAnchoredNoBackfill(ctx); err != nil {
		return Checkpoint{}, err
	}

	now := w.now().UTC()
	checkpoint := Checkpoint{LogID: w.logID, WitnessKeyID: w.keyID, AccountID: accountID, KeyVersion: uint64(version), PayloadHash: digest, IssuedAt: now, ExpiresAt: now.Add(checkpointTTL)}
	copy(checkpoint.RootPublicKey[:], rootPublicKey)
	copy(checkpoint.Nonce[:], nonce)
	signature, err := w.signer.Sign(rand.Reader, checkpointPayload(checkpoint), crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(w.publicKey, checkpointPayload(checkpoint), signature) {
		if err == nil {
			err = errors.New("KMS/HSM returned an invalid Ed25519 signature")
		}
		return Checkpoint{}, fmt.Errorf("sign Witness checkpoint: %w", err)
	}
	checkpoint.Signature = append([]byte(nil), signature...)
	if err := tx.Commit(); err != nil {
		return Checkpoint{}, fmt.Errorf("commit Witness checkpoint read: %w", err)
	}
	return checkpoint, nil
}

func lockWitnessAccount(ctx context.Context, tx *sql.Tx, accountID string) error {
	var locked bool
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtextextended($1, 0))) AS witness_account_lock`, accountID).Scan(&locked); err != nil {
		return fmt.Errorf("lock Witness account head: %w", err)
	}
	if !locked {
		return errors.New("Witness account advisory lock not acquired")
	}
	return nil
}

func bytesToDigest(value []byte) [32]byte {
	var result [32]byte
	copy(result[:], value)
	return result
}

func mapWitnessSQLError(operation string, err error) error {
	var stateError interface{ SQLState() string }
	if errors.As(err, &stateError) && stateError.SQLState() == "23505" {
		return fmt.Errorf("%s: %w", operation, ErrConflict)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func mapAnchorError(operation string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrRollback) || errors.Is(err, ErrAnchorMismatch) {
		return fmt.Errorf("%s: %w", operation, ErrAnchorMismatch)
	}
	return fmt.Errorf("%s: %w", operation, ErrAnchorUnavailable)
}
