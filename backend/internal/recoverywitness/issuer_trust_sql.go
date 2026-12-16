package recoverywitness

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
)

const issuerTrustHistoryBatchSize = 256

// SQLIssuerTrustStateStore persists accepted issuer trust-bundle heads and an
// append-only digest chain in the dedicated Witness PostgreSQL database.
// Database-backup rollback remains an external operational threat: production
// must export/pin the accepted head in a separately administered trust domain.
type SQLIssuerTrustStateStore struct {
	db *sql.DB
}

func NewSQLIssuerTrustStateStore(db *sql.DB) (*SQLIssuerTrustStateStore, error) {
	if db == nil {
		return nil, ErrInvalid
	}
	return &SQLIssuerTrustStateStore{db: db}, nil
}

func (s *SQLIssuerTrustStateStore) Load(ctx context.Context, issuerID, witnessID string) (IssuerTrustHead, error) {
	if s == nil || s.db == nil || !validOpaque(issuerID) || !validOpaque(witnessID) {
		return IssuerTrustHead{}, ErrInvalid
	}
	var version int64
	var digest []byte
	err := s.db.QueryRowContext(ctx, `SELECT bundle_version, bundle_digest
		FROM public.keel_witness_issuer_trust_state WHERE issuer_id=$1 AND witness_id=$2`, issuerID, witnessID).Scan(&version, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return IssuerTrustHead{}, nil
	}
	if err != nil {
		return IssuerTrustHead{}, fmt.Errorf("load Enrollment Authority trust state: %w", err)
	}
	if version < 1 || len(digest) != 32 {
		return IssuerTrustHead{}, errors.New("stored Enrollment Authority trust state is malformed")
	}
	var head IssuerTrustHead
	head.Version = uint64(version)
	copy(head.Digest[:], digest)
	return head, nil
}

// WithCurrentHead holds a shared PostgreSQL advisory lock while validate runs.
// Advance uses the corresponding exclusive transaction lock, so key revocation
// or rotation cannot commit halfway through an attestation verification.
func (s *SQLIssuerTrustStateStore) WithCurrentHead(ctx context.Context, issuerID, witnessID string, expected IssuerTrustHead, validate func() error) error {
	if s == nil || s.db == nil || !validOpaque(issuerID) || !validOpaque(witnessID) || validate == nil {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin issuer trust verification lease: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	lockID := issuerTrustLockID(issuerID, witnessID)
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock_shared($1)) AS issuer_trust_read_lease`, lockID).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("issuer trust shared verification lock was not acquired")
		}
		return fmt.Errorf("acquire issuer trust verification lease: %w", err)
	}
	var current IssuerTrustHead
	var version int64
	var digest []byte
	err = tx.QueryRowContext(ctx, `SELECT bundle_version,bundle_digest FROM public.keel_witness_issuer_trust_state
		WHERE issuer_id=$1 AND witness_id=$2`, issuerID, witnessID).Scan(&version, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		current = IssuerTrustHead{}
	} else if err != nil {
		return fmt.Errorf("read issuer trust high-water mark under verification lease: %w", err)
	} else {
		if version < 1 || len(digest) != 32 {
			return errors.New("issuer trust high-water mark is malformed under verification lease")
		}
		current.Version = uint64(version)
		copy(current.Digest[:], digest)
	}
	if current != expected {
		return ErrIssuerTrustRefresh
	}
	if err := validate(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("release issuer trust verification lease: %w", err)
	}
	return nil
}

func (s *SQLIssuerTrustStateStore) Advance(ctx context.Context, issuerID, witnessID string, expected, next IssuerTrustHead) error {
	if s == nil || s.db == nil || !validOpaque(issuerID) || !validOpaque(witnessID) || !validIssuerTrustTransition(expected, next) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin issuer trust transition: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	lockID := issuerTrustLockID(issuerID, witnessID)
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS issuer_trust_lock`, lockID).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("issuer trust transaction lock was not acquired")
		}
		return fmt.Errorf("lock issuer trust transition: %w", err)
	}

	var current IssuerTrustHead
	var version int64
	var digest []byte
	// The exclusive issuer/witness advisory lock serializes the current-head
	// transition. Avoid FOR UPDATE so the runtime role needs only the two
	// explicitly mutable column grants, not table-wide UPDATE.
	err = tx.QueryRowContext(ctx, `SELECT bundle_version, bundle_digest FROM public.keel_witness_issuer_trust_state
		WHERE issuer_id=$1 AND witness_id=$2`, issuerID, witnessID).Scan(&version, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		current = IssuerTrustHead{}
	} else if err != nil {
		return fmt.Errorf("read current issuer trust head: %w", err)
	} else {
		if version < 1 || len(digest) != 32 {
			return errors.New("current issuer trust head is malformed")
		}
		current.Version = uint64(version)
		copy(current.Digest[:], digest)
	}
	if current == next {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit idempotent issuer trust transition: %w", err)
		}
		return nil
	}
	if current != expected {
		return ErrIssuerTrustConflict
	}

	if expected.Version == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_issuer_trust_state
			(issuer_id,witness_id,bundle_version,bundle_digest) VALUES ($1,$2,$3,$4)`, issuerID, witnessID, int64(next.Version), next.Digest[:]); err != nil {
			return fmt.Errorf("insert issuer trust state: %w", err)
		}
	} else {
		result, err := tx.ExecContext(ctx, `UPDATE public.keel_witness_issuer_trust_state
			SET bundle_version=$3,bundle_digest=$4,updated_at=now()
			WHERE issuer_id=$1 AND witness_id=$2 AND bundle_version=$5 AND bundle_digest=$6`,
			issuerID, witnessID, int64(next.Version), next.Digest[:], int64(expected.Version), expected.Digest[:])
		if err != nil {
			return fmt.Errorf("advance issuer trust state: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil || rows != 1 {
			if err != nil {
				return fmt.Errorf("verify issuer trust state update: %w", err)
			}
			return ErrIssuerTrustConflict
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_issuer_trust_history
		(issuer_id,witness_id,bundle_version,previous_digest,bundle_digest)
		VALUES ($1,$2,$3,$4,$5)`, issuerID, witnessID, int64(next.Version), expected.Digest[:], next.Digest[:]); err != nil {
		return fmt.Errorf("append issuer trust history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit issuer trust transition (outcome may be uncertain): %w", err)
	}
	return nil
}

// VerifyHistory checks the complete append-only digest chain in bounded
// keyset batches and ensures it ends at the currently accepted state.
func (s *SQLIssuerTrustStateStore) VerifyHistory(ctx context.Context, issuerID, witnessID string) error {
	_, err := s.LoadAndVerifyHistory(ctx, issuerID, witnessID)
	return err
}

// LoadAndVerifyHistory acquires the advisory lock first, then reads the
// current head and verifies the complete append-only history in one
// READ COMMITTED transaction. Acquiring the lock before the reads ensures a
// transaction that waited for a concurrent writer sees that writer's commit.
func (s *SQLIssuerTrustStateStore) LoadAndVerifyHistory(ctx context.Context, issuerID, witnessID string) (IssuerTrustHead, error) {
	if s == nil || s.db == nil || !validOpaque(issuerID) || !validOpaque(witnessID) {
		return IssuerTrustHead{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return IssuerTrustHead{}, fmt.Errorf("begin issuer trust history verification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	lockID := issuerTrustLockID(issuerID, witnessID)
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS issuer_trust_history_lock`, lockID).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("issuer trust history lock was not acquired")
		}
		return IssuerTrustHead{}, fmt.Errorf("lock issuer trust history verification: %w", err)
	}

	var state IssuerTrustHead
	var version int64
	var stateDigest []byte
	err = tx.QueryRowContext(ctx, `SELECT bundle_version,bundle_digest FROM public.keel_witness_issuer_trust_state
		WHERE issuer_id=$1 AND witness_id=$2`, issuerID, witnessID).Scan(&version, &stateDigest)
	if errors.Is(err, sql.ErrNoRows) {
		var count int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_issuer_trust_history WHERE issuer_id=$1 AND witness_id=$2`, issuerID, witnessID).Scan(&count); err != nil {
			return IssuerTrustHead{}, fmt.Errorf("check uninitialized issuer trust history: %w", err)
		}
		if count != 0 {
			return IssuerTrustHead{}, errors.New("issuer trust history exists without a current state row")
		}
		if err := tx.Commit(); err != nil {
			return IssuerTrustHead{}, err
		}
		return IssuerTrustHead{}, nil
	}
	if err != nil {
		return IssuerTrustHead{}, fmt.Errorf("read issuer trust state during history verification: %w", err)
	}
	if version < 1 || len(stateDigest) != 32 {
		return IssuerTrustHead{}, errors.New("stored issuer trust state is malformed")
	}
	state.Version = uint64(version)
	copy(state.Digest[:], stateDigest)

	var expectedVersion uint64 = 1
	var expectedPrevious [32]byte
	var lastDigest [32]byte
	var lastVersion uint64
	for {
		rows, err := tx.QueryContext(ctx, `SELECT bundle_version,previous_digest,bundle_digest
			FROM public.keel_witness_issuer_trust_history
			WHERE issuer_id=$1 AND witness_id=$2 AND bundle_version >= $3
			ORDER BY bundle_version LIMIT $4`, issuerID, witnessID, int64(expectedVersion), issuerTrustHistoryBatchSize)
		if err != nil {
			return IssuerTrustHead{}, fmt.Errorf("read issuer trust history batch: %w", err)
		}
		count := 0
		for rows.Next() {
			var rowVersion int64
			var previous, digest []byte
			if err := rows.Scan(&rowVersion, &previous, &digest); err != nil {
				_ = rows.Close()
				return IssuerTrustHead{}, fmt.Errorf("scan issuer trust history: %w", err)
			}
			if rowVersion < 1 || uint64(rowVersion) != expectedVersion || len(previous) != 32 || len(digest) != 32 ||
				subtle.ConstantTimeCompare(previous, expectedPrevious[:]) != 1 || subtle.ConstantTimeCompare(digest, make([]byte, 32)) == 1 {
				_ = rows.Close()
				return IssuerTrustHead{}, errors.New("issuer trust history contains a gap, zero digest or broken digest link")
			}
			copy(lastDigest[:], digest)
			lastVersion = uint64(rowVersion)
			copy(expectedPrevious[:], digest)
			expectedVersion++
			count++
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return IssuerTrustHead{}, fmt.Errorf("iterate issuer trust history: %w", err)
		}
		if err := rows.Close(); err != nil {
			return IssuerTrustHead{}, fmt.Errorf("close issuer trust history batch: %w", err)
		}
		if count < issuerTrustHistoryBatchSize {
			break
		}
	}
	if lastVersion != state.Version || subtle.ConstantTimeCompare(lastDigest[:], state.Digest[:]) != 1 {
		return IssuerTrustHead{}, errors.New("issuer trust history does not match the accepted high-water mark")
	}
	if err := tx.Commit(); err != nil {
		return IssuerTrustHead{}, err
	}
	return state, nil
}

func issuerTrustLockID(issuerID, witnessID string) int64 {
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(issuerID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(witnessID))
	return int64(hash.Sum64())
}
