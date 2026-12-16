package recoverywitness

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
)

// ensureInstanceBinding enforces the current schema's single-log/single-key
// deployment model. Account/event tables are global to this dedicated database,
// so silently starting a second log ID or a different signing key would mix
// event histories or invalidate historical tree heads.
func (w *SQLWitness) ensureInstanceBinding(ctx context.Context) error {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Witness instance binding: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var locked bool
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS witness_instance_lock`, witnessInstanceLockID).Scan(&locked); err != nil || !locked {
		if err == nil {
			err = errors.New("Witness instance binding lock not acquired")
		}
		return fmt.Errorf("lock Witness instance binding: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_instance
		(singleton_id, log_id, witness_key_id, witness_public_key)
		VALUES (1, $1, $2, $3) ON CONFLICT (singleton_id) DO NOTHING`, w.logID, w.keyID, []byte(w.publicKey)); err != nil {
		return fmt.Errorf("insert Witness instance binding: %w", err)
	}
	var logID, keyID string
	var publicKey []byte
	// The advisory transaction lock serializes instance creation. The instance
	// binding is immutable to the runtime role, so a row-level UPDATE lock is
	// unnecessary and would force an otherwise avoidable UPDATE grant.
	if err := tx.QueryRowContext(ctx, `SELECT log_id, witness_key_id, witness_public_key
		FROM public.keel_witness_instance WHERE singleton_id = 1`).Scan(&logID, &keyID, &publicKey); err != nil {
		return fmt.Errorf("read Witness instance binding: %w", err)
	}
	if logID != w.logID || keyID != w.keyID || subtle.ConstantTimeCompare(publicKey, w.publicKey) != 1 {
		return ErrWitnessInstanceMismatch
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Witness instance binding: %w", err)
	}
	return nil
}
