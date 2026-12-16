package recoverywitness

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"example.org/keel/backend/internal/witnessmerkle"
)

const witnessMerkleBackfillBatchSize = 256

// ensureMerkleBackfill safely upgrades an existing v1 Witness database whose
// account/event history predates the durable Merkle log. It backfills only an
// entirely empty Merkle store. A partial or contradictory store fails closed.
// Historical events are read in bounded keyset-paginated batches so migration
// memory use does not grow with the lifetime size of the Witness log.
func (w *SQLWitness) ensureMerkleBackfill(ctx context.Context) error {
	if err := w.ensureInstanceBinding(ctx); err != nil {
		return err
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Witness Merkle backfill check: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := w.merkle.LockTx(ctx, tx); err != nil {
		return err
	}
	var treeSize int64
	var root []byte
	if err := tx.QueryRowContext(ctx, `SELECT tree_size, root_hash FROM public.keel_witness_merkle_state
		WHERE log_id = $1`, w.logID).Scan(&treeSize, &root); err != nil {
		return fmt.Errorf("read Witness Merkle backfill state: %w", err)
	}
	if treeSize < 0 || len(root) != witnessmerkle.HashSize {
		return witnessmerkle.ErrInvalidTree
	}
	var eventCount, leafCount int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_events`).Scan(&eventCount); err != nil {
		return fmt.Errorf("count legacy Witness events: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_merkle_leaves WHERE log_id = $1`, w.logID).Scan(&leafCount); err != nil {
		return fmt.Errorf("count Witness Merkle leaves: %w", err)
	}
	if leafCount == eventCount && treeSize == eventCount {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit Witness Merkle backfill check: %w", err)
		}
		return w.merkle.VerifyStoredState(ctx)
	}
	if leafCount != 0 || treeSize != 0 {
		return errors.New("Witness Merkle history is partially populated; refusing automatic repair")
	}
	if eventCount == 0 {
		emptyRoot := witnessmerkle.EmptyRoot()
		if subtle.ConstantTimeCompare(root, emptyRoot[:]) != 1 {
			return witnessmerkle.ErrInvalidTree
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit empty Witness Merkle state: %w", err)
		}
		return w.merkle.VerifyStoredState(ctx)
	}

	type storedEvent struct {
		sequence          int64
		eventType         string
		accountID         string
		bootstrapEventID  sql.NullString
		attestationDigest []byte
		envelopeVersion   sql.NullInt64
		payloadDigest     []byte
		occurredAt        sql.NullTime
	}
	var lastSequence int64
	var inserted int64
	for {
		rows, err := tx.QueryContext(ctx, `SELECT event_sequence, event_type, account_id, bootstrap_event_id,
			attestation_digest, envelope_version, payload_digest, occurred_at
			FROM public.keel_witness_events
			WHERE event_sequence > $1 ORDER BY event_sequence ASC LIMIT $2`, lastSequence, witnessMerkleBackfillBatchSize)
		if err != nil {
			return fmt.Errorf("read historical Witness events for Merkle backfill: %w", err)
		}
		batch := make([]storedEvent, 0, witnessMerkleBackfillBatchSize)
		for rows.Next() {
			var event storedEvent
			if err := rows.Scan(&event.sequence, &event.eventType, &event.accountID, &event.bootstrapEventID,
				&event.attestationDigest, &event.envelopeVersion, &event.payloadDigest, &event.occurredAt); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan historical Witness event: %w", err)
			}
			if event.sequence <= lastSequence {
				_ = rows.Close()
				return errors.New("historical Witness event sequence is not strictly increasing")
			}
			batch = append(batch, event)
			lastSequence = event.sequence
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate historical Witness events: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close historical Witness event rows: %w", err)
		}
		if len(batch) == 0 {
			break
		}
		for _, event := range batch {
			var bootstrapID *string
			if event.bootstrapEventID.Valid {
				value := event.bootstrapEventID.String
				bootstrapID = &value
			}
			var envelopeVersion *int64
			if event.envelopeVersion.Valid {
				value := event.envelopeVersion.Int64
				envelopeVersion = &value
			}
			if !event.occurredAt.Valid {
				return errors.New("historical Witness event has no timestamp")
			}
			leaf, err := encodeStoredMerkleEvent(event.sequence, event.eventType, event.accountID, bootstrapID,
				event.attestationDigest, envelopeVersion, event.payloadDigest, event.occurredAt.Time)
			if err != nil {
				return fmt.Errorf("encode historical Witness event %d: %w", event.sequence, err)
			}
			if _, err := w.merkle.AppendTx(ctx, tx, uint64(event.sequence), leaf); err != nil {
				return fmt.Errorf("backfill Witness Merkle event %d: %w", event.sequence, err)
			}
			inserted++
		}
	}
	if inserted != eventCount {
		return errors.New("historical Witness event count changed during Merkle backfill")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Witness Merkle history backfill: %w", err)
	}
	return w.merkle.VerifyStoredState(ctx)
}

// AnchoredTreeHeadResult returns the latest Witness-signed head together with
// the independent anchor receipt that binds the exact signed-head digest.
type AnchoredTreeHeadResult struct {
	TreeHead      witnessmerkle.SignedTreeHead
	AnchorReceipt AnchoredTreeHead
}

// AnchoredInclusionResult carries an inclusion proof and the proof/receipt
// material a client needs to connect that historical head to the latest
// independently anchored head.
type AnchoredInclusionResult struct {
	InclusionProof         witnessmerkle.InclusionResult
	AnchorTreeHead         witnessmerkle.SignedTreeHead
	AnchorReceipt          AnchoredTreeHead
	AnchorConsistencyProof []witnessmerkle.Hash
}

// AnchoredConsistencyResult carries the requested old→new consistency proof
// plus an additional new→latest-anchor proof and signed anchor receipt.
type AnchoredConsistencyResult struct {
	ConsistencyProof       witnessmerkle.ConsistencyResult
	AnchorTreeHead         witnessmerkle.SignedTreeHead
	AnchorReceipt          AnchoredTreeHead
	AnchorConsistencyProof []witnessmerkle.Hash
}

// LatestTreeHeadContext is retained as a compatibility helper for internal
// backend tests. New client-facing code must use LatestTreeHeadWithReceiptContext
// and return the independently signed anchor receipt as well.
func (w *SQLWitness) LatestTreeHeadContext(ctx context.Context) (witnessmerkle.SignedTreeHead, error) {
	result, err := w.LatestTreeHeadWithReceiptContext(ctx)
	return result.TreeHead, err
}

func (w *SQLWitness) LatestTreeHeadWithReceiptContext(ctx context.Context) (AnchoredTreeHeadResult, error) {
	head, receipt, err := w.ensureGlobalTreeHeadAnchored(ctx)
	if err != nil {
		return AnchoredTreeHeadResult{}, err
	}
	if head.TreeSize == 0 {
		return AnchoredTreeHeadResult{}, witnessmerkle.ErrNoTreeHead
	}
	return AnchoredTreeHeadResult{TreeHead: head, AnchorReceipt: receipt}, nil
}

// LatestTreeHeadForClientContext returns the latest globally anchored head with
// a fresh anchor signature bound to the client's 256-bit nonce.
func (w *SQLWitness) LatestTreeHeadForClientContext(ctx context.Context, nonce []byte) (AnchoredTreeHeadResult, error) {
	head, receipt, err := w.currentClientAnchor(ctx, nonce)
	if err != nil {
		return AnchoredTreeHeadResult{}, err
	}
	return AnchoredTreeHeadResult{TreeHead: head, AnchorReceipt: receipt}, nil
}

func (w *SQLWitness) currentClientAnchor(ctx context.Context, nonce []byte) (witnessmerkle.SignedTreeHead, AnchoredTreeHead, error) {
	if len(nonce) != 32 {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrInvalid
	}
	baseHead, baseReceipt, err := w.ensureGlobalTreeHeadAnchored(ctx)
	if err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, err
	}
	receipt, err := w.treeAnchor.CurrentTreeHeadForNonce(ctx, w.logID, w.keyID, nonce)
	if err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, mapTreeAnchorError("read nonce-bound external anchor receipt", err)
	}
	if receipt.TreeSize == 0 {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, witnessmerkle.ErrNoTreeHead
	}
	head, err := w.merkle.TreeHeadAt(ctx, receipt.TreeSize)
	if err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, err
	}
	if err := VerifyTreeAnchorReceiptMatchesHeadForNonce(receipt, head, w.treeAnchorPublicKey, w.treeAnchorKeyID, w.publicKey, nonce, w.now().UTC()); err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrAnchorMismatch
	}
	if receipt.TreeSize < baseReceipt.TreeSize || receipt.Sequence < baseReceipt.Sequence {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrAnchorMismatch
	}
	anchorProof, err := w.consistencyProofToAnchor(ctx, baseReceipt.TreeSize, baseReceipt.RootHash, receipt)
	if err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, err
	}
	if err := VerifyTreeAnchorReceiptTransition(baseReceipt, receipt, baseHead, head, anchorProof,
		w.treeAnchorPublicKey, w.treeAnchorKeyID, w.publicKey, w.now().UTC()); err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrAnchorMismatch
	}
	return head, receipt, nil
}

// InclusionProofContext is retained as an internal compatibility helper. API
// responses must use InclusionProofWithAnchorContext so clients can verify the
// target proof against a fresh independently signed global anchor receipt.
func (w *SQLWitness) InclusionProofContext(ctx context.Context, treeSize, leafIndex uint64) (witnessmerkle.InclusionResult, error) {
	result, err := w.InclusionProofWithAnchorContext(ctx, treeSize, leafIndex)
	return result.InclusionProof, err
}

func (w *SQLWitness) InclusionProofWithAnchorContext(ctx context.Context, treeSize, leafIndex uint64) (AnchoredInclusionResult, error) {
	anchorHead, receipt, err := w.ensureGlobalTreeHeadAnchored(ctx)
	if err != nil {
		return AnchoredInclusionResult{}, err
	}
	result, err := w.merkle.InclusionProof(ctx, treeSize, leafIndex)
	if err != nil {
		return AnchoredInclusionResult{}, err
	}
	if err := witnessmerkle.VerifyTreeHead(result.TreeHead, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
		return AnchoredInclusionResult{}, err
	}
	anchorProof, err := w.consistencyProofToAnchor(ctx, result.TreeHead.TreeSize, result.TreeHead.RootHash, receipt)
	if err != nil {
		return AnchoredInclusionResult{}, err
	}
	return AnchoredInclusionResult{
		InclusionProof: result, AnchorTreeHead: anchorHead,
		AnchorReceipt: receipt, AnchorConsistencyProof: anchorProof,
	}, nil
}

// InclusionProofForClientContext binds every transparency read to a fresh
// client challenge and returns the independent anchor's signed receipt.
func (w *SQLWitness) InclusionProofForClientContext(ctx context.Context, treeSize, leafIndex uint64, nonce []byte) (AnchoredInclusionResult, error) {
	anchorHead, receipt, err := w.currentClientAnchor(ctx, nonce)
	if err != nil {
		return AnchoredInclusionResult{}, err
	}
	result, err := w.merkle.InclusionProof(ctx, treeSize, leafIndex)
	if err != nil {
		return AnchoredInclusionResult{}, err
	}
	if err := witnessmerkle.VerifyTreeHead(result.TreeHead, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
		return AnchoredInclusionResult{}, err
	}
	anchorProof, err := w.consistencyProofToAnchor(ctx, result.TreeHead.TreeSize, result.TreeHead.RootHash, receipt)
	if err != nil {
		return AnchoredInclusionResult{}, err
	}
	return AnchoredInclusionResult{InclusionProof: result, AnchorTreeHead: anchorHead, AnchorReceipt: receipt, AnchorConsistencyProof: anchorProof}, nil
}

// ConsistencyProofContext is retained as an internal compatibility helper.
// Client-facing APIs must use ConsistencyProofWithAnchorContext to carry the
// independent receipt and the requested new head's proof to that anchor.
func (w *SQLWitness) ConsistencyProofContext(ctx context.Context, oldSize, newSize uint64) (witnessmerkle.ConsistencyResult, error) {
	result, err := w.ConsistencyProofWithAnchorContext(ctx, oldSize, newSize)
	return result.ConsistencyProof, err
}

func (w *SQLWitness) ConsistencyProofWithAnchorContext(ctx context.Context, oldSize, newSize uint64) (AnchoredConsistencyResult, error) {
	anchorHead, receipt, err := w.ensureGlobalTreeHeadAnchored(ctx)
	if err != nil {
		return AnchoredConsistencyResult{}, err
	}
	if newSize > receipt.TreeSize {
		return AnchoredConsistencyResult{}, ErrAnchorMismatch
	}
	result, err := w.merkle.ConsistencyProof(ctx, oldSize, newSize)
	if err != nil {
		return AnchoredConsistencyResult{}, err
	}
	if result.NewHead.TreeSize > 0 {
		if err := witnessmerkle.VerifyTreeHead(result.NewHead, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
			return AnchoredConsistencyResult{}, err
		}
	}
	if result.OldHead != nil {
		if err := witnessmerkle.VerifyTreeHead(*result.OldHead, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
			return AnchoredConsistencyResult{}, err
		}
	}
	anchorProof, err := w.consistencyProofToAnchor(ctx, result.NewHead.TreeSize, result.NewHead.RootHash, receipt)
	if err != nil {
		return AnchoredConsistencyResult{}, err
	}
	return AnchoredConsistencyResult{
		ConsistencyProof: result, AnchorTreeHead: anchorHead,
		AnchorReceipt: receipt, AnchorConsistencyProof: anchorProof,
	}, nil
}

// ConsistencyProofForClientContext binds the proof response to a fresh
// independent anchor receipt for the client's challenge nonce.
func (w *SQLWitness) ConsistencyProofForClientContext(ctx context.Context, oldSize, newSize uint64, nonce []byte) (AnchoredConsistencyResult, error) {
	anchorHead, receipt, err := w.currentClientAnchor(ctx, nonce)
	if err != nil {
		return AnchoredConsistencyResult{}, err
	}
	if newSize > receipt.TreeSize {
		return AnchoredConsistencyResult{}, ErrAnchorMismatch
	}
	result, err := w.merkle.ConsistencyProof(ctx, oldSize, newSize)
	if err != nil {
		return AnchoredConsistencyResult{}, err
	}
	if result.NewHead.TreeSize > 0 {
		if err := witnessmerkle.VerifyTreeHead(result.NewHead, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
			return AnchoredConsistencyResult{}, err
		}
	}
	if result.OldHead != nil {
		if err := witnessmerkle.VerifyTreeHead(*result.OldHead, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
			return AnchoredConsistencyResult{}, err
		}
	}
	anchorProof, err := w.consistencyProofToAnchor(ctx, result.NewHead.TreeSize, result.NewHead.RootHash, receipt)
	if err != nil {
		return AnchoredConsistencyResult{}, err
	}
	return AnchoredConsistencyResult{ConsistencyProof: result, AnchorTreeHead: anchorHead, AnchorReceipt: receipt, AnchorConsistencyProof: anchorProof}, nil
}

func (w *SQLWitness) consistencyProofToAnchor(ctx context.Context, treeSize uint64, root witnessmerkle.Hash, anchored AnchoredTreeHead) ([]witnessmerkle.Hash, error) {
	if treeSize > anchored.TreeSize {
		return nil, ErrAnchorMismatch
	}
	if treeSize == anchored.TreeSize {
		if root != anchored.RootHash {
			return nil, ErrAnchorMismatch
		}
		return nil, nil
	}
	proof, err := w.merkle.ConsistencyProof(ctx, treeSize, anchored.TreeSize)
	if err != nil {
		return nil, fmt.Errorf("build proof from requested head to external anchor: %w", err)
	}
	if proof.OldRoot != root || proof.NewHead.RootHash != anchored.RootHash || proof.NewHead.TreeSize != anchored.TreeSize ||
		!witnessmerkle.VerifyConsistency(treeSize, anchored.TreeSize, root, anchored.RootHash, proof.Proof) {
		return nil, ErrAnchorMismatch
	}
	return proof.Proof, nil
}
