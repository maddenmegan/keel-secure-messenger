package treeanchor

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

const historyReadBatchSize = 256

type historyEntry struct {
	Sequence         uint64
	Head             witnessmerkle.SignedTreeHead
	Receipt          recoverywitness.AnchoredTreeHead
	PreviousDigest   []byte
	ConsistencyProof []witnessmerkle.Hash
}

type historyVerifier struct {
	binding Binding
	last    *Snapshot
}

func newHistoryVerifier(binding Binding) *historyVerifier {
	return &historyVerifier{binding: cloneBinding(binding)}
}

func (v *historyVerifier) Add(entry historyEntry) error {
	if entry.Sequence != entry.Receipt.Sequence || len(entry.Receipt.ClientNonce) != 0 ||
		entry.Head.LogID != v.binding.LogID || entry.Head.KeyID != v.binding.WitnessKeyID ||
		entry.Receipt.LogID != v.binding.LogID || entry.Receipt.KeyID != v.binding.WitnessKeyID ||
		entry.Receipt.AnchorKeyID != v.binding.AnchorKeyID {
		return ErrMismatch
	}
	if v.last == nil {
		if entry.Sequence != 0 || entry.Head.TreeSize != 0 || entry.Head.RootHash != witnessmerkle.EmptyRoot() ||
			!entry.Head.Timestamp.IsZero() || len(entry.Head.Signature) != 0 || len(entry.PreviousDigest) != 0 || len(entry.ConsistencyProof) != 0 {
			return ErrMismatch
		}
		if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(entry.Receipt, entry.Head,
			v.binding.AnchorPublicKey, v.binding.AnchorKeyID, v.binding.WitnessPublicKey, entry.Receipt.AnchoredAt); err != nil {
			return ErrMismatch
		}
		v.last = &Snapshot{Head: cloneHead(entry.Head), Receipt: cloneReceipt(entry.Receipt)}
		return nil
	}
	previous := *v.last
	if previous.Receipt.Sequence == ^uint64(0) || entry.Sequence != previous.Receipt.Sequence+1 ||
		entry.Head.TreeSize <= previous.Head.TreeSize || entry.Head.Timestamp.Before(previous.Head.Timestamp) ||
		len(entry.PreviousDigest) != witnessmerkle.HashSize || subtle.ConstantTimeCompare(entry.PreviousDigest, previous.Receipt.TreeHeadDigest[:]) != 1 {
		return ErrMismatch
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptTransition(previous.Receipt, entry.Receipt,
		previous.Head, entry.Head, entry.ConsistencyProof, v.binding.AnchorPublicKey, v.binding.AnchorKeyID,
		v.binding.WitnessPublicKey, entry.Receipt.AnchoredAt); err != nil {
		return ErrMismatch
	}
	v.last = &Snapshot{Head: cloneHead(entry.Head), Receipt: cloneReceipt(entry.Receipt)}
	return nil
}

func (v *historyVerifier) Finish() error {
	if v.last == nil {
		return errors.New("global anchor history is empty")
	}
	return nil
}

// VerifyHistory checks the entire append-only anchor audit chain in bounded
// keyset batches. Run it on service startup or during a scheduled audit, not
// on every online readiness request. It verifies every Witness head, Anchor
// receipt, sequence transition and stored Merkle consistency proof.
func (s *SQLStore) VerifyHistory(ctx context.Context, binding Binding) error {
	verifier := newHistoryVerifier(binding)
	var after int64 = -1
	for {
		rows, err := s.db.QueryContext(ctx, `SELECT anchor_sequence, tree_size, root_hash, tree_head_digest,
			witness_timestamp, witness_signature, anchored_at, receipt_signature,
			previous_tree_head_digest, consistency_proof
			FROM public.keel_global_tree_anchor_history
			WHERE anchor_sequence > $1 ORDER BY anchor_sequence LIMIT $2`, after, historyReadBatchSize)
		if err != nil {
			return fmt.Errorf("read global anchor history batch: %w", err)
		}
		readCount := 0
		for rows.Next() {
			entry, err := scanHistoryEntry(rows, binding)
			if err != nil {
				_ = rows.Close()
				return err
			}
			if after >= 0 && entry.Sequence <= uint64(after) {
				_ = rows.Close()
				return ErrMismatch
			}
			if err := verifier.Add(entry); err != nil {
				_ = rows.Close()
				return fmt.Errorf("verify global anchor history sequence %d: %w", entry.Sequence, err)
			}
			after = int64(entry.Sequence)
			readCount++
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate global anchor history batch: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close global anchor history batch: %w", err)
		}
		if readCount < historyReadBatchSize {
			break
		}
	}
	if err := verifier.Finish(); err != nil {
		return err
	}
	current, err := readSnapshot(ctx, s.db, binding)
	if err != nil {
		return err
	}
	if !sameHead(verifier.last.Head, current.Head) || !equalReceipt(verifier.last.Receipt, current.Receipt) {
		return ErrMismatch
	}
	return nil
}

type historyScanner interface {
	Scan(dest ...any) error
}

func scanHistoryEntry(row historyScanner, binding Binding) (historyEntry, error) {
	var sequence, treeSize int64
	var root, digest, witnessSignature, receiptSignature, previousDigest, proofBytes []byte
	var witnessTimestamp sql.NullTime
	var anchoredAt sql.NullTime
	if err := row.Scan(&sequence, &treeSize, &root, &digest, &witnessTimestamp, &witnessSignature,
		&anchoredAt, &receiptSignature, &previousDigest, &proofBytes); err != nil {
		return historyEntry{}, fmt.Errorf("scan global anchor audit row: %w", err)
	}
	if sequence < 0 || treeSize < 0 || !anchoredAt.Valid || len(root) != witnessmerkle.HashSize ||
		len(digest) != witnessmerkle.HashSize || len(receiptSignature) != 64 || len(proofBytes)%witnessmerkle.HashSize != 0 ||
		len(proofBytes)/witnessmerkle.HashSize > witnessmerkle.MaxProofLength {
		return historyEntry{}, ErrMismatch
	}
	head := witnessmerkle.SignedTreeHead{LogID: binding.LogID, KeyID: binding.WitnessKeyID, TreeSize: uint64(treeSize)}
	copy(head.RootHash[:], root)
	if witnessTimestamp.Valid {
		head.Timestamp = witnessTimestamp.Time.UTC()
	}
	head.Signature = append([]byte(nil), witnessSignature...)
	computedDigest, err := witnessmerkle.DigestTreeHead(head)
	if err != nil || subtle.ConstantTimeCompare(computedDigest[:], digest) != 1 {
		return historyEntry{}, ErrMismatch
	}
	receipt := recoverywitness.AnchoredTreeHead{
		LogID: binding.LogID, KeyID: binding.WitnessKeyID, AnchorKeyID: binding.AnchorKeyID,
		TreeSize: uint64(treeSize), RootHash: head.RootHash, Timestamp: head.Timestamp,
		TreeHeadDigest: computedDigest, Sequence: uint64(sequence), AnchoredAt: anchoredAt.Time.UTC(),
	}
	copy(receipt.Signature[:], receiptSignature)
	proof := make([]witnessmerkle.Hash, len(proofBytes)/witnessmerkle.HashSize)
	for index := range proof {
		copy(proof[index][:], proofBytes[index*witnessmerkle.HashSize:(index+1)*witnessmerkle.HashSize])
	}
	return historyEntry{
		Sequence: uint64(sequence), Head: head, Receipt: receipt,
		PreviousDigest: append([]byte(nil), previousDigest...), ConsistencyProof: proof,
	}, nil
}

func encodeProof(proof []witnessmerkle.Hash) []byte {
	encoded := make([]byte, len(proof)*witnessmerkle.HashSize)
	for index := range proof {
		copy(encoded[index*witnessmerkle.HashSize:(index+1)*witnessmerkle.HashSize], proof[index][:])
	}
	return encoded
}
