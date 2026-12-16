package recoverywitness

import (
	"context"
	"errors"
	"fmt"

	"example.org/keel/backend/internal/witnessmerkle"
)

// ensureGlobalTreeHeadAnchored reconciles the SQL Witness log with an
// independently operated monotonic anchor. If the database is ahead, a valid
// consistency proof advances the anchor. If the anchor is ahead, the database
// has been rolled back and the Witness fails closed.
func (w *SQLWitness) ensureGlobalTreeHeadAnchored(ctx context.Context) (witnessmerkle.SignedTreeHead, AnchoredTreeHead, error) {
	if err := w.ensureMerkleBackfill(ctx); err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, err
	}
	return w.ensureGlobalTreeHeadAnchoredNoBackfill(ctx)
}

// ensureGlobalTreeHeadAnchoredNoBackfill performs no database writes. It may
// therefore be called while the caller holds the Merkle state row in SHARE
// mode, which is how checkpoint issuance preserves the same global->account
// lock order as appends without deadlocking during an anchor reconciliation.
func (w *SQLWitness) ensureGlobalTreeHeadAnchoredNoBackfill(ctx context.Context) (witnessmerkle.SignedTreeHead, AnchoredTreeHead, error) {
	if w.treeAnchor == nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrTreeAnchorUnavailable
	}
	readyCtx, cancelReady := context.WithTimeout(ctx, witnessAnchorTimeout)
	err := w.treeAnchor.Ready(readyCtx)
	cancelReady()
	if err != nil {
		return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, mapTreeAnchorError("check independent global transparency anchor readiness", err)
	}

	// A compare-and-swap conflict may simply mean another append reconciled a
	// later tree head first. Re-read both sides rather than treating that benign
	// race as a permanent rollback. Genuine divergence remains fail-closed.
	for attempt := 0; attempt < 4; attempt++ {
		latest, err := w.merkle.LatestTreeHead(ctx)
		if errors.Is(err, witnessmerkle.ErrNoTreeHead) {
			latest = witnessmerkle.SignedTreeHead{
				LogID: w.logID, KeyID: w.keyID, TreeSize: 0, RootHash: witnessmerkle.EmptyRoot(),
			}
		} else if err != nil {
			return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, fmt.Errorf("read latest local Witness tree head: %w", err)
		}

		currentCtx, cancelCurrent := context.WithTimeout(ctx, witnessAnchorTimeout)
		anchored, anchorErr := w.treeAnchor.CurrentTreeHead(currentCtx, w.logID, w.keyID)
		cancelCurrent()
		if anchorErr != nil {
			return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, mapTreeAnchorError("read independent global transparency head", anchorErr)
		}
		if anchored.LogID != w.logID || anchored.KeyID != w.keyID ||
			VerifyTreeAnchorReceipt(anchored, w.treeAnchorPublicKey, w.treeAnchorKeyID, w.now().UTC()) != nil {
			return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrAnchorMismatch
		}
		if latest.TreeSize < anchored.TreeSize {
			// Re-read once more in case a concurrent append committed between the
			// anchor read and local head read. A persistent gap is a database rollback.
			if attempt < 3 {
				continue
			}
			return witnessmerkle.SignedTreeHead{}, anchored, fmt.Errorf("local Witness tree size %d is behind independently anchored size %d: %w", latest.TreeSize, anchored.TreeSize, ErrAnchorMismatch)
		}
		if latest.TreeSize == anchored.TreeSize {
			if VerifyTreeAnchorReceiptMatchesHead(anchored, latest, w.treeAnchorPublicKey, w.treeAnchorKeyID, w.publicKey, w.now().UTC()) != nil {
				return witnessmerkle.SignedTreeHead{}, anchored, ErrAnchorMismatch
			}
			return latest, anchored, nil
		}

		// Validate that the externally signed receipt is for the exact
		// historical Witness head before using it as the expected CAS value.
		anchoredHead, err := w.merkle.TreeHeadAt(ctx, anchored.TreeSize)
		if err != nil || VerifyTreeAnchorReceiptMatchesHead(anchored, anchoredHead, w.treeAnchorPublicKey, w.treeAnchorKeyID, w.publicKey, w.now().UTC()) != nil {
			return witnessmerkle.SignedTreeHead{}, anchored, ErrAnchorMismatch
		}
		proof, err := w.merkle.ConsistencyProof(ctx, anchored.TreeSize, latest.TreeSize)
		if err != nil {
			return witnessmerkle.SignedTreeHead{}, anchored, fmt.Errorf("build proof for global transparency anchor advance: %w", err)
		}
		if proof.OldRoot != anchored.RootHash || proof.NewHead.RootHash != latest.RootHash || proof.NewHead.TreeSize != latest.TreeSize {
			return witnessmerkle.SignedTreeHead{}, anchored, ErrAnchorMismatch
		}
		if err := witnessmerkle.VerifyTreeHead(latest, w.publicKey, w.logID, w.keyID, w.now().UTC(), 0); err != nil {
			return witnessmerkle.SignedTreeHead{}, anchored, ErrAnchorMismatch
		}
		advanceCtx, cancelAdvance := context.WithTimeout(ctx, witnessAnchorTimeout)
		advanced, advanceErr := w.treeAnchor.AdvanceTreeHead(advanceCtx, anchored, latest, proof.Proof)
		cancelAdvance()
		if advanceErr != nil {
			if errors.Is(advanceErr, ErrTreeAnchorMismatch) && attempt < 3 {
				continue
			}
			return witnessmerkle.SignedTreeHead{}, anchored, mapTreeAnchorError("advance independent global transparency anchor", advanceErr)
		}
		if advanced.LogID != w.logID || advanced.KeyID != w.keyID ||
			VerifyTreeAnchorReceiptTransition(anchored, advanced, anchoredHead, latest, proof.Proof,
				w.treeAnchorPublicKey, w.treeAnchorKeyID, w.publicKey, w.now().UTC()) != nil {
			return witnessmerkle.SignedTreeHead{}, anchored, ErrAnchorMismatch
		}
		return latest, advanced, nil
	}
	return witnessmerkle.SignedTreeHead{}, AnchoredTreeHead{}, ErrAnchorMismatch
}

// verifyTreeSizeIsAnchoredPrefix checks that a historical signed tree head is
// a prefix of the independently anchored global tree head before returning a
// proof to a client. This prevents the Witness database from serving a validly
// signed but forked historical head from an alternate database snapshot.
func (w *SQLWitness) verifyTreeSizeIsAnchoredPrefix(ctx context.Context, treeSize uint64, root witnessmerkle.Hash, anchored AnchoredTreeHead) error {
	if treeSize > anchored.TreeSize {
		return ErrAnchorMismatch
	}
	if treeSize == anchored.TreeSize {
		if root != anchored.RootHash {
			return ErrAnchorMismatch
		}
		return nil
	}
	proof, err := w.merkle.ConsistencyProof(ctx, treeSize, anchored.TreeSize)
	if err != nil {
		return fmt.Errorf("verify historical Witness tree head against global anchor: %w", err)
	}
	if proof.OldRoot != root || proof.NewHead.RootHash != anchored.RootHash ||
		proof.NewHead.TreeSize != anchored.TreeSize ||
		!witnessmerkle.VerifyConsistency(treeSize, anchored.TreeSize, root, anchored.RootHash, proof.Proof) {
		return ErrAnchorMismatch
	}
	return nil
}

func mapTreeAnchorError(operation string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrTreeAnchorMismatch) || errors.Is(err, witnessmerkle.ErrTreeHeadRollback) || errors.Is(err, witnessmerkle.ErrInvalidTreeHead) {
		return fmt.Errorf("%s: %w", operation, ErrAnchorMismatch)
	}
	return fmt.Errorf("%s: %w", operation, ErrAnchorUnavailable)
}
