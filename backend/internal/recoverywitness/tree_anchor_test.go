package recoverywitness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"example.org/keel/backend/internal/witnessmerkle"
)

func TestMemoryTransparencyTreeAnchorReceiptsCASAndIdempotency(t *testing.T) {
	witnessPublic, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchorPublic, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 123456000, time.UTC)
	const logID = "witness_log_1"
	keyID := DeriveWitnessKeyID(witnessPublic)
	anchorKeyID := DeriveTransparencyAnchorKeyID(anchorPublic)
	anchor, err := NewMemoryTransparencyTreeAnchor(logID, keyID, witnessPublic, anchorPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	initial, err := anchor.CurrentTreeHead(ctx, logID, keyID)
	if err != nil {
		t.Fatal(err)
	}
	if initial.TreeSize != 0 || initial.RootHash != witnessmerkle.EmptyRoot() || initial.Sequence != 0 {
		t.Fatalf("unexpected initial anchor state: %+v", initial)
	}
	emptyHead := witnessmerkle.SignedTreeHead{LogID: logID, KeyID: keyID, TreeSize: 0, RootHash: witnessmerkle.EmptyRoot()}
	if err := VerifyTreeAnchorReceiptMatchesHead(initial, emptyHead, anchorPublic, anchorKeyID, witnessPublic, now); err != nil {
		t.Fatalf("initial independently signed empty receipt failed: %v", err)
	}

	leaf1 := []byte("registered account root")
	root1 := witnessmerkle.TreeHash([][]byte{leaf1})
	head1, err := witnessmerkle.SignTreeHead(witnessPrivate, logID, keyID, 1, now, root1)
	if err != nil {
		t.Fatal(err)
	}
	receipt1, err := anchor.AdvanceTreeHead(ctx, initial, head1, nil)
	if err != nil {
		t.Fatalf("advance empty tree to first leaf: %v", err)
	}
	if receipt1.Sequence != 1 || receipt1.TreeSize != 1 {
		t.Fatalf("unexpected first anchor receipt: %+v", receipt1)
	}
	if err := VerifyTreeAnchorReceiptMatchesHead(receipt1, head1, anchorPublic, anchorKeyID, witnessPublic, now); err != nil {
		t.Fatalf("first receipt did not bind the exact Witness head: %v", err)
	}
	clientNonce := bytes.Repeat([]byte{0x5a}, 32)
	clientReceipt, err := anchor.CurrentTreeHeadForNonce(ctx, logID, keyID, clientNonce)
	if err != nil {
		t.Fatalf("issue nonce-bound anchor receipt: %v", err)
	}
	if err := VerifyTreeAnchorReceiptMatchesHeadForNonce(clientReceipt, head1, anchorPublic, anchorKeyID, witnessPublic, clientNonce, now); err != nil {
		t.Fatalf("nonce-bound anchor receipt failed client verification: %v", err)
	}
	wrongNonce := bytes.Repeat([]byte{0x5b}, 32)
	if err := VerifyTreeAnchorReceiptMatchesHeadForNonce(clientReceipt, head1, anchorPublic, anchorKeyID, witnessPublic, wrongNonce, now); err == nil {
		t.Fatal("old valid anchor receipt was replayed for a different client nonce")
	}
	idempotent, err := anchor.AdvanceTreeHead(ctx, initial, head1, nil)
	if err != nil {
		t.Fatalf("exact retry should be idempotent: %v", err)
	}
	if !equalTreeAnchorReceipt(idempotent, receipt1) {
		t.Fatal("idempotent anchor retry did not return the exact signed receipt")
	}

	leaf2 := []byte("recovery envelope v1")
	root2 := witnessmerkle.TreeHash([][]byte{leaf1, leaf2})
	head2, err := witnessmerkle.SignTreeHead(witnessPrivate, logID, keyID, 2, now.Add(time.Second), root2)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := witnessmerkle.ConsistencyProof([][]byte{leaf1, leaf2}, 1)
	if err != nil {
		t.Fatal(err)
	}
	state1, err := anchor.CurrentTreeHead(ctx, logID, keyID)
	if err != nil {
		t.Fatal(err)
	}
	receipt2, err := anchor.AdvanceTreeHead(ctx, state1, head2, proof)
	if err != nil {
		t.Fatalf("advance to second leaf: %v", err)
	}
	if receipt2.Sequence != receipt1.Sequence+1 {
		t.Fatalf("anchor sequence did not advance exactly once: previous=%d next=%d", receipt1.Sequence, receipt2.Sequence)
	}
	if err := VerifyTreeAnchorReceiptTransition(receipt1, receipt2, head1, head2, proof, anchorPublic, anchorKeyID, witnessPublic, now.Add(2*time.Second)); err != nil {
		t.Fatalf("client receipt transition verification failed: %v", err)
	}

	leaf3 := []byte("later event")
	root3 := witnessmerkle.TreeHash([][]byte{leaf1, leaf2, leaf3})
	head3, err := witnessmerkle.SignTreeHead(witnessPrivate, logID, keyID, 3, now.Add(2*time.Second), root3)
	if err != nil {
		t.Fatal(err)
	}
	proofToThird, err := witnessmerkle.ConsistencyProof([][]byte{leaf1, leaf2, leaf3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.AdvanceTreeHead(ctx, initial, head3, proofToThird); err != ErrTreeAnchorMismatch {
		t.Fatalf("stale compare-and-swap expected ErrTreeAnchorMismatch, got %v", err)
	}
	proofTwoToThree, err := witnessmerkle.ConsistencyProof([][]byte{leaf1, leaf2, leaf3}, 2)
	if err != nil {
		t.Fatal(err)
	}
	state2, err := anchor.CurrentTreeHead(ctx, logID, keyID)
	if err != nil {
		t.Fatal(err)
	}
	receipt3, err := anchor.AdvanceTreeHead(ctx, state2, head3, proofTwoToThree)
	if err != nil {
		t.Fatalf("advance anchor to third tree head: %v", err)
	}
	if err := VerifyTreeAnchorReceiptTransition(receipt1, receipt3, head1, head3, proofToThird,
		anchorPublic, anchorKeyID, witnessPublic, now.Add(3*time.Second)); err != nil {
		t.Fatalf("client that missed an intermediate receipt could not verify monotonic jump: %v", err)
	}

	forkLeaf := []byte("forked second event")
	forkRoot := witnessmerkle.TreeHash([][]byte{leaf1, forkLeaf})
	forkHead, err := witnessmerkle.SignTreeHead(witnessPrivate, logID, keyID, 2, now.Add(2*time.Second), forkRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.AdvanceTreeHead(ctx, state1, forkHead, proof); err != ErrTreeAnchorMismatch {
		t.Fatalf("forked tree should be rejected, got %v", err)
	}
	if _, err := anchor.AdvanceTreeHead(ctx, state1, head1, nil); err != ErrTreeAnchorMismatch {
		t.Fatalf("rollback should be rejected, got %v", err)
	}

	invalidHead := head2
	invalidHead.Signature = append([]byte(nil), invalidHead.Signature...)
	invalidHead.Signature[0] ^= 0x80
	if _, err := anchor.AdvanceTreeHead(ctx, state1, invalidHead, proof); err != ErrTreeAnchorMismatch {
		t.Fatalf("invalid tree-head signature should be rejected, got %v", err)
	}

	invalidReceipt := receipt2
	invalidReceipt.TreeSize--
	if err := VerifyTreeAnchorReceipt(invalidReceipt, anchorPublic, anchorKeyID, now.Add(time.Minute)); err == nil {
		t.Fatal("tampered anchor receipt was accepted")
	}
	if err := VerifyTreeAnchorReceipt(receipt2, witnessPublic, anchorKeyID, now.Add(time.Minute)); err == nil {
		t.Fatal("receipt verified with Witness key instead of independently pinned anchor key")
	}
}

func TestMemoryTransparencyTreeAnchorFailsClosedWhenUnavailable(t *testing.T) {
	witnessPublic, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := NewMemoryTransparencyTreeAnchor("witness_log_1", DeriveWitnessKeyID(witnessPublic), witnessPublic, anchorPrivate, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	anchor.SetFailure(true, false)
	if err := anchor.Ready(context.Background()); err != ErrTreeAnchorUnavailable {
		t.Fatalf("unavailable anchor readiness = %v", err)
	}
	anchor.SetFailure(false, true)
	state, err := anchor.CurrentTreeHead(context.Background(), "witness_log_1", DeriveWitnessKeyID(witnessPublic))
	if err != nil {
		t.Fatal(err)
	}
	head, err := witnessmerkle.SignTreeHead(witnessPrivate, "witness_log_1", DeriveWitnessKeyID(witnessPublic), 1, time.Now().UTC(), witnessmerkle.LeafHash([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.AdvanceTreeHead(context.Background(), state, head, nil); err != ErrTreeAnchorUnavailable {
		t.Fatalf("unavailable anchor write = %v", err)
	}
}
