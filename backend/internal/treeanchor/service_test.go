package treeanchor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

func newTestService(t *testing.T) (*Service, ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, time.Time) {
	t.Helper()
	witnessPublic, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchorPublic, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 123456000, time.UTC)
	store := NewMemoryStore()
	service, err := NewService(context.Background(), Config{
		LogID: "keel_witness_log_test", WitnessPublicKey: witnessPublic, AnchorSigner: anchorPrivate,
		Now: func() time.Time { return now },
	}, store)
	if err != nil {
		t.Fatalf("create global anchor service: %v", err)
	}
	return service, witnessPublic, witnessPrivate, anchorPublic, now
}

func TestServiceInitialReceiptNonceAndAdvance(t *testing.T) {
	service, witnessPublic, witnessPrivate, anchorPublic, now := newTestService(t)
	ctx := context.Background()
	keyID := recoverywitness.DeriveWitnessKeyID(witnessPublic)
	anchorKeyID := recoverywitness.DeriveTransparencyAnchorKeyID(anchorPublic)
	if err := service.Ready(ctx); err != nil {
		t.Fatalf("service readiness: %v", err)
	}
	initial, err := service.CurrentTreeHead(ctx, "keel_witness_log_test", keyID)
	if err != nil {
		t.Fatalf("read initial receipt: %v", err)
	}
	emptyHead := witnessmerkle.SignedTreeHead{LogID: "keel_witness_log_test", KeyID: keyID, RootHash: witnessmerkle.EmptyRoot()}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(initial, emptyHead, anchorPublic, anchorKeyID, witnessPublic, now); err != nil {
		t.Fatalf("verify initial receipt: %v", err)
	}
	nonce := bytes.Repeat([]byte{0x43}, 32)
	fresh, err := service.CurrentTreeHeadForNonce(ctx, emptyHead.LogID, keyID, nonce)
	if err != nil {
		t.Fatalf("read challenge receipt: %v", err)
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(fresh, emptyHead, anchorPublic, anchorKeyID, witnessPublic, nonce, now); err != nil {
		t.Fatalf("verify challenge receipt: %v", err)
	}
	wrongNonce := bytes.Repeat([]byte{0x44}, 32)
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(fresh, emptyHead, anchorPublic, anchorKeyID, witnessPublic, wrongNonce, now); err == nil {
		t.Fatal("anchor receipt accepted a different client challenge")
	}

	leaves := [][]byte{[]byte("account registered")}
	root := witnessmerkle.TreeHash(leaves)
	head, err := witnessmerkle.SignTreeHead(witnessPrivate, emptyHead.LogID, keyID, 1, now.Add(time.Second), root)
	if err != nil {
		t.Fatal(err)
	}
	advanced, err := service.AdvanceTreeHead(ctx, initial, head, nil)
	if err != nil {
		t.Fatalf("advance anchor: %v", err)
	}
	if advanced.TreeSize != 1 || advanced.Sequence != 1 {
		t.Fatalf("unexpected new anchor state: %+v", advanced)
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(advanced, head, anchorPublic, anchorKeyID, witnessPublic, now.Add(2*time.Second)); err != nil {
		t.Fatalf("verify advanced receipt: %v", err)
	}

	// A retry after the state change is idempotent even when the original
	// caller still presents its old CAS receipt.
	retry, err := service.AdvanceTreeHead(ctx, initial, head, nil)
	if err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if !equalReceipt(retry, advanced) {
		t.Fatal("idempotent retry did not return the existing durable receipt")
	}

	leaves = append(leaves, []byte("recovery envelope created"))
	secondRoot := witnessmerkle.TreeHash(leaves)
	secondHead, err := witnessmerkle.SignTreeHead(witnessPrivate, emptyHead.LogID, keyID, 2, now.Add(2*time.Second), secondRoot)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := witnessmerkle.ConsistencyProof(leaves, 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.AdvanceTreeHead(ctx, advanced, secondHead, proof)
	if err != nil {
		t.Fatalf("advance anchor to second tree head: %v", err)
	}
	if second.Sequence != 2 || second.TreeSize != 2 {
		t.Fatalf("unexpected second anchor state: %+v", second)
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptTransition(advanced, second, head, secondHead, proof,
		anchorPublic, anchorKeyID, witnessPublic, now.Add(3*time.Second)); err != nil {
		t.Fatalf("verify durable transition: %v", err)
	}
}

func TestServiceRejectsForksStaleCASAndWrongBinding(t *testing.T) {
	service, witnessPublic, witnessPrivate, _, now := newTestService(t)
	ctx := context.Background()
	keyID := recoverywitness.DeriveWitnessKeyID(witnessPublic)
	initial, err := service.CurrentTreeHead(ctx, "keel_witness_log_test", keyID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CurrentTreeHead(ctx, "another_log", keyID); err != ErrMismatch {
		t.Fatalf("wrong log binding error = %v", err)
	}
	firstLeaves := [][]byte{[]byte("one")}
	firstHead, err := witnessmerkle.SignTreeHead(witnessPrivate, "keel_witness_log_test", keyID, 1, now.Add(time.Second), witnessmerkle.TreeHash(firstLeaves))
	if err != nil {
		t.Fatal(err)
	}
	firstReceipt, err := service.AdvanceTreeHead(ctx, initial, firstHead, nil)
	if err != nil {
		t.Fatalf("anchor genesis head: %v", err)
	}

	validLeaves := [][]byte{[]byte("one"), []byte("two")}
	validHead, err := witnessmerkle.SignTreeHead(witnessPrivate, "keel_witness_log_test", keyID, 2, now.Add(2*time.Second), witnessmerkle.TreeHash(validLeaves))
	if err != nil {
		t.Fatal(err)
	}
	validProof, err := witnessmerkle.ConsistencyProof(validLeaves, 1)
	if err != nil {
		t.Fatal(err)
	}
	forkLeaves := [][]byte{[]byte("one"), []byte("forked")}
	fork, err := witnessmerkle.SignTreeHead(witnessPrivate, "keel_witness_log_test", keyID, 2, now.Add(2*time.Second), witnessmerkle.TreeHash(forkLeaves))
	if err != nil {
		t.Fatal(err)
	}
	forkProof, err := witnessmerkle.ConsistencyProof(forkLeaves, 1)
	if err != nil {
		t.Fatal(err)
	}
	advanced, err := service.AdvanceTreeHead(ctx, firstReceipt, validHead, validProof)
	if err != nil {
		t.Fatalf("valid second tree head: %v", err)
	}
	if _, err := service.AdvanceTreeHead(ctx, firstReceipt, fork, forkProof); err != ErrMismatch {
		t.Fatalf("forked second tree head error = %v", err)
	}
	if _, err := service.AdvanceTreeHead(ctx, initial, fork, forkProof); err != ErrMismatch {
		t.Fatalf("stale CAS with a different head error = %v", err)
	}
	if _, err := service.AdvanceTreeHead(ctx, firstReceipt, validHead, validProof); err != nil {
		t.Fatalf("same-head retry should be idempotent: %v", err)
	}
	if err := service.Ready(ctx); err != nil {
		t.Fatalf("service not ready after rejected requests: %v", err)
	}
	_ = advanced
}

func TestServiceFailsClosedWhenStoreUnavailable(t *testing.T) {
	witnessPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	service, err := NewService(context.Background(), Config{LogID: "log_failure", WitnessPublicKey: witnessPublic, AnchorSigner: anchorPrivate}, store)
	if err != nil {
		t.Fatal(err)
	}
	store.SetReady(false)
	if err := service.Ready(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable store readiness = %v", err)
	}
}

func TestHistoryVerifierChecksSequenceDigestAndProofChain(t *testing.T) {
	service, _, witnessPrivate, _, now := newTestService(t)
	binding := service.binding
	verifier := newHistoryVerifier(binding)
	initialHead := witnessmerkle.SignedTreeHead{LogID: binding.LogID, KeyID: binding.WitnessKeyID, RootHash: witnessmerkle.EmptyRoot()}
	initialReceipt, err := service.CurrentTreeHead(context.Background(), binding.LogID, binding.WitnessKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Add(historyEntry{Sequence: 0, Head: initialHead, Receipt: initialReceipt}); err != nil {
		t.Fatalf("verify initial history record: %v", err)
	}

	leaves := [][]byte{[]byte("account root")}
	head1, err := witnessmerkle.SignTreeHead(witnessPrivate, binding.LogID, binding.WitnessKeyID, 1, now.Add(time.Second), witnessmerkle.TreeHash(leaves))
	if err != nil {
		t.Fatal(err)
	}
	receipt1, err := recoverywitness.SignTransparencyTreeAnchorReceipt(service.signer, head1, 1, now.Add(2*time.Second), nil)
	if err != nil {
		t.Fatal(err)
	}
	digest0 := initialReceipt.TreeHeadDigest
	entry1 := historyEntry{Sequence: 1, Head: head1, Receipt: receipt1, PreviousDigest: digest0[:]}
	if err := verifier.Add(entry1); err != nil {
		t.Fatalf("verify first append history record: %v", err)
	}

	leaves = append(leaves, []byte("recovery envelope"))
	head2, err := witnessmerkle.SignTreeHead(witnessPrivate, binding.LogID, binding.WitnessKeyID, 2, now.Add(3*time.Second), witnessmerkle.TreeHash(leaves))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := witnessmerkle.ConsistencyProof(leaves, 1)
	if err != nil {
		t.Fatal(err)
	}
	receipt2, err := recoverywitness.SignTransparencyTreeAnchorReceipt(service.signer, head2, 2, now.Add(4*time.Second), nil)
	if err != nil {
		t.Fatal(err)
	}
	digest1 := receipt1.TreeHeadDigest
	entry2 := historyEntry{Sequence: 2, Head: head2, Receipt: receipt2, PreviousDigest: digest1[:], ConsistencyProof: proof}
	if err := verifier.Add(entry2); err != nil {
		t.Fatalf("verify second append history record: %v", err)
	}
	if err := verifier.Finish(); err != nil {
		t.Fatalf("finish valid history: %v", err)
	}

	t.Run("broken_previous_digest", func(t *testing.T) {
		bad := newHistoryVerifier(binding)
		if err := bad.Add(historyEntry{Sequence: 0, Head: initialHead, Receipt: initialReceipt}); err != nil {
			t.Fatal(err)
		}
		corrupt := entry1
		corrupt.PreviousDigest = bytes.Repeat([]byte{0x91}, witnessmerkle.HashSize)
		if err := bad.Add(corrupt); err != ErrMismatch {
			t.Fatalf("broken digest chain error = %v", err)
		}
	})
	t.Run("broken_consistency_proof", func(t *testing.T) {
		bad := newHistoryVerifier(binding)
		if err := bad.Add(historyEntry{Sequence: 0, Head: initialHead, Receipt: initialReceipt}); err != nil {
			t.Fatal(err)
		}
		if err := bad.Add(entry1); err != nil {
			t.Fatal(err)
		}
		corrupt := entry2
		corrupt.ConsistencyProof = []witnessmerkle.Hash{{}}
		if err := bad.Add(corrupt); err != ErrMismatch {
			t.Fatalf("broken consistency proof error = %v", err)
		}
	})
	t.Run("sequence_gap", func(t *testing.T) {
		bad := newHistoryVerifier(binding)
		if err := bad.Add(historyEntry{Sequence: 0, Head: initialHead, Receipt: initialReceipt}); err != nil {
			t.Fatal(err)
		}
		corrupt := entry1
		corrupt.Sequence = 3
		corrupt.Receipt.Sequence = 3
		if err := bad.Add(corrupt); err != ErrMismatch {
			t.Fatalf("sequence gap error = %v", err)
		}
	})
}

func TestServiceFailsClosedOnAnchorClockRollback(t *testing.T) {
	service, witnessPublic, witnessPrivate, _, now := newTestService(t)
	clock := now
	service.now = func() time.Time { return clock }
	keyID := recoverywitness.DeriveWitnessKeyID(witnessPublic)
	initial, err := service.CurrentTreeHead(context.Background(), service.binding.LogID, keyID)
	if err != nil {
		t.Fatal(err)
	}
	clock = now.Add(-time.Second)
	nonce := bytes.Repeat([]byte{0x71}, 32)
	if _, err := service.CurrentTreeHeadForNonce(context.Background(), service.binding.LogID, keyID, nonce); err != ErrMismatch {
		t.Fatalf("nonce receipt during anchor clock rollback = %v", err)
	}
	head, err := witnessmerkle.SignTreeHead(witnessPrivate, service.binding.LogID, keyID, 1, now.Add(time.Second), witnessmerkle.TreeHash([][]byte{[]byte("x")}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdvanceTreeHead(context.Background(), initial, head, nil); err != ErrMismatch {
		t.Fatalf("advance during anchor clock rollback = %v", err)
	}
}

func TestServiceRejectsCorruptedCurrentReceiptBeforeReturningOrAdvancing(t *testing.T) {
	witnessPublic, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	service, err := NewService(context.Background(), Config{
		LogID: "keel_corrupt_receipt_test", WitnessPublicKey: witnessPublic, AnchorSigner: anchorPrivate,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := service.CurrentTreeHead(context.Background(), service.binding.LogID, service.binding.WitnessKeyID)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.snapshot.Receipt.Signature[0] ^= 0xff
	store.mu.Unlock()
	if _, err := service.CurrentTreeHead(context.Background(), service.binding.LogID, service.binding.WitnessKeyID); err != ErrMismatch {
		t.Fatalf("read corrupted durable receipt error = %v", err)
	}
	head, err := witnessmerkle.SignTreeHead(witnessPrivate, service.binding.LogID, service.binding.WitnessKeyID,
		1, time.Now().UTC(), witnessmerkle.TreeHash([][]byte{[]byte("one")}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdvanceTreeHead(context.Background(), initial, head, nil); err != ErrMismatch {
		t.Fatalf("advance using corrupted current receipt error = %v", err)
	}
}
