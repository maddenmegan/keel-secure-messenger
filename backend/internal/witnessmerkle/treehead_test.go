package witnessmerkle

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestSignedTreeHeadAndAppendOnlyTransition(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	logID, keyID := "keel-log-prod", "keel-key-2026a"
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	leaves := testLeaves(13)

	firstRoot := TreeHash(leaves[:5])
	secondRoot := TreeHash(leaves)
	first, err := SignTreeHead(privateKey, logID, keyID, 5, now, firstRoot)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SignTreeHead(privateKey, logID, keyID, 13, now.Add(time.Minute), secondRoot)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ConsistencyProof(leaves, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeHeadTransition(first, second, proof, publicKey, logID, keyID, now.Add(2*time.Minute), 5*time.Minute); err != nil {
		t.Fatalf("valid tree-head transition rejected: %v", err)
	}
}

func TestSignedTreeHeadTamperingAndTrustBindingRejected(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	root := TreeHash(testLeaves(3))
	head, err := SignTreeHead(privateKey, "keel-log-prod", "keel-key-2026a", 3, now, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeHead(head, publicKey, "keel-log-prod", "keel-key-2026a", now, time.Minute); err != nil {
		t.Fatalf("valid head rejected: %v", err)
	}

	wrongKey := append(ed25519.PublicKey(nil), publicKey...)
	wrongKey[0] ^= 1
	if VerifyTreeHead(head, wrongKey, head.LogID, head.KeyID, now, time.Minute) == nil {
		t.Fatal("head accepted under wrong public key")
	}
	if VerifyTreeHead(head, publicKey, "another-log-id", head.KeyID, now, time.Minute) == nil {
		t.Fatal("head accepted for another log")
	}
	if VerifyTreeHead(head, publicKey, head.LogID, "another-key-id", now, time.Minute) == nil {
		t.Fatal("head accepted under another key id")
	}

	modified := head
	modified.TreeSize++
	if VerifyTreeHead(modified, publicKey, head.LogID, head.KeyID, now, time.Minute) == nil {
		t.Fatal("modified tree size accepted")
	}
	modified = head
	modified.RootHash[0] ^= 0x40
	if VerifyTreeHead(modified, publicKey, head.LogID, head.KeyID, now, time.Minute) == nil {
		t.Fatal("modified root hash accepted")
	}
	modified = head
	modified.Signature = append([]byte(nil), head.Signature...)
	modified.Signature[0] ^= 1
	if VerifyTreeHead(modified, publicKey, head.LogID, head.KeyID, now, time.Minute) == nil {
		t.Fatal("modified signature accepted")
	}
	if VerifyTreeHead(head, publicKey, head.LogID, head.KeyID, now.Add(10*time.Minute), time.Minute) == nil {
		t.Fatal("stale signed tree head accepted")
	}
}

func TestTreeHeadTransitionRejectsRollbackAndFork(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	leaves := testLeaves(8)
	oldHead, err := SignTreeHead(privateKey, "keel-log-prod", "keel-key-2026a", 4, now, TreeHash(leaves[:4]))
	if err != nil {
		t.Fatal(err)
	}
	newHead, err := SignTreeHead(privateKey, "keel-log-prod", "keel-key-2026a", 8, now.Add(time.Second), TreeHash(leaves))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ConsistencyProof(leaves, 4)
	if err != nil {
		t.Fatal(err)
	}

	forkLeaves := testLeaves(8)
	forkLeaves[7] = []byte("attacker substituted the final event")
	forkHead, err := SignTreeHead(privateKey, "keel-log-prod", "keel-key-2026a", 8, now.Add(2*time.Second), TreeHash(forkLeaves))
	if err != nil {
		t.Fatal(err)
	}
	if VerifyTreeHeadTransition(oldHead, forkHead, proof, publicKey, oldHead.LogID, oldHead.KeyID, now.Add(time.Minute), time.Minute) == nil {
		t.Fatal("forked tree head accepted")
	}
	if VerifyTreeHeadTransition(newHead, oldHead, nil, publicKey, oldHead.LogID, oldHead.KeyID, now.Add(time.Minute), time.Minute) == nil {
		t.Fatal("tree-head rollback accepted")
	}
}

func TestEmptySignedTreeHead(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	head, err := SignTreeHead(privateKey, "keel-log-prod", "keel-key-2026a", 0, now, EmptyRoot())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTreeHead(head, publicKey, head.LogID, head.KeyID, now, time.Minute); err != nil {
		t.Fatalf("empty signed tree head rejected: %v", err)
	}
	if _, err := SignTreeHead(privateKey, "keel-log-prod", "keel-key-2026a", 0, now, Hash{}); err == nil {
		t.Fatal("non-canonical empty tree root accepted")
	}
}

func TestSignTreeHeadCanonicalizesPostgreSQLTimestampPrecision(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = publicKey
	issuedAt := time.Date(2026, 12, 10, 12, 34, 56, 123456789, time.UTC)
	root := LeafHash([]byte("timestamp precision"))
	head, err := SignTreeHead(privateKey, "witness_log_1", "witness_key_1", 1, issuedAt, root)
	if err != nil {
		t.Fatal(err)
	}
	if got := head.Timestamp.Nanosecond(); got != 123456000 {
		t.Fatalf("signed timestamp nanos = %d, want microsecond-canonical 123456000", got)
	}
	// Simulate a PostgreSQL TIMESTAMPTZ round trip. The signed payload must
	// remain byte-identical after the database's microsecond precision.
	reloaded := head
	reloaded.Timestamp = time.Date(head.Timestamp.Year(), head.Timestamp.Month(), head.Timestamp.Day(),
		head.Timestamp.Hour(), head.Timestamp.Minute(), head.Timestamp.Second(),
		head.Timestamp.Nanosecond()/1000*1000, time.UTC)
	if err := VerifyTreeHead(reloaded, privateKey.Public().(ed25519.PublicKey), head.LogID, head.KeyID, issuedAt.Add(time.Second), 0); err != nil {
		t.Fatalf("tree head did not verify after PostgreSQL timestamp round trip: %v", err)
	}
}
