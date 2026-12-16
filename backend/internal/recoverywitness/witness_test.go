package recoverywitness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func signCheckpointRequestForTest(t *testing.T, accountID string, rootPrivateKey ed25519.PrivateKey, nonce []byte) []byte {
	t.Helper()
	payload, err := CheckpointRequestPayload(accountID, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(rootPrivateKey, payload)
}

func TestWitnessAppendAndFreshCheckpointRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	witnessPublic, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	witness, err := NewMemoryWitness("keel_witness_01", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}

	payload := envelopePayload("account_0001", 1, []byte("kdf bytes"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext fixture"))
	signature := ed25519.Sign(rootPrivate, payload)
	if err := witness.AppendEnvelope("account_0001", 1, payload, signature); err != nil {
		t.Fatalf("append first envelope: %v", err)
	}

	nonce := []byte("0123456789abcdef0123456789abcdef")
	checkpoint, err := witness.LatestCheckpoint("account_0001", nonce, signCheckpointRequestForTest(t, "account_0001", rootPrivate, nonce))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(payload)
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, hash, rootPublic, nonce, now); err != nil {
		t.Fatalf("verify checkpoint: %v", err)
	}
	if checkpoint.WitnessKeyID != DeriveWitnessKeyID(witnessPublic) {
		t.Fatalf("checkpoint key id=%q, want %q", checkpoint.WitnessKeyID, DeriveWitnessKeyID(witnessPublic))
	}
	wrongKeyID := checkpoint
	wrongKeyID.WitnessKeyID = DeriveWitnessKeyID(rootPublic)
	if err := VerifyCheckpoint(wrongKeyID, witnessPublic, "keel_witness_01", "account_0001", 1, hash, rootPublic, nonce, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("checkpoint with wrong Witness key ID accepted: %v", err)
	}
}

func TestWitnessRejectsRollbackGapAndFork(t *testing.T) {
	_, witnessPrivate, _ := GenerateKey()
	rootPublic, rootPrivate, _ := GenerateKey()
	witness, _ := NewMemoryWitness("keel_witness_01", witnessPrivate, nil)
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}

	first := envelopePayload("account_0001", 1, []byte("kdf1"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext1"))
	if err := witness.AppendEnvelope("account_0001", 1, first, ed25519.Sign(rootPrivate, first)); err != nil {
		t.Fatal(err)
	}
	if err := witness.AppendEnvelope("account_0001", 1, first, ed25519.Sign(rootPrivate, first)); err != nil {
		t.Fatalf("idempotent append: %v", err)
	}

	fork := envelopePayload("account_0001", 1, []byte("kdf2"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext2"))
	if err := witness.AppendEnvelope("account_0001", 1, fork, ed25519.Sign(rootPrivate, fork)); !errors.Is(err, ErrConflict) {
		t.Fatalf("same-version fork accepted: %v", err)
	}
	third := envelopePayload("account_0001", 3, []byte("kdf3"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext3"))
	if err := witness.AppendEnvelope("account_0001", 3, third, ed25519.Sign(rootPrivate, third)); !errors.Is(err, ErrRollback) {
		t.Fatalf("version gap accepted: %v", err)
	}
	second := envelopePayload("account_0001", 2, []byte("kdf2"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext2"))
	if err := witness.AppendEnvelope("account_0001", 2, second, ed25519.Sign(rootPrivate, second)); err != nil {
		t.Fatalf("consecutive version should be accepted: %v", err)
	}
	if err := witness.AppendEnvelope("account_0001", 1, first, ed25519.Sign(rootPrivate, first)); !errors.Is(err, ErrRollback) {
		t.Fatalf("older version should be rejected after rotation: %v", err)
	}
	checkpoint, err := witness.LatestCheckpoint("account_0001", make([]byte, 32), signCheckpointRequestForTest(t, "account_0001", rootPrivate, make([]byte, 32)))
	if err != nil || checkpoint.KeyVersion != 2 {
		t.Fatalf("latest checkpoint should expose version 2: version=%d err=%v", checkpoint.KeyVersion, err)
	}
}

func TestWitnessRejectsForgedRootSignatureAndPayloadBinding(t *testing.T) {
	rootPublic, rootPrivate, _ := GenerateKey()
	_, witnessPrivate, _ := GenerateKey()
	witness, _ := NewMemoryWitness("keel_witness_01", witnessPrivate, nil)
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	forged := append([]byte(nil), payload...)
	forged[len(forged)-1] ^= 0x01
	if err := witness.AppendEnvelope("account_0001", 1, forged, ed25519.Sign(rootPrivate, payload)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("forged payload accepted: %v", err)
	}
	if err := witness.AppendEnvelope("account_9999", 1, payload, ed25519.Sign(rootPrivate, payload)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("account binding mismatch accepted: %v", err)
	}
}

func TestVerifyCheckpointRejectsReplayExpiryAndMismatch(t *testing.T) {
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	witnessPublic, witnessPrivate, _ := GenerateKey()
	rootPublic, rootPrivate, _ := GenerateKey()
	witness, _ := NewMemoryWitness("keel_witness_01", witnessPrivate, func() time.Time { return now })
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	if err := witness.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); err != nil {
		t.Fatal(err)
	}
	nonce := []byte("0123456789abcdef0123456789abcdef")
	checkpoint, err := witness.LatestCheckpoint("account_0001", nonce, signCheckpointRequestForTest(t, "account_0001", rootPrivate, nonce))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(payload)
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, hash, rootPublic, nonce, now.Add(61*time.Second)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired checkpoint accepted: %v", err)
	}
	wrongNonce := append([]byte(nil), nonce...)
	wrongNonce[0] ^= 1
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, hash, rootPublic, wrongNonce, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replayed checkpoint accepted: %v", err)
	}
	wrongHash := hash
	wrongHash[0] ^= 1
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, wrongHash, rootPublic, nonce, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong envelope digest accepted: %v", err)
	}
	wrongRootPublic, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, hash, wrongRootPublic, nonce, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong account root key accepted: %v", err)
	}
	checkpoint.Signature[0] ^= 1
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, hash, rootPublic, nonce, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("forged witness signature accepted: %v", err)
	}
}

func TestWitnessRequiresImmutableRootRegistration(t *testing.T) {
	_, privateA, _ := GenerateKey()
	publicA := privateA.Public().(ed25519.PublicKey)
	publicB, _, _ := GenerateKey()
	_, witnessPrivate, _ := GenerateKey()
	witness, _ := NewMemoryWitness("keel_witness_01", witnessPrivate, nil)
	if err := witness.RegisterAccountRoot("account_0001", publicA); err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", publicB); !errors.Is(err, ErrConflict) {
		t.Fatalf("root key replacement accepted: %v", err)
	}
}

func envelopePayload(accountID string, version uint64, kdf, salt, nonce, ciphertext []byte) []byte {
	digest := sha256.Sum256(ciphertext)
	return []byte(fmt.Sprintf("%s\n%s\n%d\nAES-256-GCM\nHKDF-SHA-256\n%s\n%s\n%s\n%s",
		envelopeDomain, accountID, version,
		base64.RawURLEncoding.EncodeToString(kdf),
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(digest[:]),
	))
}

func TestWitnessAppendIsLinearizableUnderConcurrentDuplicateWrites(t *testing.T) {
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	witness, err := NewMemoryWitness("keel_witness_01", witnessPrivate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	signature := ed25519.Sign(rootPrivate, payload)

	const writers = 32
	results := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- witness.AppendEnvelope("account_0001", 1, payload, signature)
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatalf("idempotent concurrent append failed: %v", err)
		}
	}
}

func TestNewMemoryWitnessRejectsMismatchedEd25519PrivateKey(t *testing.T) {
	_, privateKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privateKey[ed25519.SeedSize] ^= 0x01
	if _, err := NewMemoryWitness("keel_witness_01", privateKey, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched Ed25519 private key accepted: %v", err)
	}
}

func TestWitnessRejectsEnvelopePayloadWithWrongFieldLengths(t *testing.T) {
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	witness, err := NewMemoryWitness("keel_witness_01", witnessPrivate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("short"), []byte("nonce-12byte"), []byte("cipher"))
	if err := witness.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid envelope field lengths accepted: %v", err)
	}
}
