package recoverywitness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFileWitnessPersistsRootEnvelopeAndCheckpointAcrossRestart(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	witnessPublic, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")

	witness, err := OpenFileWitness(path, "keel_witness_01", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext"))
	if err := witness.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFileWitness(path, "keel_witness_01", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reopen witness: %v", err)
	}
	defer reopened.Close()
	nonce := []byte("0123456789abcdef0123456789abcdef")
	checkpoint, err := reopened.LatestCheckpoint("account_0001", nonce, signCheckpointRequestForTest(t, "account_0001", rootPrivate, nonce))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	if err := VerifyCheckpoint(checkpoint, witnessPublic, "keel_witness_01", "account_0001", 1, digest, rootPublic, nonce, now); err != nil {
		t.Fatalf("checkpoint after restart did not verify: %v", err)
	}
	beforeDuplicate, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); err != nil {
		t.Fatalf("exact retry should be idempotent after restart: %v", err)
	}
	afterDuplicate, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if beforeDuplicate.Size() != afterDuplicate.Size() {
		t.Fatal("idempotent retry unexpectedly appended a duplicate log record")
	}

	secondPayload := envelopePayload("account_0001", 2, []byte("kdf-v2"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("ciphertext-v2"))
	if err := reopened.AppendEnvelope("account_0001", 2, secondPayload, ed25519.Sign(rootPrivate, secondPayload)); err != nil {
		t.Fatalf("next version should append after restart: %v", err)
	}
	if err := reopened.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); !errors.Is(err, ErrRollback) {
		t.Fatalf("old version accepted after restart: %v", err)
	}
	secondNonce := []byte("fedcba9876543210fedcba9876543210")
	secondCheckpoint, err := reopened.LatestCheckpoint("account_0001", secondNonce, signCheckpointRequestForTest(t, "account_0001", rootPrivate, secondNonce))
	if err != nil {
		t.Fatal(err)
	}
	secondDigest := sha256.Sum256(secondPayload)
	if err := VerifyCheckpoint(secondCheckpoint, witnessPublic, "keel_witness_01", "account_0001", 2, secondDigest, rootPublic, secondNonce, now); err != nil {
		t.Fatalf("version 2 checkpoint failed verification: %v", err)
	}
}

func TestFileWitnessRefusesWitnessSigningKeyChangeWithoutRotation(t *testing.T) {
	_, firstPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, replacementPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", firstPrivate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileWitness(path, "keel_witness_01", replacementPrivate, nil); err == nil {
		t.Fatal("witness signing-key replacement silently accepted an old log")
	}
}

func TestFileWitnessLogDoesNotPersistSigningPrivateKeys(t *testing.T) {
	_, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", witnessPrivate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	if err := witness.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{witnessPrivate, rootPrivate} {
		if bytes.Contains(contents, secret) ||
			bytes.Contains(contents, []byte(base64.StdEncoding.EncodeToString(secret))) ||
			bytes.Contains(contents, []byte(base64.RawURLEncoding.EncodeToString(secret))) {
			t.Fatal("private key bytes unexpectedly found in witness event log")
		}
	}
}

func TestFileWitnessRejectsConcurrentSecondProcess(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	first, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := OpenFileWitness(path, "keel_witness_01", private, nil); !errors.Is(err, ErrWitnessLocked) {
		t.Fatalf("second writer was not rejected: %v", err)
	}
}

func TestFileWitnessUsesPrivateFilePermissions(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := privateWitnessTempDir(t)
	path := filepath.Join(dir, "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, path + ".lock"} {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("%s permissions = %04o, want 0600", filepath.Base(file), got)
		}
	}
}

func TestFileWitnessRejectsSymlinkLog(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := privateWitnessTempDir(t)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("do not follow"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "witness.log")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileWitness(path, "keel_witness_01", private, nil); err == nil {
		t.Fatal("witness log symlink was accepted")
	}
}

func TestFileWitnessTruncatesOnlyIncompleteFinalFrame(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A short frame header is an interrupted append, not a committed record.
	if _, err := f.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatalf("incomplete final frame should be recoverable: %v", err)
	}
	defer reopened.Close()
	if err := reopened.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatalf("previously committed root registration did not survive recovery: %v", err)
	}
	otherRoot, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.RegisterAccountRoot("account_0001", otherRoot); !errors.Is(err, ErrConflict) {
		t.Fatalf("root key replacement accepted after restart: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != original.Size() {
		t.Fatalf("incomplete tail size = %d, want truncated to %d", after.Size(), original.Size())
	}
}

func TestFileWitnessFailsClosedOnCompleteRecordChecksumTampering(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	if err := witness.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}

	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) < len(fileWitnessHeader)+4+1+32 {
		t.Fatal("witness log unexpectedly short")
	}
	firstLength := int(binary.BigEndian.Uint32(contents[len(fileWitnessHeader) : len(fileWitnessHeader)+4]))
	secondFrameStart := len(fileWitnessHeader) + 4 + firstLength + 32
	secondLength := int(binary.BigEndian.Uint32(contents[secondFrameStart : secondFrameStart+4]))
	bodyStart := secondFrameStart + 4
	if secondLength < 1 {
		t.Fatal("invalid test frame length")
	}
	contents[bodyStart] ^= 0x01
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileWitness(path, "keel_witness_01", private, nil); err == nil {
		t.Fatal("complete tampered record should fail closed, not be silently discarded")
	}
}

func TestFileWitnessAppendAndCheckpointRemainLinearizable(t *testing.T) {
	_, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", witnessPrivate, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer witness.Close()
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	signature := ed25519.Sign(rootPrivate, payload)
	const count = 24
	var wg sync.WaitGroup
	results := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- witness.AppendEnvelope("account_0001", 1, payload, signature) }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Errorf("concurrent append: %v", err)
		}
	}
	cp, err := witness.LatestCheckpoint("account_0001", []byte("0123456789abcdef0123456789abcdef"), signCheckpointRequestForTest(t, "account_0001", rootPrivate, []byte("0123456789abcdef0123456789abcdef")))
	if err != nil || cp.KeyVersion != 1 {
		t.Fatalf("checkpoint version=%d err=%v", cp.KeyVersion, err)
	}
}

func TestFileWitnessRejectsOperationsAfterClose(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	witness, err := OpenFileWitness(filepath.Join(privateWitnessTempDir(t), "witness.log"), "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}
	if len(witness.memory.privateKey) != 0 {
		t.Fatal("witness signing private key was not cleared on close")
	}
	if err := witness.RegisterAccountRoot("account_0001", make(ed25519.PublicKey, ed25519.PublicKeySize)); !errors.Is(err, ErrWitnessClosed) {
		t.Fatalf("RegisterAccountRoot after close = %v", err)
	}
	if _, err := witness.LatestCheckpoint("account_0001", make([]byte, 32), nil); !errors.Is(err, ErrWitnessClosed) {
		t.Fatalf("LatestCheckpoint after close = %v", err)
	}
}

func TestFileWitnessDoesNotAcceptTamperedHashChainPrefix(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	payload := envelopePayload("account_0001", 1, []byte("kdf"), []byte("salt-32-bytes-long-value-1234567"), []byte("nonce-12byte"), []byte("cipher"))
	if err := witness.AppendEnvelope("account_0001", 1, payload, ed25519.Sign(rootPrivate, payload)); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) < len(fileWitnessHeader)+4+32 {
		t.Fatal("log too short")
	}
	// Alter a byte in the first event body while keeping the frame complete.
	contents[len(fileWitnessHeader)+4] ^= 0x01
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileWitness(path, "keel_witness_01", private, nil); err == nil {
		t.Fatal("hash-chain tampering accepted")
	}
}

func TestFileWitnessRejectsOversizedAccountAndPayloadThroughCore(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	witness, err := OpenFileWitness(filepath.Join(privateWitnessTempDir(t), "witness.log"), "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer witness.Close()
	rootPublic, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("short", rootPublic); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short account ID accepted: %v", err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	large := make([]byte, 16*1024+1)
	if err := witness.AppendEnvelope("account_0001", 1, large, make([]byte, ed25519.SignatureSize)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized payload accepted: %v", err)
	}
}

func TestFileWitnessRecordHashBindsPreviousHash(t *testing.T) {
	body := []byte(fmt.Sprintf("record-%d", 1))
	var first, second [32]byte
	first[0] = 1
	second[0] = 2
	if chainedRecordHash(first, body) == chainedRecordHash(second, body) {
		t.Fatal("record hash did not bind previous hash")
	}
}

func TestFileWitnessRejectsRecordTamperingEvenWhenChecksumIsRecomputed(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateWitnessTempDir(t), "witness.log")
	witness, err := OpenFileWitness(path, "keel_witness_01", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRoot("account_0001", rootPublic); err != nil {
		t.Fatal(err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}

	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	start := len(fileWitnessHeader)
	if len(contents) < start+4+32 {
		t.Fatal("witness log unexpectedly short")
	}
	length := int(binary.BigEndian.Uint32(contents[start : start+4]))
	bodyStart := start + 4
	bodyEnd := bodyStart + length
	if bodyEnd+32 > len(contents) {
		t.Fatal("invalid witness frame")
	}
	var record witnessRecord
	if err := json.Unmarshal(contents[bodyStart:bodyEnd], &record); err != nil {
		t.Fatal(err)
	}
	if record.AccountID != "account_0001" {
		t.Fatalf("unexpected original account %q", record.AccountID)
	}
	record.AccountID = "account_0002" // same length; keep frame structure valid
	tamperedBody, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if len(tamperedBody) != length {
		t.Fatal("test mutation unexpectedly changed record length")
	}
	var zero [32]byte
	newChecksum := chainedRecordHash(zero, tamperedBody)
	copy(contents[bodyStart:bodyEnd], tamperedBody)
	copy(contents[bodyEnd:bodyEnd+32], newChecksum[:]) // recompute the unkeyed hash chain
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileWitness(path, "keel_witness_01", private, nil); err == nil {
		t.Fatal("modified event was accepted after attacker recomputed the hash chain")
	}
}

func TestFileWitnessRejectsWorldReadableParentDirectory(t *testing.T) {
	_, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "wide")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileWitness(filepath.Join(dir, "witness.log"), "keel_witness_01", private, nil); err == nil {
		t.Fatal("witness accepted a group/world-accessible parent directory")
	}
}

func privateWitnessTempDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFileWitnessPersistsAttestedBootstrapBinding(t *testing.T) {
	now := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	attestation, policy, _, _ := makeTestBootstrapAttestation(t, now)
	if err := policy.Verify(attestation); err != nil {
		t.Fatalf("test bootstrap attestation invalid: %v", err)
	}
	rootPublic, err := base64.RawURLEncoding.DecodeString(attestation.AccountRootSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := BootstrapAttestationDigest(attestation)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	witnessPublic, witnessPrivate, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	witness, err := OpenFileWitness(filepath.Join(dir, "witness.log"), "witness_primary_1", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.RegisterAccountRootAttested(attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, digest); err != nil {
		t.Fatalf("attested root registration: %v", err)
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFileWitness(filepath.Join(dir, "witness.log"), "witness_primary_1", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reopen witness log: %v", err)
	}
	defer reopened.Close()
	if err := reopened.RegisterAccountRootAttested(attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, digest); err != nil {
		t.Fatalf("exact attestation retry after restart: %v", err)
	}
	otherAccountDigest := digest
	if err := reopened.RegisterAccountRootAttested("account_0002", ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, otherAccountDigest); !errors.Is(err, ErrConflict) {
		t.Fatalf("reusing bootstrap event for another account = %v, want conflict", err)
	}
	changedDigest := sha256.Sum256([]byte("different attestation"))
	if err := reopened.RegisterAccountRootAttested(attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, changedDigest); !errors.Is(err, ErrConflict) {
		t.Fatalf("changing attestation digest = %v, want conflict", err)
	}
	if got := reopened.PublicKey(); !bytes.Equal(got, witnessPublic) {
		t.Fatal("witness public key changed across restart")
	}
}
