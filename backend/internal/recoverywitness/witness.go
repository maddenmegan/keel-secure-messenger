// Package recoverywitness implements the cryptographic core of an independent
// monotonic witness for KEEL recovery-envelope versions.
//
// IMPORTANT: MemoryWitness is a reference/test implementation only. A
// production witness must run under an independent failure and administration
// domain, persist its head monotonically, protect its signing key with a KMS or
// HSM, and expose its checkpoint endpoint directly to clients.
package recoverywitness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	checkpointDomain        = "KEEL-RECOVERY-WITNESS-CHECKPOINT-V2"
	checkpointRequestDomain = "KEEL-RECOVERY-WITNESS-CHECKPOINT-REQUEST-V1"
	envelopeDomain          = "KEEL-RECOVERY-ENVELOPE-UPLOAD-V1"
	challengeBytes          = 32
	checkpointTTL           = 60 * time.Second
	maxClockSkew            = 30 * time.Second
)

var (
	ErrInvalid       = errors.New("invalid witness input")
	ErrNotRegistered = errors.New("account root key is not registered with witness")
	ErrConflict      = errors.New("witness version conflict")
	ErrRollback      = errors.New("witness refuses version rollback or gap")
	ErrNoCheckpoint  = errors.New("witness checkpoint not found")
)

type Checkpoint struct {
	LogID         string
	WitnessKeyID  string
	AccountID     string
	KeyVersion    uint64
	PayloadHash   [32]byte
	RootPublicKey [ed25519.PublicKeySize]byte
	Nonce         [challengeBytes]byte
	IssuedAt      time.Time
	ExpiresAt     time.Time
	Signature     []byte
}

type head struct {
	version uint64
	digest  [32]byte
}

type bootstrapBinding struct {
	eventID string
	digest  [32]byte
}

// MemoryWitness is an executable reference model, not a production service.
// Registration is intentionally explicit: production registration must be
// completed from an authenticated account-bootstrap transcript, not by blindly
// trusting the primary API server.
type MemoryWitness struct {
	mu            sync.RWMutex
	logID         string
	keyID         string
	privateKey    ed25519.PrivateKey
	publicKey     ed25519.PublicKey
	roots         map[string]ed25519.PublicKey
	bindings      map[string]bootstrapBinding
	eventAccounts map[string]string
	heads         map[string]head
	now           func() time.Time
}

func NewMemoryWitness(logID string, privateKey ed25519.PrivateKey, now func() time.Time) (*MemoryWitness, error) {
	if !validOpaque(logID) || len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	derivedPrivate := ed25519.NewKeyFromSeed(privateKey[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derivedPrivate, privateKey) != 1 {
		for i := range derivedPrivate {
			derivedPrivate[i] = 0
		}
		return nil, ErrInvalid
	}
	privateCopy := append(ed25519.PrivateKey(nil), derivedPrivate...)
	for i := range derivedPrivate {
		derivedPrivate[i] = 0
	}
	publicCopy := append(ed25519.PublicKey(nil), privateCopy.Public().(ed25519.PublicKey)...)
	keyID := DeriveWitnessKeyID(publicCopy)
	return &MemoryWitness{
		logID: logID, keyID: keyID, privateKey: privateCopy, publicKey: publicCopy,
		roots: make(map[string]ed25519.PublicKey), bindings: make(map[string]bootstrapBinding), eventAccounts: make(map[string]string), heads: make(map[string]head), now: now,
	}, nil
}

func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return append(ed25519.PublicKey(nil), publicKey...), append(ed25519.PrivateKey(nil), privateKey...), nil
}

func (w *MemoryWitness) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), w.publicKey...)
}

// RegisterAccountRoot registers an immutable account root public key. The
// caller must authenticate this binding independently; changing a root key
// requires a separately designed key-rotation protocol and witness policy.
func (w *MemoryWitness) RegisterAccountRoot(accountID string, rootPublicKey ed25519.PublicKey) error {
	if !validOpaque(accountID) || len(rootPublicKey) != ed25519.PublicKeySize {
		return ErrInvalid
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if existing, ok := w.roots[accountID]; ok {
		if subtle.ConstantTimeCompare(existing, rootPublicKey) == 1 {
			return nil
		}
		return ErrConflict
	}
	w.roots[accountID] = append(ed25519.PublicKey(nil), rootPublicKey...)
	return nil
}

// RegisterAccountRootAttested binds an immutable account root key to a
// verified bootstrap event. The caller must first validate the Enrollment
// Authority signature and device proof. Exact retries are idempotent; reusing
// an event ID for another account or changing the attestation digest conflicts.
func (w *MemoryWitness) RegisterAccountRootAttested(accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	if !validOpaque(accountID) || !validOpaque(eventID) || len(rootPublicKey) != ed25519.PublicKeySize || attestationDigest == ([32]byte{}) {
		return ErrInvalid
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if mappedAccount, exists := w.eventAccounts[eventID]; exists && mappedAccount != accountID {
		return ErrConflict
	}
	if existing, ok := w.roots[accountID]; ok && subtle.ConstantTimeCompare(existing, rootPublicKey) != 1 {
		return ErrConflict
	}
	if binding, exists := w.bindings[accountID]; exists {
		if binding.eventID == eventID && subtle.ConstantTimeCompare(binding.digest[:], attestationDigest[:]) == 1 {
			return nil
		}
		return ErrConflict
	}
	w.roots[accountID] = append(ed25519.PublicKey(nil), rootPublicKey...)
	w.bindings[accountID] = bootstrapBinding{eventID: eventID, digest: attestationDigest}
	w.eventAccounts[eventID] = accountID
	return nil
}

// RegisterAccountRootAttestedContext is the request-aware variant used by
// HTTP handlers. Memory operations are short, but cancellation is honored
// before entering the in-memory critical section.
func (w *MemoryWitness) RegisterAccountRootAttestedContext(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.RegisterAccountRootAttested(accountID, rootPublicKey, eventID, attestationDigest)
}

// AppendEnvelope accepts the exact canonical payload already signed by the
// Account Root Key. The payload's account ID and version are parsed and bound
// to the monotonic witness head. Repeating the exact latest entry is
// idempotent; changing an existing version, skipping a version or rolling back
// is rejected.
func (w *MemoryWitness) AppendEnvelope(accountID string, version uint64, canonicalPayload, rootSignature []byte) error {
	if !validOpaque(accountID) || version == 0 || len(canonicalPayload) == 0 || len(canonicalPayload) > 16*1024 || len(rootSignature) != ed25519.SignatureSize {
		return ErrInvalid
	}
	payloadAccount, payloadVersion, ok := parseEnvelopePayload(canonicalPayload)
	if !ok || payloadAccount != accountID || payloadVersion != version {
		return ErrInvalid
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	rootPublicKey, ok := w.roots[accountID]
	if !ok {
		return ErrNotRegistered
	}
	if !ed25519.Verify(rootPublicKey, canonicalPayload, rootSignature) {
		return ErrInvalid
	}
	digest := sha256.Sum256(canonicalPayload)
	current, exists := w.heads[accountID]
	if exists {
		if version == current.version {
			if subtle.ConstantTimeCompare(digest[:], current.digest[:]) == 1 {
				return nil
			}
			return ErrConflict
		}
		if version != current.version+1 {
			return ErrRollback
		}
	} else if version != 1 {
		return ErrRollback
	}
	w.heads[accountID] = head{version: version, digest: digest}
	return nil
}

// AppendEnvelopeContext is the request-aware variant used by HTTP handlers.
func (w *MemoryWitness) AppendEnvelopeContext(ctx context.Context, accountID string, version uint64, canonicalPayload, rootSignature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.AppendEnvelope(accountID, version, canonicalPayload, rootSignature)
}

// CheckpointRequestPayload returns the domain-separated bytes that the client
// must sign with the recovered Account Root Signing Seed before requesting a
// checkpoint. The fresh nonce prevents replay; the root signature proves that
// the caller controls the account recovery authority.
func CheckpointRequestPayload(accountID string, nonce []byte) ([]byte, error) {
	if !validOpaque(accountID) || len(nonce) != challengeBytes {
		return nil, ErrInvalid
	}
	return []byte(checkpointRequestDomain + "\n" + accountID + "\n" + base64.RawURLEncoding.EncodeToString(nonce)), nil
}

// LatestCheckpoint signs the current head against a fresh 256-bit nonce only
// after verifying proof of possession of the registered Account Root Key.
// Clients must call an independently hosted Witness directly.
func (w *MemoryWitness) LatestCheckpoint(accountID string, nonce, rootSignature []byte) (Checkpoint, error) {
	requestPayload, err := CheckpointRequestPayload(accountID, nonce)
	if err != nil || len(rootSignature) != ed25519.SignatureSize {
		return Checkpoint{}, ErrInvalid
	}
	w.mu.RLock()
	current, exists := w.heads[accountID]
	rootPublicKey, registered := w.roots[accountID]
	if !registered || len(rootPublicKey) != ed25519.PublicKeySize {
		w.mu.RUnlock()
		return Checkpoint{}, ErrNotRegistered
	}
	if !ed25519.Verify(rootPublicKey, requestPayload, rootSignature) {
		w.mu.RUnlock()
		return Checkpoint{}, ErrInvalid
	}
	if !exists {
		w.mu.RUnlock()
		return Checkpoint{}, ErrNoCheckpoint
	}
	w.mu.RUnlock()
	now := w.now().UTC()
	checkpoint := Checkpoint{
		LogID: w.logID, WitnessKeyID: w.keyID, AccountID: accountID, KeyVersion: current.version,
		PayloadHash: current.digest, IssuedAt: now, ExpiresAt: now.Add(checkpointTTL),
	}
	copy(checkpoint.RootPublicKey[:], rootPublicKey)
	copy(checkpoint.Nonce[:], nonce)
	checkpoint.Signature = ed25519.Sign(w.privateKey, checkpointPayload(checkpoint))
	return checkpoint, nil
}

// LatestCheckpointContext is the request-aware variant used by HTTP handlers.
func (w *MemoryWitness) LatestCheckpointContext(ctx context.Context, accountID string, nonce, rootSignature []byte) (Checkpoint, error) {
	if err := ctx.Err(); err != nil {
		return Checkpoint{}, err
	}
	return w.LatestCheckpoint(accountID, nonce, rootSignature)
}

// DeriveWitnessKeyID returns a stable identifier for a pinned Ed25519 Witness
// checkpoint key. The key ID is a truncated SHA-256 fingerprint (128 bits) and
// is included inside the signed checkpoint payload. Key rotation must still be
// governed by an app-pinned, versioned trust-set update; this identifier is not
// a substitute for authenticating the public key itself.
func DeriveWitnessKeyID(publicKey ed25519.PublicKey) string {
	if len(publicKey) != ed25519.PublicKeySize {
		return ""
	}
	digest := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(digest[:16])
}

// VerifyCheckpoint rejects stale, replayed, cross-account and mismatched
// checkpoints. expectedPayloadHash must be computed from the exact canonical
// signed Recovery Envelope payload obtained from the primary server.
func VerifyCheckpoint(
	checkpoint Checkpoint,
	witnessPublicKey ed25519.PublicKey,
	expectedLogID, expectedAccountID string,
	expectedVersion uint64,
	expectedPayloadHash [32]byte,
	expectedRootPublicKey ed25519.PublicKey,
	expectedNonce []byte,
	now time.Time,
) error {
	if len(witnessPublicKey) != ed25519.PublicKeySize || checkpoint.WitnessKeyID != DeriveWitnessKeyID(witnessPublicKey) || len(expectedRootPublicKey) != ed25519.PublicKeySize || !validOpaque(expectedLogID) || !validOpaque(expectedAccountID) ||
		len(expectedNonce) != challengeBytes || checkpoint.LogID != expectedLogID || checkpoint.AccountID != expectedAccountID ||
		checkpoint.KeyVersion != expectedVersion || checkpoint.PayloadHash != expectedPayloadHash ||
		subtle.ConstantTimeCompare(checkpoint.RootPublicKey[:], expectedRootPublicKey) != 1 ||
		subtle.ConstantTimeCompare(checkpoint.Nonce[:], expectedNonce) != 1 || len(checkpoint.Signature) != ed25519.SignatureSize {
		return ErrInvalid
	}
	current := now.UTC()
	if checkpoint.IssuedAt.IsZero() || checkpoint.ExpiresAt.IsZero() ||
		checkpoint.IssuedAt.After(current.Add(maxClockSkew)) ||
		!current.Before(checkpoint.ExpiresAt) || checkpoint.ExpiresAt.Sub(checkpoint.IssuedAt) > checkpointTTL ||
		checkpoint.ExpiresAt.Before(checkpoint.IssuedAt) {
		return ErrInvalid
	}
	if !ed25519.Verify(witnessPublicKey, checkpointPayload(checkpoint), checkpoint.Signature) {
		return ErrInvalid
	}
	return nil
}

func checkpointPayload(checkpoint Checkpoint) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n%d\n%s\n%s\n%s\n%d\n%d",
		checkpointDomain,
		checkpoint.LogID,
		checkpoint.WitnessKeyID,
		checkpoint.AccountID,
		checkpoint.KeyVersion,
		base64.RawURLEncoding.EncodeToString(checkpoint.PayloadHash[:]),
		base64.RawURLEncoding.EncodeToString(checkpoint.RootPublicKey[:]),
		base64.RawURLEncoding.EncodeToString(checkpoint.Nonce[:]),
		checkpoint.IssuedAt.UTC().UnixNano(),
		checkpoint.ExpiresAt.UTC().UnixNano(),
	))
}

// parseEnvelopePayload binds the witness's account/version fields to the exact
// Account Root signed payload used by the current recovery API contract.
func parseEnvelopePayload(payload []byte) (string, uint64, bool) {
	parts := strings.Split(string(payload), "\n")
	if len(parts) != 9 || parts[0] != envelopeDomain || !validOpaque(parts[1]) {
		return "", 0, false
	}
	version, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != parts[2] {
		return "", 0, false
	}
	// Fields 3-8 are fixed suites and base64url-encoded signed values/digests.
	if parts[3] != "AES-256-GCM" || parts[4] != "HKDF-SHA-256" {
		return "", 0, false
	}
	decodedKDF, err := base64.RawURLEncoding.DecodeString(parts[5])
	if err != nil || len(decodedKDF) == 0 || len(decodedKDF) > 1024 {
		return "", 0, false
	}
	decodedSalt, err := base64.RawURLEncoding.DecodeString(parts[6])
	if err != nil || len(decodedSalt) != 32 {
		return "", 0, false
	}
	decodedNonce, err := base64.RawURLEncoding.DecodeString(parts[7])
	if err != nil || len(decodedNonce) != 12 {
		return "", 0, false
	}
	decodedDigest, err := base64.RawURLEncoding.DecodeString(parts[8])
	if err != nil || len(decodedDigest) != sha256.Size {
		return "", 0, false
	}
	return parts[1], version, true
}

func validOpaque(value string) bool {
	if len(value) < 8 || len(value) > 80 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
