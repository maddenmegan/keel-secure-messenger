package recoverywitness

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"example.org/keel/backend/internal/witnessmerkle"
)

const treeAnchorReceiptDomain = "KEEL-WITNESS-GLOBAL-TREE-ANCHOR-RECEIPT-V2\x00"

var (
	ErrTreeAnchorUnavailable = errors.New("independent transparency tree anchor unavailable")
	ErrTreeAnchorMismatch    = errors.New("independent transparency tree anchor mismatch")
)

// AnchoredTreeHead is a signed receipt produced by the independent global
// transparency anchor. It binds the exact Witness-signed tree-head digest,
// not just an unsigned (size, root) tuple. Clients must pin AnchorKeyID and
// Anchor public key independently, verify this receipt, and persist its
// Sequence together with the accepted tree head.
type AnchoredTreeHead struct {
	LogID          string
	KeyID          string
	AnchorKeyID    string
	TreeSize       uint64
	RootHash       witnessmerkle.Hash
	Timestamp      time.Time
	TreeHeadDigest witnessmerkle.Hash
	Sequence       uint64
	AnchoredAt     time.Time
	ClientNonce    []byte
	Signature      [ed25519.SignatureSize]byte
}

// TransparencyTreeAnchor is a separate monotonic authority for the GLOBAL
// Witness Merkle log. It must be operated in a different administrative,
// storage, credential and backup failure domain from the Witness database.
// Its public key is pinned by the SQLWitness deployment and by clients.
//
// AdvanceTreeHead is idempotent when the anchor already holds next exactly.
// Otherwise it succeeds only when its current signed receipt equals expected,
// next has a valid Witness signature, and consistencyProof proves expected is
// a prefix of next. It returns a newly signed receipt for the exact next head.
// A per-account recovery anchor is not a substitute for this global anchor.
type TransparencyTreeAnchor interface {
	Ready(context.Context) error
	CurrentTreeHead(context.Context, string, string) (AnchoredTreeHead, error)
	CurrentTreeHeadForNonce(context.Context, string, string, []byte) (AnchoredTreeHead, error)
	AdvanceTreeHead(context.Context, AnchoredTreeHead, witnessmerkle.SignedTreeHead, []witnessmerkle.Hash) (AnchoredTreeHead, error)
}

// MemoryTransparencyTreeAnchor is a test/development reference implementation.
// It is process-local and MUST NOT be used as a production rollback anchor.
type MemoryTransparencyTreeAnchor struct {
	mu              sync.Mutex
	logID           string
	keyID           string
	publicKey       ed25519.PublicKey
	anchorKeyID     string
	anchorSigner    crypto.Signer
	anchorPublicKey ed25519.PublicKey
	now             func() time.Time
	current         AnchoredTreeHead
	currentHead     witnessmerkle.SignedTreeHead
	readyErr        error
	advanceErr      error
}

func NewMemoryTransparencyTreeAnchor(
	logID, keyID string,
	witnessPublicKey ed25519.PublicKey,
	anchorSigner crypto.Signer,
	now func() time.Time,
) (*MemoryTransparencyTreeAnchor, error) {
	if !validOpaque(logID) || !validOpaque(keyID) || len(witnessPublicKey) != ed25519.PublicKeySize || anchorSigner == nil {
		return nil, ErrInvalid
	}
	anchorPublicKey, ok := anchorSigner.Public().(ed25519.PublicKey)
	if !ok || len(anchorPublicKey) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(anchorPublicKey, witnessPublicKey) == 1 {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	anchorKeyID := DeriveTransparencyAnchorKeyID(anchorPublicKey)
	emptyHead := witnessmerkle.SignedTreeHead{
		LogID: logID, KeyID: keyID, TreeSize: 0, RootHash: witnessmerkle.EmptyRoot(),
	}
	initial, err := signTreeAnchorReceipt(anchorSigner, anchorKeyID, emptyHead, 0, now(), nil)
	if err != nil {
		return nil, err
	}
	return &MemoryTransparencyTreeAnchor{
		logID: logID, keyID: keyID,
		publicKey:       append(ed25519.PublicKey(nil), witnessPublicKey...),
		anchorKeyID:     anchorKeyID,
		anchorSigner:    anchorSigner,
		anchorPublicKey: append(ed25519.PublicKey(nil), anchorPublicKey...),
		now:             now,
		current:         initial,
		currentHead:     emptyHead,
	}, nil
}

func (a *MemoryTransparencyTreeAnchor) Ready(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readyErr != nil {
		return ErrTreeAnchorUnavailable
	}
	return nil
}

func (a *MemoryTransparencyTreeAnchor) CurrentTreeHead(_ context.Context, logID, keyID string) (AnchoredTreeHead, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readyErr != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorUnavailable
	}
	if logID != a.logID || keyID != a.keyID {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	return a.current, nil
}

// CurrentTreeHeadForNonce returns the current anchored head in a fresh,
// anchor-signed response bound to a client-generated 256-bit challenge. This
// prevents a proxy from replaying a previously valid receipt to a first-time
// client, provided the client checks its exact nonce and pins the anchor key.
func (a *MemoryTransparencyTreeAnchor) CurrentTreeHeadForNonce(_ context.Context, logID, keyID string, nonce []byte) (AnchoredTreeHead, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readyErr != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorUnavailable
	}
	if logID != a.logID || keyID != a.keyID || len(nonce) != 32 {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	now := a.now().UTC()
	if now.Before(a.current.AnchoredAt) {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	receipt, err := signTreeAnchorReceipt(a.anchorSigner, a.anchorKeyID, a.currentHead, a.current.Sequence, now, nonce)
	if err != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorUnavailable
	}
	return receipt, nil
}

func (a *MemoryTransparencyTreeAnchor) AdvanceTreeHead(_ context.Context, expected AnchoredTreeHead, next witnessmerkle.SignedTreeHead, proof []witnessmerkle.Hash) (AnchoredTreeHead, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readyErr != nil || a.advanceErr != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorUnavailable
	}
	if a.now().UTC().Before(a.current.AnchoredAt) {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	if expected.LogID != a.logID || expected.KeyID != a.keyID || expected.AnchorKeyID != a.anchorKeyID ||
		next.LogID != a.logID || next.KeyID != a.keyID {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	if err := witnessmerkle.VerifyTreeHead(next, a.publicKey, a.logID, a.keyID, a.now().UTC(), 0); err != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	nextDigest, err := witnessmerkle.DigestTreeHead(next)
	if err != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	// A retry after an uncertain response returns the exact same signed receipt.
	if a.current.TreeSize == next.TreeSize && a.current.RootHash == next.RootHash &&
		a.current.Timestamp.Equal(next.Timestamp) && a.current.TreeHeadDigest == nextDigest {
		return a.current, nil
	}
	if !equalTreeAnchorReceipt(a.current, expected) || next.TreeSize <= expected.TreeSize || next.Timestamp.Before(expected.Timestamp) {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	if !witnessmerkle.VerifyConsistency(expected.TreeSize, next.TreeSize, expected.RootHash, next.RootHash, proof) {
		return AnchoredTreeHead{}, ErrTreeAnchorMismatch
	}
	nextReceipt, err := signTreeAnchorReceipt(a.anchorSigner, a.anchorKeyID, next, a.current.Sequence+1, a.now(), nil)
	if err != nil {
		return AnchoredTreeHead{}, ErrTreeAnchorUnavailable
	}
	a.current = nextReceipt
	a.currentHead = cloneSignedTreeHead(next)
	return nextReceipt, nil
}

func (a *MemoryTransparencyTreeAnchor) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), a.anchorPublicKey...)
}

func (a *MemoryTransparencyTreeAnchor) KeyID() string { return a.anchorKeyID }

// SetFailure toggles deterministic failures for tests only.
func (a *MemoryTransparencyTreeAnchor) SetFailure(ready, advance bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ready {
		a.readyErr = ErrTreeAnchorUnavailable
	} else {
		a.readyErr = nil
	}
	if advance {
		a.advanceErr = ErrTreeAnchorUnavailable
	} else {
		a.advanceErr = nil
	}
}

// DeriveTransparencyAnchorKeyID returns a stable 128-bit fingerprint label.
// It is an identifier, not a replacement for pinning the corresponding key.
func cloneSignedTreeHead(head witnessmerkle.SignedTreeHead) witnessmerkle.SignedTreeHead {
	head.Signature = append([]byte(nil), head.Signature...)
	return head
}

func equalTreeAnchorReceipt(left, right AnchoredTreeHead) bool {
	return left.LogID == right.LogID && left.KeyID == right.KeyID && left.AnchorKeyID == right.AnchorKeyID &&
		left.TreeSize == right.TreeSize && left.RootHash == right.RootHash && left.Timestamp.Equal(right.Timestamp) &&
		left.TreeHeadDigest == right.TreeHeadDigest && left.Sequence == right.Sequence && left.AnchoredAt.Equal(right.AnchoredAt) &&
		bytes.Equal(left.ClientNonce, right.ClientNonce) && left.Signature == right.Signature
}

func DeriveTransparencyAnchorKeyID(publicKey ed25519.PublicKey) string {
	if len(publicKey) != ed25519.PublicKeySize {
		return ""
	}
	digest := sha256.Sum256(append([]byte("KEEL-TRANSPARENCY-ANCHOR-KEY-V1\x00"), publicKey...))
	return "akey_" + fmt.Sprintf("%x", digest[:16])
}

func signTreeAnchorReceipt(signer crypto.Signer, anchorKeyID string, head witnessmerkle.SignedTreeHead, sequence uint64, anchoredAt time.Time, clientNonce []byte) (AnchoredTreeHead, error) {
	if signer == nil || !validOpaque(anchorKeyID) || !validOpaque(head.LogID) || !validOpaque(head.KeyID) || anchoredAt.IsZero() || (len(clientNonce) != 0 && len(clientNonce) != 32) {
		return AnchoredTreeHead{}, ErrInvalid
	}
	publicKey, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return AnchoredTreeHead{}, ErrInvalid
	}
	digest, err := witnessmerkle.DigestTreeHead(head)
	if err != nil {
		return AnchoredTreeHead{}, err
	}
	if (head.TreeSize == 0 && (sequence != 0 || head.Timestamp.IsZero() == false || len(head.Signature) != 0 || head.RootHash != witnessmerkle.EmptyRoot())) ||
		(head.TreeSize > 0 && (sequence == 0 || head.Timestamp.IsZero() || len(head.Signature) != ed25519.SignatureSize)) {
		return AnchoredTreeHead{}, ErrInvalid
	}
	receipt := AnchoredTreeHead{
		LogID: head.LogID, KeyID: head.KeyID, AnchorKeyID: anchorKeyID,
		TreeSize: head.TreeSize, RootHash: head.RootHash, Timestamp: head.Timestamp.UTC(),
		TreeHeadDigest: digest, Sequence: sequence,
		AnchoredAt:  anchoredAt.UTC().Truncate(time.Microsecond),
		ClientNonce: append([]byte(nil), clientNonce...),
	}
	payload, err := treeAnchorReceiptPayload(receipt)
	if err != nil {
		return AnchoredTreeHead{}, err
	}
	signature, err := signer.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, payload, signature) {
		if err == nil {
			err = errors.New("anchor signer returned invalid Ed25519 signature")
		}
		return AnchoredTreeHead{}, err
	}
	copy(receipt.Signature[:], signature)
	return receipt, nil
}

func treeAnchorReceiptPayload(receipt AnchoredTreeHead) ([]byte, error) {
	if !validOpaque(receipt.LogID) || !validOpaque(receipt.KeyID) || !validOpaque(receipt.AnchorKeyID) || receipt.AnchoredAt.IsZero() || (len(receipt.ClientNonce) != 0 && len(receipt.ClientNonce) != 32) ||
		(receipt.TreeSize == 0 && (receipt.RootHash != witnessmerkle.EmptyRoot() || !receipt.Timestamp.IsZero() || receipt.Sequence != 0)) ||
		(receipt.TreeSize > 0 && (receipt.Timestamp.IsZero() || receipt.Sequence == 0)) {
		return nil, ErrInvalid
	}
	payload := make([]byte, len(treeAnchorReceiptDomain)+2+len(receipt.LogID)+2+len(receipt.KeyID)+2+len(receipt.AnchorKeyID)+8+8+1+len(receipt.ClientNonce)+8+8+witnessmerkle.HashSize+witnessmerkle.HashSize)
	offset := copy(payload, treeAnchorReceiptDomain)
	for _, value := range []string{receipt.LogID, receipt.KeyID, receipt.AnchorKeyID} {
		binary.BigEndian.PutUint16(payload[offset:offset+2], uint16(len(value)))
		offset += 2
		offset += copy(payload[offset:], value)
	}
	binary.BigEndian.PutUint64(payload[offset:offset+8], receipt.TreeSize)
	offset += 8
	binary.BigEndian.PutUint64(payload[offset:offset+8], receipt.Sequence)
	offset += 8
	payload[offset] = byte(len(receipt.ClientNonce))
	offset++
	offset += copy(payload[offset:], receipt.ClientNonce)
	var witnessTimestamp int64
	if !receipt.Timestamp.IsZero() {
		witnessTimestamp = receipt.Timestamp.UTC().UnixNano()
	}
	binary.BigEndian.PutUint64(payload[offset:offset+8], uint64(witnessTimestamp))
	offset += 8
	binary.BigEndian.PutUint64(payload[offset:offset+8], uint64(receipt.AnchoredAt.UTC().Truncate(time.Microsecond).UnixNano()))
	offset += 8
	copy(payload[offset:offset+witnessmerkle.HashSize], receipt.RootHash[:])
	offset += witnessmerkle.HashSize
	copy(payload[offset:offset+witnessmerkle.HashSize], receipt.TreeHeadDigest[:])
	return payload, nil
}

// VerifyTreeAnchorReceipt verifies the independent anchor's signature and
// receipt metadata. Call VerifyTreeAnchorReceiptMatchesHead as well when the
// corresponding Witness-signed tree head is available.
func VerifyTreeAnchorReceipt(receipt AnchoredTreeHead, anchorPublicKey ed25519.PublicKey, expectedAnchorKeyID string, now time.Time) error {
	if len(anchorPublicKey) != ed25519.PublicKeySize || !validOpaque(expectedAnchorKeyID) ||
		expectedAnchorKeyID != DeriveTransparencyAnchorKeyID(anchorPublicKey) || receipt.AnchorKeyID != expectedAnchorKeyID ||
		(receipt.TreeSize == 0 && receipt.Sequence != 0) || (receipt.TreeSize > 0 && receipt.Sequence == 0) ||
		receipt.TreeHeadDigest == (witnessmerkle.Hash{}) {
		return ErrTreeAnchorMismatch
	}
	if receipt.AnchoredAt.IsZero() || receipt.AnchoredAt.After(now.UTC().Add(30*time.Second)) ||
		!receipt.AnchoredAt.Equal(receipt.AnchoredAt.UTC().Truncate(time.Microsecond)) {
		return ErrTreeAnchorMismatch
	}
	payload, err := treeAnchorReceiptPayload(receipt)
	if err != nil || !ed25519.Verify(anchorPublicKey, payload, receipt.Signature[:]) {
		return ErrTreeAnchorMismatch
	}
	return nil
}

// VerifyTreeAnchorReceiptForNonce verifies the anchor signature and requires
// the exact fresh challenge supplied by the client. A receipt without the
// expected 32-byte nonce is never accepted for a client-facing read.
func VerifyTreeAnchorReceiptForNonce(receipt AnchoredTreeHead, anchorPublicKey ed25519.PublicKey, expectedAnchorKeyID string, expectedNonce []byte, now time.Time) error {
	if len(expectedNonce) != 32 || subtle.ConstantTimeCompare(receipt.ClientNonce, expectedNonce) != 1 {
		return ErrTreeAnchorMismatch
	}
	return VerifyTreeAnchorReceipt(receipt, anchorPublicKey, expectedAnchorKeyID, now)
}

// VerifyTreeAnchorReceiptMatchesHead binds the receipt to the exact complete
// Witness-signed tree head supplied to a client. Both signing keys must be
// independently pinned by the client.
func VerifyTreeAnchorReceiptMatchesHead(
	receipt AnchoredTreeHead,
	head witnessmerkle.SignedTreeHead,
	anchorPublicKey ed25519.PublicKey,
	expectedAnchorKeyID string,
	witnessPublicKey ed25519.PublicKey,
	now time.Time,
) error {
	if err := VerifyTreeAnchorReceipt(receipt, anchorPublicKey, expectedAnchorKeyID, now); err != nil {
		return err
	}
	if receipt.LogID != head.LogID || receipt.KeyID != head.KeyID || receipt.TreeSize != head.TreeSize ||
		receipt.RootHash != head.RootHash || !receipt.Timestamp.Equal(head.Timestamp) {
		return ErrTreeAnchorMismatch
	}
	if head.TreeSize == 0 {
		if !head.Timestamp.IsZero() || len(head.Signature) != 0 || head.RootHash != witnessmerkle.EmptyRoot() {
			return ErrTreeAnchorMismatch
		}
	} else if err := witnessmerkle.VerifyTreeHead(head, witnessPublicKey, head.LogID, head.KeyID, now.UTC(), 0); err != nil {
		return ErrTreeAnchorMismatch
	}
	digest, err := witnessmerkle.DigestTreeHead(head)
	if err != nil || subtle.ConstantTimeCompare(digest[:], receipt.TreeHeadDigest[:]) != 1 {
		return ErrTreeAnchorMismatch
	}
	return nil
}

// VerifyTreeAnchorReceiptMatchesHeadForNonce verifies both signatures, exact
// head binding and the client-generated challenge.
func VerifyTreeAnchorReceiptMatchesHeadForNonce(
	receipt AnchoredTreeHead,
	head witnessmerkle.SignedTreeHead,
	anchorPublicKey ed25519.PublicKey,
	expectedAnchorKeyID string,
	witnessPublicKey ed25519.PublicKey,
	expectedNonce []byte,
	now time.Time,
) error {
	if err := VerifyTreeAnchorReceiptForNonce(receipt, anchorPublicKey, expectedAnchorKeyID, expectedNonce, now); err != nil {
		return err
	}
	return VerifyTreeAnchorReceiptMatchesHead(receipt, head, anchorPublicKey, expectedAnchorKeyID, witnessPublicKey, now)
}

// VerifyTreeAnchorReceiptTransition verifies a client's previously persisted
// anchor receipt to a new receipt and requires a consistency proof between the
// corresponding Witness tree heads. A client must persist the new receipt only
// after this method succeeds.
func VerifyTreeAnchorReceiptTransition(
	previousReceipt, nextReceipt AnchoredTreeHead,
	previousHead, nextHead witnessmerkle.SignedTreeHead,
	consistencyProof []witnessmerkle.Hash,
	anchorPublicKey ed25519.PublicKey,
	expectedAnchorKeyID string,
	witnessPublicKey ed25519.PublicKey,
	now time.Time,
) error {
	if err := VerifyTreeAnchorReceiptMatchesHead(previousReceipt, previousHead, anchorPublicKey, expectedAnchorKeyID, witnessPublicKey, now); err != nil {
		return err
	}
	if err := VerifyTreeAnchorReceiptMatchesHead(nextReceipt, nextHead, anchorPublicKey, expectedAnchorKeyID, witnessPublicKey, now); err != nil {
		return err
	}
	if nextReceipt.TreeSize < previousReceipt.TreeSize || nextReceipt.AnchoredAt.Before(previousReceipt.AnchoredAt) {
		return ErrTreeAnchorMismatch
	}
	if nextReceipt.TreeSize == previousReceipt.TreeSize {
		if nextReceipt.Sequence != previousReceipt.Sequence || nextReceipt.TreeHeadDigest != previousReceipt.TreeHeadDigest ||
			nextReceipt.RootHash != previousReceipt.RootHash || nextReceipt.AnchoredAt.Before(previousReceipt.AnchoredAt) {
			return ErrTreeAnchorMismatch
		}
		return nil
	}
	if previousReceipt.Sequence == ^uint64(0) || nextReceipt.Sequence <= previousReceipt.Sequence ||
		!witnessmerkle.VerifyConsistency(previousReceipt.TreeSize, nextReceipt.TreeSize, previousReceipt.RootHash, nextReceipt.RootHash, consistencyProof) {
		return ErrTreeAnchorMismatch
	}
	return nil
}

// SignTransparencyTreeAnchorReceipt creates an independently signed receipt
// for a Witness-signed tree head. It is exported so a separately deployed
// anchor service can issue receipts without sharing the Witness process.
// The anchor private key must remain inside that service's trust boundary.
func SignTransparencyTreeAnchorReceipt(
	signer crypto.Signer,
	head witnessmerkle.SignedTreeHead,
	sequence uint64,
	anchoredAt time.Time,
	clientNonce []byte,
) (AnchoredTreeHead, error) {
	if signer == nil {
		return AnchoredTreeHead{}, ErrInvalid
	}
	publicKey, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return AnchoredTreeHead{}, ErrInvalid
	}
	return signTreeAnchorReceipt(signer, DeriveTransparencyAnchorKeyID(publicKey), head, sequence, anchoredAt, clientNonce)
}
