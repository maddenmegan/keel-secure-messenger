package witnessmerkle

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"time"
)

const treeHeadDomain = "KEEL-WITNESS-SIGNED-TREE-HEAD-V1\x00"

var (
	ErrInvalidTreeHead  = errors.New("invalid signed tree head")
	ErrTreeHeadRollback = errors.New("signed tree head rollback or inconsistency")
)

// SignedTreeHead is an authenticated commitment to one exact prefix of a
// Witness transparency log. The public key must be authenticated independently
// (for example, by an app-pinned versioned trust set).
type SignedTreeHead struct {
	LogID     string
	KeyID     string
	TreeSize  uint64
	Timestamp time.Time
	RootHash  Hash
	Signature []byte
}

// SignTreeHead signs a canonical, binary-encoded tree head using an Ed25519
// crypto.Signer. A KMS/HSM adapter can implement crypto.Signer without
// exporting its private key. Tree size zero is permitted only for EmptyRoot.
func SignTreeHead(signer crypto.Signer, logID, keyID string, treeSize uint64, timestamp time.Time, root Hash) (SignedTreeHead, error) {
	if signer == nil || !validID(logID) || !validID(keyID) || timestamp.IsZero() || (treeSize == 0 && root != EmptyRoot()) {
		return SignedTreeHead{}, ErrInvalidTreeHead
	}
	publicKey, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return SignedTreeHead{}, ErrInvalidTreeHead
	}
	// PostgreSQL TIMESTAMPTZ stores microsecond precision. Canonicalize before
	// signing so a persisted-and-reloaded timestamp produces identical bytes.
	canonicalTimestamp := timestamp.UTC().Truncate(time.Microsecond)
	head := SignedTreeHead{LogID: logID, KeyID: keyID, TreeSize: treeSize, Timestamp: canonicalTimestamp, RootHash: root}
	payload, err := treeHeadPayload(head)
	if err != nil {
		return SignedTreeHead{}, err
	}
	signature, err := signer.Sign(rand.Reader, payload, crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, payload, signature) {
		if err != nil {
			return SignedTreeHead{}, err
		}
		return SignedTreeHead{}, ErrInvalidTreeHead
	}
	head.Signature = append([]byte(nil), signature...)
	return head, nil
}

const emptyTreeHeadDigestDomain = "KEEL-WITNESS-EMPTY-TREE-HEAD-DIGEST-V1\x00"
const signedTreeHeadDigestDomain = "KEEL-WITNESS-TREE-HEAD-DIGEST-V1\x00"

// DigestTreeHead returns a stable digest of the complete signed tree-head
// statement. The external global anchor signs this digest in its receipt so a
// client can verify that the exact Witness-signed head was durably anchored.
// The synthetic empty head is allowed only as the initial size-zero anchor
// state and has no Witness signature or timestamp.
func DigestTreeHead(head SignedTreeHead) (Hash, error) {
	if !validID(head.LogID) || !validID(head.KeyID) {
		return Hash{}, ErrInvalidTreeHead
	}
	var payload []byte
	if head.TreeSize == 0 && head.RootHash == EmptyRoot() && head.Timestamp.IsZero() && len(head.Signature) == 0 {
		payload = make([]byte, len(emptyTreeHeadDigestDomain)+2+len(head.LogID)+2+len(head.KeyID)+8+HashSize)
		offset := copy(payload, emptyTreeHeadDigestDomain)
		binary.BigEndian.PutUint16(payload[offset:offset+2], uint16(len(head.LogID)))
		offset += 2
		offset += copy(payload[offset:], head.LogID)
		binary.BigEndian.PutUint16(payload[offset:offset+2], uint16(len(head.KeyID)))
		offset += 2
		offset += copy(payload[offset:], head.KeyID)
		binary.BigEndian.PutUint64(payload[offset:offset+8], 0)
		offset += 8
		copy(payload[offset:], head.RootHash[:])
	} else {
		if len(head.Signature) != ed25519.SignatureSize || head.TreeSize == 0 {
			return Hash{}, ErrInvalidTreeHead
		}
		statement, err := treeHeadPayload(head)
		if err != nil {
			return Hash{}, err
		}
		payload = make([]byte, len(signedTreeHeadDigestDomain)+len(statement)+len(head.Signature))
		offset := copy(payload, signedTreeHeadDigestDomain)
		offset += copy(payload[offset:], statement)
		copy(payload[offset:], head.Signature)
	}
	return sha256.Sum256(payload), nil
}

// VerifyTreeHead authenticates a signed tree head and checks its basic
// semantics. expectedKeyID and the public key must come from an authenticated
// client trust policy, not from the untrusted head itself.
func VerifyTreeHead(head SignedTreeHead, publicKey ed25519.PublicKey, expectedLogID, expectedKeyID string, now time.Time, maxAge time.Duration) error {
	if len(publicKey) != ed25519.PublicKeySize || len(head.Signature) != ed25519.SignatureSize ||
		!validID(expectedLogID) || !validID(expectedKeyID) || head.LogID != expectedLogID || head.KeyID != expectedKeyID ||
		head.Timestamp.IsZero() || head.Timestamp.After(now.UTC().Add(30*time.Second)) ||
		(head.TreeSize == 0 && head.RootHash != EmptyRoot()) {
		return ErrInvalidTreeHead
	}
	if maxAge > 0 && now.UTC().Sub(head.Timestamp.UTC()) > maxAge {
		return ErrInvalidTreeHead
	}
	payload, err := treeHeadPayload(head)
	if err != nil || !ed25519.Verify(publicKey, payload, head.Signature) {
		return ErrInvalidTreeHead
	}
	return nil
}

// VerifyTreeHeadTransition checks signatures and proves that next is an
// append-only extension of previous. Clients must persist previous securely;
// otherwise a server can replay an older but correctly signed tree head.
func VerifyTreeHeadTransition(previous, next SignedTreeHead, consistencyProof []Hash, publicKey ed25519.PublicKey, expectedLogID, expectedKeyID string, now time.Time, maxAge time.Duration) error {
	if err := VerifyTreeHead(previous, publicKey, expectedLogID, expectedKeyID, now, maxAge); err != nil {
		return err
	}
	if err := VerifyTreeHead(next, publicKey, expectedLogID, expectedKeyID, now, maxAge); err != nil {
		return err
	}
	if next.TreeSize < previous.TreeSize || next.Timestamp.Before(previous.Timestamp) {
		return ErrTreeHeadRollback
	}
	if !VerifyConsistency(previous.TreeSize, next.TreeSize, previous.RootHash, next.RootHash, consistencyProof) {
		return ErrTreeHeadRollback
	}
	return nil
}

func treeHeadPayload(head SignedTreeHead) ([]byte, error) {
	if !validID(head.LogID) || !validID(head.KeyID) || head.Timestamp.IsZero() || (head.TreeSize == 0 && head.RootHash != EmptyRoot()) {
		return nil, ErrInvalidTreeHead
	}
	// uint16 lengths are safe because validID caps identifiers at 80 bytes.
	payload := make([]byte, len(treeHeadDomain)+2+len(head.LogID)+2+len(head.KeyID)+8+8+HashSize)
	offset := copy(payload, treeHeadDomain)
	binary.BigEndian.PutUint16(payload[offset:offset+2], uint16(len(head.LogID)))
	offset += 2
	offset += copy(payload[offset:], head.LogID)
	binary.BigEndian.PutUint16(payload[offset:offset+2], uint16(len(head.KeyID)))
	offset += 2
	offset += copy(payload[offset:], head.KeyID)
	binary.BigEndian.PutUint64(payload[offset:offset+8], head.TreeSize)
	offset += 8
	binary.BigEndian.PutUint64(payload[offset:offset+8], uint64(head.Timestamp.UTC().UnixNano()))
	offset += 8
	copy(payload[offset:], head.RootHash[:])
	return payload, nil
}

func validID(value string) bool {
	if len(value) < 8 || len(value) > 80 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// EqualTreeHead compares the authenticated identity and contents of two heads
// without comparing signatures; deterministic Ed25519 signatures should still
// match for the exact same payload, but that is not required for equivalence.
func EqualTreeHead(left, right SignedTreeHead) bool {
	return left.LogID == right.LogID && left.KeyID == right.KeyID && left.TreeSize == right.TreeSize &&
		left.Timestamp.Equal(right.Timestamp) && subtle.ConstantTimeCompare(left.RootHash[:], right.RootHash[:]) == 1
}
