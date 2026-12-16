package recoverywitness

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"
)

const witnessMerkleEventDomain = "KEEL-WITNESS-EVENT-LEAF-V1\x00"

// These deterministic encodings are public transparency leaves. They include
// only opaque account identifiers, event metadata and public-key/envelope
// digests; they never include ciphertext, recovery secrets or private keys.
func encodeRootRegistrationMerkleLeaf(sequence int64, accountID, bootstrapEventID string, attestationDigest [32]byte, occurredAt time.Time) ([]byte, error) {
	if sequence <= 0 || !validOpaque(accountID) || !validOpaque(bootstrapEventID) || attestationDigest == ([32]byte{}) || occurredAt.IsZero() {
		return nil, ErrInvalid
	}
	return encodeMerkleEvent(sequence, "account_root_registered", accountID, bootstrapEventID, attestationDigest[:], 0, nil, occurredAt)
}

func encodeEnvelopeMerkleLeaf(sequence int64, accountID string, version uint64, payloadDigest [32]byte, occurredAt time.Time) ([]byte, error) {
	if sequence <= 0 || !validOpaque(accountID) || version == 0 || payloadDigest == ([32]byte{}) || occurredAt.IsZero() {
		return nil, ErrInvalid
	}
	return encodeMerkleEvent(sequence, "envelope_appended", accountID, "", nil, version, payloadDigest[:], occurredAt)
}

func encodeMerkleEvent(sequence int64, eventType, accountID, bootstrapEventID string, attestationDigest []byte, envelopeVersion uint64, payloadDigest []byte, occurredAt time.Time) ([]byte, error) {
	var out bytes.Buffer
	out.WriteString(witnessMerkleEventDomain)
	if err := binary.Write(&out, binary.BigEndian, uint64(sequence)); err != nil {
		return nil, err
	}
	if err := binary.Write(&out, binary.BigEndian, uint64(occurredAt.UTC().UnixNano())); err != nil {
		return nil, err
	}
	for _, value := range []string{eventType, accountID, bootstrapEventID} {
		if len(value) > 255 {
			return nil, errors.New("Witness event field exceeds canonical limit")
		}
		out.WriteByte(byte(len(value)))
		out.WriteString(value)
	}
	if len(attestationDigest) > 255 || len(payloadDigest) > 255 {
		return nil, errors.New("Witness event digest exceeds canonical limit")
	}
	out.WriteByte(byte(len(attestationDigest)))
	out.Write(attestationDigest)
	if err := binary.Write(&out, binary.BigEndian, envelopeVersion); err != nil {
		return nil, err
	}
	out.WriteByte(byte(len(payloadDigest)))
	out.Write(payloadDigest)
	return out.Bytes(), nil
}

// encodeStoredMerkleEvent is used only when upgrading a Witness database that
// already has events but no Merkle leaves. It rejects malformed historical
// rows rather than silently omitting them from the transparency log.
func encodeStoredMerkleEvent(sequence int64, eventType, accountID string, bootstrapEventID *string, attestationDigest []byte, envelopeVersion *int64, payloadDigest []byte, occurredAt time.Time) ([]byte, error) {
	switch eventType {
	case "account_root_registered":
		if bootstrapEventID == nil || len(attestationDigest) != 32 || envelopeVersion != nil || len(payloadDigest) != 0 {
			return nil, ErrInvalid
		}
		var digest [32]byte
		copy(digest[:], attestationDigest)
		return encodeRootRegistrationMerkleLeaf(sequence, accountID, *bootstrapEventID, digest, occurredAt)
	case "envelope_appended":
		if bootstrapEventID != nil || len(attestationDigest) != 0 || envelopeVersion == nil || *envelopeVersion <= 0 || len(payloadDigest) != 32 {
			return nil, ErrInvalid
		}
		var digest [32]byte
		copy(digest[:], payloadDigest)
		return encodeEnvelopeMerkleLeaf(sequence, accountID, uint64(*envelopeVersion), digest, occurredAt)
	default:
		return nil, ErrInvalid
	}
}
