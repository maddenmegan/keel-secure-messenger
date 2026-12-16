package recoverywitness

import (
	"context"
	"crypto/ed25519"
	"errors"
)

var (
	ErrAnchorUnavailable = errors.New("independent monotonic anchor unavailable")
	ErrAnchorMismatch    = errors.New("independent monotonic anchor does not match witness state")
)

// MonotonicAnchor is a separately operated anti-rollback authority. It must
// persist its own state in a different administration, storage and backup
// failure domain. A local database or a second process sharing credentials is
// not an independent anchor.
//
// RegisterRoot is immutable and idempotent for the exact same binding.
// AdvanceHead must be atomic and idempotent for the exact same version/digest;
// it accepts only the first envelope version or the immediate successor.
// VerifyHead must fail closed when the supplied state is older, newer or
// different from the anchor's accepted state. Version zero with a zero digest
// means that the root is registered but no Recovery Envelope has been added.
type MonotonicAnchor interface {
	Ready(context.Context) error
	RegisterRoot(context.Context, string, ed25519.PublicKey, string, [32]byte) error
	AdvanceHead(context.Context, string, ed25519.PublicKey, string, [32]byte, uint64, [32]byte) error
	VerifyHead(context.Context, string, ed25519.PublicKey, string, [32]byte, uint64, [32]byte) error
}
