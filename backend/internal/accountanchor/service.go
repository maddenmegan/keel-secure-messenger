// Package accountanchor implements the independent per-account anti-rollback
// authority required by SQLWitness. Its database, credentials, backups and
// administrators must be separate from both KEEL and the Witness deployment.
package accountanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"

	"example.org/keel/backend/internal/recoverywitness"
)

var (
	ErrUnavailable = errors.New("account monotonic anchor unavailable")
	ErrMismatch    = errors.New("account monotonic anchor state mismatch")
)

var opaqueID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)

type RootBinding struct {
	AccountID         string
	RootPublicKey     ed25519.PublicKey
	BootstrapEventID  string
	AttestationDigest [32]byte
}

type Snapshot struct {
	Binding         RootBinding
	EnvelopeVersion uint64
	PayloadDigest   [32]byte
}

// Store implementations must make root registration immutable and envelope
// advancement atomic with append-only history. Advance is idempotent only for
// an exact version/digest retry and must reject all stale or skipped versions.
type Store interface {
	Ready(context.Context) error
	RegisterRoot(context.Context, RootBinding) error
	AdvanceHead(context.Context, RootBinding, uint64, [32]byte) error
	VerifyHead(context.Context, RootBinding, uint64, [32]byte) error
}

type Service struct{ store Store }

func NewService(ctx context.Context, store Store) (*Service, error) {
	if store == nil {
		return nil, errors.New("account anchor store is required")
	}
	s := &Service{store: store}
	if err := s.Ready(ctx); err != nil {
		return nil, fmt.Errorf("account anchor startup readiness: %w", err)
	}
	return s, nil
}

func (s *Service) Ready(ctx context.Context) error {
	if s == nil || s.store == nil {
		return ErrUnavailable
	}
	if err := s.store.Ready(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) RegisterRoot(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	binding := RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: attestationDigest}
	if !validBinding(binding) {
		return recoverywitness.ErrAnchorMismatch
	}
	if err := s.store.RegisterRoot(ctx, binding); err != nil {
		return mapStoreError(err)
	}
	return nil
}

func (s *Service) AdvanceHead(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte, version uint64, digest [32]byte) error {
	binding := RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: attestationDigest}
	if !validBinding(binding) || version == 0 {
		return recoverywitness.ErrAnchorMismatch
	}
	if err := s.store.AdvanceHead(ctx, binding, version, digest); err != nil {
		return mapStoreError(err)
	}
	return nil
}

func (s *Service) VerifyHead(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte, version uint64, digest [32]byte) error {
	binding := RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: attestationDigest}
	if !validBinding(binding) {
		return recoverywitness.ErrAnchorMismatch
	}
	if err := s.store.VerifyHead(ctx, binding, version, digest); err != nil {
		return mapStoreError(err)
	}
	return nil
}

func validBinding(binding RootBinding) bool {
	return opaqueID.MatchString(binding.AccountID) && opaqueID.MatchString(binding.BootstrapEventID) && len(binding.RootPublicKey) == ed25519.PublicKeySize
}

func sameBinding(left, right RootBinding) bool {
	return left.AccountID == right.AccountID && left.BootstrapEventID == right.BootstrapEventID &&
		left.AttestationDigest == right.AttestationDigest && len(left.RootPublicKey) == len(right.RootPublicKey) &&
		subtle.ConstantTimeCompare(left.RootPublicKey, right.RootPublicKey) == 1
}

func cloneBinding(binding RootBinding) RootBinding {
	binding.RootPublicKey = append(ed25519.PublicKey(nil), binding.RootPublicKey...)
	return binding
}

func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrMismatch) || errors.Is(err, recoverywitness.ErrAnchorMismatch) {
		return recoverywitness.ErrAnchorMismatch
	}
	return recoverywitness.ErrAnchorUnavailable
}

// Ensure Service satisfies the existing Witness contract. This compile-time
// assertion prevents a future refactor from silently changing its semantics.
var _ recoverywitness.MonotonicAnchor = (*Service)(nil)
