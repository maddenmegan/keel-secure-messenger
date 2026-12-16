// Package treeanchor implements the independently operated global transparency
// anchor used by the Recovery Witness. Its database, signing key, credentials,
// backups and runtime must be administered separately from the Witness.
package treeanchor

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

var (
	ErrUnavailable = errors.New("global transparency anchor unavailable")
	ErrMismatch    = errors.New("global transparency anchor state mismatch")
)

type Binding struct {
	LogID            string
	WitnessKeyID     string
	WitnessPublicKey ed25519.PublicKey
	AnchorKeyID      string
	AnchorPublicKey  ed25519.PublicKey
}

type Snapshot struct {
	Head    witnessmerkle.SignedTreeHead
	Receipt recoverywitness.AnchoredTreeHead
}

// Store must be backed by storage independent from the Witness. Advance must
// atomically compare the stored receipt, append the immutable audit record and
// replace the current head. Implementations must never accept a stale CAS.
type Store interface {
	Initialize(context.Context, Binding, Snapshot) error
	Ready(context.Context, Binding) error
	Current(context.Context, Binding) (Snapshot, error)
	Advance(context.Context, Binding, recoverywitness.AnchoredTreeHead, witnessmerkle.SignedTreeHead, []witnessmerkle.Hash, recoverywitness.AnchoredTreeHead) (recoverywitness.AnchoredTreeHead, error)
}

type Service struct {
	binding Binding
	signer  crypto.Signer
	signMu  sync.Mutex
	now     func() time.Time
	store   Store
}

type Config struct {
	LogID            string
	WitnessPublicKey ed25519.PublicKey
	AnchorSigner     crypto.Signer
	Now              func() time.Time
}

func NewService(ctx context.Context, config Config, store Store) (*Service, error) {
	if store == nil || config.AnchorSigner == nil || len(config.WitnessPublicKey) != ed25519.PublicKeySize || !validID(config.LogID) {
		return nil, errors.New("invalid global transparency anchor configuration")
	}
	witnessKeyID := recoverywitness.DeriveWitnessKeyID(config.WitnessPublicKey)
	anchorPublicKey, ok := config.AnchorSigner.Public().(ed25519.PublicKey)
	if !ok || len(anchorPublicKey) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(anchorPublicKey, config.WitnessPublicKey) == 1 {
		return nil, errors.New("anchor signing key must be a distinct Ed25519 key")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	binding := Binding{
		LogID: config.LogID, WitnessKeyID: witnessKeyID,
		WitnessPublicKey: append(ed25519.PublicKey(nil), config.WitnessPublicKey...),
		AnchorKeyID:      recoverywitness.DeriveTransparencyAnchorKeyID(anchorPublicKey),
		AnchorPublicKey:  append(ed25519.PublicKey(nil), anchorPublicKey...),
	}
	emptyHead := witnessmerkle.SignedTreeHead{LogID: binding.LogID, KeyID: binding.WitnessKeyID, RootHash: witnessmerkle.EmptyRoot()}
	initialReceipt, err := recoverywitness.SignTransparencyTreeAnchorReceipt(config.AnchorSigner, emptyHead, 0, config.Now().UTC(), nil)
	if err != nil {
		return nil, fmt.Errorf("sign initial global anchor receipt: %w", err)
	}
	service := &Service{binding: binding, signer: config.AnchorSigner, now: config.Now, store: store}
	if err := store.Initialize(ctx, binding, Snapshot{Head: emptyHead, Receipt: initialReceipt}); err != nil {
		return nil, fmt.Errorf("initialize global anchor store: %w", err)
	}
	return service, nil
}

func (s *Service) Ready(ctx context.Context) error {
	if err := s.store.Ready(ctx, s.binding); err != nil {
		return fmt.Errorf("global anchor store readiness: %w", mapStoreError(err))
	}
	snapshot, err := s.store.Current(ctx, s.binding)
	if err != nil {
		return fmt.Errorf("read global anchor state: %w", mapStoreError(err))
	}
	now := s.now().UTC()
	if now.Before(snapshot.Receipt.AnchoredAt) || recoverywitness.VerifyTreeAnchorReceiptMatchesHead(
		snapshot.Receipt, snapshot.Head, s.binding.AnchorPublicKey, s.binding.AnchorKeyID,
		s.binding.WitnessPublicKey, now,
	) != nil {
		return ErrMismatch
	}
	return nil
}

func (s *Service) CurrentTreeHead(ctx context.Context, logID, keyID string) (recoverywitness.AnchoredTreeHead, error) {
	if !s.matches(logID, keyID) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	snapshot, err := s.store.Current(ctx, s.binding)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, mapStoreError(err)
	}
	now := s.now().UTC()
	if now.Before(snapshot.Receipt.AnchoredAt) || recoverywitness.VerifyTreeAnchorReceiptMatchesHead(snapshot.Receipt, snapshot.Head,
		s.binding.AnchorPublicKey, s.binding.AnchorKeyID, s.binding.WitnessPublicKey, now) != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	return cloneReceipt(snapshot.Receipt), nil
}

func (s *Service) CurrentTreeHeadForNonce(ctx context.Context, logID, keyID string, nonce []byte) (recoverywitness.AnchoredTreeHead, error) {
	if !s.matches(logID, keyID) || len(nonce) != 32 {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	snapshot, err := s.store.Current(ctx, s.binding)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, mapStoreError(err)
	}
	now := s.now().UTC()
	if now.Before(snapshot.Receipt.AnchoredAt) || recoverywitness.VerifyTreeAnchorReceiptMatchesHead(snapshot.Receipt, snapshot.Head,
		s.binding.AnchorPublicKey, s.binding.AnchorKeyID, s.binding.WitnessPublicKey, now) != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	receipt, err := s.signReceipt(snapshot.Head, snapshot.Receipt.Sequence, now, nonce)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrUnavailable
	}
	return receipt, nil
}

func (s *Service) AdvanceTreeHead(ctx context.Context, expected recoverywitness.AnchoredTreeHead, next witnessmerkle.SignedTreeHead, proof []witnessmerkle.Hash) (recoverywitness.AnchoredTreeHead, error) {
	if expected.LogID != s.binding.LogID || expected.KeyID != s.binding.WitnessKeyID || expected.AnchorKeyID != s.binding.AnchorKeyID || len(expected.ClientNonce) != 0 {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	snapshot, err := s.store.Current(ctx, s.binding)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, mapStoreError(err)
	}
	now := s.now().UTC()
	if now.Before(snapshot.Receipt.AnchoredAt) || recoverywitness.VerifyTreeAnchorReceiptMatchesHead(
		snapshot.Receipt, snapshot.Head, s.binding.AnchorPublicKey, s.binding.AnchorKeyID,
		s.binding.WitnessPublicKey, now,
	) != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if sameHead(snapshot.Head, next) {
		// The response to a previous CAS may have been lost. Returning the
		// durable receipt for exactly this head makes retries safe.
		return cloneReceipt(snapshot.Receipt), nil
	}
	if !equalReceipt(snapshot.Receipt, expected) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if next.LogID != s.binding.LogID || next.KeyID != s.binding.WitnessKeyID ||
		next.TreeSize <= snapshot.Head.TreeSize || next.Timestamp.Before(snapshot.Head.Timestamp) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if err := witnessmerkle.VerifyTreeHead(next, s.binding.WitnessPublicKey, s.binding.LogID, s.binding.WitnessKeyID, now, 0); err != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if !witnessmerkle.VerifyConsistency(snapshot.Head.TreeSize, next.TreeSize, snapshot.Head.RootHash, next.RootHash, proof) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	if snapshot.Receipt.Sequence == ^uint64(0) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	nextReceipt, err := s.signReceipt(next, snapshot.Receipt.Sequence+1, now, nil)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrUnavailable
	}
	result, err := s.store.Advance(ctx, s.binding, expected, next, proof, nextReceipt)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, mapStoreError(err)
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHead(result, next,
		s.binding.AnchorPublicKey, s.binding.AnchorKeyID, s.binding.WitnessPublicKey, s.now().UTC()); err != nil {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	return cloneReceipt(result), nil
}

func (s *Service) signReceipt(head witnessmerkle.SignedTreeHead, sequence uint64, anchoredAt time.Time, nonce []byte) (recoverywitness.AnchoredTreeHead, error) {
	s.signMu.Lock()
	defer s.signMu.Unlock()
	return recoverywitness.SignTransparencyTreeAnchorReceipt(s.signer, head, sequence, anchoredAt, nonce)
}

func (s *Service) matches(logID, keyID string) bool {
	return logID == s.binding.LogID && keyID == s.binding.WitnessKeyID
}

func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrMismatch) || errors.Is(err, recoverywitness.ErrTreeAnchorMismatch) {
		return ErrMismatch
	}
	return ErrUnavailable
}

func validID(value string) bool {
	return len(value) > 0 && len(value) <= 128 && bytes.IndexByte([]byte(value), 0) < 0
}

func sameHead(left, right witnessmerkle.SignedTreeHead) bool {
	leftDigest, leftErr := witnessmerkle.DigestTreeHead(left)
	rightDigest, rightErr := witnessmerkle.DigestTreeHead(right)
	return leftErr == nil && rightErr == nil && leftDigest == rightDigest && bytes.Equal(left.Signature, right.Signature)
}

func equalReceipt(left, right recoverywitness.AnchoredTreeHead) bool {
	return left.LogID == right.LogID && left.KeyID == right.KeyID && left.AnchorKeyID == right.AnchorKeyID &&
		left.TreeSize == right.TreeSize && left.RootHash == right.RootHash && left.Timestamp.Equal(right.Timestamp) &&
		left.TreeHeadDigest == right.TreeHeadDigest && left.Sequence == right.Sequence && left.AnchoredAt.Equal(right.AnchoredAt) &&
		bytes.Equal(left.ClientNonce, right.ClientNonce) && subtle.ConstantTimeCompare(left.Signature[:], right.Signature[:]) == 1
}

func cloneReceipt(receipt recoverywitness.AnchoredTreeHead) recoverywitness.AnchoredTreeHead {
	receipt.ClientNonce = append([]byte(nil), receipt.ClientNonce...)
	return receipt
}
