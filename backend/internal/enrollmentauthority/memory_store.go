package enrollmentauthority

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync"
)

// MemoryStore is a test-only reference store. It is intentionally volatile and
// must never back a deployed Enrollment Authority.
type MemoryStore struct {
	mu          sync.Mutex
	byKey       map[string]Reservation
	byUsername  map[string]string
	byAccountID map[string]string
	byEventID   map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		byKey: make(map[string]Reservation), byUsername: make(map[string]string),
		byAccountID: make(map[string]string), byEventID: make(map[string]string),
	}
}

func (s *MemoryStore) Reserve(ctx context.Context, proposed Reservation) (Reservation, error) {
	if err := ctx.Err(); err != nil {
		return Reservation{}, err
	}
	if s == nil || !validIdempotencyKey(proposed.IdempotencyKey) || !validIdentifier(proposed.Username) ||
		!validIdentifier(proposed.AccountID) || !validIdentifier(proposed.BootstrapEventID) || proposed.RequestDigest == ([32]byte{}) {
		return Reservation{}, errors.New("invalid Enrollment Authority reservation")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, exists := s.byKey[proposed.IdempotencyKey]; exists {
		if subtle.ConstantTimeCompare(current.RequestDigest[:], proposed.RequestDigest[:]) != 1 || current.Username != proposed.Username {
			return Reservation{}, ErrIdempotencyConflict
		}
		return cloneReservation(current), nil
	}
	if _, exists := s.byUsername[proposed.Username]; exists {
		return Reservation{}, ErrUsernameUnavailable
	}
	if _, exists := s.byAccountID[proposed.AccountID]; exists {
		return Reservation{}, errors.New("generated account identifier collision")
	}
	if _, exists := s.byEventID[proposed.BootstrapEventID]; exists {
		return Reservation{}, errors.New("generated bootstrap event identifier collision")
	}
	stored := cloneReservation(proposed)
	s.byKey[proposed.IdempotencyKey] = stored
	s.byUsername[proposed.Username] = proposed.IdempotencyKey
	s.byAccountID[proposed.AccountID] = proposed.IdempotencyKey
	s.byEventID[proposed.BootstrapEventID] = proposed.IdempotencyKey
	return cloneReservation(stored), nil
}

func (s *MemoryStore) Complete(ctx context.Context, idempotencyKey string, requestDigest [32]byte, attestationJSON []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || !validIdempotencyKey(idempotencyKey) || requestDigest == ([32]byte{}) || len(attestationJSON) == 0 || len(attestationJSON) > 16<<10 {
		return nil, errors.New("invalid Enrollment Authority attestation completion")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reservation, exists := s.byKey[idempotencyKey]
	if !exists {
		return nil, ErrReservationMissing
	}
	if subtle.ConstantTimeCompare(reservation.RequestDigest[:], requestDigest[:]) != 1 {
		return nil, ErrIdempotencyConflict
	}
	if len(reservation.AttestationJSON) == 0 {
		reservation.AttestationJSON = append([]byte(nil), attestationJSON...)
		s.byKey[idempotencyKey] = reservation
	}
	return append([]byte(nil), reservation.AttestationJSON...), nil
}

func cloneReservation(value Reservation) Reservation {
	value.AttestationJSON = append([]byte(nil), value.AttestationJSON...)
	return value
}
