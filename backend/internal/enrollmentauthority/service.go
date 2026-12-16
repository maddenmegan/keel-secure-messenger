// Package enrollmentauthority implements the independent first-device
// enrollment authority. It validates the first device's proof of possession,
// allocates the account identity in its own store, and signs a short-lived
// bootstrap attestation for the configured Witness.
package enrollmentauthority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
)

const (
	attestationLifetime = 10 * time.Minute
	maxKeyDERBytes      = 512
	maxSignatureBytes   = 80
	enrollmentDomain    = "KEEL-ENROLLMENT-REQUEST-FINGERPRINT-V1"
)

var (
	ErrUsernameUnavailable = errors.New("username is already reserved")
	ErrIdempotencyConflict = errors.New("idempotency key was reused for a different enrollment request")
	ErrReservationMissing  = errors.New("enrollment reservation does not exist")
	ErrReservationExpired  = errors.New("stored bootstrap attestation has expired; the same enrollment cannot be silently reissued")
)

// BootstrapRequest contains the first device's public keys and proof. Private
// keys never leave the client. The idempotency key must be random and retained
// by the client until the registration outcome is known.
type BootstrapRequest struct {
	IdempotencyKey              string `json:"idempotency_key"`
	Username                    string `json:"username"`
	DeviceID                    string `json:"device_id"`
	DeviceIdentityPublicKey     string `json:"device_identity_public_key"`
	DeviceSigningPublicKey      string `json:"device_signing_public_key"`
	AccountRootSigningPublicKey string `json:"account_root_signing_public_key"`
	DeviceBindingSignature      string `json:"device_binding_signature"`
	BootstrapTranscriptSHA256   string `json:"bootstrap_transcript_sha256"`
}

// Reservation is immutable after it is allocated, except for setting the exact
// signed attestation JSON once. The store must enforce username and
// idempotency-key uniqueness in its own database.
type Reservation struct {
	IdempotencyKey   string
	RequestDigest    [32]byte
	Username         string
	AccountID        string
	BootstrapEventID string
	AttestationJSON  []byte
}

// Store is implemented by MemoryStore for tests and by SQLStore for the
// separately administered Enrollment Authority database.
type Store interface {
	Reserve(context.Context, Reservation) (Reservation, error)
	Complete(context.Context, string, [32]byte, []byte) ([]byte, error)
}

// Signer is the boundary to the Enrollment Authority's Ed25519 signing key.
// Production implementations should delegate to a KMS/HSM and must not export
// the private key to the API server or Witness process.
type Signer interface {
	PublicKey() ed25519.PublicKey
	Sign(context.Context, []byte) ([]byte, error)
}

// Ed25519Signer is a convenience adapter for tests and local development.
// Production should use a KMS/HSM-backed Signer implementation instead.
type Ed25519Signer struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
}

func NewEd25519Signer(privateKey ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Enrollment Authority Ed25519 private key")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return &Ed25519Signer{
		privateKey: append(ed25519.PrivateKey(nil), privateKey...),
		publicKey:  append(ed25519.PublicKey(nil), publicKey...),
	}, nil
}

func (s *Ed25519Signer) PublicKey() ed25519.PublicKey {
	if s == nil {
		return nil
	}
	return append(ed25519.PublicKey(nil), s.publicKey...)
}

func (s *Ed25519Signer) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || len(payload) == 0 {
		return nil, errors.New("Enrollment Authority signer is not available")
	}
	return ed25519.Sign(s.privateKey, payload), nil
}

type Config struct {
	IssuerID    string
	IssuerKeyID string
	WitnessID   string
	Signer      Signer
	Now         func() time.Time
	Random      io.Reader
}

type Service struct {
	issuerID     string
	issuerKeyID  string
	witnessID    string
	signer       Signer
	signerPublic ed25519.PublicKey
	store        Store
	now          func() time.Time
	random       io.Reader
}

func NewService(cfg Config, store Store) (*Service, error) {
	if !validIdentifier(cfg.IssuerID) || !validIdentifier(cfg.IssuerKeyID) || !validIdentifier(cfg.WitnessID) || cfg.Signer == nil || store == nil {
		return nil, errors.New("Enrollment Authority configuration is incomplete")
	}
	publicKey := cfg.Signer.PublicKey()
	if len(publicKey) != ed25519.PublicKeySize || recoverywitness.DeriveEnrollmentIssuerKeyID(publicKey) != cfg.IssuerKeyID {
		return nil, errors.New("Enrollment Authority signer public key does not match the configured issuer key ID")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	random := cfg.Random
	if random == nil {
		random = rand.Reader
	}
	return &Service{
		issuerID: cfg.IssuerID, issuerKeyID: cfg.IssuerKeyID, witnessID: cfg.WitnessID,
		signer: cfg.Signer, signerPublic: append(ed25519.PublicKey(nil), publicKey...),
		store: store, now: now, random: random,
	}, nil
}

// Issue validates the device proof before allocating an account ID. The
// attestation bytes are stored before being returned, so a lost HTTP response
// can be retried with the same idempotency key without producing a second,
// different signed statement.
func (s *Service) Issue(ctx context.Context, request BootstrapRequest) (recoverywitness.BootstrapAttestation, error) {
	if s == nil || s.store == nil || s.signer == nil {
		return recoverywitness.BootstrapAttestation{}, errors.New("Enrollment Authority is not configured")
	}
	if err := ctx.Err(); err != nil {
		return recoverywitness.BootstrapAttestation{}, err
	}
	if !validIdempotencyKey(request.IdempotencyKey) {
		return recoverywitness.BootstrapAttestation{}, recoverywitness.ErrInvalid
	}
	identityDER, err := decodeCanonical(request.DeviceIdentityPublicKey, 1, maxKeyDERBytes)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, recoverywitness.ErrInvalid
	}
	deviceDER, err := decodeCanonical(request.DeviceSigningPublicKey, 1, maxKeyDERBytes)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, recoverywitness.ErrInvalid
	}
	rootPublic, err := decodeCanonical(request.AccountRootSigningPublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, recoverywitness.ErrInvalid
	}
	deviceSignature, err := decodeCanonical(request.DeviceBindingSignature, 8, maxSignatureBytes)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, recoverywitness.ErrInvalid
	}
	transcriptHash, err := decodeCanonical(request.BootstrapTranscriptSHA256, sha256.Size, sha256.Size)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, recoverywitness.ErrInvalid
	}
	if err := recoverywitness.VerifyBootstrapDeviceProof(request.Username, request.DeviceID, identityDER, deviceDER, rootPublic, deviceSignature, transcriptHash); err != nil {
		return recoverywitness.BootstrapAttestation{}, err
	}
	requestDigest := fingerprintRequest(request.Username, request.DeviceID, identityDER, deviceDER, rootPublic, deviceSignature, transcriptHash)

	proposedAccountID, err := randomIdentifier(s.random, "acct_")
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, fmt.Errorf("allocate account identifier: %w", err)
	}
	proposedEventID, err := randomIdentifier(s.random, "boot_")
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, fmt.Errorf("allocate bootstrap event identifier: %w", err)
	}
	reservation, err := s.store.Reserve(ctx, Reservation{
		IdempotencyKey: request.IdempotencyKey, RequestDigest: requestDigest,
		Username: request.Username, AccountID: proposedAccountID, BootstrapEventID: proposedEventID,
	})
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, err
	}
	if reservation.RequestDigest != requestDigest || reservation.Username != request.Username {
		return recoverywitness.BootstrapAttestation{}, ErrIdempotencyConflict
	}
	if len(reservation.AttestationJSON) != 0 {
		return s.decodeStoredAttestation(reservation, request, reservation.AttestationJSON)
	}

	issuedAt := s.now().UTC().Truncate(time.Second)
	attestation := recoverywitness.BootstrapAttestation{
		ProtocolVersion:             1,
		IssuerID:                    s.issuerID,
		IssuerKeyID:                 s.issuerKeyID,
		WitnessID:                   s.witnessID,
		AccountID:                   reservation.AccountID,
		Username:                    request.Username,
		DeviceID:                    request.DeviceID,
		BootstrapEventID:            reservation.BootstrapEventID,
		DeviceIdentityPublicKey:     request.DeviceIdentityPublicKey,
		DeviceSigningPublicKey:      request.DeviceSigningPublicKey,
		AccountRootSigningPublicKey: request.AccountRootSigningPublicKey,
		DeviceBindingSignature:      request.DeviceBindingSignature,
		BootstrapTranscriptSHA256:   request.BootstrapTranscriptSHA256,
		IssuedAtUnix:                issuedAt.Unix(),
		ExpiresAtUnix:               issuedAt.Add(attestationLifetime).Unix(),
	}
	payload, err := attestation.CanonicalPayload()
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, err
	}
	signature, err := s.signer.Sign(ctx, payload)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, fmt.Errorf("Enrollment Authority signing operation failed: %w", err)
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(s.signerPublic, payload, signature) {
		return recoverywitness.BootstrapAttestation{}, errors.New("Enrollment Authority signer returned an invalid signature")
	}
	attestation.IssuerSignature = base64.RawURLEncoding.EncodeToString(signature)
	encoded, err := json.Marshal(attestation)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, fmt.Errorf("encode signed bootstrap attestation: %w", err)
	}
	stored, err := s.store.Complete(ctx, request.IdempotencyKey, requestDigest, encoded)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, err
	}
	return s.decodeStoredAttestation(reservation, request, stored)
}

func (s *Service) decodeStoredAttestation(reservation Reservation, request BootstrapRequest, encoded []byte) (recoverywitness.BootstrapAttestation, error) {
	var attestation recoverywitness.BootstrapAttestation
	if len(encoded) == 0 || len(encoded) > 16<<10 || json.Unmarshal(encoded, &attestation) != nil {
		return recoverywitness.BootstrapAttestation{}, errors.New("stored Enrollment Authority attestation is malformed")
	}
	if attestation.IssuerID != s.issuerID || attestation.IssuerKeyID != s.issuerKeyID || attestation.WitnessID != s.witnessID ||
		attestation.AccountID != reservation.AccountID || attestation.BootstrapEventID != reservation.BootstrapEventID ||
		attestation.Username != request.Username || attestation.DeviceID != request.DeviceID ||
		attestation.DeviceIdentityPublicKey != request.DeviceIdentityPublicKey || attestation.DeviceSigningPublicKey != request.DeviceSigningPublicKey ||
		attestation.AccountRootSigningPublicKey != request.AccountRootSigningPublicKey || attestation.DeviceBindingSignature != request.DeviceBindingSignature ||
		attestation.BootstrapTranscriptSHA256 != request.BootstrapTranscriptSHA256 {
		return recoverywitness.BootstrapAttestation{}, errors.New("stored Enrollment Authority attestation does not match its immutable reservation")
	}
	payload, err := attestation.CanonicalPayload()
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, errors.New("stored Enrollment Authority attestation payload is invalid")
	}
	signature, err := decodeCanonical(attestation.IssuerSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(s.signerPublic, payload, signature) {
		return recoverywitness.BootstrapAttestation{}, errors.New("stored Enrollment Authority attestation signature is invalid")
	}
	now := s.now().UTC()
	issuedAt := time.Unix(attestation.IssuedAtUnix, 0).UTC()
	expiresAt := time.Unix(attestation.ExpiresAtUnix, 0).UTC()
	if issuedAt.After(now.Add(30*time.Second)) || !now.Before(expiresAt) {
		return recoverywitness.BootstrapAttestation{}, ErrReservationExpired
	}
	return attestation, nil
}

func fingerprintRequest(username, deviceID string, identityDER, deviceDER, rootPublic, signature, transcriptHash []byte) [32]byte {
	parts := []string{
		enrollmentDomain, username, deviceID,
		base64.RawURLEncoding.EncodeToString(identityDER),
		base64.RawURLEncoding.EncodeToString(deviceDER),
		base64.RawURLEncoding.EncodeToString(rootPublic),
		base64.RawURLEncoding.EncodeToString(signature),
		base64.RawURLEncoding.EncodeToString(transcriptHash),
	}
	return sha256.Sum256([]byte(strings.Join(parts, "\n")))
}

func decodeCanonical(value string, minLen, maxLen int) ([]byte, error) {
	if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(maxLen)+1 {
		return nil, recoverywitness.ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) < minLen || len(decoded) > maxLen || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, recoverywitness.ErrInvalid
	}
	return decoded, nil
}

func randomIdentifier(reader io.Reader, prefix string) (string, error) {
	if reader == nil {
		return "", errors.New("random source is unavailable")
	}
	buffer := make([]byte, 18)
	if _, err := io.ReadFull(reader, buffer); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buffer), nil
}

func validIdempotencyKey(value string) bool {
	if len(value) < base64.RawURLEncoding.EncodedLen(16) || len(value) > base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) >= 16 && len(decoded) <= 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validIdentifier(value string) bool {
	if len(value) < 8 || len(value) > 80 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

// EqualDigest is used by stores to compare request fingerprints without
// leaking early-exit timing for the fixed-size digest.
func EqualDigest(left, right [32]byte) bool {
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}

// Ready verifies the service's local configuration and, when supported by the
// Store, its backing persistence. Stores used only in tests may omit the
// optional readiness contract.
func (s *Service) Ready(ctx context.Context) error {
	if s == nil || s.store == nil || s.signer == nil || len(s.signerPublic) != ed25519.PublicKeySize {
		return errors.New("Enrollment Authority is not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ed25519.PublicKey(s.signerPublic).Equal(s.signer.PublicKey()) {
		return errors.New("Enrollment Authority signer public key changed after initialization")
	}
	if store, ok := s.store.(interface{ Ready(context.Context) error }); ok {
		return store.Ready(ctx)
	}
	return nil
}
