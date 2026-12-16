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
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	issuerTrustBundleDomain      = "KEEL-ENROLLMENT-ISSUER-TRUST-BUNDLE-V1"
	issuerTrustBundleVersion     = 1
	maxIssuerTrustBundleLifetime = 30 * 24 * time.Hour
	maxIssuerTrustKeys           = 32
	maxIssuerTrustBundleVersion  = uint64(1<<63 - 1)
	maxIssuerKeyLifetime         = 10 * 365 * 24 * time.Hour
	maxIssuerTrustFutureSkew     = 5 * time.Minute
)

var (
	ErrIssuerTrustRollback = errors.New("Enrollment Authority trust bundle rollback detected")
	ErrIssuerTrustConflict = errors.New("Enrollment Authority trust state compare-and-swap conflict")
	ErrIssuerTrustGap      = errors.New("Enrollment Authority trust bundle sequence contains a gap")
	ErrIssuerTrustRefresh  = errors.New("Enrollment Authority trust bundle changed; this verifier must reload before accepting attestations")
)

// IssuerTrustKey is a verification-key record in an offline-root-signed trust
// bundle. RevokedAtUnix is an emergency revocation marker: any attestation
// signed by a revoked key is rejected immediately, including one issued before
// the revocation timestamp. Normal retirement is represented by NotAfterUnix.
type IssuerTrustKey struct {
	KeyID         string `json:"key_id"`
	PublicKey     string `json:"public_key"`
	NotBeforeUnix int64  `json:"not_before_unix"`
	NotAfterUnix  int64  `json:"not_after_unix"`
	RevokedAtUnix int64  `json:"revoked_at_unix,omitempty"`
}

// IssuerTrustBundle is a complete issuer key set signed by an offline trust
// root pinned by the Witness deployment. Bundles form a strictly sequential
// digest chain. Keys must be sorted by KeyID and public-key IDs are derived
// from the public key, not assigned freely by the bundle author.
type IssuerTrustBundle struct {
	ProtocolVersion      int              `json:"protocol_version"`
	IssuerID             string           `json:"issuer_id"`
	WitnessID            string           `json:"witness_id"`
	BundleVersion        uint64           `json:"bundle_version"`
	PreviousBundleSHA256 string           `json:"previous_bundle_sha256"`
	IssuedAtUnix         int64            `json:"issued_at_unix"`
	ExpiresAtUnix        int64            `json:"expires_at_unix"`
	Keys                 []IssuerTrustKey `json:"keys"`
	RootSignature        string           `json:"root_signature"`
}

// IssuerTrustHead is the monotonic high-water mark persisted by the Witness.
// A zero Version and zero Digest represent an uninitialized store.
type IssuerTrustHead struct {
	Version uint64
	Digest  [32]byte
}

// IssuerTrustStateStore persists the accepted issuer bundle head. Production
// deployments must use a durable store and protect it against rollback of the
// Witness database/backups through a separate operational trust domain.
type IssuerTrustStateStore interface {
	Load(context.Context, string, string) (IssuerTrustHead, error)
	Advance(context.Context, string, string, IssuerTrustHead, IssuerTrustHead) error
}

// IssuerTrustBundlePolicy pins the offline root key and issuer/Witness scope.
// The private root key must remain offline and must never be present in the
// Witness, Account Anchor, primary API, or Enrollment Authority process.
type IssuerTrustBundlePolicy struct {
	IssuerID      string
	WitnessID     string
	RootPublicKey ed25519.PublicKey
	Now           func() time.Time
}

// CanonicalPayload returns the deterministic, domain-separated bytes signed
// by the offline trust root. Non-canonical key order or base64url is rejected.
func (b IssuerTrustBundle) CanonicalPayload() ([]byte, error) {
	previous, err := decodeCanonicalBase64(b.PreviousBundleSHA256, sha256.Size, sha256.Size)
	if err != nil {
		return nil, ErrInvalid
	}
	if b.ProtocolVersion != issuerTrustBundleVersion || !validOpaque(b.IssuerID) || !validOpaque(b.WitnessID) ||
		b.BundleVersion == 0 || b.BundleVersion > maxIssuerTrustBundleVersion || b.IssuedAtUnix <= 0 || b.ExpiresAtUnix <= b.IssuedAtUnix ||
		b.ExpiresAtUnix-b.IssuedAtUnix > int64(maxIssuerTrustBundleLifetime/time.Second) ||
		len(b.Keys) == 0 || len(b.Keys) > maxIssuerTrustKeys {
		return nil, ErrInvalid
	}
	if b.BundleVersion == 1 && subtle.ConstantTimeCompare(previous, make([]byte, sha256.Size)) != 1 {
		return nil, ErrInvalid
	}

	parts := []string{
		issuerTrustBundleDomain,
		fmt.Sprint(b.ProtocolVersion),
		b.IssuerID,
		b.WitnessID,
		fmt.Sprint(b.BundleVersion),
		base64.RawURLEncoding.EncodeToString(previous),
		fmt.Sprint(b.IssuedAtUnix),
		fmt.Sprint(b.ExpiresAtUnix),
	}
	previousKeyID := ""
	for _, key := range b.Keys {
		publicKey, decodeErr := decodeCanonicalBase64(key.PublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
		if decodeErr != nil || !validOpaque(key.KeyID) || key.KeyID != DeriveEnrollmentIssuerKeyID(ed25519.PublicKey(publicKey)) ||
			key.KeyID <= previousKeyID || key.NotBeforeUnix <= 0 || key.NotAfterUnix <= key.NotBeforeUnix ||
			key.NotAfterUnix-key.NotBeforeUnix > int64(maxIssuerKeyLifetime/time.Second) ||
			key.RevokedAtUnix < 0 || (key.RevokedAtUnix != 0 && key.RevokedAtUnix < key.NotBeforeUnix) {
			return nil, ErrInvalid
		}
		previousKeyID = key.KeyID
		parts = append(parts, strings.Join([]string{
			key.KeyID,
			base64.RawURLEncoding.EncodeToString(publicKey),
			fmt.Sprint(key.NotBeforeUnix),
			fmt.Sprint(key.NotAfterUnix),
			fmt.Sprint(key.RevokedAtUnix),
		}, "\n"))
	}
	return []byte(strings.Join(parts, "\n")), nil
}

// Verify authenticates the bundle and checks scope, lifetime, key metadata and
// availability of at least one currently active issuer key.
func (p IssuerTrustBundlePolicy) Verify(bundle IssuerTrustBundle) error {
	if !validOpaque(p.IssuerID) || !validOpaque(p.WitnessID) || len(p.RootPublicKey) != ed25519.PublicKeySize {
		return errors.New("Enrollment Authority trust-root configuration is invalid")
	}
	if bundle.IssuerID != p.IssuerID || bundle.WitnessID != p.WitnessID {
		return ErrInvalid
	}
	payload, err := bundle.CanonicalPayload()
	if err != nil {
		return err
	}
	signature, err := decodeCanonicalBase64(bundle.RootSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(p.RootPublicKey, payload, signature) {
		return ErrInvalid
	}
	now := time.Now().UTC()
	if p.Now != nil {
		now = p.Now().UTC()
	}
	issuedAt := time.Unix(bundle.IssuedAtUnix, 0).UTC()
	expiresAt := time.Unix(bundle.ExpiresAtUnix, 0).UTC()
	if issuedAt.After(now.Add(maxIssuerTrustFutureSkew)) || !now.Before(expiresAt) ||
		expiresAt.Sub(issuedAt) > maxIssuerTrustBundleLifetime {
		return ErrInvalid
	}
	active := false
	for _, key := range bundle.Keys {
		if key.RevokedAtUnix == 0 && key.NotBeforeUnix <= now.Unix() && now.Unix() < key.NotAfterUnix {
			active = true
		}
	}
	if !active {
		return errors.New("Enrollment Authority trust bundle has no active issuer key")
	}
	return nil
}

// Digest binds both canonical bundle content and its root signature.
func (b IssuerTrustBundle) Digest() ([32]byte, error) {
	payload, err := b.CanonicalPayload()
	if err != nil {
		return [32]byte{}, err
	}
	signature, err := decodeCanonicalBase64(b.RootSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil {
		return [32]byte{}, err
	}
	transcript := make([]byte, 0, len(payload)+1+len(signature))
	transcript = append(transcript, payload...)
	transcript = append(transcript, '\n')
	transcript = append(transcript, signature...)
	return sha256.Sum256(transcript), nil
}

// SignIssuerTrustBundle is intended for offline trust-bundle generation and
// tests. Do not link an offline-root private key into any running KEEL service.
func SignIssuerTrustBundle(bundle *IssuerTrustBundle, rootPrivateKey ed25519.PrivateKey) error {
	if bundle == nil || len(rootPrivateKey) != ed25519.PrivateKeySize {
		return ErrInvalid
	}
	payload, err := bundle.CanonicalPayload()
	if err != nil {
		return err
	}
	bundle.RootSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPrivateKey, payload))
	return nil
}

// DeriveEnrollmentIssuerKeyID returns a stable, collision-resistant display
// identifier for an Ed25519 Enrollment Authority signing key.
func DeriveEnrollmentIssuerKeyID(publicKey ed25519.PublicKey) string {
	if len(publicKey) != ed25519.PublicKeySize {
		return ""
	}
	digest := sha256.Sum256(publicKey)
	return "ik_" + base64.RawURLEncoding.EncodeToString(digest[:16])
}

// RotatingAttestationVerifier implements witnesshttp.AttestationVerifier. It
// accepts bootstrap attestations only from keys present in the current,
// root-authenticated bundle and persists every sequential bundle transition.
type RotatingAttestationVerifier struct {
	mu     sync.RWMutex
	policy IssuerTrustBundlePolicy
	store  IssuerTrustStateStore
	bundle IssuerTrustBundle
	head   IssuerTrustHead
	now    func() time.Time
}

func NewRotatingAttestationVerifier(ctx context.Context, policy IssuerTrustBundlePolicy, bundle IssuerTrustBundle, store IssuerTrustStateStore) (*RotatingAttestationVerifier, error) {
	policy.RootPublicKey = append(ed25519.PublicKey(nil), policy.RootPublicKey...)
	bundle = cloneIssuerTrustBundle(bundle)
	if store == nil {
		return nil, errors.New("durable Enrollment Authority trust-state store is required")
	}
	if err := policy.Verify(bundle); err != nil {
		return nil, fmt.Errorf("verify initial Enrollment Authority trust bundle: %w", err)
	}
	digest, err := bundle.Digest()
	if err != nil {
		return nil, err
	}
	var state IssuerTrustHead
	if verifiedLoader, ok := store.(interface {
		LoadAndVerifyHistory(context.Context, string, string) (IssuerTrustHead, error)
	}); ok {
		state, err = verifiedLoader.LoadAndVerifyHistory(ctx, bundle.IssuerID, bundle.WitnessID)
	} else {
		if history, ok := store.(interface {
			VerifyHistory(context.Context, string, string) error
		}); ok {
			if err := history.VerifyHistory(ctx, bundle.IssuerID, bundle.WitnessID); err != nil {
				return nil, fmt.Errorf("verify Enrollment Authority trust history: %w", err)
			}
		}
		state, err = store.Load(ctx, bundle.IssuerID, bundle.WitnessID)
	}
	if err != nil {
		return nil, fmt.Errorf("load and verify Enrollment Authority trust high-water mark: %w", err)
	}
	if (state.Version == 0 && state.Digest != ([32]byte{})) || (state.Version > 0 && state.Digest == ([32]byte{})) {
		return nil, errors.New("stored Enrollment Authority trust high-water mark is malformed")
	}
	next := IssuerTrustHead{Version: bundle.BundleVersion, Digest: digest}
	if state == next {
		// Normal restart: configured bundle exactly matches the last accepted one.
	} else {
		if state.Version == ^uint64(0) || bundle.BundleVersion <= state.Version {
			return nil, ErrIssuerTrustRollback
		}
		if bundle.BundleVersion != state.Version+1 {
			return nil, ErrIssuerTrustGap
		}
		previous, _ := decodeCanonicalBase64(bundle.PreviousBundleSHA256, sha256.Size, sha256.Size)
		if subtle.ConstantTimeCompare(previous, state.Digest[:]) != 1 {
			return nil, ErrIssuerTrustRollback
		}
		if err := store.Advance(ctx, bundle.IssuerID, bundle.WitnessID, state, next); err != nil {
			return nil, fmt.Errorf("persist Enrollment Authority trust transition: %w", err)
		}
	}
	now := policy.Now
	if now == nil {
		now = time.Now
	}
	return &RotatingAttestationVerifier{
		policy: policy, store: store, bundle: cloneIssuerTrustBundle(bundle), head: next, now: now,
	}, nil
}

// Rotate installs exactly the next root-signed bundle. The database high-water
// mark advances before the in-memory policy changes; on a crash, restart with
// the new bundle succeeds and restart with the old bundle fails closed.
// Ready confirms that the in-memory trust bundle still matches the durable
// monotonic high-water mark and that its offline-root signature/lifetime remain
// valid. It is used by the Witness readiness endpoint and startup checks.
func (v *RotatingAttestationVerifier) Ready(ctx context.Context) error {
	if v == nil || v.store == nil {
		return errors.New("Enrollment Authority trust verifier is not configured")
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.policy.Verify(v.bundle); err != nil {
		return fmt.Errorf("configured Enrollment Authority trust bundle is not valid: %w", err)
	}
	// Full history verification is performed during construction/startup. A
	// readiness probe must stay bounded and cheap; it checks the durable
	// high-water mark without replaying the complete append-only history.
	persisted, err := v.store.Load(ctx, v.bundle.IssuerID, v.bundle.WitnessID)
	if err != nil {
		return fmt.Errorf("read durable Enrollment Authority trust state: %w", err)
	}
	if persisted != v.head {
		return ErrIssuerTrustRefresh
	}
	return nil
}

func (v *RotatingAttestationVerifier) Rotate(ctx context.Context, bundle IssuerTrustBundle) error {
	bundle = cloneIssuerTrustBundle(bundle)
	if v == nil || v.store == nil {
		return errors.New("Enrollment Authority trust verifier is not configured")
	}
	if err := v.policy.Verify(bundle); err != nil {
		return fmt.Errorf("verify Enrollment Authority trust rotation: %w", err)
	}
	digest, err := bundle.Digest()
	if err != nil {
		return err
	}
	next := IssuerTrustHead{Version: bundle.BundleVersion, Digest: digest}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.head.Version == ^uint64(0) || bundle.BundleVersion <= v.head.Version {
		if next == v.head {
			return nil
		}
		return ErrIssuerTrustRollback
	}
	if bundle.BundleVersion != v.head.Version+1 {
		return ErrIssuerTrustGap
	}
	previous, _ := decodeCanonicalBase64(bundle.PreviousBundleSHA256, sha256.Size, sha256.Size)
	if subtle.ConstantTimeCompare(previous, v.head.Digest[:]) != 1 {
		return ErrIssuerTrustRollback
	}
	if err := v.store.Advance(ctx, bundle.IssuerID, bundle.WitnessID, v.head, next); err != nil {
		return fmt.Errorf("persist Enrollment Authority trust rotation: %w", err)
	}
	v.bundle = cloneIssuerTrustBundle(bundle)
	v.head = next
	return nil
}

func (v *RotatingAttestationVerifier) Verify(attestation BootstrapAttestation) error {
	if v == nil || v.store == nil {
		return errors.New("Enrollment Authority trust verifier is not configured")
	}
	// Hold the local read lock through signature validation. Rotate() on this
	// verifier therefore cannot commit a new local policy midway through a
	// request's verification.
	v.mu.RLock()
	defer v.mu.RUnlock()
	bundle := cloneIssuerTrustBundle(v.bundle)
	acceptedHead := v.head

	verifyAgainstCurrentBundle := func() error {
		if err := v.policy.Verify(bundle); err != nil {
			return fmt.Errorf("current Enrollment Authority trust bundle is not valid: %w", err)
		}
		if attestation.IssuerID != bundle.IssuerID || attestation.WitnessID != bundle.WitnessID {
			return ErrInvalid
		}
		var selected *IssuerTrustKey
		for i := range bundle.Keys {
			if bundle.Keys[i].KeyID == attestation.IssuerKeyID {
				selected = &bundle.Keys[i]
				break
			}
		}
		if selected == nil || selected.RevokedAtUnix != 0 ||
			attestation.IssuedAtUnix < selected.NotBeforeUnix || attestation.ExpiresAtUnix > selected.NotAfterUnix {
			return ErrInvalid
		}
		payload, err := attestation.CanonicalPayload()
		if err != nil {
			return err
		}
		publicKey, err := decodeCanonicalBase64(selected.PublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
		if err != nil {
			return ErrInvalid
		}
		signature, err := decodeCanonicalBase64(attestation.IssuerSignature, ed25519.SignatureSize, ed25519.SignatureSize)
		if err != nil || !ed25519.Verify(ed25519.PublicKey(publicKey), payload, signature) {
			return ErrInvalid
		}
		now := v.now().UTC()
		issuedAt := time.Unix(attestation.IssuedAtUnix, 0).UTC()
		expiresAt := time.Unix(attestation.ExpiresAtUnix, 0).UTC()
		if issuedAt.After(now.Add(maxAttestationFutureSkew)) || !now.Before(expiresAt) || expiresAt.Sub(issuedAt) > maxAttestationLifetime {
			return ErrInvalid
		}

		identityDER, _ := decodeCanonicalBase64(attestation.DeviceIdentityPublicKey, 1, maxBootstrapKeyBytes)
		deviceDER, _ := decodeCanonicalBase64(attestation.DeviceSigningPublicKey, 1, maxBootstrapKeyBytes)
		rootKey, _ := decodeCanonicalBase64(attestation.AccountRootSigningPublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
		deviceSignature, _ := decodeCanonicalBase64(attestation.DeviceBindingSignature, 8, maxBootstrapSigBytes)
		transcriptHash, _ := decodeCanonicalBase64(attestation.BootstrapTranscriptSHA256, sha256.Size, sha256.Size)
		return VerifyBootstrapDeviceProof(attestation.Username, attestation.DeviceID, identityDER, deviceDER, rootKey, deviceSignature, transcriptHash)
	}

	// The SQL store holds a shared PostgreSQL advisory lock until validation is
	// complete. A concurrent emergency rotation needs the matching exclusive
	// lock, so a revocation cannot commit in the middle of an in-flight verify.
	// Other store implementations fall back to a point-in-time high-water check.
	checkContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if leasedStore, ok := v.store.(interface {
		WithCurrentHead(context.Context, string, string, IssuerTrustHead, func() error) error
	}); ok {
		return leasedStore.WithCurrentHead(checkContext, bundle.IssuerID, bundle.WitnessID, acceptedHead, verifyAgainstCurrentBundle)
	}
	persistedHead, err := v.store.Load(checkContext, bundle.IssuerID, bundle.WitnessID)
	if err != nil {
		return fmt.Errorf("read current Enrollment Authority trust high-water mark: %w", err)
	}
	if persistedHead != acceptedHead {
		return ErrIssuerTrustRefresh
	}
	return verifyAgainstCurrentBundle()
}

func cloneIssuerTrustBundle(bundle IssuerTrustBundle) IssuerTrustBundle {
	copyBundle := bundle
	copyBundle.Keys = append([]IssuerTrustKey(nil), bundle.Keys...)
	return copyBundle
}

// MemoryIssuerTrustStateStore is a deterministic reference implementation for
// unit tests only. Production must use SQLIssuerTrustStateStore plus external
// backup/rollback protections.
type MemoryIssuerTrustStateStore struct {
	mu    sync.Mutex
	heads map[string]IssuerTrustHead
}

func NewMemoryIssuerTrustStateStore() *MemoryIssuerTrustStateStore {
	return &MemoryIssuerTrustStateStore{heads: make(map[string]IssuerTrustHead)}
}

func (s *MemoryIssuerTrustStateStore) Load(ctx context.Context, issuerID, witnessID string) (IssuerTrustHead, error) {
	if err := ctx.Err(); err != nil {
		return IssuerTrustHead{}, err
	}
	if s == nil || !validOpaque(issuerID) || !validOpaque(witnessID) {
		return IssuerTrustHead{}, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heads[issuerTrustStoreKey(issuerID, witnessID)], nil
}

// WithCurrentHead keeps the in-memory state lock while validation runs. It is
// a test/development analogue of the PostgreSQL shared advisory-lock lease.
func (s *MemoryIssuerTrustStateStore) WithCurrentHead(ctx context.Context, issuerID, witnessID string, expected IssuerTrustHead, validate func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !validOpaque(issuerID) || !validOpaque(witnessID) || validate == nil {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heads[issuerTrustStoreKey(issuerID, witnessID)] != expected {
		return ErrIssuerTrustRefresh
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return validate()
}

func (s *MemoryIssuerTrustStateStore) Advance(ctx context.Context, issuerID, witnessID string, expected, next IssuerTrustHead) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !validOpaque(issuerID) || !validOpaque(witnessID) || !validIssuerTrustTransition(expected, next) {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := issuerTrustStoreKey(issuerID, witnessID)
	current := s.heads[key]
	if current == next {
		return nil
	}
	if current != expected {
		return ErrIssuerTrustConflict
	}
	s.heads[key] = next
	return nil
}

func validIssuerTrustTransition(expected, next IssuerTrustHead) bool {
	if expected.Version >= maxIssuerTrustBundleVersion || next.Version != expected.Version+1 || next.Version > maxIssuerTrustBundleVersion || next.Digest == ([32]byte{}) {
		return false
	}
	if expected.Version == 0 {
		return expected.Digest == ([32]byte{})
	}
	return expected.Digest != ([32]byte{})
}

func issuerTrustStoreKey(issuerID, witnessID string) string { return issuerID + "\x00" + witnessID }

// BuildIssuerTrustBundle is a small helper for tests and offline tooling. It
// sorts key records and derives key IDs; it does not sign the bundle.
func BuildIssuerTrustBundle(issuerID, witnessID string, version uint64, previousDigest [32]byte, issuedAt, expiresAt time.Time, keys []IssuerTrustKey) (IssuerTrustBundle, error) {
	if len(keys) == 0 || len(keys) > maxIssuerTrustKeys {
		return IssuerTrustBundle{}, ErrInvalid
	}
	copyKeys := append([]IssuerTrustKey(nil), keys...)
	for i := range copyKeys {
		publicKey, err := decodeCanonicalBase64(copyKeys[i].PublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
		if err != nil {
			return IssuerTrustBundle{}, ErrInvalid
		}
		copyKeys[i].KeyID = DeriveEnrollmentIssuerKeyID(ed25519.PublicKey(publicKey))
	}
	sort.Slice(copyKeys, func(i, j int) bool { return copyKeys[i].KeyID < copyKeys[j].KeyID })
	bundle := IssuerTrustBundle{
		ProtocolVersion: issuerTrustBundleVersion, IssuerID: issuerID, WitnessID: witnessID,
		BundleVersion: version, PreviousBundleSHA256: base64.RawURLEncoding.EncodeToString(previousDigest[:]),
		IssuedAtUnix: issuedAt.UTC().Unix(), ExpiresAtUnix: expiresAt.UTC().Unix(), Keys: copyKeys,
	}
	if _, err := bundle.CanonicalPayload(); err != nil {
		return IssuerTrustBundle{}, err
	}
	return bundle, nil
}

// GenerateEnrollmentIssuerKey is intended for isolated tests and offline key
// ceremonies. Production issuer private keys should be generated and used in
// a KMS/HSM; this helper does not persist or protect them.
func GenerateEnrollmentIssuerKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return append(ed25519.PublicKey(nil), publicKey...), append(ed25519.PrivateKey(nil), privateKey...), nil
}
