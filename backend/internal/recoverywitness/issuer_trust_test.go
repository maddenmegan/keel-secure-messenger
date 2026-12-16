package recoverywitness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func makeIssuerTrustFixture(t *testing.T, now time.Time) (IssuerTrustBundlePolicy, IssuerTrustBundle, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PrivateKey, BootstrapAttestation) {
	t.Helper()
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic, issuerPrivate, err := GenerateEnrollmentIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	keyID := DeriveEnrollmentIssuerKeyID(issuerPublic)
	key := IssuerTrustKey{
		PublicKey:     base64.RawURLEncoding.EncodeToString(issuerPublic),
		NotBeforeUnix: now.Add(-time.Hour).Unix(),
		NotAfterUnix:  now.Add(48 * time.Hour).Unix(),
	}
	bundle, err := BuildIssuerTrustBundle("enroll_authority_v1", "witness_primary_1", 1, [32]byte{}, now.Add(-time.Minute), now.Add(24*time.Hour), []IssuerTrustKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Keys[0].KeyID != keyID {
		t.Fatalf("derived key id %q differs from expected %q", bundle.Keys[0].KeyID, keyID)
	}
	if err := SignIssuerTrustBundle(&bundle, rootPrivate); err != nil {
		t.Fatal(err)
	}
	policy := IssuerTrustBundlePolicy{
		IssuerID: bundle.IssuerID, WitnessID: bundle.WitnessID,
		RootPublicKey: rootPublic, Now: func() time.Time { return now },
	}
	attestation, _, _, _ := makeTestBootstrapAttestation(t, now)
	attestation.IssuerKeyID = keyID
	if err := SignBootstrapAttestation(&attestation, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	return policy, bundle, rootPrivate, issuerPublic, issuerPrivate, attestation
}

func TestRotatingAttestationVerifierTrustBundleLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 11, 4, 0, 0, 0, time.UTC)
	policy, bundleV1, rootPrivate, issuer1Public, issuer1Private, attestation1 := makeIssuerTrustFixture(t, now)
	store := NewMemoryIssuerTrustStateStore()
	verifier, err := NewRotatingAttestationVerifier(context.Background(), policy, bundleV1, store)
	if err != nil {
		t.Fatalf("initialize trust verifier: %v", err)
	}
	if err := verifier.Verify(attestation1); err != nil {
		t.Fatalf("valid issuer attestation rejected: %v", err)
	}
	if err := verifier.Ready(context.Background()); err != nil {
		t.Fatalf("fresh verifier readiness failed: %v", err)
	}
	staleVerifier, err := NewRotatingAttestationVerifier(context.Background(), policy, bundleV1, store)
	if err != nil {
		t.Fatalf("initialize second verifier for stale-instance test: %v", err)
	}

	issuer2Public, issuer2Private, err := GenerateEnrollmentIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	digestV1, err := bundleV1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	keysV2 := []IssuerTrustKey{
		{PublicKey: base64.RawURLEncoding.EncodeToString(issuer1Public), NotBeforeUnix: now.Add(-time.Hour).Unix(), NotAfterUnix: now.Add(12 * time.Hour).Unix()},
		{PublicKey: base64.RawURLEncoding.EncodeToString(issuer2Public), NotBeforeUnix: now.Add(-time.Minute).Unix(), NotAfterUnix: now.Add(365 * 24 * time.Hour).Unix()},
	}
	bundleV2, err := BuildIssuerTrustBundle(bundleV1.IssuerID, bundleV1.WitnessID, 2, digestV1, now, now.Add(24*time.Hour), keysV2)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignIssuerTrustBundle(&bundleV2, rootPrivate); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Rotate(context.Background(), bundleV2); err != nil {
		t.Fatalf("rotate to second key set: %v", err)
	}
	if err := verifier.Verify(attestation1); err != nil {
		t.Fatalf("overlap-period attestation signed by retiring key rejected: %v", err)
	}
	if err := staleVerifier.Verify(attestation1); !errors.Is(err, ErrIssuerTrustRefresh) {
		t.Fatalf("stale verifier accepted an old policy after another instance rotated: %v", err)
	}
	if err := staleVerifier.Ready(context.Background()); !errors.Is(err, ErrIssuerTrustRefresh) {
		t.Fatalf("stale verifier reported ready after another instance rotated: %v", err)
	}
	if err := verifier.Ready(context.Background()); err != nil {
		t.Fatalf("current verifier became unready after rotation: %v", err)
	}
	attestation2 := attestation1
	attestation2.IssuerKeyID = DeriveEnrollmentIssuerKeyID(issuer2Public)
	if err := SignBootstrapAttestation(&attestation2, issuer2Private); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(attestation2); err != nil {
		t.Fatalf("attestation signed by new issuer key rejected: %v", err)
	}

	digestV2, err := bundleV2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	keysV3 := []IssuerTrustKey{
		{PublicKey: base64.RawURLEncoding.EncodeToString(issuer1Public), NotBeforeUnix: now.Add(-time.Hour).Unix(), NotAfterUnix: now.Add(12 * time.Hour).Unix(), RevokedAtUnix: now.Unix()},
		{PublicKey: base64.RawURLEncoding.EncodeToString(issuer2Public), NotBeforeUnix: now.Add(-time.Minute).Unix(), NotAfterUnix: now.Add(365 * 24 * time.Hour).Unix()},
	}
	bundleV3, err := BuildIssuerTrustBundle(bundleV1.IssuerID, bundleV1.WitnessID, 3, digestV2, now.Add(time.Minute), now.Add(24*time.Hour), keysV3)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignIssuerTrustBundle(&bundleV3, rootPrivate); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Rotate(context.Background(), bundleV3); err != nil {
		t.Fatalf("install emergency revocation: %v", err)
	}
	if err := verifier.Verify(attestation1); err == nil {
		t.Fatal("attestation signed by revoked issuer key was accepted")
	}
	if err := verifier.Verify(attestation2); err != nil {
		t.Fatalf("attestation signed by still-active issuer key rejected: %v", err)
	}
	if err := verifier.Ready(context.Background()); err != nil {
		t.Fatalf("verifier readiness failed after emergency revocation: %v", err)
	}

	if _, err := NewRotatingAttestationVerifier(context.Background(), policy, bundleV2, store); !errors.Is(err, ErrIssuerTrustRollback) {
		t.Fatalf("restart using older bundle = %v, want rollback rejection", err)
	}
	if _, err := NewRotatingAttestationVerifier(context.Background(), policy, bundleV3, store); err != nil {
		t.Fatalf("restart with exact current bundle failed: %v", err)
	}

	gap := bundleV3
	gap.BundleVersion = 5
	gap.PreviousBundleSHA256 = base64.RawURLEncoding.EncodeToString(digestV2[:])
	if err := SignIssuerTrustBundle(&gap, rootPrivate); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Rotate(context.Background(), gap); !errors.Is(err, ErrIssuerTrustGap) {
		t.Fatalf("bundle sequence gap = %v, want ErrIssuerTrustGap", err)
	}

	wrongSignature := bundleV3
	wrongSignature.RootSignature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := policy.Verify(wrongSignature); err == nil {
		t.Fatal("bundle with an invalid offline-root signature was accepted")
	}
	wrongScope := bundleV3
	wrongScope.WitnessID = "witness_other_1"
	if err := SignIssuerTrustBundle(&wrongScope, rootPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(wrongScope); err == nil {
		t.Fatal("bundle addressed to another Witness was accepted")
	}
	_ = issuer1Private
}

func TestIssuerTrustBundleRejectsNonCanonicalOrExpiredBundles(t *testing.T) {
	now := time.Date(2026, 12, 11, 4, 0, 0, 0, time.UTC)
	policy, bundle, rootPrivate, _, _, _ := makeIssuerTrustFixture(t, now)

	unsorted := bundle
	unsorted.Keys = append([]IssuerTrustKey(nil), bundle.Keys...)
	unsorted.Keys = append(unsorted.Keys, unsorted.Keys[0])
	if _, err := unsorted.CanonicalPayload(); err == nil {
		t.Fatal("duplicate issuer key record was accepted")
	}

	badKeyID := bundle
	badKeyID.Keys = append([]IssuerTrustKey(nil), bundle.Keys...)
	badKeyID.Keys[0].KeyID = "issuer_key_forged"
	if _, err := badKeyID.CanonicalPayload(); err == nil {
		t.Fatal("non-derived issuer key ID was accepted")
	}

	expired := bundle
	expired.IssuedAtUnix = now.Add(-48 * time.Hour).Unix()
	expired.ExpiresAtUnix = now.Add(-24 * time.Hour).Unix()
	if err := SignIssuerTrustBundle(&expired, rootPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(expired); err == nil {
		t.Fatal("expired issuer trust bundle was accepted")
	}

	noActive := bundle
	noActive.Keys = append([]IssuerTrustKey(nil), bundle.Keys...)
	noActive.Keys[0].RevokedAtUnix = now.Unix()
	if err := SignIssuerTrustBundle(&noActive, rootPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(noActive); err == nil {
		t.Fatal("trust bundle with no active issuer key was accepted")
	}
}

func TestIssuerTrustStateStoreCompareAndSwap(t *testing.T) {
	store := NewMemoryIssuerTrustStateStore()
	ctx := context.Background()
	zero := IssuerTrustHead{}
	one := IssuerTrustHead{Version: 1}
	one.Digest[0] = 1
	if err := store.Advance(ctx, "enroll_authority_v1", "witness_primary_1", zero, one); err != nil {
		t.Fatal(err)
	}
	if err := store.Advance(ctx, "enroll_authority_v1", "witness_primary_1", zero, one); err != nil {
		t.Fatalf("exact retry should be idempotent: %v", err)
	}
	conflictingOne := IssuerTrustHead{Version: 1}
	conflictingOne.Digest[0] = 2
	if err := store.Advance(ctx, "enroll_authority_v1", "witness_primary_1", zero, conflictingOne); !errors.Is(err, ErrIssuerTrustConflict) {
		t.Fatalf("concurrent fork compare-and-swap = %v, want conflict", err)
	}
	if got, err := store.Load(ctx, "enroll_authority_v1", "witness_primary_1"); err != nil || got != one {
		t.Fatalf("trust head changed after stale compare-and-swap: head=%+v err=%v", got, err)
	}
}

func TestMemoryIssuerTrustVerificationLeaseBlocksRotation(t *testing.T) {
	store := NewMemoryIssuerTrustStateStore()
	issuerID, witnessID := "issuer_lease_test", "witness_lease_test"
	zero := IssuerTrustHead{}
	first := IssuerTrustHead{Version: 1, Digest: sha256.Sum256([]byte("lease-v1"))}
	second := IssuerTrustHead{Version: 2, Digest: sha256.Sum256([]byte("lease-v2"))}
	if err := store.Advance(context.Background(), issuerID, witnessID, zero, first); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	leaseResult := make(chan error, 1)
	go func() {
		leaseResult <- store.WithCurrentHead(context.Background(), issuerID, witnessID, first, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	advanceStarted := make(chan struct{})
	advanceResult := make(chan error, 1)
	go func() {
		close(advanceStarted)
		advanceResult <- store.Advance(context.Background(), issuerID, witnessID, first, second)
	}()
	<-advanceStarted
	select {
	case err := <-advanceResult:
		t.Fatalf("rotation passed an active verification lease: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-leaseResult; err != nil {
		t.Fatalf("verification lease: %v", err)
	}
	if err := <-advanceResult; err != nil {
		t.Fatalf("rotation after verification lease release: %v", err)
	}
}
