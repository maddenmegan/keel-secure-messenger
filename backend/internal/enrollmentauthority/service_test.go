package enrollmentauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
)

func makeBootstrapRequest(t *testing.T, username, idempotencyKey string) BootstrapRequest {
	t.Helper()
	identityPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityDER, err := x509.MarshalPKIXPublicKey(&identityPrivate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	devicePrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceDER, err := x509.MarshalPKIXPublicKey(&devicePrivate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceID := "device_0001"
	transcriptHash, err := recoverywitness.BootstrapTranscriptHash(username, deviceID, deviceDER, rootPublic)
	if err != nil {
		t.Fatal(err)
	}
	deviceSignature, err := ecdsa.SignASN1(rand.Reader, identityPrivate, transcriptHash[:])
	if err != nil {
		t.Fatal(err)
	}
	return BootstrapRequest{
		IdempotencyKey: idempotencyKey, Username: username, DeviceID: deviceID,
		DeviceIdentityPublicKey:     base64.RawURLEncoding.EncodeToString(identityDER),
		DeviceSigningPublicKey:      base64.RawURLEncoding.EncodeToString(deviceDER),
		AccountRootSigningPublicKey: base64.RawURLEncoding.EncodeToString(rootPublic),
		DeviceBindingSignature:      base64.RawURLEncoding.EncodeToString(deviceSignature),
		BootstrapTranscriptSHA256:   base64.RawURLEncoding.EncodeToString(transcriptHash[:]),
	}
}

func newTestAuthority(t *testing.T, now func() time.Time) (*Service, ed25519.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(Config{
		IssuerID: "enroll_authority_1", IssuerKeyID: recoverywitness.DeriveEnrollmentIssuerKeyID(publicKey),
		WitnessID: "witness_primary_1", Signer: signer, Now: now,
	}, NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	return service, publicKey
}

func TestEnrollmentAuthorityIssuesAttestationAndReplaysExactResult(t *testing.T) {
	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	service, issuerPublic := newTestAuthority(t, func() time.Time { return now })
	idempotency := base64.RawURLEncoding.EncodeToString([]byte("16-byte-idem-key"))
	request := makeBootstrapRequest(t, "keel_user", idempotency)

	first, err := service.Issue(context.Background(), request)
	if err != nil {
		t.Fatalf("issue bootstrap attestation: %v", err)
	}
	if first.AccountID == "" || first.BootstrapEventID == "" || first.IssuerID != "enroll_authority_1" || first.WitnessID != "witness_primary_1" {
		t.Fatalf("attestation identity binding is incomplete: %+v", first)
	}
	if first.ExpiresAtUnix-first.IssuedAtUnix != int64(attestationLifetime/time.Second) {
		t.Fatalf("attestation lifetime=%d, want %d seconds", first.ExpiresAtUnix-first.IssuedAtUnix, int64(attestationLifetime/time.Second))
	}
	payload, err := first.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(first.IssuerSignature)
	if err != nil || !ed25519.Verify(issuerPublic, payload, signature) {
		t.Fatal("issued attestation signature did not verify")
	}

	second, err := service.Issue(context.Background(), request)
	if err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if first != second {
		t.Fatalf("idempotent retry produced a different attestation\nfirst:  %+v\nsecond: %+v", first, second)
	}
}

func TestEnrollmentAuthorityRejectsInvalidProofAndIdempotencyReuse(t *testing.T) {
	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	store := NewMemoryStore()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(Config{IssuerID: "enroll_authority_1", IssuerKeyID: recoverywitness.DeriveEnrollmentIssuerKeyID(publicKey), WitnessID: "witness_primary_1", Signer: signer, Now: func() time.Time { return now }}, store)
	if err != nil {
		t.Fatal(err)
	}
	idempotency := base64.RawURLEncoding.EncodeToString([]byte("another-idem-key"))
	request := makeBootstrapRequest(t, "keel_user", idempotency)
	if _, err := service.Issue(context.Background(), request); err != nil {
		t.Fatal(err)
	}

	changedProof := request
	changedProof.DeviceBindingSignature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if _, err := service.Issue(context.Background(), changedProof); err == nil {
		t.Fatal("invalid first-device proof was accepted")
	}

	otherRequest := makeBootstrapRequest(t, "different_user", idempotency)
	if _, err := service.Issue(context.Background(), otherRequest); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("same idempotency key with changed payload = %v, want ErrIdempotencyConflict", err)
	}

	newKey := base64.RawURLEncoding.EncodeToString([]byte("third-idempotency"))
	sameUsername := makeBootstrapRequest(t, "keel_user", newKey)
	if _, err := service.Issue(context.Background(), sameUsername); !errors.Is(err, ErrUsernameUnavailable) {
		t.Fatalf("duplicate username = %v, want ErrUsernameUnavailable", err)
	}
}

func TestEnrollmentAuthorityConcurrentIdempotentIssueReturnsOneStoredAttestation(t *testing.T) {
	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	service, _ := newTestAuthority(t, func() time.Time { return now })
	request := makeBootstrapRequest(t, "concurrent_user", base64.RawURLEncoding.EncodeToString([]byte("concurrent-key-01")))
	const workers = 8
	start := make(chan struct{})
	results := make(chan recoverywitness.BootstrapAttestation, workers)
	errorsOut := make(chan error, workers)
	var wait sync.WaitGroup
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			attestation, err := service.Issue(context.Background(), request)
			if err != nil {
				errorsOut <- err
				return
			}
			results <- attestation
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	close(errorsOut)
	for err := range errorsOut {
		t.Fatalf("concurrent idempotent issue failed: %v", err)
	}
	var first recoverywitness.BootstrapAttestation
	count := 0
	for result := range results {
		if count == 0 {
			first = result
		} else if result != first {
			t.Fatal("concurrent idempotent requests returned different signed attestations")
		}
		count++
	}
	if count != workers {
		t.Fatalf("received %d attestations, want %d", count, workers)
	}
}

func TestEnrollmentAuthorityRejectsExpiredIdempotentReplay(t *testing.T) {
	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	service, _ := newTestAuthority(t, func() time.Time { return now })
	request := makeBootstrapRequest(t, "expired_user", base64.RawURLEncoding.EncodeToString([]byte("expired-idempotency")))
	if _, err := service.Issue(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := service.Issue(context.Background(), request); !errors.Is(err, ErrReservationExpired) {
		t.Fatalf("expired idempotent replay = %v, want ErrReservationExpired", err)
	}
}
