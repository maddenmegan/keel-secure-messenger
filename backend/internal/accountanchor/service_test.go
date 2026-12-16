package accountanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"example.org/keel/backend/internal/recoverywitness"
)

func TestServiceMonotonicRootAndEnvelopeContract(t *testing.T) {
	store := NewMemoryStore()
	service, err := NewService(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var attestation [32]byte
	attestation[0] = 3
	binding := RootBinding{AccountID: "acct_00000001", RootPublicKey: publicKey, BootstrapEventID: "event_00000001", AttestationDigest: attestation}
	if err := service.RegisterRoot(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest); err != nil {
		t.Fatalf("register root: %v", err)
	}
	if err := service.RegisterRoot(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest); err != nil {
		t.Fatalf("exact registration retry: %v", err)
	}
	var digest1, digest2 [32]byte
	digest1[0] = 1
	digest2[0] = 2
	if err := service.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest1); err != nil {
		t.Fatalf("advance v1: %v", err)
	}
	if err := service.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest1); err != nil {
		t.Fatalf("exact v1 retry: %v", err)
	}
	if err := service.VerifyHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest1); err != nil {
		t.Fatalf("verify v1: %v", err)
	}
	if err := service.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 3, digest2); err == nil {
		t.Fatal("skipped version accepted")
	} else if err != recoverywitness.ErrAnchorMismatch {
		t.Fatalf("skipped version error = %v", err)
	}
	if err := service.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest2); err != recoverywitness.ErrAnchorMismatch {
		t.Fatalf("same-version changed digest error = %v", err)
	}
	if err := service.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 2, digest2); err != nil {
		t.Fatalf("advance v2: %v", err)
	}
	if err := service.VerifyHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest1); err != recoverywitness.ErrAnchorMismatch {
		t.Fatalf("stale verify error = %v", err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RegisterRoot(context.Background(), binding.AccountID, otherPublic, binding.BootstrapEventID, binding.AttestationDigest); err != recoverywitness.ErrAnchorMismatch {
		t.Fatalf("root substitution error = %v", err)
	}
	changedAttestation := binding.AttestationDigest
	changedAttestation[1] = 9
	if err := service.VerifyHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, changedAttestation, 2, digest2); err != recoverywitness.ErrAnchorMismatch {
		t.Fatalf("attestation substitution error = %v", err)
	}
}

func TestServiceFailsClosedWhenStoreUnavailable(t *testing.T) {
	store := NewMemoryStore()
	store.SetReady(false)
	if _, err := NewService(context.Background(), store); err == nil {
		t.Fatal("service started with unavailable store")
	}
	store.SetReady(true)
	service, err := NewService(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	store.SetReady(false)
	if err := service.Ready(context.Background()); err == nil {
		t.Fatal("readiness succeeded while store unavailable")
	}
}
