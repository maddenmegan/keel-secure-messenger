package recoverywitness

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"
)

func makeTestBootstrapAttestation(t *testing.T, now time.Time) (BootstrapAttestation, AttestationPolicy, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	_, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic := issuerPrivate.Public().(ed25519.PublicKey)
	identityPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityPublicDER, err := x509.MarshalPKIXPublicKey(&identityPrivate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	deviceSigningPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devicePublicDER, err := x509.MarshalPKIXPublicKey(&deviceSigningPrivate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	username := "keel_user"
	deviceID := "device_0001"
	transcript := deviceBootstrapPayloadV2(username, deviceID, devicePublicDER, rootPublic)
	transcriptHash := sha256.Sum256(transcript)
	deviceDigest := sha256.Sum256(transcript)
	deviceSignature, err := ecdsa.SignASN1(rand.Reader, identityPrivate, deviceDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	attestation := BootstrapAttestation{
		ProtocolVersion:             bootstrapProofVersion,
		IssuerID:                    "enroll_authority_v1",
		IssuerKeyID:                 "enroll_key_2026_01",
		WitnessID:                   "witness_primary_1",
		AccountID:                   "account_0001",
		Username:                    username,
		DeviceID:                    deviceID,
		BootstrapEventID:            "bootstrap_event_01",
		DeviceIdentityPublicKey:     base64.RawURLEncoding.EncodeToString(identityPublicDER),
		DeviceSigningPublicKey:      base64.RawURLEncoding.EncodeToString(devicePublicDER),
		AccountRootSigningPublicKey: base64.RawURLEncoding.EncodeToString(rootPublic),
		DeviceBindingSignature:      base64.RawURLEncoding.EncodeToString(deviceSignature),
		BootstrapTranscriptSHA256:   base64.RawURLEncoding.EncodeToString(transcriptHash[:]),
		IssuedAtUnix:                now.Add(-time.Minute).Unix(),
		ExpiresAtUnix:               now.Add(4 * time.Minute).Unix(),
	}
	if err := SignBootstrapAttestation(&attestation, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	policy := AttestationPolicy{IssuerID: attestation.IssuerID, IssuerKeyID: attestation.IssuerKeyID, WitnessID: attestation.WitnessID, IssuerPublicKey: issuerPublic, Now: func() time.Time { return now }}
	return attestation, policy, issuerPrivate, rootPrivate
}

func TestBootstrapAttestationRequiresIssuerAndDeviceProof(t *testing.T) {
	now := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	attestation, policy, issuerPrivate, _ := makeTestBootstrapAttestation(t, now)
	if err := policy.Verify(attestation); err != nil {
		t.Fatalf("valid bootstrap attestation rejected: %v", err)
	}

	badIssuer := attestation
	badIssuer.IssuerSignature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := policy.Verify(badIssuer); err == nil {
		t.Fatal("invalid issuer signature accepted")
	}

	wrongDeviceProof := attestation
	wrongDeviceProof.DeviceBindingSignature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if err := SignBootstrapAttestation(&wrongDeviceProof, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(wrongDeviceProof); err == nil {
		t.Fatal("issuer-signed attestation with invalid device proof accepted")
	}

	wrongAccount := attestation
	wrongAccount.AccountID = "account_0002"
	if err := policy.Verify(wrongAccount); err == nil {
		t.Fatal("attestation with modified account binding and stale issuer signature accepted")
	}

	// The trusted Enrollment Authority is the source of account-ID allocation
	// truth. If it signs a different account mapping, the Witness accepts that
	// signed assertion; this is why the issuer key and its administration must
	// be independent and tightly governed.
	issuerApprovedDifferentAccount := wrongAccount
	if err := SignBootstrapAttestation(&issuerApprovedDifferentAccount, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(issuerApprovedDifferentAccount); err != nil {
		t.Fatalf("trusted issuer's signed account mapping rejected: %v", err)
	}

	wrongIssuerKey := attestation
	wrongIssuerKey.IssuerKeyID = "enroll_key_retired"
	if err := SignBootstrapAttestation(&wrongIssuerKey, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(wrongIssuerKey); err == nil {
		t.Fatal("attestation using an unpinned issuer key ID accepted")
	}

	wrongWitness := attestation
	wrongWitness.WitnessID = "witness_other_1"
	if err := SignBootstrapAttestation(&wrongWitness, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(wrongWitness); err == nil {
		t.Fatal("attestation addressed to another witness accepted")
	}
}

func TestBootstrapAttestationExpiryAndCanonicalEncoding(t *testing.T) {
	now := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	attestation, policy, issuerPrivate, _ := makeTestBootstrapAttestation(t, now)

	expired := attestation
	expired.IssuedAtUnix = now.Add(-20 * time.Minute).Unix()
	expired.ExpiresAtUnix = now.Add(-10 * time.Minute).Unix()
	if err := SignBootstrapAttestation(&expired, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(expired); err == nil {
		t.Fatal("expired attestation accepted")
	}

	nonCanonical := attestation
	nonCanonical.AccountRootSigningPublicKey += "="
	if err := SignBootstrapAttestation(&nonCanonical, issuerPrivate); err == nil {
		t.Fatal("non-canonical base64url was signed")
	}

	tooLong := attestation
	tooLong.ExpiresAtUnix = tooLong.IssuedAtUnix + int64(24*time.Hour/time.Second)
	if _, err := tooLong.CanonicalPayload(); err == nil {
		t.Fatal("overlong attestation lifetime accepted")
	}
}
