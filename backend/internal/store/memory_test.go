package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMemoryRecoveryChallengeIsBoundAndSingleUse(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	m := NewMemory()
	identity := make([]byte, 91)
	oldSigning := make([]byte, 91)
	newSigning := make([]byte, 91)
	oldSigning[0] = 1
	newSigning[0] = 2
	if err := m.CreateAccount(ctx, Account{ID: "acct_recovery", Username: "recover", IdentityPublicKey: identity, CreatedAt: now}, Device{ID: "old-device", AccountID: "acct_recovery", SigningKey: oldSigning, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	accountID, gotIdentity, err := m.FindAccountIdentity(ctx, "RECOVER")
	if err != nil || accountID != "acct_recovery" || len(gotIdentity) != 91 {
		t.Fatalf("identity lookup failed: account=%q err=%v", accountID, err)
	}
	challenge := RecoveryChallenge{ID: "recovery_123456", AccountID: accountID, DeviceID: "new-device", SigningKey: newSigning, Value: make([]byte, 32), ExpiresAt: now.Add(5 * time.Minute)}
	if err := m.CreateRecoveryChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	var tokenHash [32]byte
	tokenHash[0] = 7
	device := Device{ID: "new-device", AccountID: accountID, SigningKey: newSigning, CreatedAt: now}
	session := Session{TokenHash: tokenHash, AccountID: accountID, DeviceID: "new-device", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	wrongDevice := device
	wrongDevice.SigningKey = oldSigning
	if err := m.CompleteRecovery(ctx, challenge.ID, wrongDevice, session, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("recovery must reject a different device key: %v", err)
	}
	if err := m.CompleteRecovery(ctx, challenge.ID, device, session, now); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetSession(ctx, tokenHash, now); err != nil {
		t.Fatalf("recovery session not stored: %v", err)
	}
	if _, err := m.FindDevice(ctx, "recover", "new-device"); err != nil {
		t.Fatalf("recovered device not enrolled: %v", err)
	}
	if _, err := m.FindDevice(ctx, "recover", "old-device"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old trusted devices must be revoked during recovery: %v", err)
	}
	if err := m.CompleteRecovery(ctx, challenge.ID, device, session, now); !errors.Is(err, ErrUsed) {
		t.Fatalf("recovery challenge replay must fail: %v", err)
	}
}

func TestMemoryCompleteRecoveryAllowsOnlyOneConcurrentWinner(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	identityKey := []byte("identity-public-key")
	oldKey := []byte("old-device-signing-key")
	if err := m.CreateAccount(ctx, Account{ID: "acct_race_1", Username: "race-user", IdentityPublicKey: identityKey, CreatedAt: now}, Device{ID: "old-device", AccountID: "acct_race_1", SigningKey: oldKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	newSigningKey := make([]byte, 96)
	for i := range newSigningKey {
		newSigningKey[i] = byte(i + 1)
	}
	challenge := RecoveryChallenge{ID: "recovery-race-1", AccountID: "acct_race_1", DeviceID: "new-device-1", SigningKey: newSigningKey, Value: make([]byte, 32), ExpiresAt: now.Add(5 * time.Minute)}
	if err := m.CreateRecoveryChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(index byte) {
			<-start
			var tokenHash [32]byte
			tokenHash[0] = index + 1
			device := Device{ID: challenge.DeviceID, AccountID: challenge.AccountID, SigningKey: challenge.SigningKey, CreatedAt: now}
			session := Session{TokenHash: tokenHash, AccountID: challenge.AccountID, DeviceID: challenge.DeviceID, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
			results <- m.CompleteRecovery(ctx, challenge.ID, device, session, now)
		}(byte(i))
	}
	close(start)

	var successes, used int
	for i := 0; i < 2; i++ {
		err := <-results
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrUsed):
			used++
		default:
			t.Fatalf("unexpected concurrent recovery result: %v", err)
		}
	}
	if successes != 1 || used != 1 {
		t.Fatalf("concurrent recovery outcomes = successes:%d used:%d, want 1 each", successes, used)
	}
	devices, err := m.ListDevices(ctx, "acct_race_1")
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, device := range devices {
		if device.RevokedAt == nil {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("active devices after concurrent recovery = %d, want exactly one", active)
	}
}

func TestMemoryRecoveryEnvelopeCreateRotateAndCopy(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rootPublic := make([]byte, 32)
	rootPublic[0] = 9
	if err := m.CreateAccount(ctx,
		Account{ID: "acct_envelope", Username: "envelope-user", IdentityPublicKey: []byte("identity-key"), RootSigningPublicKey: rootPublic, CreatedAt: now},
		Device{ID: "device-envelope", AccountID: "acct_envelope", SigningKey: []byte("signing-key"), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	newEnvelope := func(version int, created time.Time) RecoveryEnvelope {
		return RecoveryEnvelope{
			AccountID: "acct_envelope", KeyVersion: version,
			EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
			KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
			Salt:          testBytesOf(32, byte(version)), Nonce: testBytesOf(12, byte(version+1)),
			Ciphertext: testBytesOf(89, byte(version+2)), RootSignature: testBytesOf(64, byte(version+3)), CreatedAt: created,
		}
	}
	if err := m.SaveRecoveryEnvelope(ctx, newEnvelope(1, now)); err != nil {
		t.Fatal(err)
	}
	first, err := m.GetActiveRecoveryEnvelope(ctx, "acct_envelope")
	if err != nil || first.KeyVersion != 1 {
		t.Fatalf("first active envelope = %+v, err=%v", first, err)
	}
	first.Ciphertext[0] ^= 0xff
	first.RootSignature[0] ^= 0xff
	firstAgain, err := m.GetActiveRecoveryEnvelope(ctx, "acct_envelope")
	if err != nil || firstAgain.Ciphertext[0] == first.Ciphertext[0] || firstAgain.RootSignature[0] == first.RootSignature[0] {
		t.Fatalf("envelope getter must return defensive copies: %+v err=%v", firstAgain, err)
	}
	if err := m.SaveRecoveryEnvelope(ctx, newEnvelope(3, now.Add(time.Minute))); !errors.Is(err, ErrConflict) {
		t.Fatalf("version gaps must be rejected, got %v", err)
	}
	if err := m.SaveRecoveryEnvelope(ctx, newEnvelope(2, now.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	active, err := m.GetActiveRecoveryEnvelope(ctx, "acct_envelope")
	if err != nil || active.KeyVersion != 2 {
		t.Fatalf("rotated active envelope = %+v, err=%v", active, err)
	}
}

func TestMemoryRecoveryEnvelopeRequiresRootSignatureForNewWrites(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rootPublic := testBytesOf(32, 7)
	if err := m.CreateAccount(ctx,
		Account{ID: "acct_signed_envelope", Username: "signed-envelope", IdentityPublicKey: []byte("identity"), RootSigningPublicKey: rootPublic, CreatedAt: now},
		Device{ID: "device-signed-envelope", AccountID: "acct_signed_envelope", SigningKey: []byte("signing"), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	envelope := RecoveryEnvelope{
		AccountID: "acct_signed_envelope", KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          testBytesOf(32, 1), Nonce: testBytesOf(12, 2), Ciphertext: testBytesOf(89, 3), CreatedAt: now,
	}
	if err := m.SaveRecoveryEnvelope(ctx, envelope); err == nil {
		t.Fatal("unsigned new recovery envelope must be rejected")
	}
	envelope.RootSignature = testBytesOf(64, 4)
	if err := m.SaveRecoveryEnvelope(ctx, envelope); err != nil {
		t.Fatalf("signed recovery envelope should be accepted: %v", err)
	}
}

func TestMemoryRecoveryEnvelopeRequiresRootEnrolledAccount(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	now := time.Now().UTC()
	if err := m.CreateAccount(ctx,
		Account{ID: "legacy_envelope", Username: "legacy-envelope", IdentityPublicKey: []byte("identity"), CreatedAt: now},
		Device{ID: "legacy-device", AccountID: "legacy_envelope", SigningKey: []byte("signing"), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	envelope := RecoveryEnvelope{AccountID: "legacy_envelope", KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256", KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`), Salt: testBytesOf(32, 1), Nonce: testBytesOf(12, 2), Ciphertext: testBytesOf(89, 3), CreatedAt: now}
	if err := m.SaveRecoveryEnvelope(ctx, envelope); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy account must not store a root recovery envelope, got %v", err)
	}
}

func TestLegacyUnsignedRecoveryEnvelopeLoadsButNewWritesMustBeSigned(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	legacyJSONBText := []byte(`{"format_version": 1, "hkdf_info": "KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	snapshot := diskSnapshot{
		Version: fileStoreVersion,
		Accounts: []Account{{
			ID: "acct_legacy_envelope", Username: "legacy-envelope",
			IdentityPublicKey: []byte("identity-key"), RootSigningPublicKey: testBytesOf(32, 0x31), CreatedAt: now,
		}},
		Devices: []Device{{
			ID: "device_legacy_envelope", AccountID: "acct_legacy_envelope", SigningKey: []byte("device-key"), CreatedAt: now,
		}},
		RecoveryEnvelopes: []RecoveryEnvelope{{
			AccountID: "acct_legacy_envelope", KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
			KDFParameters: legacyJSONBText, Salt: testBytesOf(32, 1), Nonce: testBytesOf(12, 2),
			Ciphertext: testBytesOf(89, 3), CreatedAt: now,
		}},
	}
	legacyStore, err := memoryFromSnapshot(snapshot)
	if err != nil {
		t.Fatalf("legacy unsigned snapshot must remain loadable: %v", err)
	}
	legacyEnvelope, err := legacyStore.GetActiveRecoveryEnvelope(context.Background(), "acct_legacy_envelope")
	if err != nil || len(legacyEnvelope.RootSignature) != 0 {
		t.Fatalf("legacy unsigned envelope should remain available for controlled migration: signature=%d err=%v", len(legacyEnvelope.RootSignature), err)
	}
	newEnvelope := RecoveryEnvelope{
		AccountID: "acct_legacy_envelope", KeyVersion: 2, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          testBytesOf(32, 4), Nonce: testBytesOf(12, 5), Ciphertext: testBytesOf(89, 6),
		RootSignature: testBytesOf(64, 7), CreatedAt: now.Add(time.Minute),
	}
	if err := legacyStore.SaveRecoveryEnvelope(context.Background(), newEnvelope); err != nil {
		t.Fatalf("legacy account should be able to rotate to a signed envelope: %v", err)
	}
	active, err := legacyStore.GetActiveRecoveryEnvelope(context.Background(), "acct_legacy_envelope")
	if err != nil || active.KeyVersion != 2 || len(active.RootSignature) != 64 {
		t.Fatalf("signed rotation did not become active: %+v err=%v", active, err)
	}
}
