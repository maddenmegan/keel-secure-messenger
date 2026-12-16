package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileStorePersistsStateAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	identityKey := []byte("identity-public-key")
	signingKey := []byte("device-signing-public-key")
	rootSigningPublicKey := make([]byte, 32)
	rootSigningPublicKey[0] = 0x42

	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccount(ctx, Account{ID: "acct_1", Username: "alice", IdentityPublicKey: identityKey, RootSigningPublicKey: rootSigningPublicKey, CreatedAt: now}, Device{ID: "dev_1", AccountID: "acct_1", SigningKey: signingKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateChallenge(ctx, Challenge{ID: "challenge_1", AccountID: "acct_1", DeviceID: "dev_1", Value: make([]byte, 32), ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := store.ConsumeChallenge(ctx, "challenge_1", now); err != nil {
		t.Fatal(err)
	}
	var tokenHash [32]byte
	tokenHash[0] = 7
	if err := store.CreateSession(ctx, Session{TokenHash: tokenHash, AccountID: "acct_1", DeviceID: "dev_1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateMessage(ctx, Message{ID: "message_1", SenderAccountID: "acct_1", SenderDeviceID: "dev_1", RecipientAccountID: "acct_1", RecipientDeviceID: "dev_1", Ciphertext: []byte{1, 2, 3}, Signature: []byte{4, 5}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	gotRootKey, err := reopened.GetAccountRootSigningPublicKey(ctx, "acct_1")
	if err != nil || len(gotRootKey) != 32 || gotRootKey[0] != 0x42 {
		t.Fatalf("root signing public key after restart = %x, err=%v", gotRootKey, err)
	}
	gotRootKey[0] = 0
	gotRootKeyAgain, err := reopened.GetAccountRootSigningPublicKey(ctx, "acct_1")
	if err != nil || gotRootKeyAgain[0] != 0x42 {
		t.Fatalf("root public key getter must return a defensive copy: %x, err=%v", gotRootKeyAgain, err)
	}

	gotKey, err := reopened.GetAccountIdentityKey(ctx, "acct_1")
	if err != nil || string(gotKey) != string(identityKey) {
		t.Fatalf("identity key after restart = %q, err=%v", gotKey, err)
	}
	device, err := reopened.FindDevice(ctx, "alice", "dev_1")
	if err != nil || string(device.SigningKey) != string(signingKey) {
		t.Fatalf("device after restart = %#v, err=%v", device, err)
	}
	challenge, err := reopened.GetChallenge(ctx, "challenge_1")
	if err != nil || challenge.UsedAt == nil {
		t.Fatalf("consumed challenge state did not survive restart: challenge=%+v err=%v", challenge, err)
	}
	if _, err := reopened.GetSession(ctx, tokenHash, now); err != nil {
		t.Fatalf("session did not survive restart: %v", err)
	}
	messages, err := reopened.ListMessages(ctx, "acct_1", "dev_1", now, 10)
	if err != nil || len(messages) != 1 || string(messages[0].Ciphertext) != string([]byte{1, 2, 3}) {
		t.Fatalf("messages after restart = %#v, err=%v", messages, err)
	}
}

func TestFileStoreRejectsConcurrentProcessOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	first, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := OpenFile(dir)
	if !errors.Is(err, ErrStoreLocked) {
		if err == nil {
			_ = second.Close()
		}
		t.Fatalf("second OpenFile error = %v, want ErrStoreLocked", err)
	}
}

func TestFileStoreUsesRestrictivePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		dir:                              os.FileMode(0o700),
		filepath.Join(dir, "store.json"): os.FileMode(0o600),
		filepath.Join(dir, ".keel.lock"): os.FileMode(0o600),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("permissions for %s = %04o, want %04o", path, got, want)
		}
	}
}

func TestFileStoreFailsClosedOnCorruptSnapshot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	if err := os.WriteFile(filepath.Join(dir, "store.json"), []byte(`{"version":999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenFile(dir); err == nil {
		_ = reopened.Close()
		t.Fatal("OpenFile accepted an unsupported snapshot version")
	}
}

func TestFileStoreRollbackOnFailedMutation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	account := Account{ID: "acct_1", Username: "alice", IdentityPublicKey: []byte("identity-key")}
	device := Device{ID: "dev_1", AccountID: "acct_1", SigningKey: []byte("signing-key")}
	if err := store.CreateAccount(ctx, account, device); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccount(ctx, Account{ID: "acct_2", Username: "alice", IdentityPublicKey: []byte("other-key")}, Device{ID: "dev_2", AccountID: "acct_2", SigningKey: []byte("other-signing-key")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate account error = %v, want ErrConflict", err)
	}
	if _, err := store.GetAccountIdentityKey(ctx, "acct_2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed mutation leaked into in-memory state: %v", err)
	}
}

func TestFileStoreRejectsUnsafeDirectoryPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenFile(dir); err == nil {
		_ = store.Close()
		t.Fatal("OpenFile accepted a directory with group/other permissions")
	}
}

func TestFileStoreRefusesSnapshotSymlink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	snapshot := filepath.Join(dir, "store.json")
	backup := filepath.Join(dir, "store.backup")
	if err := os.Rename(snapshot, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backup, snapshot); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if reopened, err := OpenFile(dir); err == nil {
		_ = reopened.Close()
		t.Fatal("OpenFile accepted a symlink snapshot")
	}
}

func TestFileStoreMethodsFailAfterClose(t *testing.T) {
	store, err := OpenFile(filepath.Join(t.TempDir(), "keel-data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	err = store.CreateAccount(context.Background(), Account{ID: "acct_1", Username: "alice", IdentityPublicKey: []byte("key")}, Device{ID: "dev_1", AccountID: "acct_1", SigningKey: []byte("key")})
	if !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("mutation after Close error = %v, want ErrStoreClosed", err)
	}
}

func TestFileStoreSerializesConcurrentMutations(t *testing.T) {
	store, err := OpenFile(filepath.Join(t.TempDir(), "keel-data"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	const count = 12
	results := make(chan error, count)
	for i := 0; i < count; i++ {
		go func(i int) {
			id := fmt.Sprintf("acct_%02d", i)
			username := fmt.Sprintf("user_%02d", i)
			results <- store.CreateAccount(ctx, Account{ID: id, Username: username, IdentityPublicKey: []byte("identity-key")}, Device{ID: "device_" + id, AccountID: id, SigningKey: []byte("signing-key")})
		}(i)
	}
	for i := 0; i < count; i++ {
		if err := <-results; err != nil {
			t.Fatalf("concurrent mutation failed: %v", err)
		}
	}
	devices, err := store.ListDevices(ctx, "acct_00")
	if err != nil || len(devices) != 1 {
		t.Fatalf("device state after concurrent mutations = %v, err=%v", devices, err)
	}
}

func TestFileStoreAcknowledgementPersistsAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	ctx := context.Background()
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreateAccount(ctx, Account{ID: "acct_1", Username: "alice", IdentityPublicKey: []byte("identity")}, Device{ID: "dev_1", AccountID: "acct_1", SigningKey: []byte("signing")}); err != nil {
		t.Fatal(err)
	}
	message := Message{ID: "msg_1", SenderAccountID: "acct_1", SenderDeviceID: "dev_1", RecipientAccountID: "acct_1", RecipientDeviceID: "dev_1", Ciphertext: []byte("opaque"), Signature: []byte("signature"), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateMessage(ctx, message); err != nil {
		t.Fatal(err)
	}
	if err := store.AckMessage(ctx, "acct_1", "dev_1", "msg_1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	messages, err := reopened.ListMessages(ctx, "acct_1", "dev_1", now, 10)
	if err != nil || len(messages) != 0 {
		t.Fatalf("acknowledged message returned after restart: messages=%+v err=%v", messages, err)
	}
}

func TestFileStoreRevocationPersistsAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	ctx := context.Background()
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreateAccount(ctx, Account{ID: "acct_1", Username: "alice", IdentityPublicKey: []byte("identity")}, Device{ID: "dev_1", AccountID: "acct_1", SigningKey: []byte("signing")}); err != nil {
		t.Fatal(err)
	}
	var tokenHash [32]byte
	tokenHash[0] = 11
	if err := store.CreateSession(ctx, Session{TokenHash: tokenHash, AccountID: "acct_1", DeviceID: "dev_1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeDevice(ctx, "acct_1", "dev_1", now); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.GetSession(ctx, tokenHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked device session survived restart: %v", err)
	}
	devices, err := reopened.ListDevices(ctx, "acct_1")
	if err != nil || len(devices) != 1 || devices[0].RevokedAt == nil {
		t.Fatalf("device revocation state lost after restart: devices=%+v err=%v", devices, err)
	}
}

func TestFileStoreRefusesLockSymlink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "attacker-controlled-lock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, ".keel.lock")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if store, err := OpenFile(dir); err == nil {
		_ = store.Close()
		t.Fatal("OpenFile followed a lock-file symlink")
	}
}

func TestFileStorePersistsRecoveryChallengeAndEnrollmentAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	identityKey := []byte("identity-public-key")
	oldSigningKey := []byte("old-signing-public-key")
	newSigningKey := make([]byte, 91)
	store, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccount(ctx, Account{ID: "acct_recovery", Username: "recovery-user", IdentityPublicKey: identityKey, CreatedAt: now}, Device{ID: "old-device", AccountID: "acct_recovery", SigningKey: oldSigningKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	challenge := RecoveryChallenge{ID: "recovery_challenge_1", AccountID: "acct_recovery", DeviceID: "new-device", SigningKey: newSigningKey, Value: make([]byte, 32), ExpiresAt: now.Add(5 * time.Minute)}
	if err := store.CreateRecoveryChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	accountID, gotKey, err := reopened.FindAccountIdentity(ctx, "RECOVERY-USER")
	if err != nil || accountID != "acct_recovery" || string(gotKey) != string(identityKey) {
		t.Fatalf("account identity did not persist: %q %q %v", accountID, gotKey, err)
	}
	got, err := reopened.GetRecoveryChallenge(ctx, challenge.ID)
	if err != nil || got.DeviceID != challenge.DeviceID || len(got.SigningKey) != len(newSigningKey) {
		t.Fatalf("recovery challenge did not persist: %+v %v", got, err)
	}
	var tokenHash [32]byte
	tokenHash[0] = 1
	device := Device{ID: "new-device", AccountID: "acct_recovery", SigningKey: newSigningKey, CreatedAt: now}
	session := Session{TokenHash: tokenHash, AccountID: "acct_recovery", DeviceID: "new-device", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := reopened.CompleteRecovery(ctx, challenge.ID, device, session, now); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	afterEnrollmentRestart, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer afterEnrollmentRestart.Close()
	if _, err := afterEnrollmentRestart.GetSession(ctx, tokenHash, now); err != nil {
		t.Fatalf("recovered session unavailable: %v", err)
	}
	if _, err := afterEnrollmentRestart.FindDevice(ctx, "recovery-user", "new-device"); err != nil {
		t.Fatalf("recovered device unavailable: %v", err)
	}
	if _, err := afterEnrollmentRestart.FindDevice(ctx, "recovery-user", "old-device"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old trusted device should be revoked after recovery: %v", err)
	}
	if err := afterEnrollmentRestart.CompleteRecovery(ctx, challenge.ID, device, session, now); !errors.Is(err, ErrUsed) {
		t.Fatalf("replay should fail, got %v", err)
	}
}

func TestFileStoreLoadsLegacySnapshotWithoutRecoveryChallenges(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keel-data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacySnapshot := `{"version":1,"accounts":[{"ID":"acct_legacy","Username":"legacy-user","IdentityPublicKey":"aWRlbnRpdHkta2V5","CreatedAt":"2026-12-09T12:00:00Z"}],"devices":[{"ID":"dev_legacy","AccountID":"acct_legacy","SigningKey":"c2lnbmluZy1rZXk=","CreatedAt":"2026-12-09T12:00:00Z"}],"challenges":[],"sessions":[],"messages":[]}`
	if err := os.WriteFile(filepath.Join(dir, "store.json"), []byte(legacySnapshot), 0o600); err != nil {
		t.Fatal(err)
	}

	legacy, err := OpenFile(dir)
	if err != nil {
		t.Fatalf("legacy snapshot without recovery_challenges should load: %v", err)
	}
	defer legacy.Close()
	identityKey, err := legacy.GetAccountIdentityKey(context.Background(), "acct_legacy")
	if err != nil || string(identityKey) != "identity-key" {
		t.Fatalf("legacy account identity key = %q, err=%v", identityKey, err)
	}
	if _, err := legacy.FindDevice(context.Background(), "legacy-user", "dev_legacy"); err != nil {
		t.Fatalf("legacy device should remain available: %v", err)
	}
}

func TestFileStorePersistsRecoveryEnvelopeAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "keel-data")
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rootPublic := make([]byte, 32)
	rootPublic[0] = 0x44
	file, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.CreateAccount(ctx,
		Account{ID: "acct_file_recovery", Username: "file-recovery", IdentityPublicKey: []byte("identity"), RootSigningPublicKey: rootPublic, CreatedAt: now},
		Device{ID: "device-file-recovery", AccountID: "acct_file_recovery", SigningKey: []byte("signing"), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	envelope := RecoveryEnvelope{
		AccountID: "acct_file_recovery", KeyVersion: 1,
		EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          testBytesOf(32, 1), Nonce: testBytesOf(12, 2), Ciphertext: testBytesOf(89, 3), RootSignature: testBytesOf(64, 4), CreatedAt: now,
	}
	if err := file.SaveRecoveryEnvelope(ctx, envelope); err != nil {
		t.Fatal(err)
	}
	envelope.KeyVersion = 2
	envelope.CreatedAt = now.Add(time.Minute)
	envelope.Salt = testBytesOf(32, 4)
	envelope.Nonce = testBytesOf(12, 5)
	envelope.Ciphertext = testBytesOf(89, 6)
	if err := file.SaveRecoveryEnvelope(ctx, envelope); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.GetActiveRecoveryEnvelope(ctx, "acct_file_recovery")
	if err != nil || got.KeyVersion != 2 || len(got.Ciphertext) != 89 || got.EnvelopeSuite != "AES-256-GCM" || got.Ciphertext[0] != 6 || len(got.RootSignature) != 64 || got.RootSignature[0] != 4 {
		t.Fatalf("recovery envelope after restart = %+v, err=%v", got, err)
	}
}
