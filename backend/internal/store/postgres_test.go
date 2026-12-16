package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSQLCreateAccountUsesSingleTransaction(t *testing.T) {
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "INSERT INTO accounts", affected: 1},
		sqlExpectation{kind: "exec", contains: "INSERT INTO devices", affected: 1},
	)
	repo, err := NewSQL(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := repo.CreateAccount(context.Background(), Account{ID: "acct", Username: "user", IdentityPublicKey: []byte{1}, CreatedAt: now}, Device{ID: "dev", AccountID: "acct", SigningKey: []byte{2}, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if !state.committed || state.index != 2 {
		t.Fatalf("transaction not committed or expectations unused: committed=%t index=%d", state.committed, state.index)
	}
}

func TestSQLCreateAccountRollsBackIfDeviceInsertFails(t *testing.T) {
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "INSERT INTO accounts", affected: 1},
		sqlExpectation{kind: "exec", contains: "INSERT INTO devices", err: testSQLStateError{state: "23505"}},
	)
	repo, _ := NewSQL(db)
	err := repo.CreateAccount(context.Background(), Account{ID: "acct", Username: "user"}, Device{ID: "dev"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if state.committed || !state.rolledBack {
		t.Fatalf("expected rollback: %+v", state)
	}
}

func TestSQLConsumeChallengeIsSingleUse(t *testing.T) {
	db, _ := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "UPDATE auth_challenges", affected: 0},
		sqlExpectation{kind: "query", contains: "SELECT EXISTS", rows: [][]driver.Value{{true}}},
		sqlExpectation{kind: "exec", contains: "UPDATE auth_challenges", affected: 0},
		sqlExpectation{kind: "query", contains: "SELECT EXISTS", rows: [][]driver.Value{{false}}},
		sqlExpectation{kind: "exec", contains: "UPDATE auth_challenges", affected: 1},
	)
	repo, _ := NewSQL(db)
	if err := repo.ConsumeChallenge(context.Background(), "challenge", time.Now()); !errors.Is(err, ErrUsed) {
		t.Fatalf("expected ErrUsed for stale/replayed challenge, got %v", err)
	}
	if err := repo.ConsumeChallenge(context.Background(), "missing", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing challenge, got %v", err)
	}
	if err := repo.ConsumeChallenge(context.Background(), "challenge", time.Now()); err != nil {
		t.Fatalf("expected first-use challenge consumption to succeed, got %v", err)
	}
}

func TestSQLGetSessionRejectsMissingSession(t *testing.T) {
	db, _ := openScriptedDB(t, sqlExpectation{kind: "query", contains: "FROM sessions", rows: nil})
	repo, _ := NewSQL(db)
	_, err := repo.GetSession(context.Background(), [32]byte{1}, time.Now())
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSQLMessageAckIsRecipientScoped(t *testing.T) {
	db, _ := openScriptedDB(t, sqlExpectation{kind: "exec", contains: "DELETE FROM mailbox_messages", affected: 0})
	repo, _ := NewSQL(db)
	if err := repo.AckMessage(context.Background(), "account", "device", "message"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected recipient-scoped ErrNotFound, got %v", err)
	}
}

type testSQLStateError struct{ state string }

func (e testSQLStateError) Error() string    { return "scripted postgres error " + e.state }
func (e testSQLStateError) SQLState() string { return e.state }

var _ driver.Driver = scriptedDriver{}

func TestSQLGetAndListIdentityData(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	revoked := now.Add(time.Hour)
	db, _ := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "SELECT identity_public_key", rows: [][]driver.Value{{[]byte{1, 2, 3}}}},
		sqlExpectation{kind: "query", contains: "SELECT EXISTS", rows: [][]driver.Value{{true}}},
		sqlExpectation{kind: "query", contains: "FROM devices WHERE account_id", rows: [][]driver.Value{
			{"device-a", "account", now, nil},
			{"device-b", "account", now.Add(time.Minute), revoked},
		}},
	)
	repo, _ := NewSQL(db)
	key, err := repo.GetAccountIdentityKey(context.Background(), "account")
	if err != nil || len(key) != 3 {
		t.Fatalf("identity key read failed: key=%v err=%v", key, err)
	}
	key[0] = 99
	// Query values are copied before they leave the repository.
	devices, err := repo.ListDevices(context.Background(), "account")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 || devices[0].RevokedAt != nil || devices[1].RevokedAt == nil {
		t.Fatalf("unexpected device list: %+v", devices)
	}
	if len(devices[0].SigningKey) != 0 {
		t.Fatal("ListDevices must not return signing keys")
	}
}

func TestSQLFindDeviceReturnsPublicSigningKey(t *testing.T) {
	now := time.Now().UTC()
	db, _ := openScriptedDB(t, sqlExpectation{kind: "query", contains: "lower(a.username)", rows: [][]driver.Value{{"device", "account", []byte{4, 5}, now, nil}}})
	repo, _ := NewSQL(db)
	device, err := repo.FindDevice(context.Background(), "SomeUser", "device")
	if err != nil {
		t.Fatal(err)
	}
	if device.AccountID != "account" || len(device.SigningKey) != 2 {
		t.Fatalf("unexpected device: %+v", device)
	}
}

func TestSQLChallengeReadAndCreate(t *testing.T) {
	now := time.Now().UTC()
	db, _ := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "INSERT INTO auth_challenges", affected: 1},
		sqlExpectation{kind: "query", contains: "FROM auth_challenges", rows: [][]driver.Value{{"ch", "acct", "dev", []byte{1}, now.Add(time.Minute), nil}}},
	)
	repo, _ := NewSQL(db)
	if err := repo.CreateChallenge(context.Background(), Challenge{ID: "ch", AccountID: "acct", DeviceID: "dev", Value: []byte{1}, ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	challenge, err := repo.GetChallenge(context.Background(), "ch")
	if err != nil || challenge.ID != "ch" || challenge.UsedAt != nil {
		t.Fatalf("unexpected challenge: %+v err=%v", challenge, err)
	}
}

func TestSQLCreateAndReadSession(t *testing.T) {
	now := time.Now().UTC()
	hash := [32]byte{7, 8, 9}
	db, _ := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "INSERT INTO sessions", affected: 1},
		sqlExpectation{kind: "query", contains: "JOIN devices", rows: [][]driver.Value{{hash[:], "acct", "dev", now, now.Add(time.Hour)}}},
	)
	repo, _ := NewSQL(db)
	if err := repo.CreateSession(context.Background(), Session{TokenHash: hash, AccountID: "acct", DeviceID: "dev", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetSession(context.Background(), hash, now)
	if err != nil || got.AccountID != "acct" || got.TokenHash != hash {
		t.Fatalf("unexpected session: %+v err=%v", got, err)
	}
}

func TestSQLRevokeDeviceAndCreateMessage(t *testing.T) {
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "UPDATE devices SET revoked_at", affected: 1},
		sqlExpectation{kind: "query", contains: "FOR SHARE OF d, a", rows: [][]driver.Value{{"acct", "sender", nil, nil}, {"other", "receiver", nil, nil}}},
		sqlExpectation{kind: "exec", contains: "INSERT INTO mailbox_messages", affected: 1},
	)
	repo, _ := NewSQL(db)
	now := time.Now().UTC()
	if err := repo.RevokeDevice(context.Background(), "acct", "old-device", now); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateMessage(context.Background(), Message{ID: "msg", SenderAccountID: "acct", SenderDeviceID: "sender", RecipientAccountID: "other", RecipientDeviceID: "receiver", Ciphertext: []byte{1, 2}, Signature: []byte{3}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if !state.committed {
		t.Fatal("message was not committed transactionally")
	}
}

func TestSQLListMessagesAndCopyCiphertext(t *testing.T) {
	now := time.Now().UTC()
	db, _ := openScriptedDB(t, sqlExpectation{kind: "query", contains: "ORDER BY created_at, message_id", rows: [][]driver.Value{{
		"message", "sender-account", "sender-device", "recipient-account", "recipient-device", []byte{1, 2}, []byte{3}, now, now.Add(time.Hour),
	}}})
	repo, _ := NewSQL(db)
	messages, err := repo.ListMessages(context.Background(), "recipient-account", "recipient-device", now, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 || messages[0].ID != "message" || len(messages[0].Ciphertext) != 2 {
		t.Fatalf("unexpected messages: %+v", messages)
	}
	messages[0].Ciphertext[0] = 99
	if messages[0].Ciphertext[1] != 2 {
		t.Fatal("ciphertext unexpectedly changed")
	}
}

func TestNewSQLRejectsNilDatabase(t *testing.T) {
	if _, err := NewSQL(nil); err == nil {
		t.Fatal("expected nil database error")
	}
}

func TestSQLPruneExpiredUsesOneTransaction(t *testing.T) {
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "DELETE FROM mailbox_messages", affected: 5},
		sqlExpectation{kind: "exec", contains: "DELETE FROM sessions", affected: 3},
		sqlExpectation{kind: "exec", contains: "DELETE FROM auth_challenges", affected: 8},
		sqlExpectation{kind: "exec", contains: "DELETE FROM account_recovery_challenges", affected: 2},
	)
	repo, _ := NewSQL(db)
	stats, err := repo.PruneExpired(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Messages != 5 || stats.Sessions != 3 || stats.Challenges != 8 || stats.RecoveryChallenges != 2 {
		t.Fatalf("unexpected prune stats: %+v", stats)
	}
	if !state.committed {
		t.Fatal("maintenance cleanup was not committed")
	}
}

func TestSQLCreateMessageRejectsRevokedDeviceBeforeInsert(t *testing.T) {
	now := time.Now().UTC()
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "FOR SHARE OF d, a", rows: [][]driver.Value{{"acct", "sender", now, nil}, {"other", "receiver", nil, nil}}},
	)
	repo, _ := NewSQL(db)
	err := repo.CreateMessage(context.Background(), Message{ID: "msg", SenderAccountID: "acct", SenderDeviceID: "sender", RecipientAccountID: "other", RecipientDeviceID: "receiver", Ciphertext: []byte{1}, Signature: []byte{2}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected revoked device rejection, got %v", err)
	}
	if state.committed {
		t.Fatal("message transaction must not commit when sender is revoked")
	}
	if state.index != 1 {
		t.Fatalf("unexpected SQL statements executed: %d", state.index)
	}
}

func TestSQLFindAccountIdentityByUsername(t *testing.T) {
	db, _ := openScriptedDB(t, sqlExpectation{kind: "query", contains: "lower(username) = lower($1)", rows: [][]driver.Value{{"account-id", []byte("encoded-identity-key")}}})
	repo, _ := NewSQL(db)
	accountID, key, err := repo.FindAccountIdentity(context.Background(), "ALICE")
	if err != nil || accountID != "account-id" || string(key) != "encoded-identity-key" {
		t.Fatalf("unexpected account identity: account=%q key=%q err=%v", accountID, key, err)
	}
}

func TestSQLRecoveryChallengeRoundTrip(t *testing.T) {
	now := time.Now().UTC()
	publicKey := make([]byte, 91)
	challengeValue := make([]byte, 32)
	db, _ := openScriptedDB(t,
		sqlExpectation{kind: "exec", contains: "INSERT INTO account_recovery_challenges", affected: 1},
		sqlExpectation{kind: "query", contains: "FROM account_recovery_challenges WHERE id", rows: [][]driver.Value{{"recovery-id", "account-id", "new-device", publicKey, challengeValue, now.Add(5 * time.Minute), nil}}},
	)
	repo, _ := NewSQL(db)
	challenge := RecoveryChallenge{ID: "recovery-id", AccountID: "account-id", DeviceID: "new-device", SigningKey: publicKey, Value: challengeValue, ExpiresAt: now.Add(5 * time.Minute)}
	if err := repo.CreateRecoveryChallenge(context.Background(), challenge); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetRecoveryChallenge(context.Background(), challenge.ID)
	if err != nil || got.AccountID != challenge.AccountID || got.DeviceID != challenge.DeviceID || len(got.SigningKey) != 91 || got.UsedAt != nil {
		t.Fatalf("unexpected recovery challenge: %+v err=%v", got, err)
	}
}

func TestSQLCompleteRecoveryIsAtomic(t *testing.T) {
	now := time.Now().UTC()
	publicKey := make([]byte, 91)
	var tokenHash [32]byte
	tokenHash[0] = 9
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "FOR UPDATE", rows: [][]driver.Value{{"account-id", "new-device", publicKey}}},
		sqlExpectation{kind: "exec", contains: "UPDATE account_recovery_challenges", affected: 1},
		sqlExpectation{kind: "exec", contains: "UPDATE devices SET revoked_at", affected: 2},
		sqlExpectation{kind: "exec", contains: "INSERT INTO devices", affected: 1},
		sqlExpectation{kind: "exec", contains: "INSERT INTO sessions", affected: 1},
	)
	repo, _ := NewSQL(db)
	device := Device{ID: "new-device", AccountID: "account-id", SigningKey: publicKey, CreatedAt: now}
	session := Session{TokenHash: tokenHash, AccountID: "account-id", DeviceID: "new-device", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := repo.CompleteRecovery(context.Background(), "recovery-id", device, session, now); err != nil {
		t.Fatal(err)
	}
	if !state.committed {
		t.Fatalf("recovery transaction was not committed: %+v", state)
	}
}

func TestSQLCompleteRecoveryRollsBackOnSessionFailure(t *testing.T) {
	now := time.Now().UTC()
	publicKey := make([]byte, 91)
	var tokenHash [32]byte
	tokenHash[0] = 9
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "FOR UPDATE", rows: [][]driver.Value{{"account-id", "new-device", publicKey}}},
		sqlExpectation{kind: "exec", contains: "UPDATE account_recovery_challenges", affected: 1},
		sqlExpectation{kind: "exec", contains: "UPDATE devices SET revoked_at", affected: 2},
		sqlExpectation{kind: "exec", contains: "INSERT INTO devices", affected: 1},
		sqlExpectation{kind: "exec", contains: "INSERT INTO sessions", err: testSQLStateError{state: "23505"}},
	)
	repo, _ := NewSQL(db)
	device := Device{ID: "new-device", AccountID: "account-id", SigningKey: publicKey, CreatedAt: now}
	session := Session{TokenHash: tokenHash, AccountID: "account-id", DeviceID: "new-device", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := repo.CompleteRecovery(context.Background(), "recovery-id", device, session, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected session conflict, got %v", err)
	}
	if state.committed || !state.rolledBack {
		t.Fatalf("failed recovery must roll back device and challenge: %+v", state)
	}
}

func TestSQLGetAccountRootSigningPublicKeyRequiresEnrolledEd25519Key(t *testing.T) {
	db, _ := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "SELECT root_signing_public_key", rows: [][]driver.Value{{append([]byte{7}, make([]byte, 31)...)}}},
		sqlExpectation{kind: "query", contains: "SELECT root_signing_public_key", rows: nil},
	)
	repo, _ := NewSQL(db)
	key, err := repo.GetAccountRootSigningPublicKey(context.Background(), "account")
	if err != nil || len(key) != 32 || key[0] != 7 {
		t.Fatalf("read root public key: len=%d err=%v", len(key), err)
	}
	key[0] = 0
	_, err = repo.GetAccountRootSigningPublicKey(context.Background(), "legacy-account")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy accounts without root key must not use v2 recovery, got %v", err)
	}
}

func TestSQLSaveRecoveryEnvelopeUsesLockedMonotonicTransaction(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "root_signing_public_key", rows: [][]driver.Value{{testBytesOf(32, 1)}}},
		sqlExpectation{kind: "query", contains: "COALESCE(MAX(key_version)", rows: [][]driver.Value{{int64(0)}}},
		sqlExpectation{kind: "exec", contains: "UPDATE account_recovery_envelopes", affected: 0},
		sqlExpectation{kind: "exec", contains: "INSERT INTO account_recovery_envelopes", affected: 1,
			checkArgs: func(args []driver.NamedValue) error {
				if len(args) != 10 {
					return fmt.Errorf("recovery envelope insert has %d arguments, want 10", len(args))
				}
				if got, ok := args[4].Value.([]byte); !ok || string(got) != `{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}` {
					return errors.New("KDF parameter bytes were not stored byte-for-byte")
				}
				if got, ok := args[8].Value.([]byte); !ok || len(got) != 64 || got[0] != 5 {
					return errors.New("root signature was not persisted exactly")
				}
				return nil
			}},
	)
	repo, _ := NewSQL(db)
	envelope := RecoveryEnvelope{
		AccountID: "acct", KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          testBytesOf(32, 2), Nonce: testBytesOf(12, 3), Ciphertext: testBytesOf(89, 4), RootSignature: testBytesOf(64, 5), CreatedAt: now,
	}
	if err := repo.SaveRecoveryEnvelope(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	if !state.committed || state.rolledBack || state.index != 4 {
		t.Fatalf("recovery envelope was not committed atomically: %+v", state)
	}
}

func TestSQLSaveRecoveryEnvelopeRejectsVersionGapAndRollsBack(t *testing.T) {
	now := time.Now().UTC()
	db, state := openScriptedDB(t,
		sqlExpectation{kind: "query", contains: "root_signing_public_key", rows: [][]driver.Value{{testBytesOf(32, 1)}}},
		sqlExpectation{kind: "query", contains: "COALESCE(MAX(key_version)", rows: [][]driver.Value{{int64(2)}}},
	)
	repo, _ := NewSQL(db)
	envelope := RecoveryEnvelope{
		AccountID: "acct", KeyVersion: 4, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          testBytesOf(32, 2), Nonce: testBytesOf(12, 3), Ciphertext: testBytesOf(89, 4), RootSignature: testBytesOf(64, 5), CreatedAt: now,
	}
	if err := repo.SaveRecoveryEnvelope(context.Background(), envelope); !errors.Is(err, ErrConflict) {
		t.Fatalf("version gap should return ErrConflict, got %v", err)
	}
	if state.committed || !state.rolledBack {
		t.Fatalf("version gap must roll back: %+v", state)
	}
}

func TestSQLGetActiveRecoveryEnvelopeCopiesDatabaseBytes(t *testing.T) {
	now := time.Now().UTC()
	db, _ := openScriptedDB(t, sqlExpectation{kind: "query", contains: "FROM account_recovery_envelopes", rows: [][]driver.Value{{
		"acct", int64(2), "AES-256-GCM", "HKDF-SHA-256",
		[]byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		testBytesOf(32, 2), testBytesOf(12, 3), testBytesOf(89, 4), testBytesOf(64, 5), now, nil,
	}}})
	repo, _ := NewSQL(db)
	got, err := repo.GetActiveRecoveryEnvelope(context.Background(), "acct")
	if err != nil || got.KeyVersion != 2 || len(got.Ciphertext) != 89 || len(got.RootSignature) != 64 {
		t.Fatalf("active recovery envelope = %+v, err=%v", got, err)
	}
	got.Ciphertext[0] ^= 0xff
	if got.Ciphertext[0] == 4 {
		t.Fatal("test expected to mutate the returned copy")
	}
	got.RootSignature[0] ^= 0xff
	if got.RootSignature[0] == 5 {
		t.Fatal("root signature getter must return an independent copy")
	}
}
