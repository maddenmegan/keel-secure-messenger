//go:build postgres

package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"example.org/keel/backend/migrations"
)

// TestPostgresRepositoryLifecycle exercises the real PostgreSQL driver,
// migrations, transactions, constraints, challenge replay protection,
// recovery, session revocation and mailbox delivery. It refuses to run against
// any database that is not explicitly named *_test and hosted on loopback.
func TestPostgresRepositoryLifecycle(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("KEEL_TEST_DATABASE_URL"))
	if rawURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEEL_TEST_DATABASE_URL must be set in CI for tagged PostgreSQL integration tests")
		}
		t.Skip("set KEEL_TEST_DATABASE_URL to a disposable loopback PostgreSQL database named *_test")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal("KEEL_TEST_DATABASE_URL is invalid")
	}
	databaseName := strings.TrimPrefix(path.Clean(parsed.Path), "/")
	ip := net.ParseIP(parsed.Hostname())
	if !strings.HasSuffix(databaseName, "_test") || databaseName == "_test" {
		t.Fatalf("refusing destructive integration tests against database %q; database name must end in _test", databaseName)
	}
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(parsed.Hostname(), "localhost") {
		t.Fatalf("refusing integration tests against non-loopback database host %q", parsed.Hostname())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", rawURL)
	if err != nil {
		t.Fatalf("open PostgreSQL: %v", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("second migration run must be idempotent: %v", err)
	}

	var archiveTableExists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.archive_objects') IS NOT NULL`).Scan(&archiveTableExists); err != nil || !archiveTableExists {
		t.Fatalf("archive schema not installed: exists=%t err=%v", archiveTableExists, err)
	}

	repo, err := NewSQL(db)
	if err != nil {
		t.Fatal(err)
	}
	accountID := testOpaqueID(t)
	accountTwoID := testOpaqueID(t)
	oldDeviceID := testOpaqueID(t)
	newDeviceID := testOpaqueID(t)
	receiverDeviceID := testOpaqueID(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	defer func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM accounts WHERE id = $1 OR id = $2`, accountID, accountTwoID)
	}()

	oldDevice := Device{ID: oldDeviceID, AccountID: accountID, SigningKey: bytesOf(90, 1), CreatedAt: now}
	rootPub := bytesOf(32, 0x4a)
	account := Account{ID: accountID, Username: "keeltest_" + strings.ToLower(accountID[:10]), IdentityPublicKey: bytesOf(96, 2), RootSigningPublicKey: rootPub, CreatedAt: now}
	if err := repo.CreateAccount(ctx, account, oldDevice); err != nil {
		t.Fatalf("create account: %v", err)
	}
	if err := repo.CreateAccount(ctx, Account{ID: testOpaqueID(t), Username: account.Username, IdentityPublicKey: bytesOf(96, 3), CreatedAt: now}, Device{ID: testOpaqueID(t), SigningKey: bytesOf(90, 4), CreatedAt: now}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate username should return ErrConflict, got %v", err)
	}
	if err := repo.CreateAccount(ctx, Account{ID: testOpaqueID(t), Username: strings.ToUpper(account.Username), IdentityPublicKey: bytesOf(96, 33), CreatedAt: now}, Device{ID: testOpaqueID(t), SigningKey: bytesOf(90, 34), CreatedAt: now}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case-insensitive duplicate username should return ErrConflict, got %v", err)
	}
	if _, _, err := repo.FindAccountIdentity(ctx, account.Username); err != nil {
		t.Fatalf("find account by username: %v", err)
	}
	if key, err := repo.GetAccountIdentityKey(ctx, accountID); err != nil || len(key) != 96 {
		t.Fatalf("read identity public key: len=%d err=%v", len(key), err)
	}
	if key, err := repo.GetAccountRootSigningPublicKey(ctx, accountID); err != nil || len(key) != 32 || key[0] != 0x4a {
		t.Fatalf("read account root signing public key: len=%d err=%v", len(key), err)
	}
	// Recovery envelopes contain ciphertext only. Version rotation is serialized
	// under the account row lock and exposes exactly one active envelope.
	recoveryEnvelope := RecoveryEnvelope{
		AccountID: accountID, KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          bytesOf(32, 0x51), Nonce: bytesOf(12, 0x52), Ciphertext: bytesOf(89, 0x53), RootSignature: bytesOf(64, 0x54), CreatedAt: now,
	}
	if err := repo.SaveRecoveryEnvelope(ctx, recoveryEnvelope); err != nil {
		t.Fatalf("save first recovery envelope: %v", err)
	}
	activeEnvelope, err := repo.GetActiveRecoveryEnvelope(ctx, accountID)
	if err != nil || activeEnvelope.KeyVersion != 1 || len(activeEnvelope.Ciphertext) != 89 || len(activeEnvelope.RootSignature) != 64 {
		t.Fatalf("read active recovery envelope: %+v err=%v", activeEnvelope, err)
	}
	recoveryEnvelope.KeyVersion = 2
	recoveryEnvelope.CreatedAt = now.Add(time.Second)
	recoveryEnvelope.Salt = bytesOf(32, 0x61)
	recoveryEnvelope.Nonce = bytesOf(12, 0x62)
	recoveryEnvelope.Ciphertext = bytesOf(89, 0x63)
	if err := repo.SaveRecoveryEnvelope(ctx, recoveryEnvelope); err != nil {
		t.Fatalf("rotate recovery envelope: %v", err)
	}
	activeEnvelope, err = repo.GetActiveRecoveryEnvelope(ctx, accountID)
	if err != nil || activeEnvelope.KeyVersion != 2 || activeEnvelope.Ciphertext[0] != 0x63 || len(activeEnvelope.RootSignature) != 64 {
		t.Fatalf("read rotated recovery envelope: %+v err=%v", activeEnvelope, err)
	}
	if err := repo.SaveRecoveryEnvelope(ctx, recoveryEnvelope); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate envelope version should be rejected, got %v", err)
	}

	// Concurrent rotations for the same next version must serialize on the
	// account row: exactly one writer can create version 3.
	const rotationWriters = 8
	rotationStart := make(chan struct{})
	rotationResults := make(chan error, rotationWriters)
	for i := 0; i < rotationWriters; i++ {
		go func(marker byte) {
			<-rotationStart
			proposal := recoveryEnvelope
			proposal.KeyVersion = 3
			proposal.CreatedAt = now.Add(2 * time.Second)
			proposal.Salt = bytesOf(32, marker)
			proposal.Nonce = bytesOf(12, marker+1)
			proposal.Ciphertext = bytesOf(89, marker+2)
			proposal.RootSignature = bytesOf(64, marker+3)
			rotationResults <- repo.SaveRecoveryEnvelope(ctx, proposal)
		}(byte(0x70 + i))
	}
	close(rotationStart)
	rotationSuccesses, rotationConflicts := 0, 0
	for i := 0; i < rotationWriters; i++ {
		err := <-rotationResults
		switch {
		case err == nil:
			rotationSuccesses++
		case errors.Is(err, ErrConflict):
			rotationConflicts++
		default:
			t.Fatalf("unexpected concurrent recovery envelope rotation error: %v", err)
		}
	}
	if rotationSuccesses != 1 || rotationConflicts != rotationWriters-1 {
		t.Fatalf("concurrent recovery envelope rotations: successes=%d conflicts=%d", rotationSuccesses, rotationConflicts)
	}
	activeEnvelope, err = repo.GetActiveRecoveryEnvelope(ctx, accountID)
	if err != nil || activeEnvelope.KeyVersion != 3 {
		t.Fatalf("exactly one version 3 envelope must be active: version=%d err=%v", activeEnvelope.KeyVersion, err)
	}

	devices, err := repo.ListDevices(ctx, accountID)
	if err != nil || len(devices) != 1 || devices[0].ID != oldDeviceID {
		t.Fatalf("list devices: devices=%+v err=%v", devices, err)
	}
	if _, err := repo.FindDevice(ctx, account.Username, oldDeviceID); err != nil {
		t.Fatalf("find active device: %v", err)
	}

	challenge := Challenge{ID: testOpaqueID(t), AccountID: accountID, DeviceID: oldDeviceID, Value: bytesOf(32, 5), ExpiresAt: now.Add(time.Minute)}
	if err := repo.CreateChallenge(ctx, challenge); err != nil {
		t.Fatalf("create auth challenge: %v", err)
	}
	if got, err := repo.GetChallenge(ctx, challenge.ID); err != nil || got.ID != challenge.ID {
		t.Fatalf("read auth challenge: %+v err=%v", got, err)
	}
	if err := repo.ConsumeChallenge(ctx, challenge.ID, now); err != nil {
		t.Fatalf("consume auth challenge: %v", err)
	}
	if err := repo.ConsumeChallenge(ctx, challenge.ID, now); !errors.Is(err, ErrUsed) {
		t.Fatalf("challenge replay should be rejected, got %v", err)
	}

	concurrentChallenge := Challenge{ID: testOpaqueID(t), AccountID: accountID, DeviceID: oldDeviceID, Value: bytesOf(32, 0x22), ExpiresAt: now.Add(time.Minute)}
	if err := repo.CreateChallenge(ctx, concurrentChallenge); err != nil {
		t.Fatalf("create concurrent challenge: %v", err)
	}
	const challengeConsumers = 8
	consumeStart := make(chan struct{})
	consumeResults := make(chan error, challengeConsumers)
	for i := 0; i < challengeConsumers; i++ {
		go func() {
			<-consumeStart
			consumeResults <- repo.ConsumeChallenge(ctx, concurrentChallenge.ID, now)
		}()
	}
	close(consumeStart)
	consumeSuccesses, consumeReplays := 0, 0
	for i := 0; i < challengeConsumers; i++ {
		err := <-consumeResults
		switch {
		case err == nil:
			consumeSuccesses++
		case errors.Is(err, ErrUsed):
			consumeReplays++
		default:
			t.Fatalf("unexpected concurrent challenge consumption error: %v", err)
		}
	}
	if consumeSuccesses != 1 || consumeReplays != challengeConsumers-1 {
		t.Fatalf("concurrent challenge consumption: successes=%d replays=%d", consumeSuccesses, consumeReplays)
	}

	oldSession := makeSession(accountID, oldDeviceID, now)
	if err := repo.CreateSession(ctx, oldSession); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if got, err := repo.GetSession(ctx, oldSession.TokenHash, now); err != nil || got.DeviceID != oldDeviceID {
		t.Fatalf("read session: %+v err=%v", got, err)
	}

	recovery := RecoveryChallenge{ID: testOpaqueID(t), AccountID: accountID, DeviceID: newDeviceID, SigningKey: bytesOf(90, 6), Value: bytesOf(32, 7), ExpiresAt: now.Add(5 * time.Minute)}
	if err := repo.CreateRecoveryChallenge(ctx, recovery); err != nil {
		t.Fatalf("create recovery challenge: %v", err)
	}
	if got, err := repo.GetRecoveryChallenge(ctx, recovery.ID); err != nil || got.DeviceID != newDeviceID {
		t.Fatalf("read recovery challenge: %+v err=%v", got, err)
	}
	newDevice := Device{ID: newDeviceID, AccountID: accountID, SigningKey: recovery.SigningKey, CreatedAt: now}
	newSession := makeSession(accountID, newDeviceID, now)
	if err := repo.CompleteRecovery(ctx, recovery.ID, newDevice, newSession, now); err != nil {
		t.Fatalf("complete account recovery: %v", err)
	}
	if _, err := repo.GetSession(ctx, oldSession.TokenHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old device session must be revoked after recovery, got %v", err)
	}
	if _, err := repo.FindDevice(ctx, account.Username, oldDeviceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old device must be revoked after recovery, got %v", err)
	}
	if got, err := repo.GetSession(ctx, newSession.TokenHash, now); err != nil || got.DeviceID != newDeviceID {
		t.Fatalf("new recovery session unavailable: %+v err=%v", got, err)
	}

	receiver := Account{ID: accountTwoID, Username: "keeltest_" + strings.ToLower(accountTwoID[:10]), IdentityPublicKey: bytesOf(96, 8), CreatedAt: now}
	if err := repo.CreateAccount(ctx, receiver, Device{ID: receiverDeviceID, AccountID: accountTwoID, SigningKey: bytesOf(90, 9), CreatedAt: now}); err != nil {
		t.Fatalf("create recipient account: %v", err)
	}
	message := Message{
		ID: testOpaqueID(t), SenderAccountID: accountID, SenderDeviceID: newDeviceID,
		RecipientAccountID: accountTwoID, RecipientDeviceID: receiverDeviceID,
		Ciphertext: []byte{0x01, 0x02, 0x03}, Signature: bytesOf(64, 10),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := repo.CreateMessage(ctx, message); err != nil {
		t.Fatalf("store opaque ciphertext message: %v", err)
	}
	messages, err := repo.ListMessages(ctx, accountTwoID, receiverDeviceID, now, 100)
	if err != nil || len(messages) != 1 || string(messages[0].Ciphertext) != string(message.Ciphertext) {
		t.Fatalf("read recipient mailbox: messages=%+v err=%v", messages, err)
	}
	if err := repo.AckMessage(ctx, accountID, newDeviceID, message.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sender must not acknowledge recipient mailbox item, got %v", err)
	}
	if err := repo.AckMessage(ctx, accountTwoID, receiverDeviceID, message.ID); err != nil {
		t.Fatalf("ack recipient message: %v", err)
	}
	if err := repo.RevokeDevice(ctx, accountTwoID, receiverDeviceID, now); err != nil {
		t.Fatalf("revoke recipient device: %v", err)
	}
	if err := repo.CreateMessage(ctx, message); !errors.Is(err, ErrNotFound) {
		t.Fatalf("message to revoked device must be rejected, got %v", err)
	}

	expiredSession := makeSession(accountID, newDeviceID, now.Add(-2*time.Hour))
	expiredSession.ExpiresAt = now.Add(-time.Hour)
	if err := repo.CreateSession(ctx, expiredSession); err != nil {
		t.Fatalf("create expired session for prune test: %v", err)
	}
	stats, err := repo.PruneExpired(ctx, now)
	if err != nil || stats.Sessions < 1 {
		t.Fatalf("prune expired rows: stats=%+v err=%v", stats, err)
	}
}

func testOpaqueID(t *testing.T) string {
	t.Helper()
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(value[:])
}

func bytesOf(length int, seed byte) []byte {
	value := make([]byte, length)
	for i := range value {
		value[i] = seed + byte(i%13)
	}
	return value
}

func makeSession(accountID, deviceID string, createdAt time.Time) Session {
	secret := []byte(accountID + ":" + deviceID + ":" + createdAt.Format(time.RFC3339Nano))
	return Session{TokenHash: sha256.Sum256(secret), AccountID: accountID, DeviceID: deviceID,
		CreatedAt: createdAt, ExpiresAt: createdAt.Add(15 * time.Minute)}
}
