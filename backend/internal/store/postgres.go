package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SQL is the durable, multi-instance Store implementation for PostgreSQL.
// The caller owns the database connection pool and must configure TLS,
// connection limits, statement timeouts, and credentials before constructing it.
//
// SQL intentionally depends on database/sql rather than a particular driver.
// This keeps the repository testable with a scripted driver and lets deployment
// choose a maintained PostgreSQL driver compatible with its Go toolchain.
type SQL struct {
	db *sql.DB
}

func NewSQL(db *sql.DB) (*SQL, error) {
	if db == nil {
		return nil, errors.New("nil SQL database")
	}
	return &SQL{db: db}, nil
}

// Ping verifies that the configured database is reachable.
func (s *SQL) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("SQL store is not initialized")
	}
	return s.db.PingContext(ctx)
}

// DB returns the underlying pool for health instrumentation and orderly
// shutdown. Callers must not mutate schema through this handle outside the
// migration system.
func (s *SQL) DB() *sql.DB { return s.db }

func (s *SQL) CreateAccount(ctx context.Context, account Account, device Device) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO accounts (id, username, identity_public_key, root_signing_public_key, created_at) VALUES ($1, $2, $3, $4, $5)`,
			account.ID, account.Username, account.IdentityPublicKey, nullableBytes(account.RootSigningPublicKey), account.CreatedAt.UTC()); err != nil {
			return mapSQLError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO devices (id, account_id, signing_public_key, created_at) VALUES ($1, $2, $3, $4)`,
			device.ID, account.ID, device.SigningKey, device.CreatedAt.UTC()); err != nil {
			return mapSQLError(err)
		}
		return nil
	})
}

func (s *SQL) AddDevice(ctx context.Context, accountID string, device Device) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO devices (id, account_id, signing_public_key, created_at) VALUES ($1, $2, $3, $4)`,
		device.ID, accountID, device.SigningKey, device.CreatedAt.UTC())
	return mapSQLError(err)
}

func (s *SQL) GetAccountIdentityKey(ctx context.Context, accountID string) ([]byte, error) {
	var key []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT identity_public_key FROM accounts WHERE id = $1 AND disabled_at IS NULL`, accountID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLError(err)
	}
	return append([]byte(nil), key...), nil
}

func (s *SQL) GetAccountRootSigningPublicKey(ctx context.Context, accountID string) ([]byte, error) {
	var key []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT root_signing_public_key FROM accounts WHERE id = $1 AND disabled_at IS NULL AND root_signing_public_key IS NOT NULL`, accountID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLError(err)
	}
	if len(key) != 32 {
		return nil, ErrNotFound
	}
	return append([]byte(nil), key...), nil
}

// SaveRecoveryEnvelope stores the next encrypted recovery envelope version.
// The account row lock serializes concurrent rotation attempts; only ciphertext
// and public KDF metadata are persisted. The root private seed and recovery
// secret are never accepted by this repository.
func (s *SQL) SaveRecoveryEnvelope(ctx context.Context, envelope RecoveryEnvelope) error {
	if err := validateRecoveryEnvelope(envelope); err != nil {
		return err
	}
	if len(envelope.RootSignature) != 64 {
		return errors.New("new recovery envelopes require a 64-byte root signature")
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var rootPublicKey []byte
		err := tx.QueryRowContext(ctx,
			`SELECT root_signing_public_key FROM accounts WHERE id = $1 AND disabled_at IS NULL FOR UPDATE`, envelope.AccountID).Scan(&rootPublicKey)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && len(rootPublicKey) != 32) {
			return ErrNotFound
		}
		if err != nil {
			return mapSQLError(err)
		}
		var latestVersion int
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(key_version), 0) FROM account_recovery_envelopes WHERE account_id = $1`, envelope.AccountID).Scan(&latestVersion); err != nil {
			return mapSQLError(err)
		}
		if envelope.KeyVersion != latestVersion+1 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE account_recovery_envelopes SET retired_at = $2 WHERE account_id = $1 AND retired_at IS NULL`,
			envelope.AccountID, envelope.CreatedAt.UTC()); err != nil {
			return mapSQLError(err)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO account_recovery_envelopes
			 (account_id, key_version, envelope_suite, kdf_suite, kdf_parameters, kdf_salt, nonce, wrapped_root_key, root_signature, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			envelope.AccountID, envelope.KeyVersion, envelope.EnvelopeSuite, envelope.KDFSuite,
			envelope.KDFParameters, envelope.Salt, envelope.Nonce, envelope.Ciphertext, envelope.RootSignature, envelope.CreatedAt.UTC())
		return mapSQLError(err)
	})
}

// GetActiveRecoveryEnvelope returns only the current client-encrypted envelope.
func (s *SQL) GetActiveRecoveryEnvelope(ctx context.Context, accountID string) (RecoveryEnvelope, error) {
	var envelope RecoveryEnvelope
	var retiredAt sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT account_id, key_version, envelope_suite, kdf_suite, kdf_parameters, kdf_salt, nonce, wrapped_root_key, root_signature, created_at, retired_at
		 FROM account_recovery_envelopes WHERE account_id = $1 AND retired_at IS NULL`, accountID).
		Scan(&envelope.AccountID, &envelope.KeyVersion, &envelope.EnvelopeSuite, &envelope.KDFSuite,
			&envelope.KDFParameters, &envelope.Salt, &envelope.Nonce, &envelope.Ciphertext, &envelope.RootSignature, &envelope.CreatedAt, &retiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RecoveryEnvelope{}, ErrNotFound
	}
	if err != nil {
		return RecoveryEnvelope{}, mapSQLError(err)
	}
	if retiredAt.Valid {
		value := retiredAt.Time
		envelope.RetiredAt = &value
	}
	envelope = cloneRecoveryEnvelope(envelope)
	if err := validateRecoveryEnvelope(envelope); err != nil {
		return RecoveryEnvelope{}, errors.New("database returned malformed recovery envelope")
	}
	return envelope, nil
}

func (s *SQL) FindAccountIdentity(ctx context.Context, identifier string) (string, []byte, error) {
	var accountID string
	var key []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT id, identity_public_key FROM accounts
		 WHERE (id = $1 OR lower(username) = lower($1)) AND disabled_at IS NULL`, identifier).
		Scan(&accountID, &key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	if err != nil {
		return "", nil, mapSQLError(err)
	}
	return accountID, append([]byte(nil), key...), nil
}

func (s *SQL) ListDevices(ctx context.Context, accountID string) ([]Device, error) {
	var exists bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1)`, accountID).Scan(&exists); err != nil {
		return nil, mapSQLError(err)
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, account_id, created_at, revoked_at FROM devices WHERE account_id = $1 ORDER BY created_at, id`, accountID)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	devices := make([]Device, 0)
	for rows.Next() {
		var d Device
		var revoked sql.NullTime
		if err := rows.Scan(&d.ID, &d.AccountID, &d.CreatedAt, &revoked); err != nil {
			return nil, mapSQLError(err)
		}
		if revoked.Valid {
			t := revoked.Time
			d.RevokedAt = &t
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLError(err)
	}
	return devices, nil
}

func (s *SQL) FindDevice(ctx context.Context, identifier, deviceID string) (Device, error) {
	var d Device
	var revoked sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT d.id, d.account_id, d.signing_public_key, d.created_at, d.revoked_at
		 FROM devices d JOIN accounts a ON a.id = d.account_id
		 WHERE (a.id = $1 OR lower(a.username) = lower($1))
		   AND d.id = $2 AND d.revoked_at IS NULL AND a.disabled_at IS NULL`,
		identifier, deviceID).Scan(&d.ID, &d.AccountID, &d.SigningKey, &d.CreatedAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	if err != nil {
		return Device{}, mapSQLError(err)
	}
	if revoked.Valid {
		t := revoked.Time
		d.RevokedAt = &t
	}
	d.SigningKey = append([]byte(nil), d.SigningKey...)
	return d, nil
}

func (s *SQL) CreateChallenge(ctx context.Context, challenge Challenge) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_challenges (id, account_id, device_id, value, expires_at, used_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		challenge.ID, challenge.AccountID, challenge.DeviceID, challenge.Value, challenge.ExpiresAt.UTC(), nullableTime(challenge.UsedAt))
	return mapSQLError(err)
}

func (s *SQL) GetChallenge(ctx context.Context, id string) (Challenge, error) {
	var c Challenge
	var used sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT id, account_id, device_id, value, expires_at, used_at FROM auth_challenges WHERE id = $1`, id).
		Scan(&c.ID, &c.AccountID, &c.DeviceID, &c.Value, &c.ExpiresAt, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return Challenge{}, ErrNotFound
	}
	if err != nil {
		return Challenge{}, mapSQLError(err)
	}
	if used.Valid {
		t := used.Time
		c.UsedAt = &t
	}
	c.Value = append([]byte(nil), c.Value...)
	return c, nil
}

func (s *SQL) ConsumeChallenge(ctx context.Context, id string, now time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE auth_challenges SET used_at = $2 WHERE id = $1 AND used_at IS NULL AND expires_at > $2`, id, now.UTC())
	if err != nil {
		return mapSQLError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		var exists bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM auth_challenges WHERE id = $1)`, id).Scan(&exists); err != nil {
			return mapSQLError(err)
		}
		if !exists {
			return ErrNotFound
		}
		return ErrUsed
	}
	return nil
}

func (s *SQL) CreateRecoveryChallenge(ctx context.Context, challenge RecoveryChallenge) error {
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO account_recovery_challenges
		 (id, account_id, proposed_device_id, signing_public_key, value, expires_at, used_at)
		 SELECT $1, a.id, $3, $4, $5, $6, $7 FROM accounts a
		 WHERE a.id = $2 AND a.disabled_at IS NULL`,
		challenge.ID, challenge.AccountID, challenge.DeviceID, challenge.SigningKey,
		challenge.Value, challenge.ExpiresAt.UTC(), nullableTime(challenge.UsedAt))
	if err != nil {
		return mapSQLError(err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *SQL) GetRecoveryChallenge(ctx context.Context, id string) (RecoveryChallenge, error) {
	var challenge RecoveryChallenge
	var used sql.NullTime
	err := s.db.QueryRowContext(ctx,
		`SELECT id, account_id, proposed_device_id, signing_public_key, value, expires_at, used_at
		 FROM account_recovery_challenges WHERE id = $1`, id).
		Scan(&challenge.ID, &challenge.AccountID, &challenge.DeviceID, &challenge.SigningKey,
			&challenge.Value, &challenge.ExpiresAt, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return RecoveryChallenge{}, ErrNotFound
	}
	if err != nil {
		return RecoveryChallenge{}, mapSQLError(err)
	}
	if used.Valid {
		t := used.Time
		challenge.UsedAt = &t
	}
	challenge.SigningKey = append([]byte(nil), challenge.SigningKey...)
	challenge.Value = append([]byte(nil), challenge.Value...)
	return challenge, nil
}

// CompleteRecovery atomically consumes a recovery challenge, enrolls exactly
// the device whose public key was bound to it, and creates that device's
// session. The caller must verify the account-identity signature first.
func (s *SQL) CompleteRecovery(ctx context.Context, challengeID string, device Device, session Session, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var accountID, deviceID string
		var signingKey []byte
		err := tx.QueryRowContext(ctx,
			`SELECT c.account_id, c.proposed_device_id, c.signing_public_key
			 FROM account_recovery_challenges c
			 JOIN accounts a ON a.id = c.account_id AND a.disabled_at IS NULL
			 WHERE c.id = $1 AND c.used_at IS NULL AND c.expires_at > $2
			 FOR UPDATE OF c, a`, challengeID, now.UTC()).
			Scan(&accountID, &deviceID, &signingKey)
		if errors.Is(err, sql.ErrNoRows) {
			var exists bool
			if checkErr := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM account_recovery_challenges WHERE id = $1)`, challengeID).Scan(&exists); checkErr != nil {
				return mapSQLError(checkErr)
			}
			if exists {
				return ErrUsed
			}
			return ErrNotFound
		}
		if err != nil {
			return mapSQLError(err)
		}
		if device.AccountID != accountID || device.ID != deviceID || !equalPublicBytes(device.SigningKey, signingKey) ||
			session.AccountID != accountID || session.DeviceID != deviceID || session.TokenHash == ([32]byte{}) || !now.Before(session.ExpiresAt) {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE account_recovery_challenges SET used_at = $2 WHERE id = $1 AND used_at IS NULL`, challengeID, now.UTC()); err != nil {
			return mapSQLError(err)
		}
		// With no previously trusted device available to approve the recovery,
		// revoke the old device set before issuing a new session. Other devices
		// can be re-linked later from the recovered, trusted device.
		if _, err := tx.ExecContext(ctx,
			`UPDATE devices SET revoked_at = $2 WHERE account_id = $1 AND revoked_at IS NULL`, accountID, now.UTC()); err != nil {
			return mapSQLError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO devices (id, account_id, signing_public_key, created_at) VALUES ($1, $2, $3, $4)`,
			device.ID, device.AccountID, device.SigningKey, device.CreatedAt.UTC()); err != nil {
			return mapSQLError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (token_hash, account_id, device_id, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)`,
			session.TokenHash[:], session.AccountID, session.DeviceID, session.CreatedAt.UTC(), session.ExpiresAt.UTC()); err != nil {
			return mapSQLError(err)
		}
		return nil
	})
}

func (s *SQL) CreateSession(ctx context.Context, session Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, account_id, device_id, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		session.TokenHash[:], session.AccountID, session.DeviceID, session.CreatedAt.UTC(), session.ExpiresAt.UTC())
	return mapSQLError(err)
}

func (s *SQL) GetSession(ctx context.Context, hash [32]byte, now time.Time) (Session, error) {
	var session Session
	var storedHash []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT s.token_hash, s.account_id, s.device_id, s.created_at, s.expires_at
		 FROM sessions s
		 JOIN devices d ON d.id = s.device_id AND d.account_id = s.account_id
		 JOIN accounts a ON a.id = s.account_id
		 WHERE s.token_hash = $1 AND s.expires_at > $2
		   AND d.revoked_at IS NULL AND a.disabled_at IS NULL`, hash[:], now.UTC()).
		Scan(&storedHash, &session.AccountID, &session.DeviceID, &session.CreatedAt, &session.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, mapSQLError(err)
	}
	if len(storedHash) != len(session.TokenHash) {
		return Session{}, errors.New("database returned malformed session token hash")
	}
	copy(session.TokenHash[:], storedHash)
	return session, nil
}

func (s *SQL) RevokeDevice(ctx context.Context, accountID, deviceID string, now time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE devices SET revoked_at = COALESCE(revoked_at, $3) WHERE account_id = $1 AND id = $2`,
		accountID, deviceID, now.UTC())
	if err != nil {
		return mapSQLError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *SQL) CreateMessage(ctx context.Context, message Message) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		// Lock both device and account rows in a stable order. This closes the
		// race where a recipient device is revoked (or an account disabled)
		// between an active-device check and mailbox insertion.
		rows, err := tx.QueryContext(ctx,
			`SELECT d.account_id, d.id, d.revoked_at, a.disabled_at
			 FROM devices d JOIN accounts a ON a.id = d.account_id
			 WHERE (d.account_id = $1 AND d.id = $2) OR (d.account_id = $3 AND d.id = $4)
			 ORDER BY d.account_id, d.id
			 FOR SHARE OF d, a`,
			message.SenderAccountID, message.SenderDeviceID, message.RecipientAccountID, message.RecipientDeviceID)
		if err != nil {
			return mapSQLError(err)
		}
		active := make(map[string]bool, 2)
		for rows.Next() {
			var accountID, deviceID string
			var revokedAt, disabledAt sql.NullTime
			if err := rows.Scan(&accountID, &deviceID, &revokedAt, &disabledAt); err != nil {
				_ = rows.Close()
				return mapSQLError(err)
			}
			active[accountID+"\x00"+deviceID] = !revokedAt.Valid && !disabledAt.Valid
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return mapSQLError(err)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if !active[message.SenderAccountID+"\x00"+message.SenderDeviceID] || !active[message.RecipientAccountID+"\x00"+message.RecipientDeviceID] {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO mailbox_messages
			 (message_id, sender_account_id, sender_device_id, recipient_account_id, recipient_device_id, ciphertext, sender_signature, created_at, expires_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			message.ID, message.SenderAccountID, message.SenderDeviceID,
			message.RecipientAccountID, message.RecipientDeviceID,
			message.Ciphertext, message.Signature, message.CreatedAt.UTC(), message.ExpiresAt.UTC())
		return mapSQLError(err)
	})
}

func (s *SQL) ListMessages(ctx context.Context, accountID, deviceID string, now time.Time, limit int) ([]Message, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT message_id, sender_account_id, sender_device_id, recipient_account_id, recipient_device_id,
		        ciphertext, sender_signature, created_at, expires_at
		 FROM mailbox_messages
		 WHERE recipient_account_id = $1 AND recipient_device_id = $2 AND expires_at > $3
		 ORDER BY created_at, message_id LIMIT $4`, accountID, deviceID, now.UTC(), limit)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	messages := make([]Message, 0)
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.SenderAccountID, &m.SenderDeviceID,
			&m.RecipientAccountID, &m.RecipientDeviceID, &m.Ciphertext,
			&m.Signature, &m.CreatedAt, &m.ExpiresAt); err != nil {
			return nil, mapSQLError(err)
		}
		m.Ciphertext = append([]byte(nil), m.Ciphertext...)
		m.Signature = append([]byte(nil), m.Signature...)
		messages = append(messages, m)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLError(err)
	}
	return messages, nil
}

func (s *SQL) AckMessage(ctx context.Context, accountID, deviceID, messageID string) error {
	result, err := s.db.ExecContext(ctx,
		`DELETE FROM mailbox_messages WHERE message_id = $1 AND recipient_account_id = $2 AND recipient_device_id = $3`,
		messageID, accountID, deviceID)
	if err != nil {
		return mapSQLError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *SQL) inTx(ctx context.Context, action func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return mapSQLError(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := action(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func nullableTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC()
}

// mapSQLError maps SQLSTATE values without importing a driver-specific error
// type. PostgreSQL drivers commonly expose SQLState() string on server errors.
func mapSQLError(err error) error {
	if err == nil {
		return nil
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %v", ErrConflict, err)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: %v", ErrNotFound, err)
		}
	}
	return err
}

var _ Store = (*SQL)(nil)

// PruneStats reports retention cleanup performed by PruneExpired. Challenge
// records are retained for one day after use (or expiry) to keep a short audit
// window while preventing unbounded growth.
type PruneStats struct {
	Messages           int64
	Sessions           int64
	Challenges         int64
	RecoveryChallenges int64
}

// PruneExpired removes expired mailbox messages and sessions. Used or expired
// authentication/recovery challenges are kept for a 24-hour audit window, then
// removed. Call it from a bounded maintenance worker, not on every API request.
func (s *SQL) PruneExpired(ctx context.Context, now time.Time) (PruneStats, error) {
	var stats PruneStats
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM mailbox_messages WHERE expires_at <= $1`, now.UTC())
		if err != nil {
			return mapSQLError(err)
		}
		stats.Messages, err = result.RowsAffected()
		if err != nil {
			return err
		}

		result, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now.UTC())
		if err != nil {
			return mapSQLError(err)
		}
		stats.Sessions, err = result.RowsAffected()
		if err != nil {
			return err
		}

		result, err = tx.ExecContext(ctx,
			`DELETE FROM auth_challenges
			 WHERE (used_at IS NOT NULL AND used_at <= ($1::timestamptz - INTERVAL '24 hours'))
			    OR (used_at IS NULL AND expires_at <= ($1::timestamptz - INTERVAL '24 hours'))`, now.UTC())
		if err != nil {
			return mapSQLError(err)
		}
		stats.Challenges, err = result.RowsAffected()
		if err != nil {
			return err
		}

		result, err = tx.ExecContext(ctx,
			`DELETE FROM account_recovery_challenges
			 WHERE (used_at IS NOT NULL AND used_at <= ($1::timestamptz - INTERVAL '24 hours'))
			    OR (used_at IS NULL AND expires_at <= ($1::timestamptz - INTERVAL '24 hours'))`, now.UTC())
		if err != nil {
			return mapSQLError(err)
		}
		stats.RecoveryChallenges, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return PruneStats{}, err
	}
	return stats, nil
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}
