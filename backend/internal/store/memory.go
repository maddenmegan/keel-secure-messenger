package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// Memory is an ephemeral development/test store. It is intentionally not suitable
// for production: data is lost on restart and multiple instances do not share state.
type Memory struct {
	mu                 sync.RWMutex
	accounts           map[string]Account
	usernames          map[string]string
	devices            map[string]Device
	challenges         map[string]Challenge
	recoveryChallenges map[string]RecoveryChallenge
	recoveryEnvelopes  map[string][]RecoveryEnvelope
	sessions           map[[32]byte]Session
	messages           map[string]Message
}

func NewMemory() *Memory {
	return &Memory{
		accounts:           make(map[string]Account),
		usernames:          make(map[string]string),
		devices:            make(map[string]Device),
		challenges:         make(map[string]Challenge),
		recoveryChallenges: make(map[string]RecoveryChallenge),
		recoveryEnvelopes:  make(map[string][]RecoveryEnvelope),
		sessions:           make(map[[32]byte]Session),
		messages:           make(map[string]Message),
	}
}

func (m *Memory) FindAccountIdentity(_ context.Context, identifier string) (string, []byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	accountID := identifier
	if id, ok := m.usernames[strings.ToLower(identifier)]; ok {
		accountID = id
	}
	account, ok := m.accounts[accountID]
	if !ok || len(account.IdentityPublicKey) == 0 {
		return "", nil, ErrNotFound
	}
	return account.ID, append([]byte(nil), account.IdentityPublicKey...), nil
}

func (m *Memory) GetAccountRootSigningPublicKey(_ context.Context, accountID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	account, ok := m.accounts[accountID]
	if !ok || len(account.RootSigningPublicKey) != 32 {
		return nil, ErrNotFound
	}
	return append([]byte(nil), account.RootSigningPublicKey...), nil
}

// SaveRecoveryEnvelope atomically retires the previous active envelope and
// stores the next monotonically versioned client-encrypted envelope.
func (m *Memory) SaveRecoveryEnvelope(_ context.Context, envelope RecoveryEnvelope) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	account, ok := m.accounts[envelope.AccountID]
	if !ok || len(account.RootSigningPublicKey) != 32 {
		return ErrNotFound
	}
	if err := validateRecoveryEnvelope(envelope); err != nil {
		return err
	}
	if len(envelope.RootSignature) != 64 {
		return errors.New("new recovery envelopes require a 64-byte root signature")
	}
	versions := m.recoveryEnvelopes[envelope.AccountID]
	wantVersion := 1
	if len(versions) > 0 {
		last := versions[len(versions)-1]
		wantVersion = last.KeyVersion + 1
		if envelope.CreatedAt.Before(last.CreatedAt) {
			return errors.New("recovery envelope timestamp moved backwards")
		}
	}
	if envelope.KeyVersion != wantVersion {
		return ErrConflict
	}
	for i := range versions {
		if versions[i].RetiredAt == nil {
			retired := envelope.CreatedAt.UTC()
			versions[i].RetiredAt = &retired
		}
	}
	envelope = cloneRecoveryEnvelope(envelope)
	versions = append(versions, envelope)
	m.recoveryEnvelopes[envelope.AccountID] = versions
	return nil
}

func (m *Memory) GetActiveRecoveryEnvelope(_ context.Context, accountID string) (RecoveryEnvelope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	account, ok := m.accounts[accountID]
	if !ok || len(account.RootSigningPublicKey) != 32 {
		return RecoveryEnvelope{}, ErrNotFound
	}
	var active *RecoveryEnvelope
	for i := range m.recoveryEnvelopes[accountID] {
		item := &m.recoveryEnvelopes[accountID][i]
		if item.RetiredAt == nil {
			if active != nil {
				return RecoveryEnvelope{}, errors.New("multiple active recovery envelopes")
			}
			active = item
		}
	}
	if active == nil {
		return RecoveryEnvelope{}, ErrNotFound
	}
	return cloneRecoveryEnvelope(*active), nil
}

func cloneRecoveryEnvelope(value RecoveryEnvelope) RecoveryEnvelope {
	value.KDFParameters = append([]byte(nil), value.KDFParameters...)
	value.Salt = append([]byte(nil), value.Salt...)
	value.Nonce = append([]byte(nil), value.Nonce...)
	value.Ciphertext = append([]byte(nil), value.Ciphertext...)
	value.RootSignature = append([]byte(nil), value.RootSignature...)
	value.RetiredAt = cloneTime(value.RetiredAt)
	return value
}

func validateRecoveryEnvelope(value RecoveryEnvelope) error {
	if value.AccountID == "" || value.KeyVersion < 1 || value.EnvelopeSuite != "AES-256-GCM" || value.KDFSuite != "HKDF-SHA-256" {
		return errors.New("invalid recovery envelope metadata")
	}
	if len(value.KDFParameters) == 0 || len(value.KDFParameters) > 1024 {
		return errors.New("invalid recovery envelope KDF parameters")
	}
	var params struct {
		FormatVersion int    `json:"format_version"`
		HKDFInfo      string `json:"hkdf_info"`
	}
	decoder := json.NewDecoder(bytes.NewReader(value.KDFParameters))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil || params.FormatVersion != 1 || params.HKDFInfo != "KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1" {
		return errors.New("invalid recovery envelope KDF parameters")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("invalid recovery envelope KDF parameters")
	}
	if len(value.Salt) != 32 || len(value.Nonce) != 12 || len(value.Ciphertext) != 89 || value.CreatedAt.IsZero() {
		return errors.New("invalid recovery envelope cryptographic fields")
	}
	if len(value.RootSignature) != 0 && len(value.RootSignature) != 64 {
		return errors.New("invalid recovery envelope root signature")
	}
	// New signed envelopes use a canonical JSON byte representation. Legacy
	// unsigned snapshots may contain the whitespace-normalized JSONB form and
	// remain loadable, but the restore API refuses to release them as verified.
	if len(value.RootSignature) == 64 {
		canonical, err := json.Marshal(params)
		if err != nil || !bytes.Equal(canonical, value.KDFParameters) {
			return errors.New("signed recovery envelope KDF parameters are not canonical")
		}
	}
	if value.RetiredAt != nil && value.RetiredAt.Before(value.CreatedAt) {
		return errors.New("invalid recovery envelope retirement timestamp")
	}
	return nil
}

func (m *Memory) CreateRecoveryChallenge(_ context.Context, challenge RecoveryChallenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.accounts[challenge.AccountID]; !ok {
		return ErrNotFound
	}
	if challenge.ID == "" || challenge.DeviceID == "" || len(challenge.SigningKey) < 80 || len(challenge.SigningKey) > 256 || len(challenge.Value) != 32 || challenge.ExpiresAt.IsZero() {
		return errors.New("invalid recovery challenge")
	}
	if _, exists := m.recoveryChallenges[challenge.ID]; exists {
		return ErrConflict
	}
	challenge.SigningKey = append([]byte(nil), challenge.SigningKey...)
	challenge.Value = append([]byte(nil), challenge.Value...)
	challenge.UsedAt = cloneTime(challenge.UsedAt)
	m.recoveryChallenges[challenge.ID] = challenge
	return nil
}

func (m *Memory) GetRecoveryChallenge(_ context.Context, id string) (RecoveryChallenge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	challenge, ok := m.recoveryChallenges[id]
	if !ok {
		return RecoveryChallenge{}, ErrNotFound
	}
	challenge.SigningKey = append([]byte(nil), challenge.SigningKey...)
	challenge.Value = append([]byte(nil), challenge.Value...)
	challenge.UsedAt = cloneTime(challenge.UsedAt)
	return challenge, nil
}

// CompleteRecovery consumes the challenge and creates the new device and
// session as one atomic in-memory operation. Production implementations must
// preserve the same transaction boundary in the database.
func (m *Memory) CompleteRecovery(_ context.Context, challengeID string, device Device, session Session, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	challenge, ok := m.recoveryChallenges[challengeID]
	if !ok {
		return ErrNotFound
	}
	if challenge.UsedAt != nil || !now.Before(challenge.ExpiresAt) {
		return ErrUsed
	}
	if device.ID != challenge.DeviceID || device.AccountID != challenge.AccountID || !equalPublicBytes(device.SigningKey, challenge.SigningKey) {
		return ErrNotFound
	}
	if session.AccountID != device.AccountID || session.DeviceID != device.ID || session.TokenHash == ([32]byte{}) || !now.Before(session.ExpiresAt) {
		return errors.New("invalid recovery session")
	}
	if _, exists := m.devices[device.ID]; exists {
		return ErrConflict
	}
	if _, exists := m.sessions[session.TokenHash]; exists {
		return ErrConflict
	}
	usedAt := now.UTC()
	challenge.UsedAt = &usedAt
	m.recoveryChallenges[challengeID] = challenge
	// Recovery means the previously trusted device set can no longer be
	// confirmed. Revoke all old devices by default; users may re-link devices
	// they still control from the newly recovered device.
	for id, existing := range m.devices {
		if existing.AccountID == device.AccountID && existing.RevokedAt == nil {
			revokedAt := usedAt
			existing.RevokedAt = &revokedAt
			m.devices[id] = existing
		}
	}
	device.SigningKey = append([]byte(nil), device.SigningKey...)
	m.devices[device.ID] = device
	m.sessions[session.TokenHash] = session
	return nil
}

func equalPublicBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func (m *Memory) CreateAccount(_ context.Context, account Account, device Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	username := strings.ToLower(account.Username)
	if _, exists := m.usernames[username]; exists {
		return ErrConflict
	}
	if _, exists := m.accounts[account.ID]; exists {
		return ErrConflict
	}
	if _, exists := m.devices[device.ID]; exists {
		return ErrConflict
	}
	if len(account.RootSigningPublicKey) != 0 && len(account.RootSigningPublicKey) != 32 {
		return errors.New("account root signing public key must be 32 bytes when present")
	}
	account.IdentityPublicKey = append([]byte(nil), account.IdentityPublicKey...)
	account.RootSigningPublicKey = append([]byte(nil), account.RootSigningPublicKey...)
	m.accounts[account.ID] = account
	m.usernames[username] = account.ID
	device.SigningKey = append([]byte(nil), device.SigningKey...)
	m.devices[device.ID] = device
	return nil
}

func (m *Memory) AddDevice(_ context.Context, accountID string, device Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.accounts[accountID]; !ok {
		return ErrNotFound
	}
	if device.AccountID != accountID {
		return ErrNotFound
	}
	if _, exists := m.devices[device.ID]; exists {
		return ErrConflict
	}
	device.SigningKey = append([]byte(nil), device.SigningKey...)
	m.devices[device.ID] = device
	return nil
}

func (m *Memory) GetAccountIdentityKey(_ context.Context, accountID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	account, ok := m.accounts[accountID]
	if !ok || len(account.IdentityPublicKey) == 0 {
		return nil, ErrNotFound
	}
	return append([]byte(nil), account.IdentityPublicKey...), nil
}

func (m *Memory) ListDevices(_ context.Context, accountID string) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.accounts[accountID]; !ok {
		return nil, ErrNotFound
	}
	result := make([]Device, 0)
	for _, device := range m.devices {
		if device.AccountID == accountID {
			copyDevice := device
			copyDevice.SigningKey = nil
			result = append(result, copyDevice)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	return result, nil
}

func (m *Memory) FindDevice(_ context.Context, identifier, deviceID string) (Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	accountID := identifier
	if id, ok := m.usernames[strings.ToLower(identifier)]; ok {
		accountID = id
	}
	device, ok := m.devices[deviceID]
	if !ok || device.AccountID != accountID || device.RevokedAt != nil {
		return Device{}, ErrNotFound
	}
	device.SigningKey = append([]byte(nil), device.SigningKey...)
	return device, nil
}

func (m *Memory) CreateChallenge(_ context.Context, challenge Challenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, existing := range m.challenges {
		if existing.UsedAt != nil || time.Now().After(existing.ExpiresAt) {
			delete(m.challenges, id)
		}
	}
	if _, exists := m.challenges[challenge.ID]; exists {
		return ErrConflict
	}
	challenge.Value = append([]byte(nil), challenge.Value...)
	m.challenges[challenge.ID] = challenge
	return nil
}

func (m *Memory) GetChallenge(_ context.Context, id string) (Challenge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	challenge, ok := m.challenges[id]
	if !ok {
		return Challenge{}, ErrNotFound
	}
	challenge.Value = append([]byte(nil), challenge.Value...)
	return challenge, nil
}

func (m *Memory) ConsumeChallenge(_ context.Context, id string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	challenge, ok := m.challenges[id]
	if !ok {
		return ErrNotFound
	}
	if challenge.UsedAt != nil || !now.Before(challenge.ExpiresAt) {
		return ErrUsed
	}
	challenge.UsedAt = &now
	m.challenges[id] = challenge
	return nil
}

func (m *Memory) CreateSession(_ context.Context, session Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for hash, existing := range m.sessions {
		if !time.Now().Before(existing.ExpiresAt) {
			delete(m.sessions, hash)
		}
	}
	m.sessions[session.TokenHash] = session
	return nil
}

func (m *Memory) GetSession(_ context.Context, hash [32]byte, now time.Time) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[hash]
	if !ok {
		return Session{}, ErrNotFound
	}
	if !now.Before(session.ExpiresAt) {
		delete(m.sessions, hash)
		return Session{}, ErrNotFound
	}
	device, ok := m.devices[session.DeviceID]
	if !ok || device.AccountID != session.AccountID || device.RevokedAt != nil {
		delete(m.sessions, hash)
		return Session{}, ErrNotFound
	}
	return session, nil
}

func (m *Memory) RevokeDevice(_ context.Context, accountID, deviceID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	device, ok := m.devices[deviceID]
	if !ok || device.AccountID != accountID {
		return ErrNotFound
	}
	if device.RevokedAt == nil {
		device.RevokedAt = &now
		m.devices[deviceID] = device
	}
	return nil
}

func (m *Memory) CreateMessage(_ context.Context, message Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.messages[message.ID]; exists {
		return ErrConflict
	}
	recipient, ok := m.devices[message.RecipientDeviceID]
	if !ok || recipient.AccountID != message.RecipientAccountID || recipient.RevokedAt != nil {
		return ErrNotFound
	}
	message.Ciphertext = append([]byte(nil), message.Ciphertext...)
	message.Signature = append([]byte(nil), message.Signature...)
	m.messages[message.ID] = message
	return nil
}

func (m *Memory) ListMessages(_ context.Context, accountID, deviceID string, now time.Time, limit int) ([]Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]Message, 0)
	for id, message := range m.messages {
		if !now.Before(message.ExpiresAt) {
			delete(m.messages, id)
			continue
		}
		if message.RecipientAccountID == accountID && message.RecipientDeviceID == deviceID {
			copyMessage := message
			copyMessage.Ciphertext = append([]byte(nil), message.Ciphertext...)
			copyMessage.Signature = append([]byte(nil), message.Signature...)
			result = append(result, copyMessage)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].CreatedAt.Equal(result[j].CreatedAt) {
			return result[i].ID < result[j].ID
		}
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func (m *Memory) AckMessage(_ context.Context, accountID, deviceID, messageID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	message, ok := m.messages[messageID]
	if !ok || message.RecipientAccountID != accountID || message.RecipientDeviceID != deviceID {
		return ErrNotFound
	}
	delete(m.messages, messageID)
	return nil
}
