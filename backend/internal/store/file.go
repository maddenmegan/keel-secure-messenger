package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	fileStoreVersion = 1
	maxSnapshotBytes = 128 << 20 // 128 MiB; this store is for small development deployments only.
)

var (
	ErrStoreClosed = errors.New("store is closed")
	ErrStoreLocked = errors.New("store is already open by another process")
)

type diskSnapshot struct {
	Version            int                 `json:"version"`
	Accounts           []Account           `json:"accounts"`
	Devices            []Device            `json:"devices"`
	Challenges         []Challenge         `json:"challenges"`
	RecoveryChallenges []RecoveryChallenge `json:"recovery_challenges,omitempty"`
	RecoveryEnvelopes  []RecoveryEnvelope  `json:"recovery_envelopes,omitempty"`
	Sessions           []Session           `json:"sessions"`
	Messages           []Message           `json:"messages"`
}

// File is a small, single-host development store. It persists an atomic JSON
// snapshot after each mutation. It is NOT a production database: it is intended
// for local development and single-instance integration testing only.
//
// On Unix-like systems a non-blocking flock prevents two server processes from
// opening the same store directory. Snapshots are written with mode 0600 through
// a same-directory temp file, fsync, and atomic rename.
type File struct {
	mu     sync.RWMutex
	memory *Memory
	dir    string
	path   string
	lock   *os.File
	closed bool
}

func OpenFile(dir string) (*File, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("store directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve store directory: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create store directory: %w", err)
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return nil, fmt.Errorf("inspect store directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("store path must be a real directory, not a symlink")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("store directory permissions are too broad (%04o); use 0700", info.Mode().Perm())
	}

	lockPath := filepath.Join(absDir, ".keel.lock")
	lockFD, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open store lock without following symlinks: %w", err)
	}
	lock := os.NewFile(uintptr(lockFD), lockPath)
	if lock == nil {
		_ = syscall.Close(lockFD)
		return nil, errors.New("create store lock file handle")
	}
	if err := lock.Chmod(0o600); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("secure store lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrStoreLocked
		}
		return nil, fmt.Errorf("lock store directory: %w", err)
	}

	f := &File{memory: NewMemory(), dir: absDir, path: filepath.Join(absDir, "store.json"), lock: lock}
	if err := f.load(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (f *File) load() error {
	info, err := os.Lstat(f.path)
	if errors.Is(err, os.ErrNotExist) {
		committed, writeErr := f.writeSnapshot(f.memory.snapshot())
		if writeErr != nil {
			return fmt.Errorf("initialize file store (committed=%t): %w", committed, writeErr)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect store snapshot: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("store snapshot must be a regular file, not a symlink or special file")
	}
	if info.Size() < 2 || info.Size() > maxSnapshotBytes {
		return fmt.Errorf("store snapshot size is invalid: %d bytes", info.Size())
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("store snapshot permissions are too broad (%04o); use 0600", info.Mode().Perm())
	}
	fd, err := syscall.Open(f.path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open store snapshot without following symlinks: %w", err)
	}
	file := os.NewFile(uintptr(fd), f.path)
	if file == nil {
		_ = syscall.Close(fd)
		return errors.New("create store snapshot file handle")
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxSnapshotBytes+1))
	decoder.DisallowUnknownFields()
	var snapshot diskSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return fmt.Errorf("decode store snapshot: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("store snapshot contains trailing JSON data")
		}
		return fmt.Errorf("check store snapshot end: %w", err)
	}
	if snapshot.Version != fileStoreVersion {
		return fmt.Errorf("unsupported store snapshot version %d", snapshot.Version)
	}
	restored, err := memoryFromSnapshot(snapshot)
	if err != nil {
		return fmt.Errorf("validate store snapshot: %w", err)
	}
	f.memory = restored
	return nil
}

func (f *File) writeSnapshot(snapshot diskSnapshot) (bool, error) {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return false, fmt.Errorf("encode store snapshot: %w", err)
	}
	if len(data) > maxSnapshotBytes {
		return false, fmt.Errorf("store snapshot exceeds %d bytes", maxSnapshotBytes)
	}
	tmp, err := os.CreateTemp(f.dir, ".store-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create temporary snapshot: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return false, fmt.Errorf("set temporary snapshot permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return false, fmt.Errorf("write temporary snapshot: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return false, fmt.Errorf("sync temporary snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close temporary snapshot: %w", err)
	}
	if err := os.Rename(tmpName, f.path); err != nil {
		return false, fmt.Errorf("atomically replace snapshot: %w", err)
	}
	committed = true
	dir, err := os.Open(f.dir)
	if err != nil {
		return true, fmt.Errorf("open store directory for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return true, fmt.Errorf("sync store directory after commit: %w", err)
	}
	return true, nil
}

func (f *File) mutate(ctx context.Context, action func(*Memory) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrStoreClosed
	}
	before := f.memory.snapshot()
	if err := action(f.memory); err != nil {
		return err
	}
	after := f.memory.snapshot()
	committed, err := f.writeSnapshot(after)
	if err != nil && !committed {
		if restoreErr := f.memory.restore(before); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("rollback in-memory state: %w", restoreErr))
		}
	}
	return err
}

func (f *File) read(ctx context.Context, action func(*Memory) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		return ErrStoreClosed
	}
	return action(f.memory)
}

func (f *File) CreateAccount(ctx context.Context, account Account, device Device) error {
	return f.mutate(ctx, func(m *Memory) error { return m.CreateAccount(ctx, account, device) })
}
func (f *File) AddDevice(ctx context.Context, accountID string, device Device) error {
	return f.mutate(ctx, func(m *Memory) error { return m.AddDevice(ctx, accountID, device) })
}
func (f *File) GetAccountIdentityKey(ctx context.Context, accountID string) (result []byte, err error) {
	err = f.read(ctx, func(m *Memory) error { var e error; result, e = m.GetAccountIdentityKey(ctx, accountID); return e })
	return
}
func (f *File) GetAccountRootSigningPublicKey(ctx context.Context, accountID string) (result []byte, err error) {
	err = f.read(ctx, func(m *Memory) error {
		var e error
		result, e = m.GetAccountRootSigningPublicKey(ctx, accountID)
		return e
	})
	return
}
func (f *File) FindAccountIdentity(ctx context.Context, identifier string) (accountID string, publicKey []byte, err error) {
	err = f.read(ctx, func(m *Memory) error {
		var inner error
		accountID, publicKey, inner = m.FindAccountIdentity(ctx, identifier)
		return inner
	})
	return
}
func (f *File) ListDevices(ctx context.Context, accountID string) (result []Device, err error) {
	err = f.read(ctx, func(m *Memory) error { var e error; result, e = m.ListDevices(ctx, accountID); return e })
	return
}
func (f *File) FindDevice(ctx context.Context, identifier, deviceID string) (result Device, err error) {
	err = f.read(ctx, func(m *Memory) error { var e error; result, e = m.FindDevice(ctx, identifier, deviceID); return e })
	return
}
func (f *File) CreateChallenge(ctx context.Context, challenge Challenge) error {
	return f.mutate(ctx, func(m *Memory) error { return m.CreateChallenge(ctx, challenge) })
}
func (f *File) GetChallenge(ctx context.Context, id string) (result Challenge, err error) {
	err = f.read(ctx, func(m *Memory) error { var e error; result, e = m.GetChallenge(ctx, id); return e })
	return
}
func (f *File) ConsumeChallenge(ctx context.Context, id string, now time.Time) error {
	return f.mutate(ctx, func(m *Memory) error { return m.ConsumeChallenge(ctx, id, now) })
}
func (f *File) SaveRecoveryEnvelope(ctx context.Context, envelope RecoveryEnvelope) error {
	return f.mutate(ctx, func(m *Memory) error { return m.SaveRecoveryEnvelope(ctx, envelope) })
}
func (f *File) GetActiveRecoveryEnvelope(ctx context.Context, accountID string) (result RecoveryEnvelope, err error) {
	err = f.read(ctx, func(m *Memory) error {
		var inner error
		result, inner = m.GetActiveRecoveryEnvelope(ctx, accountID)
		return inner
	})
	return
}
func (f *File) CreateRecoveryChallenge(ctx context.Context, challenge RecoveryChallenge) error {
	return f.mutate(ctx, func(m *Memory) error { return m.CreateRecoveryChallenge(ctx, challenge) })
}
func (f *File) GetRecoveryChallenge(ctx context.Context, id string) (result RecoveryChallenge, err error) {
	err = f.read(ctx, func(m *Memory) error { var inner error; result, inner = m.GetRecoveryChallenge(ctx, id); return inner })
	return
}
func (f *File) CompleteRecovery(ctx context.Context, id string, device Device, session Session, now time.Time) error {
	return f.mutate(ctx, func(m *Memory) error { return m.CompleteRecovery(ctx, id, device, session, now) })
}
func (f *File) CreateSession(ctx context.Context, session Session) error {
	return f.mutate(ctx, func(m *Memory) error { return m.CreateSession(ctx, session) })
}
func (f *File) GetSession(ctx context.Context, hash [32]byte, now time.Time) (result Session, err error) {
	err = f.read(ctx, func(m *Memory) error { var e error; result, e = m.GetSession(ctx, hash, now); return e })
	return
}
func (f *File) RevokeDevice(ctx context.Context, accountID, deviceID string, now time.Time) error {
	return f.mutate(ctx, func(m *Memory) error { return m.RevokeDevice(ctx, accountID, deviceID, now) })
}
func (f *File) CreateMessage(ctx context.Context, message Message) error {
	return f.mutate(ctx, func(m *Memory) error { return m.CreateMessage(ctx, message) })
}
func (f *File) ListMessages(ctx context.Context, accountID, deviceID string, now time.Time, limit int) (result []Message, err error) {
	err = f.read(ctx, func(m *Memory) error {
		var e error
		result, e = m.ListMessages(ctx, accountID, deviceID, now, limit)
		return e
	})
	return
}
func (f *File) AckMessage(ctx context.Context, accountID, deviceID, messageID string) error {
	return f.mutate(ctx, func(m *Memory) error { return m.AckMessage(ctx, accountID, deviceID, messageID) })
}

func (f *File) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	if f.lock == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(f.lock.Fd()), syscall.LOCK_UN)
	closeErr := f.lock.Close()
	if unlockErr != nil {
		return fmt.Errorf("unlock store: %w", unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close store lock: %w", closeErr)
	}
	return nil
}

func (m *Memory) snapshot() diskSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := diskSnapshot{Version: fileStoreVersion}
	for _, value := range m.accounts {
		value.IdentityPublicKey = cloneBytes(value.IdentityPublicKey)
		value.RootSigningPublicKey = cloneBytes(value.RootSigningPublicKey)
		s.Accounts = append(s.Accounts, value)
	}
	for _, value := range m.devices {
		value.SigningKey = cloneBytes(value.SigningKey)
		value.RevokedAt = cloneTime(value.RevokedAt)
		s.Devices = append(s.Devices, value)
	}
	for _, value := range m.challenges {
		value.Value = cloneBytes(value.Value)
		value.UsedAt = cloneTime(value.UsedAt)
		s.Challenges = append(s.Challenges, value)
	}
	for _, value := range m.recoveryChallenges {
		value.SigningKey = cloneBytes(value.SigningKey)
		value.Value = cloneBytes(value.Value)
		value.UsedAt = cloneTime(value.UsedAt)
		s.RecoveryChallenges = append(s.RecoveryChallenges, value)
	}
	for _, values := range m.recoveryEnvelopes {
		for _, value := range values {
			s.RecoveryEnvelopes = append(s.RecoveryEnvelopes, cloneRecoveryEnvelope(value))
		}
	}
	for _, value := range m.sessions {
		s.Sessions = append(s.Sessions, value)
	}
	for _, value := range m.messages {
		value.Ciphertext = cloneBytes(value.Ciphertext)
		value.Signature = cloneBytes(value.Signature)
		s.Messages = append(s.Messages, value)
	}
	sort.Slice(s.Accounts, func(i, j int) bool { return s.Accounts[i].ID < s.Accounts[j].ID })
	sort.Slice(s.Devices, func(i, j int) bool { return s.Devices[i].ID < s.Devices[j].ID })
	sort.Slice(s.Challenges, func(i, j int) bool { return s.Challenges[i].ID < s.Challenges[j].ID })
	sort.Slice(s.RecoveryChallenges, func(i, j int) bool { return s.RecoveryChallenges[i].ID < s.RecoveryChallenges[j].ID })
	sort.Slice(s.RecoveryEnvelopes, func(i, j int) bool {
		if s.RecoveryEnvelopes[i].AccountID == s.RecoveryEnvelopes[j].AccountID {
			return s.RecoveryEnvelopes[i].KeyVersion < s.RecoveryEnvelopes[j].KeyVersion
		}
		return s.RecoveryEnvelopes[i].AccountID < s.RecoveryEnvelopes[j].AccountID
	})
	sort.Slice(s.Sessions, func(i, j int) bool { return string(s.Sessions[i].TokenHash[:]) < string(s.Sessions[j].TokenHash[:]) })
	sort.Slice(s.Messages, func(i, j int) bool { return s.Messages[i].ID < s.Messages[j].ID })
	return s
}

func (m *Memory) restore(s diskSnapshot) error {
	restored, err := memoryFromSnapshot(s)
	if err != nil {
		return err
	}
	restored.mu.RLock()
	accounts, usernames, devices := restored.accounts, restored.usernames, restored.devices
	challenges, recoveryChallenges, recoveryEnvelopes, sessions, messages := restored.challenges, restored.recoveryChallenges, restored.recoveryEnvelopes, restored.sessions, restored.messages
	restored.mu.RUnlock()
	m.mu.Lock()
	m.accounts, m.usernames, m.devices = accounts, usernames, devices
	m.challenges, m.recoveryChallenges, m.recoveryEnvelopes, m.sessions, m.messages = challenges, recoveryChallenges, recoveryEnvelopes, sessions, messages
	m.mu.Unlock()
	return nil
}

func memoryFromSnapshot(s diskSnapshot) (*Memory, error) {
	if s.Version != fileStoreVersion {
		return nil, fmt.Errorf("unsupported snapshot version %d", s.Version)
	}
	m := NewMemory()
	for _, account := range s.Accounts {
		if account.ID == "" || account.Username == "" || len(account.IdentityPublicKey) == 0 || (len(account.RootSigningPublicKey) != 0 && len(account.RootSigningPublicKey) != 32) {
			return nil, errors.New("account has missing required fields")
		}
		username := strings.ToLower(account.Username)
		if username != account.Username {
			return nil, errors.New("account username is not canonical lowercase")
		}
		if _, exists := m.accounts[account.ID]; exists {
			return nil, errors.New("duplicate account ID")
		}
		if _, exists := m.usernames[username]; exists {
			return nil, errors.New("duplicate username")
		}
		account.IdentityPublicKey = cloneBytes(account.IdentityPublicKey)
		account.RootSigningPublicKey = cloneBytes(account.RootSigningPublicKey)
		m.accounts[account.ID] = account
		m.usernames[username] = account.ID
	}
	for _, device := range s.Devices {
		if device.ID == "" || device.AccountID == "" || len(device.SigningKey) == 0 {
			return nil, errors.New("device has missing required fields")
		}
		if _, ok := m.accounts[device.AccountID]; !ok {
			return nil, errors.New("device references missing account")
		}
		if _, exists := m.devices[device.ID]; exists {
			return nil, errors.New("duplicate device ID")
		}
		device.SigningKey = cloneBytes(device.SigningKey)
		device.RevokedAt = cloneTime(device.RevokedAt)
		m.devices[device.ID] = device
	}
	for _, challenge := range s.Challenges {
		device, ok := m.devices[challenge.DeviceID]
		if challenge.ID == "" || !ok || device.AccountID != challenge.AccountID || len(challenge.Value) != 32 {
			return nil, errors.New("challenge references invalid device or value")
		}
		if _, exists := m.challenges[challenge.ID]; exists {
			return nil, errors.New("duplicate challenge ID")
		}
		challenge.Value = cloneBytes(challenge.Value)
		challenge.UsedAt = cloneTime(challenge.UsedAt)
		m.challenges[challenge.ID] = challenge
	}
	for _, challenge := range s.RecoveryChallenges {
		if challenge.ID == "" || challenge.DeviceID == "" || len(challenge.SigningKey) < 80 || len(challenge.SigningKey) > 256 || len(challenge.Value) != 32 || challenge.ExpiresAt.IsZero() {
			return nil, errors.New("recovery challenge has missing required fields")
		}
		if _, ok := m.accounts[challenge.AccountID]; !ok {
			return nil, errors.New("recovery challenge references missing account")
		}
		if _, exists := m.recoveryChallenges[challenge.ID]; exists {
			return nil, errors.New("duplicate recovery challenge ID")
		}
		challenge.SigningKey = cloneBytes(challenge.SigningKey)
		challenge.Value = cloneBytes(challenge.Value)
		challenge.UsedAt = cloneTime(challenge.UsedAt)
		m.recoveryChallenges[challenge.ID] = challenge
	}
	for _, envelope := range s.RecoveryEnvelopes {
		if _, ok := m.accounts[envelope.AccountID]; !ok {
			return nil, errors.New("recovery envelope references missing account")
		}
		if err := validateRecoveryEnvelope(envelope); err != nil {
			return nil, err
		}
		items := m.recoveryEnvelopes[envelope.AccountID]
		if len(items) > 0 && envelope.KeyVersion != items[len(items)-1].KeyVersion+1 {
			return nil, errors.New("recovery envelope versions are not sequential")
		}
		m.recoveryEnvelopes[envelope.AccountID] = append(items, cloneRecoveryEnvelope(envelope))
	}
	for accountID, values := range m.recoveryEnvelopes {
		active := 0
		for _, value := range values {
			if value.RetiredAt == nil {
				active++
			}
		}
		if active > 1 {
			return nil, errors.New("multiple active recovery envelopes")
		}
		if len(m.accounts[accountID].RootSigningPublicKey) != 32 {
			return nil, errors.New("recovery envelope account has no root signing key")
		}
	}
	for _, session := range s.Sessions {
		device, ok := m.devices[session.DeviceID]
		if !ok || device.AccountID != session.AccountID || session.TokenHash == ([32]byte{}) {
			return nil, errors.New("session references invalid device or token hash")
		}
		if _, exists := m.sessions[session.TokenHash]; exists {
			return nil, errors.New("duplicate session token hash")
		}
		m.sessions[session.TokenHash] = session
	}
	for _, message := range s.Messages {
		sender, senderOK := m.devices[message.SenderDeviceID]
		recipient, recipientOK := m.devices[message.RecipientDeviceID]
		if message.ID == "" || !senderOK || !recipientOK || sender.AccountID != message.SenderAccountID || recipient.AccountID != message.RecipientAccountID || len(message.Ciphertext) == 0 || len(message.Signature) == 0 {
			return nil, errors.New("message references invalid device or empty envelope")
		}
		if _, exists := m.messages[message.ID]; exists {
			return nil, errors.New("duplicate message ID")
		}
		message.Ciphertext = cloneBytes(message.Ciphertext)
		message.Signature = cloneBytes(message.Signature)
		m.messages[message.ID] = message
	}
	return m, nil
}

func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	return append([]byte(nil), value...)
}
func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copyValue := *value
	return &copyValue
}
