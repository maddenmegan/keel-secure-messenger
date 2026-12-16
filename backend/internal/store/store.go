package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrUsed     = errors.New("already used")
)

type Account struct {
	ID                   string
	Username             string
	IdentityPublicKey    []byte
	RootSigningPublicKey []byte // Optional for legacy accounts; raw 32-byte Ed25519 public key for recovery v2.
	CreatedAt            time.Time
}

type Device struct {
	ID         string
	AccountID  string
	SigningKey []byte
	CreatedAt  time.Time
	RevokedAt  *time.Time
}

type Challenge struct {
	ID        string
	AccountID string
	DeviceID  string
	Value     []byte
	ExpiresAt time.Time
	UsedAt    *time.Time
}

// RecoveryChallenge binds a recovery attempt to one newly generated device
// public key. The account identity private key signs the challenge on the
// client; the server never receives a recovery secret or private key.
type RecoveryChallenge struct {
	ID         string
	AccountID  string
	DeviceID   string
	SigningKey []byte
	Value      []byte
	ExpiresAt  time.Time
	UsedAt     *time.Time
}

// RecoveryEnvelope contains only client-encrypted account recovery material.
// Ciphertext is the wrapped 73-byte AccountRecoveryKeyBundle; plaintext secrets
// and the human-readable recovery phrase must never enter the backend.
type RecoveryEnvelope struct {
	AccountID     string
	KeyVersion    int
	EnvelopeSuite string
	KDFSuite      string
	KDFParameters []byte
	Salt          []byte
	Nonce         []byte
	Ciphertext    []byte
	RootSignature []byte // Ed25519 Account Root signature over every signed envelope field.
	CreatedAt     time.Time
	RetiredAt     *time.Time
}

type Session struct {
	TokenHash [32]byte
	AccountID string
	DeviceID  string
	ExpiresAt time.Time
	CreatedAt time.Time
}

type Message struct {
	ID                 string
	SenderAccountID    string
	SenderDeviceID     string
	RecipientAccountID string
	RecipientDeviceID  string
	Ciphertext         []byte
	Signature          []byte
	CreatedAt          time.Time
	ExpiresAt          time.Time
}

type Store interface {
	CreateAccount(context.Context, Account, Device) error
	AddDevice(context.Context, string, Device) error
	GetAccountIdentityKey(context.Context, string) ([]byte, error)
	GetAccountRootSigningPublicKey(context.Context, string) ([]byte, error)
	SaveRecoveryEnvelope(context.Context, RecoveryEnvelope) error
	GetActiveRecoveryEnvelope(context.Context, string) (RecoveryEnvelope, error)
	FindAccountIdentity(context.Context, string) (string, []byte, error)
	ListDevices(context.Context, string) ([]Device, error)
	FindDevice(context.Context, string, string) (Device, error)
	CreateChallenge(context.Context, Challenge) error
	GetChallenge(context.Context, string) (Challenge, error)
	ConsumeChallenge(context.Context, string, time.Time) error
	CreateRecoveryChallenge(context.Context, RecoveryChallenge) error
	GetRecoveryChallenge(context.Context, string) (RecoveryChallenge, error)
	CompleteRecovery(context.Context, string, Device, Session, time.Time) error
	CreateSession(context.Context, Session) error
	GetSession(context.Context, [32]byte, time.Time) (Session, error)
	RevokeDevice(context.Context, string, string, time.Time) error
	CreateMessage(context.Context, Message) error
	ListMessages(context.Context, string, string, time.Time, int) ([]Message, error)
	AckMessage(context.Context, string, string, string) error
}
