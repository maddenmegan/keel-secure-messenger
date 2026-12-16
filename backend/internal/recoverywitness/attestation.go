package recoverywitness

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"example.org/keel/backend/internal/bootstrapprotocol"
)

const (
	bootstrapAttestationDomain = "KEEL-WITNESS-ACCOUNT-BOOTSTRAP-ATTESTATION-V1"
	bootstrapProofVersion      = 1
	maxBootstrapKeyBytes       = 512
	maxBootstrapSigBytes       = 80
	maxAttestationLifetime     = 10 * time.Minute
	maxAttestationFutureSkew   = 30 * time.Second
)

// BootstrapAttestation is an Enrollment Authority's signed statement that a
// specific account ID was created from a specific first-device bootstrap
// transcript. All byte strings use unpadded base64url in JSON.
//
// The issuer must independently verify account allocation and the first
// device's proof of possession before signing this statement. A signature
// from the Account Root Key alone is not sufficient to establish account-ID
// ownership.
type BootstrapAttestation struct {
	ProtocolVersion             int    `json:"protocol_version"`
	IssuerID                    string `json:"issuer_id"`
	IssuerKeyID                 string `json:"issuer_key_id"`
	WitnessID                   string `json:"witness_id"`
	AccountID                   string `json:"account_id"`
	Username                    string `json:"username"`
	DeviceID                    string `json:"device_id"`
	BootstrapEventID            string `json:"bootstrap_event_id"`
	DeviceIdentityPublicKey     string `json:"device_identity_public_key"`
	DeviceSigningPublicKey      string `json:"device_signing_public_key"`
	AccountRootSigningPublicKey string `json:"account_root_signing_public_key"`
	DeviceBindingSignature      string `json:"device_binding_signature"`
	BootstrapTranscriptSHA256   string `json:"bootstrap_transcript_sha256"`
	IssuedAtUnix                int64  `json:"issued_at_unix"`
	ExpiresAtUnix               int64  `json:"expires_at_unix"`
	IssuerSignature             string `json:"issuer_signature"`
}

// AttestationPolicy is a legacy single-key verifier retained for focused tests
// and migration compatibility. New Witness deployments should inject a
// RotatingAttestationVerifier backed by an offline-root-signed trust bundle and
// a durable high-water-mark store; this type has no rotation or revocation.
type AttestationPolicy struct {
	IssuerID        string
	IssuerKeyID     string
	WitnessID       string
	IssuerPublicKey ed25519.PublicKey
	Now             func() time.Time
}

// CanonicalPayload returns the exact domain-separated bytes signed by the
// Enrollment Authority. It rejects non-canonical base64url fields.
func (a BootstrapAttestation) CanonicalPayload() ([]byte, error) {
	identityKey, err := decodeCanonicalBase64(a.DeviceIdentityPublicKey, 1, maxBootstrapKeyBytes)
	if err != nil {
		return nil, ErrInvalid
	}
	deviceKey, err := decodeCanonicalBase64(a.DeviceSigningPublicKey, 1, maxBootstrapKeyBytes)
	if err != nil {
		return nil, ErrInvalid
	}
	rootKey, err := decodeCanonicalBase64(a.AccountRootSigningPublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
	if err != nil {
		return nil, ErrInvalid
	}
	deviceSignature, err := decodeCanonicalBase64(a.DeviceBindingSignature, 8, maxBootstrapSigBytes)
	if err != nil {
		return nil, ErrInvalid
	}
	transcriptHash, err := decodeCanonicalBase64(a.BootstrapTranscriptSHA256, sha256.Size, sha256.Size)
	if err != nil {
		return nil, ErrInvalid
	}
	if a.ProtocolVersion != bootstrapProofVersion || !validOpaque(a.IssuerID) || !validOpaque(a.IssuerKeyID) || !validOpaque(a.WitnessID) ||
		!validOpaque(a.AccountID) || !validUsername(a.Username) || !validOpaque(a.DeviceID) || !validOpaque(a.BootstrapEventID) ||
		a.IssuedAtUnix <= 0 || a.ExpiresAtUnix <= a.IssuedAtUnix || a.ExpiresAtUnix-a.IssuedAtUnix > int64(maxAttestationLifetime/time.Second) {
		return nil, ErrInvalid
	}

	return []byte(strings.Join([]string{
		bootstrapAttestationDomain,
		fmt.Sprint(a.ProtocolVersion),
		a.IssuerID,
		a.IssuerKeyID,
		a.WitnessID,
		a.AccountID,
		a.Username,
		a.DeviceID,
		a.BootstrapEventID,
		base64.RawURLEncoding.EncodeToString(identityKey),
		base64.RawURLEncoding.EncodeToString(deviceKey),
		base64.RawURLEncoding.EncodeToString(rootKey),
		base64.RawURLEncoding.EncodeToString(deviceSignature),
		base64.RawURLEncoding.EncodeToString(transcriptHash),
		fmt.Sprint(a.IssuedAtUnix),
		fmt.Sprint(a.ExpiresAtUnix),
	}, "\n")), nil
}

// Verify checks the issuer's attestation and the first device's P-256 proof
// over the original V2 bootstrap transcript. The issuer assertion is the
// authority for the account-ID-to-device binding; the device signature proves
// possession of the enrolled device key. Neither proof is silently conflated.
func (p AttestationPolicy) Verify(a BootstrapAttestation) error {
	if !validOpaque(p.IssuerID) || !validOpaque(p.IssuerKeyID) || !validOpaque(p.WitnessID) || len(p.IssuerPublicKey) != ed25519.PublicKeySize {
		return errors.New("witness enrollment trust configuration is invalid")
	}
	if a.IssuerID != p.IssuerID || a.IssuerKeyID != p.IssuerKeyID || a.WitnessID != p.WitnessID {
		return ErrInvalid
	}
	payload, err := a.CanonicalPayload()
	if err != nil {
		return err
	}
	issuerSignature, err := decodeCanonicalBase64(a.IssuerSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(p.IssuerPublicKey, payload, issuerSignature) {
		return ErrInvalid
	}
	now := time.Now().UTC()
	if p.Now != nil {
		now = p.Now().UTC()
	}
	issuedAt := time.Unix(a.IssuedAtUnix, 0).UTC()
	expiresAt := time.Unix(a.ExpiresAtUnix, 0).UTC()
	if issuedAt.After(now.Add(maxAttestationFutureSkew)) || !now.Before(expiresAt) || expiresAt.Sub(issuedAt) > maxAttestationLifetime {
		return ErrInvalid
	}

	identityKeyDER, _ := decodeCanonicalBase64(a.DeviceIdentityPublicKey, 1, maxBootstrapKeyBytes)
	deviceKeyDER, _ := decodeCanonicalBase64(a.DeviceSigningPublicKey, 1, maxBootstrapKeyBytes)
	rootKey, _ := decodeCanonicalBase64(a.AccountRootSigningPublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
	deviceSignature, _ := decodeCanonicalBase64(a.DeviceBindingSignature, 8, maxBootstrapSigBytes)
	transcriptHash, _ := decodeCanonicalBase64(a.BootstrapTranscriptSHA256, sha256.Size, sha256.Size)
	return VerifyBootstrapDeviceProof(a.Username, a.DeviceID, identityKeyDER, deviceKeyDER, rootKey, deviceSignature, transcriptHash)
}

// VerifyBootstrapDeviceProof checks the same V2 payload/signature convention
// used by the primary account bootstrap API. The identity public key verifies
// the proof; the separate device signing public key is included in the signed
// transcript and later used for device authentication.
func VerifyBootstrapDeviceProof(username, deviceID string, identityPublicKeyDER, deviceSigningPublicKeyDER, rootPublicKey, deviceBindingSignature, expectedTranscriptHash []byte) error {
	if !validUsername(username) || !validOpaque(deviceID) || len(identityPublicKeyDER) == 0 || len(identityPublicKeyDER) > maxBootstrapKeyBytes ||
		len(deviceSigningPublicKeyDER) == 0 || len(deviceSigningPublicKeyDER) > maxBootstrapKeyBytes || len(rootPublicKey) != ed25519.PublicKeySize ||
		len(deviceBindingSignature) < 8 || len(deviceBindingSignature) > maxBootstrapSigBytes || len(expectedTranscriptHash) != sha256.Size {
		return ErrInvalid
	}
	identityParsed, err := x509.ParsePKIXPublicKey(identityPublicKeyDER)
	if err != nil {
		return ErrInvalid
	}
	identityPublicKey, ok := identityParsed.(*ecdsa.PublicKey)
	if !ok || identityPublicKey.Curve != elliptic.P256() || identityPublicKey.X == nil || identityPublicKey.Y == nil || !identityPublicKey.Curve.IsOnCurve(identityPublicKey.X, identityPublicKey.Y) {
		return ErrInvalid
	}
	deviceParsed, err := x509.ParsePKIXPublicKey(deviceSigningPublicKeyDER)
	if err != nil {
		return ErrInvalid
	}
	devicePublicKey, ok := deviceParsed.(*ecdsa.PublicKey)
	if !ok || devicePublicKey.Curve != elliptic.P256() || devicePublicKey.X == nil || devicePublicKey.Y == nil || !devicePublicKey.Curve.IsOnCurve(devicePublicKey.X, devicePublicKey.Y) {
		return ErrInvalid
	}
	transcript := deviceBootstrapPayloadV2(username, deviceID, deviceSigningPublicKeyDER, rootPublicKey)
	calculatedTranscriptHash := sha256.Sum256(transcript)
	if subtle.ConstantTimeCompare(calculatedTranscriptHash[:], expectedTranscriptHash) != 1 {
		return ErrInvalid
	}
	deviceDigest := sha256.Sum256(transcript)
	if !ecdsa.VerifyASN1(identityPublicKey, deviceDigest[:], deviceBindingSignature) {
		return ErrInvalid
	}
	return nil
}

func deviceBootstrapPayloadV2(username, deviceID string, signingPublicKey, rootSigningPublicKey []byte) []byte {
	return bootstrapprotocol.DeviceBindingPayloadV2(username, deviceID, signingPublicKey, rootSigningPublicKey)
}

func decodeCanonicalBase64(value string, minLen, maxLen int) ([]byte, error) {
	if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(maxLen)+1 {
		return nil, ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) < minLen || len(decoded) > maxLen || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalid
	}
	return decoded, nil
}

func validUsername(value string) bool {
	if len(value) < 3 || len(value) > 32 || value != strings.ToLower(value) {
		return false
	}
	for i, r := range value {
		valid := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || i > 0 && (r == '.' || r == '_' || r == '-')
		if !valid {
			return false
		}
	}
	return true
}

// BootstrapTranscriptHash returns the digest that an Enrollment Authority
// should attest after it has independently verified the bootstrap transcript.
func BootstrapTranscriptHash(username, deviceID string, deviceSigningPublicKey, rootPublicKey []byte) ([32]byte, error) {
	if !validUsername(username) || !validOpaque(deviceID) || len(deviceSigningPublicKey) == 0 || len(deviceSigningPublicKey) > maxBootstrapKeyBytes || len(rootPublicKey) != ed25519.PublicKeySize {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(deviceBootstrapPayloadV2(username, deviceID, deviceSigningPublicKey, rootPublicKey)), nil
}

// SignBootstrapAttestation is provided for Enrollment Authority implementations
// and deterministic tests. Its private key must live in the independent
// authority's protected signing service, never in the Witness or primary API.
func SignBootstrapAttestation(a *BootstrapAttestation, issuerPrivateKey ed25519.PrivateKey) error {
	if a == nil || len(issuerPrivateKey) != ed25519.PrivateKeySize {
		return ErrInvalid
	}
	payload, err := a.CanonicalPayload()
	if err != nil {
		return err
	}
	derived := ed25519.NewKeyFromSeed(issuerPrivateKey[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derived, issuerPrivateKey) != 1 {
		for i := range derived {
			derived[i] = 0
		}
		return ErrInvalid
	}
	a.IssuerSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(derived, payload))
	for i := range derived {
		derived[i] = 0
	}
	return nil
}

// BootstrapAttestationDigest is a non-secret identifier useful for idempotency
// keys and operational audit correlation. Do not log the full attestation.
func BootstrapAttestationDigest(a BootstrapAttestation) ([32]byte, error) {
	payload, err := a.CanonicalPayload()
	if err != nil {
		return [32]byte{}, err
	}
	signature, err := decodeCanonicalBase64(a.IssuerSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append(append([]byte(nil), payload...), signature...)), nil
}

// BootstrapAttestationFingerprint is a display-safe short identifier for
// support diagnostics. It is not a security token.
func BootstrapAttestationFingerprint(a BootstrapAttestation) (string, error) {
	digest, err := BootstrapAttestationDigest(a)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest[:8]), nil
}
