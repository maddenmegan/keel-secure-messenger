package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
)

var errInvalidDeviceKey = errors.New("invalid device public key")

// parseDevicePublicKey accepts an X.509 SubjectPublicKeyInfo EC key on P-256.
// This format is emitted by Android Keystore PublicKey.Encoded.
func parseDevicePublicKey(der []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errInvalidDeviceKey
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !elliptic.P256().IsOnCurve(key.X, key.Y) {
		return nil, errInvalidDeviceKey
	}
	return key, nil
}

func verifyDeviceSignature(publicKeyDER, message, signature []byte) bool {
	publicKey, err := parseDevicePublicKey(publicKeyDER)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.VerifyASN1(publicKey, digest[:], signature)
}
