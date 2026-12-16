// Command enrollment-authority-keygen creates a local-development Ed25519
// issuer key. Production issuer keys must be generated and held by a KMS/HSM
// under an independently approved key-custody procedure.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"example.org/keel/backend/internal/recoverywitness"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "enrollment-authority-keygen:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: keel-enrollment-authority-keygen <new-private-key.pem>; existing files are never overwritten")
	}
	path := filepath.Clean(args[0])
	if path == "." || path == string(filepath.Separator) {
		return errors.New("private key output path is invalid")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New("generate Ed25519 issuer key")
	}
	defer func() {
		for i := range privateKey {
			privateKey[i] = 0
		}
	}()
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return errors.New("encode Ed25519 issuer key")
	}
	defer func() {
		for i := range der {
			der[i] = 0
		}
	}()
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer func() {
		for i := range encoded {
			encoded[i] = 0
		}
	}()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create private key file without overwriting an existing path: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return errors.New("write private key file")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return errors.New("sync private key file")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return errors.New("close private key file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.Remove(path)
		return errors.New("set private key permissions to 0600")
	}
	fmt.Printf("key_file=%s\nissuer_key_id=%s\nissuer_public_key=%s\n", path,
		recoverywitness.DeriveEnrollmentIssuerKeyID(publicKey), base64.RawURLEncoding.EncodeToString(publicKey))
	fmt.Fprintln(os.Stderr, "WARNING: local-development key only; do not use as a production issuer key.")
	return nil
}
