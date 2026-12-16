package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDevelopmentSignerRequiresPrivatePKCS8File(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "anchor-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadDevelopmentSigner(keyPath)
	if err != nil {
		t.Fatalf("load valid anchor key: %v", err)
	}
	if !loaded.Public().(ed25519.PublicKey).Equal(privateKey.Public()) {
		t.Fatal("loaded anchor key has a different public key")
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDevelopmentSigner(keyPath); err == nil {
		t.Fatal("group/world-readable anchor key file was accepted")
	}
}

func TestLoadDevelopmentSignerRejectsSymlink(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "key-link.pem")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing.pem"), keyPath); err != nil {
		t.Skipf("symlinks unavailable in this test environment: %v", err)
	}
	if _, err := loadDevelopmentSigner(keyPath); err == nil {
		t.Fatal("symlinked anchor key file was accepted")
	}
}

func TestAnchorListenAddressMustBeNumericLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8443", "[::1]:8443"} {
		if !isLoopbackListenAddress(address) {
			t.Fatalf("loopback address rejected: %s", address)
		}
	}
	for _, address := range []string{"localhost:8443", "0.0.0.0:8443", ":8443", "example.com:8443"} {
		if isLoopbackListenAddress(address) {
			t.Fatalf("non-numeric or non-loopback address accepted: %s", address)
		}
	}
}

func TestSplitNonEmpty(t *testing.T) {
	got := splitNonEmpty(" aa , ,bb,  ")
	if len(got) != 2 || got[0] != "aa" || got[1] != "bb" {
		t.Fatalf("splitNonEmpty returned %#v", got)
	}
}
