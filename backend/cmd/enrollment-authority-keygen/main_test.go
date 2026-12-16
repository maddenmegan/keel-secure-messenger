package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeygenCreates0600KeyAndNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "issuer.pem")
	if err := run([]string{path}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file permissions=%o, want 600", info.Mode().Perm())
	}
	if err := run([]string{path}); err == nil || !strings.Contains(err.Error(), "without overwriting") {
		t.Fatalf("existing key file overwrite error=%v", err)
	}
}

func TestKeygenRequiresExactlyOneOutputPath(t *testing.T) {
	if err := run(nil); err == nil {
		t.Fatal("keygen accepted missing output path")
	}
	if err := run([]string{"one", "two"}); err == nil {
		t.Fatal("keygen accepted multiple output paths")
	}
}
