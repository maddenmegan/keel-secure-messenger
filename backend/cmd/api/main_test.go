package main

import (
	"strings"
	"testing"
)

func TestIsLoopbackListenAddress(t *testing.T) {
	tests := []struct {
		address string
		want    bool
	}{
		{"127.0.0.1:8080", true},
		{"[::1]:8080", true},
		{":8080", false},
		{"0.0.0.0:8080", false},
		{"192.0.2.10:8080", false},
		{"localhost:8080", false},
		{"invalid", false},
	}
	for _, test := range tests {
		t.Run(test.address, func(t *testing.T) {
			if got := isLoopbackListenAddress(test.address); got != test.want {
				t.Fatalf("isLoopbackListenAddress(%q) = %v, want %v", test.address, got, test.want)
			}
		})
	}
}

func TestOpenPostgresStoreRequiresDriverBuildTag(t *testing.T) {
	if postgresDriverLinked() {
		t.Skip("PostgreSQL driver is linked in this build")
	}
	_, _, err := openPostgresStore("postgres://keel:secret@127.0.0.1:5432/keel_test?sslmode=disable", "development")
	if err == nil || !strings.Contains(err.Error(), "-tags postgres") {
		t.Fatalf("expected an explicit build-tag error, got %v", err)
	}
}
