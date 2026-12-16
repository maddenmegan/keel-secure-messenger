//go:build postgres

package main

import (
	"context"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"example.org/keel/backend/internal/httpapi"
)

func TestPostgresRuntimeStartupAndReadiness(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("KEEL_TEST_DATABASE_URL"))
	if rawURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEEL_TEST_DATABASE_URL must be set in CI")
		}
		t.Skip("set KEEL_TEST_DATABASE_URL to a disposable loopback PostgreSQL database named *_test")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal("KEEL_TEST_DATABASE_URL is invalid")
	}
	databaseName := strings.TrimPrefix(path.Clean(parsed.Path), "/")
	ip := net.ParseIP(parsed.Hostname())
	if !strings.HasSuffix(databaseName, "_test") || databaseName == "_test" {
		t.Fatalf("refusing database %q; PostgreSQL runtime integration test requires a *_test database", databaseName)
	}
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(parsed.Hostname(), "localhost") {
		t.Fatalf("refusing non-loopback integration host %q", parsed.Hostname())
	}

	db, repository, err := openPostgresStore(rawURL, "development")
	if err != nil {
		t.Fatalf("open PostgreSQL runtime store: %v", err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := repository.Ping(ctx); err != nil {
		t.Fatalf("repository ping failed: %v", err)
	}

	handler := httpapi.NewRouter(repository, httpapi.Config{StorageMode: "postgresql"})
	request := httptest.NewRequest("GET", "/readyz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"status":"ready"`) {
		t.Fatalf("runtime readiness response = %d %s", response.Code, response.Body.String())
	}
}
