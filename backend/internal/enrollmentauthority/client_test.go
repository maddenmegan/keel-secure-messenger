package enrollmentauthority

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEnrollmentAuthorityClientRequiresHTTPSOrigin(t *testing.T) {
	for _, value := range []string{"http://authority.internal", "https://authority.internal/v1", "https://user:pass@authority.internal"} {
		if _, err := NewHTTPClient(value, http.DefaultClient); err == nil {
			t.Fatalf("invalid Authority URL accepted: %q", value)
		}
	}
}

func TestEnrollmentAuthorityClientRejectsDuplicateFieldsAndRedirects(t *testing.T) {
	request := makeBootstrapRequest(t, "client_user", "MTIzNDU2Nzg5MDEyMzQ1Ng")

	duplicate := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"account_id":"one","account_id":"two"}`))
	}))
	client, err := NewHTTPClient(duplicate.URL, duplicate.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Issue(context.Background(), request); !errors.Is(err, ErrRemoteUnavailable) {
		t.Fatalf("duplicate Authority response fields were not rejected: %v", err)
	}
	duplicate.Close()

	targetCalled := false
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalled = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer target.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	redirectClient, err := NewHTTPClient(redirect.URL, redirect.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redirectClient.Issue(context.Background(), request); !errors.Is(err, ErrRemoteUnavailable) {
		t.Fatalf("Authority redirect was not rejected: %v", err)
	}
	if targetCalled {
		t.Fatal("Authority client followed a redirect to a second endpoint")
	}
}

func TestEnrollmentAuthorityClientMapsConflictWithoutLeakingBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"private username state"}`, http.StatusConflict)
	}))
	defer server.Close()
	client, err := NewHTTPClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	request := makeBootstrapRequest(t, "conflict_user", "MTIzNDU2Nzg5MDEyMzQ1Ng")
	if _, err := client.Issue(context.Background(), request); !errors.Is(err, ErrRemoteConflict) {
		t.Fatalf("Authority conflict not normalized: %v", err)
	}
}
