package witnesshttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRegistrationClientRequiresHTTPSOrigin(t *testing.T) {
	if _, err := NewRegistrationClient("http://witness.internal", http.DefaultClient); err == nil {
		t.Fatal("plain HTTP Witness URL was accepted")
	}
	if _, err := NewRegistrationClient("https://witness.internal/path", http.DefaultClient); err == nil {
		t.Fatal("Witness URL with an unexpected base path was accepted")
	}
}

func TestRegistrationClientRejectsAmbiguousDuplicateResponse(t *testing.T) {
	attestation, _, _ := makeRegistration(t, time.Now().UTC().Truncate(time.Second))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"registered","status":"rejected","account_id":"` + attestation.AccountID + `","bootstrap_event_id":"` + attestation.BootstrapEventID + `"}`))
	}))
	defer server.Close()
	client, err := NewRegistrationClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Register(context.Background(), attestation); !errors.Is(err, ErrRegistrationUnavailable) {
		t.Fatalf("duplicate response fields were not rejected: %v", err)
	}
}

func TestRegistrationClientRejectsEscapedDuplicateResponseNames(t *testing.T) {
	for _, body := range []string{
		`{"status":"registered","sta\u0074us":"registered"}`,
		`{"status":"registered","meta":{"id":1,"id":2}}`,
	} {
		if err := rejectRegistrationResponseDuplicateJSONKeys([]byte(body)); err == nil {
			t.Fatalf("duplicate response field accepted: %s", body)
		}
	}
	if err := rejectRegistrationResponseDuplicateJSONKeys([]byte(`{"status":"registered","meta":{"id":1}}`)); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
}

func TestRegistrationClientRejectsRedirects(t *testing.T) {
	attestation, _, _ := makeRegistration(t, time.Now().UTC().Truncate(time.Second))
	targetCalled := false
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalled = true
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"registered"}`))
	}))
	defer target.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	client, err := NewRegistrationClient(redirect.URL, redirect.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Register(context.Background(), attestation); !errors.Is(err, ErrRegistrationUnavailable) {
		t.Fatalf("redirect was not rejected: %v", err)
	}
	if targetCalled {
		t.Fatal("registration client followed a redirect to another endpoint")
	}
}
