package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.org/keel/backend/internal/bootstrapprotocol"
	"example.org/keel/backend/internal/recoverywitness"
)

func TestValidateLoopbackAPIURL(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:18080", "http://localhost:18080/"} {
		if _, err := validateLoopbackAPIURL(raw); err != nil {
			t.Fatalf("valid local URL %q rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"https://127.0.0.1:18080", "http://example.com:18080", "http://127.0.0.1",
		"http://user:pass@127.0.0.1:18080", "http://127.0.0.1:18080/path",
	} {
		if _, err := validateLoopbackAPIURL(raw); err == nil {
			t.Fatalf("unsafe URL %q accepted", raw)
		}
	}
}

func TestMakeRequestProducesValidDeviceProof(t *testing.T) {
	request, err := makeRequest()
	if err != nil {
		t.Fatal(err)
	}
	identityDER, err := base64.RawURLEncoding.DecodeString(request.IdentityPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	identityAny, err := x509.ParsePKIXPublicKey(identityDER)
	if err != nil {
		t.Fatal(err)
	}
	identity, ok := identityAny.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("identity key is not ECDSA")
	}
	signingDER, err := base64.RawURLEncoding.DecodeString(request.SigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, err := base64.RawURLEncoding.DecodeString(request.AccountRootSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(request.DeviceBindingSignature)
	if err != nil {
		t.Fatal(err)
	}
	transcript := bootstrapprotocol.DeviceBindingPayloadV2(request.Username, request.DeviceID, signingDER, rootPublic)
	digest := sha256.Sum256(transcript)
	if !ecdsa.VerifyASN1(identity, digest[:], signature) {
		t.Fatal("probe-generated device binding signature did not verify")
	}
	transcriptHash, err := recoverywitness.BootstrapTranscriptHash(request.Username, request.DeviceID, signingDER, rootPublic)
	if err != nil {
		t.Fatal(err)
	}
	if err := recoverywitness.VerifyBootstrapDeviceProof(request.Username, request.DeviceID, identityDER, signingDER, rootPublic, signature, transcriptHash[:]); err != nil {
		t.Fatalf("Witness bootstrap proof verifier rejected probe request: %v", err)
	}
	if len(request.Username) > 32 {
		t.Fatalf("generated username exceeds API limit: %q", request.Username)
	}
}

func TestProbeRequiresCreatedThenExactIdempotentRetry(t *testing.T) {
	var calls int
	var firstProof string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/accounts/bootstrap" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var req bootstrapRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		calls++
		proof := req.IdempotencyKey + req.DeviceBindingSignature
		if calls == 1 {
			firstProof = proof
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(bootstrapResponse{
				Status: "created", AccountID: "account_test_01", Username: req.Username,
				DeviceID: req.DeviceID, BootstrapEventID: "event_test_01",
			})
			return
		}
		if firstProof != proof {
			t.Error("retry changed idempotency key or device proof")
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(bootstrapResponse{
			Status: "already_created", AccountID: "account_test_01", Username: req.Username,
			DeviceID: req.DeviceID, BootstrapEventID: "event_test_01",
		})
	}))
	defer server.Close()

	if err := run(context.Background(), server.URL, 3*time.Second, server.Client()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("expected exactly two requests, got %d", calls)
	}
}

func TestProbeDoesNotFollowRedirect(t *testing.T) {
	var redirectedCalls int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectedCalls++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(bootstrapResponse{
			Status: "created", AccountID: "account_should_not_be_seen",
			Username: "mtlsprobe_test", DeviceID: "device_test_123", BootstrapEventID: "event_test",
		})
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	err := run(context.Background(), origin.URL, 3*time.Second, origin.Client())
	if err == nil || !strings.Contains(err.Error(), "expected 201 Created") {
		t.Fatalf("redirect was not rejected as unexpected API response: %v", err)
	}
	if redirectedCalls != 0 {
		t.Fatalf("probe followed redirect and disclosed ephemeral identity to target %d times", redirectedCalls)
	}
}

func TestProbeRejectsWrongHTTPOutcome(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"not_ready"}`))
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = time.Second
	err := run(context.Background(), server.URL, 3*time.Second, client)
	if err == nil || !strings.Contains(err.Error(), "expected 201 Created") {
		t.Fatalf("wrong HTTP outcome was not rejected precisely: %v", err)
	}
}
