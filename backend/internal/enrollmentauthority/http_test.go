package enrollmentauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
)

func newHTTPTestAuthority(t *testing.T) (*Service, ed25519.PublicKey) {
	t.Helper()
	return newTestAuthority(t, func() time.Time { return time.Now().UTC().Truncate(time.Second) })
}

func TestEnrollmentHTTPHealthReadinessAndHTTPSRequirement(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK || !strings.Contains(health.Body.String(), `"status":"ok"`) {
		t.Fatalf("health response status=%d body=%s", health.Code, health.Body.String())
	}
	if health.Header().Get("Cache-Control") != "no-store" || health.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security response headers are missing")
	}

	readyServer := httptest.NewTLSServer(handler)
	defer readyServer.Close()
	readyResponse, err := readyServer.Client().Get(readyServer.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = readyResponse.Body.Close()
	if readyResponse.StatusCode != http.StatusOK {
		t.Fatalf("readiness status=%d", readyResponse.StatusCode)
	}

	plain := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/bootstrap", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(plain, request)
	if plain.Code != http.StatusUpgradeRequired || !strings.Contains(plain.Body.String(), "https_required") {
		t.Fatalf("plain HTTP enrollment status=%d body=%s", plain.Code, plain.Body.String())
	}
}

func TestEnrollmentHTTPIssuesAndReplaysExactAttestation(t *testing.T) {
	service, issuerPublic := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	request := makeBootstrapRequest(t, "http_user", base64.RawURLEncoding.EncodeToString([]byte("http-idempotency")))
	first := postBootstrap(t, server, request)
	second := postBootstrap(t, server, request)
	if first != second {
		t.Fatal("HTTP idempotent retry returned a different signed attestation")
	}
	payload, err := first.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(first.IssuerSignature)
	if err != nil || !ed25519.Verify(issuerPublic, payload, signature) {
		t.Fatal("HTTP returned attestation with an invalid issuer signature")
	}
}

func TestRejectDuplicateJSONKeysIncludingEscapedAndNestedNames(t *testing.T) {
	for _, body := range []string{
		`{"username":"first","user\u006eame":"second"}`,
		`{"outer":{"id":1,"id":2}}`,
		`{"items":[{"device_id":"a","device_id":"b"}]}`,
	} {
		if err := rejectDuplicateJSONKeys([]byte(body)); err == nil {
			t.Fatalf("duplicate JSON key was accepted: %s", body)
		}
	}
	if err := rejectDuplicateJSONKeys([]byte(`{"outer":{"id":1},"items":[1,2]}`)); err != nil {
		t.Fatalf("valid nested JSON was rejected: %v", err)
	}
}

func TestEnrollmentHTTPFailsClosedWhenOperationalGateIsLost(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandlerWithGate(service, func(ctx context.Context) error {
		if ctx == nil {
			t.Fatal("operational gate received nil context")
		}
		return errors.New("singleton lock lost")
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	ready, err := server.Client().Get(server.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = ready.Body.Close()
	if ready.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readiness did not fail closed after gate loss: %d", ready.StatusCode)
	}

	request := makeBootstrapRequest(t, "gate_user", base64.RawURLEncoding.EncodeToString([]byte("gate-idempotency")))
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Post(server.URL+"/v1/bootstrap", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("bootstrap request proceeded after gate loss: %d", response.StatusCode)
	}
}

func TestEnrollmentHTTPRejectsMalformedDuplicateAndUnknownJSON(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	valid := makeBootstrapRequest(t, "strict_user", base64.RawURLEncoding.EncodeToString([]byte("strict-idempotency")))
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte(`{"username":"attacker",`), encoded[1:]...)
	unknown := append(bytes.TrimSuffix(encoded, []byte("}")), []byte(`,"unexpected":true}`)...)
	for name, body := range map[string][]byte{
		"duplicate key":   duplicate,
		"unknown field":   unknown,
		"multiple values": append(append([]byte(nil), encoded...), []byte(` {}`)...),
		"invalid json":    []byte(`{"username":`),
	} {
		t.Run(name, func(t *testing.T) {
			response, err := server.Client().Post(server.URL+"/v1/bootstrap", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusBadRequest {
				payload, _ := io.ReadAll(response.Body)
				t.Fatalf("status=%d body=%s", response.StatusCode, payload)
			}
		})
	}
}

func TestEnrollmentHTTPDoesNotDiscloseUsernameConflict(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	first := makeBootstrapRequest(t, "private_name", base64.RawURLEncoding.EncodeToString([]byte("first-idempotency")))
	_ = postBootstrap(t, server, first)
	conflict := makeBootstrapRequest(t, "private_name", base64.RawURLEncoding.EncodeToString([]byte("second-idempotency")))
	body, err := json.Marshal(conflict)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Post(server.URL+"/v1/bootstrap", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusConflict || string(content) != `{"error":"enrollment_conflict"}` {
		t.Fatalf("conflict disclosed details: status=%d body=%s", response.StatusCode, content)
	}
}

func TestEnrollmentHTTPRejectsOversizeAndWrongContentType(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	tooLarge := bytes.NewReader(bytes.Repeat([]byte("x"), maxBootstrapRequestBytes+1))
	response, err := server.Client().Post(server.URL+"/v1/bootstrap", "application/json", tooLarge)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body status=%d", response.StatusCode)
	}

	response, err = server.Client().Post(server.URL+"/v1/bootstrap", "text/plain", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content type status=%d", response.StatusCode)
	}
}

func TestEnrollmentHTTPRateLimitIsBoundedAndIgnoresForwardedHeaders(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	request := makeBootstrapRequest(t, "rate_user", base64.RawURLEncoding.EncodeToString([]byte("rate-limit-idem-01")))
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	for i := 0; i < int(bootstrapRateBurst); i++ {
		req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/bootstrap", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("request %d unexpectedly limited: status=%d", i+1, response.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/bootstrap", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("spoofed X-Forwarded-For bypassed process-local rate limit: status=%d", response.StatusCode)
	}
}

func TestEnrollmentHTTPRejectsQueryAndNonPostMethods(t *testing.T) {
	service, _ := newHTTPTestAuthority(t)
	handler, err := NewHTTPHandler(service)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	for _, target := range []string{server.URL + "/v1/bootstrap?username=leak", server.URL + "/v1/bootstrap"} {
		method := http.MethodGet
		request, _ := http.NewRequest(method, target, strings.NewReader("{}"))
		request.Header.Set("Content-Type", "application/json")
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		want := http.StatusMethodNotAllowed
		if strings.Contains(target, "?") {
			want = http.StatusBadRequest
		}
		if response.StatusCode != want {
			t.Fatalf("method=%s target=%s status=%d want=%d", method, target, response.StatusCode, want)
		}
	}
}

func TestEnrollmentReadinessFailsWhenStoreReportsUnavailable(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(private)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(Config{IssuerID: "issuer_ready_1", IssuerKeyID: recoverywitness.DeriveEnrollmentIssuerKeyID(public), WitnessID: "witness_ready_1", Signer: signer}, failingReadyStore{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Ready(context.Background()); err == nil {
		t.Fatal("readiness passed with an unavailable store")
	}
}

type failingReadyStore struct{}

func (failingReadyStore) Reserve(context.Context, Reservation) (Reservation, error) {
	return Reservation{}, errors.New("unavailable")
}
func (failingReadyStore) Complete(context.Context, string, [32]byte, []byte) ([]byte, error) {
	return nil, errors.New("unavailable")
}
func (failingReadyStore) Ready(context.Context) error { return errors.New("database unavailable") }

func postBootstrap(t *testing.T, server *httptest.Server, request BootstrapRequest) recoverywitness.BootstrapAttestation {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Post(server.URL+"/v1/bootstrap", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		payload, _ := io.ReadAll(response.Body)
		t.Fatalf("enrollment status=%d body=%s", response.StatusCode, payload)
	}
	var attestation recoverywitness.BootstrapAttestation
	if err := json.NewDecoder(response.Body).Decode(&attestation); err != nil {
		t.Fatal(err)
	}
	return attestation
}
