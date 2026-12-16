package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"example.org/keel/backend/internal/enrollmentauthority"
	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/store"
	"example.org/keel/backend/internal/witnesshttp"
)

type failingBootstrapWitness struct{}

func (failingBootstrapWitness) Register(context.Context, recoverywitness.BootstrapAttestation) error {
	return errors.New("simulated witness outage")
}

func TestAuthorityBootstrapEndToEndAndExactRetry(t *testing.T) {
	memory, handler, requestBody, username, identityDER := newAuthorityBootstrapTestStack(t, nil)
	server := httptest.NewServer(handler)
	defer server.Close()

	readiness, err := server.Client().Get(server.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = readiness.Body.Close()
	if readiness.StatusCode != http.StatusOK {
		t.Fatalf("API readiness did not verify both HTTPS trust dependencies: %d", readiness.StatusCode)
	}

	first := postAuthorityBootstrap(t, server, requestBody)
	if first.Code != http.StatusCreated {
		t.Fatalf("first bootstrap status=%d body=%s", first.Code, first.Body.String())
	}
	var firstResult map[string]string
	if err := json.Unmarshal(first.Body.Bytes(), &firstResult); err != nil {
		t.Fatal(err)
	}
	if firstResult["status"] != "created" || firstResult["username"] != username || firstResult["account_id"] == "" || firstResult["bootstrap_event_id"] == "" {
		t.Fatalf("unexpected bootstrap result: %+v", firstResult)
	}
	accountID, storedIdentity, err := memory.FindAccountIdentity(context.Background(), username)
	if err != nil || accountID != firstResult["account_id"] || !bytes.Equal(storedIdentity, identityDER) {
		t.Fatalf("account identity was not durably represented in API store: id=%q err=%v", accountID, err)
	}

	second := postAuthorityBootstrap(t, server, requestBody)
	if second.Code != http.StatusOK {
		t.Fatalf("exact retry status=%d body=%s", second.Code, second.Body.String())
	}
	var retryResult map[string]string
	if err := json.Unmarshal(second.Body.Bytes(), &retryResult); err != nil {
		t.Fatal(err)
	}
	if retryResult["status"] != "already_created" || retryResult["account_id"] != firstResult["account_id"] || retryResult["bootstrap_event_id"] != firstResult["bootstrap_event_id"] {
		t.Fatalf("exact retry changed identity mapping: first=%+v retry=%+v", firstResult, retryResult)
	}
}

func TestAuthorityBootstrapDoesNotCreateAccountWhenWitnessFails(t *testing.T) {
	memory, handler, requestBody, username, _ := newAuthorityBootstrapTestStack(t, failingBootstrapWitness{})
	server := httptest.NewServer(handler)
	defer server.Close()

	readiness, err := server.Client().Get(server.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = readiness.Body.Close()
	if readiness.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("API marked itself ready while Witness readiness could not be verified: %d", readiness.StatusCode)
	}

	response := postAuthorityBootstrap(t, server, requestBody)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("Witness outage status=%d body=%s", response.Code, response.Body.String())
	}
	if _, _, err := memory.FindAccountIdentity(context.Background(), username); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("API created account before Witness accepted registration: %v", err)
	}
}

func TestAuthorityBootstrapDisablesLegacyRegistrationTokenRoute(t *testing.T) {
	_, handler, _, _, _ := newAuthorityBootstrapTestStack(t, nil)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/accounts/bootstrap", bytes.NewBufferString(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Registration-Token", "a-legacy-registration-token-long-enough")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusGone || !bytes.Contains(recorder.Body.Bytes(), []byte("legacy_bootstrap_disabled")) {
		t.Fatalf("legacy bootstrap was not disabled while independent authority is configured: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func postAuthorityBootstrap(t *testing.T, server *httptest.Server, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, server.URL+"/v2/accounts/bootstrap", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	recorder := httptest.NewRecorder()
	recorder.Code = response.StatusCode
	recorder.HeaderMap = response.Header.Clone()
	_, _ = recorder.Body.ReadFrom(response.Body)
	return recorder
}

func newAuthorityBootstrapTestStack(t *testing.T, witnessOverride BootstrapWitnessRegistrar) (*store.Memory, http.Handler, []byte, string, []byte) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	issuerPublic, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerKeyID := recoverywitness.DeriveEnrollmentIssuerKeyID(issuerPublic)
	signer, err := enrollmentauthority.NewEd25519Signer(issuerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	eaService, err := enrollmentauthority.NewService(enrollmentauthority.Config{
		IssuerID: "enroll_authority_test", IssuerKeyID: issuerKeyID,
		WitnessID: "witness_primary_test", Signer: signer,
		Now: func() time.Time { return now },
	}, enrollmentauthority.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	eaHandler, err := enrollmentauthority.NewHTTPHandler(eaService)
	if err != nil {
		t.Fatal(err)
	}
	eaServer := httptest.NewTLSServer(eaHandler)
	t.Cleanup(eaServer.Close)
	eaClient, err := enrollmentauthority.NewHTTPClient(eaServer.URL, eaServer.Client())
	if err != nil {
		t.Fatal(err)
	}

	witnessPublic, witnessPrivate, err := recoverywitness.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_ = witnessPublic
	witnessState, err := recoverywitness.NewMemoryWitness("witness_primary_test", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	policy := recoverywitness.AttestationPolicy{
		IssuerID: "enroll_authority_test", IssuerKeyID: issuerKeyID,
		WitnessID: "witness_primary_test", IssuerPublicKey: issuerPublic,
		Now: func() time.Time { return now },
	}
	witnessHandler := witnesshttp.NewHandler(witnesshttp.Config{
		State: witnessState, Verifier: policy, Now: func() time.Time { return now },
		ReadyCheck: func(context.Context) error { return nil },
	})
	witnessServer := httptest.NewTLSServer(witnessHandler)
	t.Cleanup(witnessServer.Close)
	witnessClient, err := witnesshttp.NewRegistrationClient(witnessServer.URL, witnessServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	if witnessOverride != nil {
		witnessClient = nil
	}

	memory := store.NewMemory()
	var registrar BootstrapWitnessRegistrar = witnessClient
	if witnessOverride != nil {
		registrar = witnessOverride
	}
	api := NewRouter(memory, Config{BootstrapAuthority: eaClient, BootstrapWitness: registrar})

	identityPublicDER, identityPrivate := testDeviceKey(t)
	deviceSigningDER, _ := testDeviceKey(t)
	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	username := "authority_user"
	deviceID := "device_authority_01"
	signature := signForTest(t, identityPrivate, deviceBootstrapPayloadV2(username, deviceID, deviceSigningDER, rootPublic))
	request := authorityBootstrapRequest{
		IdempotencyKey: base64.RawURLEncoding.EncodeToString([]byte("sixteen-byte-key")),
		Username:       username, DeviceID: deviceID,
		SigningPublicKey:            base64.RawURLEncoding.EncodeToString(deviceSigningDER),
		IdentityPublicKey:           base64.RawURLEncoding.EncodeToString(identityPublicDER),
		AccountRootSigningPublicKey: base64.RawURLEncoding.EncodeToString(rootPublic),
		DeviceBindingSignature:      base64.RawURLEncoding.EncodeToString(signature),
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return memory, api, body, username, identityPublicDER
}
