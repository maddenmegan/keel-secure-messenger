//go:build postgres

package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"example.org/keel/backend/internal/store"
	"example.org/keel/backend/migrations"
)

// TestPostgresHTTPRecoveryLifecycle exercises the real HTTP handlers against
// PostgreSQL, including account bootstrap, P-256 device login, signed recovery
// envelope persistence, API-process replacement, challenge-bound envelope
// restore, Ed25519 verification, root-authorized device recovery, and old
// session revocation. It is deliberately restricted to loopback *_test DBs.
func TestPostgresHTTPRecoveryLifecycle(t *testing.T) {
	rawURL := strings.TrimSpace(getenv("KEEL_TEST_DATABASE_URL"))
	if rawURL == "" {
		if getenv("CI") != "" {
			t.Fatal("KEEL_TEST_DATABASE_URL must be set in CI for PostgreSQL HTTP recovery tests")
		}
		t.Skip("set KEEL_TEST_DATABASE_URL to a disposable loopback PostgreSQL database named *_test")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal("KEEL_TEST_DATABASE_URL is invalid")
	}
	databaseName := strings.TrimPrefix(path.Clean(parsed.Path), "/")
	ip := net.ParseIP(parsed.Hostname())
	if databaseName == "_test" || !strings.HasSuffix(databaseName, "_test") {
		t.Fatalf("refusing database %q; test database name must end in _test", databaseName)
	}
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(parsed.Hostname(), "localhost") {
		t.Fatalf("refusing non-loopback PostgreSQL host %q", parsed.Hostname())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	openDB := func() *sql.DB {
		db, err := sql.Open("postgres", rawURL)
		if err != nil {
			t.Fatalf("open PostgreSQL: %v", err)
		}
		db.SetMaxOpenConns(8)
		db.SetMaxIdleConns(4)
		db.SetConnMaxLifetime(5 * time.Minute)
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			t.Fatalf("ping PostgreSQL: %v", err)
		}
		return db
	}
	username := ""
	db := openDB()
	defer func() {
		if db != nil {
			cleanup, cleanupCancel := context.WithTimeout(context.Background(), 3*time.Second)
			if username != "" {
				_, _ = db.ExecContext(cleanup, `DELETE FROM accounts WHERE username = $1`, username)
			}
			cleanupCancel()
			_ = db.Close()
		}
	}()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply PostgreSQL migrations: %v", err)
	}
	repo, err := store.NewSQL(db)
	if err != nil {
		t.Fatal(err)
	}

	accountIDSeed := make([]byte, 6)
	if _, err := rand.Read(accountIDSeed); err != nil {
		t.Fatal(err)
	}
	username = fmt.Sprintf("pgrecovery_%s", hex.EncodeToString(accountIDSeed))
	deviceID := testPostgresOpaqueID(t)
	newDeviceID := testPostgresOpaqueID(t)
	identityPublic, identityPrivate := testDeviceKey(t)
	devicePublic, devicePrivate := testDeviceKey(t)
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registrationToken := "keel-postgres-integration-token-32-bytes-minimum"

	server := httptest.NewServer(NewRouter(repo, Config{RegistrationToken: registrationToken, StorageMode: "postgresql"}))
	defer func() { server.Close() }()

	bootstrapSignature := signForTest(t, identityPrivate,
		deviceBootstrapPayloadV2(username, deviceID, devicePublic, rootPublic))
	bootstrapBody, _ := json.Marshal(map[string]string{
		"username": username, "device_id": deviceID,
		"signing_public_key":              base64.RawURLEncoding.EncodeToString(devicePublic),
		"identity_public_key":             base64.RawURLEncoding.EncodeToString(identityPublic),
		"account_root_signing_public_key": base64.RawURLEncoding.EncodeToString(rootPublic),
		"device_binding_signature":        base64.RawURLEncoding.EncodeToString(bootstrapSignature),
	})
	bootstrapResponse := postJSON(t, server.Client(), server.URL+"/v1/accounts/bootstrap", bootstrapBody, map[string]string{
		"X-Registration-Token": registrationToken,
	})
	if bootstrapResponse.StatusCode != http.StatusCreated {
		t.Fatalf("PostgreSQL account bootstrap: status=%d body=%s", bootstrapResponse.StatusCode, bootstrapResponse.Body)
	}
	var created struct {
		AccountID string `json:"account_id"`
	}
	decodeTestJSON(t, bootstrapResponse.Body, &created)
	if created.AccountID == "" {
		t.Fatal("bootstrap did not return an account ID")
	}

	challengeBody, _ := json.Marshal(map[string]string{"identifier": username, "device_id": deviceID})
	challengeResponse := postJSON(t, server.Client(), server.URL+"/v1/auth/challenges", challengeBody, nil)
	if challengeResponse.StatusCode != http.StatusCreated {
		t.Fatalf("create login challenge: status=%d body=%s", challengeResponse.StatusCode, challengeResponse.Body)
	}
	var loginChallenge struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	decodeTestJSON(t, challengeResponse.Body, &loginChallenge)
	loginChallengeBytes := decodeTestBase64(t, loginChallenge.Challenge)
	loginSignature := signForTest(t, devicePrivate,
		authSigningPayload(created.AccountID, deviceID, loginChallenge.ChallengeID, loginChallengeBytes))
	verifyBody, _ := json.Marshal(map[string]string{
		"identifier": username, "device_id": deviceID, "challenge_id": loginChallenge.ChallengeID,
		"signature": base64.RawURLEncoding.EncodeToString(loginSignature),
	})
	verifyResponse := postJSON(t, server.Client(), server.URL+"/v1/auth/verify", verifyBody, nil)
	if verifyResponse.StatusCode != http.StatusOK {
		t.Fatalf("verify login challenge: status=%d body=%s", verifyResponse.StatusCode, verifyResponse.Body)
	}
	var login struct {
		AccessToken string `json:"access_token"`
	}
	decodeTestJSON(t, verifyResponse.Body, &login)
	if login.AccessToken == "" {
		t.Fatal("login did not return an access token")
	}

	kdfParameters := json.RawMessage(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	envelope := store.RecoveryEnvelope{
		AccountID: created.AccountID, KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: append([]byte(nil), kdfParameters...), Salt: testBytesHTTP(32, 0x31),
		Nonce: testBytesHTTP(12, 0x51), Ciphertext: testBytesHTTP(89, 0x71),
	}
	envelopeSignature := ed25519.Sign(rootPrivate, recoveryEnvelopeSigningPayload(envelope))
	envelopeBody, _ := json.Marshal(map[string]any{
		"key_version": envelope.KeyVersion, "envelope_suite": envelope.EnvelopeSuite,
		"kdf_suite": envelope.KDFSuite, "kdf_parameters": kdfParameters,
		"kdf_salt":         base64.RawURLEncoding.EncodeToString(envelope.Salt),
		"nonce":            base64.RawURLEncoding.EncodeToString(envelope.Nonce),
		"wrapped_root_key": base64.RawURLEncoding.EncodeToString(envelope.Ciphertext),
		"root_signature":   base64.RawURLEncoding.EncodeToString(envelopeSignature),
	})
	envelopeRequest, _ := http.NewRequest(http.MethodPut, server.URL+"/v2/recovery/envelope", bytes.NewReader(envelopeBody))
	envelopeRequest.Header.Set("Content-Type", "application/json")
	envelopeRequest.Header.Set("Authorization", "Bearer "+login.AccessToken)
	envelopeResponse, err := server.Client().Do(envelopeRequest)
	if err != nil {
		t.Fatal(err)
	}
	envelopeResponseBody := readAndCloseTestResponse(t, envelopeResponse)
	if envelopeResponse.StatusCode != http.StatusCreated {
		t.Fatalf("save Recovery Envelope: status=%d body=%s", envelopeResponse.StatusCode, envelopeResponseBody)
	}
	stored, err := repo.GetActiveRecoveryEnvelope(ctx, created.AccountID)
	if err != nil || !bytes.Equal(stored.RootSignature, envelopeSignature) {
		t.Fatalf("signed envelope was not persisted exactly: signature_len=%d err=%v", len(stored.RootSignature), err)
	}

	// Replace both the API server and SQL pool. The signed envelope and session
	// must remain usable after this process-level restart boundary.
	server.Close()
	if err := db.Close(); err != nil {
		t.Fatalf("close first PostgreSQL pool: %v", err)
	}
	db = openDB()
	repo, err = store.NewSQL(db)
	if err != nil {
		t.Fatal(err)
	}
	stored, err = repo.GetActiveRecoveryEnvelope(ctx, created.AccountID)
	if err != nil || !bytes.Equal(stored.RootSignature, envelopeSignature) {
		t.Fatalf("signed envelope did not survive API/database-pool restart: err=%v", err)
	}
	server = httptest.NewServer(NewRouter(repo, Config{StorageMode: "postgresql"}))

	meRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	meRequest.Header.Set("Authorization", "Bearer "+login.AccessToken)
	meResponse, err := server.Client().Do(meRequest)
	if err != nil {
		t.Fatal(err)
	}
	meBody := readAndCloseTestResponse(t, meResponse)
	if meResponse.StatusCode != http.StatusOK || !strings.Contains(meBody, created.AccountID) {
		t.Fatalf("existing session did not survive API process replacement: status=%d body=%s", meResponse.StatusCode, meBody)
	}

	newDevicePublic, _ := testDeviceKey(t)
	recoveryStartBody, _ := json.Marshal(map[string]string{
		"identifier": username, "device_id": newDeviceID,
		"signing_public_key": base64.RawURLEncoding.EncodeToString(newDevicePublic),
	})
	recoveryStart := postJSON(t, server.Client(), server.URL+"/v2/recovery/challenges", recoveryStartBody, nil)
	if recoveryStart.StatusCode != http.StatusAccepted {
		t.Fatalf("start root recovery: status=%d body=%s", recoveryStart.StatusCode, recoveryStart.Body)
	}
	var recoveryChallengeResponse struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	decodeTestJSON(t, recoveryStart.Body, &recoveryChallengeResponse)
	recoveryChallengeValue := decodeTestBase64(t, recoveryChallengeResponse.Challenge)

	restoreBody, _ := json.Marshal(map[string]string{
		"challenge_id": recoveryChallengeResponse.ChallengeID,
		"challenge":    recoveryChallengeResponse.Challenge,
	})
	restoreResponse := postJSON(t, server.Client(), server.URL+"/v2/recovery/envelope/restore", restoreBody, nil)
	if restoreResponse.StatusCode != http.StatusOK || restoreResponse.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("restore signed envelope: status=%d cache=%q body=%s", restoreResponse.StatusCode, restoreResponse.Header.Get("Cache-Control"), restoreResponse.Body)
	}
	var restored struct {
		KeyVersion    int             `json:"key_version"`
		EnvelopeSuite string          `json:"envelope_suite"`
		KDFSuite      string          `json:"kdf_suite"`
		KDFParameters json.RawMessage `json:"kdf_parameters"`
		Salt          string          `json:"kdf_salt"`
		Nonce         string          `json:"nonce"`
		Ciphertext    string          `json:"wrapped_root_key"`
		Signature     string          `json:"root_signature"`
	}
	decodeTestJSON(t, restoreResponse.Body, &restored)
	restoredEnvelope := store.RecoveryEnvelope{
		AccountID: created.AccountID, KeyVersion: restored.KeyVersion,
		EnvelopeSuite: restored.EnvelopeSuite, KDFSuite: restored.KDFSuite,
		KDFParameters: restored.KDFParameters, Salt: decodeTestBase64(t, restored.Salt),
		Nonce: decodeTestBase64(t, restored.Nonce), Ciphertext: decodeTestBase64(t, restored.Ciphertext),
		RootSignature: decodeTestBase64(t, restored.Signature),
	}
	if !ed25519.Verify(rootPublic, recoveryEnvelopeSigningPayload(restoredEnvelope), restoredEnvelope.RootSignature) {
		t.Fatal("restored Recovery Envelope signature did not verify against the Account Root Public Key")
	}
	if !bytes.Equal(restoredEnvelope.KDFParameters, kdfParameters) {
		t.Fatalf("KDF parameter bytes changed in PostgreSQL: got=%s want=%s", restoredEnvelope.KDFParameters, kdfParameters)
	}

	recoveryChallenge := store.RecoveryChallenge{
		ID: recoveryChallengeResponse.ChallengeID, AccountID: created.AccountID, DeviceID: newDeviceID,
		SigningKey: newDevicePublic, Value: recoveryChallengeValue,
	}
	rootRecoverySignature := ed25519.Sign(rootPrivate, rootRecoverySigningPayload(recoveryChallenge))
	completeBody, _ := json.Marshal(map[string]string{
		"challenge_id":   recoveryChallenge.ID,
		"root_signature": base64.RawURLEncoding.EncodeToString(rootRecoverySignature),
	})
	completeResponse := postJSON(t, server.Client(), server.URL+"/v2/recovery/complete", completeBody, nil)
	if completeResponse.StatusCode != http.StatusOK {
		t.Fatalf("complete root-authorized recovery: status=%d body=%s", completeResponse.StatusCode, completeResponse.Body)
	}
	var recovered struct {
		AccessToken string `json:"access_token"`
		DeviceID    string `json:"device_id"`
	}
	decodeTestJSON(t, completeResponse.Body, &recovered)
	if recovered.AccessToken == "" || recovered.DeviceID != newDeviceID {
		t.Fatalf("recovery returned invalid device/session: %+v", recovered)
	}

	oldSessionRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	oldSessionRequest.Header.Set("Authorization", "Bearer "+login.AccessToken)
	oldSessionResponse, err := server.Client().Do(oldSessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	oldSessionBody := readAndCloseTestResponse(t, oldSessionResponse)
	if oldSessionResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old session remained active after recovery: status=%d body=%s", oldSessionResponse.StatusCode, oldSessionBody)
	}
	newSessionRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	newSessionRequest.Header.Set("Authorization", "Bearer "+recovered.AccessToken)
	newSessionResponse, err := server.Client().Do(newSessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	newSessionBody := readAndCloseTestResponse(t, newSessionResponse)
	if newSessionResponse.StatusCode != http.StatusOK || !strings.Contains(newSessionBody, newDeviceID) {
		t.Fatalf("new session is not active: status=%d body=%s", newSessionResponse.StatusCode, newSessionBody)
	}

	replayResponse := postJSON(t, server.Client(), server.URL+"/v2/recovery/complete", completeBody, nil)
	if replayResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("recovery challenge replay was not rejected: status=%d body=%s", replayResponse.StatusCode, replayResponse.Body)
	}
}

func postJSON(t *testing.T, client *http.Client, target string, body []byte, headers map[string]string) *testHTTPResponse {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	bodyText := readAndCloseTestResponse(t, response)
	return &testHTTPResponse{StatusCode: response.StatusCode, Header: response.Header.Clone(), Body: bodyText}
}

type testHTTPResponse struct {
	StatusCode int
	Header     http.Header
	Body       string
}

func readAndCloseTestResponse(t *testing.T, response *http.Response) string {
	t.Helper()
	defer response.Body.Close()
	var body bytes.Buffer
	if _, err := body.ReadFrom(response.Body); err != nil {
		t.Fatal(err)
	}
	return body.String()
}

func decodeTestJSON(t *testing.T, body string, target any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), target); err != nil {
		t.Fatalf("decode JSON response: %v; body=%s", err, body)
	}
}

func decodeTestBase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("decode base64url value: %v", err)
	}
	return decoded
}

func testPostgresOpaqueID(t *testing.T) string {
	t.Helper()
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(value)
}

func getenv(name string) string { return strings.TrimSpace(os.Getenv(name)) }
