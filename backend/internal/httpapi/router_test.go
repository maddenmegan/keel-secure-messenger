package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.org/keel/backend/internal/store"
)

var testAccountIDs = map[string]map[string]string{}

// tamperingEnvelopeStore simulates database/storage corruption after an envelope
// has been accepted. The HTTP restore handler must detect it before release.
type tamperingEnvelopeStore struct{ store.Store }

func (s tamperingEnvelopeStore) GetActiveRecoveryEnvelope(ctx context.Context, accountID string) (store.RecoveryEnvelope, error) {
	envelope, err := s.Store.GetActiveRecoveryEnvelope(ctx, accountID)
	if err == nil && len(envelope.RootSignature) == ed25519.SignatureSize {
		envelope.RootSignature[0] ^= 0xff
	}
	return envelope, err
}

func TestRecoveryEnvelopeSigningPayloadMatchesCrossLanguageGoldenVector(t *testing.T) {
	sequence := func(length, start int) []byte {
		result := make([]byte, length)
		for i := range result {
			result[i] = byte(start + i)
		}
		return result
	}
	parameters := []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	envelope := store.RecoveryEnvelope{
		AccountID: "acct_vector", KeyVersion: 3,
		EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: parameters, Salt: sequence(32, 0), Nonce: sequence(12, 32), Ciphertext: sequence(89, 0),
	}
	const expectedPayload = "KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\nacct_vector\n3\nAES-256-GCM\nHKDF-SHA-256\n" +
		"eyJmb3JtYXRfdmVyc2lvbiI6MSwiaGtkZl9pbmZvIjoiS0VFTC9BQ0NPVU5ULVJFQ09WRVJZLUVOVkVMT1BFL0tFSy9WMSJ9\n" +
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\nICEiIyQlJicoKSor\n" +
		"fRl4plrJTbvNxi49gYUCmf4Vfdm3vZ4BsXAVYhDSgVo"
	if got := string(recoveryEnvelopeSigningPayload(envelope)); got != expectedPayload {
		t.Fatalf("canonical payload mismatch:\n got: %s\nwant: %s", got, expectedPayload)
	}
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	signature := ed25519.Sign(privateKey, []byte(expectedPayload))
	const expectedSignatureHex = "d523c78f0b0f08ad9212535739d83c18d8d17f052b42ed34a5e2de5ead250e1aa720ec952924bf8270877509df7204a8bac5a5134d8283168e6b71dec6c8f00b"
	if hex.EncodeToString(signature) != expectedSignatureHex {
		t.Fatalf("signature mismatch: %x", signature)
	}
	if !ed25519.Verify(privateKey.Public().(ed25519.PublicKey), recoveryEnvelopeSigningPayload(envelope), signature) {
		t.Fatal("Go Ed25519 verification failed for cross-language golden vector")
	}
	for i := range seed {
		seed[i] = 0
	}
	for i := range privateKey {
		privateKey[i] = 0
	}
}

func TestIPLimiterEnforcesWindowAndBoundsMemory(t *testing.T) {
	limiter := newIPLimiter()
	start := time.Date(2026, time.December, 9, 10, 0, 0, 0, time.UTC)
	if !limiter.allow("challenge/127.0.0.1", 2, time.Minute, start) {
		t.Fatal("first request should be allowed")
	}
	if !limiter.allow("challenge/127.0.0.1", 2, time.Minute, start.Add(time.Second)) {
		t.Fatal("second request should be allowed")
	}
	if limiter.allow("challenge/127.0.0.1", 2, time.Minute, start.Add(2*time.Second)) {
		t.Fatal("third request inside the window should be denied")
	}
	if !limiter.allow("challenge/127.0.0.1", 2, time.Minute, start.Add(time.Minute)) {
		t.Fatal("request after the window should be allowed")
	}
	for i := 0; i < 5000; i++ {
		key := fmt.Sprintf("send/198.51.100.%d", i)
		limiter.allow(key, 1, time.Minute, start.Add(time.Minute+time.Second))
	}
	if got := len(limiter.windows); got > 4096 {
		t.Fatalf("rate limiter memory bound exceeded: %d entries", got)
	}
}

func TestHealthAndReadiness(t *testing.T) {
	handler := NewRouter(store.NewMemory(), Config{})
	for path, expected := range map[string]int{"/healthz": http.StatusOK, "/readyz": http.StatusOK, "/v1/messages": http.StatusNotFound} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		handler.ServeHTTP(recorder, request)
		if recorder.Code != expected {
			t.Errorf("%s: expected %d, got %d", path, expected, recorder.Code)
		}
		if path == "/readyz" {
			var payload map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if payload["storage"] != "ephemeral-memory" || !strings.Contains(payload["warning"].(string), "lost on restart") {
				t.Fatalf("memory readiness metadata is inaccurate: %+v", payload)
			}
		}
	}

	fileHandler := NewRouter(store.NewMemory(), Config{StorageMode: "development-file-snapshot"})
	recorder := httptest.NewRecorder()
	fileHandler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	var fileStatus map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &fileStatus); err != nil {
		t.Fatal(err)
	}
	if fileStatus["storage"] != "development-file-snapshot" || !strings.Contains(fileStatus["warning"].(string), "not encrypted at rest") {
		t.Fatalf("file-store readiness metadata is inaccurate: %+v", fileStatus)
	}
}

func TestPostgresReadinessChecksDatabaseConnectivity(t *testing.T) {
	good := NewRouter(pingableStore{Store: store.NewMemory()}, Config{StorageMode: "postgresql"})
	okRecorder := httptest.NewRecorder()
	good.ServeHTTP(okRecorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if okRecorder.Code != http.StatusOK || !strings.Contains(okRecorder.Body.String(), `"status":"ready"`) {
		t.Fatalf("expected ready response for healthy DB, got %d %s", okRecorder.Code, okRecorder.Body.String())
	}

	bad := NewRouter(pingableStore{Store: store.NewMemory(), err: errors.New("database connection refused")}, Config{StorageMode: "postgresql"})
	badRecorder := httptest.NewRecorder()
	bad.ServeHTTP(badRecorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if badRecorder.Code != http.StatusServiceUnavailable || !strings.Contains(badRecorder.Body.String(), `"status":"not-ready"`) {
		t.Fatalf("expected not-ready response for unhealthy DB, got %d %s", badRecorder.Code, badRecorder.Body.String())
	}
	if strings.Contains(badRecorder.Body.String(), "connection refused") {
		t.Fatal("readiness endpoint leaked internal database error")
	}
}

type pingableStore struct {
	store.Store
	err error
}

func (p pingableStore) Ping(context.Context) error { return p.err }

func TestBootstrapRequiresRegistrationToken(t *testing.T) {
	handler := NewRouter(store.NewMemory(), Config{})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/accounts/bootstrap", bytes.NewBufferString(`{"username":"alice"}`))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected registration disabled, got %d", recorder.Code)
	}
}

func TestChallengeIsSingleUse(t *testing.T) {
	publicKey, privateKey := testDeviceKey(t)
	accountID, deviceID := "acct_test_0001", "device_test_0001"
	memory := store.NewMemory()
	now := time.Now().UTC()
	if err := memory.CreateAccount(context.Background(), store.Account{ID: accountID, Username: "alice", IdentityPublicKey: publicKey, CreatedAt: now}, store.Device{ID: deviceID, AccountID: accountID, SigningKey: publicKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	handler := NewRouter(memory, Config{RegistrationToken: "x", Now: func() time.Time { return now }})
	challengeValue := bytes.Repeat([]byte{7}, 32)
	challenge := store.Challenge{ID: "challenge_test", AccountID: accountID, DeviceID: deviceID, Value: challengeValue, ExpiresAt: now.Add(time.Minute)}
	if err := memory.CreateChallenge(context.Background(), challenge); err != nil {
		t.Fatal(err)
	}
	signature := signForTest(t, privateKey, authSigningPayload(accountID, deviceID, challenge.ID, challengeValue))
	payload := map[string]string{"identifier": "alice", "device_id": deviceID, "challenge_id": challenge.ID, "signature": base64.RawURLEncoding.EncodeToString(signature)}
	body, _ := json.Marshal(payload)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/auth/verify", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("first use expected 200, got %d: %s", recorder.Code, recorder.Body.String())
	}
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/v1/auth/verify", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("replay expected 401, got %d", recorder.Code)
	}
}

func TestSignedMailboxRoundTripAndDeviceRevocation(t *testing.T) {
	memory := store.NewMemory()
	server := httptest.NewServer(NewRouter(memory, Config{RegistrationToken: "test-token"}))
	defer server.Close()

	alicePub, alicePriv := testDeviceKey(t)
	aliceIdentityPub, aliceIdentityPriv := testDeviceKey(t)
	bobPub, bobPriv := testDeviceKey(t)
	bobIdentityPub, bobIdentityPriv := testDeviceKey(t)
	aliceID, aliceDevice := bootstrap(t, server, "alice", alicePub, aliceIdentityPub, aliceIdentityPriv)
	bobID, bobDevice := bootstrap(t, server, "bob", bobPub, bobIdentityPub, bobIdentityPriv)
	aliceToken := login(t, server, "alice", aliceDevice, alicePriv)
	bobToken := login(t, server, "bob", bobDevice, bobPriv)

	ciphertext := []byte("opaque-ciphertext-example")
	messageID := "msg-unit-001"
	signature := signForTest(t, alicePriv, messageSigningPayload(messageID, aliceID, aliceDevice, bobID, bobDevice, ciphertext))
	envelope := signedEnvelope{MessageID: messageID, RecipientAccountID: bobID, RecipientDeviceID: bobDevice, Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext), Signature: base64.RawURLEncoding.EncodeToString(signature)}
	body, _ := json.Marshal(envelope)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/mailbox/messages", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+aliceToken)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("send failed: %d", response.StatusCode)
	}

	// An existing trusted device can authorize a new device without exporting
	// the account identity private key. The new device receives its own keypair.
	aliceSecondPub, aliceSecondPriv := testDeviceKey(t)
	aliceSecondDevice := "device-alice-2"

	// A normal device-authentication key cannot approve another device; only
	// the account identity key may authorize enrollment.
	wrongApproverSignature := signForTest(t, alicePriv, deviceLinkPayload(aliceID, aliceSecondDevice, aliceSecondPub))
	wrongApproverBody, _ := json.Marshal(map[string]string{
		"device_id":                aliceSecondDevice,
		"signing_public_key":       base64.RawURLEncoding.EncodeToString(aliceSecondPub),
		"device_binding_signature": base64.RawURLEncoding.EncodeToString(wrongApproverSignature),
	})
	wrongApproverReq, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/devices", bytes.NewReader(wrongApproverBody))
	wrongApproverReq.Header.Set("Content-Type", "application/json")
	wrongApproverReq.Header.Set("Authorization", "Bearer "+aliceToken)
	wrongApproverResp, err := http.DefaultClient.Do(wrongApproverReq)
	if err != nil {
		t.Fatal(err)
	}
	wrongApproverResp.Body.Close()
	if wrongApproverResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("device-key approval expected 401, got %d", wrongApproverResp.StatusCode)
	}

	linkSignature := signForTest(t, aliceIdentityPriv, deviceLinkPayload(aliceID, aliceSecondDevice, aliceSecondPub))
	linkBody, _ := json.Marshal(map[string]string{
		"device_id":                aliceSecondDevice,
		"signing_public_key":       base64.RawURLEncoding.EncodeToString(aliceSecondPub),
		"device_binding_signature": base64.RawURLEncoding.EncodeToString(linkSignature),
	})
	linkReq, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/devices", bytes.NewReader(linkBody))
	linkReq.Header.Set("Content-Type", "application/json")
	linkReq.Header.Set("Authorization", "Bearer "+aliceToken)
	linkResponse, err := http.DefaultClient.Do(linkReq)
	if err != nil {
		t.Fatal(err)
	}
	linkResponse.Body.Close()
	if linkResponse.StatusCode != http.StatusCreated {
		t.Fatalf("device linking failed: %d", linkResponse.StatusCode)
	}
	aliceSecondToken := login(t, server, "alice", aliceSecondDevice, aliceSecondPriv)
	devicesReq, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/devices", nil)
	devicesReq.Header.Set("Authorization", "Bearer "+aliceToken)
	devicesResponse, err := http.DefaultClient.Do(devicesReq)
	if err != nil {
		t.Fatal(err)
	}
	var deviceList struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.NewDecoder(devicesResponse.Body).Decode(&deviceList); err != nil {
		t.Fatal(err)
	}
	devicesResponse.Body.Close()
	if len(deviceList.Devices) != 2 {
		t.Fatalf("expected 2 linked devices, got %d", len(deviceList.Devices))
	}

	// Sender cannot read another account's mailbox.
	inboxRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/mailbox/messages", nil)
	inboxRequest.Header.Set("Authorization", "Bearer "+aliceToken)
	inboxResponse, err := http.DefaultClient.Do(inboxRequest)
	if err != nil {
		t.Fatal(err)
	}
	var senderInbox struct {
		Messages []json.RawMessage `json:"messages"`
	}
	_ = json.NewDecoder(inboxResponse.Body).Decode(&senderInbox)
	inboxResponse.Body.Close()
	if len(senderInbox.Messages) != 0 {
		t.Fatal("sender must not read recipient mailbox")
	}

	// Recipient receives the opaque ciphertext and can acknowledge it.
	inboxRequest, _ = http.NewRequest(http.MethodGet, server.URL+"/v1/mailbox/messages", nil)
	inboxRequest.Header.Set("Authorization", "Bearer "+bobToken)
	inboxResponse, err = http.DefaultClient.Do(inboxRequest)
	if err != nil {
		t.Fatal(err)
	}
	var recipientInbox struct {
		Messages []struct {
			MessageID  string `json:"message_id"`
			Ciphertext string `json:"ciphertext"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(inboxResponse.Body).Decode(&recipientInbox); err != nil {
		t.Fatal(err)
	}
	inboxResponse.Body.Close()
	if len(recipientInbox.Messages) != 1 {
		t.Fatalf("expected one message, got %d", len(recipientInbox.Messages))
	}
	recovered, _ := base64.RawURLEncoding.DecodeString(recipientInbox.Messages[0].Ciphertext)
	if !bytes.Equal(recovered, ciphertext) {
		t.Fatal("ciphertext changed in transit")
	}

	ack, _ := http.NewRequest(http.MethodDelete, server.URL+"/v1/mailbox/messages/"+messageID, nil)
	ack.Header.Set("Authorization", "Bearer "+bobToken)
	ackResponse, err := http.DefaultClient.Do(ack)
	if err != nil {
		t.Fatal(err)
	}
	ackResponse.Body.Close()
	if ackResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("ack expected 204, got %d", ackResponse.StatusCode)
	}

	// A forged signature must be rejected.
	envelope.MessageID = "msg-forged"
	envelope.Signature = base64.RawURLEncoding.EncodeToString([]byte{0, 0, 0, 0, 0, 0, 0, 0})
	forged, _ := json.Marshal(envelope)
	forgedReq, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/mailbox/messages", bytes.NewReader(forged))
	forgedReq.Header.Set("Content-Type", "application/json")
	forgedReq.Header.Set("Authorization", "Bearer "+aliceToken)
	forgedResp, err := http.DefaultClient.Do(forgedReq)
	if err != nil {
		t.Fatal(err)
	}
	forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forged signature expected 401, got %d", forgedResp.StatusCode)
	}

	// Revoking a device invalidates its active bearer tokens.
	revoke, _ := http.NewRequest(http.MethodDelete, server.URL+"/v1/devices/"+bobDevice, nil)
	revoke.Header.Set("Authorization", "Bearer "+aliceToken)
	// Alice cannot revoke Bob's device.
	revokeResp, err := http.DefaultClient.Do(revoke)
	if err != nil {
		t.Fatal(err)
	}
	revokeResp.Body.Close()
	if revokeResp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-account revocation expected 404, got %d", revokeResp.StatusCode)
	}

	selfOwnedRevoke, _ := http.NewRequest(http.MethodDelete, server.URL+"/v1/devices/"+aliceSecondDevice, nil)
	selfOwnedRevoke.Header.Set("Authorization", "Bearer "+aliceToken)
	selfOwnedResponse, err := http.DefaultClient.Do(selfOwnedRevoke)
	if err != nil {
		t.Fatal(err)
	}
	selfOwnedResponse.Body.Close()
	if selfOwnedResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("owned device revocation expected 204, got %d", selfOwnedResponse.StatusCode)
	}
	secondMe, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	secondMe.Header.Set("Authorization", "Bearer "+aliceSecondToken)
	secondMeResponse, err := http.DefaultClient.Do(secondMe)
	if err != nil {
		t.Fatal(err)
	}
	secondMeResponse.Body.Close()
	if secondMeResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device token expected 401, got %d", secondMeResponse.StatusCode)
	}
}

func TestFileStoreHTTPStateSurvivesServerRestart(t *testing.T) {
	dir := t.TempDir() + "/persistent-store"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	const accountID = "acct_persist_001"
	const deviceID = "device_persist_001"
	const accessToken = "persisted-development-session-token"
	tokenHash := sha256.Sum256([]byte(accessToken))

	persistent, err := store.OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistent.CreateAccount(ctx, store.Account{
		ID: accountID, Username: "persistent-user", IdentityPublicKey: []byte("identity-public-key"), CreatedAt: now,
	}, store.Device{
		ID: deviceID, AccountID: accountID, SigningKey: []byte("device-public-key"), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := persistent.CreateSession(ctx, store.Session{
		TokenHash: tokenHash, AccountID: accountID, DeviceID: deviceID, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := persistent.CreateMessage(ctx, store.Message{
		ID: "persisted-message-1", SenderAccountID: accountID, SenderDeviceID: deviceID,
		RecipientAccountID: accountID, RecipientDeviceID: deviceID,
		Ciphertext: []byte("opaque-message-payload"), Signature: []byte("signature"),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := persistent.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen the data directory as if the API process had restarted.
	reopened, err := store.OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	server := httptest.NewServer(NewRouter(reopened, Config{}))
	defer server.Close()

	meRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	meRequest.Header.Set("Authorization", "Bearer "+accessToken)
	meResponse, err := http.DefaultClient.Do(meRequest)
	if err != nil {
		t.Fatal(err)
	}
	var me struct {
		AccountID string `json:"account_id"`
		DeviceID  string `json:"device_id"`
	}
	if err := json.NewDecoder(meResponse.Body).Decode(&me); err != nil {
		meResponse.Body.Close()
		t.Fatal(err)
	}
	meResponse.Body.Close()
	if meResponse.StatusCode != http.StatusOK || me.AccountID != accountID || me.DeviceID != deviceID {
		t.Fatalf("persisted session failed after restart: status=%d me=%+v", meResponse.StatusCode, me)
	}

	inboxRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/mailbox/messages", nil)
	inboxRequest.Header.Set("Authorization", "Bearer "+accessToken)
	inboxResponse, err := http.DefaultClient.Do(inboxRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer inboxResponse.Body.Close()
	var inbox struct {
		Messages []struct {
			MessageID  string `json:"message_id"`
			Ciphertext string `json:"ciphertext"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(inboxResponse.Body).Decode(&inbox); err != nil {
		t.Fatal(err)
	}
	if inboxResponse.StatusCode != http.StatusOK || len(inbox.Messages) != 1 || inbox.Messages[0].MessageID != "persisted-message-1" {
		t.Fatalf("pending inbox message did not survive restart: status=%d inbox=%+v", inboxResponse.StatusCode, inbox)
	}
	payload, err := base64.RawURLEncoding.DecodeString(inbox.Messages[0].Ciphertext)
	if err != nil || string(payload) != "opaque-message-payload" {
		t.Fatalf("persisted opaque payload changed: payload=%q err=%v", payload, err)
	}
}

func bootstrap(t *testing.T, server *httptest.Server, username string, signingPublicKey []byte, identityPublicKey []byte, identityPrivateKey *ecdsa.PrivateKey) (string, string) {
	t.Helper()
	deviceID := "device-" + username
	bindingSignature := signForTest(t, identityPrivateKey, deviceBootstrapPayload(username, deviceID, signingPublicKey))
	payload := map[string]string{
		"username":                 username,
		"device_id":                deviceID,
		"signing_public_key":       base64.RawURLEncoding.EncodeToString(signingPublicKey),
		"identity_public_key":      base64.RawURLEncoding.EncodeToString(identityPublicKey),
		"device_binding_signature": base64.RawURLEncoding.EncodeToString(bindingSignature),
	}
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/accounts/bootstrap", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Registration-Token", "test-token")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("bootstrap failed: %d", response.StatusCode)
	}
	var result struct {
		AccountID string `json:"account_id"`
		DeviceID  string `json:"device_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if testAccountIDs[server.URL] == nil {
		testAccountIDs[server.URL] = make(map[string]string)
	}
	testAccountIDs[server.URL][username] = result.AccountID
	return result.AccountID, result.DeviceID
}

func login(t *testing.T, server *httptest.Server, identifier, deviceID string, privateKey *ecdsa.PrivateKey) string {
	t.Helper()
	payload := map[string]string{"identifier": identifier, "device_id": deviceID}
	body, _ := json.Marshal(payload)
	response, err := http.Post(server.URL+"/v1/auth/challenges", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var challenge struct {
		ID    string `json:"challenge_id"`
		Value string `json:"challenge"`
	}
	if err := json.NewDecoder(response.Body).Decode(&challenge); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	challengeBytes, err := base64.RawURLEncoding.DecodeString(challenge.Value)
	if err != nil {
		t.Fatal(err)
	}
	signature := signForTest(t, privateKey, authSigningPayload(testAccountIDs[server.URL][identifier], deviceID, challenge.ID, challengeBytes))
	verify, _ := json.Marshal(map[string]string{"identifier": identifier, "device_id": deviceID, "challenge_id": challenge.ID, "signature": base64.RawURLEncoding.EncodeToString(signature)})
	verifyResponse, err := http.Post(server.URL+"/v1/auth/verify", "application/json", bytes.NewReader(verify))
	if err != nil {
		t.Fatal(err)
	}
	defer verifyResponse.Body.Close()
	if verifyResponse.StatusCode != http.StatusOK {
		t.Fatalf("verify failed: status=%d", verifyResponse.StatusCode)
	}
	var result struct {
		Token string `json:"access_token"`
	}
	if err := json.NewDecoder(verifyResponse.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result.Token
}

func TestCanonicalDeviceSigningPayloads(t *testing.T) {
	key := []byte{0xfb, 0xff, 0x00}
	wantBootstrap := "KEEL-DEVICE-BOOTSTRAP-V1\nalice\ndevice_123456\n" + base64.RawURLEncoding.EncodeToString(key)
	if got := string(deviceBootstrapPayload("alice", "device_123456", key)); got != wantBootstrap {
		t.Fatalf("bootstrap payload mismatch\nwant: %q\n got: %q", wantBootstrap, got)
	}
	wantLink := "KEEL-DEVICE-LINK-V1\nacct_123456\ndevice_123456\n" + base64.RawURLEncoding.EncodeToString(key)
	if got := string(deviceLinkPayload("acct_123456", "device_123456", key)); got != wantLink {
		t.Fatalf("device link payload mismatch\nwant: %q\n got: %q", wantLink, got)
	}
}

func TestBootstrapRejectsUnboundDeviceSigningKey(t *testing.T) {
	server := httptest.NewServer(NewRouter(store.NewMemory(), Config{RegistrationToken: "test-token"}))
	defer server.Close()

	signingPublic, _ := testDeviceKey(t)
	identityPublic, _ := testDeviceKey(t)
	_, wrongIdentityPrivate := testDeviceKey(t)
	deviceID := "device-unbound-1"
	wrongSignature := signForTest(t, wrongIdentityPrivate, deviceBootstrapPayload("mallory", deviceID, signingPublic))
	payload := map[string]string{
		"username":                 "mallory",
		"device_id":                deviceID,
		"signing_public_key":       base64.RawURLEncoding.EncodeToString(signingPublic),
		"identity_public_key":      base64.RawURLEncoding.EncodeToString(identityPublic),
		"device_binding_signature": base64.RawURLEncoding.EncodeToString(wrongSignature),
	}
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/accounts/bootstrap", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Registration-Token", "test-token")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid key binding, got %d", response.StatusCode)
	}
}

func testDeviceKey(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := marshalDevicePublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey, privateKey
}

func signForTest(t *testing.T, privateKey *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	signature, err := signDevicePayload(privateKey, message)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestBootstrapRateLimitsFailedRegistrationTokenAttempts(t *testing.T) {
	handler := NewRouter(store.NewMemory(), Config{RegistrationToken: "the-correct-secret"})
	for attempt := 1; attempt <= 4; attempt++ {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/v1/accounts/bootstrap", bytes.NewBufferString(`{}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Registration-Token", "wrong-secret")
		handler.ServeHTTP(recorder, request)
		want := http.StatusUnauthorized
		if attempt == 4 {
			want = http.StatusTooManyRequests
		}
		if recorder.Code != want {
			t.Fatalf("attempt %d: expected %d, got %d", attempt, want, recorder.Code)
		}
	}
}

func TestAccountRecoveryEnrollsNewDeviceWithoutOldDevice(t *testing.T) {
	memory := store.NewMemory()
	server := httptest.NewServer(NewRouter(memory, Config{}))
	defer server.Close()

	identityPublicKey, identityPrivateKey := testDeviceKey(t)
	oldSigningPublicKey, oldSigningPrivateKey := testDeviceKey(t)
	newSigningPublicKey, newSigningPrivateKey := testDeviceKey(t)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := memory.CreateAccount(context.Background(),
		store.Account{ID: "acct_recovery_123", Username: "recovery-user", IdentityPublicKey: identityPublicKey, CreatedAt: now},
		store.Device{ID: "old-device-123", AccountID: "acct_recovery_123", SigningKey: oldSigningPublicKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	testAccountIDs[server.URL] = map[string]string{"recovery-user": "acct_recovery_123"}
	oldDeviceToken := login(t, server, "recovery-user", "old-device-123", oldSigningPrivateKey)

	deviceID := "new-device-123"
	challengeRequest, _ := json.Marshal(map[string]string{
		"identifier": "recovery-user", "device_id": deviceID,
		"signing_public_key": base64.RawURLEncoding.EncodeToString(newSigningPublicKey),
	})
	response, err := http.Post(server.URL+"/v1/recovery/challenges", "application/json", bytes.NewReader(challengeRequest))
	if err != nil {
		t.Fatal(err)
	}
	var challengeResponse struct {
		Status      string `json:"status"`
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
		Context     string `json:"signing_context"`
	}
	if err := json.NewDecoder(response.Body).Decode(&challengeResponse); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted || challengeResponse.Status != "accepted" || challengeResponse.Context != "KEEL-RECOVERY-ENROLL-V1" {
		t.Fatalf("recovery challenge request failed: status=%d response=%+v", response.StatusCode, challengeResponse)
	}
	challengeValue, err := base64.RawURLEncoding.DecodeString(challengeResponse.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	challenge := store.RecoveryChallenge{ID: challengeResponse.ChallengeID, AccountID: "acct_recovery_123", DeviceID: deviceID, SigningKey: newSigningPublicKey, Value: challengeValue}

	wrongIdentityPublicKey, wrongIdentityPrivateKey := testDeviceKey(t)
	_ = wrongIdentityPublicKey
	wrongSignature := signForTest(t, wrongIdentityPrivateKey, recoverySigningPayload(challenge))
	wrongBody, _ := json.Marshal(map[string]string{"challenge_id": challenge.ID, "signature": base64.RawURLEncoding.EncodeToString(wrongSignature)})
	wrongResponse, err := http.Post(server.URL+"/v1/recovery/complete", "application/json", bytes.NewReader(wrongBody))
	if err != nil {
		t.Fatal(err)
	}
	wrongResponse.Body.Close()
	if wrongResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong recovery identity must be rejected, got %d", wrongResponse.StatusCode)
	}

	validSignature := signForTest(t, identityPrivateKey, recoverySigningPayload(challenge))
	validBody, _ := json.Marshal(map[string]string{"challenge_id": challenge.ID, "signature": base64.RawURLEncoding.EncodeToString(validSignature)})
	validResponse, err := http.Post(server.URL+"/v1/recovery/complete", "application/json", bytes.NewReader(validBody))
	if err != nil {
		t.Fatal(err)
	}
	var recovered struct {
		Status                 string `json:"status"`
		AccessToken            string `json:"access_token"`
		AccountID              string `json:"account_id"`
		DeviceID               string `json:"device_id"`
		PreviousDevicesRevoked bool   `json:"previous_devices_revoked"`
	}
	if err := json.NewDecoder(validResponse.Body).Decode(&recovered); err != nil {
		t.Fatal(err)
	}
	validResponse.Body.Close()
	if validResponse.StatusCode != http.StatusOK || recovered.Status != "recovered" || recovered.AccountID != "acct_recovery_123" || recovered.DeviceID != deviceID || recovered.AccessToken == "" || !recovered.PreviousDevicesRevoked {
		t.Fatalf("recovery did not complete: status=%d result=%+v", validResponse.StatusCode, recovered)
	}

	meRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	meRequest.Header.Set("Authorization", "Bearer "+recovered.AccessToken)
	meResponse, err := http.DefaultClient.Do(meRequest)
	if err != nil {
		t.Fatal(err)
	}
	var me map[string]string
	if err := json.NewDecoder(meResponse.Body).Decode(&me); err != nil {
		t.Fatal(err)
	}
	meResponse.Body.Close()
	if meResponse.StatusCode != http.StatusOK || me["account_id"] != "acct_recovery_123" || me["device_id"] != deviceID {
		t.Fatalf("recovered session is not usable: status=%d me=%+v", meResponse.StatusCode, me)
	}
	if testAccountIDs[server.URL] == nil {
		testAccountIDs[server.URL] = make(map[string]string)
	}
	testAccountIDs[server.URL]["recovery-user"] = "acct_recovery_123"
	if token := login(t, server, "recovery-user", deviceID, newSigningPrivateKey); token == "" {
		t.Fatal("newly recovered device could not authenticate with its own signing key")
	}
	oldSessionRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	oldSessionRequest.Header.Set("Authorization", "Bearer "+oldDeviceToken)
	oldSessionResponse, err := http.DefaultClient.Do(oldSessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	oldSessionResponse.Body.Close()
	if oldSessionResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("previous device session must be invalidated after account recovery, got %d", oldSessionResponse.StatusCode)
	}

	replayResponse, err := http.Post(server.URL+"/v1/recovery/complete", "application/json", bytes.NewReader(validBody))
	if err != nil {
		t.Fatal(err)
	}
	replayResponse.Body.Close()
	if replayResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("recovery challenge replay should fail, got %d", replayResponse.StatusCode)
	}

	// Recovery automatically revokes the old trusted device set; it does not
	// require any lost device to remain online or participate in enrollment.
	if _, err := memory.FindDevice(context.Background(), "recovery-user", "old-device-123"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old device should be unusable after revocation, got %v", err)
	}
	if _, err := memory.FindDevice(context.Background(), "recovery-user", deviceID); err != nil {
		t.Fatalf("newly recovered device missing: %v", err)
	}
}

func TestRecoveryChallengeDoesNotRevealWhetherAccountExists(t *testing.T) {
	memory := store.NewMemory()
	server := httptest.NewServer(NewRouter(memory, Config{}))
	defer server.Close()
	identityPublicKey, _ := testDeviceKey(t)
	oldSigningPublicKey, _ := testDeviceKey(t)
	now := time.Now().UTC()
	if err := memory.CreateAccount(context.Background(), store.Account{ID: "acct_private_1", Username: "known-user", IdentityPublicKey: identityPublicKey, CreatedAt: now}, store.Device{ID: "known-device-1", AccountID: "acct_private_1", SigningKey: oldSigningPublicKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	newPublicKey, _ := testDeviceKey(t)
	requestFor := func(identifier string) (int, map[string]any) {
		body, _ := json.Marshal(map[string]string{"identifier": identifier, "device_id": "new-device-123", "signing_public_key": base64.RawURLEncoding.EncodeToString(newPublicKey)})
		response, err := http.Post(server.URL+"/v1/recovery/challenges", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var payload map[string]any
		if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, payload
	}
	knownStatus, knownPayload := requestFor("known-user")
	unknownStatus, unknownPayload := requestFor("unknown-user")
	if knownStatus != http.StatusAccepted || unknownStatus != http.StatusAccepted {
		t.Fatalf("recovery challenge status reveals account existence: known=%d unknown=%d", knownStatus, unknownStatus)
	}
	for _, key := range []string{"status", "challenge_id", "challenge", "signing_context", "message"} {
		if knownPayload[key] == nil || unknownPayload[key] == nil {
			t.Fatalf("response shape differs for key %q: known=%v unknown=%v", key, knownPayload, unknownPayload)
		}
	}
	if knownPayload["status"] != unknownPayload["status"] || knownPayload["signing_context"] != unknownPayload["signing_context"] || knownPayload["message"] != unknownPayload["message"] {
		t.Fatalf("response values leak account existence: known=%v unknown=%v", knownPayload, unknownPayload)
	}
	unknownChallengeID, _ := unknownPayload["challenge_id"].(string)
	invalidComplete, _ := json.Marshal(map[string]string{"challenge_id": unknownChallengeID, "signature": base64.RawURLEncoding.EncodeToString(make([]byte, 64))})
	completeResponse, err := http.Post(server.URL+"/v1/recovery/complete", "application/json", bytes.NewReader(invalidComplete))
	if err != nil {
		t.Fatal(err)
	}
	var completionError map[string]string
	if err := json.NewDecoder(completeResponse.Body).Decode(&completionError); err != nil {
		t.Fatal(err)
	}
	completeResponse.Body.Close()
	if completeResponse.StatusCode != http.StatusUnauthorized || completionError["error"] != "recovery_failed" {
		t.Fatalf("unknown account should fail with a generic recovery result: status=%d payload=%v", completeResponse.StatusCode, completionError)
	}
}

func TestRecoverySigningPayloadIsCanonicalAndDomainSeparated(t *testing.T) {
	challenge := store.RecoveryChallenge{
		ID:         "challenge_123",
		DeviceID:   "device_123456",
		SigningKey: []byte{0xfb, 0xff, 0x00},
		Value:      []byte{0x01, 0x02, 0x03},
	}
	want := "KEEL-RECOVERY-ENROLL-V1\nchallenge_123\ndevice_123456\n" +
		base64.RawURLEncoding.EncodeToString(challenge.SigningKey) + "\n" +
		base64.RawURLEncoding.EncodeToString(challenge.Value)
	if got := string(recoverySigningPayload(challenge)); got != want {
		t.Fatalf("recovery payload mismatch\nwant: %q\n got: %q", want, got)
	}
}

func TestRootAuthorizedRecoveryV2WithoutOldDevice(t *testing.T) {
	memory := store.NewMemory()
	server := httptest.NewServer(NewRouter(memory, Config{}))
	defer server.Close()

	rootPublicKey, rootPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityPublicKey, identityPrivateKey := testDeviceKey(t)
	oldDevicePublicKey, oldDevicePrivateKey := testDeviceKey(t)
	newDevicePublicKey, newDevicePrivateKey := testDeviceKey(t)
	now := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)
	if err := memory.CreateAccount(context.Background(), store.Account{
		ID: "acct_root_recovery", Username: "root-recovery-user",
		IdentityPublicKey: identityPublicKey, RootSigningPublicKey: append([]byte(nil), rootPublicKey...), CreatedAt: now,
	}, store.Device{ID: "root-old-device", AccountID: "acct_root_recovery", SigningKey: oldDevicePublicKey, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	testAccountIDs[server.URL] = map[string]string{"root-recovery-user": "acct_root_recovery"}
	oldToken := login(t, server, "root-recovery-user", "root-old-device", oldDevicePrivateKey)

	requestBody, _ := json.Marshal(map[string]string{
		"identifier":         "root-recovery-user",
		"device_id":          "root-new-device",
		"signing_public_key": base64.RawURLEncoding.EncodeToString(newDevicePublicKey),
	})
	challengeResponse, err := http.Post(server.URL+"/v2/recovery/challenges", "application/json", bytes.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	var challengePayload struct {
		Status         string `json:"status"`
		ChallengeID    string `json:"challenge_id"`
		Challenge      string `json:"challenge"`
		SigningContext string `json:"signing_context"`
	}
	if err := json.NewDecoder(challengeResponse.Body).Decode(&challengePayload); err != nil {
		t.Fatal(err)
	}
	challengeResponse.Body.Close()
	if challengeResponse.StatusCode != http.StatusAccepted || challengePayload.Status != "accepted" || challengePayload.SigningContext != "KEEL-ROOT-RECOVERY-ENROLL-V2" {
		t.Fatalf("unexpected root recovery challenge: status=%d payload=%+v", challengeResponse.StatusCode, challengePayload)
	}
	challengeValue, err := base64.RawURLEncoding.DecodeString(challengePayload.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	challenge := store.RecoveryChallenge{
		ID: challengePayload.ChallengeID, AccountID: "acct_root_recovery", DeviceID: "root-new-device",
		SigningKey: newDevicePublicKey, Value: challengeValue,
	}

	wrongRootPublic, wrongRootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = wrongRootPublic
	wrongSig := ed25519.Sign(wrongRootPrivate, rootRecoverySigningPayload(challenge))
	wrongBody, _ := json.Marshal(map[string]string{
		"challenge_id":   challenge.ID,
		"root_signature": base64.RawURLEncoding.EncodeToString(wrongSig),
	})
	wrongResponse, err := http.Post(server.URL+"/v2/recovery/complete", "application/json", bytes.NewReader(wrongBody))
	if err != nil {
		t.Fatal(err)
	}
	wrongResponse.Body.Close()
	if wrongResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong root authority must be rejected, got %d", wrongResponse.StatusCode)
	}

	// The root signature authorizes this exact account, challenge, device ID,
	// device signing key and nonce. No old device private key participates.
	rootSignature := ed25519.Sign(rootPrivateKey, rootRecoverySigningPayload(challenge))
	validBody, _ := json.Marshal(map[string]string{
		"challenge_id":   challenge.ID,
		"root_signature": base64.RawURLEncoding.EncodeToString(rootSignature),
	})
	validResponse, err := http.Post(server.URL+"/v2/recovery/complete", "application/json", bytes.NewReader(validBody))
	if err != nil {
		t.Fatal(err)
	}
	var recovered struct {
		Status                 string `json:"status"`
		AccessToken            string `json:"access_token"`
		AccountID              string `json:"account_id"`
		DeviceID               string `json:"device_id"`
		PreviousDevicesRevoked bool   `json:"previous_devices_revoked"`
		RecoveryProtocol       int    `json:"recovery_protocol"`
	}
	if err := json.NewDecoder(validResponse.Body).Decode(&recovered); err != nil {
		t.Fatal(err)
	}
	validResponse.Body.Close()
	if validResponse.StatusCode != http.StatusOK || recovered.Status != "recovered" || recovered.AccessToken == "" ||
		recovered.AccountID != "acct_root_recovery" || recovered.DeviceID != "root-new-device" ||
		!recovered.PreviousDevicesRevoked || recovered.RecoveryProtocol != 2 {
		t.Fatalf("root recovery failed: status=%d payload=%+v", validResponse.StatusCode, recovered)
	}
	if token := login(t, server, "root-recovery-user", "root-new-device", newDevicePrivateKey); token == "" {
		t.Fatal("new device must authenticate using its own device private key")
	}
	oldSessionRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/me", nil)
	oldSessionRequest.Header.Set("Authorization", "Bearer "+oldToken)
	oldSessionResponse, err := http.DefaultClient.Do(oldSessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	oldSessionResponse.Body.Close()
	if oldSessionResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old device session should be revoked, got %d", oldSessionResponse.StatusCode)
	}
	replayResponse, err := http.Post(server.URL+"/v2/recovery/complete", "application/json", bytes.NewReader(validBody))
	if err != nil {
		t.Fatal(err)
	}
	replayResponse.Body.Close()
	if replayResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("recovery challenge replay must be rejected, got %d", replayResponse.StatusCode)
	}
	// Identity private key is deliberately unused in the root-authorized flow.
	_ = identityPrivateKey
}

func TestRootRecoveryV2DoesNotEnumerateLegacyOrUnknownAccounts(t *testing.T) {
	memory := store.NewMemory()
	identityPublicKey, _ := testDeviceKey(t)
	if err := memory.CreateAccount(context.Background(), store.Account{
		ID: "legacy_no_root", Username: "legacy-rootless", IdentityPublicKey: identityPublicKey,
	}, store.Device{ID: "legacy-device-01", AccountID: "legacy_no_root", SigningKey: identityPublicKey}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewRouter(memory, Config{}))
	defer server.Close()
	for _, identifier := range []string{"legacy-rootless", "not-a-real-user"} {
		body, _ := json.Marshal(map[string]string{
			"identifier":         identifier,
			"device_id":          "new-device-v2",
			"signing_public_key": base64.RawURLEncoding.EncodeToString(identityPublicKey),
		})
		response, err := http.Post(server.URL+"/v2/recovery/challenges", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusAccepted || payload["status"] != "accepted" || payload["signing_context"] != "KEEL-ROOT-RECOVERY-ENROLL-V2" {
			t.Fatalf("recovery start response differs for %q: status=%d payload=%v", identifier, response.StatusCode, payload)
		}
		if _, err := memory.GetRecoveryChallenge(context.Background(), payload["challenge_id"].(string)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("legacy/unknown challenge must not be persisted, identifier=%q err=%v", identifier, err)
		}
	}
}

func TestRootRecoverySigningPayloadIsBoundToAccountAndDevice(t *testing.T) {
	challenge := store.RecoveryChallenge{
		ID: "challenge_123", AccountID: "account_123", DeviceID: "device_123",
		SigningKey: []byte{0x01, 0xfb}, Value: []byte{0x02, 0xff},
	}
	want := "KEEL-ROOT-RECOVERY-ENROLL-V2\naccount_123\nchallenge_123\ndevice_123\n" +
		base64.RawURLEncoding.EncodeToString(challenge.SigningKey) + "\n" +
		base64.RawURLEncoding.EncodeToString(challenge.Value)
	if got := string(rootRecoverySigningPayload(challenge)); got != want {
		t.Fatalf("root recovery payload mismatch\nwant: %q\n got: %q", want, got)
	}
}

func TestBootstrapV2BindsAccountRootSigningPublicKey(t *testing.T) {
	memory := store.NewMemory()
	registrationToken := "0123456789abcdef0123456789abcdef"
	server := httptest.NewServer(NewRouter(memory, Config{RegistrationToken: registrationToken}))
	defer server.Close()
	identityPublic, identityPrivate := testDeviceKey(t)
	deviceSigningPublic, _ := testDeviceKey(t)
	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	username := "rootbound-user"
	deviceID := "rootbound-device"
	binding := signForTest(t, identityPrivate, deviceBootstrapPayloadV2(username, deviceID, deviceSigningPublic, rootPublic))
	payload := map[string]string{
		"username":                        username,
		"device_id":                       deviceID,
		"signing_public_key":              base64.RawURLEncoding.EncodeToString(deviceSigningPublic),
		"identity_public_key":             base64.RawURLEncoding.EncodeToString(identityPublic),
		"account_root_signing_public_key": base64.RawURLEncoding.EncodeToString(rootPublic),
		"device_binding_signature":        base64.RawURLEncoding.EncodeToString(binding),
	}
	body, _ := json.Marshal(payload)
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/accounts/bootstrap", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Registration-Token", registrationToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		AccountID string `json:"account_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusCreated || created.AccountID == "" {
		t.Fatalf("v2 bootstrap failed: status=%d account=%q", response.StatusCode, created.AccountID)
	}
	stored, err := memory.GetAccountRootSigningPublicKey(context.Background(), created.AccountID)
	if err != nil || string(stored) != string(rootPublic) {
		t.Fatalf("root public key was not bound to account: stored=%x err=%v", stored, err)
	}

	secondRootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badPayload := map[string]string{
		"username": "rootbound-bad", "device_id": "rootbound-bad-device",
		"signing_public_key":              base64.RawURLEncoding.EncodeToString(deviceSigningPublic),
		"identity_public_key":             base64.RawURLEncoding.EncodeToString(identityPublic),
		"account_root_signing_public_key": base64.RawURLEncoding.EncodeToString(secondRootPublic),
		"device_binding_signature":        base64.RawURLEncoding.EncodeToString(signForTest(t, identityPrivate, deviceBootstrapPayload("rootbound-bad", "rootbound-bad-device", deviceSigningPublic))),
	}
	badBody, _ := json.Marshal(badPayload)
	badRequest, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/accounts/bootstrap", bytes.NewReader(badBody))
	badRequest.Header.Set("Content-Type", "application/json")
	badRequest.Header.Set("X-Registration-Token", registrationToken)
	badResponse, err := http.DefaultClient.Do(badRequest)
	if err != nil {
		t.Fatal(err)
	}
	badResponse.Body.Close()
	if badResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("legacy binding must not authorize an unbound account root key, got %d", badResponse.StatusCode)
	}
}

func TestRootEnrolledAccountsCannotDowngradeToLegacyRecoveryV1(t *testing.T) {
	memory := store.NewMemory()
	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityPublic, _ := testDeviceKey(t)
	if err := memory.CreateAccount(context.Background(), store.Account{
		ID: "acct_v2_only", Username: "v2-only-user", IdentityPublicKey: identityPublic,
		RootSigningPublicKey: rootPublic,
	}, store.Device{ID: "v2-only-old-device", AccountID: "acct_v2_only", SigningKey: identityPublic}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewRouter(memory, Config{}))
	defer server.Close()

	body, _ := json.Marshal(map[string]string{
		"identifier":         "v2-only-user",
		"device_id":          "v2-only-new-device",
		"signing_public_key": base64.RawURLEncoding.EncodeToString(identityPublic),
	})
	response, err := http.Post(server.URL+"/v1/recovery/challenges", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var challenge map[string]any
	if err := json.NewDecoder(response.Body).Decode(&challenge); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("legacy recovery start should keep generic response shape, got %d", response.StatusCode)
	}
	challengeID, _ := challenge["challenge_id"].(string)
	if _, err := memory.GetRecoveryChallenge(context.Background(), challengeID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("root-enrolled account must not persist a legacy v1 challenge, got %v", err)
	}
}

func TestRestoreFailsClosedForLegacyUnsignedRecoveryEnvelope(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fileStore, err := store.OpenFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	devicePublic, _ := testDeviceKey(t)
	identityPublic, _ := testDeviceKey(t)
	rootPublic := bytes.Repeat([]byte{0x44}, ed25519.PublicKeySize)
	accountID := "acct_legacy_unsigned"
	if err := fileStore.CreateAccount(ctx,
		store.Account{ID: accountID, Username: "legacy-unsigned-user", IdentityPublicKey: identityPublic, RootSigningPublicKey: rootPublic, CreatedAt: now},
		store.Device{ID: "device_legacy_old", AccountID: accountID, SigningKey: devicePublic, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := fileStore.Close(); err != nil {
		t.Fatal(err)
	}

	// Emulate an existing v1 development snapshot created before root signatures
	// were persisted. This row must remain loadable for migration, but not restorable.
	snapshotPath := filepath.Join(dir, "store.json")
	snapshotBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal(snapshotBytes, &snapshot); err != nil {
		t.Fatal(err)
	}
	legacyEnvelope := store.RecoveryEnvelope{
		AccountID: accountID, KeyVersion: 1, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: []byte(`{"format_version": 1, "hkdf_info": "KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`),
		Salt:          bytes.Repeat([]byte{0x11}, 32), Nonce: bytes.Repeat([]byte{0x22}, 12),
		Ciphertext: bytes.Repeat([]byte{0x33}, 89), CreatedAt: now,
	}
	legacyRows, _ := json.Marshal([]store.RecoveryEnvelope{legacyEnvelope})
	snapshot["recovery_envelopes"] = legacyRows
	updatedSnapshot, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapshotPath, updatedSnapshot, 0o600); err != nil {
		t.Fatal(err)
	}

	reopened, err := store.OpenFile(dir)
	if err != nil {
		t.Fatalf("legacy snapshot must remain loadable: %v", err)
	}
	defer reopened.Close()
	handler := NewRouter(reopened, Config{})

	newDevicePublic, _ := testDeviceKey(t)
	challengeRequestBody, _ := json.Marshal(map[string]string{
		"identifier": "legacy-unsigned-user", "device_id": "device_legacy_new",
		"signing_public_key": base64.RawURLEncoding.EncodeToString(newDevicePublic),
	})
	challengeRecorder := httptest.NewRecorder()
	challengeRequest := httptest.NewRequest(http.MethodPost, "/v2/recovery/challenges", bytes.NewReader(challengeRequestBody))
	challengeRequest.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(challengeRecorder, challengeRequest)
	if challengeRecorder.Code != http.StatusAccepted {
		t.Fatalf("start recovery for legacy account: status=%d body=%s", challengeRecorder.Code, challengeRecorder.Body.String())
	}
	var challenge struct {
		ID    string `json:"challenge_id"`
		Value string `json:"challenge"`
	}
	if err := json.Unmarshal(challengeRecorder.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	fetchBody, _ := json.Marshal(map[string]string{"challenge_id": challenge.ID, "challenge": challenge.Value})
	fetchRecorder := httptest.NewRecorder()
	fetchRequest := httptest.NewRequest(http.MethodPost, "/v2/recovery/envelope/restore", bytes.NewReader(fetchBody))
	fetchRequest.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(fetchRecorder, fetchRequest)
	if fetchRecorder.Code != http.StatusConflict || !strings.Contains(fetchRecorder.Body.String(), "recovery_envelope_requires_signed_rotation") {
		t.Fatalf("legacy unsigned envelope must fail closed: status=%d body=%s", fetchRecorder.Code, fetchRecorder.Body.String())
	}
}

func TestRootRecoveryEnvelopeUploadRotateAndChallengeBoundRestore(t *testing.T) {
	memory := store.NewMemory()
	server := httptest.NewServer(NewRouter(memory, Config{Now: time.Now}))
	defer server.Close()

	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devicePublic, _ := testDeviceKey(t)
	identityPublic, _ := testDeviceKey(t)
	now := time.Now().UTC()
	accountID := "acct_envelope_api"
	deviceID := "device-envelope-1"
	if err := memory.CreateAccount(context.Background(), store.Account{
		ID: accountID, Username: "envelope-api-user", IdentityPublicKey: identityPublic,
		RootSigningPublicKey: rootPublic, CreatedAt: now,
	}, store.Device{ID: deviceID, AccountID: accountID, SigningKey: devicePublic, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	token := "test-envelope-session-token"
	tokenHash := sha256.Sum256([]byte(token))
	if err := memory.CreateSession(context.Background(), store.Session{
		TokenHash: tokenHash, AccountID: accountID, DeviceID: deviceID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	kdfParameters := json.RawMessage(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	buildEnvelope := func(version int, marker byte) map[string]any {
		salt := testBytesHTTP(32, marker)
		nonce := testBytesHTTP(12, marker+1)
		ciphertext := testBytesHTTP(89, marker+2)
		envelope := store.RecoveryEnvelope{
			AccountID: accountID, KeyVersion: version, EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
			KDFParameters: []byte(kdfParameters), Salt: salt, Nonce: nonce, Ciphertext: ciphertext, CreatedAt: now,
		}
		signature := ed25519.Sign(rootPrivate, recoveryEnvelopeSigningPayload(envelope))
		return map[string]any{
			"key_version": version, "envelope_suite": "AES-256-GCM", "kdf_suite": "HKDF-SHA-256",
			"kdf_parameters":   kdfParameters,
			"kdf_salt":         base64.RawURLEncoding.EncodeToString(salt),
			"nonce":            base64.RawURLEncoding.EncodeToString(nonce),
			"wrapped_root_key": base64.RawURLEncoding.EncodeToString(ciphertext),
			"root_signature":   base64.RawURLEncoding.EncodeToString(signature),
		}
	}
	putEnvelope := func(payload any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPut, "/v2/recovery/envelope", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		server.Config.Handler.ServeHTTP(recorder, request)
		return recorder
	}
	nonCanonical := buildEnvelope(1, 9)
	nonCanonicalBody, _ := json.Marshal(nonCanonical)
	compactKDF := []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	spacedKDF := []byte(`{ "format_version": 1, "hkdf_info": "KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1" }`)
	nonCanonicalBody = bytes.Replace(nonCanonicalBody, compactKDF, spacedKDF, 1)
	nonCanonicalRecorder := httptest.NewRecorder()
	nonCanonicalRequest := httptest.NewRequest(http.MethodPut, "/v2/recovery/envelope", bytes.NewReader(nonCanonicalBody))
	nonCanonicalRequest.Header.Set("Content-Type", "application/json")
	nonCanonicalRequest.Header.Set("Authorization", "Bearer "+token)
	NewRouter(memory, Config{}).ServeHTTP(nonCanonicalRecorder, nonCanonicalRequest)
	if nonCanonicalRecorder.Code != http.StatusBadRequest {
		t.Fatalf("non-canonical signed KDF parameters must be rejected: status=%d body=%s", nonCanonicalRecorder.Code, nonCanonicalRecorder.Body.String())
	}
	if got := putEnvelope(buildEnvelope(1, 10)); got.Code != http.StatusCreated {
		t.Fatalf("save first recovery envelope: status=%d body=%s", got.Code, got.Body.String())
	}
	if got := putEnvelope(buildEnvelope(2, 20)); got.Code != http.StatusCreated {
		t.Fatalf("rotate recovery envelope: status=%d body=%s", got.Code, got.Body.String())
	}
	if got := putEnvelope(buildEnvelope(4, 30)); got.Code != http.StatusConflict {
		t.Fatalf("version gap should be rejected: status=%d body=%s", got.Code, got.Body.String())
	}
	tampered := buildEnvelope(3, 35)
	tampered["kdf_salt"] = base64.RawURLEncoding.EncodeToString(testBytesHTTP(32, 99))
	tamperedBody, _ := json.Marshal(tampered)
	tamperedRecorder := httptest.NewRecorder()
	tamperedRequest := httptest.NewRequest(http.MethodPut, "/v2/recovery/envelope", bytes.NewReader(tamperedBody))
	tamperedRequest.Header.Set("Content-Type", "application/json")
	tamperedRequest.Header.Set("Authorization", "Bearer "+token)
	NewRouter(memory, Config{}).ServeHTTP(tamperedRecorder, tamperedRequest)
	if tamperedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("envelope metadata tampering must invalidate root signature: status=%d body=%s", tamperedRecorder.Code, tamperedRecorder.Body.String())
	}
	invalid := buildEnvelope(3, 40)
	invalid["wrapped_root_key"] = base64.RawURLEncoding.EncodeToString([]byte("short"))
	invalidBody, _ := json.Marshal(invalid)
	invalidRecorder := httptest.NewRecorder()
	invalidRequest := httptest.NewRequest(http.MethodPut, "/v2/recovery/envelope", bytes.NewReader(invalidBody))
	invalidRequest.Header.Set("Content-Type", "application/json")
	invalidRequest.Header.Set("Authorization", "Bearer "+token)
	NewRouter(memory, Config{}).ServeHTTP(invalidRecorder, invalidRequest)
	if invalidRecorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid ciphertext length should be rejected: status=%d body=%s", invalidRecorder.Code, invalidRecorder.Body.String())
	}

	newDevicePublic, _ := testDeviceKey(t)
	challengeRequest, _ := json.Marshal(map[string]string{
		"identifier": "envelope-api-user", "device_id": "device-envelope-new",
		"signing_public_key": base64.RawURLEncoding.EncodeToString(newDevicePublic),
	})
	challengeRecorder := httptest.NewRecorder()
	challengeHTTP := httptest.NewRequest(http.MethodPost, "/v2/recovery/challenges", bytes.NewReader(challengeRequest))
	challengeHTTP.Header.Set("Content-Type", "application/json")
	server.Config.Handler.ServeHTTP(challengeRecorder, challengeHTTP)
	if challengeRecorder.Code != http.StatusAccepted {
		t.Fatalf("start recovery challenge: status=%d body=%s", challengeRecorder.Code, challengeRecorder.Body.String())
	}
	var challengeResult struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	if err := json.Unmarshal(challengeRecorder.Body.Bytes(), &challengeResult); err != nil {
		t.Fatal(err)
	}

	readEnvelope := func(challengeValue string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"challenge_id": challengeResult.ChallengeID, "challenge": challengeValue})
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/v2/recovery/envelope/restore", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		server.Config.Handler.ServeHTTP(recorder, request)
		return recorder
	}
	challengeBytes, err := base64.RawURLEncoding.DecodeString(challengeResult.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	wrongChallenge := append([]byte(nil), challengeBytes...)
	wrongChallenge[0] ^= 0xff
	wrongRead := readEnvelope(base64.RawURLEncoding.EncodeToString(wrongChallenge))
	if wrongRead.Code != http.StatusNotFound {
		t.Fatalf("wrong challenge capability should not read envelope: status=%d body=%s", wrongRead.Code, wrongRead.Body.String())
	}
	goodRead := readEnvelope(challengeResult.Challenge)
	if goodRead.Code != http.StatusOK || !strings.Contains(goodRead.Body.String(), `"key_version":2`) {
		t.Fatalf("restore should return only latest encrypted envelope: status=%d body=%s", goodRead.Code, goodRead.Body.String())
	}
	if goodRead.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("recovery envelope response must not be cacheable: Cache-Control=%q", goodRead.Header().Get("Cache-Control"))
	}
	if strings.Contains(goodRead.Body.String(), "recovery_secret") || strings.Contains(goodRead.Body.String(), "root_signing_seed") {
		t.Fatal("restore endpoint must not disclose plaintext recovery material")
	}
	var restored struct {
		KeyVersion int    `json:"key_version"`
		KDFParams  []byte `json:"-"`
		Salt       string `json:"kdf_salt"`
		Nonce      string `json:"nonce"`
		Ciphertext string `json:"wrapped_root_key"`
		Signature  string `json:"root_signature"`
	}
	if err := json.Unmarshal(goodRead.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		decoded, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil {
			t.Fatalf("decode restored envelope field: %v", err)
		}
		return decoded
	}
	var restoredParams json.RawMessage
	var responseFields map[string]json.RawMessage
	if err := json.Unmarshal(goodRead.Body.Bytes(), &responseFields); err != nil {
		t.Fatal(err)
	}
	restoredParams = responseFields["kdf_parameters"]
	restoredEnvelope := store.RecoveryEnvelope{
		AccountID: accountID, KeyVersion: restored.KeyVersion,
		EnvelopeSuite: "AES-256-GCM", KDFSuite: "HKDF-SHA-256",
		KDFParameters: restoredParams, Salt: decode(restored.Salt), Nonce: decode(restored.Nonce),
		Ciphertext: decode(restored.Ciphertext), RootSignature: decode(restored.Signature), CreatedAt: now,
	}
	if len(restoredEnvelope.RootSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(rootPublic, recoveryEnvelopeSigningPayload(restoredEnvelope), restoredEnvelope.RootSignature) {
		t.Fatal("restored envelope must include a valid Account Root signature")
	}
	tamperHandler := NewRouter(tamperingEnvelopeStore{Store: memory}, Config{})
	tamperedFetchBody, _ := json.Marshal(map[string]string{
		"challenge_id": challengeResult.ChallengeID, "challenge": challengeResult.Challenge,
	})
	tamperedFetchRecorder := httptest.NewRecorder()
	tamperedFetchRequest := httptest.NewRequest(http.MethodPost, "/v2/recovery/envelope/restore", bytes.NewReader(tamperedFetchBody))
	tamperedFetchRequest.Header.Set("Content-Type", "application/json")
	tamperHandler.ServeHTTP(tamperedFetchRecorder, tamperedFetchRequest)
	if tamperedFetchRecorder.Code != http.StatusServiceUnavailable || strings.Contains(tamperedFetchRecorder.Body.String(), "wrapped_root_key") {
		t.Fatalf("tampered stored root signature must fail closed before ciphertext release: status=%d body=%s", tamperedFetchRecorder.Code, tamperedFetchRecorder.Body.String())
	}

	challengeValue, _ := base64.RawURLEncoding.DecodeString(challengeResult.Challenge)
	challenge := store.RecoveryChallenge{
		ID: challengeResult.ChallengeID, AccountID: accountID, DeviceID: "device-envelope-new",
		SigningKey: newDevicePublic, Value: challengeValue,
	}
	rootSignature := ed25519.Sign(rootPrivate, rootRecoverySigningPayload(challenge))
	completeBody, _ := json.Marshal(map[string]string{
		"challenge_id": challenge.ID, "root_signature": base64.RawURLEncoding.EncodeToString(rootSignature),
	})
	completeRecorder := httptest.NewRecorder()
	completeRequest := httptest.NewRequest(http.MethodPost, "/v2/recovery/complete", bytes.NewReader(completeBody))
	completeRequest.Header.Set("Content-Type", "application/json")
	server.Config.Handler.ServeHTTP(completeRecorder, completeRequest)
	if completeRecorder.Code != http.StatusOK {
		t.Fatalf("complete root recovery: status=%d body=%s", completeRecorder.Code, completeRecorder.Body.String())
	}
	if replay := readEnvelope(challengeResult.Challenge); replay.Code != http.StatusNotFound {
		t.Fatalf("consumed recovery challenge must not fetch envelope again: status=%d", replay.Code)
	}
}

func testBytesHTTP(length int, seed byte) []byte {
	result := make([]byte, length)
	for i := range result {
		result[i] = seed + byte(i)
	}
	return result
}
