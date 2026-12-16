package witnesshttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

func makeRegistration(t *testing.T, now time.Time) (recoverywitness.BootstrapAttestation, recoverywitness.AttestationPolicy, ed25519.PrivateKey) {
	t.Helper()
	_, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic := issuerPrivate.Public().(ed25519.PublicKey)
	identityPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityDER, err := x509.MarshalPKIXPublicKey(&identityPrivate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	deviceSigningPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceDER, err := x509.MarshalPKIXPublicKey(&deviceSigningPrivate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const username = "keel_user"
	const deviceID = "device_0001"
	transcript := []byte(fmt.Sprintf("KEEL-DEVICE-BOOTSTRAP-V2\n%s\n%s\n%s\n%s",
		username, deviceID,
		base64.RawURLEncoding.EncodeToString(deviceDER),
		base64.RawURLEncoding.EncodeToString(rootPublic)))
	transcriptHash := sha256.Sum256(transcript)
	deviceDigest := sha256.Sum256(transcript)
	deviceSignature, err := ecdsa.SignASN1(rand.Reader, identityPrivate, deviceDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	attestation := recoverywitness.BootstrapAttestation{
		ProtocolVersion:             1,
		IssuerID:                    "enroll_authority_v1",
		IssuerKeyID:                 "enroll_key_2026_01",
		WitnessID:                   "witness_primary_1",
		AccountID:                   "account_0001",
		Username:                    username,
		DeviceID:                    deviceID,
		BootstrapEventID:            "bootstrap_event_01",
		DeviceIdentityPublicKey:     base64.RawURLEncoding.EncodeToString(identityDER),
		DeviceSigningPublicKey:      base64.RawURLEncoding.EncodeToString(deviceDER),
		AccountRootSigningPublicKey: base64.RawURLEncoding.EncodeToString(rootPublic),
		DeviceBindingSignature:      base64.RawURLEncoding.EncodeToString(deviceSignature),
		BootstrapTranscriptSHA256:   base64.RawURLEncoding.EncodeToString(transcriptHash[:]),
		IssuedAtUnix:                now.Add(-time.Minute).Unix(),
		ExpiresAtUnix:               now.Add(4 * time.Minute).Unix(),
	}
	if err := recoverywitness.SignBootstrapAttestation(&attestation, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	policy := recoverywitness.AttestationPolicy{IssuerID: attestation.IssuerID, IssuerKeyID: attestation.IssuerKeyID, WitnessID: attestation.WitnessID, IssuerPublicKey: issuerPublic, Now: func() time.Time { return now }}
	return attestation, policy, rootPrivate
}

func TestWitnessHTTPRegistrationAppendAndCheckpoint(t *testing.T) {
	now := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	attestation, policy, rootPrivate := makeRegistration(t, now)
	witnessPublic, witnessPrivate, err := recoverywitness.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	state, err := recoverywitness.NewMemoryWitness("witness_primary_1", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	_ = witnessPublic
	handler := NewHandler(Config{State: state, Verifier: policy, Now: func() time.Time { return now }, ReadyCheck: func(context.Context) error { return nil }, AllowInsecureLoopback: true})
	server := httptest.NewServer(handler)
	defer server.Close()

	registerBody, _ := json.Marshal(map[string]any{"attestation": attestation})
	registerResp := postJSON(t, server.Client(), server.URL+"/v1/registrations", registerBody)
	if registerResp.StatusCode != http.StatusCreated {
		t.Fatalf("registration status=%d body=%s", registerResp.StatusCode, registerResp.Body)
	}

	ciphertext := []byte("encrypted-recovery-envelope-test-payload")
	ciphertextDigest := sha256.Sum256(ciphertext)
	kdf := []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	salt := bytes.Repeat([]byte{0x11}, 32)
	nonce := bytes.Repeat([]byte{0x22}, 12)
	canonicalPayload := []byte(fmt.Sprintf("KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\n%s\n1\nAES-256-GCM\nHKDF-SHA-256\n%s\n%s\n%s\n%s",
		attestation.AccountID,
		base64.RawURLEncoding.EncodeToString(kdf),
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(ciphertextDigest[:])))
	rootSignature := ed25519.Sign(rootPrivate, canonicalPayload)
	appendBody, _ := json.Marshal(map[string]any{
		"account_id":        attestation.AccountID,
		"key_version":       1,
		"canonical_payload": base64.RawURLEncoding.EncodeToString(canonicalPayload),
		"root_signature":    base64.RawURLEncoding.EncodeToString(rootSignature),
	})
	appendResp := postJSON(t, server.Client(), server.URL+"/v1/envelopes", appendBody)
	if appendResp.StatusCode != http.StatusAccepted {
		t.Fatalf("append status=%d body=%s", appendResp.StatusCode, appendResp.Body)
	}

	clientNonce := bytes.Repeat([]byte{0x33}, 32)
	checkpointRequestPayload, err := recoverywitness.CheckpointRequestPayload(attestation.AccountID, clientNonce)
	if err != nil {
		t.Fatal(err)
	}
	checkpointRequestSignature := ed25519.Sign(rootPrivate, checkpointRequestPayload)
	invalidCheckpointBody, _ := json.Marshal(map[string]string{
		"account_id":     attestation.AccountID,
		"nonce":          base64.RawURLEncoding.EncodeToString(clientNonce),
		"root_signature": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, ed25519.SignatureSize)),
	})
	invalidCheckpointResp := postJSON(t, server.Client(), server.URL+"/v1/checkpoints", invalidCheckpointBody)
	if invalidCheckpointResp.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid root proof status=%d, want generic 404; body=%s", invalidCheckpointResp.StatusCode, invalidCheckpointResp.Body)
	}
	checkpointBody, _ := json.Marshal(map[string]string{
		"account_id":     attestation.AccountID,
		"nonce":          base64.RawURLEncoding.EncodeToString(clientNonce),
		"root_signature": base64.RawURLEncoding.EncodeToString(checkpointRequestSignature),
	})
	checkpointResp := postJSON(t, server.Client(), server.URL+"/v1/checkpoints", checkpointBody)
	if checkpointResp.StatusCode != http.StatusOK {
		t.Fatalf("checkpoint status=%d body=%s", checkpointResp.StatusCode, checkpointResp.Body)
	}
	var response checkpointResponse
	if err := json.Unmarshal([]byte(checkpointResp.Body), &response); err != nil {
		t.Fatal(err)
	}
	payloadHash := sha256.Sum256(canonicalPayload)
	rootPublic := rootPrivate.Public().(ed25519.PublicKey)
	checkpoint := recoverywitness.Checkpoint{LogID: response.LogID, WitnessKeyID: response.WitnessKeyID, AccountID: response.AccountID, KeyVersion: response.KeyVersion, IssuedAt: mustParseTime(t, response.IssuedAt), ExpiresAt: mustParseTime(t, response.ExpiresAt)}
	copy(checkpoint.PayloadHash[:], mustDecode(t, response.PayloadHash))
	copy(checkpoint.RootPublicKey[:], mustDecode(t, response.RootPublicKey))
	copy(checkpoint.Nonce[:], mustDecode(t, response.Nonce))
	checkpoint.Signature = mustDecode(t, response.Signature)
	if err := recoverywitness.VerifyCheckpoint(checkpoint, state.PublicKey(), "witness_primary_1", attestation.AccountID, 1, payloadHash, rootPublic, clientNonce, now); err != nil {
		t.Fatalf("returned checkpoint failed client verification: %v", err)
	}
	wrongNonce := bytes.Repeat([]byte{0x44}, 32)
	if err := recoverywitness.VerifyCheckpoint(checkpoint, state.PublicKey(), "witness_primary_1", attestation.AccountID, 1, payloadHash, rootPublic, wrongNonce, now); err == nil {
		t.Fatal("checkpoint accepted for a different client nonce")
	}
}

func TestWitnessHTTPRejectsUnauthenticatedRegistrationAndCleartextOutsideLoopback(t *testing.T) {
	_, witnessPrivate, err := recoverywitness.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	state, err := recoverywitness.NewMemoryWitness("witness_primary_1", witnessPrivate, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, policy, _ := makeRegistration(t, time.Now().UTC())
	handler := NewHandler(Config{State: state, Verifier: policy, AllowInsecureLoopback: true})

	body := []byte(`{"account_id":"account_0001","root_public_key":"ZmFrZQ"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/registrations", bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusUpgradeRequired {
		t.Fatalf("cleartext request from non-loopback peer status=%d, want 426", recorder.Code)
	}

	server := httptest.NewServer(handler)
	defer server.Close()
	resp := postJSON(t, server.Client(), server.URL+"/v1/registrations", body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unauthenticated root-only registration status=%d body=%s", resp.StatusCode, resp.Body)
	}
}

func TestWitnessHTTPReadinessFailsClosedWhenUnconfigured(t *testing.T) {
	handler := NewHandler(Config{})
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusUpgradeRequired {
		t.Fatalf("cleartext readiness status=%d, want 426", recorder.Code)
	}

	tlsServer := httptest.NewTLSServer(handler)
	defer tlsServer.Close()
	resp, err := tlsServer.Client().Get(tlsServer.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured readiness status=%d, want 503", resp.StatusCode)
	}
}

type responseRecord struct {
	StatusCode int
	Body       string
}

func postJSON(t *testing.T, client *http.Client, url string, body []byte) *responseRecord {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return &responseRecord{StatusCode: resp.StatusCode, Body: string(responseBody)}
}

func mustDecode(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mustParseTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestWitnessHTTPRejectsInvalidContentTypeAndOversizedBodies(t *testing.T) {
	_, witnessPrivate, err := recoverywitness.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	state, err := recoverywitness.NewMemoryWitness("witness_primary_1", witnessPrivate, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, policy, _ := makeRegistration(t, time.Now().UTC())
	handler := NewHandler(Config{State: state, Verifier: policy, AllowInsecureLoopback: true})

	invalidType := httptest.NewRequest(http.MethodPost, "/v1/checkpoints", bytes.NewBufferString(`{}`))
	invalidType.Header.Set("Content-Type", "application/json-nope")
	invalidType.RemoteAddr = "127.0.0.1:1234"
	invalidTypeRecorder := httptest.NewRecorder()
	handler.ServeHTTP(invalidTypeRecorder, invalidType)
	if invalidTypeRecorder.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("invalid content type status=%d, want 415", invalidTypeRecorder.Code)
	}

	oversizedBody := append([]byte(`{"nonce":"`), bytes.Repeat([]byte{'A'}, maxRequestBytes+1)...)
	oversizedBody = append(oversizedBody, []byte(`"}`)...)
	oversized := httptest.NewRequest(http.MethodPost, "/v1/checkpoints", bytes.NewReader(oversizedBody))
	oversized.Header.Set("Content-Type", "application/json; charset=utf-8")
	oversized.RemoteAddr = "127.0.0.1:1234"
	oversizedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(oversizedRecorder, oversized)
	if oversizedRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status=%d, want 413", oversizedRecorder.Code)
	}
}

type httpTransparencyState struct {
	*recoverywitness.MemoryWitness
	head        witnessmerkle.SignedTreeHead
	inclusion   witnessmerkle.InclusionResult
	consistency witnessmerkle.ConsistencyResult
	anchor      *recoverywitness.MemoryTransparencyTreeAnchor
	anchorHead  witnessmerkle.SignedTreeHead
	anchorProof []witnessmerkle.Hash
}

func (s *httpTransparencyState) anchoredReceipt(ctx context.Context, nonce []byte) (recoverywitness.AnchoredTreeHead, error) {
	return s.anchor.CurrentTreeHeadForNonce(ctx, s.head.LogID, s.head.KeyID, nonce)
}

func (s *httpTransparencyState) LatestTreeHeadForClientContext(ctx context.Context, nonce []byte) (recoverywitness.AnchoredTreeHeadResult, error) {
	receipt, err := s.anchoredReceipt(ctx, nonce)
	return recoverywitness.AnchoredTreeHeadResult{TreeHead: s.head, AnchorReceipt: receipt}, err
}

func (s *httpTransparencyState) InclusionProofForClientContext(ctx context.Context, _, _ uint64, nonce []byte) (recoverywitness.AnchoredInclusionResult, error) {
	receipt, err := s.anchoredReceipt(ctx, nonce)
	return recoverywitness.AnchoredInclusionResult{
		InclusionProof: s.inclusion, AnchorTreeHead: s.anchorHead, AnchorReceipt: receipt,
		AnchorConsistencyProof: append([]witnessmerkle.Hash(nil), s.anchorProof...),
	}, err
}

func (s *httpTransparencyState) ConsistencyProofForClientContext(ctx context.Context, _, _ uint64, nonce []byte) (recoverywitness.AnchoredConsistencyResult, error) {
	receipt, err := s.anchoredReceipt(ctx, nonce)
	return recoverywitness.AnchoredConsistencyResult{
		ConsistencyProof: s.consistency, AnchorTreeHead: s.anchorHead, AnchorReceipt: receipt,
		AnchorConsistencyProof: append([]witnessmerkle.Hash(nil), s.anchorProof...),
	}, err
}

func decodeAnchorReceipt(t *testing.T, response anchorReceiptResponse) recoverywitness.AnchoredTreeHead {
	t.Helper()
	var receipt recoverywitness.AnchoredTreeHead
	receipt.LogID = response.LogID
	receipt.KeyID = response.WitnessKeyID
	receipt.AnchorKeyID = response.AnchorKeyID
	receipt.TreeSize = response.TreeSize
	receipt.Sequence = response.Sequence
	var err error
	if response.WitnessTime != "" {
		receipt.Timestamp, err = time.Parse(time.RFC3339Nano, response.WitnessTime)
		if err != nil {
			t.Fatalf("parse Witness timestamp in receipt: %v", err)
		}
	}
	receipt.AnchoredAt, err = time.Parse(time.RFC3339Nano, response.AnchoredAt)
	if err != nil {
		t.Fatalf("parse anchor timestamp: %v", err)
	}
	root := mustDecode(t, response.RootHash)
	digest := mustDecode(t, response.TreeHeadDigest)
	nonce := mustDecode(t, response.ClientNonce)
	signature := mustDecode(t, response.Signature)
	if len(root) != witnessmerkle.HashSize || len(digest) != witnessmerkle.HashSize || len(nonce) != 32 || len(signature) != ed25519.SignatureSize {
		t.Fatal("anchor receipt has invalid binary field lengths")
	}
	copy(receipt.RootHash[:], root)
	copy(receipt.TreeHeadDigest[:], digest)
	receipt.ClientNonce = append([]byte(nil), nonce...)
	copy(receipt.Signature[:], signature)
	return receipt
}

func TestWitnessHTTPTransparencyReadEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	_, witnessPrivate, err := recoverywitness.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	memory, err := recoverywitness.NewMemoryWitness("witness_test_log", witnessPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	leafData := []byte("public opaque transparency event")
	secondLeafData := []byte("second public opaque transparency event")
	leaves := [][]byte{leafData, secondLeafData}
	firstRoot := witnessmerkle.TreeHash(leaves[:1])
	latestRoot := witnessmerkle.TreeHash(leaves)
	witnessPublic := witnessPrivate.Public().(ed25519.PublicKey)
	keyID := recoverywitness.DeriveWitnessKeyID(witnessPublic)
	firstHead, err := witnessmerkle.SignTreeHead(witnessPrivate, "witness_test_log", keyID, 1, now, firstRoot)
	if err != nil {
		t.Fatal(err)
	}
	latestHead, err := witnessmerkle.SignTreeHead(witnessPrivate, "witness_test_log", keyID, 2, now.Add(time.Second), latestRoot)
	if err != nil {
		t.Fatal(err)
	}
	_, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchorPublic := anchorPrivate.Public().(ed25519.PublicKey)
	anchorKeyID := recoverywitness.DeriveTransparencyAnchorKeyID(anchorPublic)
	anchor, err := recoverywitness.NewMemoryTransparencyTreeAnchor("witness_test_log", keyID, witnessPublic, anchorPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	initial, err := anchor.CurrentTreeHead(context.Background(), "witness_test_log", keyID)
	if err != nil {
		t.Fatal(err)
	}
	firstReceipt, err := anchor.AdvanceTreeHead(context.Background(), initial, firstHead, nil)
	if err != nil {
		t.Fatalf("anchor initial one-leaf tree head: %v", err)
	}
	anchorConsistencyProof, err := witnessmerkle.ConsistencyProof(leaves, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = anchor.AdvanceTreeHead(context.Background(), firstReceipt, latestHead, anchorConsistencyProof)
	if err != nil {
		t.Fatalf("anchor second tree head: %v", err)
	}
	leafHash := witnessmerkle.LeafHash(leafData)
	inclusionProof, err := witnessmerkle.InclusionProof(leaves[:1], 0)
	if err != nil {
		t.Fatal(err)
	}
	state := &httpTransparencyState{
		MemoryWitness: memory,
		head:          latestHead,
		inclusion: witnessmerkle.InclusionResult{
			TreeHead: firstHead, Index: 0, LeafData: leafData, LeafHash: leafHash, Proof: inclusionProof,
		},
		consistency: witnessmerkle.ConsistencyResult{OldSize: 0, OldRoot: witnessmerkle.EmptyRoot(), NewHead: firstHead},
		anchor:      anchor,
		anchorHead:  latestHead,
		anchorProof: anchorConsistencyProof,
	}
	handler := NewHandler(Config{State: state, Now: func() time.Time { return now }, AllowInsecureLoopback: true})
	server := httptest.NewServer(handler)
	defer server.Close()

	treeNonce := bytes.Repeat([]byte{0x91}, 32)
	resp, err := server.Client().Get(server.URL + "/v1/tree-head?nonce=" + base64.RawURLEncoding.EncodeToString(treeNonce))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tree-head status=%d", resp.StatusCode)
	}
	var headJSON treeHeadEnvelopeResponse
	if err := json.NewDecoder(resp.Body).Decode(&headJSON); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if headJSON.TreeHead.TreeSize != 2 || headJSON.TreeHead.LogID != latestHead.LogID || headJSON.TreeHead.RootHash != base64.RawURLEncoding.EncodeToString(latestRoot[:]) {
		t.Fatalf("unexpected latest tree-head response: %+v", headJSON)
	}
	if err := verifyTreeHeadResponse(t, headJSON.TreeHead, latestHead, witnessPublic, now); err != nil {
		t.Fatalf("latest tree head failed client verification: %v", err)
	}
	decodedReceipt := decodeAnchorReceipt(t, headJSON.AnchorReceipt)
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(decodedReceipt, latestHead, anchorPublic, anchorKeyID, witnessPublic, treeNonce, now); err != nil {
		t.Fatalf("client could not verify independent anchor receipt returned by API: %v", err)
	}
	wrongNonce := bytes.Repeat([]byte{0x94}, 32)
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(decodedReceipt, latestHead, anchorPublic, anchorKeyID, witnessPublic, wrongNonce, now); err == nil {
		t.Fatal("client accepted a valid old anchor receipt for a different fresh nonce")
	}

	inclusionNonce := bytes.Repeat([]byte{0x92}, 32)
	resp, err = server.Client().Get(server.URL + "/v1/proofs/inclusion?tree_size=1&leaf_index=0&nonce=" + base64.RawURLEncoding.EncodeToString(inclusionNonce))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inclusion status=%d", resp.StatusCode)
	}
	var inclusionJSON inclusionResponse
	if err := json.NewDecoder(resp.Body).Decode(&inclusionJSON); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if inclusionJSON.TreeHead.TreeSize != 1 || inclusionJSON.AnchorTreeHead.TreeSize != 2 ||
		inclusionJSON.LeafData != base64.RawURLEncoding.EncodeToString(leafData) ||
		inclusionJSON.LeafHash != base64.RawURLEncoding.EncodeToString(leafHash[:]) || len(inclusionJSON.Proof) != 0 {
		t.Fatalf("unexpected historical inclusion response: %+v", inclusionJSON)
	}
	if err := verifyTreeHeadResponse(t, inclusionJSON.TreeHead, firstHead, witnessPublic, now); err != nil {
		t.Fatalf("historical inclusion tree head failed client verification: %v", err)
	}
	if !witnessmerkle.VerifyInclusion(leafHash, inclusionJSON.LeafIndex, inclusionJSON.TreeHead.TreeSize,
		mustDecodeHashes(t, inclusionJSON.Proof), mustDecodeHash(t, inclusionJSON.TreeHead.RootHash)) {
		t.Fatal("historical inclusion proof failed verification")
	}
	if err := verifyTreeHeadResponse(t, inclusionJSON.AnchorTreeHead, latestHead, witnessPublic, now); err != nil {
		t.Fatalf("anchor tree head failed client verification: %v", err)
	}
	inclusionReceipt := decodeAnchorReceipt(t, inclusionJSON.AnchorReceipt)
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(inclusionReceipt, latestHead, anchorPublic, anchorKeyID, witnessPublic, inclusionNonce, now); err != nil {
		t.Fatalf("inclusion response anchor receipt did not verify against its later anchor head: %v", err)
	}
	if !witnessmerkle.VerifyConsistency(firstHead.TreeSize, inclusionJSON.AnchorTreeHead.TreeSize, firstHead.RootHash,
		mustDecodeHash(t, inclusionJSON.AnchorTreeHead.RootHash), mustDecodeHashes(t, inclusionJSON.AnchorConsistencyProof)) {
		t.Fatal("inclusion response did not include a valid proof from its requested historical head to the later anchored head")
	}

	consistencyNonce := bytes.Repeat([]byte{0x93}, 32)
	resp, err = server.Client().Get(server.URL + "/v1/proofs/consistency?old_size=0&new_size=1&nonce=" + base64.RawURLEncoding.EncodeToString(consistencyNonce))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("consistency status=%d", resp.StatusCode)
	}
	var consistencyJSON consistencyResponse
	if err := json.NewDecoder(resp.Body).Decode(&consistencyJSON); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if consistencyJSON.OldSize != 0 || consistencyJSON.NewHead.TreeSize != 1 || consistencyJSON.AnchorTreeHead.TreeSize != 2 || len(consistencyJSON.Proof) != 0 {
		t.Fatalf("unexpected historical consistency response: %+v", consistencyJSON)
	}
	if !witnessmerkle.VerifyConsistency(consistencyJSON.OldSize, consistencyJSON.NewHead.TreeSize,
		witnessmerkle.EmptyRoot(), mustDecodeHash(t, consistencyJSON.NewHead.RootHash), mustDecodeHashes(t, consistencyJSON.Proof)) {
		t.Fatal("requested old-to-new consistency proof failed verification")
	}
	if err := verifyTreeHeadResponse(t, consistencyJSON.NewHead, firstHead, witnessPublic, now); err != nil {
		t.Fatalf("historical consistency tree head failed client verification: %v", err)
	}
	if err := verifyTreeHeadResponse(t, consistencyJSON.AnchorTreeHead, latestHead, witnessPublic, now); err != nil {
		t.Fatalf("consistency anchor tree head failed client verification: %v", err)
	}
	consistencyReceipt := decodeAnchorReceipt(t, consistencyJSON.AnchorReceipt)
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(consistencyReceipt, latestHead, anchorPublic, anchorKeyID, witnessPublic, consistencyNonce, now); err != nil {
		t.Fatalf("consistency response anchor receipt did not verify against its later anchor head: %v", err)
	}
	if !witnessmerkle.VerifyConsistency(consistencyJSON.NewHead.TreeSize, consistencyJSON.AnchorTreeHead.TreeSize,
		firstHead.RootHash, mustDecodeHash(t, consistencyJSON.AnchorTreeHead.RootHash), mustDecodeHashes(t, consistencyJSON.AnchorConsistencyProof)) {
		t.Fatal("consistency response did not provide a valid historical-new-head-to-later-anchor proof")
	}

	missingNonceResp, err := server.Client().Get(server.URL + "/v1/tree-head")
	if err != nil {
		t.Fatal(err)
	}
	if missingNonceResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tree-head without a client nonce status=%d, want 400", missingNonceResp.StatusCode)
	}
	_ = missingNonceResp.Body.Close()
}

func verifyTreeHeadResponse(t *testing.T, response treeHeadResponse, expected witnessmerkle.SignedTreeHead, publicKey ed25519.PublicKey, now time.Time) error {
	t.Helper()
	timestamp, err := time.Parse(time.RFC3339Nano, response.Timestamp)
	if err != nil {
		t.Fatalf("parse tree-head timestamp: %v", err)
	}
	root := mustDecodeHash(t, response.RootHash)
	signature := mustDecode(t, response.Signature)
	actual := witnessmerkle.SignedTreeHead{
		LogID: response.LogID, KeyID: response.KeyID, TreeSize: response.TreeSize,
		Timestamp: timestamp, RootHash: root, Signature: signature,
	}
	if !witnessmerkle.EqualTreeHead(actual, expected) {
		return fmt.Errorf("tree-head fields do not match expected head")
	}
	if err := witnessmerkle.VerifyTreeHead(actual, publicKey, expected.LogID, expected.KeyID, now.Add(time.Second), time.Minute); err != nil {
		return err
	}
	return nil
}

func mustDecodeHash(t *testing.T, encoded string) witnessmerkle.Hash {
	t.Helper()
	var result witnessmerkle.Hash
	decoded := mustDecode(t, encoded)
	if len(decoded) != len(result) {
		t.Fatalf("hash has %d bytes, want %d", len(decoded), len(result))
	}
	copy(result[:], decoded)
	return result
}

func mustDecodeHashes(t *testing.T, encoded []string) []witnessmerkle.Hash {
	t.Helper()
	result := make([]witnessmerkle.Hash, len(encoded))
	for i, value := range encoded {
		result[i] = mustDecodeHash(t, value)
	}
	return result
}

func TestWitnessHTTPTransparencyEndpointsUnavailableWithoutDurableState(t *testing.T) {
	_, witnessPrivate, err := recoverywitness.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	memory, err := recoverywitness.NewMemoryWitness("witness_test_log", witnessPrivate, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Config{State: memory, AllowInsecureLoopback: true})
	server := httptest.NewServer(handler)
	defer server.Close()
	for _, path := range []string{
		"/v1/tree-head",
		"/v1/proofs/inclusion?tree_size=1&leaf_index=0",
		"/v1/proofs/consistency?old_size=0&new_size=1",
	} {
		resp, err := server.Client().Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s status=%d, want 503", path, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
}
