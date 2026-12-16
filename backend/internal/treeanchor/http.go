package treeanchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

const (
	maxAnchorRequestBytes  = 64 << 10
	maxAnchorResponseBytes = 64 << 10
)

type HTTPHandler struct {
	service           *Service
	allowedClientCert map[[sha256.Size]byte]struct{}
	inFlight          chan struct{}
}

// NewHTTPHandler requires an explicit certificate fingerprint allowlist in
// addition to TLS client-certificate verification. Configure the TLS server
// with tls.RequireAndVerifyClientCert and a dedicated client CA pool as well.
func NewHTTPHandler(service *Service, allowedClientCertificateSHA256 []string) (*HTTPHandler, error) {
	if service == nil || len(allowedClientCertificateSHA256) == 0 {
		return nil, errors.New("anchor HTTP handler requires a service and at least one authorized mTLS client certificate")
	}
	allowed := make(map[[sha256.Size]byte]struct{}, len(allowedClientCertificateSHA256))
	for _, value := range allowedClientCertificateSHA256 {
		decoded, err := hex.DecodeString(strings.TrimSpace(value))
		if err != nil || len(decoded) != sha256.Size {
			return nil, errors.New("mTLS client certificate fingerprints must be 64 hexadecimal characters")
		}
		var fingerprint [sha256.Size]byte
		copy(fingerprint[:], decoded)
		allowed[fingerprint] = struct{}{}
	}
	return &HTTPHandler{service: service, allowedClientCert: allowed, inFlight: make(chan struct{}, 64)}, nil
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !h.authorizedClient(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		writeError(w, http.StatusServiceUnavailable, "busy")
		return
	}
	if r.URL.Path == "/v1/anchor/ready" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := h.service.Ready(ctx); err != nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
		return
	}
	switch r.URL.Path {
	case "/v1/anchor/current":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		h.handleCurrent(w, r)
	case "/v1/anchor/advance":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		h.handleAdvance(w, r)
	default:
		writeError(w, http.StatusNotFound, "not_found")
	}
}

func (h *HTTPHandler) authorizedClient(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	fingerprint := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	_, ok := h.allowedClientCert[fingerprint]
	return ok
}

func (h *HTTPHandler) handleCurrent(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	logValues, logPresent := query["log_id"]
	keyValues, keyPresent := query["key_id"]
	nonceValues, noncePresent := query["nonce"]
	if !logPresent || !keyPresent || len(logValues) != 1 || len(keyValues) != 1 ||
		(logPresent && logValues[0] == "") || (keyPresent && keyValues[0] == "") ||
		(len(query) != 2 && len(query) != 3) || (noncePresent && (len(nonceValues) != 1 || nonceValues[0] == "")) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	for key := range query {
		if key != "log_id" && key != "key_id" && key != "nonce" {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	logID, keyID := logValues[0], keyValues[0]
	nonceText := ""
	if noncePresent {
		nonceText = nonceValues[0]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var receipt recoverywitness.AnchoredTreeHead
	var err error
	if nonceText == "" {
		receipt, err = h.service.CurrentTreeHead(ctx, logID, keyID)
	} else {
		nonce, decodeErr := base64.RawURLEncoding.DecodeString(nonceText)
		if decodeErr != nil || len(nonce) != 32 {
			writeError(w, http.StatusBadRequest, "invalid_nonce")
			return
		}
		receipt, err = h.service.CurrentTreeHeadForNonce(ctx, logID, keyID, nonce)
	}
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, encodeReceipt(receipt))
}

func (h *HTTPHandler) handleAdvance(w http.ResponseWriter, r *http.Request) {
	mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaTypeErr != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "content_type_must_be_application_json")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAnchorRequestBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large_or_unreadable")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request advanceRequest
	if err := decoder.Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "multiple_json_values")
		return
	}
	expected, err := decodeReceipt(request.Expected)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_expected_receipt")
		return
	}
	next, err := decodeHead(request.Next)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_next_tree_head")
		return
	}
	if len(request.ConsistencyProof) > witnessmerkle.MaxProofLength {
		writeError(w, http.StatusBadRequest, "invalid_consistency_proof")
		return
	}
	proof := make([]witnessmerkle.Hash, len(request.ConsistencyProof))
	for i, encoded := range request.ConsistencyProof {
		decoded, decodeErr := base64.RawURLEncoding.DecodeString(encoded)
		if decodeErr != nil || len(decoded) != witnessmerkle.HashSize {
			writeError(w, http.StatusBadRequest, "invalid_consistency_proof")
			return
		}
		copy(proof[i][:], decoded)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := h.service.AdvanceTreeHead(ctx, expected, next, proof)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, encodeReceipt(result))
}

type advanceRequest struct {
	Expected         receiptDTO `json:"expected"`
	Next             headDTO    `json:"next"`
	ConsistencyProof []string   `json:"consistency_proof"`
}

type headDTO struct {
	LogID     string `json:"log_id"`
	KeyID     string `json:"key_id"`
	TreeSize  uint64 `json:"tree_size"`
	Timestamp string `json:"timestamp,omitempty"`
	RootHash  string `json:"root_hash"`
	Signature string `json:"signature,omitempty"`
}

type receiptDTO struct {
	LogID          string `json:"log_id"`
	KeyID          string `json:"witness_key_id"`
	AnchorKeyID    string `json:"anchor_key_id"`
	TreeSize       uint64 `json:"tree_size"`
	RootHash       string `json:"root_hash"`
	Timestamp      string `json:"witness_timestamp,omitempty"`
	TreeHeadDigest string `json:"tree_head_digest"`
	Sequence       uint64 `json:"sequence"`
	AnchoredAt     string `json:"anchored_at"`
	ClientNonce    string `json:"client_nonce,omitempty"`
	Signature      string `json:"signature"`
}

func encodeHead(head witnessmerkle.SignedTreeHead) headDTO {
	result := headDTO{LogID: head.LogID, KeyID: head.KeyID, TreeSize: head.TreeSize, RootHash: base64.RawURLEncoding.EncodeToString(head.RootHash[:])}
	if !head.Timestamp.IsZero() {
		result.Timestamp = head.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	if len(head.Signature) != 0 {
		result.Signature = base64.RawURLEncoding.EncodeToString(head.Signature)
	}
	return result
}

func decodeHead(value headDTO) (witnessmerkle.SignedTreeHead, error) {
	root, err := base64.RawURLEncoding.DecodeString(value.RootHash)
	if err != nil || len(root) != witnessmerkle.HashSize {
		return witnessmerkle.SignedTreeHead{}, errors.New("invalid root hash")
	}
	var head witnessmerkle.SignedTreeHead
	head.LogID, head.KeyID, head.TreeSize = value.LogID, value.KeyID, value.TreeSize
	copy(head.RootHash[:], root)
	if value.Timestamp != "" {
		head.Timestamp, err = time.Parse(time.RFC3339Nano, value.Timestamp)
		if err != nil {
			return witnessmerkle.SignedTreeHead{}, errors.New("invalid tree-head timestamp")
		}
	}
	if value.Signature != "" {
		head.Signature, err = base64.RawURLEncoding.DecodeString(value.Signature)
		if err != nil || len(head.Signature) != 64 {
			return witnessmerkle.SignedTreeHead{}, errors.New("invalid tree-head signature")
		}
	}
	return head, nil
}

func encodeReceipt(receipt recoverywitness.AnchoredTreeHead) receiptDTO {
	result := receiptDTO{
		LogID: receipt.LogID, KeyID: receipt.KeyID, AnchorKeyID: receipt.AnchorKeyID,
		TreeSize: receipt.TreeSize, RootHash: base64.RawURLEncoding.EncodeToString(receipt.RootHash[:]),
		TreeHeadDigest: base64.RawURLEncoding.EncodeToString(receipt.TreeHeadDigest[:]),
		Sequence:       receipt.Sequence, AnchoredAt: receipt.AnchoredAt.UTC().Format(time.RFC3339Nano),
		Signature: base64.RawURLEncoding.EncodeToString(receipt.Signature[:]),
	}
	if !receipt.Timestamp.IsZero() {
		result.Timestamp = receipt.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	if len(receipt.ClientNonce) > 0 {
		result.ClientNonce = base64.RawURLEncoding.EncodeToString(receipt.ClientNonce)
	}
	return result
}

func decodeReceipt(value receiptDTO) (recoverywitness.AnchoredTreeHead, error) {
	var receipt recoverywitness.AnchoredTreeHead
	receipt.LogID, receipt.KeyID, receipt.AnchorKeyID = value.LogID, value.KeyID, value.AnchorKeyID
	receipt.TreeSize, receipt.Sequence = value.TreeSize, value.Sequence
	root, err := base64.RawURLEncoding.DecodeString(value.RootHash)
	if err != nil || len(root) != witnessmerkle.HashSize {
		return recoverywitness.AnchoredTreeHead{}, errors.New("invalid root")
	}
	copy(receipt.RootHash[:], root)
	digest, err := base64.RawURLEncoding.DecodeString(value.TreeHeadDigest)
	if err != nil || len(digest) != witnessmerkle.HashSize {
		return recoverywitness.AnchoredTreeHead{}, errors.New("invalid tree-head digest")
	}
	copy(receipt.TreeHeadDigest[:], digest)
	signature, err := base64.RawURLEncoding.DecodeString(value.Signature)
	if err != nil || len(signature) != 64 {
		return recoverywitness.AnchoredTreeHead{}, errors.New("invalid receipt signature")
	}
	copy(receipt.Signature[:], signature)
	if value.Timestamp != "" {
		receipt.Timestamp, err = time.Parse(time.RFC3339Nano, value.Timestamp)
		if err != nil {
			return recoverywitness.AnchoredTreeHead{}, errors.New("invalid witness timestamp")
		}
	}
	receipt.AnchoredAt, err = time.Parse(time.RFC3339Nano, value.AnchoredAt)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, errors.New("invalid anchor timestamp")
	}
	if value.ClientNonce != "" {
		receipt.ClientNonce, err = base64.RawURLEncoding.DecodeString(value.ClientNonce)
		if err != nil || len(receipt.ClientNonce) != 32 {
			return recoverywitness.AnchoredTreeHead{}, errors.New("invalid client nonce")
		}
	}
	return receipt, nil
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrMismatch):
		writeError(w, http.StatusConflict, "state_mismatch")
	case errors.Is(err, ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable")
	default:
		writeError(w, http.StatusBadRequest, "invalid_request")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// HTTPClient implements recoverywitness.TransparencyTreeAnchor. Its URL must
// be HTTPS and its http.Client transport must be configured with a client
// certificate trusted by the independently operated anchor service.
type HTTPClient struct {
	baseURL string
	client  *http.Client
}

func NewHTTPClient(baseURL string, client *http.Client) (*HTTPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("global anchor URL must be an https URL without userinfo, query or fragment")
	}
	if client == nil {
		return nil, errors.New("global anchor HTTP client is required; configure mTLS explicitly")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil || transport.DialTLS != nil || transport.DialTLSContext != nil {
		return nil, errors.New("global anchor client requires a standard HTTP transport with normal certificate verification")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify ||
		(len(transport.TLSClientConfig.Certificates) == 0 && transport.TLSClientConfig.GetClientCertificate == nil) {
		return nil, errors.New("global anchor client transport must verify server certificates and present an mTLS client certificate")
	}
	clonedTransport := transport.Clone()
	clonedTLSConfig := transport.TLSClientConfig.Clone()
	if clonedTLSConfig.MinVersion < tls.VersionTLS13 {
		clonedTLSConfig.MinVersion = tls.VersionTLS13
	}
	clonedTransport.TLSClientConfig = clonedTLSConfig
	copyClient := *client
	copyClient.Transport = clonedTransport
	copyClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPClient{baseURL: strings.TrimRight(parsed.String(), "/"), client: &copyClient}, nil
}

func (c *HTTPClient) Ready(ctx context.Context) error {
	var response struct {
		Status string `json:"status"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/anchor/ready", nil, &response); err != nil {
		return err
	}
	if response.Status != "ready" {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	return nil
}

func (c *HTTPClient) CurrentTreeHead(ctx context.Context, logID, keyID string) (recoverywitness.AnchoredTreeHead, error) {
	return c.current(ctx, logID, keyID, nil)
}

func (c *HTTPClient) CurrentTreeHeadForNonce(ctx context.Context, logID, keyID string, nonce []byte) (recoverywitness.AnchoredTreeHead, error) {
	if len(nonce) != 32 {
		return recoverywitness.AnchoredTreeHead{}, recoverywitness.ErrTreeAnchorMismatch
	}
	return c.current(ctx, logID, keyID, nonce)
}

func (c *HTTPClient) current(ctx context.Context, logID, keyID string, nonce []byte) (recoverywitness.AnchoredTreeHead, error) {
	query := url.Values{}
	query.Set("log_id", logID)
	query.Set("key_id", keyID)
	if len(nonce) > 0 {
		query.Set("nonce", base64.RawURLEncoding.EncodeToString(nonce))
	}
	var encoded receiptDTO
	if err := c.doJSON(ctx, http.MethodGet, "/v1/anchor/current?"+query.Encode(), nil, &encoded); err != nil {
		return recoverywitness.AnchoredTreeHead{}, err
	}
	receipt, err := decodeReceipt(encoded)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, recoverywitness.ErrTreeAnchorUnavailable
	}
	return receipt, nil
}

func (c *HTTPClient) AdvanceTreeHead(ctx context.Context, expected recoverywitness.AnchoredTreeHead, next witnessmerkle.SignedTreeHead, proof []witnessmerkle.Hash) (recoverywitness.AnchoredTreeHead, error) {
	if len(proof) > witnessmerkle.MaxProofLength {
		return recoverywitness.AnchoredTreeHead{}, recoverywitness.ErrTreeAnchorMismatch
	}
	encodedProof := make([]string, len(proof))
	for i := range proof {
		encodedProof[i] = base64.RawURLEncoding.EncodeToString(proof[i][:])
	}
	payload := advanceRequest{Expected: encodeReceipt(expected), Next: encodeHead(next), ConsistencyProof: encodedProof}
	var encoded receiptDTO
	if err := c.doJSON(ctx, http.MethodPost, "/v1/anchor/advance", payload, &encoded); err != nil {
		return recoverywitness.AnchoredTreeHead{}, err
	}
	receipt, err := decodeReceipt(encoded)
	if err != nil {
		return recoverywitness.AnchoredTreeHead{}, recoverywitness.ErrTreeAnchorUnavailable
	}
	return receipt, nil
}

func (c *HTTPClient) doJSON(ctx context.Context, method, path string, request any, response any) error {
	var body io.Reader
	if request != nil {
		encoded, err := json.Marshal(request)
		if err != nil {
			return recoverywitness.ErrTreeAnchorMismatch
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	if request != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxAnchorResponseBytes+1)
	decoded, readErr := io.ReadAll(limited)
	if readErr != nil || len(decoded) > maxAnchorResponseBytes {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	if resp.StatusCode == http.StatusConflict {
		return recoverywitness.ErrTreeAnchorMismatch
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	responseMediaType, _, mediaTypeErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaTypeErr != nil || responseMediaType != "application/json" {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(decoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(response); err != nil {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return recoverywitness.ErrTreeAnchorUnavailable
	}
	return nil
}

// ClientCertificateFingerprint returns the SHA-256 certificate fingerprint
// format accepted by NewHTTPHandler, for deployment provisioning tooling.
func ClientCertificateFingerprint(certificateDER []byte) string {
	fingerprint := sha256.Sum256(certificateDER)
	return hex.EncodeToString(fingerprint[:])
}

// SortedFingerprints returns normalized, sorted fingerprints for stable
// deployment configuration output; it does not grant authorization itself.
func SortedFingerprints(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, strings.ToLower(strings.TrimSpace(value)))
	}
	sort.Strings(result)
	return result
}

var _ recoverywitness.TransparencyTreeAnchor = (*HTTPClient)(nil)
