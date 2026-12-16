package accountanchor

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
)

const (
	maxRequestBytes  = 16 << 10
	maxResponseBytes = 4 << 10
)

type HTTPHandler struct {
	service           *Service
	allowedClientCert map[[sha256.Size]byte]struct{}
	inFlight          chan struct{}
}

// NewHTTPHandler requires both a TLS-verified client chain at the listener and
// an explicit SHA-256 leaf-certificate allowlist. Configure RequireAndVerifyClientCert.
func NewHTTPHandler(service *Service, allowedFingerprints []string) (*HTTPHandler, error) {
	if service == nil || len(allowedFingerprints) == 0 {
		return nil, errors.New("account anchor HTTP handler requires a service and authorized mTLS client certificates")
	}
	allowed := make(map[[sha256.Size]byte]struct{}, len(allowedFingerprints))
	for _, raw := range allowedFingerprints {
		decoded, err := hex.DecodeString(strings.TrimSpace(raw))
		if err != nil || len(decoded) != sha256.Size {
			return nil, errors.New("account anchor client certificate fingerprints must be 64 hexadecimal characters")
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
	if !h.authorized(r) {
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
	if r.URL.RawQuery != "" || r.URL.Fragment != "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	switch r.URL.Path {
	case "/v1/account-anchor/ready":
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
	case "/v1/account-anchor/root/register":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		var req rootDTO
		if !h.decodeBody(w, r, &req) {
			return
		}
		binding, err := decodeRoot(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := h.service.RegisterRoot(ctx, binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest); err != nil {
			writeServiceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/account-anchor/head/advance":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		var req advanceDTO
		if !h.decodeBody(w, r, &req) {
			return
		}
		binding, err := decodeRoot(req.rootDTO)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		digest, err := decodeDigest(req.PayloadDigest)
		if err != nil || req.Version == 0 {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := h.service.AdvanceHead(ctx, binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, req.Version, digest); err != nil {
			writeServiceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/account-anchor/head/verify":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		var req advanceDTO
		if !h.decodeBody(w, r, &req) {
			return
		}
		binding, err := decodeRoot(req.rootDTO)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		digest, err := decodeDigest(req.PayloadDigest)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := h.service.VerifyHead(ctx, binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, req.Version, digest); err != nil {
			writeServiceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusNotFound, "not_found")
	}
}

func (h *HTTPHandler) authorized(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	fingerprint := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	_, ok := h.allowedClientCert[fingerprint]
	return ok
}

func (h *HTTPHandler) decodeBody(w http.ResponseWriter, r *http.Request, destination any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "content_type_must_be_application_json")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large_or_unreadable")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "multiple_json_values")
		return false
	}
	return true
}

type rootDTO struct {
	AccountID         string `json:"account_id"`
	RootPublicKey     string `json:"root_public_key"`
	BootstrapEventID  string `json:"bootstrap_event_id"`
	AttestationDigest string `json:"attestation_digest"`
}
type advanceDTO struct {
	rootDTO
	Version       uint64 `json:"version"`
	PayloadDigest string `json:"payload_digest"`
}

func encodeRoot(binding RootBinding) rootDTO {
	return rootDTO{AccountID: binding.AccountID, RootPublicKey: base64.RawURLEncoding.EncodeToString(binding.RootPublicKey), BootstrapEventID: binding.BootstrapEventID, AttestationDigest: base64.RawURLEncoding.EncodeToString(binding.AttestationDigest[:])}
}
func decodeRoot(value rootDTO) (RootBinding, error) {
	key, err := base64.RawURLEncoding.DecodeString(value.RootPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return RootBinding{}, ErrMismatch
	}
	digest, err := decodeDigest(value.AttestationDigest)
	if err != nil {
		return RootBinding{}, ErrMismatch
	}
	binding := RootBinding{AccountID: value.AccountID, RootPublicKey: ed25519.PublicKey(key), BootstrapEventID: value.BootstrapEventID, AttestationDigest: digest}
	if !validBinding(binding) {
		return RootBinding{}, ErrMismatch
	}
	return binding, nil
}
func decodeDigest(value string) ([32]byte, error) {
	var digest [32]byte
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return digest, ErrMismatch
	}
	copy(digest[:], decoded)
	return digest, nil
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, recoverywitness.ErrAnchorMismatch):
		writeError(w, http.StatusConflict, "state_mismatch")
	case errors.Is(err, recoverywitness.ErrAnchorUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable")
	default:
		writeError(w, http.StatusServiceUnavailable, "unavailable")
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

// HTTPClient implements recoverywitness.MonotonicAnchor. Its HTTPS server
// identity is verified by normal Go TLS verification and it always presents
// an explicitly configured mTLS client certificate.
type HTTPClient struct {
	baseURL string
	client  *http.Client
}

func NewHTTPClient(baseURL string, client *http.Client) (*HTTPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("account anchor URL must be HTTPS without userinfo, query or fragment")
	}
	if client == nil {
		return nil, errors.New("account anchor HTTP client with mTLS is required")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil || transport.DialTLS != nil || transport.DialTLSContext != nil {
		return nil, errors.New("account anchor client requires a standard HTTP transport with normal certificate verification")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || (len(transport.TLSClientConfig.Certificates) == 0 && transport.TLSClientConfig.GetClientCertificate == nil) {
		return nil, errors.New("account anchor client must verify server certificates and present an mTLS certificate")
	}
	cloned := transport.Clone()
	tlsConfig := transport.TLSClientConfig.Clone()
	if tlsConfig.MinVersion < tls.VersionTLS13 {
		tlsConfig.MinVersion = tls.VersionTLS13
	}
	cloned.TLSClientConfig = tlsConfig
	copyClient := *client
	copyClient.Transport = cloned
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPClient{baseURL: strings.TrimRight(parsed.String(), "/"), client: &copyClient}, nil
}

func (c *HTTPClient) Ready(ctx context.Context) error {
	var response struct {
		Status string `json:"status"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/account-anchor/ready", nil, &response); err != nil {
		return err
	}
	if response.Status != "ready" {
		return recoverywitness.ErrAnchorUnavailable
	}
	return nil
}
func (c *HTTPClient) RegisterRoot(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	binding := RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: attestationDigest}
	if !validBinding(binding) {
		return recoverywitness.ErrAnchorMismatch
	}
	return c.do(ctx, http.MethodPost, "/v1/account-anchor/root/register", encodeRoot(binding), nil)
}
func (c *HTTPClient) AdvanceHead(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte, version uint64, digest [32]byte) error {
	binding := RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: attestationDigest}
	if !validBinding(binding) || version == 0 {
		return recoverywitness.ErrAnchorMismatch
	}
	payload := advanceDTO{rootDTO: encodeRoot(binding), Version: version, PayloadDigest: base64.RawURLEncoding.EncodeToString(digest[:])}
	return c.do(ctx, http.MethodPost, "/v1/account-anchor/head/advance", payload, nil)
}
func (c *HTTPClient) VerifyHead(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte, version uint64, digest [32]byte) error {
	binding := RootBinding{AccountID: accountID, RootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: attestationDigest}
	if !validBinding(binding) {
		return recoverywitness.ErrAnchorMismatch
	}
	payload := advanceDTO{rootDTO: encodeRoot(binding), Version: version, PayloadDigest: base64.RawURLEncoding.EncodeToString(digest[:])}
	return c.do(ctx, http.MethodPost, "/v1/account-anchor/head/verify", payload, nil)
}

func (c *HTTPClient) do(ctx context.Context, method, path string, request, response any) error {
	var body io.Reader
	if request != nil {
		encoded, err := json.Marshal(request)
		if err != nil {
			return recoverywitness.ErrAnchorMismatch
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return recoverywitness.ErrAnchorUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if request != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return recoverywitness.ErrAnchorUnavailable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return recoverywitness.ErrAnchorUnavailable
	}
	if resp.StatusCode == http.StatusConflict {
		return recoverywitness.ErrAnchorMismatch
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return recoverywitness.ErrAnchorUnavailable
	}
	if request != nil && resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return recoverywitness.ErrAnchorUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return recoverywitness.ErrAnchorUnavailable
	}
	if response == nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(response); err != nil {
		return recoverywitness.ErrAnchorUnavailable
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return recoverywitness.ErrAnchorUnavailable
	}
	return nil
}

func ClientCertificateFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
func SortedFingerprints(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, strings.ToLower(strings.TrimSpace(value)))
	}
	sort.Strings(result)
	return result
}

var _ recoverywitness.MonotonicAnchor = (*HTTPClient)(nil)
