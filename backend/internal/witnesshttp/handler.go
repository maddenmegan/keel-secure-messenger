// Package witnesshttp exposes the Recovery Witness reference core over a
// narrowly scoped HTTP API. A deployment must provide independent storage,
// key custody, TLS, and an attestation verifier backed by a separately
// administered Enrollment Authority.
package witnesshttp

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

const maxRequestBytes = 32 << 10

// State is implemented by MemoryWitness and the local FileWitness. A
// production implementation must be backed by a dedicated durable Witness
// database and an external anti-rollback anchor; neither local implementation
// is suitable for production.
type State interface {
	RegisterAccountRootAttestedContext(context.Context, string, ed25519.PublicKey, string, [32]byte) error
	AppendEnvelopeContext(context.Context, string, uint64, []byte, []byte) error
	LatestCheckpointContext(context.Context, string, []byte, []byte) (recoverywitness.Checkpoint, error)
}

type AttestationVerifier interface {
	Verify(recoverywitness.BootstrapAttestation) error
}

// TransparencyState is deliberately optional: the local MemoryWitness and
// FileWitness reference implementations do not expose a durable transparency
// log. Production HTTP deployments should use SQLWitness.
type TransparencyState interface {
	LatestTreeHeadForClientContext(context.Context, []byte) (recoverywitness.AnchoredTreeHeadResult, error)
	InclusionProofForClientContext(context.Context, uint64, uint64, []byte) (recoverywitness.AnchoredInclusionResult, error)
	ConsistencyProofForClientContext(context.Context, uint64, uint64, []byte) (recoverywitness.AnchoredConsistencyResult, error)
}

var (
	_ State             = (*recoverywitness.MemoryWitness)(nil)
	_ State             = (*recoverywitness.FileWitness)(nil)
	_ State             = (*recoverywitness.SQLWitness)(nil)
	_ TransparencyState = (*recoverywitness.SQLWitness)(nil)
)

type Config struct {
	State                 State
	Verifier              AttestationVerifier
	ReadyCheck            func(context.Context) error
	Now                   func() time.Time
	RequestsPerMinute     int
	AllowInsecureLoopback bool
}

type Handler struct {
	state                 State
	verifier              AttestationVerifier
	readyCheck            func(context.Context) error
	now                   func() time.Time
	limiter               *fixedWindowLimiter
	allowInsecureLoopback bool
	mux                   *http.ServeMux
}

type errorResponse struct {
	Error string `json:"error"`
}

type checkpointResponse struct {
	LogID         string `json:"log_id"`
	WitnessKeyID  string `json:"witness_key_id"`
	AccountID     string `json:"account_id"`
	KeyVersion    uint64 `json:"key_version"`
	PayloadHash   string `json:"payload_sha256"`
	RootPublicKey string `json:"root_public_key"`
	Nonce         string `json:"nonce"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
	Signature     string `json:"signature"`
}

type treeHeadResponse struct {
	LogID     string `json:"log_id"`
	KeyID     string `json:"key_id"`
	TreeSize  uint64 `json:"tree_size"`
	Timestamp string `json:"timestamp"`
	RootHash  string `json:"root_hash"`
	Signature string `json:"signature"`
}

type anchorReceiptResponse struct {
	LogID          string `json:"log_id"`
	WitnessKeyID   string `json:"witness_key_id"`
	AnchorKeyID    string `json:"anchor_key_id"`
	TreeSize       uint64 `json:"tree_size"`
	RootHash       string `json:"root_hash"`
	WitnessTime    string `json:"witness_timestamp,omitempty"`
	TreeHeadDigest string `json:"tree_head_digest"`
	Sequence       uint64 `json:"sequence"`
	AnchoredAt     string `json:"anchored_at"`
	ClientNonce    string `json:"client_nonce"`
	Signature      string `json:"signature"`
}

type treeHeadEnvelopeResponse struct {
	TreeHead      treeHeadResponse      `json:"tree_head"`
	AnchorReceipt anchorReceiptResponse `json:"anchor_receipt"`
}

type inclusionResponse struct {
	TreeHead               treeHeadResponse      `json:"tree_head"`
	LeafIndex              uint64                `json:"leaf_index"`
	LeafData               string                `json:"leaf_data"`
	LeafHash               string                `json:"leaf_hash"`
	Proof                  []string              `json:"proof"`
	AnchorTreeHead         treeHeadResponse      `json:"anchor_tree_head"`
	AnchorReceipt          anchorReceiptResponse `json:"anchor_receipt"`
	AnchorConsistencyProof []string              `json:"anchor_consistency_proof"`
}

type consistencyResponse struct {
	OldSize                uint64                `json:"old_size"`
	OldRoot                string                `json:"old_root"`
	OldHead                *treeHeadResponse     `json:"old_head,omitempty"`
	NewHead                treeHeadResponse      `json:"new_head"`
	Proof                  []string              `json:"proof"`
	AnchorTreeHead         treeHeadResponse      `json:"anchor_tree_head"`
	AnchorReceipt          anchorReceiptResponse `json:"anchor_receipt"`
	AnchorConsistencyProof []string              `json:"anchor_consistency_proof"`
}

func NewHandler(cfg Config) http.Handler {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	perMinute := cfg.RequestsPerMinute
	if perMinute <= 0 {
		perMinute = 60
	}
	h := &Handler{
		state: cfg.State, verifier: cfg.Verifier, readyCheck: cfg.ReadyCheck,
		now: now, limiter: newFixedWindowLimiter(perMinute, now), allowInsecureLoopback: cfg.AllowInsecureLoopback, mux: http.NewServeMux(),
	}
	h.mux.HandleFunc("GET /healthz", h.healthz)
	h.mux.HandleFunc("GET /readyz", h.readyz)
	h.mux.HandleFunc("POST /v1/registrations", h.register)
	h.mux.HandleFunc("POST /v1/envelopes", h.appendEnvelope)
	h.mux.HandleFunc("POST /v1/checkpoints", h.checkpoint)
	h.mux.HandleFunc("GET /v1/tree-head", h.treeHead)
	h.mux.HandleFunc("GET /v1/proofs/inclusion", h.inclusionProof)
	h.mux.HandleFunc("GET /v1/proofs/consistency", h.consistencyProof)
	return h.requireSecureTransport(h.securityHeaders(h.mux))
}

func (h *Handler) requireSecureTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			ip := net.ParseIP(remoteHost(r.RemoteAddr))
			if !h.allowInsecureLoopback || ip == nil || !ip.IsLoopback() {
				writeError(w, http.StatusUpgradeRequired, "https_required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request) bool {
	if h.limiter.allow(remoteHost(r.RemoteAddr)) {
		return true
	}
	writeError(w, http.StatusTooManyRequests, "rate_limited")
	return false
}

func (h *Handler) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) readyz(w http.ResponseWriter, r *http.Request) {
	if h.state == nil || h.verifier == nil || h.readyCheck == nil {
		writeError(w, http.StatusServiceUnavailable, "witness_not_configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := h.readyCheck(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "witness_not_ready")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	if h.state == nil || h.verifier == nil {
		writeError(w, http.StatusServiceUnavailable, "witness_not_configured")
		return
	}
	var req struct {
		Attestation recoverywitness.BootstrapAttestation `json:"attestation"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := h.verifier.Verify(req.Attestation); err != nil {
		// Do not disclose whether the account ID or root key already exists.
		writeError(w, http.StatusUnauthorized, "registration_attestation_invalid")
		return
	}
	rootKey, err := decodeBase64(req.Attestation.AccountRootSigningPublicKey, ed25519.PublicKeySize, ed25519.PublicKeySize)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_registration")
		return
	}
	digest, err := recoverywitness.BootstrapAttestationDigest(req.Attestation)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_registration")
		return
	}
	if err := h.state.RegisterAccountRootAttestedContext(r.Context(), req.Attestation.AccountID, ed25519.PublicKey(rootKey), req.Attestation.BootstrapEventID, digest); err != nil {
		if errors.Is(err, recoverywitness.ErrConflict) {
			writeError(w, http.StatusConflict, "root_registration_conflict")
		} else {
			writeError(w, http.StatusServiceUnavailable, "registration_unavailable")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"status": "registered", "account_id": req.Attestation.AccountID,
		"bootstrap_event_id": req.Attestation.BootstrapEventID,
	})
}

func (h *Handler) appendEnvelope(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	if h.state == nil {
		writeError(w, http.StatusServiceUnavailable, "witness_not_configured")
		return
	}
	var req struct {
		AccountID        string `json:"account_id"`
		KeyVersion       uint64 `json:"key_version"`
		CanonicalPayload string `json:"canonical_payload"`
		RootSignature    string `json:"root_signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	payload, err1 := decodeBase64(req.CanonicalPayload, 1, 16<<10)
	signature, err2 := decodeBase64(req.RootSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err1 != nil || err2 != nil || req.AccountID == "" || req.KeyVersion == 0 {
		writeError(w, http.StatusBadRequest, "invalid_envelope")
		return
	}
	if err := h.state.AppendEnvelopeContext(r.Context(), req.AccountID, req.KeyVersion, payload, signature); err != nil {
		switch {
		case errors.Is(err, recoverywitness.ErrInvalid):
			writeError(w, http.StatusBadRequest, "invalid_envelope")
		case errors.Is(err, recoverywitness.ErrNotRegistered):
			writeError(w, http.StatusNotFound, "witness_record_unavailable")
		case errors.Is(err, recoverywitness.ErrConflict), errors.Is(err, recoverywitness.ErrRollback):
			writeError(w, http.StatusConflict, "envelope_version_conflict")
		default:
			writeError(w, http.StatusServiceUnavailable, "witness_write_unavailable")
		}
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "account_id": req.AccountID, "key_version": req.KeyVersion})
}

func (h *Handler) checkpoint(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	if h.state == nil {
		writeError(w, http.StatusServiceUnavailable, "witness_not_configured")
		return
	}
	var req struct {
		AccountID     string `json:"account_id"`
		Nonce         string `json:"nonce"`
		RootSignature string `json:"root_signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	nonce, err1 := decodeBase64(req.Nonce, 32, 32)
	rootSignature, err2 := decodeBase64(req.RootSignature, ed25519.SignatureSize, ed25519.SignatureSize)
	if err1 != nil || err2 != nil || req.AccountID == "" {
		writeError(w, http.StatusBadRequest, "invalid_checkpoint_request")
		return
	}
	checkpoint, err := h.state.LatestCheckpointContext(r.Context(), req.AccountID, nonce, rootSignature)
	if err != nil {
		if errors.Is(err, recoverywitness.ErrInvalid) || errors.Is(err, recoverywitness.ErrNoCheckpoint) || errors.Is(err, recoverywitness.ErrNotRegistered) {
			// Invalid proof, unknown account and missing head share one response.
			writeError(w, http.StatusNotFound, "witness_record_unavailable")
		} else {
			writeError(w, http.StatusServiceUnavailable, "checkpoint_unavailable")
		}
		return
	}
	writeJSON(w, http.StatusOK, checkpointResponse{
		LogID: checkpoint.LogID, WitnessKeyID: checkpoint.WitnessKeyID, AccountID: checkpoint.AccountID, KeyVersion: checkpoint.KeyVersion,
		PayloadHash:   base64.RawURLEncoding.EncodeToString(checkpoint.PayloadHash[:]),
		RootPublicKey: base64.RawURLEncoding.EncodeToString(checkpoint.RootPublicKey[:]),
		Nonce:         base64.RawURLEncoding.EncodeToString(checkpoint.Nonce[:]),
		IssuedAt:      checkpoint.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:     checkpoint.ExpiresAt.UTC().Format(time.RFC3339Nano),
		Signature:     base64.RawURLEncoding.EncodeToString(checkpoint.Signature),
	})
}

func (h *Handler) transparencyState(w http.ResponseWriter) (TransparencyState, bool) {
	state, ok := h.state.(TransparencyState)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "transparency_log_unavailable")
		return nil, false
	}
	return state, true
}

func (h *Handler) treeHead(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	state, ok := h.transparencyState(w)
	if !ok {
		return
	}
	nonce, ok := parseClientNonce(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := state.LatestTreeHeadForClientContext(ctx, nonce)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "tree_head_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, treeHeadEnvelopeResponse{
		TreeHead:      toTreeHeadResponse(result.TreeHead),
		AnchorReceipt: toAnchorReceiptResponse(result.AnchorReceipt),
	})
}

func (h *Handler) inclusionProof(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	state, ok := h.transparencyState(w)
	if !ok {
		return
	}
	treeSize, ok := parseQueryUint(w, r, "tree_size")
	if !ok || treeSize == 0 {
		if ok {
			writeError(w, http.StatusBadRequest, "invalid_tree_size")
		}
		return
	}
	leafIndex, ok := parseQueryUint(w, r, "leaf_index")
	if !ok {
		return
	}
	nonce, ok := parseClientNonce(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := state.InclusionProofForClientContext(ctx, treeSize, leafIndex, nonce)
	if err != nil {
		if errors.Is(err, recoverywitness.ErrAnchorUnavailable) || errors.Is(err, recoverywitness.ErrAnchorMismatch) {
			writeError(w, http.StatusServiceUnavailable, "transparency_anchor_unavailable")
		} else {
			writeError(w, http.StatusNotFound, "inclusion_proof_unavailable")
		}
		return
	}
	proof := encodeHashes(result.InclusionProof.Proof)
	anchorProof := encodeHashes(result.AnchorConsistencyProof)
	writeJSON(w, http.StatusOK, inclusionResponse{
		TreeHead: toTreeHeadResponse(result.InclusionProof.TreeHead), LeafIndex: result.InclusionProof.Index,
		LeafData: base64.RawURLEncoding.EncodeToString(result.InclusionProof.LeafData),
		LeafHash: base64.RawURLEncoding.EncodeToString(result.InclusionProof.LeafHash[:]), Proof: proof,
		AnchorTreeHead:         toTreeHeadResponse(result.AnchorTreeHead),
		AnchorReceipt:          toAnchorReceiptResponse(result.AnchorReceipt),
		AnchorConsistencyProof: anchorProof,
	})
}

func (h *Handler) consistencyProof(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	state, ok := h.transparencyState(w)
	if !ok {
		return
	}
	oldSize, ok := parseQueryUint(w, r, "old_size")
	if !ok {
		return
	}
	newSize, ok := parseQueryUint(w, r, "new_size")
	if !ok {
		return
	}
	nonce, ok := parseClientNonce(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := state.ConsistencyProofForClientContext(ctx, oldSize, newSize, nonce)
	if err != nil {
		if errors.Is(err, recoverywitness.ErrAnchorUnavailable) || errors.Is(err, recoverywitness.ErrAnchorMismatch) {
			writeError(w, http.StatusServiceUnavailable, "transparency_anchor_unavailable")
		} else {
			writeError(w, http.StatusNotFound, "consistency_proof_unavailable")
		}
		return
	}
	requested := result.ConsistencyProof
	response := consistencyResponse{
		OldSize: requested.OldSize, OldRoot: base64.RawURLEncoding.EncodeToString(requested.OldRoot[:]),
		NewHead: toTreeHeadResponse(requested.NewHead), Proof: encodeHashes(requested.Proof),
		AnchorTreeHead:         toTreeHeadResponse(result.AnchorTreeHead),
		AnchorReceipt:          toAnchorReceiptResponse(result.AnchorReceipt),
		AnchorConsistencyProof: encodeHashes(result.AnchorConsistencyProof),
	}
	if requested.OldHead != nil {
		oldHead := toTreeHeadResponse(*requested.OldHead)
		response.OldHead = &oldHead
	}
	writeJSON(w, http.StatusOK, response)
}

func parseClientNonce(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	value := r.URL.Query().Get("nonce")
	if value == "" || len(value) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_nonce")
		return nil, false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(nonce) != 32 || base64.RawURLEncoding.EncodeToString(nonce) != value {
		writeError(w, http.StatusBadRequest, "invalid_nonce")
		return nil, false
	}
	return nonce, true
}

func parseQueryUint(w http.ResponseWriter, r *http.Request, name string) (uint64, bool) {
	value := r.URL.Query().Get(name)
	if value == "" || len(value) > 20 {
		writeError(w, http.StatusBadRequest, "invalid_"+name)
		return 0, false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil || strconv.FormatUint(parsed, 10) != value {
		writeError(w, http.StatusBadRequest, "invalid_"+name)
		return 0, false
	}
	return parsed, true
}

func toTreeHeadResponse(head witnessmerkle.SignedTreeHead) treeHeadResponse {
	return treeHeadResponse{
		LogID: head.LogID, KeyID: head.KeyID, TreeSize: head.TreeSize,
		Timestamp: head.Timestamp.UTC().Format(time.RFC3339Nano),
		RootHash:  base64.RawURLEncoding.EncodeToString(head.RootHash[:]),
		Signature: base64.RawURLEncoding.EncodeToString(head.Signature),
	}
}

func toAnchorReceiptResponse(receipt recoverywitness.AnchoredTreeHead) anchorReceiptResponse {
	return anchorReceiptResponse{
		LogID: receipt.LogID, WitnessKeyID: receipt.KeyID, AnchorKeyID: receipt.AnchorKeyID,
		TreeSize: receipt.TreeSize, RootHash: base64.RawURLEncoding.EncodeToString(receipt.RootHash[:]),
		WitnessTime:    formatOptionalTime(receipt.Timestamp),
		TreeHeadDigest: base64.RawURLEncoding.EncodeToString(receipt.TreeHeadDigest[:]),
		Sequence:       receipt.Sequence, AnchoredAt: receipt.AnchoredAt.UTC().Format(time.RFC3339Nano),
		ClientNonce: base64.RawURLEncoding.EncodeToString(receipt.ClientNonce),
		Signature:   base64.RawURLEncoding.EncodeToString(receipt.Signature[:]),
	}
}

func formatOptionalTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func encodeHashes(hashes []witnessmerkle.Hash) []string {
	encoded := make([]string, len(hashes))
	for i, hash := range hashes {
		encoded[i] = base64.RawURLEncoding.EncodeToString(hash[:])
	}
	return encoded
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || !strings.EqualFold(mediaType, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "application_json_required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_json")
		}
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func decodeBase64(value string, minBytes, maxBytes int) ([]byte, error) {
	if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(maxBytes)+1 {
		return nil, errors.New("invalid base64url")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) < minBytes || len(decoded) > maxBytes || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("invalid base64url")
	}
	return decoded, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorResponse{Error: code})
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

type bucket struct {
	window time.Time
	count  int
}

type fixedWindowLimiter struct {
	mu      sync.Mutex
	entries map[string]bucket
	limit   int
	now     func() time.Time
}

func newFixedWindowLimiter(limit int, now func() time.Time) *fixedWindowLimiter {
	return &fixedWindowLimiter{entries: make(map[string]bucket), limit: limit, now: now}
}

func (l *fixedWindowLimiter) allow(key string) bool {
	if key == "" {
		key = "unknown"
	}
	current := l.now().UTC().Truncate(time.Minute)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 2048 {
		for address, value := range l.entries {
			if value.window.Before(current.Add(-time.Minute)) {
				delete(l.entries, address)
			}
		}
		if len(l.entries) > 2048 {
			return false
		}
	}
	value := l.entries[key]
	if !value.window.Equal(current) {
		value = bucket{window: current}
	}
	if value.count >= l.limit {
		l.entries[key] = value
		return false
	}
	value.count++
	l.entries[key] = value
	return true
}
