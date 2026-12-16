package enrollmentauthority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"example.org/keel/backend/internal/recoverywitness"
)

const (
	maxBootstrapRequestBytes = 12 << 10
	maxBootstrapInFlight     = 32
	maxRateLimitEntries      = 4096
	bootstrapRateBurst       = 6.0
	bootstrapRatePerSecond   = 0.1
	bootstrapRateEntryTTL    = 10 * time.Minute
)

type HTTPHandler struct {
	service  *Service
	gate     func(context.Context) error
	inFlight chan struct{}
	rateMu   sync.Mutex
	rates    map[string]rateBucket
}

type rateBucket struct {
	tokens   float64
	updated  time.Time
	lastSeen time.Time
}

func NewHTTPHandler(service *Service) (*HTTPHandler, error) {
	return NewHTTPHandlerWithGate(service, nil)
}

// NewHTTPHandlerWithGate adds an operational gate checked before readiness is
// reported and before a bootstrap request reaches the signer/store. The
// runnable server uses it to verify that the PostgreSQL singleton lock is
// still held by this process.
func NewHTTPHandlerWithGate(service *Service, gate func(context.Context) error) (*HTTPHandler, error) {
	if service == nil {
		return nil, errors.New("Enrollment Authority HTTP handler requires a service")
	}
	return &HTTPHandler{
		service: service, gate: gate, inFlight: make(chan struct{}, maxBootstrapInFlight),
		rates: make(map[string]rateBucket),
	}, nil
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if h == nil || h.service == nil {
		writeHTTPError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if r.TLS != nil {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	if r.URL.RawQuery != "" {
		writeHTTPError(w, http.StatusBadRequest, "query_not_allowed")
		return
	}
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet {
			writeHTTPError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		writeHTTPJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "/readyz":
		if r.Method != http.MethodGet {
			writeHTTPError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if h.gate != nil {
			if err := h.gate(ctx); err != nil {
				writeHTTPError(w, http.StatusServiceUnavailable, "unavailable")
				return
			}
		}
		if err := h.service.Ready(ctx); err != nil {
			writeHTTPError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		writeHTTPJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	case "/v1/bootstrap":
		if r.Method != http.MethodPost {
			writeHTTPError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if r.TLS == nil {
			writeHTTPError(w, http.StatusUpgradeRequired, "https_required")
			return
		}
		h.handleBootstrap(w, r)
	default:
		writeHTTPError(w, http.StatusNotFound, "not_found")
	}
}

func (h *HTTPHandler) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	contentEncodings := r.Header.Values("Content-Encoding")
	if len(contentEncodings) > 1 || (len(contentEncodings) == 1 && !strings.EqualFold(strings.TrimSpace(contentEncodings[0]), "identity")) {
		writeHTTPError(w, http.StatusUnsupportedMediaType, "content_encoding_not_supported")
		return
	}
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		writeHTTPError(w, http.StatusUnsupportedMediaType, "content_type_must_be_application_json")
		return
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || mediaType != "application/json" {
		writeHTTPError(w, http.StatusUnsupportedMediaType, "content_type_must_be_application_json")
		return
	}
	if r.ContentLength > maxBootstrapRequestBytes {
		writeHTTPError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	clientIP := requestClientIP(r)
	if clientIP == "" || !h.allowRequest(clientIP, time.Now()) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		writeHTTPError(w, http.StatusServiceUnavailable, "busy")
		return
	}
	if h.gate != nil {
		gateCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		err := h.gate(gateCtx)
		cancel()
		if err != nil {
			writeHTTPError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBootstrapRequestBytes))
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeHTTPError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		} else {
			writeHTTPError(w, http.StatusBadRequest, "invalid_body")
		}
		return
	}
	if len(body) == 0 || !utf8.Valid(body) || rejectDuplicateJSONKeys(body) != nil {
		writeHTTPError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request BootstrapRequest
	if err := decoder.Decode(&request); err != nil {
		writeHTTPError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeHTTPError(w, http.StatusBadRequest, "multiple_json_values")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	attestation, err := h.service.Issue(ctx, request)
	if err != nil {
		writeEnrollmentServiceError(w, err)
		return
	}
	writeHTTPJSON(w, http.StatusCreated, attestation)
}

func (h *HTTPHandler) allowRequest(clientIP string, now time.Time) bool {
	h.rateMu.Lock()
	defer h.rateMu.Unlock()

	bucket, exists := h.rates[clientIP]
	if !exists {
		if len(h.rates) >= maxRateLimitEntries {
			for key, value := range h.rates {
				if now.Sub(value.lastSeen) > bootstrapRateEntryTTL {
					delete(h.rates, key)
				}
			}
			if len(h.rates) >= maxRateLimitEntries {
				return false
			}
		}
		bucket = rateBucket{tokens: bootstrapRateBurst, updated: now, lastSeen: now}
	} else {
		elapsed := now.Sub(bucket.updated).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		bucket.tokens += elapsed * bootstrapRatePerSecond
		if bucket.tokens > bootstrapRateBurst {
			bucket.tokens = bootstrapRateBurst
		}
		bucket.updated = now
		bucket.lastSeen = now
	}
	if bucket.tokens < 1 {
		h.rates[clientIP] = bucket
		return false
	}
	bucket.tokens--
	h.rates[clientIP] = bucket
	return true
}

func requestClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func rejectDuplicateJSONKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := scanJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func writeEnrollmentServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, recoverywitness.ErrInvalid):
		writeHTTPError(w, http.StatusBadRequest, "invalid_enrollment_request")
	case errors.Is(err, ErrUsernameUnavailable), errors.Is(err, ErrIdempotencyConflict), errors.Is(err, ErrReservationExpired):
		// Do not disclose whether a username is already registered.
		writeHTTPError(w, http.StatusConflict, "enrollment_conflict")
	default:
		writeHTTPError(w, http.StatusInternalServerError, "enrollment_unavailable")
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
}

func writeHTTPJSON(w http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		writeHTTPError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func writeHTTPError(w http.ResponseWriter, status int, code string) {
	writeHTTPJSON(w, status, map[string]string{"error": code})
}
