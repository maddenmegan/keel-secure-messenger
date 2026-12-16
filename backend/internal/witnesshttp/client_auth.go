package witnesshttp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

// NewClientCertificateGate returns an HTTP wrapper that admits only TLS
// clients whose certificate chain was verified by the listener and whose
// leaf certificate fingerprint is explicitly allowlisted. The listener must
// also use tls.RequireAndVerifyClientCert; this gate is an additional identity
// boundary, not a substitute for TLS chain validation.
func NewClientCertificateGate(next http.Handler, allowedSHA256 []string) (http.Handler, error) {
	if next == nil || len(allowedSHA256) == 0 {
		return nil, errors.New("Witness HTTP client-certificate gate requires a handler and a non-empty fingerprint allowlist")
	}
	allowed := make(map[[sha256.Size]byte]struct{}, len(allowedSHA256))
	for _, raw := range allowedSHA256 {
		decoded, err := hex.DecodeString(strings.TrimSpace(raw))
		if err != nil || len(decoded) != sha256.Size {
			return nil, errors.New("Witness allowed client certificate fingerprints must be 64 hexadecimal characters")
		}
		var fingerprint [sha256.Size]byte
		copy(fingerprint[:], decoded)
		if _, exists := allowed[fingerprint]; exists {
			return nil, errors.New("Witness client certificate fingerprint allowlist contains duplicates")
		}
		allowed[fingerprint] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		fingerprint := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		var matched byte
		for candidate := range allowed {
			matched |= byte(subtle.ConstantTimeCompare(candidate[:], fingerprint[:]))
		}
		if matched != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}
