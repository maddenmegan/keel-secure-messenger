package witnesshttp

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientCertificateGateRequiresVerifiedAllowlistedPeer(t *testing.T) {
	leafDER := []byte("test leaf certificate DER")
	fingerprint := sha256.Sum256(leafDER)
	called := false
	gate, err := NewClientCertificateGate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}), []string{hex.EncodeToString(fingerprint[:])})
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://witness.invalid/readyz", nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: leafDER}}, VerifiedChains: [][]*x509.Certificate{{{Raw: leafDER}}}}
	response := httptest.NewRecorder()
	gate.ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted verified peer rejected: called=%v status=%d", called, response.Code)
	}

	called = false
	request = httptest.NewRequest(http.MethodGet, "https://witness.invalid/readyz", nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("other leaf")}}, VerifiedChains: [][]*x509.Certificate{{{Raw: []byte("other leaf")}}}}
	response = httptest.NewRecorder()
	gate.ServeHTTP(response, request)
	if called || response.Code != http.StatusUnauthorized {
		t.Fatalf("non-allowlisted peer accepted: called=%v status=%d", called, response.Code)
	}

	called = false
	request = httptest.NewRequest(http.MethodGet, "https://witness.invalid/readyz", nil)
	response = httptest.NewRecorder()
	gate.ServeHTTP(response, request)
	if called || response.Code != http.StatusUnauthorized {
		t.Fatalf("peer without TLS identity accepted: called=%v status=%d", called, response.Code)
	}
}

func TestNewClientCertificateGateRejectsInvalidConfiguration(t *testing.T) {
	valid := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, tc := range []struct {
		name         string
		handler      http.Handler
		fingerprints []string
	}{
		{name: "nil handler", fingerprints: []string{valid}},
		{name: "empty allowlist", handler: next},
		{name: "malformed", handler: next, fingerprints: []string{"xyz"}},
		{name: "wrong length", handler: next, fingerprints: []string{"0011"}},
		{name: "duplicate", handler: next, fingerprints: []string{valid, valid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClientCertificateGate(tc.handler, tc.fingerprints); err == nil {
				t.Fatal("invalid client-certificate gate configuration was accepted")
			}
		})
	}
}
