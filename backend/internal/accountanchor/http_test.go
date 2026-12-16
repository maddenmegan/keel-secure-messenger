package accountanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
)

func TestHTTPAnchorMTLSClientRoundTrip(t *testing.T) {
	service, err := NewService(context.Background(), NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, caPool := newTestCA(t)
	authorized, authorizedDER := issueClientCertificate(t, caCert, caKey, "keel-witness")
	unauthorized, _ := issueClientCertificate(t, caCert, caKey, "other-client")
	handler, err := NewHTTPHandler(service, []string{ClientCertificateFingerprint(authorizedDER)})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool}
	server.StartTLS()
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{authorized}
	client, err := NewHTTPClient(server.URL, &http.Client{Transport: transport, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Ready(context.Background()); err != nil {
		t.Fatalf("ready: %v", err)
	}
	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var attestation [32]byte
	attestation[0] = 8
	binding := RootBinding{AccountID: "acct_00000002", RootPublicKey: rootPublic, BootstrapEventID: "event_00000002", AttestationDigest: attestation}
	if err := client.RegisterRoot(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest); err != nil {
		t.Fatalf("register root over mTLS: %v", err)
	}
	var digest [32]byte
	digest[0] = 4
	if err := client.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest); err != nil {
		t.Fatalf("advance over mTLS: %v", err)
	}
	if err := client.AdvanceHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest); err != nil {
		t.Fatalf("idempotent retry over mTLS: %v", err)
	}
	if err := client.VerifyHead(context.Background(), binding.AccountID, binding.RootPublicKey, binding.BootstrapEventID, binding.AttestationDigest, 1, digest); err != nil {
		t.Fatalf("verify over mTLS: %v", err)
	}
	otherTransport := server.Client().Transport.(*http.Transport).Clone()
	otherTransport.TLSClientConfig = otherTransport.TLSClientConfig.Clone()
	otherTransport.TLSClientConfig.Certificates = []tls.Certificate{unauthorized}
	otherClient := &http.Client{Transport: otherTransport, Timeout: 5 * time.Second}
	response, err := otherClient.Get(server.URL + "/v1/account-anchor/ready")
	if err != nil {
		t.Fatalf("TLS request with trusted but unauthorized certificate: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized certificate status=%d, want 401", response.StatusCode)
	}
}

func TestHTTPClientRejectsPlainHTTPAndMissingMTLS(t *testing.T) {
	if _, err := NewHTTPClient("http://anchor.example", http.DefaultClient); err == nil {
		t.Fatal("plain HTTP accepted")
	}
	if _, err := NewHTTPClient("https://anchor.example", http.DefaultClient); err == nil {
		t.Fatal("HTTP client without explicit mTLS transport accepted")
	}
}

func TestHTTPServerRejectsNoClientCertificate(t *testing.T) {
	service, err := NewService(context.Background(), NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, caPool := newTestCA(t)
	authorized, der := issueClientCertificate(t, caCert, caKey, "client")
	handler, err := NewHTTPHandler(service, []string{ClientCertificateFingerprint(der)})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool}
	server.StartTLS()
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/v1/account-anchor/ready")
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("request without client cert unexpectedly succeeded")
	}
	_ = authorized
}

func newTestCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "KEEL test client CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, private, pool
}

func issueClientCertificate(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, name string) (tls.Certificate, []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: private, Leaf: template}
	return cert, der
}

var _ recoverywitness.MonotonicAnchor = (*HTTPClient)(nil)
