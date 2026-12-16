package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"time"

	"example.org/keel/backend/internal/witnesshttp"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWitnessListenAddressMustBeNumericLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8445", "[::1]:8445"} {
		if !isLoopbackListenAddress(address) {
			t.Fatalf("loopback address rejected: %s", address)
		}
	}
	for _, address := range []string{"localhost:8445", "0.0.0.0:8445", ":8445", "192.0.2.1:8445", "witness.example:8445"} {
		if isLoopbackListenAddress(address) {
			t.Fatalf("non-loopback address accepted: %s", address)
		}
	}
}

func TestParseAllowedClientFingerprintsIsStrict(t *testing.T) {
	valid := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	got, err := parseAllowedClientFingerprints(" " + strings.ToUpper(valid) + " ")
	if err != nil || len(got) != 1 || got[0] != valid {
		t.Fatalf("valid fingerprint rejected: %#v err=%v", got, err)
	}
	for _, raw := range []string{"", "xyz", "0011", valid + "," + valid, valid + ",xyz"} {
		if _, err := parseAllowedClientFingerprints(raw); err == nil {
			t.Fatalf("invalid fingerprint list accepted: %q", raw)
		}
	}
}

func TestRejectDuplicateTrustBundleJSONKeys(t *testing.T) {
	for _, raw := range []string{
		`{"issuer_id":"a","issuer_id":"b"}`,
		`{"issuer_id":"a","ISSUER_ID":"b"}`,
		`{"outer":{"Key":1,"key":2}}`,
		`{"outer":{"x":1},"outer":{}}`,
		`{"issuer_id":"a"}{"issuer_id":"b"}`,
	} {
		if err := rejectDuplicateJSONKeys([]byte(raw)); err == nil {
			t.Fatalf("ambiguous JSON accepted: %s", raw)
		}
	}
	if err := rejectDuplicateJSONKeys([]byte(`{"issuer_id":"a","keys":[{"key_id":"one"},{"key_id":"two"}]}`)); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
}

func TestDecodeEd25519PublicKeyRequiresCanonicalLength(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(public)
	decoded, err := decodeEd25519PublicKey(encoded)
	if err != nil || !decoded.Equal(public) {
		t.Fatalf("valid key rejected: %v", err)
	}
	for _, raw := range []string{"", "not-base64", base64.RawURLEncoding.EncodeToString([]byte("short"))} {
		if _, err := decodeEd25519PublicKey(raw); err == nil {
			t.Fatalf("invalid Ed25519 key accepted: %q", raw)
		}
	}
}

func TestDevelopmentSignerRequiresPrivateNonSymlinkFile(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "witness-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadDevelopmentSigner(path)
	if err != nil || !loaded.Public().(ed25519.PublicKey).Equal(private.Public().(ed25519.PublicKey)) {
		t.Fatalf("valid signer rejected: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDevelopmentSigner(path); err == nil {
		t.Fatal("world-readable signing key accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDevelopmentSigner(link); err == nil {
		t.Fatal("symlinked signing key accepted")
	}
}

func TestLoadIssuerTrustBundleRejectsDuplicateKeysAndSymlink(t *testing.T) {
	dir := t.TempDir()
	duplicatePath := filepath.Join(dir, "duplicate.json")
	if err := os.WriteFile(duplicatePath, []byte(`{"issuer_id":"a","ISSUER_ID":"b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIssuerTrustBundle(duplicatePath); err == nil {
		t.Fatal("duplicate issuer key accepted")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(duplicatePath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIssuerTrustBundle(link); err == nil {
		t.Fatal("symlinked issuer trust bundle accepted")
	}
}

func TestFingerprintFormattingMatchesSHA256(t *testing.T) {
	der := []byte("client cert")
	digest := sha256.Sum256(der)
	want := hex.EncodeToString(digest[:])
	got, err := parseAllowedClientFingerprints(want)
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("fingerprint parse failed: %v", err)
	}
}

func TestWitnessServerEnforcesMutualTLSAndFingerprintAllowlist(t *testing.T) {
	// This exercises the actual TLS handshake and HTTP identity gate together.
	// The test uses a short-lived local CA and never writes private material
	// outside this test's temporary directory.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "KEEL Witness test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	serverCert := makeWitnessTestCertificate(t, caCert, caKey, now, "localhost", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	allowedCert := makeWitnessTestCertificate(t, caCert, caKey, now, "keel-api", nil, nil, x509.ExtKeyUsageClientAuth)
	blockedCert := makeWitnessTestCertificate(t, caCert, caKey, now, "other-client", nil, nil, x509.ExtKeyUsageClientAuth)

	dir := t.TempDir()
	certPath := filepath.Join(dir, "server-cert.pem")
	keyPath := filepath.Join(dir, "server-key.pem")
	caPath := filepath.Join(dir, "client-ca.pem")
	writeWitnessTestCertificatePair(t, certPath, keyPath, serverCert)
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	allowedDigest := sha256.Sum256(allowedCert.Certificate[0])
	tlsConfig, err := loadServerTLSConfig(certPath, keyPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS13 || tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || tlsConfig.ClientCAs == nil {
		t.Fatal("Witness TLS config does not require TLS 1.3 and a verified client certificate")
	}
	allowlist, err := parseAllowedClientFingerprints(hex.EncodeToString(allowedDigest[:]))
	if err != nil {
		t.Fatal(err)
	}
	gate, err := witnesshttp.NewClientCertificateGate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), allowlist)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(gate)
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	allowedClient := newWitnessMTLSClient(roots, allowedCert)
	response, err := allowedClient.Get(server.URL)
	if err != nil {
		t.Fatalf("allowlisted API mTLS client failed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("allowlisted API client status=%d", response.StatusCode)
	}
	allowedClient.CloseIdleConnections()

	noCertificateClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}}
	if _, err := noCertificateClient.Get(server.URL); err == nil {
		t.Fatal("client without a certificate passed the TLS handshake")
	}
	noCertificateClient.CloseIdleConnections()

	blockedClient := newWitnessMTLSClient(roots, blockedCert)
	blockedResponse, err := blockedClient.Get(server.URL)
	if err != nil {
		t.Fatalf("CA-valid non-allowlisted client should complete TLS then be rejected by HTTP gate: %v", err)
	}
	_ = blockedResponse.Body.Close()
	if blockedResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-allowlisted client status=%d", blockedResponse.StatusCode)
	}
	blockedClient.CloseIdleConnections()
}

func makeWitnessTestCertificate(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time, commonName string, dnsNames []string, ips []net.IP, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: dnsNames, IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key}
}

func writeWitnessTestCertificatePair(t *testing.T, certPath, keyPath string, certificate tls.Certificate) {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newWitnessMTLSClient(roots *x509.CertPool, certificate tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate}}}}
}
