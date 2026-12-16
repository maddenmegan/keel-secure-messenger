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
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnrollmentAuthorityListenAddressMustBeNumericLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8446", "[::1]:8446"} {
		if !isLoopbackListenAddress(address) {
			t.Fatalf("loopback address rejected: %s", address)
		}
	}
	for _, address := range []string{"localhost:8446", "0.0.0.0:8446", ":8446", "192.0.2.2:8446", "authority.example:8446"} {
		if isLoopbackListenAddress(address) {
			t.Fatalf("non-loopback address accepted: %s", address)
		}
	}
}

func TestDevelopmentSignerRequiresPrivateNonSymlinkFile(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = public
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	directory := t.TempDir()
	path := filepath.Join(directory, "issuer.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadDevelopmentSigner(path)
	if err != nil || !loaded.Equal(private) {
		t.Fatalf("load secure development signer: err=%v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDevelopmentSigner(path); err == nil {
		t.Fatal("signing key with group/other permissions was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "issuer-link.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDevelopmentSigner(link); err == nil {
		t.Fatal("symlinked signing key was accepted")
	}
}

func TestAllowedClientCertificateFingerprintsAreStrict(t *testing.T) {
	valid := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	parsed, err := parseAllowedClientFingerprints("  " + valid + "  ")
	if err != nil || len(parsed) != 1 || len(parsed[0]) != 32 {
		t.Fatalf("valid fingerprint rejected: count=%d err=%v", len(parsed), err)
	}
	for _, value := range []string{
		"", "not-hex", "0011", valid + "," + valid, valid + ",xyz",
	} {
		if _, err := parseAllowedClientFingerprints(value); err == nil {
			t.Fatalf("invalid fingerprint allowlist accepted: %q", value)
		}
	}
}

func TestEnrollmentAuthorityRequiresPinnedMutualTLSClientCertificate(t *testing.T) {
	directory := t.TempDir()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "KEEL test client CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(directory, "client-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	serverCertificate := makeSignedTestCertificate(t, caCertificate, caKey, now, "localhost", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	serverCertPath := filepath.Join(directory, "server-cert.pem")
	serverKeyPath := filepath.Join(directory, "server-key.pem")
	writeTestCertificatePair(t, serverCertPath, serverKeyPath, serverCertificate)

	allowedClient := makeSignedTestCertificate(t, caCertificate, caKey, now, "keel-api-client", nil, nil, x509.ExtKeyUsageClientAuth)
	blockedClient := makeSignedTestCertificate(t, caCertificate, caKey, now, "other-client", nil, nil, x509.ExtKeyUsageClientAuth)
	fingerprint := sha256.Sum256(allowedClient.Certificate[0])
	tlsConfig, err := loadServerTLSConfig(serverCertPath, serverKeyPath, caPath, hex.EncodeToString(fingerprint[:]))
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS13 || tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || tlsConfig.ClientCAs == nil || tlsConfig.VerifyPeerCertificate == nil {
		t.Fatal("Enrollment Authority TLS config does not enforce TLS 1.3 and pinned client certificate authentication")
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()
	rootPool := x509.NewCertPool()
	rootPool.AddCert(caCertificate)

	allowedClientHTTP := newMTLSTestHTTPClient(rootPool, allowedClient)
	response, err := allowedClientHTTP.Get(server.URL)
	if err != nil {
		t.Fatalf("allowlisted mTLS client was rejected: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("allowlisted client status=%d", response.StatusCode)
	}
	allowedClientHTTP.CloseIdleConnections()

	noCertificateClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: rootPool}}}
	if _, err := noCertificateClient.Get(server.URL); err == nil {
		t.Fatal("client without a certificate was accepted")
	}
	noCertificateClient.CloseIdleConnections()

	blockedClientHTTP := newMTLSTestHTTPClient(rootPool, blockedClient)
	if _, err := blockedClientHTTP.Get(server.URL); err == nil {
		t.Fatal("CA-valid but non-allowlisted client certificate was accepted")
	}
	blockedClientHTTP.CloseIdleConnections()
}

func makeSignedTestCertificate(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time, commonName string, dnsNames []string, ipAddresses []net.IP, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: dnsNames, IPAddresses: ipAddresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key}
}

func writeTestCertificatePair(t *testing.T, certPath, keyPath string, certificate tls.Certificate) {
	t.Helper()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newMTLSTestHTTPClient(roots *x509.CertPool, certificate tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate},
	}}}
}
