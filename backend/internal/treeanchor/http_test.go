package treeanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

func TestHTTPAnchorRequiresPinnedMTLSAndSupportsCAS(t *testing.T) {
	service, witnessPublic, witnessPrivate, anchorPublic, now := newTestService(t)
	clientCert, clientPool, clientDER := newTestClientCertificate(t, "authorized-keel-witness")
	handler, err := NewHTTPHandler(service, []string{ClientCertificateFingerprint(clientDER)})
	if err != nil {
		t.Fatalf("create HTTP handler: %v", err)
	}
	unauthorizedCert, _, unauthorizedDER := newTestClientCertificate(t, "unauthorized-client")
	unauthorizedParsed, err := x509.ParseCertificate(unauthorizedDER)
	if err != nil {
		t.Fatal(err)
	}
	clientPool.AddCert(unauthorizedParsed)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientPool,
	}
	server.StartTLS()
	defer server.Close()

	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{clientCert}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	anchorClient, err := NewHTTPClient(server.URL, client)
	if err != nil {
		t.Fatalf("create anchor HTTP client: %v", err)
	}
	ctx := context.Background()
	if err := anchorClient.Ready(ctx); err != nil {
		t.Fatalf("mTLS readiness: %v", err)
	}

	keyID := recoverywitness.DeriveWitnessKeyID(witnessPublic)
	initial, err := anchorClient.CurrentTreeHead(ctx, "keel_witness_log_test", keyID)
	if err != nil {
		t.Fatalf("read initial head over mTLS: %v", err)
	}
	emptyHead := witnessmerkle.SignedTreeHead{LogID: initial.LogID, KeyID: initial.KeyID, RootHash: witnessmerkle.EmptyRoot()}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	fresh, err := anchorClient.CurrentTreeHeadForNonce(ctx, initial.LogID, keyID, nonce)
	if err != nil {
		t.Fatalf("read nonce-bound receipt over mTLS: %v", err)
	}
	if err := recoverywitness.VerifyTreeAnchorReceiptMatchesHeadForNonce(fresh, emptyHead, anchorPublic,
		recoverywitness.DeriveTransparencyAnchorKeyID(anchorPublic), witnessPublic, nonce, now); err != nil {
		t.Fatalf("verify wire-encoded nonce receipt: %v", err)
	}

	leaves := [][]byte{[]byte("wire-level append")}
	head, err := witnessmerkle.SignTreeHead(witnessPrivate, initial.LogID, keyID, 1, now.Add(time.Second), witnessmerkle.TreeHash(leaves))
	if err != nil {
		t.Fatal(err)
	}
	advanced, err := anchorClient.AdvanceTreeHead(ctx, initial, head, nil)
	if err != nil {
		t.Fatalf("CAS over mTLS: %v", err)
	}
	if advanced.TreeSize != 1 || advanced.Sequence != 1 {
		t.Fatalf("unexpected wire-level anchor state: %+v", advanced)
	}

	// A valid certificate trusted by the client CA is still denied unless
	// its exact fingerprint is separately authorized by the anchor operator.
	unauthorizedTransport := server.Client().Transport.(*http.Transport).Clone()
	unauthorizedTransport.TLSClientConfig = unauthorizedTransport.TLSClientConfig.Clone()
	unauthorizedTransport.TLSClientConfig.Certificates = []tls.Certificate{unauthorizedCert}
	unauthorizedClient := &http.Client{Transport: unauthorizedTransport, Timeout: 5 * time.Second}
	response, err := unauthorizedClient.Get(server.URL + "/v1/anchor/ready")
	if err != nil {
		t.Fatalf("trusted but unauthorized client certificate handshake: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized mTLS certificate status = %d, want 401", response.StatusCode)
	}
}

func TestHTTPAnchorRejectsMissingClientCertificate(t *testing.T) {
	service, _, _, _, _ := newTestService(t)
	clientCert, clientPool, clientDER := newTestClientCertificate(t, "authorized-client")
	_ = clientCert
	handler, err := NewHTTPHandler(service, []string{ClientCertificateFingerprint(clientDER)})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool}
	server.StartTLS()
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/v1/anchor/ready")
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("request without a client certificate unexpectedly succeeded")
	}
}

func TestNewHTTPClientRejectsNonHTTPSAndHandlerRequiresFingerprint(t *testing.T) {
	if _, err := NewHTTPClient("http://anchor.example", http.DefaultClient); err == nil {
		t.Fatal("HTTP URL was accepted for global anchor client")
	}
	service, _, _, _, _ := newTestService(t)
	if _, err := NewHTTPHandler(service, nil); err == nil {
		t.Fatal("handler without an mTLS certificate allowlist was accepted")
	}
	if _, err := NewHTTPHandler(service, []string{"not-a-sha256-fingerprint"}); err == nil {
		t.Fatal("invalid certificate fingerprint was accepted")
	}
}

func newTestClientCertificate(t *testing.T, commonName string) (tls.Certificate, *x509.CertPool, []byte) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return certificate, pool, der
}
