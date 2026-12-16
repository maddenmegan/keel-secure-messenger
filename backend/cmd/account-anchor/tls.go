package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

func loadServerTLSConfig(certPath, keyPath, clientCAPath string) (*tls.Config, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	clientCAPath = strings.TrimSpace(clientCAPath)
	if certPath == "" || keyPath == "" || clientCAPath == "" {
		return nil, errors.New("KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE, KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE and KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE are required")
	}
	if err := requirePrivateRegularFile(keyPath); err != nil {
		return nil, fmt.Errorf("account anchor TLS private key: %w", err)
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, errors.New("account anchor server TLS certificate or key is invalid")
	}
	caPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return nil, errors.New("cannot read account anchor mTLS client CA bundle")
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("account anchor mTLS CA bundle contains no valid certificates")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}, nil
}
func requirePrivateRegularFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("private key file is unavailable")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("private key must be a regular non-symlink file with no group/other permissions (0600 recommended)")
	}
	return nil
}
func splitNonEmpty(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
