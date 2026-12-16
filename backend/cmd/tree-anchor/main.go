package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"example.org/keel/backend/internal/database"
	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/treeanchor"
)

const (
	databaseTimeout = 10 * time.Second
	shutdownTimeout = 10 * time.Second
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	environment := strings.ToLower(strings.TrimSpace(os.Getenv("KEEL_ENV")))
	if environment == "" {
		environment = "development"
	}
	if environment != "development" {
		return errors.New("the standalone Global Anchor service is currently development-only; production requires a KMS/HSM signer, independent backup/restore controls, operational monitoring and an external security review")
	}
	if !postgresDriverLinked() {
		return errors.New("PostgreSQL driver is not linked; rebuild with -tags postgres")
	}
	addr := strings.TrimSpace(os.Getenv("KEEL_ANCHOR_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	if !isLoopbackListenAddress(addr) && os.Getenv("KEEL_ANCHOR_DEV_ALLOW_REMOTE") != "1" {
		return fmt.Errorf("refusing non-loopback anchor listen address %q; set KEEL_ANCHOR_DEV_ALLOW_REMOTE=1 only for an isolated test network", addr)
	}

	databaseURL := strings.TrimSpace(os.Getenv("KEEL_ANCHOR_DATABASE_URL"))
	if databaseURL == "" {
		return errors.New("KEEL_ANCHOR_DATABASE_URL is required and must point to a dedicated anchor database, separate from the Witness and primary KEEL databases")
	}
	dsn, err := database.ValidatePostgresURL(databaseURL, environment)
	if err != nil {
		return fmt.Errorf("validate global anchor PostgreSQL URL: %w", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open global anchor PostgreSQL connection pool")
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("close anchor database: %v", err)
		}
	}()
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(3)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	pingCtx, cancelPing := context.WithTimeout(context.Background(), databaseTimeout)
	if err := db.PingContext(pingCtx); err != nil {
		cancelPing()
		return errors.New("global anchor PostgreSQL is unavailable; check the dedicated database and TLS settings")
	}
	cancelPing()
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancelStartup()
	if err := treeanchor.VerifySQLStoreSchema(startupCtx, db); err != nil {
		return fmt.Errorf("global anchor schema is not installed or verified; run keel-anchor-migrate with the schema-owner role first: %w", err)
	}
	if err := treeanchor.VerifySQLStoreRuntimeRole(startupCtx, db); err != nil {
		return err
	}

	logID := strings.TrimSpace(os.Getenv("KEEL_ANCHOR_LOG_ID"))
	witnessKeyID := strings.TrimSpace(os.Getenv("KEEL_ANCHOR_WITNESS_KEY_ID"))
	witnessPublicKey, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(os.Getenv("KEEL_ANCHOR_WITNESS_PUBLIC_KEY")))
	if err != nil || len(witnessPublicKey) != ed25519.PublicKeySize {
		return errors.New("KEEL_ANCHOR_WITNESS_PUBLIC_KEY must be a base64url-encoded 32-byte Ed25519 public key")
	}
	witnessPublic := ed25519.PublicKey(witnessPublicKey)
	if witnessKeyID != recoverywitness.DeriveWitnessKeyID(witnessPublic) {
		return errors.New("KEEL_ANCHOR_WITNESS_KEY_ID does not match the configured Witness public key")
	}
	anchorSigner, err := loadDevelopmentSigner(os.Getenv("KEEL_ANCHOR_SIGNING_KEY_FILE"))
	if err != nil {
		return fmt.Errorf("load development anchor signing key: %w", err)
	}
	store, err := treeanchor.NewSQLStore(db)
	if err != nil {
		return err
	}
	runtimeLock, err := store.AcquireRuntimeLock(startupCtx)
	if err != nil {
		return fmt.Errorf("acquire Global Anchor singleton lock: %w", err)
	}
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
		defer cancel()
		if err := runtimeLock.Release(releaseCtx); err != nil {
			log.Printf("release Global Anchor singleton lock: %v", err)
		}
	}()
	bindingAnchorPublic := anchorSigner.Public().(ed25519.PublicKey)
	bindingAnchorID := recoverywitness.DeriveTransparencyAnchorKeyID(bindingAnchorPublic)
	binding := treeanchor.Binding{LogID: logID, WitnessKeyID: witnessKeyID, WitnessPublicKey: witnessPublic,
		AnchorKeyID: bindingAnchorID, AnchorPublicKey: bindingAnchorPublic}
	service, err := treeanchor.NewService(startupCtx, treeanchor.Config{
		LogID: logID, WitnessPublicKey: witnessPublic, AnchorSigner: anchorSigner,
	}, store)
	if err != nil {
		return fmt.Errorf("initialize Global Anchor service: %w", err)
	}
	if err := store.VerifyHistory(startupCtx, binding); err != nil {
		return fmt.Errorf("verify immutable Global Anchor history: %w", err)
	}
	if err := service.Ready(startupCtx); err != nil {
		return fmt.Errorf("Global Anchor service readiness check: %w", err)
	}

	allowedFingerprints := splitNonEmpty(os.Getenv("KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256"))
	handler, err := treeanchor.NewHTTPHandler(service, allowedFingerprints)
	if err != nil {
		return fmt.Errorf("configure mTLS client authorization: %w", err)
	}
	tlsConfig, err := loadServerTLSConfig(os.Getenv("KEEL_ANCHOR_TLS_CERT_FILE"), os.Getenv("KEEL_ANCHOR_TLS_KEY_FILE"), os.Getenv("KEEL_ANCHOR_CLIENT_CA_FILE"))
	if err != nil {
		return fmt.Errorf("configure Global Anchor TLS: %w", err)
	}
	server := &http.Server{
		Addr: addr, Handler: handler, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen for Global Anchor requests: %w", err)
	}
	tlsListener := tls.NewListener(listener, tlsConfig)
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(tlsListener) }()
	lockErrors := make(chan error, 1)
	stopMonitor := make(chan struct{})
	defer close(stopMonitor)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				checkCtx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
				err := runtimeLock.Check(checkCtx)
				cancel()
				if err != nil {
					select {
					case lockErrors <- err:
					default:
					}
					return
				}
			case <-stopMonitor:
				return
			}
		}
	}()
	log.Printf("Global Anchor development service listening on %s with mandatory mTLS; not production-ready", addr)

	stopContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-lockErrors:
		return fmt.Errorf("Global Anchor lost its database singleton lock and must stop: %w", err)
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Global Anchor HTTP server stopped: %w", err)
		}
		return nil
	case <-stopContext.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			_ = server.Close()
			return fmt.Errorf("Global Anchor shutdown: %w", err)
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Global Anchor HTTP server stopped during shutdown: %w", err)
		}
		return nil
	}
}

func loadDevelopmentSigner(path string) (ed25519.PrivateKey, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("KEEL_ANCHOR_SIGNING_KEY_FILE is required")
	}
	if err := requirePrivateRegularFile(path); err != nil {
		return nil, fmt.Errorf("anchor signing key: %w", err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read anchor signing key file")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != "PRIVATE KEY" {
		return nil, errors.New("anchor key must be one PKCS#8 PEM PRIVATE KEY block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("anchor PKCS#8 private key is invalid")
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("anchor private key must be Ed25519")
	}
	return append(ed25519.PrivateKey(nil), privateKey...), nil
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

func loadServerTLSConfig(certPath, keyPath, clientCAPath string) (*tls.Config, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	clientCAPath = strings.TrimSpace(clientCAPath)
	if certPath == "" || keyPath == "" || clientCAPath == "" {
		return nil, errors.New("KEEL_ANCHOR_TLS_CERT_FILE, KEEL_ANCHOR_TLS_KEY_FILE and KEEL_ANCHOR_CLIENT_CA_FILE are required")
	}
	if err := requirePrivateRegularFile(keyPath); err != nil {
		return nil, fmt.Errorf("anchor TLS private key: %w", err)
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, errors.New("anchor server TLS certificate or key is invalid")
	}
	caPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return nil, errors.New("cannot read mTLS client CA bundle")
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("mTLS client CA bundle contains no valid certificates")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}, nil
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
