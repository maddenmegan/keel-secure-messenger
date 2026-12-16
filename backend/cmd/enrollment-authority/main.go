package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"example.org/keel/backend/internal/database"
	"example.org/keel/backend/internal/enrollmentauthority"
	"example.org/keel/backend/internal/recoverywitness"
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
	// The current file-backed signer is explicitly a development adapter. A
	// production service must supply a KMS/HSM-backed Signer implementation
	// and an independently operated infrastructure boundary.
	if environment != "development" {
		return errors.New("Enrollment Authority server is development-only; production requires a KMS/HSM-backed signer, offline root-key custody, independent database/backup domains, a distributed rate limiter and operational security controls")
	}
	if !postgresDriverLinked() {
		return errors.New("PostgreSQL driver is not linked; rebuild with -tags postgres")
	}

	addr := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8446"
	}
	if !isLoopbackListenAddress(addr) && os.Getenv("KEEL_ENROLLMENT_AUTHORITY_DEV_ALLOW_REMOTE") != "1" {
		return fmt.Errorf("refusing non-loopback Enrollment Authority listen address %q; remote development binding requires KEEL_ENROLLMENT_AUTHORITY_DEV_ALLOW_REMOTE=1 and a controlled test network", addr)
	}

	rawURL := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL"))
	if rawURL == "" {
		return errors.New("KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL is required and must point to a dedicated Enrollment Authority database")
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("Enrollment Authority database URL is invalid")
	}
	query := parsedURL.Query()
	query.Set("application_name", "keel-enrollment-authority")
	parsedURL.RawQuery = query.Encode()
	dsn, err := database.ValidatePostgresURL(parsedURL.String(), environment)
	if err != nil {
		return fmt.Errorf("validate Enrollment Authority PostgreSQL URL: %w", err)
	}
	pool, err := database.ParsePoolSettings(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_DB_MAX_OPEN_CONNS"), os.Getenv("KEEL_ENROLLMENT_AUTHORITY_DB_MAX_IDLE_CONNS"))
	if err != nil {
		return err
	}
	if pool.MaxOpen < 2 {
		return errors.New("KEEL_ENROLLMENT_AUTHORITY_DB_MAX_OPEN_CONNS must be at least 2 because the service pins one connection for its singleton lock")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open Enrollment Authority PostgreSQL connection pool")
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("close Enrollment Authority database: %v", err)
		}
	}()
	db.SetMaxOpenConns(pool.MaxOpen)
	db.SetMaxIdleConns(pool.MaxIdle)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	pingCtx, cancelPing := context.WithTimeout(context.Background(), databaseTimeout)
	if err := db.PingContext(pingCtx); err != nil {
		cancelPing()
		return errors.New("Enrollment Authority PostgreSQL is unavailable; verify database, network and TLS configuration")
	}
	cancelPing()
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStartup()
	if err := enrollmentauthority.VerifySQLStoreSchema(startupCtx, db); err != nil {
		return fmt.Errorf("Enrollment Authority schema is not installed or verified; run keel-enrollment-authority-migrate with the schema-owner role first: %w", err)
	}
	if err := enrollmentauthority.VerifySQLStoreRuntimeRole(startupCtx, db); err != nil {
		return err
	}
	store, err := enrollmentauthority.NewSQLStore(db)
	if err != nil {
		return err
	}
	runtimeLock, err := store.AcquireRuntimeLock(startupCtx)
	if err != nil {
		return fmt.Errorf("acquire Enrollment Authority singleton database lock: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
		defer cancel()
		if err := runtimeLock.Release(ctx); err != nil {
			log.Printf("release Enrollment Authority singleton lock: %v", err)
		}
	}()

	issuerID := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_ISSUER_ID"))
	issuerKeyID := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_ISSUER_KEY_ID"))
	witnessID := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_WITNESS_ID"))
	privateKey, err := loadDevelopmentSigner(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE"))
	if err != nil {
		return fmt.Errorf("load development Enrollment Authority signer: %w", err)
	}
	signer, err := enrollmentauthority.NewEd25519Signer(privateKey)
	if err != nil {
		return err
	}
	if recoverywitness.DeriveEnrollmentIssuerKeyID(signer.PublicKey()) != issuerKeyID {
		return errors.New("KEEL_ENROLLMENT_AUTHORITY_ISSUER_KEY_ID does not match the configured Ed25519 signing key")
	}
	service, err := enrollmentauthority.NewService(enrollmentauthority.Config{
		IssuerID: issuerID, IssuerKeyID: issuerKeyID, WitnessID: witnessID, Signer: signer,
	}, store)
	if err != nil {
		return fmt.Errorf("initialize Enrollment Authority: %w", err)
	}
	if err := service.Ready(startupCtx); err != nil {
		return fmt.Errorf("Enrollment Authority readiness check failed: %w", err)
	}
	handler, err := enrollmentauthority.NewHTTPHandlerWithGate(service, runtimeLock.Check)
	if err != nil {
		return err
	}
	tlsConfig, err := loadServerTLSConfig(
		os.Getenv("KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE"),
		os.Getenv("KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE"),
		os.Getenv("KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE"),
		os.Getenv("KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256"),
	)
	if err != nil {
		return fmt.Errorf("configure Enrollment Authority HTTPS: %w", err)
	}
	server := &http.Server{
		Addr: addr, Handler: handler, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen for Enrollment Authority HTTPS requests: %w", err)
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
				ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
				err := runtimeLock.Check(ctx)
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
	log.Printf("Enrollment Authority development HTTPS service listening on %s; per-IP rate limits are process-local; NOT production-ready", addr)

	stopContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-lockErrors:
		return fmt.Errorf("Enrollment Authority lost its singleton database lock and must stop: %w", err)
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Enrollment Authority HTTPS server stopped: %w", err)
		}
		return nil
	case <-stopContext.Done():
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			return fmt.Errorf("Enrollment Authority shutdown: %w", err)
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Enrollment Authority stopped during shutdown: %w", err)
		}
		return nil
	}
}

func loadDevelopmentSigner(path string) (ed25519.PrivateKey, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE is required")
	}
	if err := requirePrivateRegularFile(path); err != nil {
		return nil, fmt.Errorf("signing key file: %w", err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read Enrollment Authority signing key file")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != "PRIVATE KEY" {
		return nil, errors.New("Enrollment Authority key must be one PKCS#8 PEM PRIVATE KEY block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("Enrollment Authority PKCS#8 private key is invalid")
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("Enrollment Authority private key must be Ed25519")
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

func loadServerTLSConfig(certPath, keyPath, clientCAPath, allowedFingerprints string) (*tls.Config, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	clientCAPath = strings.TrimSpace(clientCAPath)
	if certPath == "" || keyPath == "" || clientCAPath == "" {
		return nil, errors.New("Enrollment Authority server TLS certificate/key and KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE are required")
	}
	if err := requirePrivateRegularFile(keyPath); err != nil {
		return nil, fmt.Errorf("TLS private key: %w", err)
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, errors.New("Enrollment Authority TLS certificate or private key is invalid")
	}
	clientCAPEM, err := os.ReadFile(clientCAPath)
	if err != nil {
		return nil, errors.New("Enrollment Authority client CA bundle is unavailable")
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(clientCAPEM) {
		return nil, errors.New("Enrollment Authority client CA bundle contains no valid certificates")
	}
	fingerprints, err := parseAllowedClientFingerprints(allowedFingerprints)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("client certificate is required")
			}
			digest := sha256.Sum256(rawCerts[0])
			for _, allowed := range fingerprints {
				if subtle.ConstantTimeCompare(digest[:], allowed) == 1 {
					return nil
				}
			}
			return errors.New("client certificate fingerprint is not allowlisted")
		},
	}, nil
}

func parseAllowedClientFingerprints(value string) ([][]byte, error) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) == 0 || (len(parts) == 1 && strings.TrimSpace(parts[0]) == "") {
		return nil, errors.New("KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256 must contain at least one SHA-256 certificate fingerprint")
	}
	seen := make(map[string]struct{}, len(parts))
	fingerprints := make([][]byte, 0, len(parts))
	for _, part := range parts {
		canonical := strings.ToLower(strings.TrimSpace(part))
		if len(canonical) != sha256.Size*2 {
			return nil, errors.New("allowed client certificate fingerprints must be 64 hexadecimal characters")
		}
		decoded, err := hex.DecodeString(canonical)
		if err != nil {
			return nil, errors.New("allowed client certificate fingerprints must be hexadecimal")
		}
		if _, duplicate := seen[canonical]; duplicate {
			return nil, errors.New("duplicate allowed client certificate fingerprint")
		}
		seen[canonical] = struct{}{}
		fingerprints = append(fingerprints, decoded)
	}
	return fingerprints, nil
}

func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
