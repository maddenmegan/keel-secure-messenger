package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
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
	"example.org/keel/backend/internal/enrollmentauthority"
	"example.org/keel/backend/internal/httpapi"
	"example.org/keel/backend/internal/store"
	"example.org/keel/backend/internal/witnesshttp"
	"example.org/keel/backend/migrations"
)

const (
	databasePingTimeout = 10 * time.Second
	migrationTimeout    = 60 * time.Second
	shutdownTimeout     = 10 * time.Second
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
	if environment != "development" && environment != "production" {
		return errors.New("KEEL_ENV must be either development or production")
	}
	if environment == "production" {
		return errors.New("KEEL production mode is not enabled yet: public TLS termination, distributed abuse controls, full client E2EE, audited recovery and production operations are still incomplete")
	}

	addr := "127.0.0.1:8080"
	if value := os.Getenv("KEEL_HTTP_ADDR"); value != "" {
		addr = value
	}
	if !isLoopbackListenAddress(addr) && os.Getenv("KEEL_DEV_ALLOW_REMOTE") != "1" {
		return fmt.Errorf("refusing non-loopback listen address %q: the API has no built-in TLS termination or distributed abuse controls; expose it only behind a reviewed TLS reverse proxy", addr)
	}

	registrationToken := os.Getenv("KEEL_REGISTRATION_TOKEN")
	if registrationToken == "" {
		log.Print("warning: account bootstrap is disabled until KEEL_REGISTRATION_TOKEN is configured")
	} else if len([]byte(registrationToken)) < 32 {
		return errors.New("KEEL_REGISTRATION_TOKEN must contain at least 32 bytes")
	}

	databaseURL := strings.TrimSpace(os.Getenv("KEEL_DATABASE_URL"))
	dataDir := strings.TrimSpace(os.Getenv("KEEL_DATA_DIR"))

	var data store.Store
	var closeStore func() error
	storageMode := "ephemeral-memory"

	switch {
	case databaseURL != "":
		if dataDir != "" {
			return errors.New("KEEL_DATABASE_URL and KEEL_DATA_DIR cannot be configured together")
		}
		db, sqlStore, err := openPostgresStore(databaseURL, environment)
		if err != nil {
			return fmt.Errorf("initialize PostgreSQL storage: %w", err)
		}
		data = sqlStore
		closeStore = db.Close
		storageMode = "postgresql"
		log.Print("PostgreSQL storage initialized; schema migrations verified")
	case environment == "production":
		return errors.New("KEEL_ENV=production requires KEEL_DATABASE_URL; memory and development file stores are forbidden")
	case dataDir != "":
		persistent, err := store.OpenFile(dataDir)
		if err != nil {
			return fmt.Errorf("open development file store: %w", err)
		}
		data = persistent
		closeStore = persistent.Close
		storageMode = "development-file-snapshot"
		log.Printf("using single-instance development file store at %s (not for production)", dataDir)
	default:
		data = store.NewMemory()
		log.Print("warning: using ephemeral in-memory storage; set KEEL_DATA_DIR for local development persistence or KEEL_DATABASE_URL for PostgreSQL")
	}
	if closeStore != nil {
		defer func() {
			if err := closeStore(); err != nil {
				log.Printf("close storage: %v", err)
			}
		}()
	}

	bootstrapAuthority, bootstrapWitness, closeBootstrapClients, err := loadBootstrapServicesFromEnvironment()
	if err != nil {
		return fmt.Errorf("configure account bootstrap trust services: %w", err)
	}
	if closeBootstrapClients != nil {
		defer closeBootstrapClients()
	}

	server := &http.Server{
		Addr: addr,
		Handler: httpapi.NewRouter(data, httpapi.Config{
			RegistrationToken: registrationToken, StorageMode: storageMode,
			BootstrapAuthority: bootstrapAuthority, BootstrapWitness: bootstrapWitness,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.ListenAndServe() }()
	log.Printf("Keel API development service listening on %s (not production-ready)", addr)

	stopContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP server stopped: %w", err)
		}
		return nil
	case <-stopContext.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			_ = server.Close()
			return fmt.Errorf("graceful HTTP shutdown: %w", err)
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP server stopped during shutdown: %w", err)
		}
		return nil
	}
}

func openPostgresStore(rawURL, environment string) (*sql.DB, *store.SQL, error) {
	if !postgresDriverLinked() {
		return nil, nil, errors.New("PostgreSQL driver is not linked into this binary; build with -tags postgres")
	}
	dsn, err := database.ValidatePostgresURL(rawURL, environment)
	if err != nil {
		return nil, nil, err
	}
	pool, err := database.ParsePoolSettings(os.Getenv("KEEL_DB_MAX_OPEN_CONNS"), os.Getenv("KEEL_DB_MAX_IDLE_CONNS"))
	if err != nil {
		return nil, nil, err
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, nil, errors.New("open PostgreSQL connection pool")
	}
	db.SetMaxOpenConns(pool.MaxOpen)
	db.SetMaxIdleConns(pool.MaxIdle)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	fail := func(cause error) (*sql.DB, *store.SQL, error) {
		_ = db.Close()
		return nil, nil, cause
	}
	pingContext, pingCancel := context.WithTimeout(context.Background(), databasePingTimeout)
	defer pingCancel()
	if err := db.PingContext(pingContext); err != nil {
		return fail(errors.New("PostgreSQL connection check failed; verify host, credentials, network and TLS settings"))
	}
	migrationContext, cancel := context.WithTimeout(context.Background(), migrationTimeout)
	defer cancel()
	if err := migrations.Apply(migrationContext, db); err != nil {
		return fail(fmt.Errorf("apply or verify PostgreSQL schema migrations: %w", err))
	}
	repository, err := store.NewSQL(db)
	if err != nil {
		return fail(fmt.Errorf("initialize PostgreSQL repository: %w", err))
	}
	return db, repository, nil
}

// isLoopbackListenAddress accepts only numeric loopback IPs. Hostnames are
// rejected to avoid relying on mutable DNS when deciding whether to expose the
// development-only service beyond the local machine.
func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// loadBootstrapServicesFromEnvironment enables the v2 account-bootstrap route
// only when both independently operated trust services are configured. Each
// outbound connection has its own CA bundle and mTLS client identity.
func loadBootstrapServicesFromEnvironment() (httpapi.EnrollmentBootstrapper, httpapi.BootstrapWitnessRegistrar, func(), error) {
	authorityURL := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_URL"))
	witnessURL := strings.TrimSpace(os.Getenv("KEEL_WITNESS_URL"))
	if authorityURL == "" && witnessURL == "" {
		return nil, nil, nil, nil
	}
	if authorityURL == "" || witnessURL == "" {
		return nil, nil, nil, errors.New("KEEL_ENROLLMENT_AUTHORITY_URL and KEEL_WITNESS_URL must be configured together")
	}

	authorityHTTP, err := loadInternalServiceHTTPClient("KEEL_ENROLLMENT_AUTHORITY")
	if err != nil {
		return nil, nil, nil, err
	}
	witnessHTTP, err := loadInternalServiceHTTPClient("KEEL_WITNESS")
	if err != nil {
		if transport, ok := authorityHTTP.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
		return nil, nil, nil, err
	}
	authorityClient, err := enrollmentauthority.NewHTTPClient(authorityURL, authorityHTTP)
	if err != nil {
		closeHTTPClient(authorityHTTP)
		closeHTTPClient(witnessHTTP)
		return nil, nil, nil, err
	}
	witnessClient, err := witnesshttp.NewRegistrationClient(witnessURL, witnessHTTP)
	if err != nil {
		closeHTTPClient(authorityHTTP)
		closeHTTPClient(witnessHTTP)
		return nil, nil, nil, err
	}
	closeClients := func() {
		closeHTTPClient(authorityHTTP)
		closeHTTPClient(witnessHTTP)
	}
	return authorityClient, witnessClient, closeClients, nil
}

func loadInternalServiceHTTPClient(prefix string) (*http.Client, error) {
	caPath := strings.TrimSpace(os.Getenv(prefix + "_TLS_CA_FILE"))
	certPath := strings.TrimSpace(os.Getenv(prefix + "_MTLS_CERT_FILE"))
	keyPath := strings.TrimSpace(os.Getenv(prefix + "_MTLS_KEY_FILE"))
	if caPath == "" || certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("%s_TLS_CA_FILE, %s_MTLS_CERT_FILE and %s_MTLS_KEY_FILE are all required", prefix, prefix, prefix)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read %s CA bundle", prefix)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%s CA bundle contains no valid certificates", prefix)
	}
	if err := requirePrivateServiceKeyFile(keyPath); err != nil {
		return nil, fmt.Errorf("%s mTLS private key: %w", prefix, err)
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load %s mTLS client certificate", prefix)
	}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{certificate},
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       8,
	}
	return &http.Client{Transport: transport, Timeout: 8 * time.Second}, nil
}

func requirePrivateServiceKeyFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("private key file is unavailable")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("private key must be a regular non-symlink file with no group/other permissions (0600 recommended)")
	}
	return nil
}

func closeHTTPClient(client *http.Client) {
	if client == nil {
		return
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}
