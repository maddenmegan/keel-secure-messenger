package main

import (
	"context"
	"crypto/tls"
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

	"example.org/keel/backend/internal/accountanchor"
	"example.org/keel/backend/internal/database"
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
		return errors.New("the independent Account Anchor service is development-only; production requires a KMS/HSM and independently operated database, backup, monitoring and security controls")
	}
	if !postgresDriverLinked() {
		return errors.New("PostgreSQL driver is not linked; rebuild with -tags postgres")
	}
	addr := strings.TrimSpace(os.Getenv("KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8444"
	}
	if !isLoopbackListenAddress(addr) && os.Getenv("KEEL_ACCOUNT_ANCHOR_DEV_ALLOW_REMOTE") != "1" {
		return fmt.Errorf("refusing non-loopback account anchor listen address %q; use only on an isolated test network", addr)
	}
	rawURL := strings.TrimSpace(os.Getenv("KEEL_ACCOUNT_ANCHOR_DATABASE_URL"))
	if rawURL == "" {
		return errors.New("KEEL_ACCOUNT_ANCHOR_DATABASE_URL is required and must point to an account-anchor-only database, separate from the API, Witness and Global Anchor databases")
	}
	dsn, err := database.ValidatePostgresURL(rawURL, environment)
	if err != nil {
		return fmt.Errorf("validate account anchor PostgreSQL URL: %w", err)
	}
	pool, err := database.ParsePoolSettings(os.Getenv("KEEL_ACCOUNT_ANCHOR_DB_MAX_OPEN_CONNS"), os.Getenv("KEEL_ACCOUNT_ANCHOR_DB_MAX_IDLE_CONNS"))
	if err != nil {
		return err
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open account anchor PostgreSQL connection pool")
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("close account anchor database: %v", err)
		}
	}()
	db.SetMaxOpenConns(pool.MaxOpen)
	db.SetMaxIdleConns(pool.MaxIdle)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	pingCtx, cancelPing := context.WithTimeout(context.Background(), databaseTimeout)
	if err := db.PingContext(pingCtx); err != nil {
		cancelPing()
		return errors.New("account anchor PostgreSQL is unavailable; verify dedicated DB and TLS configuration")
	}
	cancelPing()
	startupCtx, cancelStartup := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancelStartup()
	if err := accountanchor.VerifySQLStoreSchema(startupCtx, db); err != nil {
		return fmt.Errorf("account anchor schema is not installed or verified; run keel-account-anchor-migrate with schema-owner role first: %w", err)
	}
	if err := accountanchor.VerifySQLStoreRuntimeRole(startupCtx, db); err != nil {
		return err
	}
	store, err := accountanchor.NewSQLStore(db)
	if err != nil {
		return err
	}
	runtimeLock, err := store.AcquireRuntimeLock(startupCtx)
	if err != nil {
		return fmt.Errorf("acquire account anchor singleton lock: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
		defer cancel()
		if err := runtimeLock.Release(ctx); err != nil {
			log.Printf("release account anchor lock: %v", err)
		}
	}()
	if err := store.VerifyHistory(startupCtx); err != nil {
		return fmt.Errorf("verify immutable account anchor history: %w", err)
	}
	service, err := accountanchor.NewService(startupCtx, store)
	if err != nil {
		return fmt.Errorf("initialize account anchor service: %w", err)
	}
	fingerprints := splitNonEmpty(os.Getenv("KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256"))
	handler, err := accountanchor.NewHTTPHandler(service, fingerprints)
	if err != nil {
		return fmt.Errorf("configure account anchor mTLS allowlist: %w", err)
	}
	tlsConfig, err := loadServerTLSConfig(os.Getenv("KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE"), os.Getenv("KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE"), os.Getenv("KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE"))
	if err != nil {
		return fmt.Errorf("configure account anchor TLS: %w", err)
	}
	server := &http.Server{Addr: addr, Handler: handler, TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16 << 10}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen account anchor: %w", err)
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
	log.Printf("Account Anchor development service listening on %s with mandatory mTLS; not production-ready", addr)
	stopContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-lockErrors:
		return fmt.Errorf("Account Anchor lost its singleton database lock and must stop: %w", err)
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Account Anchor HTTP server stopped: %w", err)
		}
		return nil
	case <-stopContext.Done():
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			return fmt.Errorf("Account Anchor shutdown: %w", err)
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Account Anchor stopped during shutdown: %w", err)
		}
		return nil
	}
}
