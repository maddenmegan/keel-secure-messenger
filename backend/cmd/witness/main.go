package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"example.org/keel/backend/internal/accountanchor"
	"example.org/keel/backend/internal/database"
	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/treeanchor"
	"example.org/keel/backend/internal/witnesshttp"
)

const (
	databaseTimeout     = 10 * time.Second
	startupTimeout      = 2 * time.Minute
	shutdownTimeout     = 10 * time.Second
	maxTrustBundleBytes = 1 << 20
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
		return errors.New("the standalone Witness service is development-only; production requires KMS/HSM signing, external anti-rollback protection for trust state, independent infrastructure and backup domains, monitoring, distributed abuse controls, and a reviewed security deployment")
	}
	if !postgresDriverLinked() {
		return errors.New("PostgreSQL driver is not linked; rebuild with -tags postgres")
	}

	addr := strings.TrimSpace(os.Getenv("KEEL_WITNESS_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8445"
	}
	if !isLoopbackListenAddress(addr) && os.Getenv("KEEL_WITNESS_DEV_ALLOW_REMOTE") != "1" {
		return fmt.Errorf("refusing non-loopback Witness listen address %q; remote development binding requires KEEL_WITNESS_DEV_ALLOW_REMOTE=1 and a controlled test network", addr)
	}

	rawDatabaseURL := strings.TrimSpace(os.Getenv("KEEL_WITNESS_DATABASE_URL"))
	if rawDatabaseURL == "" {
		return errors.New("KEEL_WITNESS_DATABASE_URL is required and must point to a dedicated Witness database, separate from the primary API and both Anchor databases")
	}
	dsn, poolSettings, err := witnessDatabaseConfig(rawDatabaseURL, environment)
	if err != nil {
		return fmt.Errorf("configure Witness PostgreSQL: %w", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open Witness PostgreSQL connection pool")
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("close Witness database: %v", err)
		}
	}()
	db.SetMaxOpenConns(poolSettings.MaxOpen)
	db.SetMaxIdleConns(poolSettings.MaxIdle)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	pingCtx, cancelPing := context.WithTimeout(context.Background(), databaseTimeout)
	if err := db.PingContext(pingCtx); err != nil {
		cancelPing()
		return errors.New("Witness PostgreSQL is unavailable; verify dedicated database, credentials, network and TLS settings")
	}
	cancelPing()

	startupCtx, cancelStartup := context.WithTimeout(context.Background(), startupTimeout)
	defer cancelStartup()
	if err := recoverywitness.VerifySQLWitnessSchema(startupCtx, db); err != nil {
		return fmt.Errorf("Witness schema is not installed or verified; run keel-witness-migrate with the schema-owner role first: %w", err)
	}
	if err := recoverywitness.VerifySQLWitnessRuntimeRole(startupCtx, db); err != nil {
		return err
	}

	runtimeLock, err := recoverywitness.AcquireSQLWitnessRuntimeLock(startupCtx, db)
	if err != nil {
		return fmt.Errorf("acquire Witness singleton database lock: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
		defer cancel()
		if err := runtimeLock.Release(ctx); err != nil {
			log.Printf("release Witness singleton lock: %v", err)
		}
	}()

	logID := strings.TrimSpace(os.Getenv("KEEL_WITNESS_LOG_ID"))
	if !validOpaqueID(logID) {
		return errors.New("KEEL_WITNESS_LOG_ID must be 8-80 characters using letters, digits, underscore or hyphen")
	}
	signer, err := loadDevelopmentSigner(os.Getenv("KEEL_WITNESS_SIGNING_KEY_FILE"))
	if err != nil {
		return fmt.Errorf("load development Witness signer: %w", err)
	}

	issuerID := strings.TrimSpace(os.Getenv("KEEL_WITNESS_ISSUER_ID"))
	witnessID := strings.TrimSpace(os.Getenv("KEEL_WITNESS_ID"))
	rootPublicKey, err := decodeEd25519PublicKey(os.Getenv("KEEL_WITNESS_ISSUER_TRUST_ROOT_PUBLIC_KEY"))
	if err != nil {
		return fmt.Errorf("load offline Enrollment Authority trust root: %w", err)
	}
	trustBundle, err := loadIssuerTrustBundle(os.Getenv("KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE"))
	if err != nil {
		return fmt.Errorf("load Enrollment Authority trust bundle: %w", err)
	}
	if trustBundle.IssuerID != issuerID || trustBundle.WitnessID != witnessID {
		return errors.New("configured Enrollment Authority trust bundle issuer_id/witness_id does not match Witness environment")
	}
	trustStore, err := recoverywitness.NewSQLIssuerTrustStateStore(db)
	if err != nil {
		return fmt.Errorf("initialize durable issuer trust-state store: %w", err)
	}
	verifier, err := recoverywitness.NewRotatingAttestationVerifier(startupCtx, recoverywitness.IssuerTrustBundlePolicy{
		IssuerID: issuerID, WitnessID: witnessID, RootPublicKey: rootPublicKey,
	}, trustBundle, trustStore)
	if err != nil {
		return fmt.Errorf("initialize root-authenticated rotating issuer verifier: %w", err)
	}

	accountAnchorURL := strings.TrimSpace(os.Getenv("KEEL_WITNESS_ACCOUNT_ANCHOR_URL"))
	treeAnchorURL := strings.TrimSpace(os.Getenv("KEEL_WITNESS_TREE_ANCHOR_URL"))
	if accountAnchorURL == "" || treeAnchorURL == "" {
		return errors.New("KEEL_WITNESS_ACCOUNT_ANCHOR_URL and KEEL_WITNESS_TREE_ANCHOR_URL are required; Witness does not have local or in-memory Anchor fallbacks")
	}
	accountAnchorHTTP, err := loadServiceHTTPClient("KEEL_WITNESS_ACCOUNT_ANCHOR")
	if err != nil {
		return fmt.Errorf("configure independent account Anchor mTLS client: %w", err)
	}
	defer closeHTTPClient(accountAnchorHTTP)
	treeAnchorHTTP, err := loadServiceHTTPClient("KEEL_WITNESS_TREE_ANCHOR")
	if err != nil {
		return fmt.Errorf("configure independent global tree Anchor mTLS client: %w", err)
	}
	defer closeHTTPClient(treeAnchorHTTP)
	accountAnchorClient, err := accountanchor.NewHTTPClient(accountAnchorURL, accountAnchorHTTP)
	if err != nil {
		return fmt.Errorf("initialize independent account Anchor client: %w", err)
	}
	treeAnchorClient, err := treeanchor.NewHTTPClient(treeAnchorURL, treeAnchorHTTP)
	if err != nil {
		return fmt.Errorf("initialize independent global tree Anchor client: %w", err)
	}
	treeAnchorPublicKey, err := decodeEd25519PublicKey(os.Getenv("KEEL_WITNESS_TREE_ANCHOR_PUBLIC_KEY"))
	if err != nil {
		return fmt.Errorf("load pinned global tree Anchor public key: %w", err)
	}
	treeAnchorKeyID := recoverywitness.DeriveTransparencyAnchorKeyID(treeAnchorPublicKey)

	witness, err := recoverywitness.NewSQLWitness(db, logID, signer, accountAnchorClient, treeAnchorClient,
		treeAnchorPublicKey, treeAnchorKeyID, time.Now)
	if err != nil {
		return fmt.Errorf("initialize SQL Witness: %w", err)
	}
	if err := verifier.Ready(startupCtx); err != nil {
		return fmt.Errorf("Enrollment Authority issuer trust is not ready: %w", err)
	}
	if err := witness.Ready(startupCtx); err != nil {
		return fmt.Errorf("Witness storage/Anchor readiness check failed: %w", err)
	}

	coreHandler := witnesshttp.NewHandler(witnesshttp.Config{
		State: witness, Verifier: verifier, RequestsPerMinute: 120,
		ReadyCheck: func(ctx context.Context) error {
			if err := db.PingContext(ctx); err != nil {
				return err
			}
			if err := verifier.Ready(ctx); err != nil {
				return err
			}
			if err := accountAnchorClient.Ready(ctx); err != nil {
				return err
			}
			if err := treeAnchorClient.Ready(ctx); err != nil {
				return err
			}
			return runtimeLock.Check(ctx)
		},
	})
	allowedClients, err := parseAllowedClientFingerprints(os.Getenv("KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256"))
	if err != nil {
		return fmt.Errorf("configure API mTLS allowlist: %w", err)
	}
	handler, err := witnesshttp.NewClientCertificateGate(coreHandler, allowedClients)
	if err != nil {
		return fmt.Errorf("configure mandatory Witness client certificate gate: %w", err)
	}
	tlsConfig, err := loadServerTLSConfig(os.Getenv("KEEL_WITNESS_TLS_CERT_FILE"), os.Getenv("KEEL_WITNESS_TLS_KEY_FILE"), os.Getenv("KEEL_WITNESS_CLIENT_CA_FILE"))
	if err != nil {
		return fmt.Errorf("configure Witness server mTLS: %w", err)
	}
	server := &http.Server{
		Addr: addr, Handler: handler, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen for Witness HTTPS requests: %w", err)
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
	log.Printf("Witness development HTTPS service listening on %s with mandatory mTLS; SQL state, rotating issuer trust and both independent Anchors configured; not production-ready", addr)

	stopContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-lockErrors:
		return fmt.Errorf("Witness lost its singleton database lock and must stop: %w", err)
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Witness HTTP server stopped: %w", err)
		}
		return nil
	case <-stopContext.Done():
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			return fmt.Errorf("Witness graceful shutdown: %w", err)
		}
		if err := <-serveErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("Witness server stopped during shutdown: %w", err)
		}
		return nil
	}
}

func witnessDatabaseConfig(rawURL, environment string) (string, database.PoolSettings, error) {
	dsn, err := database.ValidatePostgresURL(rawURL, environment)
	if err != nil {
		return "", database.PoolSettings{}, err
	}
	parsed, err := databaseURLWithApplicationName(dsn, "keel-witness")
	if err != nil {
		return "", database.PoolSettings{}, err
	}
	pool, err := database.ParsePoolSettings(os.Getenv("KEEL_WITNESS_DB_MAX_OPEN_CONNS"), os.Getenv("KEEL_WITNESS_DB_MAX_IDLE_CONNS"))
	if err != nil {
		return "", database.PoolSettings{}, err
	}
	if pool.MaxOpen < 2 {
		return "", database.PoolSettings{}, errors.New("KEEL_WITNESS_DB_MAX_OPEN_CONNS must be at least 2 because one connection is pinned for the runtime singleton lock")
	}
	return parsed, pool, nil
}

func databaseURLWithApplicationName(dsn, applicationName string) (string, error) {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "", errors.New("Witness database URL is invalid")
	}
	query := parsed.Query()
	query.Set("application_name", applicationName)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func loadDevelopmentSigner(path string) (crypto.Signer, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("KEEL_WITNESS_SIGNING_KEY_FILE is required")
	}
	encoded, err := readRegularFile(path, 1<<20, true)
	if err != nil {
		return nil, errors.New("Witness signing key must be a readable private regular file with no symlink or group/other permissions")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("Witness signing key must be one PKCS#8 PEM PRIVATE KEY block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("Witness PKCS#8 signing key is invalid")
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("Witness signing key must be Ed25519")
	}
	return privateKey, nil
}

func decodeEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("expected a base64url-encoded 32-byte Ed25519 public key")
	}
	return ed25519.PublicKey(decoded), nil
}

func loadIssuerTrustBundle(path string) (recoverywitness.IssuerTrustBundle, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return recoverywitness.IssuerTrustBundle{}, errors.New("KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE is required")
	}
	data, err := readRegularFile(path, maxTrustBundleBytes, false)
	if err != nil || len(data) == 0 {
		return recoverywitness.IssuerTrustBundle{}, errors.New("issuer trust bundle must be a readable regular non-symlink file no larger than 1 MiB")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return recoverywitness.IssuerTrustBundle{}, errors.New("issuer trust bundle contains duplicate JSON object keys")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var bundle recoverywitness.IssuerTrustBundle
	if err := decoder.Decode(&bundle); err != nil {
		return recoverywitness.IssuerTrustBundle{}, errors.New("issuer trust bundle JSON is invalid")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return recoverywitness.IssuerTrustBundle{}, errors.New("issuer trust bundle must contain exactly one JSON value")
	}
	return bundle, nil
}

func rejectDuplicateJSONKeys(body []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	var parseValue func() error
	parseValue = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("JSON object key is not a string")
				}
				normalized := strings.ToLower(key)
				if _, exists := seen[normalized]; exists {
					return errors.New("duplicate JSON object key")
				}
				seen[normalized] = struct{}{}
				if err := parseValue(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("unterminated JSON object")
			}
		case '[':
			for decoder.More() {
				if err := parseValue(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("unterminated JSON array")
			}
		default:
			return errors.New("unexpected JSON delimiter")
		}
		return nil
	}
	if err := parseValue(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("multiple or trailing JSON values")
	}
	return nil
}

func loadServiceHTTPClient(prefix string) (*http.Client, error) {
	caPath := strings.TrimSpace(os.Getenv(prefix + "_TLS_CA_FILE"))
	certPath := strings.TrimSpace(os.Getenv(prefix + "_MTLS_CERT_FILE"))
	keyPath := strings.TrimSpace(os.Getenv(prefix + "_MTLS_KEY_FILE"))
	if caPath == "" || certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("%s_TLS_CA_FILE, %s_MTLS_CERT_FILE and %s_MTLS_KEY_FILE are required", prefix, prefix, prefix)
	}
	caPEM, err := readRegularFile(caPath, 1<<20, false)
	if err != nil {
		return nil, fmt.Errorf("read %s server CA bundle", prefix)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%s CA bundle contains no valid certificates", prefix)
	}
	certificatePEM, err := readRegularFile(certPath, 1<<20, false)
	if err != nil {
		return nil, fmt.Errorf("read %s mTLS client certificate", prefix)
	}
	keyPEM, err := readRegularFile(keyPath, 1<<20, true)
	if err != nil {
		return nil, fmt.Errorf("read %s mTLS private key", prefix)
	}
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load %s mTLS client certificate/key pair", prefix)
	}
	transport := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate}},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConns: 8, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 8,
	}
	return &http.Client{Transport: transport, Timeout: 8 * time.Second}, nil
}

func loadServerTLSConfig(certPath, keyPath, clientCAPath string) (*tls.Config, error) {
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" || strings.TrimSpace(clientCAPath) == "" {
		return nil, errors.New("KEEL_WITNESS_TLS_CERT_FILE, KEEL_WITNESS_TLS_KEY_FILE and KEEL_WITNESS_CLIENT_CA_FILE are required")
	}
	certificatePEM, err := readRegularFile(certPath, 1<<20, false)
	if err != nil {
		return nil, errors.New("Witness server TLS certificate is unavailable")
	}
	keyPEM, err := readRegularFile(keyPath, 1<<20, true)
	if err != nil {
		return nil, errors.New("Witness TLS private key must be a private regular non-symlink file")
	}
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, errors.New("Witness server TLS certificate or key is invalid")
	}
	caPEM, err := readRegularFile(clientCAPath, 1<<20, false)
	if err != nil {
		return nil, errors.New("cannot read Witness client CA bundle")
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("Witness client CA bundle contains no valid certificates")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}, nil
}

func parseAllowedClientFingerprints(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256 is required")
	}
	seen := make(map[string]struct{}, len(parts))
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.ToLower(strings.TrimSpace(part))
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return nil, errors.New("allowed Witness client certificate fingerprints must each be exactly 64 hexadecimal characters")
		}
		if _, exists := seen[value]; exists {
			return nil, errors.New("allowed Witness client certificate fingerprint list contains duplicates")
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result, nil
}

func readRegularFile(path string, maxBytes int64, private bool) ([]byte, error) {
	path = strings.TrimSpace(path)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 0 || before.Size() > maxBytes {
		return nil, errors.New("file must be a regular non-symlink file within the configured size limit")
	}
	if private && before.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("private file permissions are too broad")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("file open failed")
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || (private && after.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("file changed during secure open or has unsafe permissions")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("file read failed or exceeded size limit")
	}
	return data, nil
}

func closeHTTPClient(client *http.Client) {
	if client == nil {
		return
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validOpaqueID(value string) bool {
	if len(value) < 8 || len(value) > 80 {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
