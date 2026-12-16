//go:build postgres

package enrollmentauthority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/testpostgres"
	"github.com/lib/pq"
)

func TestSQLEnrollmentAuthorityLifecycle(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("KEEL_TEST_ENROLLMENT_DATABASE_URL"))
	if rawURL == "" {
		rawURL = strings.TrimSpace(os.Getenv("KEEL_TEST_DATABASE_URL"))
	}
	if rawURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEEL_TEST_ENROLLMENT_DATABASE_URL or KEEL_TEST_DATABASE_URL must be configured for PostgreSQL-tagged Enrollment Authority integration tests")
		}
		t.Skip("set KEEL_TEST_ENROLLMENT_DATABASE_URL to a disposable loopback PostgreSQL database named *_test")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal("Enrollment Authority PostgreSQL URL is invalid")
	}
	databaseName := strings.TrimPrefix(path.Clean(parsed.Path), "/")
	ip := net.ParseIP(parsed.Hostname())
	if !strings.HasSuffix(databaseName, "_test") || databaseName == "_test" {
		t.Fatalf("refusing database %q; integration test requires *_test database", databaseName)
	}
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(parsed.Hostname(), "localhost") {
		t.Fatalf("refusing non-loopback database host %q", parsed.Hostname())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	adminDB, err := sql.Open("postgres", rawURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })
	adminDB.SetMaxOpenConns(12)
	adminDB.SetMaxIdleConns(6)
	if err := adminDB.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSQLStore(ctx, adminDB); err != nil {
		t.Fatalf("migrate Enrollment Authority database: %v", err)
	}
	if err := MigrateSQLStore(ctx, adminDB); err != nil {
		t.Fatalf("repeat Enrollment Authority migration: %v", err)
	}
	if err := VerifySQLStoreSchema(ctx, adminDB); err != nil {
		t.Fatalf("verify Enrollment Authority schema: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, adminDB); err == nil {
		t.Fatal("superuser/migration role was accepted as Enrollment Authority runtime role")
	}

	runtimeDB, cleanup := createRestrictedEnrollmentRuntimeDB(t, ctx, adminDB, parsed)
	defer cleanup()
	if err := VerifySQLStoreSchema(ctx, runtimeDB); err != nil {
		t.Fatalf("verify schema using restricted runtime role: %v", err)
	}
	assertEnrollmentAuthorityRuntimeRoleRejectsInheritedPublicTemporary(t, ctx, adminDB, runtimeDB, VerifySQLStoreRuntimeRole)
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err != nil {
		t.Fatalf("restricted Enrollment Authority runtime role rejected: %v", err)
	}
	assertEnrollmentAuthorityRuntimeRoleRejectsElevatedAttributes(t, ctx, adminDB, runtimeDB, VerifySQLStoreRuntimeRole)
	assertEnrollmentAuthorityRuntimeRoleRejectsDatabasePrivileges(t, ctx, adminDB, runtimeDB, VerifySQLStoreRuntimeRole)
	store, err := NewSQLStore(runtimeDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ready(ctx); err != nil {
		t.Fatalf("Enrollment Authority SQL store readiness: %v", err)
	}
	firstLock, err := store.AcquireRuntimeLock(ctx)
	if err != nil {
		t.Fatalf("acquire Enrollment Authority singleton lock: %v", err)
	}
	secondLock, err := store.AcquireRuntimeLock(ctx)
	if err == nil {
		_ = secondLock.Release(ctx)
		_ = firstLock.Release(ctx)
		t.Fatal("a second Enrollment Authority runtime instance acquired the singleton lock")
	}
	if err := firstLock.Check(ctx); err != nil {
		_ = firstLock.Release(ctx)
		t.Fatalf("check Enrollment Authority singleton lock: %v", err)
	}
	if err := firstLock.Release(ctx); err != nil {
		t.Fatalf("release Enrollment Authority singleton lock: %v", err)
	}

	issuerPublic, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(issuerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	service, err := NewService(Config{
		IssuerID: "enroll_authority_sql_1", IssuerKeyID: recoverywitness.DeriveEnrollmentIssuerKeyID(issuerPublic),
		WitnessID: "witness_primary_1", Signer: signer, Now: func() time.Time { return now },
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	var requestEntropy [16]byte
	if _, err := rand.Read(requestEntropy[:]); err != nil {
		t.Fatalf("generate unique Enrollment Authority fixture entropy: %v", err)
	}
	requestSuffix := hex.EncodeToString(requestEntropy[:8])
	requestIdempotencyKey := base64.RawURLEncoding.EncodeToString(requestEntropy[:])
	request := makeBootstrapRequest(t, "sql_user_"+requestSuffix, requestIdempotencyKey)
	issued, err := service.Issue(ctx, request)
	if err != nil {
		t.Fatalf("issue through restricted SQL store: %v", err)
	}
	replayed, err := service.Issue(ctx, request)
	if err != nil || replayed != issued {
		t.Fatalf("SQL idempotent replay mismatch: err=%v equal=%v", err, replayed == issued)
	}
	if _, err := runtimeDB.ExecContext(ctx, `UPDATE public.keel_enrollment_reservations SET account_id=$1 WHERE username=$2`, "acct_modified_123", request.Username); err == nil {
		t.Fatal("restricted Enrollment Authority role changed immutable account_id")
	}
	if _, err := runtimeDB.ExecContext(ctx, `DELETE FROM public.keel_enrollment_reservations WHERE username=$1`, request.Username); err == nil {
		t.Fatal("restricted Enrollment Authority role deleted a reservation")
	}

	// Several concurrent requests with the same idempotency key must return the
	// one exact JSON attestation committed by the first successful completion.
	var concurrentEntropy [16]byte
	if _, err := rand.Read(concurrentEntropy[:]); err != nil {
		t.Fatalf("generate unique concurrent Enrollment Authority fixture entropy: %v", err)
	}
	concurrentSuffix := hex.EncodeToString(concurrentEntropy[:8])
	concurrentIdempotencyKey := base64.RawURLEncoding.EncodeToString(concurrentEntropy[:])
	concurrentRequest := makeBootstrapRequest(t, "sql_concurrent_"+concurrentSuffix, concurrentIdempotencyKey)
	const workers = 6
	start := make(chan struct{})
	results := make(chan recoverywitness.BootstrapAttestation, workers)
	failures := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			<-start
			value, issueErr := service.Issue(ctx, concurrentRequest)
			if issueErr != nil {
				failures <- issueErr
				return
			}
			results <- value
		}()
	}
	close(start)
	var first recoverywitness.BootstrapAttestation
	for i := 0; i < workers; i++ {
		select {
		case issueErr := <-failures:
			t.Fatalf("concurrent SQL enrollment failed: %v", issueErr)
		case value := <-results:
			if i == 0 {
				first = value
			} else if value != first {
				t.Fatal("concurrent SQL enrollment returned multiple attestations")
			}
		}
	}
}

func createRestrictedEnrollmentRuntimeDB(t *testing.T, ctx context.Context, adminDB *sql.DB, parsed *url.URL) (*sql.DB, func()) {
	t.Helper()
	var suffixBytes [6]byte
	if _, err := rand.Read(suffixBytes[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(suffixBytes[:])
	ownerRole := "kea_enroll_owner_" + suffix
	runtimeRole := "kea_enroll_runtime_" + suffix
	var passwordBytes [24]byte
	if _, err := rand.Read(passwordBytes[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(passwordBytes[:])
	if _, err := adminDB.ExecContext(ctx, `CREATE ROLE `+ownerRole+` NOLOGIN`); err != nil {
		t.Fatalf("create Enrollment Authority owner role: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, `CREATE ROLE `+runtimeRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`); err != nil {
		_, _ = adminDB.ExecContext(ctx, `DROP ROLE `+ownerRole)
		t.Fatalf("create Enrollment Authority runtime role: %v", err)
	}
	cleanup := func() {
		_, _ = adminDB.ExecContext(context.Background(), `ALTER TABLE public.keel_enrollment_reservations OWNER TO CURRENT_USER`)
		_, _ = adminDB.ExecContext(context.Background(), `ALTER TABLE public.keel_enrollment_schema_migrations OWNER TO CURRENT_USER`)
		_, _ = adminDB.ExecContext(context.Background(), `DROP OWNED BY `+runtimeRole)
		_, _ = adminDB.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+runtimeRole)
		_, _ = adminDB.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+ownerRole)
	}
	for _, statement := range []string{
		`ALTER TABLE public.keel_enrollment_reservations OWNER TO ` + ownerRole,
		`ALTER TABLE public.keel_enrollment_schema_migrations OWNER TO ` + ownerRole,
		`GRANT USAGE ON SCHEMA public TO ` + runtimeRole,
		`GRANT SELECT ON public.keel_enrollment_reservations TO ` + runtimeRole,
		`GRANT INSERT (idempotency_key_hash,request_digest,username,account_id,bootstrap_event_id) ON public.keel_enrollment_reservations TO ` + runtimeRole,
		`GRANT UPDATE (attestation_json,issued_at) ON public.keel_enrollment_reservations TO ` + runtimeRole,
		`GRANT SELECT ON public.keel_enrollment_schema_migrations TO ` + runtimeRole,
	} {
		if _, err := adminDB.ExecContext(ctx, statement); err != nil {
			cleanup()
			t.Fatalf("configure Enrollment Authority runtime role: %v", err)
		}
	}
	runtimeURL := *parsed
	runtimeURL.User = url.UserPassword(runtimeRole, password)
	runtimeDB, err := sql.Open("postgres", runtimeURL.String())
	if err != nil {
		cleanup()
		t.Fatal(err)
	}
	runtimeDB.SetMaxOpenConns(12)
	runtimeDB.SetMaxIdleConns(6)
	if err := runtimeDB.PingContext(ctx); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("connect with Enrollment Authority runtime role: %v", err)
	}
	return runtimeDB, func() {
		_ = runtimeDB.Close()
		cleanup()
	}
}

func assertEnrollmentAuthorityRuntimeRoleRejectsElevatedAttributes(
	t *testing.T, ctx context.Context, adminDB, runtimeDB *sql.DB, verify func(context.Context, *sql.DB) error,
) {
	t.Helper()
	var roleName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_user`).Scan(&roleName); err != nil {
		t.Fatalf("read Enrollment Authority runtime role name for privilege regression tests: %v", err)
	}
	quotedRole := pq.QuoteIdentifier(roleName)
	attributes := []string{"SUPERUSER", "CREATEROLE", "CREATEDB", "REPLICATION", "BYPASSRLS"}
	for _, attribute := range attributes {
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" "+attribute); err != nil {
			t.Fatalf("temporarily enable Enrollment Authority runtime role attribute %s: %v (the disposable integration database administrator must be a superuser)", attribute, err)
		}
		verifyErr := verify(ctx, runtimeDB)
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" NO"+attribute); err != nil {
			t.Fatalf("reset Enrollment Authority runtime role attribute %s after negative test: %v", attribute, err)
		}
		if verifyErr == nil {
			t.Fatalf("Enrollment Authority runtime verifier accepted role attribute %s", attribute)
		}
		if err := verify(ctx, runtimeDB); err != nil {
			t.Fatalf("Enrollment Authority runtime verifier rejected least-privilege role after resetting %s: %v", attribute, err)
		}
	}
}

func assertEnrollmentAuthorityRuntimeRoleRejectsInheritedPublicTemporary(
	t *testing.T, ctx context.Context, adminDB, runtimeDB *sql.DB, verify func(context.Context, *sql.DB) error,
) {
	t.Helper()
	var databaseName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_database()`).Scan(&databaseName); err != nil {
		t.Fatalf("read database name for inherited PUBLIC TEMPORARY regression test: %v", err)
	}
	if err := testpostgres.PreservePublicDatabasePrivileges(t, adminDB, databaseName, "TEMPORARY"); err != nil {
		t.Fatalf("preserve original PUBLIC TEMPORARY ACL before regression test: %v", err)
	}
	if err := testpostgres.SetPublicDatabasePrivilege(ctx, adminDB, databaseName, "TEMPORARY", true); err != nil {
		t.Fatalf("grant PostgreSQL-default PUBLIC TEMPORARY privilege for negative test: %v", err)
	}
	var inheritedTemporary bool
	if err := runtimeDB.QueryRowContext(ctx, `SELECT has_database_privilege(current_user,current_database(),'TEMPORARY')`).Scan(&inheritedTemporary); err != nil {
		t.Fatalf("inspect inherited PUBLIC TEMPORARY privilege: %v", err)
	}
	if !inheritedTemporary {
		t.Fatal("runtime role did not inherit the fixture's PUBLIC TEMPORARY privilege")
	}
	if err := verify(ctx, runtimeDB); err == nil {
		t.Fatal("runtime verifier accepted TEMPORARY inherited from PUBLIC")
	}
	if err := testpostgres.SetPublicDatabasePrivilege(ctx, adminDB, databaseName, "TEMPORARY", false); err != nil {
		t.Fatalf("revoke inherited PUBLIC TEMPORARY privilege: %v", err)
	}
	if err := runtimeDB.QueryRowContext(ctx, `SELECT has_database_privilege(current_user,current_database(),'TEMPORARY')`).Scan(&inheritedTemporary); err != nil {
		t.Fatalf("recheck inherited PUBLIC TEMPORARY privilege after revoke: %v", err)
	}
	if inheritedTemporary {
		t.Fatal("runtime role still inherits TEMPORARY after PUBLIC revoke")
	}
	if err := verify(ctx, runtimeDB); err != nil {
		t.Fatalf("least-privilege Enrollment Authority runtime role rejected after PUBLIC TEMPORARY revoke: %v", err)
	}
}

func assertEnrollmentAuthorityRuntimeRoleRejectsDatabasePrivileges(
	t *testing.T, ctx context.Context, adminDB, runtimeDB *sql.DB, verify func(context.Context, *sql.DB) error,
) {
	t.Helper()
	var roleName, databaseName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_user,current_database()`).Scan(&roleName, &databaseName); err != nil {
		t.Fatalf("read runtime role/database for database-privilege regression tests: %v", err)
	}
	quotedRole := pq.QuoteIdentifier(roleName)
	quotedDatabase := pq.QuoteIdentifier(databaseName)
	if err := testpostgres.PreservePublicDatabasePrivileges(t, adminDB, databaseName, "CREATE", "TEMPORARY"); err != nil {
		t.Fatalf("preserve original PUBLIC CREATE/TEMPORARY ACL before database privilege tests: %v", err)
	}
	for _, privilege := range []string{"CREATE", "TEMPORARY"} {
		if err := testpostgres.SetPublicDatabasePrivilege(ctx, adminDB, databaseName, privilege, false); err != nil {
			t.Fatalf("remove PUBLIC %s privilege for isolated runtime-role test: %v", privilege, err)
		}
	}
	for _, privilege := range []string{"CREATE", "TEMPORARY"} {
		grant := "GRANT " + privilege + " ON DATABASE " + quotedDatabase + " TO " + quotedRole
		revoke := "REVOKE " + privilege + " ON DATABASE " + quotedDatabase + " FROM " + quotedRole
		if _, err := adminDB.ExecContext(ctx, grant); err != nil {
			t.Fatalf("grant temporary database %s for negative test: %v", privilege, err)
		}
		verifyErr := verify(ctx, runtimeDB)
		if _, err := adminDB.ExecContext(ctx, revoke); err != nil {
			t.Fatalf("revoke temporary database %s after negative test: %v", privilege, err)
		}
		if verifyErr == nil {
			t.Fatalf("runtime verifier accepted database-level %s privilege", privilege)
		}
		if err := verify(ctx, runtimeDB); err != nil {
			t.Fatalf("runtime verifier rejected least-privilege role after revoking database %s: %v", privilege, err)
		}
	}
	var originalDatabaseOwner string
	if err := adminDB.QueryRowContext(ctx, `SELECT pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname=$1`, databaseName).Scan(&originalDatabaseOwner); err != nil {
		t.Fatalf("read database owner for owner-membership negative test: %v", err)
	}
	if originalDatabaseOwner == roleName {
		t.Fatal("runtime test role unexpectedly owns the disposable integration database")
	}
	runtimeCreateGranted := false
	runtimeOwnsDatabase := false
	cleanupDirectOwnerProbe := func() error {
		if runtimeOwnsDatabase {
			if _, err := adminDB.ExecContext(context.Background(), "ALTER DATABASE "+quotedDatabase+" OWNER TO "+pq.QuoteIdentifier(originalDatabaseOwner)); err != nil {
				return err
			}
			runtimeOwnsDatabase = false
		}
		if runtimeCreateGranted {
			if _, err := adminDB.ExecContext(context.Background(), "REVOKE CREATE ON DATABASE "+quotedDatabase+" FROM "+quotedRole); err != nil {
				return err
			}
			runtimeCreateGranted = false
		}
		return nil
	}
	t.Cleanup(func() {
		if err := cleanupDirectOwnerProbe(); err != nil {
			t.Errorf("clean up direct database-owner negative test: %v", err)
		}
	})
	if _, err := adminDB.ExecContext(ctx, "GRANT CREATE ON DATABASE "+quotedDatabase+" TO "+quotedRole); err != nil {
		t.Fatalf("grant CREATE for direct database-owner negative test: %v", err)
	}
	runtimeCreateGranted = true
	if _, err := adminDB.ExecContext(ctx, "ALTER DATABASE "+quotedDatabase+" OWNER TO "+quotedRole); err != nil {
		t.Fatalf("temporarily assign database ownership to the runtime role: %v", err)
	}
	runtimeOwnsDatabase = true
	directOwnerErr := verify(ctx, runtimeDB)
	if err := cleanupDirectOwnerProbe(); err != nil {
		t.Fatalf("restore original database owner after direct-owner negative test: %v", err)
	}
	if directOwnerErr == nil {
		t.Fatal("runtime verifier accepted direct database ownership")
	}
	if err := verify(ctx, runtimeDB); err != nil {
		t.Fatalf("runtime verifier rejected least-privilege role after direct database ownership was restored: %v", err)
	}
	var ownerSuffix [6]byte
	if _, err := rand.Read(ownerSuffix[:]); err != nil {
		t.Fatalf("generate temporary database-owner test role: %v", err)
	}
	probeOwner := pq.QuoteIdentifier("keel_db_owner_probe_" + hex.EncodeToString(ownerSuffix[:]))
	if _, err := adminDB.ExecContext(ctx, "CREATE ROLE "+probeOwner+" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"); err != nil {
		t.Fatalf("create temporary non-superuser database-owner probe role: %v", err)
	}
	probeOwnerCreated := true
	ownerChanged := false
	ownerMembershipGranted := false
	cleanupOwnerProbe := func() error {
		if !probeOwnerCreated {
			return nil
		}
		if ownerMembershipGranted {
			if _, err := adminDB.ExecContext(context.Background(), "REVOKE "+probeOwner+" FROM "+quotedRole); err != nil {
				return err
			}
			ownerMembershipGranted = false
		}
		if ownerChanged {
			if _, err := adminDB.ExecContext(context.Background(), "ALTER DATABASE "+quotedDatabase+" OWNER TO "+pq.QuoteIdentifier(originalDatabaseOwner)); err != nil {
				return err
			}
			ownerChanged = false
		}
		if _, err := adminDB.ExecContext(context.Background(), "REVOKE ALL PRIVILEGES ON DATABASE "+quotedDatabase+" FROM "+probeOwner); err != nil {
			return err
		}
		if _, err := adminDB.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+probeOwner); err != nil {
			return err
		}
		probeOwnerCreated = false
		return nil
	}
	t.Cleanup(func() {
		if err := cleanupOwnerProbe(); err != nil {
			t.Errorf("clean up temporary database-owner probe role: %v", err)
		}
	})
	if _, err := adminDB.ExecContext(ctx, "GRANT CREATE ON DATABASE "+quotedDatabase+" TO "+probeOwner); err != nil {
		t.Fatalf("grant temporary CREATE so probe role can own the database: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, "ALTER DATABASE "+quotedDatabase+" OWNER TO "+probeOwner); err != nil {
		t.Fatalf("temporarily assign database ownership to a non-superuser probe role: %v", err)
	}
	ownerChanged = true
	if _, err := adminDB.ExecContext(ctx, "GRANT "+probeOwner+" TO "+quotedRole); err != nil {
		t.Fatalf("temporarily grant database-owner role membership: %v", err)
	}
	ownerMembershipGranted = true
	verifyErr := verify(ctx, runtimeDB)
	if err := cleanupOwnerProbe(); err != nil {
		t.Fatalf("restore original database owner after negative test: %v", err)
	}
	if verifyErr == nil {
		t.Fatal("runtime verifier accepted membership in the database-owner role")
	}
	if err := verify(ctx, runtimeDB); err != nil {
		t.Fatalf("runtime verifier rejected least-privilege role after database-owner membership was revoked: %v", err)
	}
}
