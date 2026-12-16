//go:build postgres

package accountanchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"example.org/keel/backend/internal/testpostgres"
	"github.com/lib/pq"
)

func TestSQLAccountAnchorLifecycle(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("KEEL_TEST_DATABASE_URL"))
	if rawURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEEL_TEST_DATABASE_URL must be configured for PostgreSQL-tagged account-anchor integration tests")
		}
		t.Skip("set KEEL_TEST_DATABASE_URL to a disposable loopback PostgreSQL database named *_test")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal("KEEL_TEST_DATABASE_URL is invalid")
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
	db, err := sql.Open("postgres", rawURL)
	if err != nil {
		t.Fatalf("open PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(12)
	db.SetMaxIdleConns(6)
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping PostgreSQL: %v", err)
	}
	if err := MigrateSQLStore(ctx, db); err != nil {
		t.Fatalf("migrate account anchor: %v", err)
	}
	if err := MigrateSQLStore(ctx, db); err != nil {
		t.Fatalf("repeat account anchor migration: %v", err)
	}
	if err := VerifySQLStoreSchema(ctx, db); err != nil {
		t.Fatalf("verify account anchor schema: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, db); err == nil {
		t.Fatal("superuser/schema migration role was accepted as the restricted runtime role")
	}
	runtimeDB, cleanupRuntimeRole := createRestrictedRuntimeDatabase(t, ctx, db, parsed)
	defer cleanupRuntimeRole()
	if err := VerifySQLStoreSchema(ctx, runtimeDB); err != nil {
		t.Fatalf("verify schema with restricted runtime role: %v", err)
	}
	assertAccountAnchorRuntimeRoleRejectsInheritedPublicTemporary(t, ctx, db, runtimeDB, VerifySQLStoreRuntimeRole)
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err != nil {
		t.Fatalf("restricted runtime role rejected: %v", err)
	}
	assertAccountAnchorRuntimeRoleRejectsElevatedAttributes(t, ctx, db, runtimeDB, VerifySQLStoreRuntimeRole)
	assertAccountAnchorRuntimeRoleRejectsDatabasePrivileges(t, ctx, db, runtimeDB, VerifySQLStoreRuntimeRole)
	store, err := NewSQLStore(runtimeDB)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := store.AcquireRuntimeLock(ctx)
	if err != nil {
		t.Fatalf("acquire singleton lock: %v", err)
	}
	second, err := store.AcquireRuntimeLock(ctx)
	if err == nil {
		_ = second.Release(ctx)
		t.Fatal("second process acquired singleton lock")
	}
	if err := lock.Check(ctx); err != nil {
		t.Fatalf("check singleton lock: %v", err)
	}
	defer func() {
		if err := lock.Release(ctx); err != nil {
			t.Errorf("release singleton lock: %v", err)
		}
	}()
	if err := store.VerifyHistory(ctx); err != nil {
		t.Fatalf("verify empty history: %v", err)
	}

	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var idBytes [12]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		t.Fatal(err)
	}
	accountID := "acct_" + hex.EncodeToString(idBytes[:])
	eventID := "event_" + hex.EncodeToString(idBytes[:])
	var attestation [32]byte
	attestation[0] = 0x31
	binding := RootBinding{AccountID: accountID, RootPublicKey: rootPublic, BootstrapEventID: eventID, AttestationDigest: attestation}
	if err := store.RegisterRoot(ctx, binding); err != nil {
		t.Fatalf("register root: %v", err)
	}
	if _, err := runtimeDB.ExecContext(ctx, `UPDATE public.keel_account_anchor_state SET root_public_key=$1 WHERE account_id=$2`, []byte(rootPublic), accountID); err == nil {
		t.Fatal("restricted runtime role was able to modify the immutable account root public key")
	}
	if err := store.RegisterRoot(ctx, binding); err != nil {
		t.Fatalf("idempotent root registration: %v", err)
	}
	var v1, v2 [32]byte
	v1[0] = 0x41
	v2[0] = 0x42
	if err := store.AdvanceHead(ctx, binding, 1, v1); err != nil {
		t.Fatalf("advance to v1: %v", err)
	}
	if err := store.AdvanceHead(ctx, binding, 1, v1); err != nil {
		t.Fatalf("idempotent v1 retry: %v", err)
	}
	if err := store.AdvanceHead(ctx, binding, 3, v2); !errors.Is(err, ErrMismatch) {
		t.Fatalf("skipped version error=%v, want mismatch", err)
	}
	if err := store.AdvanceHead(ctx, binding, 1, v2); !errors.Is(err, ErrMismatch) {
		t.Fatalf("changed v1 digest error=%v, want mismatch", err)
	}
	if err := store.AdvanceHead(ctx, binding, 2, v2); err != nil {
		t.Fatalf("advance to v2: %v", err)
	}
	if err := store.VerifyHead(ctx, binding, 1, v1); !errors.Is(err, ErrMismatch) {
		t.Fatalf("stale head verify=%v, want mismatch", err)
	}
	if err := store.VerifyHead(ctx, binding, 2, v2); err != nil {
		t.Fatalf("verify v2: %v", err)
	}
	if err := store.VerifyHistory(ctx); err != nil {
		t.Fatalf("verify append-only account history: %v", err)
	}

	// Concurrent contenders for one next version may commit only one digest.
	var candidateA, candidateB [32]byte
	candidateA[0], candidateB[0] = 0x51, 0x52
	start := make(chan struct{})
	type outcome struct {
		digest [32]byte
		err    error
	}
	results := make(chan outcome, 2)
	for _, candidate := range [][32]byte{candidateA, candidateB} {
		candidate := candidate
		go func() {
			<-start
			results <- outcome{digest: candidate, err: store.AdvanceHead(ctx, binding, 3, candidate)}
		}()
	}
	close(start)
	var winner *[32]byte
	for range 2 {
		result := <-results
		if result.err == nil {
			if winner != nil {
				t.Fatal("two different digests both advanced the same account version")
			}
			selected := result.digest
			winner = &selected
		}
	}
	if winner == nil {
		t.Fatal("neither concurrent account anchor update committed")
	}
	if err := store.VerifyHead(ctx, binding, 3, *winner); err != nil {
		t.Fatalf("verify winning concurrent version: %v", err)
	}
	loser := candidateA
	if *winner == candidateA {
		loser = candidateB
	}
	if err := store.VerifyHead(ctx, binding, 3, loser); !errors.Is(err, ErrMismatch) {
		t.Fatalf("losing concurrent digest verify=%v, want mismatch", err)
	}
	if err := store.VerifyHistory(ctx); err != nil {
		t.Fatalf("verify history after concurrent CAS: %v", err)
	}

	// Verify the append-only trigger itself with an owner/superuser connection;
	// the runtime role already lacks UPDATE privilege on the history table.
	if _, err := db.ExecContext(ctx, `UPDATE public.keel_account_anchor_history SET payload_digest=$1 WHERE account_id=$2 AND envelope_version=1`, v2[:], accountID); err == nil {
		t.Fatal("append-only trigger allowed history UPDATE")
	}

	restarted, err := NewSQLStore(runtimeDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.VerifyHistory(ctx); err != nil {
		t.Fatalf("restart-style full history verification: %v", err)
	}
	var stateVersion int64
	if err := db.QueryRowContext(ctx, `SELECT envelope_version FROM public.keel_account_anchor_state WHERE account_id=$1`, accountID).Scan(&stateVersion); err != nil {
		t.Fatal(err)
	}
	if stateVersion != 3 {
		t.Fatalf("durable state version=%d, want 3", stateVersion)
	}
}

func createRestrictedRuntimeDatabase(t *testing.T, ctx context.Context, adminDB *sql.DB, parsed *url.URL) (*sql.DB, func()) {
	t.Helper()
	var suffixBytes [6]byte
	if _, err := rand.Read(suffixBytes[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(suffixBytes[:])
	ownerRole := "kea_owner_" + suffix
	runtimeRole := "kea_runtime_" + suffix
	var passwordBytes [24]byte
	if _, err := rand.Read(passwordBytes[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(passwordBytes[:])

	if _, err := adminDB.ExecContext(ctx, `CREATE ROLE `+ownerRole+` NOLOGIN`); err != nil {
		t.Fatalf("create isolated account-anchor owner role: %v", err)
	}
	if _, err := adminDB.ExecContext(ctx, `CREATE ROLE `+runtimeRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`); err != nil {
		_, _ = adminDB.ExecContext(ctx, `DROP ROLE `+ownerRole)
		t.Fatalf("create restricted account-anchor runtime role: %v", err)
	}
	cleanup := func() {
		_, _ = adminDB.ExecContext(context.Background(), `ALTER TABLE public.keel_account_anchor_state OWNER TO CURRENT_USER`)
		_, _ = adminDB.ExecContext(context.Background(), `ALTER TABLE public.keel_account_anchor_history OWNER TO CURRENT_USER`)
		_, _ = adminDB.ExecContext(context.Background(), `ALTER TABLE public.keel_account_anchor_schema_migrations OWNER TO CURRENT_USER`)
		_, _ = adminDB.ExecContext(context.Background(), `ALTER FUNCTION public.keel_account_anchor_history_immutable() OWNER TO CURRENT_USER`)
		_, _ = adminDB.ExecContext(context.Background(), `DROP OWNED BY `+runtimeRole)
		_, _ = adminDB.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+runtimeRole)
		_, _ = adminDB.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+ownerRole)
	}

	for _, statement := range []string{
		`ALTER TABLE public.keel_account_anchor_state OWNER TO ` + ownerRole,
		`ALTER TABLE public.keel_account_anchor_history OWNER TO ` + ownerRole,
		`ALTER TABLE public.keel_account_anchor_schema_migrations OWNER TO ` + ownerRole,
		`ALTER FUNCTION public.keel_account_anchor_history_immutable() OWNER TO ` + ownerRole,
		`GRANT USAGE ON SCHEMA public TO ` + runtimeRole,
		`GRANT SELECT, INSERT ON public.keel_account_anchor_state TO ` + runtimeRole,
		`GRANT UPDATE (envelope_version, payload_digest, updated_at) ON public.keel_account_anchor_state TO ` + runtimeRole,
		`GRANT SELECT, INSERT ON public.keel_account_anchor_history TO ` + runtimeRole,
		`GRANT SELECT ON public.keel_account_anchor_schema_migrations TO ` + runtimeRole,
	} {
		if _, err := adminDB.ExecContext(ctx, statement); err != nil {
			cleanup()
			t.Fatalf("configure isolated account-anchor database roles: %v", err)
		}
	}

	runtimeURL := *parsed
	runtimeURL.User = url.UserPassword(runtimeRole, password)
	runtimeDB, err := sql.Open("postgres", runtimeURL.String())
	if err != nil {
		cleanup()
		t.Fatalf("open restricted account-anchor runtime connection: %v", err)
	}
	runtimeDB.SetMaxOpenConns(12)
	runtimeDB.SetMaxIdleConns(6)
	if err := runtimeDB.PingContext(ctx); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("connect using restricted account-anchor role: %v", err)
	}
	return runtimeDB, func() {
		_ = runtimeDB.Close()
		cleanup()
	}
}

func assertAccountAnchorRuntimeRoleRejectsElevatedAttributes(
	t *testing.T, ctx context.Context, adminDB, runtimeDB *sql.DB, verify func(context.Context, *sql.DB) error,
) {
	t.Helper()
	var roleName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_user`).Scan(&roleName); err != nil {
		t.Fatalf("read Account Anchor runtime role name for privilege regression tests: %v", err)
	}
	quotedRole := pq.QuoteIdentifier(roleName)
	attributes := []string{"SUPERUSER", "CREATEROLE", "CREATEDB", "REPLICATION", "BYPASSRLS"}
	for _, attribute := range attributes {
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" "+attribute); err != nil {
			t.Fatalf("temporarily enable Account Anchor runtime role attribute %s: %v (the disposable integration database administrator must be a superuser)", attribute, err)
		}
		verifyErr := verify(ctx, runtimeDB)
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" NO"+attribute); err != nil {
			t.Fatalf("reset Account Anchor runtime role attribute %s after negative test: %v", attribute, err)
		}
		if verifyErr == nil {
			t.Fatalf("Account Anchor runtime verifier accepted role attribute %s", attribute)
		}
		if err := verify(ctx, runtimeDB); err != nil {
			t.Fatalf("Account Anchor runtime verifier rejected least-privilege role after resetting %s: %v", attribute, err)
		}
	}
}

func assertAccountAnchorRuntimeRoleRejectsInheritedPublicTemporary(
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
		t.Fatalf("least-privilege Account Anchor runtime role rejected after PUBLIC TEMPORARY revoke: %v", err)
	}
}

func assertAccountAnchorRuntimeRoleRejectsDatabasePrivileges(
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
