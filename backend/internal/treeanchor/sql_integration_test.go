//go:build postgres

package treeanchor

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
	"sync"
	"testing"
	"time"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/testpostgres"
	"example.org/keel/backend/internal/witnessmerkle"
	"github.com/lib/pq"
)

// TestSQLGlobalTreeAnchorLifecycle exercises the real PostgreSQL store, its
// least-privilege runtime role, serialized compare-and-swap, append-only audit
// history and restart-style reconnection. It must only target a disposable
// loopback database whose name ends in _test.
func TestSQLGlobalTreeAnchorLifecycle(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("KEEL_TEST_TREE_ANCHOR_DATABASE_URL"))
	if rawURL == "" {
		rawURL = strings.TrimSpace(os.Getenv("KEEL_TEST_DATABASE_URL"))
	}
	if rawURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEEL_TEST_TREE_ANCHOR_DATABASE_URL or KEEL_TEST_DATABASE_URL must be configured for PostgreSQL-tagged Global Tree Anchor tests")
		}
		t.Skip("set KEEL_TEST_TREE_ANCHOR_DATABASE_URL to a disposable loopback PostgreSQL database named *_test")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" {
		t.Fatal("Global Tree Anchor test database URL is invalid")
	}
	databaseName := strings.TrimPrefix(path.Clean(parsed.Path), "/")
	ip := net.ParseIP(parsed.Hostname())
	if !strings.HasSuffix(databaseName, "_test") || databaseName == "_test" {
		t.Fatalf("refusing database %q; PostgreSQL integration tests require a *_test database", databaseName)
	}
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(parsed.Hostname(), "localhost") {
		t.Fatalf("refusing non-loopback PostgreSQL host %q", parsed.Hostname())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Each run receives a fresh database. The global anchor schema has one
	// immutable singleton and append-only history, so the ordinary integration
	// suite and the subsequent race suite must not reuse the same database state.
	controlDB, err := sql.Open("postgres", rawURL)
	if err != nil {
		t.Fatalf("open PostgreSQL control connection: %v", err)
	}
	controlDB.SetMaxOpenConns(2)
	controlDB.SetMaxIdleConns(1)
	if err := controlDB.PingContext(ctx); err != nil {
		_ = controlDB.Close()
		t.Fatalf("ping disposable PostgreSQL control database: %v", err)
	}
	var databaseSuffix [8]byte
	if _, err := rand.Read(databaseSuffix[:]); err != nil {
		_ = controlDB.Close()
		t.Fatalf("generate isolated Global Tree Anchor database name: %v", err)
	}
	isolatedDatabase := "keel_global_tree_anchor_test_" + hex.EncodeToString(databaseSuffix[:])
	if _, err := controlDB.ExecContext(ctx, "CREATE DATABASE "+pq.QuoteIdentifier(isolatedDatabase)); err != nil {
		_ = controlDB.Close()
		t.Fatalf("create isolated Global Tree Anchor test database: %v", err)
	}
	isolatedURL := *parsed
	isolatedURL.Path = "/" + isolatedDatabase
	isolatedURL.RawPath = ""
	parsed = &isolatedURL
	ownerDB, err := sql.Open("postgres", parsed.String())
	if err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = controlDB.ExecContext(cleanupCtx, "DROP DATABASE "+pq.QuoteIdentifier(isolatedDatabase))
		cleanupCancel()
		_ = controlDB.Close()
		t.Fatalf("open isolated Global Tree Anchor database: %v", err)
	}
	ownerDB.SetMaxOpenConns(16)
	ownerDB.SetMaxIdleConns(8)
	ownerDB.SetConnMaxLifetime(5 * time.Minute)
	if err := ownerDB.PingContext(ctx); err != nil {
		_ = ownerDB.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = controlDB.ExecContext(cleanupCtx, "DROP DATABASE "+pq.QuoteIdentifier(isolatedDatabase))
		cleanupCancel()
		_ = controlDB.Close()
		t.Fatalf("ping isolated Global Tree Anchor database: %v", err)
	}
	t.Cleanup(func() {
		_ = ownerDB.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = controlDB.ExecContext(cleanupCtx,
			`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
			isolatedDatabase)
		if _, err := controlDB.ExecContext(cleanupCtx, "DROP DATABASE "+pq.QuoteIdentifier(isolatedDatabase)); err != nil {
			t.Errorf("drop isolated Global Tree Anchor test database %q: %v", isolatedDatabase, err)
		}
		_ = controlDB.Close()
	})

	if err := MigrateSQLStore(ctx, ownerDB); err != nil {
		t.Fatalf("apply Global Tree Anchor migration: %v", err)
	}
	if err := MigrateSQLStore(ctx, ownerDB); err != nil {
		t.Fatalf("repeat Global Tree Anchor migration: %v", err)
	}
	if err := VerifySQLStoreSchema(ctx, ownerDB); err != nil {
		t.Fatalf("verify Global Tree Anchor schema and immutable triggers: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, ownerDB); err == nil {
		t.Fatal("schema-owner/superuser connection was accepted as the restricted Global Tree Anchor runtime role")
	}

	runtimeDB, runtimeURL, cleanupRuntimeRole := createTreeAnchorRuntimeRoleDB(t, ctx, ownerDB, parsed)
	defer cleanupRuntimeRole()
	if err := VerifySQLStoreSchema(ctx, runtimeDB); err != nil {
		t.Fatalf("runtime role cannot verify the installed Global Tree Anchor schema: %v", err)
	}
	assertTreeAnchorRuntimeRoleRejectsInheritedPublicTemporary(t, ctx, ownerDB, runtimeDB, VerifySQLStoreRuntimeRole)
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err != nil {
		t.Fatalf("least-privilege Global Tree Anchor runtime role rejected: %v", err)
	}
	assertTreeAnchorRuntimeRoleRejectsElevatedAttributes(t, ctx, ownerDB, runtimeDB, VerifySQLStoreRuntimeRole)
	assertTreeAnchorRuntimeRoleRejectsDatabasePrivileges(t, ctx, ownerDB, runtimeDB, VerifySQLStoreRuntimeRole)
	var runtimeRoleName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_user`).Scan(&runtimeRoleName); err != nil {
		t.Fatalf("read Global Tree Anchor runtime role name: %v", err)
	}
	quotedRuntimeRole := pq.QuoteIdentifier(runtimeRoleName)
	if _, err := ownerDB.ExecContext(ctx, "GRANT UPDATE ON public.keel_global_tree_anchor_state TO "+quotedRuntimeRole); err != nil {
		t.Fatalf("grant temporary table-wide state UPDATE for negative role test: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err == nil {
		t.Fatal("Global Tree Anchor runtime verifier accepted table-wide state UPDATE")
	}
	if _, err := ownerDB.ExecContext(ctx, "REVOKE UPDATE ON public.keel_global_tree_anchor_state FROM "+quotedRuntimeRole); err != nil {
		t.Fatalf("revoke temporary table-wide state UPDATE: %v", err)
	}
	// Restore the full column-scoped UPDATE allowlist before testing one missing
	// column grant. This keeps the negative probe independent from the table grant.
	for _, column := range []string{
		"tree_size", "root_hash", "tree_head_digest", "witness_timestamp",
		"witness_signature", "anchor_sequence", "anchored_at", "receipt_signature",
	} {
		statement := "GRANT UPDATE (" + pq.QuoteIdentifier(column) + ") ON public.keel_global_tree_anchor_state TO " + quotedRuntimeRole
		if _, err := ownerDB.ExecContext(ctx, statement); err != nil {
			t.Fatalf("restore least-privilege state UPDATE on %s: %v", column, err)
		}
	}
	if _, err := ownerDB.ExecContext(ctx, "REVOKE UPDATE (tree_head_digest) ON public.keel_global_tree_anchor_state FROM "+quotedRuntimeRole); err != nil {
		t.Fatalf("revoke one required column-scoped state UPDATE grant: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err == nil {
		t.Fatal("Global Tree Anchor runtime verifier accepted a missing required state UPDATE column grant")
	}
	if _, err := ownerDB.ExecContext(ctx, "GRANT UPDATE (tree_head_digest) ON public.keel_global_tree_anchor_state TO "+quotedRuntimeRole); err != nil {
		t.Fatalf("restore required column-scoped state UPDATE grant: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err != nil {
		t.Fatalf("Global Tree Anchor runtime verifier rejected restored least-privilege grants: %v", err)
	}
	if _, err := ownerDB.ExecContext(ctx, "GRANT UPDATE (anchor_key_id) ON public.keel_global_tree_anchor_state TO "+quotedRuntimeRole); err != nil {
		t.Fatalf("grant forbidden immutable identity column UPDATE for negative role test: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err == nil {
		t.Fatal("Global Tree Anchor runtime verifier accepted UPDATE on immutable anchor identity")
	}
	if _, err := ownerDB.ExecContext(ctx, "REVOKE UPDATE (anchor_key_id) ON public.keel_global_tree_anchor_state FROM "+quotedRuntimeRole); err != nil {
		t.Fatalf("revoke forbidden immutable identity column UPDATE: %v", err)
	}
	if _, err := ownerDB.ExecContext(ctx, "GRANT UPDATE (tree_size) ON public.keel_global_tree_anchor_history TO "+quotedRuntimeRole); err != nil {
		t.Fatalf("grant forbidden append-only history UPDATE for negative role test: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err == nil {
		t.Fatal("Global Tree Anchor runtime verifier accepted UPDATE on append-only history")
	}
	if _, err := ownerDB.ExecContext(ctx, "REVOKE UPDATE (tree_size) ON public.keel_global_tree_anchor_history FROM "+quotedRuntimeRole); err != nil {
		t.Fatalf("revoke forbidden append-only history UPDATE: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, runtimeDB); err != nil {
		t.Fatalf("Global Tree Anchor runtime verifier rejected restored immutable grants: %v", err)
	}

	store, err := NewSQLStore(runtimeDB)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := store.AcquireRuntimeLock(ctx)
	if err != nil {
		t.Fatalf("acquire Global Tree Anchor singleton lock: %v", err)
	}
	secondLock, err := store.AcquireRuntimeLock(ctx)
	if err == nil {
		_ = secondLock.Release(ctx)
		t.Fatal("second Global Tree Anchor process acquired an already-held singleton lock")
	}
	if err := lock.Check(ctx); err != nil {
		t.Fatalf("check Global Tree Anchor singleton lock: %v", err)
	}

	witnessPublic, witnessPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchorPublic, anchorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(witnessPublic) == string(anchorPublic) {
		t.Fatal("test fixture unexpectedly reused the Witness and Anchor signing keys")
	}
	base := time.Now().UTC().Truncate(time.Microsecond)
	clock := base.Add(20 * time.Second)
	logID := "keel_global_anchor_sql_test"
	service, err := NewService(ctx, Config{
		LogID: logID, WitnessPublicKey: witnessPublic, AnchorSigner: anchorPrivate,
		Now: func() time.Time { return clock },
	}, store)
	if err != nil {
		t.Fatalf("initialize SQL-backed Global Tree Anchor service: %v", err)
	}
	if err := service.Ready(ctx); err != nil {
		t.Fatalf("Global Tree Anchor not ready after initialization: %v", err)
	}
	binding := service.binding
	if err := store.VerifyHistory(ctx, binding); err != nil {
		t.Fatalf("verify initial SQL anchor history: %v", err)
	}

	initial, err := service.CurrentTreeHead(ctx, binding.LogID, binding.WitnessKeyID)
	if err != nil {
		t.Fatalf("read initial empty-tree receipt: %v", err)
	}
	leaves1 := [][]byte{[]byte("global-anchor-sql-test-leaf-1")}
	head1, err := witnessmerkle.SignTreeHead(witnessPrivate, binding.LogID, binding.WitnessKeyID, 1, base.Add(time.Second), witnessmerkle.TreeHash(leaves1))
	if err != nil {
		t.Fatal(err)
	}
	proof01, err := witnessmerkle.ConsistencyProof(leaves1, 0)
	if err != nil {
		t.Fatal(err)
	}
	receipt1, err := service.AdvanceTreeHead(ctx, initial, head1, proof01)
	if err != nil {
		t.Fatalf("advance SQL anchor from empty tree to size 1: %v", err)
	}
	if receipt1.Sequence != 1 || receipt1.TreeSize != 1 {
		t.Fatalf("first durable receipt sequence/size = %d/%d, want 1/1", receipt1.Sequence, receipt1.TreeSize)
	}
	if _, err := service.AdvanceTreeHead(ctx, initial, head1, proof01); err != nil {
		t.Fatalf("exact same-head retry was not idempotent: %v", err)
	}
	if err := store.VerifyHistory(ctx, binding); err != nil {
		t.Fatalf("verify history after first advancement: %v", err)
	}

	// Two distinct valid size-2 heads race from the same persisted size-1
	// receipt. Exactly one compare-and-swap may commit.
	leavesA := [][]byte{leaves1[0], []byte("concurrent-candidate-A")}
	leavesB := [][]byte{leaves1[0], []byte("concurrent-candidate-B")}
	headA, err := witnessmerkle.SignTreeHead(witnessPrivate, binding.LogID, binding.WitnessKeyID, 2, base.Add(2*time.Second), witnessmerkle.TreeHash(leavesA))
	if err != nil {
		t.Fatal(err)
	}
	headB, err := witnessmerkle.SignTreeHead(witnessPrivate, binding.LogID, binding.WitnessKeyID, 2, base.Add(2*time.Second), witnessmerkle.TreeHash(leavesB))
	if err != nil {
		t.Fatal(err)
	}
	proofA, err := witnessmerkle.ConsistencyProof(leavesA, 1)
	if err != nil {
		t.Fatal(err)
	}
	proofB, err := witnessmerkle.ConsistencyProof(leavesB, 1)
	if err != nil {
		t.Fatal(err)
	}
	type raceResult struct {
		head    witnessmerkle.SignedTreeHead
		proof   []witnessmerkle.Hash
		receipt recoverywitness.AnchoredTreeHead
		err     error
	}
	start := make(chan struct{})
	results := make(chan raceResult, 2)
	var wait sync.WaitGroup
	for _, candidate := range []raceResult{{head: headA, proof: proofA}, {head: headB, proof: proofB}} {
		candidate := candidate
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			candidate.receipt, candidate.err = service.AdvanceTreeHead(ctx, receipt1, candidate.head, candidate.proof)
			results <- candidate
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	var winner *raceResult
	var loser *raceResult
	for result := range results {
		if result.err == nil {
			if winner != nil {
				t.Fatal("two different PostgreSQL Global Anchor heads both won one CAS")
			}
			selected := result
			winner = &selected
			continue
		}
		if !errors.Is(result.err, ErrMismatch) && !errors.Is(result.err, ErrUnavailable) {
			t.Fatalf("unexpected concurrent Global Anchor CAS error: %v", result.err)
		}
		selected := result
		loser = &selected
	}
	if winner == nil || loser == nil {
		t.Fatalf("concurrent PostgreSQL CAS winner/loser presence = %v/%v, want one of each", winner != nil, loser != nil)
	}
	currentReceipt, err := service.CurrentTreeHead(ctx, binding.LogID, binding.WitnessKeyID)
	if err != nil {
		t.Fatalf("read current receipt after concurrent CAS: %v", err)
	}
	if currentReceipt.Sequence != 2 || currentReceipt.TreeSize != 2 || currentReceipt.TreeHeadDigest != winner.receipt.TreeHeadDigest {
		t.Fatal("persisted Global Anchor head does not match the single successful concurrent candidate")
	}
	if _, err := service.AdvanceTreeHead(ctx, receipt1, winner.head, winner.proof); err != nil {
		t.Fatalf("retry of the committed concurrent candidate was not idempotent: %v", err)
	}
	if _, err := service.AdvanceTreeHead(ctx, initial, loser.head, loser.proof); !errors.Is(err, ErrMismatch) {
		t.Fatalf("stale receipt was accepted for a different losing head: %v", err)
	}

	// Exercise the SQLStore boundary directly as well as the Service layer:
	// bad proofs and forged receipts must never mutate persisted state.
	winningSecondLeaf := leavesA[1]
	if winner.head.RootHash == headB.RootHash {
		winningSecondLeaf = leavesB[1]
	}
	leaves3 := [][]byte{leaves1[0], winningSecondLeaf, []byte("third-leaf")}
	head3, err := witnessmerkle.SignTreeHead(witnessPrivate, binding.LogID, binding.WitnessKeyID, 3, base.Add(3*time.Second), witnessmerkle.TreeHash(leaves3))
	if err != nil {
		t.Fatal(err)
	}
	validProof3, err := witnessmerkle.ConsistencyProof(leaves3, 2)
	if err != nil {
		t.Fatal(err)
	}
	wrongProof3 := append([]witnessmerkle.Hash(nil), validProof3...)
	if len(wrongProof3) == 0 {
		t.Fatal("test requires a non-empty consistency proof")
	}
	wrongProof3[0][0] ^= 0x80
	validReceipt3, err := recoverywitness.SignTransparencyTreeAnchorReceipt(anchorPrivate, head3, 3, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Advance(ctx, binding, currentReceipt, head3, wrongProof3, validReceipt3); !errors.Is(err, ErrMismatch) {
		t.Fatalf("SQL store accepted an invalid consistency proof: %v", err)
	}
	forgedReceipt := validReceipt3
	forgedReceipt.Signature[0] ^= 0x80
	if _, err := store.Advance(ctx, binding, currentReceipt, head3, validProof3, forgedReceipt); !errors.Is(err, ErrMismatch) {
		t.Fatalf("SQL store accepted a forged Anchor receipt: %v", err)
	}
	badSignatureHead := head3
	badSignatureHead.Signature = append([]byte(nil), head3.Signature...)
	badSignatureHead.Signature[0] ^= 0x80
	if _, err := store.Advance(ctx, binding, currentReceipt, badSignatureHead, validProof3, validReceipt3); !errors.Is(err, ErrMismatch) {
		t.Fatalf("SQL store accepted a malformed Witness signature: %v", err)
	}
	wrongBinding := binding
	wrongBinding.LogID = "keel_wrong_anchor_binding"
	if _, err := store.Current(ctx, wrongBinding); !errors.Is(err, ErrMismatch) {
		t.Fatalf("SQL store returned state for the wrong log binding: %v", err)
	}
	if err := store.VerifyHistory(ctx, binding); err != nil {
		t.Fatalf("verify history after rejected invalid transitions: %v", err)
	}

	// The SQL role is intentionally unable to rewrite current identity fields
	// or the append-only history, even though it can advance the allowed state
	// columns through the store.
	if _, err := runtimeDB.ExecContext(ctx, `UPDATE public.keel_global_tree_anchor_state SET anchor_key_id=$1 WHERE singleton_id=1`, "keel_forbidden_key_id"); err == nil {
		t.Fatal("restricted runtime role modified immutable Global Anchor identity")
	}
	if _, err := runtimeDB.ExecContext(ctx, `UPDATE public.keel_global_tree_anchor_history SET tree_size=tree_size WHERE anchor_sequence=1`); err == nil {
		t.Fatal("restricted runtime role updated append-only Global Anchor history")
	}

	// Run trigger assertions through the schema-owner connection, which has
	// sufficient SQL privileges to reach the triggers themselves.
	for _, statement := range []string{
		`UPDATE public.keel_global_tree_anchor_history SET tree_size=tree_size WHERE anchor_sequence=1`,
		`DELETE FROM public.keel_global_tree_anchor_history WHERE anchor_sequence=1`,
		`TRUNCATE public.keel_global_tree_anchor_history`,
	} {
		if _, err := ownerDB.ExecContext(ctx, statement); err == nil {
			t.Fatalf("append-only Global Anchor history accepted forbidden statement: %s", statement)
		}
	}
	if err := store.VerifyHistory(ctx, binding); err != nil {
		t.Fatalf("history integrity failed after rejected UPDATE/DELETE/TRUNCATE attempts: %v", err)
	}
	if err := lock.Release(ctx); err != nil {
		t.Fatalf("release Global Anchor singleton lock: %v", err)
	}

	// A fresh database pool and SQLStore must recover the same signed head and
	// complete verifiable history without relying on process memory.
	if err := runtimeDB.Close(); err != nil {
		t.Fatalf("close first runtime pool before reconnect: %v", err)
	}
	restartedDB, err := sql.Open("postgres", runtimeURL)
	if err != nil {
		t.Fatalf("reopen PostgreSQL as restricted runtime role: %v", err)
	}
	defer restartedDB.Close()
	restartedDB.SetMaxOpenConns(8)
	restartedDB.SetMaxIdleConns(4)
	if err := restartedDB.PingContext(ctx); err != nil {
		t.Fatalf("reconnect to Global Anchor PostgreSQL: %v", err)
	}
	restartedStore, err := NewSQLStore(restartedDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySQLStoreSchema(ctx, restartedDB); err != nil {
		t.Fatalf("schema verification after reconnect: %v", err)
	}
	if err := VerifySQLStoreRuntimeRole(ctx, restartedDB); err != nil {
		t.Fatalf("runtime-role verification after reconnect: %v", err)
	}
	if err := restartedStore.VerifyHistory(ctx, binding); err != nil {
		t.Fatalf("durable history verification after reconnect: %v", err)
	}
	restartedSnapshot, err := restartedStore.Current(ctx, binding)
	if err != nil {
		t.Fatalf("read durable Global Anchor snapshot after reconnect: %v", err)
	}
	if restartedSnapshot.Receipt.Sequence != 2 || restartedSnapshot.Head.TreeSize != 2 || restartedSnapshot.Receipt.TreeHeadDigest != currentReceipt.TreeHeadDigest {
		t.Fatal("Global Anchor current head changed or disappeared after reconnect")
	}
	if err := restartedStore.Ready(ctx, binding); err != nil {
		t.Fatalf("Global Anchor store readiness failed after reconnect: %v", err)
	}
}

func createTreeAnchorRuntimeRoleDB(t *testing.T, ctx context.Context, ownerDB *sql.DB, parsed *url.URL) (*sql.DB, string, func()) {
	t.Helper()
	var suffixBytes [8]byte
	var passwordBytes [24]byte
	if _, err := rand.Read(suffixBytes[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(passwordBytes[:]); err != nil {
		t.Fatal(err)
	}
	runtimeRole := "keel_tree_anchor_runtime_" + hex.EncodeToString(suffixBytes[:])
	quotedRuntime := pq.QuoteIdentifier(runtimeRole)
	password := hex.EncodeToString(passwordBytes[:])

	if _, err := ownerDB.ExecContext(ctx, "CREATE ROLE "+quotedRuntime+" LOGIN PASSWORD '"+password+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"); err != nil {
		t.Fatalf("create Global Tree Anchor runtime test role (database must permit CREATEROLE): %v", err)
	}
	cleanup := func() {
		for _, statement := range []string{
			"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM " + quotedRuntime,
			"DROP OWNED BY " + quotedRuntime,
			"DROP ROLE IF EXISTS " + quotedRuntime,
		} {
			_, _ = ownerDB.ExecContext(context.Background(), statement)
		}
	}
	for _, statement := range []string{
		"GRANT USAGE ON SCHEMA public TO " + quotedRuntime,
		"GRANT SELECT, INSERT ON public.keel_global_tree_anchor_state TO " + quotedRuntime,
		"GRANT UPDATE (tree_size, root_hash, tree_head_digest, witness_timestamp, witness_signature, anchor_sequence, anchored_at, receipt_signature) ON public.keel_global_tree_anchor_state TO " + quotedRuntime,
		"GRANT SELECT, INSERT ON public.keel_global_tree_anchor_history TO " + quotedRuntime,
		"GRANT SELECT ON public.keel_global_tree_anchor_schema_migrations TO " + quotedRuntime,
	} {
		if _, err := ownerDB.ExecContext(ctx, statement); err != nil {
			cleanup()
			t.Fatalf("configure least-privilege Global Tree Anchor runtime grant %q: %v", statement, err)
		}
	}

	runtimeURL := *parsed
	runtimeURL.User = url.UserPassword(runtimeRole, password)
	runtimeDB, err := sql.Open("postgres", runtimeURL.String())
	if err != nil {
		cleanup()
		t.Fatalf("open restricted Global Tree Anchor runtime connection: %v", err)
	}
	runtimeDB.SetMaxOpenConns(12)
	runtimeDB.SetMaxIdleConns(6)
	if err := runtimeDB.PingContext(ctx); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("connect using restricted Global Tree Anchor runtime role: %v", err)
	}
	return runtimeDB, runtimeURL.String(), func() {
		_ = runtimeDB.Close()
		cleanup()
	}
}

func assertTreeAnchorRuntimeRoleRejectsElevatedAttributes(
	t *testing.T, ctx context.Context, adminDB, runtimeDB *sql.DB, verify func(context.Context, *sql.DB) error,
) {
	t.Helper()
	var roleName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_user`).Scan(&roleName); err != nil {
		t.Fatalf("read Global Tree Anchor runtime role name for privilege regression tests: %v", err)
	}
	quotedRole := pq.QuoteIdentifier(roleName)
	attributes := []string{"SUPERUSER", "CREATEROLE", "CREATEDB", "REPLICATION", "BYPASSRLS"}
	for _, attribute := range attributes {
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" "+attribute); err != nil {
			t.Fatalf("temporarily enable Global Tree Anchor runtime role attribute %s: %v (the disposable integration database administrator must be a superuser)", attribute, err)
		}
		verifyErr := verify(ctx, runtimeDB)
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" NO"+attribute); err != nil {
			t.Fatalf("reset Global Tree Anchor runtime role attribute %s after negative test: %v", attribute, err)
		}
		if verifyErr == nil {
			t.Fatalf("Global Tree Anchor runtime verifier accepted role attribute %s", attribute)
		}
		if err := verify(ctx, runtimeDB); err != nil {
			t.Fatalf("Global Tree Anchor runtime verifier rejected least-privilege role after resetting %s: %v", attribute, err)
		}
	}
}

func assertTreeAnchorRuntimeRoleRejectsInheritedPublicTemporary(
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
		t.Fatalf("least-privilege Global Tree Anchor runtime role rejected after PUBLIC TEMPORARY revoke: %v", err)
	}
}

func assertTreeAnchorRuntimeRoleRejectsDatabasePrivileges(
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
