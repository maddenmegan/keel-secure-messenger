//go:build postgres

package recoverywitness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"example.org/keel/backend/internal/testpostgres"
	"example.org/keel/backend/internal/witnessmerkle"
	"github.com/lib/pq"
)

// TestSQLWitnessLifecycle runs only against an explicitly named, disposable
// loopback PostgreSQL database. CI uses this to exercise the dedicated Witness
// repository's locking, migration, restart, anchor and rollback behavior.
func TestSQLWitnessLifecycle(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("KEEL_TEST_DATABASE_URL"))
	if rawURL == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEEL_TEST_DATABASE_URL must be configured for PostgreSQL-tagged Witness integration tests")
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
		t.Fatalf("refusing integration tests against database %q; name must end in _test", databaseName)
	}
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(parsed.Hostname(), "localhost") {
		t.Fatalf("refusing integration tests against non-loopback database host %q", parsed.Hostname())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", rawURL)
	if err != nil {
		t.Fatalf("open PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(12)
	db.SetMaxIdleConns(6)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	if err := MigrateSQLWitness(ctx, db); err != nil {
		t.Fatalf("apply Witness schema: %v", err)
	}
	if err := MigrateSQLWitness(ctx, db); err != nil {
		t.Fatalf("Witness schema migration must be repeatable: %v", err)
	}
	if err := VerifySQLWitnessSchema(ctx, db); err != nil {
		t.Fatalf("verify freshly migrated Witness schema: %v", err)
	}
	if err := VerifySQLWitnessRuntimeRole(ctx, db); err == nil {
		t.Fatal("schema-owner/superuser connection was accepted as Witness runtime role")
	}

	// Exercise the issuer trust high-water mark and its independent append-only
	// history in the same dedicated Witness database. Two different version-3
	// heads racing from version 2 must not both become current.
	issuerTrustStore, err := NewSQLIssuerTrustStateStore(db)
	if err != nil {
		t.Fatal(err)
	}
	issuerID := randomWitnessTestID(t)
	trustWitnessID := "witness_trust_test_1"
	if err := issuerTrustStore.VerifyHistory(ctx, issuerID, trustWitnessID); err != nil {
		t.Fatalf("empty issuer trust history should verify: %v", err)
	}
	zeroTrustHead := IssuerTrustHead{}
	trustHead1 := IssuerTrustHead{Version: 1}
	trustHead1.Digest = sha256.Sum256([]byte("issuer trust bundle v1"))
	if err := issuerTrustStore.Advance(ctx, issuerID, trustWitnessID, zeroTrustHead, trustHead1); err != nil {
		t.Fatalf("advance issuer trust to v1: %v", err)
	}
	trustHead2 := IssuerTrustHead{Version: 2}
	trustHead2.Digest = sha256.Sum256([]byte("issuer trust bundle v2"))
	if err := issuerTrustStore.Advance(ctx, issuerID, trustWitnessID, trustHead1, trustHead2); err != nil {
		t.Fatalf("advance issuer trust to v2: %v", err)
	}
	if err := issuerTrustStore.VerifyHistory(ctx, issuerID, trustWitnessID); err != nil {
		t.Fatalf("issuer trust history after two rotations: %v", err)
	}
	trustHead3A := IssuerTrustHead{Version: 3}
	trustHead3A.Digest = sha256.Sum256([]byte("issuer trust bundle v3 candidate A"))
	trustHead3B := IssuerTrustHead{Version: 3}
	trustHead3B.Digest = sha256.Sum256([]byte("issuer trust bundle v3 candidate B"))
	trustStart := make(chan struct{})
	trustResults := make(chan error, 2)
	var trustWait sync.WaitGroup
	for _, candidate := range []IssuerTrustHead{trustHead3A, trustHead3B} {
		candidate := candidate
		trustWait.Add(1)
		go func() {
			defer trustWait.Done()
			<-trustStart
			trustResults <- issuerTrustStore.Advance(ctx, issuerID, trustWitnessID, trustHead2, candidate)
		}()
	}
	close(trustStart)
	trustWait.Wait()
	close(trustResults)
	trustSuccesses, trustConflicts := 0, 0
	for result := range trustResults {
		switch {
		case result == nil:
			trustSuccesses++
		case errors.Is(result, ErrIssuerTrustConflict):
			trustConflicts++
		default:
			t.Fatalf("unexpected concurrent issuer trust transition result: %v", result)
		}
	}
	if trustSuccesses != 1 || trustConflicts != 1 {
		t.Fatalf("concurrent issuer trust CAS successes=%d conflicts=%d, want 1 and 1", trustSuccesses, trustConflicts)
	}
	if err := issuerTrustStore.VerifyHistory(ctx, issuerID, trustWitnessID); err != nil {
		t.Fatalf("issuer trust history after concurrent CAS: %v", err)
	}
	currentTrustHead, err := issuerTrustStore.Load(ctx, issuerID, trustWitnessID)
	if err != nil {
		t.Fatalf("load current issuer trust head for verification lease: %v", err)
	}
	nextTrustHead := IssuerTrustHead{Version: currentTrustHead.Version + 1}
	nextTrustHead.Digest = sha256.Sum256([]byte("issuer trust head after verification lease"))
	leaseEntered := make(chan struct{})
	leaseRelease := make(chan struct{})
	leaseResult := make(chan error, 1)
	go func() {
		leaseResult <- issuerTrustStore.WithCurrentHead(ctx, issuerID, trustWitnessID, currentTrustHead, func() error {
			close(leaseEntered)
			<-leaseRelease
			return nil
		})
	}()
	select {
	case <-leaseEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("PostgreSQL verification lease did not become active")
	}
	advanceDone := make(chan error, 1)
	go func() {
		advanceDone <- issuerTrustStore.Advance(ctx, issuerID, trustWitnessID, currentTrustHead, nextTrustHead)
	}()
	select {
	case err := <-advanceDone:
		t.Fatalf("issuer trust rotation passed an active verification lease: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(leaseRelease)
	if err := <-leaseResult; err != nil {
		t.Fatalf("release PostgreSQL verification lease: %v", err)
	}
	select {
	case err := <-advanceDone:
		if err != nil {
			t.Fatalf("advance after verification lease release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("issuer trust transition remained blocked after verification lease release")
	}
	if _, err := db.ExecContext(ctx, `UPDATE public.keel_witness_issuer_trust_history SET bundle_digest=$3 WHERE issuer_id=$1 AND witness_id=$2 AND bundle_version=1`, issuerID, trustWitnessID, bytes.Repeat([]byte{0x77}, 32)); err == nil {
		t.Fatal("append-only issuer trust history accepted UPDATE")
	}

	now := time.Now().UTC().Truncate(time.Second)
	attestation, policy, issuerPrivate, rootPrivate := makeTestBootstrapAttestation(t, now)
	attestation.AccountID = randomWitnessTestID(t)
	attestation.BootstrapEventID = randomWitnessTestID(t)
	if err := SignBootstrapAttestation(&attestation, issuerPrivate); err != nil {
		t.Fatal(err)
	}
	if err := policy.Verify(attestation); err != nil {
		t.Fatalf("test bootstrap attestation invalid after account assignment: %v", err)
	}
	rootPublic, err := base64.RawURLEncoding.DecodeString(attestation.AccountRootSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	attestationDigest, err := BootstrapAttestationDigest(attestation)
	if err != nil {
		t.Fatal(err)
	}

	anchor := newTestMonotonicAnchor()
	// A stable test-only key keeps the single dedicated test log verifiable
	// across repeated runs. This deterministic key must never be used outside
	// this disposable integration fixture.
	witnessSeed := sha256.Sum256([]byte("KEEL SQL Witness integration fixture key; not for production"))
	witnessPrivate := ed25519.NewKeyFromSeed(witnessSeed[:])
	// The anchor key is deliberately independent from the Witness signing key.
	anchorSeed := sha256.Sum256([]byte("KEEL SQL Witness external tree-anchor fixture key; not for production"))
	anchorPrivate := ed25519.NewKeyFromSeed(anchorSeed[:])
	anchorPublic := append(ed25519.PublicKey(nil), anchorPrivate.Public().(ed25519.PublicKey)...)
	anchorKeyID := DeriveTransparencyAnchorKeyID(anchorPublic)
	logID := "witness_primary_1"
	treeAnchor, err := NewMemoryTransparencyTreeAnchor(logID, DeriveWitnessKeyID(witnessPrivate.Public().(ed25519.PublicKey)), witnessPrivate.Public().(ed25519.PublicKey), anchorPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	witness, err := NewSQLWitness(db, logID, witnessPrivate, anchor, treeAnchor, anchorPublic, anchorKeyID, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.Ready(ctx); err != nil {
		t.Fatalf("Witness should be ready after migration: %v", err)
	}

	// Exercise the exact least-privilege runtime grants used by cmd/witness.
	// The schema owner creates the role; the service role must not own tables,
	// run migrations, mutate immutable root identity, or use table-wide UPDATE.
	runtimeDB, cleanupRuntimeRole := createWitnessRuntimeRoleDB(t, ctx, db, rawURL)
	defer cleanupRuntimeRole()
	if err := VerifySQLWitnessSchema(ctx, runtimeDB); err != nil {
		t.Fatalf("runtime role cannot verify Witness schema: %v", err)
	}
	if err := VerifySQLWitnessRuntimeRole(ctx, runtimeDB); err != nil {
		t.Fatalf("least-privilege Witness runtime role rejected: %v", err)
	}
	assertRecoveryWitnessRuntimeRoleRejectsElevatedAttributes(t, ctx, db, runtimeDB, VerifySQLWitnessRuntimeRole)
	runtimeLock, err := AcquireSQLWitnessRuntimeLock(ctx, runtimeDB)
	if err != nil {
		t.Fatalf("acquire Witness runtime singleton lock: %v", err)
	}
	if _, err := AcquireSQLWitnessRuntimeLock(ctx, runtimeDB); err == nil {
		t.Fatal("second Witness process acquired an already-held singleton lock")
	}
	if err := runtimeLock.Check(ctx); err != nil {
		t.Fatalf("check Witness runtime singleton lock: %v", err)
	}
	if err := runtimeLock.Release(ctx); err != nil {
		t.Fatalf("release Witness runtime singleton lock: %v", err)
	}
	runtimeWitness, err := NewSQLWitness(runtimeDB, logID, witnessPrivate, anchor, treeAnchor, anchorPublic, anchorKeyID, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := runtimeWitness.Ready(ctx); err != nil {
		t.Fatalf("Witness readiness failed with documented least-privilege role: %v", err)
	}
	runtimeTrustStore, err := NewSQLIssuerTrustStateStore(runtimeDB)
	if err != nil {
		t.Fatal(err)
	}
	runtimeTrustHead, err := runtimeTrustStore.LoadAndVerifyHistory(ctx, issuerID, trustWitnessID)
	if err != nil {
		t.Fatalf("verify issuer trust history with runtime role: %v", err)
	}
	nextRuntimeTrustHead := IssuerTrustHead{Version: runtimeTrustHead.Version + 1}
	nextRuntimeTrustHead.Digest = sha256.Sum256([]byte("runtime-role issuer trust transition"))
	if err := runtimeTrustStore.Advance(ctx, issuerID, trustWitnessID, runtimeTrustHead, nextRuntimeTrustHead); err != nil {
		t.Fatalf("advance issuer trust with column-scoped runtime UPDATE: %v", err)
	}
	if err := runtimeTrustStore.WithCurrentHead(ctx, issuerID, trustWitnessID, nextRuntimeTrustHead, func() error { return nil }); err != nil {
		t.Fatalf("verify current issuer trust under runtime shared lease: %v", err)
	}

	// The current schema intentionally supports one log ID and signing key per
	// dedicated Witness database. A second binding must fail closed.
	otherLogAnchor, err := NewMemoryTransparencyTreeAnchor("witness_secondary_1", DeriveWitnessKeyID(witnessPrivate.Public().(ed25519.PublicKey)), witnessPrivate.Public().(ed25519.PublicKey), anchorPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	otherLogWitness, err := NewSQLWitness(db, "witness_secondary_1", witnessPrivate, anchor, otherLogAnchor, anchorPublic, anchorKeyID, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := otherLogWitness.Ready(ctx); !errors.Is(err, ErrWitnessInstanceMismatch) {
		t.Fatalf("second log ID on one Witness database = %v, want ErrWitnessInstanceMismatch", err)
	}
	otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKeyAnchor, err := NewMemoryTransparencyTreeAnchor(logID, DeriveWitnessKeyID(otherPublic), otherPublic, anchorPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	otherKeyWitness, err := NewSQLWitness(db, logID, otherPrivate, anchor, otherKeyAnchor, anchorPublic, anchorKeyID, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := otherKeyWitness.Ready(ctx); !errors.Is(err, ErrWitnessInstanceMismatch) {
		t.Fatalf("second signing key on one Witness database = %v, want ErrWitnessInstanceMismatch", err)
	}

	// Different accounts contend on the global Merkle state row. Event
	// sequence allocation and leaf-index allocation must retain the same order.
	const concurrentAccounts = 4
	registerStart := make(chan struct{})
	registerResults := make(chan error, concurrentAccounts)
	var registerWait sync.WaitGroup
	for i := 0; i < concurrentAccounts; i++ {
		accountID := randomWitnessTestID(t)
		eventID := randomWitnessTestID(t)
		rootPublic, _, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(fmt.Sprintf("parallel root registration %d", i)))
		registerWait.Add(1)
		go func(accountID, eventID string, root ed25519.PublicKey, attestation [32]byte) {
			defer registerWait.Done()
			<-registerStart
			registerResults <- witness.RegisterAccountRootAttestedContext(ctx, accountID, root, eventID, attestation)
		}(accountID, eventID, rootPublic, digest)
	}
	close(registerStart)
	registerWait.Wait()
	close(registerResults)
	for result := range registerResults {
		if result != nil {
			t.Fatalf("concurrent cross-account Witness registration failed: %v", result)
		}
	}
	orderedRows, err := db.QueryContext(ctx, `SELECT event_sequence FROM public.keel_witness_merkle_leaves WHERE log_id = $1 ORDER BY leaf_index`, logID)
	if err != nil {
		t.Fatal(err)
	}
	var previousSequence int64
	var orderedCount int64
	for orderedRows.Next() {
		var sequence int64
		if err := orderedRows.Scan(&sequence); err != nil {
			_ = orderedRows.Close()
			t.Fatal(err)
		}
		if sequence <= previousSequence {
			_ = orderedRows.Close()
			t.Fatalf("Merkle leaf order does not match increasing event sequence: %d after %d", sequence, previousSequence)
		}
		previousSequence = sequence
		orderedCount++
	}
	if err := orderedRows.Err(); err != nil {
		_ = orderedRows.Close()
		t.Fatal(err)
	}
	_ = orderedRows.Close()
	var persistedEventCount int64
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_events`).Scan(&persistedEventCount); err != nil {
		t.Fatal(err)
	}
	if orderedCount != persistedEventCount {
		t.Fatalf("Merkle leaf count=%d, Witness event count=%d", orderedCount, persistedEventCount)
	}

	// Witness events and their Merkle leaves are append-only; this disposable
	// integration database is intentionally not cleaned by deleting log rows.

	if err := runtimeWitness.RegisterAccountRootAttestedContext(ctx, attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, attestationDigest); err != nil {
		t.Fatalf("register account root with least-privilege runtime role: %v", err)
	}
	if err := witness.RegisterAccountRootAttestedContext(ctx, attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, attestationDigest); err != nil {
		t.Fatalf("exact root-registration retry through schema-owner fixture: %v", err)
	}
	if err := runtimeWitness.RegisterAccountRootAttestedContext(ctx, attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, attestationDigest); err != nil {
		t.Fatalf("exact root-registration retry with least-privilege runtime role: %v", err)
	}
	changedDigest := sha256.Sum256([]byte("different bootstrap attestation"))
	if err := witness.RegisterAccountRootAttestedContext(ctx, attestation.AccountID, ed25519.PublicKey(rootPublic), attestation.BootstrapEventID, changedDigest); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed bootstrap attestation should conflict, got %v", err)
	}

	payloadV1 := makeWitnessTestEnvelope(t, attestation.AccountID, 1, 0x21)
	signatureV1 := ed25519.Sign(rootPrivate, payloadV1)
	if err := runtimeWitness.AppendEnvelopeContext(ctx, attestation.AccountID, 1, payloadV1, signatureV1); err != nil {
		t.Fatalf("append envelope using only column-scoped account UPDATE: %v", err)
	}
	if _, err := runtimeDB.ExecContext(ctx, `UPDATE public.keel_witness_accounts SET root_public_key=$2 WHERE account_id=$1`, attestation.AccountID, bytes.Repeat([]byte{0x55}, ed25519.PublicKeySize)); err == nil {
		t.Fatal("Witness runtime role was able to replace immutable account root public key")
	}
	if _, err := runtimeDB.ExecContext(ctx, `DELETE FROM public.keel_witness_events`); err == nil {
		t.Fatal("Witness runtime role was able to delete append-only event history")
	}
	if err := witness.AppendEnvelopeContext(ctx, attestation.AccountID, 1, payloadV1, signatureV1); err != nil {
		t.Fatalf("append first envelope: %v", err)
	}
	badNonce := make([]byte, 32)
	badRequestSignature := make([]byte, ed25519.SignatureSize)
	if _, err := witness.LatestCheckpointContext(ctx, attestation.AccountID, badNonce, badRequestSignature); !errors.Is(err, ErrInvalid) {
		t.Fatalf("checkpoint with invalid root proof returned %v, want ErrInvalid", err)
	}
	if err := witness.AppendEnvelopeContext(ctx, attestation.AccountID, 1, payloadV1, signatureV1); err != nil {
		t.Fatalf("exact first-envelope retry: %v", err)
	}

	const writers = 8
	start := make(chan struct{})
	results := make(chan error, writers)
	var wait sync.WaitGroup
	for i := 0; i < writers; i++ {
		wait.Add(1)
		go func(marker byte) {
			defer wait.Done()
			<-start
			proposal := makeWitnessTestEnvelope(t, attestation.AccountID, 2, marker)
			results <- witness.AppendEnvelopeContext(ctx, attestation.AccountID, 2, proposal, ed25519.Sign(rootPrivate, proposal))
		}(byte(0x40 + i))
	}
	close(start)
	wait.Wait()
	close(results)
	successes, conflicts := 0, 0
	for result := range results {
		switch {
		case result == nil:
			successes++
		case errors.Is(result, ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent SQL Witness append result: %v", result)
		}
	}
	if successes != 1 || conflicts != writers-1 {
		t.Fatalf("concurrent next-version appends: successes=%d conflicts=%d", successes, conflicts)
	}

	// A second service instance must read the same durable head and obtain an
	// independently checked checkpoint after process-level reconstruction.
	restarted, err := NewSQLWitness(db, logID, witnessPrivate, anchor, treeAnchor, anchorPublic, anchorKeyID, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		t.Fatal(err)
	}
	checkpointRequestPayload, err := CheckpointRequestPayload(attestation.AccountID, clientNonce)
	if err != nil {
		t.Fatal(err)
	}
	checkpointRequestSignature := ed25519.Sign(rootPrivate, checkpointRequestPayload)
	checkpoint, err := restarted.LatestCheckpointContext(ctx, attestation.AccountID, clientNonce, checkpointRequestSignature)
	if err != nil {
		t.Fatalf("checkpoint after service reconstruction: %v", err)
	}
	var latestDigest [32]byte
	var latestDigestBytes []byte
	if err := db.QueryRowContext(ctx, `SELECT last_payload_digest FROM public.keel_witness_accounts WHERE account_id = $1`, attestation.AccountID).Scan(&latestDigestBytes); err != nil {
		t.Fatal(err)
	}
	copy(latestDigest[:], latestDigestBytes)
	if err := VerifyCheckpoint(checkpoint, restarted.PublicKey(), logID, attestation.AccountID, 2, latestDigest, ed25519.PublicKey(rootPublic), clientNonce, now); err != nil {
		t.Fatalf("checkpoint verification: %v", err)
	}

	// The same SQL transactions that persisted the root/envelope events must
	// also have persisted signed Merkle heads and independently verifiable proofs.
	treeHead, err := restarted.LatestTreeHeadContext(ctx)
	if err != nil {
		t.Fatalf("read persisted Merkle tree head: %v", err)
	}
	if treeHead.TreeSize < 3 {
		t.Fatalf("Merkle tree contains only %d leaves, want root registration + two envelope events", treeHead.TreeSize)
	}
	if err := witnessmerkle.VerifyTreeHead(treeHead, restarted.PublicKey(), logID, DeriveWitnessKeyID(restarted.PublicKey()), now, 0); err != nil {
		t.Fatalf("persisted Merkle tree head failed signature verification: %v", err)
	}
	treeHeadNonce := bytes.Repeat([]byte{0x61}, 32)
	clientHead, err := restarted.LatestTreeHeadForClientContext(ctx, treeHeadNonce)
	if err != nil {
		t.Fatalf("issue nonce-bound tree-head receipt: %v", err)
	}
	if err := VerifyTreeAnchorReceiptMatchesHeadForNonce(clientHead.AnchorReceipt, clientHead.TreeHead,
		anchorPublic, anchorKeyID, restarted.PublicKey(), treeHeadNonce, now); err != nil {
		t.Fatalf("nonce-bound tree-head receipt failed independent verification: %v", err)
	}
	wrongClientNonce := bytes.Repeat([]byte{0x62}, 32)
	if err := VerifyTreeAnchorReceiptMatchesHeadForNonce(clientHead.AnchorReceipt, clientHead.TreeHead,
		anchorPublic, anchorKeyID, restarted.PublicKey(), wrongClientNonce, now); err == nil {
		t.Fatal("SQL Witness returned a receipt that verifies for a different challenge nonce")
	}
	for _, index := range []uint64{0, treeHead.TreeSize - 1} {
		proof, err := restarted.InclusionProofContext(ctx, treeHead.TreeSize, index)
		if err != nil {
			t.Fatalf("inclusion proof for leaf %d: %v", index, err)
		}
		if !witnessmerkle.VerifyInclusion(proof.LeafHash, index, treeHead.TreeSize, proof.Proof, treeHead.RootHash) {
			t.Fatalf("persisted inclusion proof for leaf %d did not verify", index)
		}
	}
	for _, oldSize := range []uint64{0, 1, treeHead.TreeSize - 1} {
		proof, err := restarted.ConsistencyProofContext(ctx, oldSize, treeHead.TreeSize)
		if err != nil {
			t.Fatalf("consistency proof from %d to %d: %v", oldSize, treeHead.TreeSize, err)
		}
		if !witnessmerkle.VerifyConsistency(oldSize, treeHead.TreeSize, proof.OldRoot, treeHead.RootHash, proof.Proof) {
			t.Fatalf("persisted consistency proof from %d to %d did not verify", oldSize, treeHead.TreeSize)
		}
	}
	// A database state restored to an earlier tree size must fail closed even
	// when a previously signed, newer head still exists in the append-only table.
	olderSize := treeHead.TreeSize - 1
	olderHead, err := restarted.merkle.TreeHeadAt(ctx, olderSize)
	if err != nil {
		t.Fatalf("read older signed tree head: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE public.keel_witness_merkle_state SET tree_size = $2, root_hash = $3 WHERE log_id = $1`, logID, int64(olderSize), olderHead.RootHash[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.LatestTreeHeadContext(ctx); err == nil {
		t.Fatal("rolled-back Merkle state was accepted")
	}
	if _, err := db.ExecContext(ctx, `UPDATE public.keel_witness_merkle_state SET tree_size = $2, root_hash = $3 WHERE log_id = $1`, logID, int64(treeHead.TreeSize), treeHead.RootHash[:]); err != nil {
		t.Fatal(err)
	}

	// Simulate restoring the Witness database to an older signed state. The
	// independent anchor must detect the mismatch and stop checkpoint issuance.
	if _, err := db.ExecContext(ctx, `UPDATE public.keel_witness_accounts
		SET last_envelope_version = 1, last_payload_digest = $2 WHERE account_id = $1`, attestation.AccountID, sha256Bytes(payloadV1)); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.LatestCheckpointContext(ctx, attestation.AccountID, clientNonce, checkpointRequestSignature); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("checkpoint after simulated database rollback = %v, want ErrAnchorMismatch", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE public.keel_witness_accounts
		SET last_envelope_version = 2, last_payload_digest = $2 WHERE account_id = $1`, attestation.AccountID, latestDigest[:]); err != nil {
		t.Fatal(err)
	}

	// A failed anchor append occurs after the SQL transaction commits. A retry
	// of the exact same version reconciles the anchor; no checkpoint is issued
	// while the independent anchor remains behind.
	anchor.setAdvanceFailure(true)
	payloadV3 := makeWitnessTestEnvelope(t, attestation.AccountID, 3, 0x73)
	if err := restarted.AppendEnvelopeContext(ctx, attestation.AccountID, 3, payloadV3, ed25519.Sign(rootPrivate, payloadV3)); !errors.Is(err, ErrAnchorUnavailable) {
		t.Fatalf("anchor outage during append = %v, want ErrAnchorUnavailable", err)
	}
	if _, err := restarted.LatestCheckpointContext(ctx, attestation.AccountID, clientNonce, checkpointRequestSignature); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("checkpoint while anchor is behind = %v, want ErrAnchorMismatch", err)
	}
	anchor.setAdvanceFailure(false)
	if err := restarted.AppendEnvelopeContext(ctx, attestation.AccountID, 3, payloadV3, ed25519.Sign(rootPrivate, payloadV3)); err != nil {
		t.Fatalf("idempotent append retry should reconcile external anchor: %v", err)
	}
	if _, err := restarted.LatestCheckpointContext(ctx, attestation.AccountID, clientNonce, checkpointRequestSignature); err != nil {
		t.Fatalf("checkpoint after anchor reconciliation: %v", err)
	}

	// Exercise the legacy-history backfill across more than one bounded batch.
	// A fresh anchor models a Witness deployment that is bringing an existing
	// v1 database under a newly provisioned independent global anchor.
	backfillAccountID := randomWitnessTestID(t)
	backfillBootstrapID := randomWitnessTestID(t)
	backfillRootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backfillAttestation := sha256.Sum256([]byte("large legacy backfill test attestation"))
	const legacyEnvelopeEvents = witnessMerkleBackfillBatchSize + 7
	backfillTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var finalBackfillDigest [32]byte
	for version := 1; version <= legacyEnvelopeEvents; version++ {
		finalBackfillDigest = sha256.Sum256([]byte(fmt.Sprintf("legacy envelope %d", version)))
		if version == 1 {
			if _, err := backfillTx.ExecContext(ctx, `INSERT INTO public.keel_witness_accounts
				(account_id, root_public_key, bootstrap_event_id, attestation_digest, last_envelope_version, last_payload_digest)
				VALUES ($1, $2, $3, $4, 0, NULL)`, backfillAccountID, []byte(backfillRootPublic), backfillBootstrapID, backfillAttestation[:]); err != nil {
				_ = backfillTx.Rollback()
				t.Fatalf("insert legacy backfill account: %v", err)
			}
			if _, err := backfillTx.ExecContext(ctx, `INSERT INTO public.keel_witness_events
				(event_type, account_id, bootstrap_event_id, attestation_digest)
				VALUES ('account_root_registered', $1, $2, $3)`, backfillAccountID, backfillBootstrapID, backfillAttestation[:]); err != nil {
				_ = backfillTx.Rollback()
				t.Fatalf("insert legacy root-registration event: %v", err)
			}
		}
		if _, err := backfillTx.ExecContext(ctx, `INSERT INTO public.keel_witness_events
			(event_type, account_id, envelope_version, payload_digest)
			VALUES ('envelope_appended', $1, $2, $3)`, backfillAccountID, version, finalBackfillDigest[:]); err != nil {
			_ = backfillTx.Rollback()
			t.Fatalf("insert legacy envelope event %d: %v", version, err)
		}
	}
	if _, err := backfillTx.ExecContext(ctx, `UPDATE public.keel_witness_accounts
		SET last_envelope_version = $2, last_payload_digest = $3 WHERE account_id = $1`,
		backfillAccountID, legacyEnvelopeEvents, finalBackfillDigest[:]); err != nil {
		_ = backfillTx.Rollback()
		t.Fatalf("update legacy backfill account head: %v", err)
	}
	emptyRoot := witnessmerkle.EmptyRoot()
	if _, err := backfillTx.ExecContext(ctx, `DELETE FROM public.keel_witness_merkle_heads`); err != nil {
		_ = backfillTx.Rollback()
		t.Fatalf("clear historical tree heads for backfill fixture: %v", err)
	}
	if _, err := backfillTx.ExecContext(ctx, `DELETE FROM public.keel_witness_merkle_leaves`); err != nil {
		_ = backfillTx.Rollback()
		t.Fatalf("clear historical leaves for backfill fixture: %v", err)
	}
	if _, err := backfillTx.ExecContext(ctx, `DELETE FROM public.keel_witness_merkle_nodes`); err != nil {
		_ = backfillTx.Rollback()
		t.Fatalf("clear historical nodes for backfill fixture: %v", err)
	}
	if _, err := backfillTx.ExecContext(ctx, `DELETE FROM public.keel_witness_merkle_frontier`); err != nil {
		_ = backfillTx.Rollback()
		t.Fatalf("clear historical frontier for backfill fixture: %v", err)
	}
	if _, err := backfillTx.ExecContext(ctx, `UPDATE public.keel_witness_merkle_state
		SET tree_size = 0, root_hash = $2, updated_at = now() WHERE log_id = $1`, logID, emptyRoot[:]); err != nil {
		_ = backfillTx.Rollback()
		t.Fatalf("reset Merkle state for legacy backfill fixture: %v", err)
	}
	if err := backfillTx.Commit(); err != nil {
		t.Fatalf("commit legacy history fixture: %v", err)
	}
	freshTreeAnchor, err := NewMemoryTransparencyTreeAnchor(logID, DeriveWitnessKeyID(witnessPrivate.Public().(ed25519.PublicKey)), witnessPrivate.Public().(ed25519.PublicKey), anchorPrivate, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	backfillWitness, err := NewSQLWitness(db, logID, witnessPrivate, anchor, freshTreeAnchor, anchorPublic, anchorKeyID, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := backfillWitness.ensureMerkleBackfill(ctx); err != nil {
		t.Fatalf("backfill legacy Witness history in bounded batches: %v", err)
	}
	backfilledHead, err := backfillWitness.LatestTreeHeadContext(ctx)
	if err != nil {
		t.Fatalf("publish backfilled Witness tree head: %v", err)
	}
	if backfilledHead.TreeSize <= witnessMerkleBackfillBatchSize {
		t.Fatalf("backfilled tree size=%d, want more than one batch (%d)", backfilledHead.TreeSize, witnessMerkleBackfillBatchSize)
	}
	if _, err := backfillWitness.InclusionProofContext(ctx, backfilledHead.TreeSize, backfilledHead.TreeSize-1); err != nil {
		t.Fatalf("verify inclusion proof after multi-batch backfill: %v", err)
	}

	// Simulate restoration of a complete older database snapshot by truncating
	// every local Witness table while deliberately preserving the independent
	// global tree-head anchor. Recreated empty SQL state must not be accepted.
	if _, err := db.ExecContext(ctx, `TRUNCATE TABLE
		public.keel_witness_merkle_leaves,
		public.keel_witness_merkle_nodes,
		public.keel_witness_merkle_frontier,
		public.keel_witness_merkle_heads,
		public.keel_witness_merkle_state,
		public.keel_witness_events,
		public.keel_witness_accounts CASCADE`); err != nil {
		t.Fatalf("simulate complete old Witness database restore: %v", err)
	}
	if err := restarted.Ready(ctx); !errors.Is(err, ErrAnchorMismatch) {
		t.Fatalf("complete local database rollback = %v, want ErrAnchorMismatch", err)
	}
}

func createWitnessRuntimeRoleDB(t *testing.T, ctx context.Context, ownerDB *sql.DB, rawURL string) (*sql.DB, func()) {
	t.Helper()
	roleBytes := make([]byte, 8)
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(roleBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal("parse PostgreSQL test URL for runtime role")
	}
	databaseName := strings.TrimPrefix(path.Clean(parsed.Path), "/")
	quotedDatabase := pq.QuoteIdentifier(databaseName)
	roleName := fmt.Sprintf("keel_wit_rt_%x", roleBytes)
	quotedRole := pq.QuoteIdentifier(roleName)
	// Reproduce PostgreSQL's common default explicitly while preserving the
	// database's original PUBLIC ACL for cleanup after the integration test.
	if err := testpostgres.PreservePublicDatabasePrivileges(t, ownerDB, databaseName, "TEMPORARY"); err != nil {
		t.Fatalf("preserve original PUBLIC TEMPORARY ACL before Witness fixture: %v", err)
	}
	if err := testpostgres.SetPublicDatabasePrivilege(ctx, ownerDB, databaseName, "TEMPORARY", true); err != nil {
		t.Fatalf("grant test fixture PostgreSQL-default PUBLIC TEMPORARY privilege: %v", err)
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	if _, err := ownerDB.ExecContext(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS", quotedRole, password)); err != nil {
		t.Fatalf("create Witness runtime test role (integration database must permit CREATEROLE): %v", err)
	}
	cleanup := func() {
		_, _ = ownerDB.ExecContext(context.Background(), fmt.Sprintf("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %s", roleName))
		_, _ = ownerDB.ExecContext(context.Background(), fmt.Sprintf("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM %s", roleName))
		_, _ = ownerDB.ExecContext(context.Background(), fmt.Sprintf("DROP OWNED BY %s", roleName))
		_, _ = ownerDB.ExecContext(context.Background(), fmt.Sprintf("DROP ROLE IF EXISTS %s", roleName))
	}
	grants := []string{
		fmt.Sprintf("GRANT USAGE ON SCHEMA public TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_accounts TO %s", roleName),
		fmt.Sprintf("GRANT UPDATE (last_envelope_version,last_payload_digest,updated_at) ON TABLE public.keel_witness_accounts TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_events TO %s", roleName),
		fmt.Sprintf("GRANT USAGE ON SEQUENCE public.keel_witness_events_event_sequence_seq TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_state TO %s", roleName),
		fmt.Sprintf("GRANT UPDATE (tree_size,root_hash,updated_at) ON TABLE public.keel_witness_merkle_state TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_leaves TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_nodes TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT, DELETE ON TABLE public.keel_witness_merkle_frontier TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_merkle_heads TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_instance TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_issuer_trust_state TO %s", roleName),
		fmt.Sprintf("GRANT UPDATE (bundle_version,bundle_digest,updated_at) ON TABLE public.keel_witness_issuer_trust_state TO %s", roleName),
		fmt.Sprintf("GRANT SELECT, INSERT ON TABLE public.keel_witness_issuer_trust_history TO %s", roleName),
		fmt.Sprintf("GRANT SELECT ON TABLE public.keel_witness_schema_migrations TO %s", roleName),
	}
	for _, grant := range grants {
		if _, err := ownerDB.ExecContext(ctx, grant); err != nil {
			cleanup()
			t.Fatalf("grant Witness runtime test privilege %q: %v", grant, err)
		}
	}
	parsed.User = url.UserPassword(roleName, password)
	runtimeDB, err := sql.Open("postgres", parsed.String())
	if err != nil {
		cleanup()
		t.Fatalf("open Witness runtime test role: %v", err)
	}
	runtimeDB.SetMaxOpenConns(8)
	runtimeDB.SetMaxIdleConns(4)
	if err := runtimeDB.PingContext(ctx); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("connect with Witness runtime role: %v", err)
	}
	var temporaryPrivilege bool
	if err := runtimeDB.QueryRowContext(ctx, `SELECT has_database_privilege(current_user,current_database(),'TEMPORARY')`).Scan(&temporaryPrivilege); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("inspect inherited Witness runtime TEMPORARY privilege: %v", err)
	}
	if !temporaryPrivilege {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatal("Witness runtime role did not inherit the fixture's PUBLIC TEMPORARY privilege")
	}
	if err := VerifySQLWitnessRuntimeRole(ctx, runtimeDB); err == nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatal("Witness runtime verifier accepted TEMPORARY inherited from PUBLIC")
	}
	if err := testpostgres.SetPublicDatabasePrivilege(ctx, ownerDB, databaseName, "TEMPORARY", false); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("revoke inherited PUBLIC TEMPORARY privilege: %v", err)
	}
	if err := runtimeDB.QueryRowContext(ctx, `SELECT has_database_privilege(current_user,current_database(),'TEMPORARY')`).Scan(&temporaryPrivilege); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("recheck Witness runtime TEMPORARY privilege after PUBLIC revoke: %v", err)
	}
	if temporaryPrivilege {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatal("Witness runtime role still has TEMPORARY after PUBLIC revocation")
	}
	if err := VerifySQLWitnessRuntimeRole(ctx, runtimeDB); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("least-privilege runtime role rejected after PUBLIC TEMPORARY revocation: %v", err)
	}
	if _, err := ownerDB.ExecContext(ctx, "GRANT TEMPORARY ON DATABASE "+quotedDatabase+" TO "+quotedRole); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("grant test-only direct TEMPORARY privilege: %v", err)
	}
	if err := VerifySQLWitnessRuntimeRole(ctx, runtimeDB); err == nil {
		_, _ = ownerDB.ExecContext(context.Background(), "REVOKE TEMPORARY ON DATABASE "+quotedDatabase+" FROM "+quotedRole)
		_ = runtimeDB.Close()
		cleanup()
		t.Fatal("Witness runtime verifier accepted a direct TEMPORARY grant")
	}
	if _, err := ownerDB.ExecContext(ctx, "REVOKE TEMPORARY ON DATABASE "+quotedDatabase+" FROM "+quotedRole); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("revoke test-only direct TEMPORARY privilege: %v", err)
	}
	if err := VerifySQLWitnessRuntimeRole(ctx, runtimeDB); err != nil {
		_ = runtimeDB.Close()
		cleanup()
		t.Fatalf("least-privilege runtime role rejected after direct TEMPORARY revocation: %v", err)
	}
	return runtimeDB, func() {
		_ = runtimeDB.Close()
		cleanup()
	}
}

func randomWitnessTestID(t *testing.T) string {
	t.Helper()
	value := make([]byte, 18)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return "test_" + base64.RawURLEncoding.EncodeToString(value)
}

func makeWitnessTestEnvelope(t *testing.T, accountID string, version uint64, marker byte) []byte {
	t.Helper()
	ciphertext := bytes.Repeat([]byte{marker}, 89)
	ciphertextDigest := sha256.Sum256(ciphertext)
	kdf := []byte(`{"format_version":1,"hkdf_info":"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1"}`)
	salt := bytes.Repeat([]byte{marker ^ 0x11}, 32)
	nonce := bytes.Repeat([]byte{marker ^ 0x22}, 12)
	return []byte(fmt.Sprintf("KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\n%s\n%d\nAES-256-GCM\nHKDF-SHA-256\n%s\n%s\n%s\n%s",
		accountID, version,
		base64.RawURLEncoding.EncodeToString(kdf),
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(ciphertextDigest[:])))
}

func sha256Bytes(value []byte) []byte {
	digest := sha256.Sum256(value)
	return digest[:]
}

type testAnchorEntry struct {
	rootPublicKey ed25519.PublicKey
	eventID       string
	attestation   [32]byte
	version       uint64
	payloadDigest [32]byte
}

type testMonotonicAnchor struct {
	mu          sync.Mutex
	entries     map[string]testAnchorEntry
	failReady   bool
	failAdvance bool
	failVerify  bool
}

func newTestMonotonicAnchor() *testMonotonicAnchor {
	return &testMonotonicAnchor{entries: make(map[string]testAnchorEntry)}
}

func (a *testMonotonicAnchor) Ready(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failReady {
		return ErrAnchorUnavailable
	}
	return nil
}

func (a *testMonotonicAnchor) RegisterRoot(_ context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestation [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failReady {
		return ErrAnchorUnavailable
	}
	if existing, ok := a.entries[accountID]; ok {
		if string(existing.rootPublicKey) == string(rootPublicKey) && existing.eventID == eventID && existing.attestation == attestation {
			return nil
		}
		return ErrConflict
	}
	for existingAccount, entry := range a.entries {
		if entry.eventID == eventID && existingAccount != accountID {
			return ErrConflict
		}
	}
	a.entries[accountID] = testAnchorEntry{rootPublicKey: append(ed25519.PublicKey(nil), rootPublicKey...), eventID: eventID, attestation: attestation}
	return nil
}

func (a *testMonotonicAnchor) AdvanceHead(_ context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestation [32]byte, version uint64, digest [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failReady || a.failAdvance {
		return ErrAnchorUnavailable
	}
	entry, ok := a.entries[accountID]
	if !ok || string(entry.rootPublicKey) != string(rootPublicKey) || entry.eventID != eventID || entry.attestation != attestation {
		return ErrAnchorMismatch
	}
	if entry.version == version {
		if entry.payloadDigest == digest {
			return nil
		}
		return ErrConflict
	}
	if version != entry.version+1 {
		return ErrRollback
	}
	entry.version = version
	entry.payloadDigest = digest
	a.entries[accountID] = entry
	return nil
}

func (a *testMonotonicAnchor) VerifyHead(_ context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestation [32]byte, version uint64, digest [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failReady || a.failVerify {
		return ErrAnchorUnavailable
	}
	entry, ok := a.entries[accountID]
	if !ok || string(entry.rootPublicKey) != string(rootPublicKey) || entry.eventID != eventID || entry.attestation != attestation || entry.version != version || entry.payloadDigest != digest {
		return ErrAnchorMismatch
	}
	return nil
}

func (a *testMonotonicAnchor) setAdvanceFailure(value bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failAdvance = value
}

func assertRecoveryWitnessRuntimeRoleRejectsElevatedAttributes(
	t *testing.T, ctx context.Context, adminDB, runtimeDB *sql.DB, verify func(context.Context, *sql.DB) error,
) {
	t.Helper()
	var roleName string
	if err := runtimeDB.QueryRowContext(ctx, `SELECT current_user`).Scan(&roleName); err != nil {
		t.Fatalf("read Witness runtime role name for privilege regression tests: %v", err)
	}
	quotedRole := pq.QuoteIdentifier(roleName)
	attributes := []string{"SUPERUSER", "CREATEROLE", "CREATEDB", "REPLICATION", "BYPASSRLS"}
	for _, attribute := range attributes {
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" "+attribute); err != nil {
			t.Fatalf("temporarily enable Witness runtime role attribute %s: %v (the disposable integration database administrator must be a superuser)", attribute, err)
		}
		verifyErr := verify(ctx, runtimeDB)
		if _, err := adminDB.ExecContext(ctx, "ALTER ROLE "+quotedRole+" NO"+attribute); err != nil {
			t.Fatalf("reset Witness runtime role attribute %s after negative test: %v", attribute, err)
		}
		if verifyErr == nil {
			t.Fatalf("Witness runtime verifier accepted role attribute %s", attribute)
		}
		if err := verify(ctx, runtimeDB); err != nil {
			t.Fatalf("Witness runtime verifier rejected least-privilege role after resetting %s: %v", attribute, err)
		}
	}
}
