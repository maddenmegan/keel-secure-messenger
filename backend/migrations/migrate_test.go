package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
)

func TestSplitSQLStatementsRespectsLexicalBoundaries(t *testing.T) {
	script := `-- header; ignored
CREATE TABLE demo (value text DEFAULT 'semi;colon', quoted text DEFAULT 'it''s fine');
/* outer ; /* nested ; */ still comment */
INSERT INTO demo(value) VALUES ($tag$inside; dollar$tag$);
INSERT INTO demo(value) VALUES ("semi;identifier");`
	statements, err := splitSQLStatements(script)
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 3 {
		t.Fatalf("expected 3 statements, got %d: %#v", len(statements), statements)
	}
	for i, statement := range statements {
		if strings.TrimSpace(statement) == "" {
			t.Fatalf("statement %d is empty", i)
		}
	}
}

func TestSplitSQLStatementsRejectsUnterminatedTokens(t *testing.T) {
	for _, script := range []string{"SELECT 'unfinished", `SELECT "unfinished`, "SELECT /* unfinished", "SELECT $tag$unfinished"} {
		if _, err := splitSQLStatements(script); err == nil {
			t.Errorf("expected parse error for %q", script)
		}
	}
}

func TestEmbeddedMigrationsAreOrderedAndParse(t *testing.T) {
	items, err := readMigrations(embedded)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) < 6 {
		t.Fatalf("expected initial, archive, recovery, username uniqueness, account-root and recovery-signature migrations, got %d", len(items))
	}
	for i, item := range items {
		if i > 0 && items[i-1].version >= item.version {
			t.Fatalf("migrations are not ordered: %d then %d", items[i-1].version, item.version)
		}
		statements, err := splitSQLStatements(item.body)
		if err != nil {
			t.Fatalf("%s: %v", item.name, err)
		}
		if len(statements) == 0 {
			t.Fatalf("%s contains no statements", item.name)
		}
	}
}

func TestRecoveryEnvelopeSignatureMigrationConvertsLegacyJSONBAndAddsRootSignature(t *testing.T) {
	data, err := fs.ReadFile(embedded, "006_recovery_envelope_signatures.sql")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	for _, required := range []string{
		"DROP CONSTRAINT account_recovery_envelopes_kdf_parameters_check",
		"ALTER COLUMN kdf_parameters TYPE bytea",
		"USING convert_to(kdf_parameters::text, 'UTF8')",
		"IMPORTANT: existing JSONB rows were already normalized",
		"NOT the original",
		"ADD COLUMN root_signature bytea",
		"octet_length(root_signature) = 64",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("recovery envelope migration missing required operation %q", required)
		}
	}
	if strings.Contains(strings.ToUpper(script), "DROP TABLE") || strings.Contains(strings.ToUpper(script), "TRUNCATE") {
		t.Fatal("recovery envelope signature migration must not discard existing recovery rows")
	}
	statements, err := splitSQLStatements(script)
	if err != nil || len(statements) != 5 {
		t.Fatalf("expected five valid migration statements, got %d, err=%v", len(statements), err)
	}
}

func TestReadMigrationsRejectsDuplicateVersions(t *testing.T) {
	files := fstest.MapFS{
		"001_first.sql":  &fstest.MapFile{Data: []byte("SELECT 1;")},
		"001_second.sql": &fstest.MapFile{Data: []byte("SELECT 2;")},
	}
	if _, err := readMigrations(files); err == nil {
		t.Fatal("expected duplicate migration version error")
	}
}

func TestApplyFSRunsEachMigrationInsideOneTransaction(t *testing.T) {
	files := fstest.MapFS{"001_demo.sql": &fstest.MapFile{Data: []byte("-- demo; comment\nCREATE TABLE demo(id bigint);\nINSERT INTO demo VALUES (1);\n")}}
	db, state := openMigrationDB(t,
		migrationExpectation{kind: "exec", contains: "pg_advisory_xact_lock", affected: 1},
		migrationExpectation{kind: "exec", contains: "CREATE TABLE IF NOT EXISTS keel_schema_migrations", affected: 1},
		migrationExpectation{kind: "query", contains: "SELECT version, name, sha256 FROM keel_schema_migrations ORDER BY version", rows: nil},
		migrationExpectation{kind: "exec", contains: "CREATE TABLE demo", affected: 1},
		migrationExpectation{kind: "exec", contains: "INSERT INTO demo", affected: 1},
		migrationExpectation{kind: "exec", contains: "INSERT INTO keel_schema_migrations", affected: 1},
	)
	if err := ApplyFS(context.Background(), db, files); err != nil {
		t.Fatal(err)
	}
	if !state.committed {
		t.Fatal("migration transaction was not committed")
	}
	if state.index != len(state.expectations) {
		t.Fatalf("unused expectations: %d of %d", state.index, len(state.expectations))
	}
}

func TestApplyFSRejectsChangedAppliedMigration(t *testing.T) {
	files := fstest.MapFS{"001_demo.sql": &fstest.MapFile{Data: []byte("CREATE TABLE demo(id bigint);")}}
	oldHash := make([]byte, 32)
	oldHash[0] = 99
	db, state := openMigrationDB(t,
		migrationExpectation{kind: "exec", contains: "pg_advisory_xact_lock", affected: 1},
		migrationExpectation{kind: "exec", contains: "CREATE TABLE IF NOT EXISTS keel_schema_migrations", affected: 1},
		migrationExpectation{kind: "query", contains: "SELECT version, name, sha256 FROM keel_schema_migrations ORDER BY version", rows: [][]driver.Value{{int64(1), "001_demo.sql", oldHash}}},
	)
	err := ApplyFS(context.Background(), db, files)
	if err == nil || !strings.Contains(err.Error(), "changed after application") {
		t.Fatalf("expected immutable migration failure, got %v", err)
	}
	if state.committed || !state.rolledBack {
		t.Fatalf("expected rollback after checksum mismatch: %+v", state)
	}
}

func TestApplyFSRejectsAppliedMigrationMissingFromBinary(t *testing.T) {
	files := fstest.MapFS{"001_demo.sql": &fstest.MapFile{Data: []byte("CREATE TABLE demo(id bigint);")}}
	knownHash := sha256.Sum256([]byte("CREATE TABLE demo(id bigint);"))
	removedHash := make([]byte, 32)
	removedHash[0] = 0x42
	db, state := openMigrationDB(t,
		migrationExpectation{kind: "exec", contains: "pg_advisory_xact_lock", affected: 1},
		migrationExpectation{kind: "exec", contains: "CREATE TABLE IF NOT EXISTS keel_schema_migrations", affected: 1},
		migrationExpectation{kind: "query", contains: "SELECT version, name, sha256 FROM keel_schema_migrations ORDER BY version", rows: [][]driver.Value{
			{int64(1), "001_demo.sql", knownHash[:]},
			{int64(2), "002_removed.sql", removedHash},
		}},
	)
	err := ApplyFS(context.Background(), db, files)
	if err == nil || !strings.Contains(err.Error(), "does not contain it") {
		t.Fatalf("expected missing historical migration failure, got %v", err)
	}
	if state.committed || !state.rolledBack {
		t.Fatalf("expected transaction rollback after missing migration: %+v", state)
	}
}

func TestApplyFSRejectsMigrationHistoryGap(t *testing.T) {
	first := []byte("CREATE TABLE first_table(id bigint);")
	second := []byte("CREATE TABLE second_table(id bigint);")
	third := []byte("CREATE TABLE third_table(id bigint);")
	files := fstest.MapFS{
		"001_first.sql":  &fstest.MapFile{Data: first},
		"002_second.sql": &fstest.MapFile{Data: second},
		"003_third.sql":  &fstest.MapFile{Data: third},
	}
	hash1 := sha256.Sum256(first)
	hash3 := sha256.Sum256(third)
	db, state := openMigrationDB(t,
		migrationExpectation{kind: "exec", contains: "pg_advisory_xact_lock", affected: 1},
		migrationExpectation{kind: "exec", contains: "CREATE TABLE IF NOT EXISTS keel_schema_migrations", affected: 1},
		migrationExpectation{kind: "query", contains: "SELECT version, name, sha256 FROM keel_schema_migrations ORDER BY version", rows: [][]driver.Value{
			{int64(1), "001_first.sql", hash1[:]},
			{int64(3), "003_third.sql", hash3[:]},
		}},
	)
	err := ApplyFS(context.Background(), db, files)
	if err == nil || !strings.Contains(err.Error(), "history has a gap") {
		t.Fatalf("expected migration history gap failure, got %v", err)
	}
	if state.committed || !state.rolledBack {
		t.Fatalf("expected transaction rollback after migration history gap: %+v", state)
	}
}

// Tiny scripted database/sql driver used to validate migration transaction
// behavior without pretending to be a PostgreSQL server.
type migrationExpectation struct {
	kind     string
	contains string
	rows     [][]driver.Value
	affected int64
}
type migrationState struct {
	expectations []migrationExpectation
	index        int
	committed    bool
	rolledBack   bool
}
type migrationDriver struct{ state *migrationState }
type migrationConn struct{ state *migrationState }
type migrationTx struct{ state *migrationState }
type migrationRows struct {
	rows  [][]driver.Value
	index int
}

var migrationDriverID atomic.Uint64

func openMigrationDB(t *testing.T, expectations ...migrationExpectation) (*sql.DB, *migrationState) {
	t.Helper()
	state := &migrationState{expectations: expectations}
	name := fmt.Sprintf("keel-migration-test-%d", migrationDriverID.Add(1))
	sql.Register(name, migrationDriver{state})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db, state
}
func (d migrationDriver) Open(string) (driver.Conn, error) { return &migrationConn{d.state}, nil }
func (c *migrationConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("Prepare not supported")
}
func (c *migrationConn) Close() error              { return nil }
func (c *migrationConn) Begin() (driver.Tx, error) { return &migrationTx{c.state}, nil }
func (c *migrationConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &migrationTx{c.state}, nil
}
func (c *migrationConn) next(kind, query string) (migrationExpectation, error) {
	if c.state.index >= len(c.state.expectations) {
		return migrationExpectation{}, fmt.Errorf("unexpected %s %s", kind, query)
	}
	e := c.state.expectations[c.state.index]
	c.state.index++
	if e.kind != kind || !strings.Contains(strings.Join(strings.Fields(query), " "), strings.Join(strings.Fields(e.contains), " ")) {
		return migrationExpectation{}, fmt.Errorf("expected %s %q, received %s %q", e.kind, e.contains, kind, query)
	}
	return e, nil
}
func (c *migrationConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	e, err := c.next("exec", query)
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(e.affected), nil
}
func (c *migrationConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	e, err := c.next("query", query)
	if err != nil {
		return nil, err
	}
	return &migrationRows{rows: e.rows}, nil
}
func (r *migrationRows) Columns() []string { return []string{"version", "name", "sha256"} }
func (r *migrationRows) Close() error      { return nil }
func (r *migrationRows) Next(dest []driver.Value) error {
	if r.index >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.index])
	r.index++
	return nil
}
func (tx *migrationTx) Commit() error   { tx.state.committed = true; return nil }
func (tx *migrationTx) Rollback() error { tx.state.rolledBack = true; return nil }

var _ fs.FS = fstest.MapFS{}
var _ driver.Driver = migrationDriver{}

func TestAccountRootKeyMigrationIsNullableAndLengthBounded(t *testing.T) {
	body, err := fs.ReadFile(embedded, "005_account_root_signing_key.sql")
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "ADD COLUMN root_signing_public_key bytea") || !strings.Contains(text, "IS NULL OR octet_length(root_signing_public_key) = 32") {
		t.Fatalf("root key migration must support legacy accounts and enforce the Ed25519 raw key size: %s", text)
	}
}
