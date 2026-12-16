// Package migrations applies the versioned PostgreSQL schema embedded beside
// this file. A migration is immutable after application: its checksum is
// recorded and checked on every subsequent startup.
package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed *.sql
var embedded embed.FS

var migrationNamePattern = regexp.MustCompile(`^([0-9]{3,})_[a-z0-9_]+\.sql$`)

const advisoryLockID int64 = 0x4b45454c // "KEEL"

type migration struct {
	version int64
	name    string
	body    string
	hash    [32]byte
}

// Apply runs all embedded migrations in ascending version order. The pending
// migration batch is atomic and serialized across application instances by a
// transaction-scoped PostgreSQL advisory lock. Every already-applied ledger
// entry must still exist in the binary with the same name and SHA-256; removing
// or reordering historical migrations is a startup error.
func Apply(ctx context.Context, db *sql.DB) error {
	return ApplyFS(ctx, db, embedded)
}

// ApplyFS is exported for deployment tooling and deterministic tests. The FS
// must contain only immutable, version-prefixed SQL migration files at root.
func ApplyFS(ctx context.Context, db *sql.DB, source fs.FS) error {
	if db == nil {
		return errors.New("nil database")
	}
	migrations, err := readMigrations(source)
	if err != nil {
		return err
	}
	if len(migrations) == 0 {
		return errors.New("no SQL migrations found")
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockID); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS keel_schema_migrations (
		version bigint PRIMARY KEY,
		name text NOT NULL,
		sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create migration ledger: %w", err)
	}

	known := make(map[int64]migration, len(migrations))
	for _, item := range migrations {
		known[item.version] = item
	}

	// Read the complete ledger first. Checking only the current embedded files
	// would miss a migration that was applied in the database but accidentally
	// removed from a later binary.
	rows, err := tx.QueryContext(ctx,
		`SELECT version, name, sha256 FROM keel_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read complete migration ledger: %w", err)
	}
	applied := make(map[int64]struct{}, len(migrations))
	for rows.Next() {
		var version int64
		var recordedName string
		var recordedHash []byte
		if err := rows.Scan(&version, &recordedName, &recordedHash); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan migration ledger: %w", err)
		}
		item, exists := known[version]
		if !exists {
			_ = rows.Close()
			return fmt.Errorf("database has applied migration version %d (%s), but this binary does not contain it; restore the migration file or perform an explicitly reviewed schema-baseline operation", version, recordedName)
		}
		if recordedName != item.name || !equalBytes(recordedHash, item.hash[:]) {
			_ = rows.Close()
			return fmt.Errorf("migration %s was changed after application; create a new migration instead", item.name)
		}
		applied[version] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate migration ledger: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close migration ledger rows: %w", err)
	}

	pendingSeen := false
	for _, item := range migrations {
		if _, exists := applied[item.version]; exists {
			if pendingSeen {
				return fmt.Errorf("migration history has a gap before applied migration %s; refusing to apply out of order", item.name)
			}
			continue
		}
		pendingSeen = true
	}

	for _, item := range migrations {
		if _, exists := applied[item.version]; exists {
			continue
		}
		statements, err := splitSQLStatements(item.body)
		if err != nil {
			return fmt.Errorf("parse migration %s: %w", item.name, err)
		}
		for index, statement := range statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("apply migration %s statement %d: %w", item.name, index+1, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO keel_schema_migrations (version, name, sha256) VALUES ($1, $2, $3)`,
			item.version, item.name, item.hash[:]); err != nil {
			return fmt.Errorf("record migration %s: %w", item.name, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migrations: %w", err)
	}
	return nil
}

func readMigrations(source fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(source, ".")
	if err != nil {
		return nil, fmt.Errorf("read migration directory: %w", err)
	}
	result := make([]migration, 0, len(entries))
	seen := make(map[int64]string)
	for _, entry := range entries {
		if entry.IsDir() || path.Ext(entry.Name()) != ".sql" {
			continue
		}
		match := migrationNamePattern.FindStringSubmatch(entry.Name())
		if match == nil {
			return nil, fmt.Errorf("invalid migration filename %q", entry.Name())
		}
		version, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("invalid migration version in %q", entry.Name())
		}
		if previous, exists := seen[version]; exists {
			return nil, fmt.Errorf("duplicate migration version %d: %s and %s", version, previous, entry.Name())
		}
		body, err := fs.ReadFile(source, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		seen[version] = entry.Name()
		result = append(result, migration{version: version, name: entry.Name(), body: string(body), hash: sha256.Sum256(body)})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].version < result[j].version })
	return result, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// splitSQLStatements separates ordinary PostgreSQL statements while respecting
// single/double quoted strings, escaped quotes, dollar-quoted bodies, nested
// block comments, and line comments. It is deliberately small and rejects
// unterminated lexical constructs rather than guessing.
func splitSQLStatements(input string) ([]string, error) {
	var statements []string
	start := 0
	state := byte(0) // 0 normal, ' single quote, " double quote, - line comment, / block comment
	blockDepth := 0
	dollarTag := ""
	for i := 0; i < len(input); i++ {
		c := input[i]
		if dollarTag != "" {
			if strings.HasPrefix(input[i:], dollarTag) {
				i += len(dollarTag) - 1
				dollarTag = ""
			}
			continue
		}
		switch state {
		case '\'':
			if c == '\\' && i+1 < len(input) {
				i++
			} else if c == '\'' {
				if i+1 < len(input) && input[i+1] == '\'' {
					i++
				} else {
					state = 0
				}
			}
		case '"':
			if c == '"' {
				if i+1 < len(input) && input[i+1] == '"' {
					i++
				} else {
					state = 0
				}
			}
		case '-':
			if c == '\n' {
				state = 0
			}
		case '/':
			if c == '/' && i+1 < len(input) && input[i+1] == '*' {
				blockDepth++
				i++
			} else if c == '*' && i+1 < len(input) && input[i+1] == '/' {
				blockDepth--
				i++
				if blockDepth == 0 {
					state = 0
				}
			}
		default:
			if c == '\'' {
				state = '\''
			} else if c == '"' {
				state = '"'
			} else if c == '-' && i+1 < len(input) && input[i+1] == '-' {
				state = '-'
				i++
			} else if c == '/' && i+1 < len(input) && input[i+1] == '*' {
				state = '/'
				blockDepth = 1
				i++
			} else if c == '$' {
				if tag, ok := readDollarTag(input[i:]); ok {
					dollarTag = tag
					i += len(tag) - 1
				}
			} else if c == ';' {
				part := strings.TrimSpace(input[start:i])
				if part != "" {
					statements = append(statements, part)
				}
				start = i + 1
			}
		}
	}
	if state == '\'' || state == '"' || state == '/' || dollarTag != "" {
		return nil, errors.New("unterminated SQL string, identifier, comment, or dollar-quoted body")
	}
	last := strings.TrimSpace(input[start:])
	if last != "" {
		statements = append(statements, last)
	}
	return statements, nil
}

func readDollarTag(value string) (string, bool) {
	if len(value) == 0 || value[0] != '$' {
		return "", false
	}
	for i := 1; i < len(value); i++ {
		c := value[i]
		if c == '$' {
			return value[:i+1], true
		}
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 1 && c >= '0' && c <= '9') {
			return "", false
		}
	}
	return "", false
}
