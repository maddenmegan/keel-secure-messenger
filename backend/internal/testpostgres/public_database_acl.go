//go:build postgres

// Package testpostgres contains PostgreSQL-only integration-test helpers.
package testpostgres

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/lib/pq"
)

// publicDatabasePrivilegeGranted reports whether PUBLIC has a direct grant for
// one supported database privilege. acldefault preserves PostgreSQL's default
// ACL semantics when datacl is NULL.
func publicDatabasePrivilegeGranted(ctx context.Context, db *sql.DB, databaseName, privilege string) (bool, error) {
	if privilege != "CREATE" && privilege != "TEMPORARY" {
		return false, fmt.Errorf("unsupported database privilege %q", privilege)
	}
	var granted bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1
		FROM pg_catalog.pg_database AS d
		CROSS JOIN LATERAL pg_catalog.aclexplode(
			COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))
		) AS acl
		WHERE d.datname = $1
		  AND acl.grantee = 0
		  AND acl.privilege_type = $2
	)`, databaseName, privilege).Scan(&granted)
	if err != nil {
		return false, fmt.Errorf("inspect PUBLIC %s privilege on database %q: %w", privilege, databaseName, err)
	}
	return granted, nil
}

// SetPublicDatabasePrivilege changes only the selected direct PUBLIC grant.
func SetPublicDatabasePrivilege(ctx context.Context, db *sql.DB, databaseName, privilege string, granted bool) error {
	if privilege != "CREATE" && privilege != "TEMPORARY" {
		return fmt.Errorf("unsupported database privilege %q", privilege)
	}
	verb := "REVOKE"
	if granted {
		verb = "GRANT"
	}
	statement := fmt.Sprintf("%s %s ON DATABASE %s FROM PUBLIC", verb, privilege, pq.QuoteIdentifier(databaseName))
	if granted {
		statement = fmt.Sprintf("%s %s ON DATABASE %s TO PUBLIC", verb, privilege, pq.QuoteIdentifier(databaseName))
	}
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("%s PUBLIC %s privilege on database %q: %w", verb, privilege, databaseName, err)
	}
	return nil
}

// PreservePublicDatabasePrivileges snapshots direct PUBLIC CREATE/TEMPORARY
// grants and restores their original state when the integration test exits.
// Call this before changing the ACL. Cleanup is registered immediately after
// the snapshot, so Fatal failures later in the test do not leak ACL changes.
func PreservePublicDatabasePrivileges(t *testing.T, db *sql.DB, databaseName string, privileges ...string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	original := make(map[string]bool, len(privileges))
	for _, privilege := range privileges {
		if _, exists := original[privilege]; exists {
			continue
		}
		granted, err := publicDatabasePrivilegeGranted(ctx, db, databaseName, privilege)
		if err != nil {
			return err
		}
		original[privilege] = granted
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		for privilege, granted := range original {
			if err := SetPublicDatabasePrivilege(cleanupCtx, db, databaseName, privilege, granted); err != nil {
				t.Errorf("restore original PUBLIC %s privilege on database %q: %v", privilege, databaseName, err)
			}
		}
	})
	return nil
}
