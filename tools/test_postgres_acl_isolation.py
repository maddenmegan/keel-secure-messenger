#!/usr/bin/env python3
"""Contract tests preventing PostgreSQL integration tests from leaking PUBLIC ACL changes."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"


class PostgreSQLACLIsolationContractTests(unittest.TestCase):
    def test_shared_helper_snapshots_effective_acl_and_registers_cleanup(self) -> None:
        helper = (BACKEND / "internal/testpostgres/public_database_acl.go").read_text()
        self.assertIn("pg_catalog.aclexplode(", helper)
        self.assertIn("pg_catalog.acldefault('d', d.datdba)", helper)
        self.assertIn("acl.grantee = 0", helper)
        self.assertIn("t.Cleanup(func()", helper)
        self.assertIn("SetPublicDatabasePrivilege(cleanupCtx", helper)
        self.assertIn('privilege != "CREATE" && privilege != "TEMPORARY"', helper)

    def test_all_four_database_services_use_acl_preservation_helper(self) -> None:
        files = (
            "internal/enrollmentauthority/sql_integration_test.go",
            "internal/recoverywitness/sql_integration_test.go",
            "internal/accountanchor/sql_integration_test.go",
            "internal/treeanchor/sql_integration_test.go",
        )
        for relative in files:
            with self.subTest(service=relative):
                source = (BACKEND / relative).read_text()
                self.assertIn("testpostgres.PreservePublicDatabasePrivileges", source)
                self.assertIn("testpostgres.SetPublicDatabasePrivilege", source)
                # ACL restoration runs from t.Cleanup; the admin DB must also
                # close from t.Cleanup so LIFO ordering restores ACLs first.
                if relative == "internal/treeanchor/sql_integration_test.go":
                    # This test uses a separate control connection and an isolated
                    # per-run database; both pools must close before that database drops.
                    self.assertRegex(source, r"t\\.Cleanup\\(func\\(\\) \\{")
                    self.assertIn("_ = ownerDB.Close()", source)
                    self.assertIn("_ = controlDB.Close()", source)
                else:
                    self.assertRegex(source, r"t\\.Cleanup\\(func\\(\\) \\{ _ = (?:adminDB|ownerDB|db)\\.Close\\(\\) \\}\\)")
                self.assertNotRegex(
                    source,
                    r"(?:GRANT|REVOKE)\s+(?:CREATE|TEMPORARY)\s+ON\s+DATABASE[^\n]*\bPUBLIC\b",
                    "raw PUBLIC ACL mutations bypass the snapshot-and-restore helper",
                )

    def test_ci_runs_acl_isolation_contract_in_unit_job(self) -> None:
        workflow = (ROOT / ".github/workflows/backend.yml").read_text()
        self.assertIn('"tools/test_postgres_acl_isolation.py"', workflow)
        self.assertRegex(workflow, r"(?m)^\s+run: python3 \.\./tools/test_postgres_acl_isolation\.py$")

    def test_local_verifier_runs_acl_isolation_contract(self) -> None:
        verifier = (ROOT / "tools/verify-local.sh").read_text()
        self.assertIn('python3 "$ROOT_DIR/tools/test_postgres_acl_isolation.py"', verifier)


if __name__ == "__main__":
    unittest.main(verbosity=2)
