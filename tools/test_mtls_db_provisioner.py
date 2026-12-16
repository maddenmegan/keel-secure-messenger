#!/usr/bin/env python3
"""Static and CLI-contract tests for the disposable PostgreSQL provisioner."""
from __future__ import annotations

import os
import pty
import select
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVISIONER = ROOT / "tools" / "provision-mtls-test-databases.sh"
HARNESS = ROOT / "tools" / "run-mtls-process-gate.sh"
BACKEND_WORKFLOW = ROOT / ".github" / "workflows" / "backend.yml"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def test_mocked_provisioning_flow() -> None:
    """Exercise shell orchestration without pretending a real PostgreSQL ran."""
    with tempfile.TemporaryDirectory(prefix="keel-db-provision-test-") as temporary:
        root = Path(temporary)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        private_tmp = root / "private-tmp"
        private_tmp.mkdir(mode=0o700)
        psql = bin_dir / "psql"
        psql.write_text(
            "#!/bin/bash\n"
            "printf '%s\\n' \"$*\" >> \"$PSQL_ARGS_LOG\"\n"
            "[[ -z \"${PGPASSWORD+x}\" ]] || exit 91\n"
            "[[ -z \"${ADMIN_PASSWORD+x}\" ]] || exit 95\n"
            "if [[ -n \"${PGPASSFILE:-}\" && -f \"$PGPASSFILE\" && \"$(stat -c %a \"$PGPASSFILE\")\" == 600 ]]; then :; else exit 92; fi\n"
            "if [[ \"$(stat -c %a \"$(dirname \"$PGPASSFILE\")\")\" != 700 ]]; then exit 94; fi\n"
            "if find \"$TMPDIR\" -name admin-password.input -print -quit | grep -q .; then exit 93; fi\n"
            "cat \"$PGPASSFILE\" >> \"$PGPASS_CAPTURE_LOG\"\n"
            "case \"$*\" in\n"
            "  *rolsuper*) echo t ;;\n"
            "  *pg_database*|*pg_roles*) exit 0 ;;\n"
            "  *SELECT*count*) echo 0 ;;\n"
            "  *SELECT*current_user*) echo keel_runtime_test ;;\n"
            "  *SELECT\\ 1*) echo 1 ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        psql.chmod(0o755)
        go = bin_dir / "go"
        go.write_text(
            "#!/bin/bash\n"
            "target=''\n"
            "[[ -z \"${PGPASSWORD+x}\" ]] || exit 91\n"
            "[[ -z \"${ADMIN_PASSWORD+x}\" ]] || exit 95\n"
            "while (( $# )); do\n"
            "  if [[ \"$1\" == '-o' ]]; then shift; target=\"$1\"; fi\n"
            "  shift\n"
            "done\n"
            "[[ -n \"$target\" ]] || exit 2\n"
            "printf '#!/bin/sh\\nexit 0\\n' > \"$target\"\n"
            "chmod 755 \"$target\"\n",
            encoding="utf-8",
        )
        go.chmod(0o755)

        output_env = root / "runtime.env"
        psql_args_log = root / "psql-args.log"
        environment = os.environ.copy()
        environment["PATH"] = f"{bin_dir}{os.pathsep}{environment['PATH']}"
        environment["TMPDIR"] = str(private_tmp)
        environment["PGPASSWORD"] = r"local:test\pass"
        environment["PSQL_ARGS_LOG"] = str(psql_args_log)
        pgpass_capture_log = root / "pgpass-captured.log"
        environment["PGPASS_CAPTURE_LOG"] = str(pgpass_capture_log)
        try:
            result = subprocess.run(
                ["bash", str(PROVISIONER),
                 "postgres://admin@127.0.0.1:5432/postgres",
                 str(output_env)],
                env=environment, capture_output=True, text=True, check=False, timeout=120,
            )
        except subprocess.TimeoutExpired as exc:
            raise AssertionError(f"mocked provisioner hung; stdout={exc.stdout!r}; stderr={exc.stderr!r}") from exc
        require(result.returncode == 0,
                f"mocked provisioning orchestration failed: {result.stderr[-1200:]}")
        require(output_env.is_file(), "provisioner did not emit runtime overlay")
        require(stat.S_IMODE(output_env.stat().st_mode) == 0o600,
                "runtime overlay file mode is not 0600")
        overlay = output_env.read_text(encoding="utf-8")
        variables = [line.split("=", 1)[0].removeprefix("export ") for line in overlay.splitlines()]
        expected = {
            "KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL",
            "KEEL_WITNESS_DATABASE_URL",
            "KEEL_ACCOUNT_ANCHOR_DATABASE_URL",
            "KEEL_ANCHOR_DATABASE_URL",
        }
        require(set(variables) == expected and len(variables) == 4,
                "runtime overlay must contain exactly four service DB URLs")
        require("_owner_test" not in overlay and "MIGRATION_DATABASE_URL" not in overlay,
                "runtime overlay leaked a migration-owner connection")
        require(overlay.count("sslmode=disable") == 4,
                "runtime URLs without an admin sslmode must default to sslmode=disable")
        require("local:test" not in psql_args_log.read_text(encoding="utf-8"),
                "admin password leaked into a psql process argument")
        captured_pgpass = pgpass_capture_log.read_text(encoding="utf-8")
        require(r"127.0.0.1:5432:postgres:admin:local\:test\\pass" in captured_pgpass,
                f"admin password was not escaped correctly in the private pgpass file: {captured_pgpass[:250]!r}")
        args_log = psql_args_log.read_text(encoding="utf-8")
        for database in ("keel_ea_test", "keel_witness_test", "keel_account_anchor_test", "keel_global_anchor_test"):
            require(rf"127.0.0.1:5432:{database}:admin:local\:test\\pass" in captured_pgpass,
                    f"exact admin pgpass entry missing for newly created database {database}")
            require(f"{database}" in args_log,
                    f"provisioner never exercised database-specific admin connection for {database}")
        require(r"127.0.0.1:5432:*:admin:local\:test\\pass" not in captured_pgpass,
                "admin pgpass entries must not use a database wildcard")
        require("_owner_test" not in captured_pgpass,
                "migration-owner credentials must remain in migration DSNs, not the psql password file")
        for database in ("keel_ea_test", "keel_witness_test", "keel_account_anchor_test", "keel_global_anchor_test"):
            import re
            pattern = rf"127\.0\.0\.1:5432:{database}:{database}:[0-9a-f]{{64}}"
            require(re.search(pattern, captured_pgpass) is not None,
                    f"runtime role credential missing from the exact-match pgpass entries: {database}")
        require(not list(private_tmp.rglob("admin-password.input")),
                "admin password was written to an intermediate plaintext file")

        verify_output = root / "runtime-verify-full.env"
        verify_result = subprocess.run(
            ["bash", str(PROVISIONER),
             "postgresql://admin@localhost:5433/postgres?sslmode=verify-full",
             str(verify_output)],
            env=environment, capture_output=True, text=True, check=False, timeout=30,
        )
        require(verify_result.returncode == 0,
                f"provisioner rejected a supported PostgreSQL URL: {verify_result.stderr[-800:]}")
        verify_overlay = verify_output.read_text(encoding="utf-8")
        require(verify_overlay.count("sslmode=verify-full") == 4,
                "runtime URLs must preserve the validated admin sslmode")

        rejected_output = root / "must-not-exist.env"
        rejected = subprocess.run(
            ["bash", str(PROVISIONER),
             "postgres://admin:localtest@127.0.0.1:5432/postgres?sslmode=disable",
             str(rejected_output)],
            env=environment, capture_output=True, text=True, check=False, timeout=10,
        )
        require(rejected.returncode != 0 and not rejected_output.exists(),
                "provisioner must reject password-bearing connection URIs")

        wildcard_output = root / "must-not-exist-wildcard.env"
        wildcard = subprocess.run(
            ["bash", str(PROVISIONER),
             "postgres://admin@127.0.0.1:5432/db%2Aname",
             str(wildcard_output)],
            env=environment, capture_output=True, text=True, check=False, timeout=10,
        )
        require(wildcard.returncode != 0 and not wildcard_output.exists(),
                "provisioner must reject wildcard characters in exact-match pgpass identity fields")

        newline_output = root / "must-not-exist-newline-password.env"
        newline_environment = environment.copy()
        newline_environment["PGPASSWORD"] = "bad\nsecret"
        newline_password = subprocess.run(
            ["bash", str(PROVISIONER),
             "postgres://admin@127.0.0.1:5432/postgres",
             str(newline_output)],
            env=newline_environment, capture_output=True, text=True, check=False, timeout=10,
        )
        require(newline_password.returncode != 0 and not newline_output.exists(),
                "provisioner must reject control characters in the admin password")

        no_password_output = root / "must-not-exist-no-password.env"
        noninteractive_environment = environment.copy()
        noninteractive_environment.pop("PGPASSWORD", None)
        no_password = subprocess.run(
            ["bash", str(PROVISIONER),
             "postgres://admin@127.0.0.1:5432/postgres",
             str(no_password_output)],
            env=noninteractive_environment, capture_output=True, text=True, check=False, timeout=10,
        )
        require(no_password.returncode != 0 and not no_password_output.exists()
                and "no terminal available" in no_password.stderr,
                "non-interactive provisioning must fail closed when no admin credential is supplied")


def test_interactive_prompt_does_not_echo_password() -> None:
    """Exercise the local /dev/tty prompt and verify terminal echo stays off."""
    with tempfile.TemporaryDirectory(prefix="keel-db-tty-test-") as temporary:
        root = Path(temporary)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        for name in ("psql", "go"):
            tool = bin_dir / name
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool.chmod(0o755)
        existing_output = root / "already-exists.env"
        existing_output.write_text("sentinel\n", encoding="utf-8")
        secret = b"tty-secret-not-echoed"
        pid, master = pty.fork()
        if pid == 0:
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
            env.pop("PGPASSWORD", None)
            os.execve(
                "/bin/bash",
                ["/bin/bash", str(PROVISIONER),
                 "postgres://admin@127.0.0.1:5432/postgres", str(existing_output)],
                env,
            )
        output = bytearray()
        sent = False
        deadline = time.monotonic() + 12
        status = None
        try:
            while time.monotonic() < deadline:
                readable, _, _ = select.select([master], [], [], 0.2)
                if readable:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        _, status = os.waitpid(pid, 0)
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                    if not sent and b"PostgreSQL admin password: " in output:
                        os.write(master, secret + b"\n")
                        sent = True
                waited, child_status = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    status = child_status
                    break
            if status is None:
                try:
                    os.kill(pid, 9)
                except ProcessLookupError:
                    pass
                _, status = os.waitpid(pid, 0)
                raise AssertionError(f"interactive provisioner prompt timed out: {bytes(output)!r}")
        finally:
            os.close(master)
        if status is None:
            _, status = os.waitpid(pid, 0)
        decoded = bytes(output).decode("utf-8", errors="replace")
        require(sent, f"provisioner did not prompt for an interactive password: {decoded!r}")
        require(os.waitstatus_to_exitcode(status) != 0 and "refusing to overwrite" in decoded,
                f"interactive provisioner did not proceed to the expected safe refusal: {decoded!r}")
        require(secret.decode() not in decoded,
                "interactive PostgreSQL password was echoed to the terminal")


def main() -> int:
    script = PROVISIONER.read_text(encoding="utf-8")
    harness = HARNESS.read_text(encoding="utf-8")
    workflow = BACKEND_WORKFLOW.read_text(encoding="utf-8")
    test_mocked_provisioning_flow()
    test_interactive_prompt_does_not_echo_password()

    subprocess.run(["bash", "-n", str(PROVISIONER)], check=True)
    subprocess.run(["bash", "-n", str(HARNESS)], check=True)
    help_result = subprocess.run(
        ["bash", str(PROVISIONER), "--help"], check=True,
        capture_output=True, text=True,
    )
    require("OUTPUT_RUNTIME_ENV" in help_result.stdout, "provisioner help omits runtime overlay")
    harness_help = subprocess.run(
        ["bash", str(HARNESS), "--help"], check=True,
        capture_output=True, text=True,
    )
    require("[runtime-databases.env]" in harness_help.stdout, "harness help omits optional DB overlay")

    # The database and login namespaces are fixed, unique and explicitly test-only.
    databases = ["keel_ea_test", "keel_witness_test", "keel_account_anchor_test", "keel_global_anchor_test"]
    owners = ["keel_ea_owner_test", "keel_witness_owner_test", "keel_account_anchor_owner_test", "keel_global_anchor_owner_test"]
    runtimes = databases[:]
    for name in databases:
        require(f"{name}" in script, f"missing isolated database name: {name}")
    require(len(set(databases)) == len(databases) and len(set(owners)) == len(owners)
            and len(set(runtimes)) == len(runtimes), "database and role names must be unique within each namespace")
    require(not set(owners).intersection(databases + runtimes),
            "migration-owner roles must be distinct from database/runtime names")
    require(databases == runtimes, "runtime role names must align with generated fixture URLs")

    # Every login is non-privileged; database PUBLIC privileges are revoked;
    # Witness must not receive TEMPORARY (the server-side verifier rejects it).
    role_sql = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
    require(
        script.count(role_sql) >= 1
        and 'create_login_role "$owner" "$owner_password"' in script
        and 'create_login_role "$runtime" "$runtime_password"' in script,
        "owner/runtime roles are not consistently restricted",
    )
    require("REVOKE ALL PRIVILEGES ON DATABASE" in script and "FROM PUBLIC" in script,
            "database privileges are not revoked from PUBLIC")
    require('SELECT rolsuper FROM pg_roles WHERE rolname = current_user' in script,
            "provisioner does not verify its superuser requirement")
    require("REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC" in script,
            "public function execution privileges are not revoked")
    require("GRANT CONNECT ON DATABASE" in script, "runtime role does not receive CONNECT")
    require("GRANT TEMPORARY" not in script.upper(), "provisioner must not grant TEMPORARY")
    require('psql -X --no-psqlrc --no-password --set=ON_ERROR_STOP=1 "$@" "$ADMIN_URL"' in script,
            "admin psql options must precede the positional connection URI and disable interactive prompts")
    require('psql_admin_db "$db"' in script and "admin_url_for_database" in script,
            "per-database admin operations must use a database-specific connection URI")
    require('ADMIN_AUTHORITY="${ADMIN_URL#*://}"' in script
            and 'MIGRATION_HOSTPORT="${PGPASS_HOST}:${PGPASS_PORT}"' in script
            and '"$MIGRATION_HOSTPORT" "$database" "$ADMIN_QUERY"' in script,
            "admin psql URLs must retain their user while migration DSNs use host/port without admin userinfo")
    require('PGPASSFILE="$ADMIN_PGPASSFILE" psql' in script and 'ADMIN_URL_INPUT="$ADMIN_URL_INPUT" python3' in script,
            "admin authentication is not isolated to a private password file")
    require('if [[ "${PGPASSWORD+x}" == "x" ]]' in script and 'unset PGPASSWORD' in script and 'u.password is not None' in script and 'read -r -s ADMIN_PASSWORD < /dev/tty' in script,
            "provisioner must move PGPASSWORD out of child environments and reject password-bearing URIs")
    require("printf '%s' \"$ADMIN_PASSWORD\" |" in script and "admin-password.input" not in script,
            "admin password must be piped to the password-file writer without an intermediate plaintext file")
    require('ch == "*"' in script and 'ord(ch) < 32' in script,
            "admin URI matching fields must reject wildcard and control characters")
    require('chmod 0600 "$ADMIN_PGPASSFILE"' in script and 'append_pgpass_entry' in script,
            "admin and runtime credentials must use a mode-0600 password file")
    require('--no-password' in script, "psql must not prompt interactively when credentials are unavailable")
    require("CREATE ROLE" in script and "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS" in script,
            "role-password SQL must be streamed to psql over stdin")
    require("psql -X --no-psqlrc --no-password --set=ON_ERROR_STOP=1 -Atqc 'SELECT current_user' \"$runtime_url\"" in script,
            "runtime psql options must precede the positional connection URI")

    # The role ACLs must match the integration-test fixtures. Check the
    # sensitive column scopes and append-only/sequence boundaries explicitly.
    expected_acl = (
        "GRANT INSERT (idempotency_key_hash,request_digest,username,account_id,bootstrap_event_id)",
        "GRANT UPDATE (attestation_json,issued_at)",
        "GRANT UPDATE (last_envelope_version,last_payload_digest,updated_at)",
        "GRANT UPDATE (tree_size,root_hash,updated_at)",
        "GRANT SELECT, INSERT, DELETE ON public.keel_witness_merkle_frontier",
        "GRANT USAGE ON SEQUENCE public.keel_witness_events_event_sequence_seq",
        "GRANT UPDATE (envelope_version,payload_digest,updated_at)",
        "GRANT UPDATE (tree_size,root_hash,tree_head_digest,witness_timestamp,witness_signature,anchor_sequence,anchored_at,receipt_signature)",
        "GRANT SELECT, INSERT ON public.keel_account_anchor_history",
        "GRANT SELECT, INSERT ON public.keel_global_tree_anchor_history",
    )
    for statement in expected_acl:
        require(statement in script, f"least-privilege grant missing or changed: {statement}")

    expected_migrations = (
        "KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL",
        "KEEL_WITNESS_MIGRATION_DATABASE_URL",
        "KEEL_ACCOUNT_ANCHOR_MIGRATION_DATABASE_URL",
        "KEEL_ANCHOR_MIGRATION_DATABASE_URL",
    )
    for variable in expected_migrations:
        require(variable in script, f"schema migration URL missing: {variable}")
    require("GRANT SELECT ON public.keel_witness_schema_migrations" in script,
            "Witness schema migration ledger is not read-only for runtime")
    require("GRANT SELECT ON public.keel_enrollment_schema_migrations" in script,
            "Enrollment Authority schema migration ledger is not read-only for runtime")
    require("GRANT SELECT ON public.keel_account_anchor_schema_migrations" in script,
            "Account Anchor schema migration ledger is not read-only for runtime")
    require("GRANT SELECT ON public.keel_global_tree_anchor_schema_migrations" in script,
            "Global Anchor schema migration ledger is not read-only for runtime")

    # Every service runtime-role verifier must reject administrative PostgreSQL
    # role attributes. Enrollment Authority already enforced this contract;
    # keep Witness and both anchors aligned with it.
    runtime_role_verifiers = {
        ROOT / "backend/internal/enrollmentauthority/sql_store.go": "VerifySQLStoreRuntimeRole",
        ROOT / "backend/internal/recoverywitness/sql_runtime.go": "VerifySQLWitnessRuntimeRole",
        ROOT / "backend/internal/accountanchor/sql_store.go": "VerifySQLStoreRuntimeRole",
        ROOT / "backend/internal/treeanchor/sql_store.go": "VerifySQLStoreRuntimeRole",
    }
    forbidden_role_attributes = (
        "rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls",
    )
    for verifier_path, function_name in runtime_role_verifiers.items():
        source = verifier_path.read_text(encoding="utf-8")
        signature = f"func {function_name}("
        start = source.find(signature)
        require(start >= 0, f"runtime-role verifier {function_name} missing from {verifier_path}")
        end = source.find("\nfunc ", start + len(signature))
        verifier_source = source[start:] if end < 0 else source[start:end]
        for attribute in forbidden_role_attributes:
            require(attribute in verifier_source,
                    f"{verifier_path}: {function_name} does not reject {attribute}")
        for database_guard in (
            "has_database_privilege(current_user,current_database(),'CREATE')",
            "has_database_privilege(current_user,current_database(),'TEMPORARY')",
            "pg_has_role(current_user,d.datdba,'MEMBER')",
        ):
            require(database_guard in verifier_source,
                    f"{verifier_path}: {function_name} does not reject database-level privilege/owner paths: {database_guard}")

    # The live PostgreSQL integration tests must actively toggle every
    # prohibited attribute and verify fail-closed startup behavior.
    integration_role_tests = {
        ROOT / "backend/internal/enrollmentauthority/sql_integration_test.go": "assertEnrollmentAuthorityRuntimeRoleRejectsElevatedAttributes",
        ROOT / "backend/internal/recoverywitness/sql_integration_test.go": "assertRecoveryWitnessRuntimeRoleRejectsElevatedAttributes",
        ROOT / "backend/internal/accountanchor/sql_integration_test.go": "assertAccountAnchorRuntimeRoleRejectsElevatedAttributes",
        ROOT / "backend/internal/treeanchor/sql_integration_test.go": "assertTreeAnchorRuntimeRoleRejectsElevatedAttributes",
    }
    elevated_attributes = '{"SUPERUSER", "CREATEROLE", "CREATEDB", "REPLICATION", "BYPASSRLS"}'
    for integration_path, helper_name in integration_role_tests.items():
        integration_source = integration_path.read_text(encoding="utf-8")
        require(helper_name in integration_source and elevated_attributes in integration_source,
                f"{integration_path}: live elevated-role negative integration test is missing")

    inherited_public_temporary_helpers = {
        ROOT / "backend/internal/enrollmentauthority/sql_integration_test.go": "assertEnrollmentAuthorityRuntimeRoleRejectsInheritedPublicTemporary",
        ROOT / "backend/internal/accountanchor/sql_integration_test.go": "assertAccountAnchorRuntimeRoleRejectsInheritedPublicTemporary",
        ROOT / "backend/internal/treeanchor/sql_integration_test.go": "assertTreeAnchorRuntimeRoleRejectsInheritedPublicTemporary",
    }
    for integration_path, helper_name in inherited_public_temporary_helpers.items():
        integration_source = integration_path.read_text(encoding="utf-8")
        require(helper_name + "(t, ctx" in integration_source,
                f"{integration_path}: inherited PUBLIC TEMPORARY negative test is not invoked")
        require("testpostgres.PreservePublicDatabasePrivileges" in integration_source
                and 'testpostgres.SetPublicDatabasePrivilege(ctx, ' in integration_source
                and '"TEMPORARY", true' in integration_source
                and '"TEMPORARY", false' in integration_source,
                f"{integration_path}: inherited PUBLIC TEMPORARY test does not use the ACL snapshot/restore helper")

    acl_helper_path = ROOT / "backend/internal/testpostgres/public_database_acl.go"
    acl_helper_source = acl_helper_path.read_text(encoding="utf-8")
    for required_acl_guard in ("pg_catalog.aclexplode(", "pg_catalog.acldefault('d', d.datdba)",
                               "acl.grantee = 0", "t.Cleanup(func()", "SetPublicDatabasePrivilege(cleanupCtx"):
        require(required_acl_guard in acl_helper_source,
                f"{acl_helper_path}: ACL snapshot/restore helper is missing {required_acl_guard}")

    database_privilege_helpers = {
        ROOT / "backend/internal/enrollmentauthority/sql_integration_test.go": "assertEnrollmentAuthorityRuntimeRoleRejectsDatabasePrivileges",
        ROOT / "backend/internal/accountanchor/sql_integration_test.go": "assertAccountAnchorRuntimeRoleRejectsDatabasePrivileges",
        ROOT / "backend/internal/treeanchor/sql_integration_test.go": "assertTreeAnchorRuntimeRoleRejectsDatabasePrivileges",
    }
    for integration_path, helper_name in database_privilege_helpers.items():
        integration_source = integration_path.read_text(encoding="utf-8")
        require(helper_name + "(t, ctx" in integration_source,
                f"{integration_path}: database privilege negative test helper is not invoked")
        for required_case in ("CREATE", "TEMPORARY", "database-owner role membership"):
            require(helper_name in integration_source and required_case in integration_source,
                    f"{integration_path}: live database privilege regression test is missing {required_case}")

    # The persisted overlay may contain service URLs only—not schema-owner URLs.
    require('write_export KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL' in script,
            "Enrollment Authority runtime URL is not emitted")
    require('write_export KEEL_WITNESS_DATABASE_URL' in script,
            "Witness runtime URL is not emitted")
    require('write_export KEEL_ACCOUNT_ANCHOR_DATABASE_URL' in script,
            "Account Anchor runtime URL is not emitted")
    require('write_export KEEL_ANCHOR_DATABASE_URL' in script,
            "Global Anchor runtime URL is not emitted")
    require("write_export KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL" not in script,
            "migration-owner credentials must not be persisted in the runtime overlay")
    require('chmod 0600 "$TEMP_ENV"' in script, "runtime overlay is not forced to mode 0600")
    require("refuses to reuse existing database/role names" in script,
            "provisioner safety contract must document collision refusal")

    require('source "$ENV_FILE"' in harness and 'source "$DB_ENV_FILE"' in harness,
            "harness does not load the optional runtime database overlay")
    require("unset KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL" in harness,
            "harness does not strip migration-owner URLs before starting services")
    require("go test -p 1 -tags postgres -count=1 ./..." in workflow,
            "PostgreSQL integration packages must run serially because they share a database and mutate database ACLs")
    print("mTLS PostgreSQL provisioner contract tests: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
