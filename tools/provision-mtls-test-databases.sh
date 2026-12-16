#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'USAGE'
Provision four disposable, isolated PostgreSQL databases for KEEL mTLS acceptance.

Usage:
  tools/provision-mtls-test-databases.sh LOOPBACK_ADMIN_DATABASE_URL OUTPUT_RUNTIME_ENV

The admin URL must point to a loopback PostgreSQL server, include a username and
database, and omit any password. Interactive runs prompt without echo. For
non-interactive CI only, PGPASSWORD may be supplied as input; the script unsets
it before launching any child process and writes a temporary mode-0600 file.
The account must be a PostgreSQL superuser to assign dedicated schema owners
and apply least-privilege grants. The script creates four *_test databases,
four separate migration-owner roles, and four separate least-privilege runtime
roles. It runs the repository's four PostgreSQL migration binaries, applies the
runtime grants asserted by the integration tests, and writes OUTPUT_RUNTIME_ENV
(mode 0600) with only the runtime database URLs.

This is destructive only on failure for objects created by this invocation;
it refuses to reuse existing database/role names. It never drops pre-existing
objects. Keep the output file private and never commit it.
USAGE
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then usage; exit 0; fi
[[ $# -eq 2 ]] || { usage >&2; exit 2; }
ADMIN_URL_INPUT="$1"
OUTPUT_ENV="$2"

for tool in psql python3 go stat; do
  command -v "$tool" >/dev/null 2>&1 || die "required executable is missing: $tool"
done

# libpq explicitly discourages PGPASSWORD because some operating systems expose
# process environments. Capture non-interactive CI input and unset it before any
# child process starts. Local interactive use reads from /dev/tty instead.
if [[ "${PGPASSWORD+x}" == "x" ]]; then
  ADMIN_PASSWORD="$PGPASSWORD"
  unset PGPASSWORD
  ADMIN_PASSWORD_FROM_ENV=1
else
  ADMIN_PASSWORD=""
  ADMIN_PASSWORD_FROM_ENV=0
  unset PGPASSWORD
fi

# Validate the admin URI and extract its loopback connection identity. The URI
# remains password-free; credentials are never placed in process arguments. The
# private pgpass file starts with an exact admin entry, then receives one exact
# database/user entry for each newly created test database.
if ! ADMIN_CONFIG="$(ADMIN_URL_INPUT="$ADMIN_URL_INPUT" python3 - <<'PY_ADMIN'
import os
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit
raw = os.environ["ADMIN_URL_INPUT"]
if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
    raise SystemExit(1)
u = urlsplit(raw)
if u.scheme not in ("postgres", "postgresql") or u.hostname not in ("127.0.0.1", "localhost"):
    raise SystemExit(1)
if not u.path or u.path == "/" or not u.username or u.password is not None or u.fragment or u.netloc.count("@") != 1:
    raise SystemExit(1)
try:
    port = u.port or 5432
except ValueError:
    raise SystemExit(1)
if not 1 <= port <= 65535:
    raise SystemExit(1)
params = parse_qsl(u.query, keep_blank_values=True)
allowed_ssl_modes = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}
if any(key != "sslmode" or value not in allowed_ssl_modes for key, value in params):
    raise SystemExit(1)
if len({key for key, _ in params}) != len(params):
    raise SystemExit(1)
safe_url = urlunsplit((u.scheme, u.netloc, u.path, u.query, ""))
fields = [safe_url, u.hostname, str(port), unquote(u.path[1:]), unquote(u.username)]
if any(any(ord(ch) < 32 or ord(ch) == 127 or ch == "*" for ch in value)
       for value in fields[1:]):
    raise SystemExit(1)
print("\t".join(fields))
PY_ADMIN
)"; then
  die "admin database URL must use a loopback host, include user/database, contain no password, and use no libpq override options except sslmode"
fi
IFS=$'\t' read -r ADMIN_URL PGPASS_HOST PGPASS_PORT PGPASS_DATABASE PGPASS_USER <<< "$ADMIN_CONFIG"
if (( ADMIN_PASSWORD_FROM_ENV == 0 )); then
  if [[ -r /dev/tty ]] && ( : </dev/tty ) 2>/dev/null; then
    printf 'PostgreSQL admin password: ' > /dev/tty
    IFS= read -r -s ADMIN_PASSWORD < /dev/tty || die "could not read PostgreSQL admin password"
    printf '\n' > /dev/tty
  else
    die "no terminal available; provide PGPASSWORD only for non-interactive test runs"
  fi
fi
# The validated URI is loopback-only and credential-free. Parse its fixed
# authority once; subsequent per-database/runtime URLs use shell interpolation
# because all generated role names and passwords are URL-safe ASCII.
ADMIN_SCHEME="${ADMIN_URL%%://*}"
# Preserve the original validated admin user@host authority for psql connections.
ADMIN_AUTHORITY="${ADMIN_URL#*://}"
ADMIN_AUTHORITY="${ADMIN_AUTHORITY%%/*}"
# Migration-owner URLs must use host:port only; they provide their own userinfo.
MIGRATION_HOSTPORT="${PGPASS_HOST}:${PGPASS_PORT}"
if [[ "$ADMIN_URL" == *\?* ]]; then
  ADMIN_QUERY="?${ADMIN_URL#*\?}"
else
  ADMIN_QUERY="?sslmode=disable"
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
[[ -f "$BACKEND_DIR/go.mod" ]] || die "backend/go.mod not found; run from a complete KEEL source tree"
[[ ! -e "$OUTPUT_ENV" && ! -L "$OUTPUT_ENV" ]] || die "output env file already exists; refusing to overwrite"
OUTPUT_PARENT="$(dirname "$OUTPUT_ENV")"
mkdir -p "$OUTPUT_PARENT"
OUTPUT_ENV="$(cd "$OUTPUT_PARENT" && pwd)/$(basename "$OUTPUT_ENV")"

# Names are deliberately fixed and scoped to disposable test instances. The
# runtime login name intentionally matches the generated fixture URL username.
DBS=(keel_ea_test keel_witness_test keel_account_anchor_test keel_global_anchor_test)
OWNERS=(keel_ea_owner_test keel_witness_owner_test keel_account_anchor_owner_test keel_global_anchor_owner_test)
RUNTIMES=(keel_ea_test keel_witness_test keel_account_anchor_test keel_global_anchor_test)
# Keep all psql options before the positional connection URI. Build a target-DB
# admin URI when we need to operate inside one of the four new databases.
psql_admin() { PGPASSFILE="$ADMIN_PGPASSFILE" psql -X --no-psqlrc --no-password --set=ON_ERROR_STOP=1 "$@" "$ADMIN_URL"; }
admin_url_for_database() {
  printf '%s://%s/%s%s\n' "$ADMIN_SCHEME" "$ADMIN_AUTHORITY" "$1" "$ADMIN_QUERY"
}
psql_admin_db() {
  local database="$1" database_url
  shift
  database_url="$(admin_url_for_database "$database")" || return
  PGPASSFILE="$ADMIN_PGPASSFILE" psql -X --no-psqlrc --no-password --set=ON_ERROR_STOP=1 "$@" "$database_url"
}
create_login_role() {
  local role="$1" password="$2"
  {
    printf 'CREATE ROLE "%s" LOGIN PASSWORD ' "$role"
    printf "'%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;\n" "$password"
  } | PGPASSFILE="$ADMIN_PGPASSFILE" psql -X --no-psqlrc --no-password --set=ON_ERROR_STOP=1 "$ADMIN_URL"
}

CREATED_ROLES=()
CREATED_DBS=()
TEMP_ENV=""
SUCCESS=0
TMP_DIR="$(mktemp -d -t keel-db-provision.XXXXXX)"
ADMIN_PGPASSFILE="$TMP_DIR/admin.pgpass"
cleanup() {
  local status=$?
  if (( SUCCESS == 0 )); then
    printf 'Provisioning failed; removing only objects created by this run.\n' >&2
    for db in "${CREATED_DBS[@]}"; do
      psql_admin -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$db' AND pid <> pg_backend_pid();" >/dev/null 2>&1 || true
      psql_admin -c "DROP DATABASE IF EXISTS \"$db\";" >/dev/null 2>&1 || true
    done
    for role in "${CREATED_ROLES[@]}"; do
      psql_admin -c "DROP ROLE IF EXISTS \"$role\";" >/dev/null 2>&1 || true
    done
    rm -f "$OUTPUT_ENV" "$OUTPUT_ENV.tmp"
    [[ -z "${TEMP_ENV:-}" ]] || rm -f "$TEMP_ENV"
  fi
  rm -rf "$TMP_DIR"
  return "$status"
}
trap cleanup EXIT

# Create a narrowly-scoped password file. Backslash and colon have special
# meaning in .pgpass; the writer escapes them and enforces owner-only mode.
# Send the secret to Python over stdin: it is not placed in argv, child env, or
# an intermediate plaintext file. Keep the non-exported shell variable only
# until exact admin .pgpass entries have been appended for the four new DBs.
# PGPASSFILE itself lives inside a mode-0700 private temp directory and is
# deleted by the EXIT trap.
PGPASS_WRITER_CODE="$(cat <<'PY_PGPASS'
import os
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit
url = urlsplit(os.environ["ADMIN_URL"])
password = sys.stdin.buffer.read()
if any(byte < 32 or byte == 127 for byte in password):
    raise SystemExit("PostgreSQL password must not contain control characters")
def escape(value: bytes) -> bytes:
    return value.replace(b"\\", b"\\\\").replace(b":", b"\\:")
fields = [
    (url.hostname or "").encode("utf-8"),
    str(url.port or 5432).encode("ascii"),
    unquote(url.path[1:]).encode("utf-8"),
    unquote(url.username or "").encode("utf-8"),
    password,
]
if any(b"\n" in value or b"\r" in value for value in fields):
    raise SystemExit("PostgreSQL password-file fields must not contain newlines")
path = Path(os.environ["PGPASSFILE_OUT"])
with path.open("xb") as stream:
    stream.write(b":".join(escape(value) for value in fields) + b"\n")
os.chmod(path, 0o600)
PY_PGPASS
)"
printf '%s' "$ADMIN_PASSWORD" | ADMIN_URL="$ADMIN_URL" PGPASSFILE_OUT="$ADMIN_PGPASSFILE" python3 -c "$PGPASS_WRITER_CODE"
unset PGPASS_WRITER_CODE

append_pgpass_entry() {
  local database="$1" username="$2" password="$3"
  local host port user escaped_password
  host="${PGPASS_HOST//\\/\\\\}"; host="${host//:/\\:}"
  port="${PGPASS_PORT//\\/\\\\}"; port="${port//:/\\:}"
  database="${database//\\/\\\\}"; database="${database//:/\\:}"
  user="${username//\\/\\\\}"; user="${user//:/\\:}"
  escaped_password="${password//\\/\\\\}"; escaped_password="${escaped_password//:/\\:}"
  printf '%s:%s:%s:%s:%s\n' "$host" "$port" "$database" "$user" "$escaped_password" >> "$ADMIN_PGPASSFILE"
  chmod 0600 "$ADMIN_PGPASSFILE"
}

# Require a clean namespace before generating credentials or creating objects.
psql_admin -Atqc 'SELECT 1' >/dev/null || die "cannot connect to the PostgreSQL admin database"
is_superuser="$(psql_admin -Atqc "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")"
[[ "$is_superuser" == "t" ]] || die "admin PostgreSQL role must be a superuser to create/own schemas and apply runtime grants"
for name in "${DBS[@]}"; do
  found="$(psql_admin -Atqc "SELECT 1 FROM pg_database WHERE datname = '$name'")"
  [[ -z "$found" ]] || die "database already exists; refusing to alter it: $name"
done
for name in "${OWNERS[@]}" "${RUNTIMES[@]}"; do
  found="$(psql_admin -Atqc "SELECT 1 FROM pg_roles WHERE rolname = '$name'")"
  [[ -z "$found" ]] || die "role already exists; refusing to alter it: $name"
done

# Generate credentials without printing them. Password alphabet is hex to keep
# PostgreSQL URL construction and psql variable quoting deterministic.
mapfile -t PASSWORDS < <(python3 - <<'PY_PASSWORDS'
import secrets
for _ in range(8):
    print(secrets.token_hex(32))
PY_PASSWORDS
)
[[ ${#PASSWORDS[@]} -eq 8 ]] || die "could not generate database credentials"
for i in 0 1 2 3; do
  # Go receives migration-owner credentials only through the dedicated DSN.
  # The private psql password file stores psql admin and runtime logins only.
  append_pgpass_entry "${DBS[$i]}" "${RUNTIMES[$i]}" "${PASSWORDS[$((i * 2 + 1))]}"
done

for i in 0 1 2 3; do
  owner="${OWNERS[$i]}"
  runtime="${RUNTIMES[$i]}"
  owner_password="${PASSWORDS[$((i * 2))]}"
  runtime_password="${PASSWORDS[$((i * 2 + 1))]}"

  create_login_role "$owner" "$owner_password"
  CREATED_ROLES+=("$owner")

  create_login_role "$runtime" "$runtime_password"
  CREATED_ROLES+=("$runtime")

  db="${DBS[$i]}"
  psql_admin --command="CREATE DATABASE \"$db\" OWNER \"$owner\";"
  CREATED_DBS+=("$db")
  # The admin URI now targets this new database in psql_admin_db. Add an exact
  # pgpass entry instead of a database wildcard; host, port, database, and user
  # all remain exact-match fields.
  append_pgpass_entry "$db" "$PGPASS_USER" "$ADMIN_PASSWORD"

  # PUBLIC receives neither CONNECT nor TEMPORARY on these databases. The
  # runtime role receives CONNECT only; in particular Witness must not inherit
  # or receive TEMPORARY (its runtime-role verifier explicitly rejects it).
  psql_admin --command="REVOKE ALL PRIVILEGES ON DATABASE \"$db\" FROM PUBLIC; GRANT CONNECT ON DATABASE \"$db\" TO \"$owner\", \"$runtime\";"
  psql_admin_db "$db" --command="GRANT USAGE, CREATE ON SCHEMA public TO \"$owner\";"
done
# The four exact admin pgpass entries are now in place. Do not retain the
# credential in the parent shell longer than required to create those entries.
unset ADMIN_PASSWORD

make_url() {
  local user="$1" password="$2" database="$3" credentials
  credentials="$user"
  if [[ -n "$password" ]]; then
    credentials="$user:$password"
  fi
  printf '%s://%s@%s/%s%s\n' "$ADMIN_SCHEME" "$credentials" "$MIGRATION_HOSTPORT" "$database" "$ADMIN_QUERY"
}

EA_MIGRATION_URL="$(make_url "${OWNERS[0]}" "${PASSWORDS[0]}" "${DBS[0]}")"
WITNESS_MIGRATION_URL="$(make_url "${OWNERS[1]}" "${PASSWORDS[2]}" "${DBS[1]}")"
ACCOUNT_MIGRATION_URL="$(make_url "${OWNERS[2]}" "${PASSWORDS[4]}" "${DBS[2]}")"
GLOBAL_MIGRATION_URL="$(make_url "${OWNERS[3]}" "${PASSWORDS[6]}" "${DBS[3]}")"

# Build migrations with the production PostgreSQL build tag, then run each
# against its dedicated database as that database's migration-owner role.
for pair in \
  "enrollment-authority-migrate|./cmd/enrollment-authority-migrate" \
  "witness-migrate|./cmd/witness-migrate" \
  "account-anchor-migrate|./cmd/account-anchor-migrate" \
  "tree-anchor-migrate|./cmd/tree-anchor-migrate"; do
  name="${pair%%|*}"
  package="${pair#*|}"
  (cd "$BACKEND_DIR" && go build -tags postgres -o "$TMP_DIR/$name" "$package") || die "failed to build $name"
done

(
  cd "$BACKEND_DIR"
  export KEEL_ENV=development
  export KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL="$EA_MIGRATION_URL"
  "$TMP_DIR/enrollment-authority-migrate"
  export KEEL_WITNESS_MIGRATION_DATABASE_URL="$WITNESS_MIGRATION_URL"
  "$TMP_DIR/witness-migrate"
  export KEEL_ACCOUNT_ANCHOR_MIGRATION_DATABASE_URL="$ACCOUNT_MIGRATION_URL"
  "$TMP_DIR/account-anchor-migrate"
  export KEEL_ANCHOR_MIGRATION_DATABASE_URL="$GLOBAL_MIGRATION_URL"
  "$TMP_DIR/tree-anchor-migrate"
) || die "one or more PostgreSQL schema migrations failed"

# Assert that every created table/sequence/function belongs to its dedicated
# migration owner before granting any runtime access.
for i in 0 1 2 3; do
  owner="${OWNERS[$i]}"
  db="${DBS[$i]}"
  bad="$(psql_admin_db "$db" -Atqc \
    "SELECT (SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p','S') AND pg_get_userbyid(relowner) <> '$owner') + (SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND pg_get_userbyid(proowner) <> '$owner');")"
  [[ "$bad" == "0" ]] || die "unexpected table/sequence/function owner detected in $db"
done

# Disable schema-owner logins after their one-time migrations. The objects
# remain owned by these NOLOGIN roles; runtime accounts are different roles.
for owner in "${OWNERS[@]}"; do
  psql_admin --command="ALTER ROLE \"$owner\" NOLOGIN PASSWORD NULL;"
done

apply_runtime_grants() {
  local db="$1" runtime="$2" sql="$3"
  sql="${sql//RUNTIME_ROLE_PLACEHOLDER/\"$runtime\"}"
  psql_admin_db "$db" --command="$sql"
}

# Enrollment Authority: only its idempotency reservation fields may be written.
apply_runtime_grants "${DBS[0]}" "${RUNTIMES[0]}" '
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT ON public.keel_enrollment_reservations TO RUNTIME_ROLE_PLACEHOLDER;
GRANT INSERT (idempotency_key_hash,request_digest,username,account_id,bootstrap_event_id) ON public.keel_enrollment_reservations TO RUNTIME_ROLE_PLACEHOLDER;
GRANT UPDATE (attestation_json,issued_at) ON public.keel_enrollment_reservations TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT ON public.keel_enrollment_schema_migrations TO RUNTIME_ROLE_PLACEHOLDER;
' || die "failed to apply Enrollment Authority runtime grants"

# Witness: scoped state updates, append-only history, one event sequence, and
# frontier deletion needed by the Merkle compaction algorithm. No TEMP privilege.
apply_runtime_grants "${DBS[1]}" "${RUNTIMES[1]}" '
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_accounts TO RUNTIME_ROLE_PLACEHOLDER;
GRANT UPDATE (last_envelope_version,last_payload_digest,updated_at) ON public.keel_witness_accounts TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_events TO RUNTIME_ROLE_PLACEHOLDER;
GRANT USAGE ON SEQUENCE public.keel_witness_events_event_sequence_seq TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_merkle_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT UPDATE (tree_size,root_hash,updated_at) ON public.keel_witness_merkle_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_merkle_leaves TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_merkle_nodes TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT, DELETE ON public.keel_witness_merkle_frontier TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_merkle_heads TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_instance TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_issuer_trust_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT UPDATE (bundle_version,bundle_digest,updated_at) ON public.keel_witness_issuer_trust_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_witness_issuer_trust_history TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT ON public.keel_witness_schema_migrations TO RUNTIME_ROLE_PLACEHOLDER;
' || die "failed to apply Witness runtime grants"

# Account Anchor: root identity stays immutable; only envelope head metadata can change.
apply_runtime_grants "${DBS[2]}" "${RUNTIMES[2]}" '
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_account_anchor_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT UPDATE (envelope_version,payload_digest,updated_at) ON public.keel_account_anchor_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_account_anchor_history TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT ON public.keel_account_anchor_schema_migrations TO RUNTIME_ROLE_PLACEHOLDER;
' || die "failed to apply Account Anchor runtime grants"

# Global Anchor: identity columns and append-only history remain unwritable.
apply_runtime_grants "${DBS[3]}" "${RUNTIMES[3]}" '
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_global_tree_anchor_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT UPDATE (tree_size,root_hash,tree_head_digest,witness_timestamp,witness_signature,anchor_sequence,anchored_at,receipt_signature) ON public.keel_global_tree_anchor_state TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT, INSERT ON public.keel_global_tree_anchor_history TO RUNTIME_ROLE_PLACEHOLDER;
GRANT SELECT ON public.keel_global_tree_anchor_schema_migrations TO RUNTIME_ROLE_PLACEHOLDER;
' || die "failed to apply Global Anchor runtime grants"

# Verify all runtime logins connect before writing the restricted overlay.
for i in 0 1 2 3; do
  runtime_url="$(make_url "${RUNTIMES[$i]}" "" "${DBS[$i]}")"
  PGPASSFILE="$ADMIN_PGPASSFILE" psql -X --no-psqlrc --no-password --set=ON_ERROR_STOP=1 -Atqc 'SELECT current_user' "$runtime_url" >/dev/null \
    || die "runtime role cannot connect to ${DBS[$i]}"
done

# The harness consumes only this overlay. Migration-owner credentials are never
# written to it or inherited by the service processes.
TEMP_ENV="$(umask 077; mktemp "${OUTPUT_ENV}.tmp.XXXXXX")"
write_export() {
  local name="$1" value="$2" quoted
  printf -v quoted '%q' "$value"
  printf 'export %s=%s\n' "$name" "$quoted" >> "$TEMP_ENV"
}
write_export KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL "$(make_url "${RUNTIMES[0]}" "${PASSWORDS[1]}" "${DBS[0]}")"
write_export KEEL_WITNESS_DATABASE_URL "$(make_url "${RUNTIMES[1]}" "${PASSWORDS[3]}" "${DBS[1]}")"
write_export KEEL_ACCOUNT_ANCHOR_DATABASE_URL "$(make_url "${RUNTIMES[2]}" "${PASSWORDS[5]}" "${DBS[2]}")"
write_export KEEL_ANCHOR_DATABASE_URL "$(make_url "${RUNTIMES[3]}" "${PASSWORDS[7]}" "${DBS[3]}")"
chmod 0600 "$TEMP_ENV"
mv "$TEMP_ENV" "$OUTPUT_ENV"

SUCCESS=1
printf 'Created four isolated PostgreSQL databases, migrated schemas, and applied least-privilege runtime grants.\n'
printf 'Runtime database overlay: %s (mode 0600)\n' "$OUTPUT_ENV"
printf 'Next: bash tools/run-mtls-process-gate.sh /path/to/keel-mtls-test.env %s\n' "$OUTPUT_ENV"
printf 'Migration-owner credentials were not persisted. Keep the runtime overlay private.\n'
