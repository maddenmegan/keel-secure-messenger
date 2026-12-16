#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'USAGE'
KEEL five-process mTLS readiness gate (development/test only)

Usage:
  tools/run-mtls-process-gate.sh /absolute/path/to/keel-mtls-test.env [runtime-databases.env]

The first env file is trusted shell syntax, must be mode 0600/0400, and contains
PKI/signing material. The optional second mode-0600/0400 file overrides its four
runtime database URLs; create it with tools/provision-mtls-test-databases.sh.

The script preflights six client certificate/key pairs and all four fingerprint
allowlists, builds the four PostgreSQL-enabled stateful services plus the API
and bootstrap-probe binaries, starts the services as separate OS processes,
checks their chained readiness paths, runs a signed first-device bootstrap plus
an exact idempotent retry, then verifies missing-certificate,
unpinned-certificate and TLS-1.2 rejection.
It never runs migrations, changes database roles, or touches GitHub.
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

[[ $# -le 2 ]] || { usage >&2; exit 2; }
ENV_FILE="${1:-${KEEL_TEST_MTLS_ENV_FILE:-}}"
DB_ENV_FILE="${2:-}"
[[ -n "$ENV_FILE" ]] || { usage >&2; exit 2; }
ENV_FILES=("$ENV_FILE")
[[ -z "$DB_ENV_FILE" ]] || ENV_FILES+=("$DB_ENV_FILE")
for candidate in "${ENV_FILES[@]}"; do
  [[ -f "$candidate" && ! -L "$candidate" ]] || die "test environment file must be a regular non-symlink file: $candidate"
  candidate_mode="$(stat -c '%a' "$candidate")"
  [[ "$candidate_mode" == "600" || "$candidate_mode" == "400" ]] || die "test environment file mode must be exactly 0600 or 0400: $candidate"
done
[[ -z "$DB_ENV_FILE" || "$DB_ENV_FILE" != "$ENV_FILE" ]] || die "PKI and database environment files must be separate"

# These are trusted local test files. Do not source files downloaded from an
# untrusted source: they contain shell syntax.
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
if [[ -n "$DB_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$DB_ENV_FILE"
fi
set +a
# Migration-owner credentials are used only by the provisioner. Never pass
# such credentials through to the long-running test services.
unset KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL KEEL_WITNESS_MIGRATION_DATABASE_URL
unset KEEL_ACCOUNT_ANCHOR_MIGRATION_DATABASE_URL KEEL_ANCHOR_MIGRATION_DATABASE_URL

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"

for tool in go curl python3 stat ps tr tail openssl; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool is missing: $tool"
done

# Fixed defaults are loopback-only. URLs are derived from the same listen
# addresses so HTTPS hostname verification uses the certificate IP/DNS SAN.
: "${KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR:=127.0.0.1:18443}"
: "${KEEL_ANCHOR_LISTEN_ADDR:=127.0.0.1:18444}"
: "${KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR:=127.0.0.1:18446}"
: "${KEEL_WITNESS_LISTEN_ADDR:=127.0.0.1:18445}"
: "${KEEL_HTTP_ADDR:=127.0.0.1:18080}"
: "${KEEL_WITNESS_ACCOUNT_ANCHOR_URL:=https://${KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR}}"
: "${KEEL_WITNESS_TREE_ANCHOR_URL:=https://${KEEL_ANCHOR_LISTEN_ADDR}}"
: "${KEEL_ENROLLMENT_AUTHORITY_URL:=https://${KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR}}"
: "${KEEL_WITNESS_URL:=https://${KEEL_WITNESS_LISTEN_ADDR}}"

export KEEL_ENV=development
export KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR KEEL_ANCHOR_LISTEN_ADDR
export KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR KEEL_WITNESS_LISTEN_ADDR KEEL_HTTP_ADDR
export KEEL_WITNESS_ACCOUNT_ANCHOR_URL KEEL_WITNESS_TREE_ANCHOR_URL
export KEEL_ENROLLMENT_AUTHORITY_URL KEEL_WITNESS_URL

required_vars=(
  KEEL_REGISTRATION_TOKEN
  KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL KEEL_WITNESS_DATABASE_URL
  KEEL_ACCOUNT_ANCHOR_DATABASE_URL KEEL_ANCHOR_DATABASE_URL
  KEEL_ENROLLMENT_AUTHORITY_ISSUER_ID KEEL_ENROLLMENT_AUTHORITY_ISSUER_KEY_ID
  KEEL_ENROLLMENT_AUTHORITY_WITNESS_ID KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE
  KEEL_WITNESS_LOG_ID KEEL_WITNESS_ID KEEL_WITNESS_ISSUER_ID
  KEEL_WITNESS_ISSUER_TRUST_ROOT_PUBLIC_KEY KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE
  KEEL_WITNESS_SIGNING_KEY_FILE KEEL_WITNESS_TREE_ANCHOR_PUBLIC_KEY
  KEEL_ANCHOR_LOG_ID KEEL_ANCHOR_WITNESS_KEY_ID KEEL_ANCHOR_WITNESS_PUBLIC_KEY
  KEEL_ANCHOR_SIGNING_KEY_FILE
  KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE
  KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256
  KEEL_WITNESS_TLS_CERT_FILE KEEL_WITNESS_TLS_KEY_FILE
  KEEL_WITNESS_CLIENT_CA_FILE KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256
  KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE
  KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256
  KEEL_ANCHOR_TLS_CERT_FILE KEEL_ANCHOR_TLS_KEY_FILE
  KEEL_ANCHOR_CLIENT_CA_FILE KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256
  KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE
  KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE KEEL_WITNESS_TLS_CA_FILE
  KEEL_WITNESS_MTLS_CERT_FILE KEEL_WITNESS_MTLS_KEY_FILE
  KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE
  KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE
  KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE
  KEEL_TEST_UNPINNED_API_CERT_FILE KEEL_TEST_UNPINNED_API_KEY_FILE
  KEEL_TEST_UNPINNED_WITNESS_CERT_FILE KEEL_TEST_UNPINNED_WITNESS_KEY_FILE
)
for name in "${required_vars[@]}"; do
  [[ -n "${!name:-}" ]] || die "required variable is empty or unset: $name"
done

(( ${#KEEL_REGISTRATION_TOKEN} >= 32 )) || die "KEEL_REGISTRATION_TOKEN must contain at least 32 characters"
[[ "$KEEL_ENROLLMENT_AUTHORITY_ISSUER_ID" == "$KEEL_WITNESS_ISSUER_ID" ]] || die "Enrollment Authority and Witness issuer IDs must match"
[[ "$KEEL_ENROLLMENT_AUTHORITY_WITNESS_ID" == "$KEEL_WITNESS_ID" ]] || die "Enrollment Authority and Witness IDs must match"
[[ "$KEEL_ANCHOR_LOG_ID" == "$KEEL_WITNESS_LOG_ID" ]] || die "Witness and Global Anchor log IDs must match"

# Refuse non-loopback listeners and non-test databases before building or
# starting any service. All four service databases must be separate *_test DBs.
for address in \
  "$KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR" "$KEEL_ANCHOR_LISTEN_ADDR" \
  "$KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR" "$KEEL_WITNESS_LISTEN_ADDR" "$KEEL_HTTP_ADDR"; do
  [[ "$address" =~ ^(127\.0\.0\.1|localhost):[0-9]{1,5}$ ]] || die "listener must be loopback host:port: $address"
done

export KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR KEEL_ANCHOR_LISTEN_ADDR
export KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR KEEL_WITNESS_LISTEN_ADDR KEEL_HTTP_ADDR
python3 - <<'PY_PORTS' || die "each service must use a distinct loopback listen address"
import os
names = (
    "KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR", "KEEL_ANCHOR_LISTEN_ADDR",
    "KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR", "KEEL_WITNESS_LISTEN_ADDR",
    "KEEL_HTTP_ADDR",
)
ports = [int(os.environ[name].rsplit(":", 1)[1]) for name in names]
if len(set(ports)) != len(ports) or any(port < 1024 or port > 65535 for port in ports):
    raise SystemExit(1)
PY_PORTS

for pair in \
  "KEEL_WITNESS_ACCOUNT_ANCHOR_URL|$KEEL_ACCOUNT_ANCHOR_LISTEN_ADDR" \
  "KEEL_WITNESS_TREE_ANCHOR_URL|$KEEL_ANCHOR_LISTEN_ADDR" \
  "KEEL_ENROLLMENT_AUTHORITY_URL|$KEEL_ENROLLMENT_AUTHORITY_LISTEN_ADDR" \
  "KEEL_WITNESS_URL|$KEEL_WITNESS_LISTEN_ADDR"; do
  url_name="${pair%%|*}"
  listen_address="${pair#*|}"
  URL_VALUE="${!url_name}"
  LISTEN_VALUE="$listen_address"
  export URL_VALUE LISTEN_VALUE
  python3 - <<'PY_VALIDATE' || die "$url_name must be an HTTPS origin on its matching loopback listener"
import os
from urllib.parse import urlsplit
u = urlsplit(os.environ["URL_VALUE"])
listen_host, listen_port = os.environ["LISTEN_VALUE"].rsplit(":", 1)
url_port = u.port or 443
if u.scheme != "https" or u.hostname not in ("127.0.0.1", "localhost"):
    raise SystemExit(1)
if u.username is not None or u.password is not None or u.query or u.fragment or u.path not in ("", "/"):
    raise SystemExit(1)
if u.hostname != listen_host or str(url_port) != listen_port:
    raise SystemExit(1)
PY_VALIDATE
done
unset URL_VALUE LISTEN_VALUE

python3 "$ROOT_DIR/tools/validate-mtls-database-urls.py" || die "service database URLs must be four distinct loopback *_test targets with no libpq host/service overrides"

export KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL KEEL_WITNESS_DATABASE_URL
export KEEL_ACCOUNT_ANCHOR_DATABASE_URL KEEL_ANCHOR_DATABASE_URL
python3 - <<'PY_DB_UNIQUENESS' || die "the four service database URLs must resolve to four distinct *_test databases"
import os
from urllib.parse import urlsplit, unquote
names = (
    "KEEL_ENROLLMENT_AUTHORITY_DATABASE_URL", "KEEL_WITNESS_DATABASE_URL",
    "KEEL_ACCOUNT_ANCHOR_DATABASE_URL", "KEEL_ANCHOR_DATABASE_URL",
)
identities = []
for name in names:
    u = urlsplit(os.environ[name])
    database = unquote(u.path.lstrip("/").split("/", 1)[0])
    username = unquote(u.username or "")
    if not username:
        raise SystemExit(1)
    identities.append((u.hostname, u.port or 5432, database))
if len(set(identities)) != 4:
    raise SystemExit(1)
if len({unquote(urlsplit(os.environ[name]).username or "") for name in names}) != 4:
    raise SystemExit(1)
PY_DB_UNIQUENESS

required_files=(
  "$KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE" "$KEEL_WITNESS_SIGNING_KEY_FILE"
  "$KEEL_WITNESS_ISSUER_TRUST_BUNDLE_FILE" "$KEEL_ANCHOR_SIGNING_KEY_FILE"
  "$KEEL_ENROLLMENT_AUTHORITY_TLS_CERT_FILE" "$KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE"
  "$KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE" "$KEEL_WITNESS_TLS_CERT_FILE"
  "$KEEL_WITNESS_TLS_KEY_FILE" "$KEEL_WITNESS_CLIENT_CA_FILE"
  "$KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE" "$KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE"
  "$KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE" "$KEEL_ANCHOR_TLS_CERT_FILE"
  "$KEEL_ANCHOR_TLS_KEY_FILE" "$KEEL_ANCHOR_CLIENT_CA_FILE"
  "$KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE" "$KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE"
  "$KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE" "$KEEL_WITNESS_TLS_CA_FILE"
  "$KEEL_WITNESS_MTLS_CERT_FILE" "$KEEL_WITNESS_MTLS_KEY_FILE"
  "$KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE" "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE"
  "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE" "$KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE"
  "$KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE" "$KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE"
  "$KEEL_TEST_UNPINNED_API_CERT_FILE" "$KEEL_TEST_UNPINNED_API_KEY_FILE"
  "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" "$KEEL_TEST_UNPINNED_WITNESS_KEY_FILE"
)
for file in "${required_files[@]}"; do
  [[ -f "$file" && ! -L "$file" ]] || die "required file is not a regular non-symlink file: $file"
done

private_files=(
  "$KEEL_ENROLLMENT_AUTHORITY_SIGNING_KEY_FILE" "$KEEL_WITNESS_SIGNING_KEY_FILE"
  "$KEEL_ANCHOR_SIGNING_KEY_FILE" "$KEEL_ENROLLMENT_AUTHORITY_TLS_KEY_FILE"
  "$KEEL_WITNESS_TLS_KEY_FILE" "$KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE" "$KEEL_ANCHOR_TLS_KEY_FILE"
  "$KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE" "$KEEL_WITNESS_MTLS_KEY_FILE"
  "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE" "$KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE"
  "$KEEL_TEST_UNPINNED_API_KEY_FILE" "$KEEL_TEST_UNPINNED_WITNESS_KEY_FILE"
)
for file in "${private_files[@]}"; do
  mode="$(stat -c '%a' "$file")"
  (( (8#$mode & 077) == 0 )) || die "private key must not be accessible by group/other users (mode 0600 recommended): $file"
done

# Reject mismatched certificate/key pairs before any process starts. This
# prevents a negative test from passing merely because curl could not load
# the supplied identity.
PREFLIGHT_TOOL="$ROOT_DIR/tools/mtls_gate_preflight.py"
[[ -f "$PREFLIGHT_TOOL" && ! -L "$PREFLIGHT_TOOL" ]] || die "mTLS preflight helper is missing or is not a regular file"
for pair in \
  "API-to-Enrollment-Authority|$KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE|$KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE" \
  "API-to-Witness|$KEEL_WITNESS_MTLS_CERT_FILE|$KEEL_WITNESS_MTLS_KEY_FILE" \
  "Witness-to-Account-Anchor|$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE|$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE" \
  "Witness-to-Global-Anchor|$KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE|$KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE" \
  "Unpinned-API-negative-identity|$KEEL_TEST_UNPINNED_API_CERT_FILE|$KEEL_TEST_UNPINNED_API_KEY_FILE" \
  "Unpinned-Witness-negative-identity|$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE|$KEEL_TEST_UNPINNED_WITNESS_KEY_FILE"; do
  label="${pair%%|*}"
  remainder="${pair#*|}"
  cert="${remainder%%|*}"
  key="${remainder#*|}"
  python3 "$PREFLIGHT_TOOL" verify-keypair --cert "$cert" --key "$key" --label "$label" || die "certificate/private-key preflight failed: $label"
done

# Every real caller identity must be included in the receiving service's
# fingerprint allowlist. The two negative identities must be excluded from
# both receiving allowlists; this avoids false-positive rejection results.
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE" --raw "$KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256" --expect present --label "API-to-Enrollment-Authority" || die "Enrollment Authority allowlist does not pin the configured API client"
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_WITNESS_MTLS_CERT_FILE" --raw "$KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256" --expect present --label "API-to-Witness" || die "Witness allowlist does not pin the configured API client"
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE" --raw "$KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256" --expect present --label "Witness-to-Account-Anchor" || die "Account Anchor allowlist does not pin the configured Witness client"
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE" --raw "$KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256" --expect present --label "Witness-to-Global-Anchor" || die "Global Anchor allowlist does not pin the configured Witness client"

python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_TEST_UNPINNED_API_CERT_FILE" --raw "$KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256" --expect absent --label "Unpinned-API-at-Enrollment-Authority" || die "negative API certificate is present in the Enrollment Authority allowlist"
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_TEST_UNPINNED_API_CERT_FILE" --raw "$KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256" --expect absent --label "Unpinned-API-at-Witness" || die "negative API certificate is present in the Witness allowlist"
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" --raw "$KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256" --expect absent --label "Unpinned-Witness-at-Account-Anchor" || die "negative Witness certificate is present in the Account Anchor allowlist"
python3 "$PREFLIGHT_TOOL" check-allowlist --cert "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" --raw "$KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256" --expect absent --label "Unpinned-Witness-at-Global-Anchor" || die "negative Witness certificate is present in the Global Anchor allowlist"

# These negative-test certificates must otherwise chain to the client CAs and
# be valid client certificates; rejection should therefore exercise pinning.
openssl verify -purpose sslclient -CAfile "$KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE" "$KEEL_TEST_UNPINNED_API_CERT_FILE" >/dev/null || die "unpinned API certificate is not valid under the Enrollment Authority client CA"
openssl verify -purpose sslclient -CAfile "$KEEL_WITNESS_CLIENT_CA_FILE" "$KEEL_TEST_UNPINNED_API_CERT_FILE" >/dev/null || die "unpinned API certificate is not valid under the Witness client CA"
openssl verify -purpose sslclient -CAfile "$KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE" "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" >/dev/null || die "unpinned Witness certificate is not valid under the Account Anchor client CA"
openssl verify -purpose sslclient -CAfile "$KEEL_ANCHOR_CLIENT_CA_FILE" "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" >/dev/null || die "unpinned Witness certificate is not valid under the Global Anchor client CA"

# The API process must use in-memory test storage. The target is deliberately
# disposable and no API database URL or persistent data directory is allowed.
unset KEEL_DATABASE_URL KEEL_DATA_DIR

TMP_DIR="$(mktemp -d -t keel-mtls-process.XXXXXX)"
PIDS=()
NAMES=()
cleanup() {
  local status=$?
  trap - EXIT
  for ((i=${#PIDS[@]}-1; i>=0; i--)); do
    kill -TERM "${PIDS[$i]}" 2>/dev/null || true
  done
  for ((i=${#PIDS[@]}-1; i>=0; i--)); do
    local pid="${PIDS[$i]}"
    for _ in {1..30}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if (( status != 0 )); then
    echo "\n--- KEEL process logs (last 80 lines each) ---" >&2
    for name in "${NAMES[@]}"; do
      echo "### $name" >&2
      tail -n 80 "$TMP_DIR/$name.log" >&2 2>/dev/null || true
    done
  fi
  rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT

start_process() {
  local name="$1" binary="$2"
  shift 2
  echo "Starting $name process..."
  "$binary" "$@" >"$TMP_DIR/$name.log" 2>&1 &
  PIDS+=("$!")
  NAMES+=("$name")
}

assert_ready() {
  local name="$1" url="$2" path="$3" ca="$4" cert="$5" key="$6" response
  response="$(curl --noproxy '*' --silent --show-error --fail \
    --connect-timeout 2 --max-time 5 --cacert "$ca" --cert "$cert" --key "$key" \
    "$url$path" 2>/dev/null)" || return 1
  [[ -n "$response" ]] || return 1
  echo "READY: $name"
}

wait_ready() {
  local name="$1" url="$2" path="$3" ca="$4" cert="$5" key="$6"
  local pid="${PIDS[$((${#PIDS[@]} - 1))]}" state
  for _ in {1..60}; do
    state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ' || true)"
    if [[ -z "$state" || "$state" == Z* ]]; then
      echo "Process exited before $name became ready; log follows:" >&2
      tail -n 80 "$TMP_DIR/${NAMES[$((${#NAMES[@]} - 1))]}.log" >&2 || true
      die "$name process exited during startup"
    fi
    if assert_ready "$name" "$url" "$path" "$ca" "$cert" "$key"; then return 0; fi
    sleep 1
  done
  die "$name did not become ready within 60 seconds"
}

expect_handshake_rejected() {
  local label="$1" url="$2" path="$3" ca="$4" cert="${5:-}" key="${6:-}" extra=() http_code curl_status
  if [[ -n "$cert" || -n "$key" ]]; then
    [[ -n "$cert" && -n "$key" ]] || die "certificate/key pair missing for negative case: $label"
    extra+=(--cert "$cert" --key "$key")
  fi
  set +e
  http_code="$(curl --noproxy '*' --silent --show-error --output /dev/null --write-out '%{http_code}' \
    --connect-timeout 2 --max-time 5 --cacert "$ca" "${extra[@]}" \
    "$url$path" 2>/dev/null)"
  curl_status=$?
  set -e
  [[ "$curl_status" -ne 0 && "$http_code" == "000" ]] || die "$label did not fail during the TLS handshake (curl=$curl_status, HTTP=$http_code)"
  echo "REJECTED during TLS handshake as expected: $label"
}

expect_http_unauthorized() {
  local label="$1" url="$2" path="$3" ca="$4" cert="$5" key="$6" http_code curl_status
  set +e
  http_code="$(curl --noproxy '*' --silent --show-error --output /dev/null --write-out '%{http_code}' \
    --connect-timeout 2 --max-time 5 --cacert "$ca" --cert "$cert" --key "$key" \
    "$url$path" 2>/dev/null)"
  curl_status=$?
  set -e
  [[ "$curl_status" -eq 0 && "$http_code" == "401" ]] || die "$label did not return the expected HTTP 401 (curl=$curl_status, HTTP=$http_code)"
  echo "REJECTED by fingerprint authorization as expected: $label (HTTP 401)"
}

expect_tls12_rejected() {
  local label="$1" url="$2" path="$3" ca="$4" cert="$5" key="$6"
  local http_code curl_status
  set +e
  http_code="$(curl --noproxy '*' --silent --show-error --output /dev/null --write-out '%{http_code}' --tls-max 1.2 \
    --connect-timeout 2 --max-time 5 --cacert "$ca" --cert "$cert" --key "$key" \
    "$url$path" 2>/dev/null)"
  curl_status=$?
  set -e
  [[ "$curl_status" -ne 0 && "$http_code" == "000" ]] || die "$label did not reject TLS 1.2 at the handshake (curl=$curl_status, HTTP=$http_code)"
  echo "REJECTED TLS 1.2 at handshake as expected: $label"
}

cd "$BACKEND_DIR"
echo "Building PostgreSQL-enabled service binaries..."
go build -tags postgres -o "$TMP_DIR/keel-account-anchor" ./cmd/account-anchor
go build -tags postgres -o "$TMP_DIR/keel-tree-anchor" ./cmd/tree-anchor
go build -tags postgres -o "$TMP_DIR/keel-enrollment-authority" ./cmd/enrollment-authority
go build -tags postgres -o "$TMP_DIR/keel-witness" ./cmd/witness
go build -o "$TMP_DIR/keel-api" ./cmd/api
go build -o "$TMP_DIR/keel-mtls-bootstrap-probe" ./cmd/mtls-bootstrap-probe

# Dependency order: Witness requires both Anchors; API readiness checks both
# Enrollment Authority and Witness; Witness readiness checks both Anchors.
start_process account-anchor "$TMP_DIR/keel-account-anchor"
wait_ready "Account Anchor" "$KEEL_WITNESS_ACCOUNT_ANCHOR_URL" "/v1/account-anchor/ready" \
  "$KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE" \
  "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE" "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE"

start_process global-tree-anchor "$TMP_DIR/keel-tree-anchor"
wait_ready "Global Tree Anchor" "$KEEL_WITNESS_TREE_ANCHOR_URL" "/v1/anchor/ready" \
  "$KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE" \
  "$KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE" "$KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE"

start_process enrollment-authority "$TMP_DIR/keel-enrollment-authority"
wait_ready "Enrollment Authority" "$KEEL_ENROLLMENT_AUTHORITY_URL" "/readyz" \
  "$KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE" \
  "$KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE" "$KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE"

start_process witness "$TMP_DIR/keel-witness"
wait_ready "Witness" "$KEEL_WITNESS_URL" "/readyz" "$KEEL_WITNESS_TLS_CA_FILE" \
  "$KEEL_WITNESS_MTLS_CERT_FILE" "$KEEL_WITNESS_MTLS_KEY_FILE"

start_process api "$TMP_DIR/keel-api"
api_pid="${PIDS[$((${#PIDS[@]} - 1))]}"
api_ready=false
for _ in {1..60}; do
  api_state="$(ps -o stat= -p "$api_pid" 2>/dev/null | tr -d ' ' || true)"
  if [[ -z "$api_state" || "$api_state" == Z* ]]; then
    echo "API process exited before readiness; log follows:" >&2
    tail -n 80 "$TMP_DIR/api.log" >&2 || true
    die "API process exited during startup"
  fi
  if curl --noproxy '*' --silent --show-error --fail --connect-timeout 2 --max-time 5 \
      "http://${KEEL_HTTP_ADDR}/readyz" >/dev/null 2>&1; then
    api_ready=true
    break
  fi
  sleep 1
done
[[ "$api_ready" == true ]] || die "API readiness chain did not become ready"
echo "READY: API (chained Enrollment Authority + Witness + both Anchors)"

# Exercise the real cross-process first-device path after readiness. The probe
# creates ephemeral P-256 device keys and an Ed25519 account-root key, signs
# the canonical V2 binding transcript, then requires an exact idempotent retry.
"$TMP_DIR/keel-mtls-bootstrap-probe" -url "http://${KEEL_HTTP_ADDR}" || die "real-process account bootstrap transaction failed"

# Mandatory client certificate and exact leaf fingerprint are checked on all
# four TLS listeners. The unpinned test identities must chain to the relevant
# client CA but must not appear in the configured SHA-256 allowlists.
expect_handshake_rejected "Enrollment Authority without client certificate" "$KEEL_ENROLLMENT_AUTHORITY_URL" "/readyz" "$KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE"
expect_handshake_rejected "Witness without client certificate" "$KEEL_WITNESS_URL" "/readyz" "$KEEL_WITNESS_TLS_CA_FILE"
expect_handshake_rejected "Account Anchor without client certificate" "$KEEL_WITNESS_ACCOUNT_ANCHOR_URL" "/v1/account-anchor/ready" "$KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE"
expect_handshake_rejected "Global Tree Anchor without client certificate" "$KEEL_WITNESS_TREE_ANCHOR_URL" "/v1/anchor/ready" "$KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE"

expect_handshake_rejected "Enrollment Authority unpinned API certificate" "$KEEL_ENROLLMENT_AUTHORITY_URL" "/readyz" "$KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE" "$KEEL_TEST_UNPINNED_API_CERT_FILE" "$KEEL_TEST_UNPINNED_API_KEY_FILE"
expect_http_unauthorized "Witness unpinned API certificate" "$KEEL_WITNESS_URL" "/readyz" "$KEEL_WITNESS_TLS_CA_FILE" "$KEEL_TEST_UNPINNED_API_CERT_FILE" "$KEEL_TEST_UNPINNED_API_KEY_FILE"
expect_http_unauthorized "Account Anchor unpinned Witness certificate" "$KEEL_WITNESS_ACCOUNT_ANCHOR_URL" "/v1/account-anchor/ready" "$KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE" "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" "$KEEL_TEST_UNPINNED_WITNESS_KEY_FILE"
expect_http_unauthorized "Global Tree Anchor unpinned Witness certificate" "$KEEL_WITNESS_TREE_ANCHOR_URL" "/v1/anchor/ready" "$KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE" "$KEEL_TEST_UNPINNED_WITNESS_CERT_FILE" "$KEEL_TEST_UNPINNED_WITNESS_KEY_FILE"

expect_tls12_rejected "Enrollment Authority" "$KEEL_ENROLLMENT_AUTHORITY_URL" "/readyz" "$KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE" "$KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE" "$KEEL_ENROLLMENT_AUTHORITY_MTLS_KEY_FILE"
expect_tls12_rejected "Witness" "$KEEL_WITNESS_URL" "/readyz" "$KEEL_WITNESS_TLS_CA_FILE" "$KEEL_WITNESS_MTLS_CERT_FILE" "$KEEL_WITNESS_MTLS_KEY_FILE"
expect_tls12_rejected "Account Anchor" "$KEEL_WITNESS_ACCOUNT_ANCHOR_URL" "/v1/account-anchor/ready" "$KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE" "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE" "$KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_KEY_FILE"
expect_tls12_rejected "Global Tree Anchor" "$KEEL_WITNESS_TREE_ANCHOR_URL" "/v1/anchor/ready" "$KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE" "$KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE" "$KEEL_WITNESS_TREE_ANCHOR_MTLS_KEY_FILE"

echo "PASS: five separate service processes, four positive mTLS edges, and negative certificate/TLS checks."
echo "Scope: readiness-chain transport acceptance only; not account enrollment transaction, PostgreSQL crash recovery, certificate rotation, or production approval."
