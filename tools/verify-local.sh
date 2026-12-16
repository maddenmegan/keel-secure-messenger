#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT INT TERM

echo "== Disposable mTLS PKI fixture generator tests =="
python3 "$ROOT_DIR/tools/test_mtls_fixture_generator.py"
echo "== mTLS PostgreSQL provisioner contract tests =="
python3 "$ROOT_DIR/tools/test_mtls_db_provisioner.py"
echo "== mTLS database URL policy tests =="
python3 "$ROOT_DIR/tools/test_mtls_database_url_policy.py"
echo "== mTLS harness certificate preflight unit tests =="
python3 "$ROOT_DIR/tools/test_mtls_gate_preflight.py"
echo "== PostgreSQL integration test ACL isolation contract tests =="
python3 "$ROOT_DIR/tools/test_postgres_acl_isolation.py"

cd "$ROOT_DIR/backend"
if [[ -n "$(gofmt -l ./cmd ./internal ./migrations)" ]]; then
  echo "Go source is not formatted:" >&2
  gofmt -l ./cmd ./internal ./migrations >&2
  exit 1
fi

echo "== Go unit tests =="
go test ./...
echo "== Go race detector (serial package execution) =="
# Keep package build/test scheduling serial without spawning one shell process
# per package. This race-tests every package and avoids fragile process
# substitution/loop behavior in constrained runners.
go test -p 1 -race -count=1 -timeout=90s ./...
echo "== Go vet =="
go vet ./...
echo "== Development API build =="
go build -o "$TEMP_DIR/keel-api" ./cmd/api
go build -o "$TEMP_DIR/keel-mtls-bootstrap-probe" ./cmd/mtls-bootstrap-probe
echo "== Development Anchor, Enrollment Authority and Witness binaries build =="
go build -o "$TEMP_DIR/keel-tree-anchor" ./cmd/tree-anchor
go build -o "$TEMP_DIR/keel-tree-anchor-migrate" ./cmd/tree-anchor-migrate
go build -o "$TEMP_DIR/keel-account-anchor" ./cmd/account-anchor
go build -o "$TEMP_DIR/keel-account-anchor-migrate" ./cmd/account-anchor-migrate
go build -o "$TEMP_DIR/keel-enrollment-authority-migrate" ./cmd/enrollment-authority-migrate
go build -o "$TEMP_DIR/keel-enrollment-authority" ./cmd/enrollment-authority
go build -o "$TEMP_DIR/keel-enrollment-authority-keygen" ./cmd/enrollment-authority-keygen
go build -o "$TEMP_DIR/keel-witness" ./cmd/witness
go build -o "$TEMP_DIR/keel-witness-migrate" ./cmd/witness-migrate

cd "$ROOT_DIR"
echo "== Cryptographic self-tests =="
bash "$ROOT_DIR/tools/crypto-selftest/run.sh"

echo "== GitHub Actions SHA pin audit =="
bash "$ROOT_DIR/tools/check-actions-pinned.sh"

echo "== Local verification complete =="
echo "Note: this script does not certify PostgreSQL integration, Android Gradle builds, device Keystore behavior, MLS interoperability, cloud storage, or production security readiness."
