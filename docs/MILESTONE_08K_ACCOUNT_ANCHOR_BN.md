# KEEL — Milestone 08K follow-up: independent Account Monotonic Anchor

**তারিখ:** ১১ ডিসেম্বর ২০২৬  
**অবস্থা:** Local development implementation; live PostgreSQL/deployment/API integration pending.

## কেন এই component দরকার

08K-এর `SQLWitness` interface `MonotonicAnchor` বাধ্যতামূলক করে। এটি প্রতি account-এর Root Public Key, bootstrap event ID, issuer attestation digest এবং সর্বশেষ Recovery Envelope version/digest Witness database থেকে আলাদা failure domain-এ ধরে রাখে। 08L-এর `TransparencyTreeAnchor` global Merkle log-কে রক্ষা করে; এটি এই per-account anchor-এর বিকল্প নয়।

## নতুন source

- `backend/internal/accountanchor/service.go` — existing `recoverywitness.MonotonicAnchor` contract-এর service implementation.
- `backend/internal/accountanchor/sql_store.go` — dedicated PostgreSQL state/history, atomic per-account update, checksum migration, least-privilege verifier, runtime singleton lock এবং bounded startup history audit.
- `backend/internal/accountanchor/http.go` — TLS 1.3/mTLS HTTP API এবং HTTPS+mTLS client adapter.
- `backend/internal/accountanchor/memory_store.go` — test/development fake only; production security নয়.
- `backend/cmd/account-anchor` — standalone development service.
- `backend/cmd/account-anchor-migrate` — schema-owner migration executable.
- `backend/internal/accountanchor/*_test.go` — monotonic contract, HTTPS/mTLS, certificate allowlist, conflict ও fail-closed tests; PostgreSQL lifecycle test build-tagged.

## State-machine rules

1. Account root registration immutable এবং exact duplicate retry idempotent.
2. Initial anchor state হলো envelope version `0` এবং zero payload digest.
3. নতুন envelope ঠিক আগের version-এর successor হতে হবে (`N -> N+1`).
4. Retry শুধু একই version এবং একই digest হলে idempotent.
5. Root public key, bootstrap event ID বা attestation digest বদলালে mismatch.
6. `VerifyHead` account binding, version ও digest তিনটিই exact match না হলে fail.
7. State update এবং append-only history record একই PostgreSQL transaction-এ commit হয়.
8. History UPDATE/DELETE/TRUNCATE trigger দিয়ে blocked; startup-এ history version chain contiguous কিনা এবং terminal record state-এর সঙ্গে মেলে কিনা যাচাই হয়.

এই service নিজে client-এর root signature যাচাই করে না। Root authorization ও envelope signature যাচাইয়ের দায়িত্ব Witness-এর। Account Anchor-এর দায়িত্ব আলাদা anti-rollback state ধরে রাখা।

## HTTP API (mTLS only)

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/account-anchor/ready` | DB/service readiness |
| POST | `/v1/account-anchor/root/register` | Immutable account root binding |
| POST | `/v1/account-anchor/head/advance` | Exact next envelope version/digest CAS |
| POST | `/v1/account-anchor/head/verify` | Current version/digest exact-match verification |

All POST bodies are strict JSON. Unknown fields, trailing JSON values, query parameters, non-JSON bodies, oversized requests and untrusted/unauthorized client certificates are rejected. Service responses use 204 on success, 409 on state mismatch, and 503 on unavailability.

The client refuses non-HTTPS URLs, custom TLS dialers that could bypass normal certificate verification, missing mTLS identity, TLS below 1.3, and redirects. It maps remote conflict to `recoverywitness.ErrAnchorMismatch` and transport/service failure to `recoverywitness.ErrAnchorUnavailable`.

## Database and operation

The database must be separate from:
- primary KEEL application PostgreSQL;
- Witness PostgreSQL;
- Global Transparency Anchor PostgreSQL.

The code cannot prove physical separation. Separate DB service, IAM/credentials, administrator, network policy, storage and backup/restore control are operator requirements.

The Account Anchor must have its own PostgreSQL database. Provision the database-level roles as an administrator; set passwords through a secret manager, not shell history. The migration role must own the dedicated database's `public` schema because the migration locks down schema creation and owns the resulting tables/functions:

```sql
CREATE ROLE keel_account_anchor_owner LOGIN NOINHERIT;
CREATE ROLE keel_account_anchor_runtime LOGIN NOINHERIT;
GRANT CONNECT ON DATABASE keel_account_anchor TO keel_account_anchor_owner, keel_account_anchor_runtime;
ALTER SCHEMA public OWNER TO keel_account_anchor_owner;
```

Run migration using the owner credential (or use `SET ROLE` to it):

```sh
cd backend
KEEL_ENV=development \
KEEL_ACCOUNT_ANCHOR_MIGRATION_DATABASE_URL='postgres://keel_account_anchor_owner:...@db/keel_account_anchor?sslmode=verify-full' \
go run -tags postgres ./cmd/account-anchor-migrate
```

Grant the service role only the required privileges after migration:

```sql
GRANT USAGE ON SCHEMA public TO keel_account_anchor_runtime;
GRANT SELECT, INSERT ON public.keel_account_anchor_state TO keel_account_anchor_runtime;
GRANT UPDATE (envelope_version, payload_digest, updated_at) ON public.keel_account_anchor_state TO keel_account_anchor_runtime;
GRANT SELECT, INSERT ON public.keel_account_anchor_history TO keel_account_anchor_runtime;
GRANT SELECT ON public.keel_account_anchor_schema_migrations TO keel_account_anchor_runtime;
```

The runtime account must not own these tables, be a member of the owner role, be a superuser, create objects in `public`, or mutate history/migration metadata. Do not grant membership in the owner role to the runtime role. Its state-table `UPDATE` is column-scoped to `envelope_version`, `payload_digest`, and `updated_at`; root identity, bootstrap event, and issuer attestation columns are not updateable by the runtime role.

Start the development server with `KEEL_ACCOUNT_ANCHOR_DATABASE_URL`, `KEEL_ACCOUNT_ANCHOR_TLS_CERT_FILE`, `KEEL_ACCOUNT_ANCHOR_TLS_KEY_FILE`, `KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE`, and `KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256` configured. Listen defaults to `127.0.0.1:8444`. The private key must be a regular non-symlink file with group/other permissions removed. The process verifies the schema, role, singleton advisory lock and full history before opening the listener; it stops if its DB singleton lock is lost.

`KEEL_ENV=production` is deliberately rejected. There is no KMS/HSM-backed anchor, production deployment manifest, automated certificate lifecycle or external monitoring yet.

## Local verification evidence

- `go test ./...` — pass.
- `go vet ./...` — pass.
- Account Anchor service exact retry, stale version, skipped version, changed digest, root substitution and unavailable-store tests — pass.
- TLS 1.3 mTLS success, missing certificate rejection, trusted-but-not-allowlisted certificate rejection, HTTPS-only client configuration — pass.
- Live PostgreSQL test exists at `backend/internal/accountanchor/sql_integration_test.go` under `-tags postgres`. It creates distinct migration-owner and least-privilege runtime roles, verifies that the runtime role is accepted and the superuser is rejected, confirms the runtime role cannot update the immutable root public key, then exercises schema verification, root registration, exact retry, monotonic CAS, competing concurrent updates, append-only trigger behavior, singleton lock and restart history audit. It has not yet run against a real PostgreSQL server in this environment because no PostgreSQL/container runtime was available and the actual driver could not be downloaded.

## Acceptance gates still open

- [ ] Run `go test -tags postgres` against the real disposable PostgreSQL service in CI.
- [ ] Verify migration owner and separate restricted runtime-role grants in live PostgreSQL.
- [ ] Run restart, concurrent CAS, uncertain commit, trigger immutability and stale backup/restore drills.
- [ ] Deploy account Anchor in a genuinely independent administration/storage/backup failure domain.
- [ ] Add KMS/HSM, credential rotation/revocation, monitoring and external security review.
- [ ] Implement Enrollment Authority, issuer-key rotation/revocation and connect its attestation contract to the Witness bootstrap flow.
- [ ] Wire real `HTTPClient` into `SQLWitness` startup and then integrate Witness into API account bootstrap/envelope flows. The current `cmd/api` does not yet use this component.
- [ ] Android pinned trust, checkpoint persistence and complete recovery workflow remain separate work.

**Release boundary:** This component is not deployed and does not make KEEL production-ready. It is one prerequisite for the independent 08K anti-rollback design.
