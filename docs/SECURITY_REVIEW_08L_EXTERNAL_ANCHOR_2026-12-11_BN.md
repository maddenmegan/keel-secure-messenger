# KEEL — 08L External Global Anchor Security Review

**Date:** 2026-12-11  
**Scope:** New `backend/internal/treeanchor` package, PostgreSQL store/migration, history verifier, HTTPS/mTLS API, development commands.  
**Disposition:** No blocking defect found in the isolated in-memory/service test path reviewed; live PostgreSQL and deployment controls remain unverified. **Not production approved.**

## Review outcomes

| Area | Finding / control | Disposition |
|---|---|---|
| Trust identity | Anchor uses a separate Ed25519 key; log ID, Witness key, and Anchor key are bound in durable state. | Implemented; key rotation absent. |
| Signed tree head | Anchor independently verifies Witness signature, exact digest, and log/key binding. | Implemented/tested in service path. |
| Consistency | Anchor verifies Merkle consistency proof before CAS; history audit replays each proof chain. | Implemented/tested with in-memory fixture; SQL rows not live-tested. |
| CAS/idempotency | Serializable transaction appends history and updates state atomically; stale receipt fails; exact-head retry returns durable current receipt. | Code implemented; live PostgreSQL acceptance pending. |
| History immutability | DB triggers reject row update/delete/truncate; startup verifies the two enabled triggers; runtime role check rejects ownership, superuser, owner-role membership, schema CREATE and over-privilege. | SQL implemented; requires live PostgreSQL role test. DB owner/superuser can still bypass controls. |
| Singleton | Dedicated PostgreSQL session advisory lock, `pg_locks` ownership check every 5 seconds; loss forces service stop path. | Code implemented; failover/network-partition behavior not live-tested. |
| Startup audit | 256-row keyset history audit checks sequence, prior digest, signatures, proof chain and terminal state. | Pure verifier tests pass; PostgreSQL paging not live-tested. |
| Transport | TLS 1.3, mandatory verified mTLS cert, exact SHA-256 leaf-cert allowlist; client requires HTTPS, normal verification and no redirects. | Isolated TLS tests pass. Certificate rotation/revocation automation absent. |
| Replay | Client-facing Witness proof/tree-head endpoints use fresh 32-byte nonce-bound receipt V2. Internal Anchor mTLS current read can return durable non-nonce receipt for Witness reconciliation. | Expected split documented; external API-client flow not deployed. |
| Clock rollback | Read/advance fail when local wall clock is earlier than last durable anchor timestamp. | Code/test implemented; no trusted time service; forward clock jump/fault monitoring absent. |
| Key storage | Runtime PKCS#8 PEM signer file must be regular, non-symlink, not group/world-readable. | Development only; no KMS/HSM. |
| Availability | In-flight cap, body limits, per-request timeout and HTTP server timeouts. | Implemented; no distributed rate limit or observability. |

## Findings and residual risks

### R1 — Separate administrative failure domain is an operational requirement
The code accepts a separate `KEEL_ANCHOR_DATABASE_URL`, but cannot prove that URL points to a physically independent PostgreSQL cluster, account, network, administrator, or backup system. Operator separation and backup isolation remain unverified.

### R2 — Live PostgreSQL execution has not been tested
No PostgreSQL server, Docker, Podman, `psql`, or `pg_ctl` was available in the work environment. Therefore migration DDL, role privilege expressions, trigger behavior, serializable transaction/CAS, session advisory locks, pagination and restore behavior remain code-reviewed but not runtime-proven.

### R3 — `cmd/api` client wiring remains incomplete
`treeanchor.HTTPClient` implements the `TransparencyTreeAnchor` interface, but the current API bootstrap does not instantiate the remote Anchor client or inject it into a live SQLWitness. This standalone service does not yet protect live API requests.

### R4 — Signing key is not hardware-backed
The service only supports a development PKCS#8 Ed25519 file signer. Production mode is intentionally rejected. KMS/HSM adapter, key attestation, key rotation, revocation, and ceremony are absent.

### R5 — Client-certificate operations are manual
mTLS chain validation and exact certificate fingerprint allowlisting are implemented. Automated certificate rotation, revocation, issuance policy, audit logging, and emergency denylist rollout are not.

### R6 — No split-view witness network
A compromised Anchor operator with database-owner/superuser access and its signing key can rewrite the complete local history and re-sign it. Independent clients need rollback-resistant checkpoint persistence and monitors/gossip/consistency witnesses to detect split views across clients. Those systems are not included.

### R7 — Time source is not independently attested
The monotonic wall-clock check prevents accepting an anchor time earlier than the last durable timestamp, but system clock compromise or large forward jumps remain possible. Trusted time and alerting are operational dependencies.

### R8 — Startup history audit scales linearly
Audit uses bounded memory (256 rows per batch) but total startup work is O(history length), with a 5-minute startup context in the current command. A public monitor/checkpoint strategy or verified audit checkpoints will be needed at scale; no such checkpoint migration exists.

### R9 — Android/client integration outstanding
Android must pin both Witness and Anchor public keys, verify exact nonce/head binding and consistency transitions, and persist the accepted sequence/head in rollback-resistant storage. Those tasks are still open.

## Test evidence

The isolated test cases are in:

- `backend/internal/treeanchor/service_test.go`
- `backend/internal/treeanchor/http_test.go`
- `backend/cmd/tree-anchor/main_test.go`

The full local verification result is tracked separately in `docs/LOCAL_VERIFICATION_08L_EXTERNAL_ANCHOR_2026-12-11.md`.

## Approval decision

**Development engineering slice only. No production approval.** Do not advertise KEEL as end-to-end encrypted or production secure. Proceed to actual PostgreSQL acceptance and API dependency injection only after these current changes pass the complete local check suite. Production deployment also requires independent infrastructure, KMS/HSM, operations, client persistence, monitoring/gossip, restore drills and external security review.
