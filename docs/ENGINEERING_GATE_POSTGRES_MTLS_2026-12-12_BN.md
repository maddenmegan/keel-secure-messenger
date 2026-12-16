# KEEL Engineering Gate — PostgreSQL Acceptance ও Multi-process mTLS

তারিখ: ১২ ডিসেম্বর ২০২৬  
Scope: Global Tree Anchor SQL acceptance, runtime DB privilege enforcement, এবং পরবর্তী five-process mTLS gate।  
এই নথি development/CI engineering evidence; production approval নয়।

## 1. Baseline ও repository অবস্থা

- `keel-secure-messenger-postgres-mtls-gate-review-2026-12-11.tar.gz` archive-এর সঙ্গে দেওয়া SHA-256 sidecar মিলিয়ে দেখা হয়েছে; checksum verification সফল।
- Extracted source-এ `.git` metadata নেই। তাই archive থেকে upstream branch/commit ancestry নির্ধারণ করা যায়নি।
- Connected GitHub repo `maddenmegan/keel-secure-messenger`-এর `main` branch-এ যাচাইয়ের সময় কেবল `README.md` ছিল। সর্বশেষ ও একমাত্র commit ছিল `a7f99e1d494c8eea645ee914d6abb7f5db9a5576` (`Initial commit`, 2026-12-09)। Application source সেখানে নেই। এই pass-এ GitHub-এ কোনো write, commit, push বা PR করা হয়নি।
- তাই এই pass-এর পরিবর্তন delivered source archive-এ সীমাবদ্ধ; GitHub main-এর সঙ্গে synchronized বলে ধরে নেওয়া যাবে না।

## 2. এই pass-এ পরিবর্তিত ফাইল

1. `backend/internal/treeanchor/sql_store.go`
   - `VerifySQLStoreRuntimeRole` আগের table-wide `UPDATE` প্রত্যাশা আর গ্রহণ করে না।
   - State table-এর কেবল আটটি mutable head/receipt column-এ column-scoped `UPDATE` অনুমোদিত: `tree_size`, `root_hash`, `tree_head_digest`, `witness_timestamp`, `witness_signature`, `anchor_sequence`, `anchored_at`, `receipt_signature`।
   - State identity columns, history table এবং migration ledger-এ runtime-role `UPDATE` privilege থাকলে verifier fail closed করে।
   - State table-এ runtime-role-এর `DELETE`, `TRUNCATE`, `TRIGGER`, `CREATE` on `public` schema এবং owner/superuser-equivalent অবস্থাও আগের মতো reject হয়।

2. `backend/internal/treeanchor/sql_integration_test.go` (নতুন, `//go:build postgres`)
   - disposable loopback `*_test` PostgreSQL database ছাড়া test চালাতে দেয় না; CI-তে DB URL না থাকলে fail করে।
   - migration দুইবার চালিয়ে idempotency, schema/trigger verification, owner-role rejection এবং least-privilege runtime role acceptance পরীক্ষা করে।
   - table-wide UPDATE, required column grant অনুপস্থিতি, immutable Anchor identity column-এ UPDATE grant এবং append-only history-তে column-scoped UPDATE grant—এসবের negative privilege test রয়েছে।
   - singleton advisory lock exclusivity, initial state, successful advance, retry idempotency, two-writer CAS race-এ ঠিক একজন winner, stale losing candidate rejection পরীক্ষা করে।
   - consistency proof, Anchor receipt signature, Witness signature ও binding-এর invalid input reject হয় কি না যাচাই করে।
   - runtime role identity/history বদলাতে পারে না; owner connection দিয়ে UPDATE/DELETE/TRUNCATE চালিয়েও append-only trigger rejection যাচাই করে।
   - নতুন pool/connection দিয়ে reconnect করার পরে receipt ও পূর্ণ history durable আছে কি না যাচাই করে। এটি database server process restart test নয়।

3. `docs/WITNESS_GLOBAL_ANCHOR_RUNBOOK_BN.md`
   - runtime grant নির্দেশনা table-wide UPDATE থেকে column-scoped UPDATE-তে সংশোধিত।
   - immutable identity, history ও migration metadata-র privilege boundary স্পষ্ট করা হয়েছে।

4. `backend/cmd/tree-anchor-migrate/main.go`
   - migration completion message-এ runtime role-এর column-scoped UPDATE policy এবং table-wide/history mutation নিষেধাজ্ঞা স্পষ্ট করা হয়েছে।

5. `tools/run-mtls-process-gate.sh` (নতুন)
   - চারটি PostgreSQL-enabled stateful service binary এবং API development binary build করে পাঁচটি পৃথক child process চালায়।
   - Account Anchor ও Global Tree Anchor-এর actual readiness routes, Enrollment Authority/Witness `/readyz`, এবং শেষে API `/readyz` দিয়ে চারটি mTLS edge chain-check করে।
   - প্রত্যেক listener-এ missing client certificate, CA-trusted-but-unpinned client certificate এবং TLS 1.2-only client rejection পরীক্ষা করে; `openssl verify -purpose sslclient` দিয়ে unpinned test certificate-এর CA trust ও ClientAuth purpose আগেই যাচাই করে।
   - কেবল loopback listeners, চারটি distinct loopback `*_test` database ও আলাদা runtime usernames, development mode, private-key file permissions ও identity-scope match গ্রহণ করে।
   - Migration/role provisioning করে না; API-কে memory store-এ চালায়; failure-এ child-process logs দেখিয়ে non-zero exit করে।

6. `docs/MULTIPROCESS_MTLS_ACCEPTANCE_BN.md` (নতুন)
   - চারটি database, server/client certificate trust topology, complete env-file contract, run command এবং test-scope limitation নথিভুক্ত।
7. `tools/mtls_gate_preflight.py` (নতুন)
   - ছয়টি client cert/key pair match, fingerprint allowlist syntax, duplicate entry, expected identity presence এবং negative identity absence preflight করে।
8. `tools/test_mtls_gate_preflight.py` (নতুন)
   - সাতটি generated-certificate unit test দিয়ে helper-এর false-positive guard যাচাই করে।
9. `tools/verify-local.sh` ও `.github/workflows/backend.yml`
   - local verification এবং backend CI unit job-এ Python preflight regression tests যুক্ত; workflow path filter-এ সংশ্লিষ্ট helper/test/harness paths যুক্ত।

## 3. PostgreSQL acceptance coverage — source-এ আছে, এখানে live execution হয়নি

| Service | PostgreSQL-tagged integration test source | এই runtime-এ live DB execution |
|---|---|---|
| Witness | আছে: `backend/internal/recoverywitness/sql_integration_test.go` | হয়নি |
| Account Anchor | আছে: `backend/internal/accountanchor/sql_integration_test.go` | হয়নি |
| Global Tree Anchor | এই pass-এ যোগ করা হয়েছে | হয়নি |

Global Tree Anchor test `KEEL_TEST_TREE_ANCHOR_DATABASE_URL` ব্যবহার করতে পারে; না থাকলে বিদ্যমান CI variable `KEEL_TEST_DATABASE_URL` fallback। Database name অবশ্যই `*_test`, host loopback হতে হবে। Test login role তৈরির জন্য test database owner connection-এ `CREATEROLE` বা সমমানের ক্ষমতা লাগবে; বর্তমান GitHub Actions PostgreSQL service-এর bootstrap user superuser হওয়ায় CI job-এ তা পাওয়া যায়।

এই test-এর reconnect assertion PostgreSQL process crash/restart, failover বা PITR restore-এর বিকল্প নয়। সেগুলো আলাদা operational recovery drill।

## 4. এই environment-এ বাস্তবে চালানো verification

| Command / probe | ফলাফল | সীমা |
|---|---|---|
| `go test ./...` | PASS | PostgreSQL build-tagged test অন্তর্ভুক্ত নয় |
| `go vet ./...` | PASS | PostgreSQL build-tagged test অন্তর্ভুক্ত নয় |
| `gofmt` check on Go source | PASS | বর্তমান Go source formatted |
| `go build ./cmd/...` | PASS | default non-PostgreSQL driver stubs-সহ binaries build; DB-backed runtime startup নয় |
| `go test -race -count=1 -timeout=180s ./...` | PASS | সব non-PostgreSQL package race suite সফল |
| `bash -n tools/run-mtls-process-gate.sh` | PASS | script syntax only |
| `bash tools/run-mtls-process-gate.sh --help` | PASS | help path only; service start হয়নি |
| Harness synthetic safety preflight (remote DB URL) | PASS | non-loopback PostgreSQL URL reject করেছে; binary build/process start হয়নি |
| Harness synthetic safety preflight (duplicate DB identity) | PASS | চারটি service একই test DB endpoint ব্যবহার করলে reject করেছে; binary build/process start হয়নি |
| Harness env-file permission policy | PASS | এখন কেবল `0600` বা `0400` mode গ্রহণ করে |
| `shellcheck` | NOT AVAILABLE | এই runtime-এ ShellCheck executable নেই |
| `go mod download github.com/lib/pq@v1.12.3` | BLOCKED | `proxy.golang.org` DNS lookup refused; driver module cache-এ নেই |
| PostgreSQL tool/runtime probe | BLOCKED | `psql`, `postgres`, Docker ও Podman পাওয়া যায়নি |
| DB environment probe | BLOCKED | `KEEL_TEST_*_DATABASE_URL`, `PGHOST`, `PGPORT` পাওয়া যায়নি |

অতএব live PostgreSQL test, PostgreSQL race test, PostgreSQL-tagged test compilation বা five-process mTLS script execution-এর সাফল্য দাবি করা হচ্ছে না। আগের targeted race run-এর চেয়ে এগিয়ে এখন **সম্পূর্ণ non-PostgreSQL `go test -race ./...`**-ও সফল হয়েছে।

## 5. Multi-process mTLS — harness source যোগ হয়েছে, execution blocked

বর্তমান service wiring-এ পাঁচটি পৃথক process এবং চারটি outbound mTLS edge আছে:

| Caller | Server | Client identity/config | Server-side trust gate |
|---|---|---|---|
| API | Enrollment Authority | `KEEL_ENROLLMENT_AUTHORITY_MTLS_CERT_FILE` / `_MTLS_KEY_FILE`; server CA `KEEL_ENROLLMENT_AUTHORITY_TLS_CA_FILE` | `KEEL_ENROLLMENT_AUTHORITY_CLIENT_CA_FILE` + `KEEL_ENROLLMENT_AUTHORITY_ALLOWED_CLIENT_CERT_SHA256` |
| API | Witness | `KEEL_WITNESS_MTLS_CERT_FILE` / `_MTLS_KEY_FILE`; server CA `KEEL_WITNESS_TLS_CA_FILE` | `KEEL_WITNESS_CLIENT_CA_FILE` + `KEEL_WITNESS_ALLOWED_CLIENT_CERT_SHA256` |
| Witness | Account Anchor | `KEEL_WITNESS_ACCOUNT_ANCHOR_MTLS_CERT_FILE` / `_MTLS_KEY_FILE`; server CA `KEEL_WITNESS_ACCOUNT_ANCHOR_TLS_CA_FILE` | `KEEL_ACCOUNT_ANCHOR_CLIENT_CA_FILE` + `KEEL_ACCOUNT_ANCHOR_ALLOWED_CLIENT_CERT_SHA256` |
| Witness | Global Tree Anchor | `KEEL_WITNESS_TREE_ANCHOR_MTLS_CERT_FILE` / `_MTLS_KEY_FILE`; server CA `KEEL_WITNESS_TREE_ANCHOR_TLS_CA_FILE` | `KEEL_ANCHOR_CLIENT_CA_FILE` + `KEEL_ANCHOR_ALLOWED_CLIENT_CERT_SHA256` |

### 5.1 Harness behaviour

`tools/run-mtls-process-gate.sh` এখন source tree-তে আছে। এর positive path:

1. Account Anchor process চালিয়ে `GET /v1/account-anchor/ready` যাচাই;
2. Global Tree Anchor process চালিয়ে `GET /v1/anchor/ready` যাচাই;
3. Enrollment Authority process চালিয়ে `GET /readyz` যাচাই;
4. Witness process চালিয়ে `GET /readyz` যাচাই — এই call-এর readiness logic দুই Anchor-কে mTLS দিয়ে পরীক্ষা করে;
5. API process চালিয়ে `GET /readyz` যাচাই — API readiness Enrollment Authority ও Witness-কে mTLS দিয়ে পরীক্ষা করে।

Negative path-এ চারটি TLS listener-এ missing certificate, CA-trusted-but-unpinned certificate এবং TLS 1.2-only client প্রত্যাখ্যান পরীক্ষা হয়। Script certificate তৈরি করে না; disposable DB migrate/role provision করে না; সব service config ও private key user-supplied restricted env file থেকে নেয়। API কেবল memory-backed development mode-এ চলে।

Script-এর endpoint path source থেকে মিলিয়ে নেওয়া হয়েছে: Anchor listener-গুলোর readiness path `/readyz` নয়; সেগুলো যথাক্রমে `/v1/account-anchor/ready` ও `/v1/anchor/ready`।

### 5.2 Test limitations

এই প্রথম harness কেবল **five-process readiness-chain transport acceptance**। এটি `/v2/accounts/bootstrap` transaction, EA-signed attestation issuance, Witness registration persistence, Anchor head advance/receipt, database restart/failover, certificate expiry/rotation/revocation, wrong EKU বা SAN mismatch পরীক্ষা করে না। এগুলো আলাদা follow-up acceptance।

Harness local environment-এ `bash -n` ও help path পর্যন্ত যাচাই হয়েছে; lib/pq dependency ও PostgreSQL runtime অনুপস্থিত থাকায় পাঁচটি real service process এখনো চালানো যায়নি। এই script pass না করা পর্যন্ত process-level mTLS gate-কে PASS বলা যাবে না।

## 6. CI-তে পরবর্তী প্রয়োজনীয় পরিবর্তন

বর্তমান `.github/workflows/backend.yml`-এ `postgres-integration` job ইতিমধ্যে PostgreSQL service চালায় এবং `go vet -tags postgres ./...`, `go test -tags postgres -count=1 ./...` ও serial postgres race suites চালায়। ফলে নতুন Global Anchor test tagged suite-এ অন্তর্ভুক্ত হওয়ার কথা। কিন্তু GitHub Actions-এ এই নতুন test-এর বাস্তব সফল run এখনো দেখা হয়নি।

বর্তমান `.github/workflows/backend.yml` এখনো five-process harness invoke করে না। পরবর্তী CI integration-এ PostgreSQL service থেকে চারটি পৃথক database তৈরি, পৃথক schema-owner/runtime roles ও grants provision, test-only CA/certificates এবং signed Witness trust bundle তৈরি করে `tools/run-mtls-process-gate.sh` চালাতে হবে। CI job-এ negative certificate tests-এর জন্য CA-trusted-but-unpinned test leaf certificate তৈরি করাও বাধ্যতামূলক। কেবল unit test green বা HTTPS `httptest` green হওয়া process-level gate পূরণ করে না।

## 7. অবশিষ্ট ঝুঁকি / explicit non-claims

- Live PostgreSQL acceptance এখনও অপ্রমাণিত; Global Anchor test source যোগ হয়েছে, compile-ও এখানে যাচাই করা যায়নি।
- Witness ও Account Anchor-এর existing PostgreSQL integration tests এই environment-এ চালানো হয়নি।
- Five-process mTLS readiness-chain harness source-এ আছে, কিন্তু বাস্তব পাঁচ-process execution এখনো হয়নি; enrollment transaction, certificate rotation/revocation ও restart/failover acceptance বাকি।
- Global Anchor reconnect check actual PostgreSQL server restart/restore drill নয়।
- Development file signer configuration production KMS/HSM deployment-এর বিকল্প নয়; current project runbooks production readiness ঘোষণা করে না।
- GitHub main branch-এ এই archive source নেই; কোনো GitHub change করা হয়নি।

## 8. Next gate exit criteria

Gate কেবল তখনই PASS হবে যখন একই CI execution-এ:

1. `go vet -tags postgres ./...` এবং সব `go test -tags postgres -count=1 ./...` বাস্তব PostgreSQL-এ সফল;
2. Witness, Account Anchor, Global Tree Anchor পৃথক DB/runtime roles-এ acceptance suite পাস;
3. পাঁচটি child process এবং চার outbound mTLS edge-এর positive ও negative matrix পাস;
4. restart, DB loss, lock loss ও durable history checks পাস;
5. process logs, test report ও artifact থেকে ফল পুনরায় audit করা যায়।

এর আগে এই engineering gate-কে **IN PROGRESS / NOT PASSED** হিসেবে গণ্য করতে হবে।


## ১২ ডিসেম্বর ২০২৬ — mTLS harness preflight hardening

- `tools/mtls_gate_preflight.py` যোগ হয়েছে: client certificate/private-key pair মিলিয়ে দেখা, SHA-256 allowlist syntax ও duplicate rejection, pinned identity presence এবং negative identity absence যাচাই।
- `tools/test_mtls_gate_preflight.py` যোগ হয়েছে: সাতটি unit test-এ matching/mismatched key, allowlist presence/absence, malformed এবং duplicate fingerprint পরীক্ষা।
- `tools/run-mtls-process-gate.sh` এখন Global Anchor allowlist variable বাধ্যতামূলক করে, service process build/start-এর আগে certificate/allowlist checks চালায় এবং negative TLS checks-এ নির্দিষ্ট failure class/status (handshake failure/HTTP 000 বনাম Witness/Anchor fingerprint middleware rejection/HTTP 401) দাবি করে।
- `tools/verify-local.sh`-এ preflight tests যুক্ত হয়েছে; `.github/workflows/backend.yml`-এর path filter ও unit job-এও test যুক্ত হয়েছে।
- এই pass-এ Python preflight unit tests, shell syntax, Go unit/vet/build এবং targeted race tests চালানো হয়েছে; PostgreSQL-tagged test DNS/module dependency failure-এ থেমেছে, live database বা পাঁচ-process service run চালানো হয়নি।


### এই pass-এর অতিরিক্ত verification ফলাফল

| পরীক্ষা | ফলাফল |
|---|---|
| `python3 tools/test_mtls_gate_preflight.py` | PASS — ৭টি test |
| `bash -n tools/run-mtls-process-gate.sh tools/verify-local.sh tools/check-actions-pinned.sh` | PASS |
| `bash tools/run-mtls-process-gate.sh --help` | PASS — help path only |
| `bash tools/check-actions-pinned.sh` | PASS — ৩টি workflow file checked; সব action SHA-pinned |
| `.github/workflows/backend.yml` YAML parse | PASS |
| `go test ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./cmd/...` | PASS — default driver build |
| Targeted `go test -race` for API, EA, Witness and both Anchor packages | PASS |
| `go test -tags postgres ./...` | BLOCKED — `github.com/lib/pq@v1.12.3` download-এর সময় `proxy.golang.org` DNS lookup refused |
| PostgreSQL runtime probe | BLOCKED — Docker/Podman/PostgreSQL tools অনুপস্থিত; `127.0.0.1:5432` connection refused |
| Five-process mTLS runtime | NOT RUN — চারটি database, test PKI bundle ও PostgreSQL-enabled binaries প্রস্তুত করা যায়নি |

`backend.yml`-এ Python preflight test-টি unit job-এ যুক্ত হয়েছে এবং নতুন harness/helper paths workflow trigger filter-এ অন্তর্ভুক্ত হয়েছে। PostgreSQL job-এ five-process mTLS harness এখনো যুক্ত হয়নি; এই pass-এ শুধু preflight regression test CI-তে সংযুক্ত করা হয়েছে। কোনো CI run trigger বা result দাবি করা হচ্ছে না।


## ১২ ডিসেম্বর ২০২৬ — বাস্তব process bootstrap probe

`backend/internal/bootstrapprotocol` package-এ V2 device-binding transcript-এর canonical shared helper যোগ হয়েছে। API তার আগের helper দিয়ে একই bytes উৎপাদন করে, আর নতুন test-only `backend/cmd/mtls-bootstrap-probe` একই helper ব্যবহার করে।

Five-process harness এখন API readiness chain-এর পর probe চালায়: ephemeral P-256 identity/signing key এবং Ed25519 account-root key তৈরি, canonical V2 transcript-এ ECDSA proof, `/v2/accounts/bootstrap`-এ প্রথম `201 created`, তারপর একই request exact retry-তে `200 already_created` এবং account/device/event identifiers অপরিবর্তিত থাকার assertion। Probe শুধু loopback HTTP origin গ্রহণ করে, redirect follow করে না, proxy bypass করে এবং private key persist/log করে না।

এই change-এর source/unit test এই runtime-এ যাচাই করা হয়েছে; এখানে live PostgreSQL, বাস্তব CA/database setup বা পাঁচটি process-এর সম্পূর্ণ execution এখনো হয়নি। এই probe চালানোর আগেও চার service database migrate ও runtime role grant করা আবশ্যক। API process-টি harness design অনুযায়ী ephemeral in-memory primary API store ব্যবহার করে; তাই এটি API primary DB durability test নয়।


### এই pass-এর verification ledger

| পরীক্ষা | ফলাফল |
|---|---|
| `go test -count=1` — backend-এর ২৩টি package, serial run | PASS — ২৩/২৩ package |
| `go test -race -count=1` — backend-এর ২৩টি package, serial run | PASS — ২৩/২৩ package (শেষ দুই package আলাদা invocation-এও সফল) |
| `go vet ./...` | PASS |
| `go build ./...` | PASS — non-PostgreSQL build tags |
| `go test -race` — bootstrap protocol, probe, API ও Witness targeted | PASS |
| `go vet` — bootstrap protocol, probe, API ও Witness targeted | PASS |
| `go build ./cmd/mtls-bootstrap-probe` ও `--help` | PASS |
| `python3 tools/test_mtls_gate_preflight.py` | PASS — ৭/৭ |
| `bash -n` — mTLS harness ও local verify script | PASS |
| `bash tools/check-actions-pinned.sh` | PASS — ৩টি workflow file |
| PostgreSQL-tagged compile/test attempt | BLOCKED — `github.com/lib/pq@v1.12.3` fetch-এ DNS refused |
| PostgreSQL / container binaries | UNAVAILABLE — `psql`, `pg_isready`, Docker, Podman পাওয়া যায়নি |
| Five-process mTLS + signed bootstrap | NOT RUN — live DB/PKI fixture environment অনুপস্থিত |

Serial race verification command tool execution window-এ শেষের দিকে timeout হয়েছিল; `internal/witnessmerkle` এবং `migrations` race tests পরে পৃথকভাবে চালিয়ে PASS নিশ্চিত করা হয়েছে। সুতরাং প্রতিটি listed backend package-এর race result আছে, তবে একক uninterrupted aggregate run হিসেবে দাবি করা হচ্ছে না।


## ১২ ডিসেম্বর ২০২৬ — process bootstrap path hardening (এই pass)

### নতুন ও পরিবর্তিত source files

- নতুন `backend/internal/bootstrapprotocol/payload.go` এবং `payload_test.go`: API ও Witness উভয়ের V2 device-binding transcript একই canonical helper থেকে তৈরি হয়।
- নতুন `backend/cmd/mtls-bootstrap-probe/main.go` এবং `main_test.go`: test-only loopback client ephemeral P-256 identity/signing key ও Ed25519 account-root key তৈরি করে, V2 device proof sign করে, বাস্তব API `/v2/accounts/bootstrap` endpoint-এ প্রথম `201 created` এবং exact retry-তে `200 already_created` ও অপরিবর্তিত account/device/event identifiers দাবি করে।
- `backend/internal/httpapi/router.go` এবং `backend/internal/recoverywitness/attestation.go`: দুটো implementation shared canonical transcript helper ব্যবহার করে; protocol duplication কমানো হয়েছে।
- `tools/run-mtls-process-gate.sh`: readiness chain সফল হলে process-level bootstrap probe build ও invoke করে; এটি process harness-এর scope-কে শুধু `readyz` থেকে বাস্তব enrollment handoff + idempotent retry পর্যন্ত বাড়ায়।
- `tools/verify-local.sh` ও `.github/workflows/backend.yml`: probe build local/backend unit CI verification-এ যুক্ত।
- `docs/MULTIPROCESS_MTLS_ACCEPTANCE_BN.md`: নতুন transaction probe ও API ephemeral-memory limitation নথিভুক্ত।

### এই pass-এর verification

- Backend-এর ২৩টি package-এ `go test -count=1` serial execution: **২৩/২৩ PASS**।
- Backend-এর ২৩টি package-এ `go test -race -count=1` serial execution: **২৩/২৩ PASS**; command window-এ race loop-এর শেষ দুই package আলাদা invocation-এ চালিয়ে PASS নিশ্চিত করা হয়েছে।
- `go vet ./...`: **PASS**।
- `go build ./...`: **PASS** (default non-PostgreSQL build tags)।
- Changed packages-এর targeted race suite (bootstrapprotocol, probe, httpapi, recoverywitness): **PASS**।
- Probe test-এ generated ECDSA signature সরাসরি যাচাই ও Witness-এর `VerifyBootstrapDeviceProof` acceptance: **PASS**।
- Probe exact-retry behavior, unexpected HTTP status এবং redirect না-follow করার checks: **PASS**।
- mTLS certificate preflight: **৭/৭ PASS**; shell syntax, action SHA pin audit এবং modified workflow config checks: **PASS**।

### Explicit blockers / limitations

- `go test -tags postgres` compile/test attempt `github.com/lib/pq@v1.12.3` download-এর সময় `proxy.golang.org` DNS resolution refused হওয়ায় blocked।
- `psql`, `pg_isready`, Docker ও Podman এই execution environment-এ নেই। তাই migration, separate runtime-role grants, live DB acceptance এবং five-process server start চালানো হয়নি।
- Probe actual API → Enrollment Authority → Witness → both Anchors flow ও exact idempotent retry যাচাই করার জন্য harness-এ যুক্ত; কিন্তু harness নিজে execution হয়নি। API primary store ইচ্ছাকৃতভাবে ephemeral memory store—এটি API PostgreSQL durability প্রমাণ করে না।
- GitHub workflow file update করা হয়েছে archive source-এ; remote GitHub-এ commit/push/CI run করা হয়নি।

**Gate status: IN PROGRESS / NOT PASSED.**
