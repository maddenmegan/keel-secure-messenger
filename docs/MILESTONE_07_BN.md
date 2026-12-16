# KEEL — Milestone 07: বাস্তব PostgreSQL সংযোগ

## এই ধাপে কী হয়েছে

- API এখন `KEEL_DATABASE_URL` পেলে PostgreSQL storage নির্বাচন করে।
- PostgreSQL driver শুধু `-tags postgres` build-এ যুক্ত হয়; default local build-এ network database driver থাকে না।
- `github.com/lib/pq v1.12.3` driver যুক্ত করা হয়েছে। বর্তমান Go 1.23 toolchain-এর সঙ্গে এটি সামঞ্জস্যপূর্ণ।
- Database URL-এ TLS policy পরীক্ষা হয়: `verify-full` গ্রহণযোগ্য; `disable` শুধু loopback development database-এ গ্রহণযোগ্য। `require` ও `prefer` অনুমোদিত নয়, কারণ সেগুলো server identity যাচাই নিশ্চিত করে না।
- `connect_timeout` না থাকলে ৫ সেকেন্ড এবং `application_name` না থাকলে `keel-api` যুক্ত হয়।
- Startup-এ PostgreSQL ping, checksum-verified migration এবং SQL repository initialization সম্পন্ন হয়। ব্যর্থ হলে API চালু হয় না।
- `/readyz` PostgreSQL ping করে; DB unavailable হলে 503 দেয়।
- Username-এর case-insensitive uniqueness database index দিয়ে enforce করা হয়েছে।
- PostgreSQL 18.7-এর disposable test service এবং GitHub Actions integration job প্রস্তুত আছে।

## পরীক্ষার ফলাফল

এই পরিবেশে বাস্তবে চালানো হয়েছে:

- `go test -count=1 ./...` — Passed
- `go test -race -count=1 ./...` — Passed
- `go vet ./...` — Passed
- Default development API binary build — Passed

বাস্তব PostgreSQL চালিয়ে এখনো চালানো যায়নি:

- `go test -tags postgres -count=1 ./...`
- `go build -tags postgres ./cmd/api`
- PostgreSQL 18.7 live integration test

কারণ এই execution environment-এ PostgreSQL server, `psql`, `pg_ctl` বা Docker নেই; Go module proxy থেকেও driver ডাউনলোডের নেটওয়ার্ক সংযোগ পাওয়া যায়নি। Live database test-কে Passed বলা হচ্ছে না। GitHub Actions বা Docker-সমর্থিত মেশিনে tagged suite চালিয়ে এই শেষ verification gate বন্ধ করতে হবে।

## Recovery Key সম্পর্কে সিদ্ধান্ত

Recovery Key প্রতিদিনের login-এর অংশ হবে না।

- Username হবে account খুঁজে পাওয়ার handle।
- Verified phone number হবে account locator/verification channel; একা sensitive action অনুমোদন করবে না।
- Passkey বা trusted device হবে সাধারণ sign-in/device-linking-এর সহজ পথ।
- পুরোনো trusted device থাকলে সেটি নতুন device-কে approve করবে; Recovery Key লিখতে হবে না।
- সব trusted device হারালে তবেই offline emergency Recovery Kit/phrase ব্যবহার করা হবে।
- SMS OTP একা কখনো account root encryption key বা archive decrypt করতে পারবে না।

এতে everyday UX সহজ থাকবে, কিন্তু zero-knowledge security boundary বজায় থাকবে।

## সীমাবদ্ধতা

KEEL-এর `production` mode এখনো executable-এ ইচ্ছাকৃতভাবে বন্ধ। Live PostgreSQL integration, database backup/restore drill, deployment-level least-privilege roles, production secrets/TLS এবং independent security audit বাকি। E2EE, phone verification/passkeys, Recovery Key client implementation এবং cloud object storage-ও এখনো সম্পূর্ণ হয়নি। এই build ব্যক্তিগত কথোপকথনের জন্য ব্যবহারযোগ্য নয়।

## স্থানীয় integration পরীক্ষা

```bash
docker compose -f compose.postgres-test.yaml up -d --wait
cd backend
KEEL_TEST_DATABASE_URL='postgres://keel:keel_local_test_only@127.0.0.1:55432/keel_test?sslmode=disable' \
  go test -tags postgres -count=1 ./...
```

API চালাতে:

```bash
KEEL_DATABASE_URL='postgres://keel:keel_local_test_only@127.0.0.1:55432/keel_test?sslmode=disable' \
KEEL_REGISTRATION_TOKEN='at-least-32-random-bytes-here' \
  go run -tags postgres ./cmd/api
```

এটি কেবল disposable development/test database-এর জন্য। Production ব্যবহার নয়।
