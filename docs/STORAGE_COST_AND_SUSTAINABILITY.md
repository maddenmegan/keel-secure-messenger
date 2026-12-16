# KEEL — Cloud Storage Economics (Initial Research)

Date: 2026-12-09. Prices are provider list-price snapshots, not quotes. Region, tax, currency conversion, requests, retrieval, support, egress, replication, billing rules and negotiated terms can change the total.

## Why storage cannot honestly be “unlimited and free forever”

Storage is a continuing liability. An archive that must survive for years requires storage capacity, redundant copies, integrity checks, metadata/database backups, staff response, abuse handling, security work and a functioning company. A “lifetime” user may upload more each month while the platform continues paying monthly for all previously uploaded bytes.

KEEL should offer long-lived, account-bound storage with clear quotas and user export, not make an unfunded perpetual promise.

## Public price signals checked on 2026-12-09

| Provider | Published storage price observed | Egress / retention notes | Initial assessment |
|---|---:|---|---|
| Backblaze B2 | Starts at US$6.95/TB-month | Free egress up to 3x average monthly storage; no minimum file size or storage duration fees shown | Strong low-cost candidate for primary/archive tier; verify region, operations, account limits and contract |
| Cloudflare R2 Standard | US$0.015/GB-month currently; new subscriptions from 2027-01-01 move to US$0.0185/GB-month | Egress free; request charges apply | Attractive for download-heavy user media, but account for announced 2027 price rise |
| Wasabi Pay-as-you-go | Starts at US$7.99/TB-month | 1 TB minimum monthly active-storage charge; 90-day minimum storage duration for early deletion | Poor fit for a tiny early-stage archive unless scale/usage fits its minimums |
| Amazon S3 Standard | Region-dependent | AWS describes 11-nines object durability and multi-AZ storage for Standard; requests, transfer and storage class rules also matter | Strong reference architecture, but total-cost model is more complex |

Sources:
- Backblaze: https://www.backblaze.com/cloud-storage/pricing
- Cloudflare R2 pricing: https://developers.cloudflare.com/r2/pricing/
- Cloudflare 2027 price announcement (2026-12-08): https://developers.cloudflare.com/changelog/post/2026-12-08-r2-pricing-update/
- Wasabi pricing FAQ: https://wasabi.com/pricing/faq
- AWS S3 storage classes: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html

## Simple capacity examples

Using published base rates only, before replication, requests, tax, bandwidth above any free allowance, support and operations:

- 100 GB at Backblaze's US$6.95/TB-month headline rate: about US$0.68/month.
- 1 TB at that headline rate: about US$6.95/month.
- 100 GB at Cloudflare R2 Standard's announced US$0.0185/GB-month new-account rate from 2027-01-01: about US$1.85/month.
- 1 TB (1,024 GB) at that rate: about US$18.94/month.

Two independent full copies approximately double storage capacity cost before cross-provider transfer and operational costs. Three copies approximately triple it. Do not set customer prices from these numbers alone.

## Example scale stress test

If one million accounts each had 2 GB of committed archive data, total stored data would be 2 PB before replica overhead. At the announced R2 new-account Standard rate, one copy would be roughly US$37,000/month using decimal GB rounding; two full copies would be roughly US$74,000/month. That is why “2 GB free for every registered account” is not automatically sustainable: the real exposure depends on active accounts, quota occupancy, abuse and replica policy.

## Pricing architecture recommendation

Do not publish prices yet. First measure a closed beta's actual distribution:

- P50/P90/P99 bytes stored per active user.
- Upload/download bytes per month.
- Average object size and number of objects.
- Restore frequency and peak egress.
- Media retention and account inactivity.
- Abuse rate and deleted/orphaned upload volume.

Then evaluate:

- A small free archive quota with explicit limits.
- Paid storage bundles (e.g. 50 GB / 200 GB / 1 TB) and transparent overage controls.
- A separate optional long-retention archive add-on.
- Organization/family plans only after access-control and key-sharing models are ready.
- No “lifetime unlimited” plan. A prepaid storage term must state its duration and post-expiry export/read-only policy.

## Storage design decision

Use an S3-compatible object-storage abstraction, not a provider-specific SDK throughout business logic. Keep metadata and quota in PostgreSQL; binary encrypted objects in object storage. Begin with one provider in a private beta, then add a second independent replica before public launch. Do not claim two-copy durability until replica checks and restore drills work in production.
