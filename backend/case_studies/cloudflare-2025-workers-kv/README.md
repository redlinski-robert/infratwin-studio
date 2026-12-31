# Cloudflare Workers KV Third-Party Cloud Outage (2025-06-12)

- **Case ID:** `cloudflare-2025-workers-kv` (`v1.0.0`)
- **Reconstruction Scope:** `partial_reconstruction` (`completeness_status: partial`)
- **Primary Source:**
  - [Cloudflare service outage June 12, 2025](https://blog.cloudflare.com/cloudflare-service-outage-june-12-2025/) (Cloudflare, 2025-06-13)

## Validated Aspects
- Shared third-party cloud storage/IAM outage cascading through Workers KV into Access, Gateway, WARP, Workers AI, Stream, Turnstile, Pages Builds, and Dashboard APIs.
- Partial degradation on Cloudflare Images (`OPTIONAL` weight `0.4` under `weighted_cascade`).
- Explicit negative-control preservation of native Core CDN/WAF, DNS (`1.1.1.1`), and `biz-cf-core-cdn` via `MANAGED_BY.fail_safe_data_plane=true`.

## Explicitly Unsupported
- Exact uncached KV request failure ratio (~90.22%) vs edge cache hit survival (`UNSUPPORTED`).
- External third-party cloud recovery duration (2h 28m) (`UNSUPPORTED`).
