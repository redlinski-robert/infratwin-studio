# Fastly Global CDN Outage (2021-06-08)

- **Case ID:** `fastly-2021-cdn-outage` (`v1.0.0`)
- **Reconstruction Scope:** `abstract_reconstruction` (`completeness_status: abstract`)
- **Primary Source:**
  - [Summary of June 8 outage](https://www.fastly.com/blog/summary-of-june-8-outage) (Fastly, 2021-06-08)

## Validated Aspects
- Second empirical benchmark for `weighted_blast_radius_pct` (`85.0%` global CDN traffic impact returning HTTP 503 vs `50.0%` in Cloudflare 2022).
- Negative-control preservation of surviving ~15% edge PoP cohorts and upstream customer origins.
- Parameter-range sensitivity sweep (`80%`–`90%`).

## Explicitly Unsupported
- Latent software-defect activation by a valid customer configuration change and surviving-PoP overload rerouting (`UNSUPPORTED`).
- Operational diagnosis and configuration-disable timing (~49 min) (`UNSUPPORTED`).
