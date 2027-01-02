# Cloudflare Network Outage (2022-06-21)

- **Case ID:** `cloudflare-2022-bgp-outage` (`v1.0.0`)
- **Reconstruction Scope:** `abstract_reconstruction` (`completeness_status: abstract`)
- **Primary Source:**
  - [Cloudflare outage on June 21, 2022](https://blog.cloudflare.com/cloudflare-outage-on-june-21-2022/) (Cloudflare, 2022-06-21)

## Validated Aspects
- Strict distinction between unweighted cohort component share (`21.43%` in the 14-node regional cohort graph vs `6.91%` = 19/275 real DCs -> honest exploratory `MISMATCH` showing cohort-count distortion) and traffic-weighted blast radius (`weighted_blast_radius_pct = 50.0%` matching ~50% global HTTP request impact -> `MATCH`, invariant under aggregation).
- Programmatic methodological block (`INCOMPATIBLE_SEMANTIC_METRICS` -> `NOT_EVALUATED`) when comparing `component_count_pct` directly against `request_failure_pct`.
- Failure domain isolation: connected non-MCP regional PoP cohorts remain operational (negative controls).

## Explicitly Unsupported
- Operational detection and rollback duration (~67 minutes) (`UNSUPPORTED`).
