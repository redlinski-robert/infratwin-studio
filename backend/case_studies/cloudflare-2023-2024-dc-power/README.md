# Cloudflare Data Center Power Failures: PDX-04 Before vs After Modernization (2023 / 2024)

- **Case ID:** `cloudflare-2023-2024-dc-power` (`v1.0.0`)
- **Reconstruction Scope:** `partial_reconstruction` (`completeness_status: partial`)
- **Variants:**
  - `before` ([architecture_before.json](architecture_before.json)): November 2, 2023 PDX-04 power failure (pre-Code Orange)
  - `after` ([architecture_after.json](architecture_after.json)): September 25, 2024 PDX-04 repeat power failure (post-Code Orange)
- **Primary Sources:**
  - [Post-mortem on Cloudflare Control Plane and Analytics outage](https://blog.cloudflare.com/post-mortem-on-cloudflare-control-plane-and-analytics-outage/) (Cloudflare, 2023-11-04)
  - [Major data center power failure again: Cloudflare Code Orange tested](https://blog.cloudflare.com/major-data-center-power-failure-again-cloudflare-code-orange-tested/) (Cloudflare, 2024-10-08)

## Validated Aspects
- Common-cause physical power failure in PDX-04 defeating apparent A+B power feeds (`before`).
- Strict Control Plane vs Edge Data Plane separation via `MANAGED_BY.fail_safe_data_plane=true` (negative control preserved in both 2023 and 2024).
- Automated multi-DC failover (`FAILOVER_TO` & `FailoverContract`) reducing affected components under identical PDX-04 power trigger (`after` vs `before`).
- Programmatic enforcement prohibiting direct comparison of 2023 cold-DR recovery time (~38h) against 2024 migrated failover times (`INCOMPARABLE_FUNCTIONAL_SCOPE` -> `NOT_EVALUATED`).
