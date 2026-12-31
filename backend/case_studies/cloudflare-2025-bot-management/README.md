# Cloudflare Bot Management Feature File Outage (2025-11-18)

- **Case ID:** `cloudflare-2025-bot-management` (`v1.0.0`)
- **Reconstruction Scope:** `partial_reconstruction` (`completeness_status: partial`)
- **Primary Source:**
  - [Cloudflare outage on November 18, 2025](https://blog.cloudflare.com/18-november-2025-outage/) (Cloudflare, 2025-11-18)

## Validated Aspects
- Direct architectural contrast to Cloudflare 2023/2024 power failures: a ClickHouse permissions update bloated the Bot Management feature file beyond the 200-feature proxy limit, propagating across `MANAGED_BY` (`fail_safe_data_plane: false`) to crash the core HTTP proxy data plane (`FL` / `FL2`) and global customer HTTP traffic.
- Counterfactual sensitivity (`Code Orange: Fail Small`) showing that enabling `fail_safe_data_plane: true` isolates the HTTP proxy data plane from malformed control-plane feature files.
- Negative-control isolation of Authoritative DNS and L3 Magic Transit.

## Explicitly Unsupported
- Hard-coded 200-feature memory preallocation panic mechanics and periodic 5-minute regeneration oscillation cycles (`UNSUPPORTED`).
