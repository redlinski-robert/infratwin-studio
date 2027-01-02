# GitLab.com Database Outage (2017-01-31)

- **Case ID:** `gitlab-2017-db-outage` (`v1.0.0`)
- **Reconstruction Scope:** `partial_reconstruction` (`completeness_status: partial`)
- **Primary Sources:**
  - [Postmortem of database outage of January 31](https://about.gitlab.com/blog/postmortem-of-database-outage-of-january-31/) (GitLab, 2017-02-10)
  - [GitLab.com Database Incident](https://about.gitlab.com/blog/gitlab-dot-com-database-incident/) (GitLab, 2017-02-01)

## Validated Aspects
- Cascading unavailability of DB-dependent services (`gitlab-web`, `gitlab-ci`, `gitlab-sidekiq`) when `pg-primary` data is destroyed and replication/failover to `pg-secondary` fails.
- Explicit negative-control preservation: `git-nfs-cluster` (Git repositories/wikis) and `lvm-snapshot-staging` remain unaffected.
- Explicit exclusion of undocumented `gitlab-redis` (`UNKNOWN`) from True Negatives.

## Explicitly Unsupported / Insufficient Data
- Exact ~18h recovery duration (`UNSUPPORTED` — requires operational restore-throughput and human-response modeling; never fed in as tautological input).
- Financial cost in PLN/USD (`INSUFFICIENT_DATA` — not published in official sources).
