# Facebook Global Outage (2021-10-04)

- **Case ID:** `facebook-2021-global-outage` (`v1.0.0`)
- **Reconstruction Scope:** `abstract_reconstruction` (`completeness_status: abstract`)
- **Primary Sources:**
  - [More details about the October 4 outage](https://engineering.fb.com/2021/10/05/networking-traffic/outage-details/) (Meta/Facebook Engineering, 2021-10-05)
  - [Understanding how Facebook disappeared from the Internet](https://blog.cloudflare.com/october-2021-facebook-outage/) (Cloudflare, 2021-10-04)

## Validated Aspects
- Cascading propagation from backbone disconnect -> AS32934 BGP withdrawal -> authoritative DNS -> DC services & internal tooling (`F1=1.0`).
- Tarjan SCC detection of the circular administrative remediation dependency deadlock (`fb-backbone <-> fb-admin-tools`).
- Organic causal wave order across backbone, BGP, DNS, and services extracted from `PropagationEngine` `step_index` (`concordance=0.8333`, zero scripted timestamps).
- 9-dimensional `ComponentState` decoupling probe on `fb-dc-services` (`execution=running`, `connectivity=unreachable`, `availability=unavailable`): honestly exposes a real engine gap (`MISMATCH`, 1/3 — native `PropagationEngine` preserves `execution=running` without propagating `connectivity=unreachable`).

## Explicitly Unsupported
- Global BGP route convergence and external DNS TTL cache decay dynamics (`UNSUPPORTED`).
- Physical DC recovery duration ~5h 49m (`UNSUPPORTED`).
