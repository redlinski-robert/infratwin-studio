# InfraTwin Studio – Empirical Validation Benchmark Report

- **App Version:** `0.3.0-rc.1`
- **Compute Engine Version:** `0.3.0-rc.1`
- **Suite Digest (SHA-256):** `3e73e5e9365171dfdbd94cb69329de0bafe0df448655399a199b3401df05a134`
- **Executed At (UTC):** `2026-12-31T15:52:23.416747+00:00`
- **Cases Evaluated:** `11`
- **Source Models Unmutated:** `True`
- **Deterministic Verified:** `True`
- **Hard Regression Gates Passed:** `True`

## Status Breakdown (No Arbitrary Aggregate Score)

| Status | Count |
|---|---:|
| `MATCH` | 36 |
| `PARTIAL_MATCH` | 2 |
| `MISMATCH` | 2 |
| `INSUFFICIENT_DATA` | 1 |
| `UNSUPPORTED` | 16 |
| `NOT_EVALUATED` | 3 |

## Per-Case Results

### AWS S3 US-EAST-1 Service Disruption (2017) (`aws-2017-s3-outage` v1.0.0)

- **Organization / Date:** Amazon Web Services (2017-02-28)
- **Reconstruction Scope / Completeness:** `partial_reconstruction` / `partial`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `75.0%` | **Bundle Digest:** `77c470d480e31b81...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=1`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-aws-s3-cascade-classification` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | yes | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 9/10 observed components (partial_ground_truth=True). |
| `chk-aws-s3-negative-controls` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 2 observed negative-control component(s) remained unaffected. |
| `chk-aws-s3-runtime-consistency` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | yes | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 9/10 observed components (partial_ground_truth=True). |
| `chk-aws-s3-index-rebuild-rto-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | yes | Cold-start metadata index rebuild duration scaling with object store volume (~4h 17m) cannot be derived from static topology graphs. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 3; assumption-sensitive checks: 0.
- Empirically invariant checks: `chk-aws-s3-cascade-classification, chk-aws-s3-negative-controls, chk-aws-s3-runtime-consistency`
- Assumption-sensitive checks: `none`

### Cloudflare 19-DC Backbone BGP Configuration Outage (2022) (`cloudflare-2022-bgp-outage` v1.0.0)

- **Organization / Date:** Cloudflare (2022-06-21)
- **Reconstruction Scope / Completeness:** `abstract_reconstruction` / `abstract`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `66.67%` | **Bundle Digest:** `a128006df8d2e940...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=1`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=1`, `NOT_EVALUATED=1`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-cf2022-weighted-traffic-blast-radius` | `default` | `weighted_blast_radius` | `MATCH` | `WITHIN_TOLERANCE` | yes | Predicted=50.0 vs observed=50.0 (%); abs_err=0.0, rel_err_pct=0.0. |
| `chk-cf2022-block-component-vs-request-conflation` | `default` | `quantitative_error` | `NOT_EVALUATED` | `INCOMPATIBLE_SEMANTIC_METRICS` | yes | Prohibited comparison between predicted semantic kind 'component_count_pct' and observed metric kind 'request_failure_pct'. |
| `chk-cf2022-component-share-check` | `default` | `quantitative_error` | `MISMATCH` | `OUTSIDE_TOLERANCE` | yes | Predicted=21.43 vs observed=6.91 (%); abs_err=14.52, rel_err_pct=210.1302. |
| `chk-cf2022-non-mcp-isolation` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 4 observed negative-control component(s) remained unaffected. |
| `chk-cf2022-runtime-domain-weighted` | `default` | `weighted_blast_radius` | `MATCH` | `WITHIN_TOLERANCE` | yes | Predicted=50.0 vs observed=50.0 (%); abs_err=0.0, rel_err_pct=0.0. |
| `chk-cf2022-rollback-duration-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | yes | Human incident detection, diagnosis, and global BGP policy rollback timing (~67 min) is outside topological propagation engines. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 0 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 4; assumption-sensitive checks: 0.
- Empirically invariant checks: `chk-cf2022-weighted-traffic-blast-radius, chk-cf2022-component-share-check, chk-cf2022-non-mcp-isolation, chk-cf2022-runtime-domain-weighted`
- Assumption-sensitive checks: `none`

### Cloudflare Data Center Power Failures: PDX-04 Before vs After Modernization (2023/2024) (`cloudflare-2023-2024-dc-power` v1.0.0)

- **Organization / Date:** Cloudflare (2023-11-02)
- **Reconstruction Scope / Completeness:** `partial_reconstruction` / `partial`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `75.0%` | **Bundle Digest:** `740ad571f4169684...`
- **Status Counts:** `MATCH=5`, `PARTIAL_MATCH=1`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=1`, `NOT_EVALUATED=1`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-cf2023-before-control-plane-cascade` | `before` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 7/7 observed components (partial_ground_truth=False). |
| `chk-cf2023-before-data-plane-isolated` | `before` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 1 observed negative-control component(s) remained unaffected. |
| `chk-cf2024-after-classification` | `after` | `component_classification` | `PARTIAL_MATCH` | `CLASSIFICATION_PARTIAL_AGREEMENT` | yes | F1=0.6667, Jaccard=0.5, Precision=0.5, Recall=1.0 on 5/11 observed components (partial_ground_truth=True). |
| `chk-cf2024-after-failover-contract` | `after` | `failover_effectiveness` | `MATCH` | `EXACT_MATCH` | yes | Predicted=True vs observed=True. |
| `chk-cf2024-after-data-plane-isolated` | `after` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 1 observed negative-control component(s) remained unaffected. |
| `chk-cf-before-vs-after-resilience` | `before` | `before_after_comparison` | `MATCH` | `RESILIENCE_IMPROVEMENT_CONFIRMED` | no | Comparing 'affected_component_count': before=9 vs after=7 (delta=-2.0). |
| `chk-cf-block-noncomparable-recovery-times` | `before` | `before_after_comparison` | `NOT_EVALUATED` | `INCOMPARABLE_FUNCTIONAL_SCOPE` | no | Direct recovery-time comparison is prohibited across distinct functional scopes: 'pdx04_2023_cold_dr_full_control_plane' vs 'pdx04_2024_automated_failover_migrated_services'. |
| `chk-cf2023-cold-dr-duration-unsupported` | `before` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Multi-stage manual cold-DR bring-up and physical power stabilization (~38h) cannot be predicted from static topology graphs. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 4; assumption-sensitive checks: 2.
- Empirically invariant checks: `chk-cf2024-after-classification, chk-cf2024-after-failover-contract, chk-cf2024-after-data-plane-isolated, chk-cf-before-vs-after-resilience`
- Assumption-sensitive checks: `chk-cf2023-before-control-plane-cascade, chk-cf2023-before-data-plane-isolated`

### Cloudflare Bot Management Feature File Outage (2025) (`cloudflare-2025-bot-management` v1.0.0)

- **Organization / Date:** Cloudflare (2025-11-18)
- **Reconstruction Scope / Completeness:** `partial_reconstruction` / `partial`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `75.0%` | **Bundle Digest:** `5f6eefbe14c6a91d...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=1`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-cf2025-bot-proxy-crash-cascade` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 8/8 observed components (partial_ground_truth=False). |
| `chk-cf2025-dns-l3-negative-controls` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 3 observed negative-control component(s) remained unaffected. |
| `chk-cf2025-runtime-consistency` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 8/8 observed components (partial_ground_truth=False). |
| `chk-cf2025-feature-limit-oscillation-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Memory preallocation limit panics (>200 features) and periodic 5-minute partial-shard regeneration oscillation require stateful config-artifact schema/timing simulation outside current topological engines. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 2; assumption-sensitive checks: 1.
- Empirically invariant checks: `chk-cf2025-dns-l3-negative-controls, chk-cf2025-runtime-consistency`
- Assumption-sensitive checks: `chk-cf2025-bot-proxy-crash-cascade`

### Cloudflare Workers KV Third-Party Cloud Outage (2025) (`cloudflare-2025-workers-kv` v1.0.0)

- **Organization / Date:** Cloudflare (2025-06-12)
- **Reconstruction Scope / Completeness:** `partial_reconstruction` / `partial`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `60.0%` | **Bundle Digest:** `d0810af5d98f1059...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=2`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-cf-kv-cascade-classification` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | yes | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 11/11 observed components (partial_ground_truth=False). |
| `chk-cf-kv-core-edge-negative-controls` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 3 observed negative-control component(s) remained unaffected. |
| `chk-cf-kv-runtime-consistency` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | yes | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 11/11 observed components (partial_ground_truth=False). |
| `chk-cf-kv-uncached-hit-ratio-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | yes | Predicting exact uncached KV read error percentages (90.22%) requires per-key edge cache hit-ratio and TTL telemetry modeling not present in topological engines. |
| `chk-cf-kv-recovery-duration-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | yes | External third-party cloud provider incident remediation duration (148 min) cannot be derived from topological propagation graphs. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 1; assumption-sensitive checks: 2.
- Empirically invariant checks: `chk-cf-kv-runtime-consistency`
- Assumption-sensitive checks: `chk-cf-kv-cascade-classification, chk-cf-kv-core-edge-negative-controls`

### CrowdStrike Falcon Channel File 291 Windows Outage (2024) (`crowdstrike-2024-falcon-update` v1.0.0)

- **Organization / Date:** CrowdStrike (2024-07-19)
- **Reconstruction Scope / Completeness:** `abstract_reconstruction` / `abstract`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `60.0%` | **Bundle Digest:** `e0d5835a84db3459...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=2`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-cs2024-windows-cascade` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 12/12 observed components (partial_ground_truth=False). |
| `chk-cs2024-linux-negative-controls` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 5 observed negative-control component(s) remained unaffected. |
| `chk-cs2024-runtime-consistency` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 12/12 observed components (partial_ground_truth=False). |
| `chk-cs2024-os-predicate-auto-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Current engines require explicit failure_domain membership tagging rather than dynamically deriving push-update domains from OS/agent predicates. |
| `chk-cs2024-bitlocker-recovery-queue-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Manual per-endpoint Safe Mode boot and BitLocker recovery queue duration (hours to days across enterprise fleets) cannot be predicted from static topology graphs. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 1; assumption-sensitive checks: 2.
- Empirically invariant checks: `chk-cs2024-runtime-consistency`
- Assumption-sensitive checks: `chk-cs2024-linux-negative-controls, chk-cs2024-windows-cascade`

### Facebook Global Backbone, BGP & DNS Outage (2021) (`facebook-2021-global-outage` v1.0.0)

- **Organization / Date:** Meta (Facebook) (2021-10-04)
- **Reconstruction Scope / Completeness:** `abstract_reconstruction` / `abstract`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `66.67%` | **Bundle Digest:** `5345bba2f231f8ac...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=1`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=2`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-fb-cascade-classification` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 8/8 observed components (partial_ground_truth=False). |
| `chk-fb-admin-cycle-deadlock` | `default` | `cycle_detection` | `MATCH` | `EXACT_MATCH` | no | Predicted=True vs observed=True. |
| `chk-fb-3dim-state-decoupling` | `default` | `final_state_agreement` | `MISMATCH` | `FINAL_STATE_MISMATCH` | no | Matched 1/3 observed state/capability assertions (agreement=0.3333). |
| `chk-fb-event-order` | `default` | `event_order_agreement` | `MATCH` | `EVENT_ORDER_MATCH` | no | Event order concordance=0.8333 (5/6 ordered pairs; missing_steps=0). |
| `chk-fb-bgp-ttl-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Current deterministic engines do not simulate packet-level BGP convergence dynamics or worldwide recursive resolver DNS TTL expiration curves. |
| `chk-fb-recovery-time-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Physical travel time, manual cage access without electronic badges, and staged traffic ramp-up cannot be derived from topological graphs alone. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 3; assumption-sensitive checks: 1.
- Empirically invariant checks: `chk-fb-cascade-classification, chk-fb-3dim-state-decoupling, chk-fb-event-order`
- Assumption-sensitive checks: `chk-fb-admin-cycle-deadlock`

### Fastly Global CDN Outage (2021) (`fastly-2021-cdn-outage` v1.0.0)

- **Organization / Date:** Fastly (2021-06-08)
- **Reconstruction Scope / Completeness:** `abstract_reconstruction` / `abstract`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `60.0%` | **Bundle Digest:** `844a609e5e7b7ca3...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=2`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-fastly-weighted-85pct-blast-radius` | `default` | `weighted_blast_radius` | `MATCH` | `WITHIN_TOLERANCE` | yes | Predicted=85.0 vs observed=85.0 (%); abs_err=0.0, rel_err_pct=0.0. |
| `chk-fastly-surviving-pops-negative-controls` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 3 observed negative-control component(s) remained unaffected. |
| `chk-fastly-runtime-weighted-consistency` | `default` | `weighted_blast_radius` | `MATCH` | `WITHIN_TOLERANCE` | yes | Predicted=85.0 vs observed=85.0 (%); abs_err=0.0, rel_err_pct=0.0. |
| `chk-fastly-latent-bug-trigger-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | yes | Latent software-bug activation via valid tenant VCL config changes and surviving-PoP overload rerouting are outside current topological engines. |
| `chk-fastly-recovery-duration-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | yes | Human diagnosis and global customer configuration disablement timing (49 min) cannot be predicted from static topology graphs. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 3; assumption-sensitive checks: 0.
- Empirically invariant checks: `chk-fastly-weighted-85pct-blast-radius, chk-fastly-surviving-pops-negative-controls, chk-fastly-runtime-weighted-consistency`
- Assumption-sensitive checks: `none`

### GitHub Database & Network Partition Incident (2018) (`github-2018-mysql-partition` v1.0.0)

- **Organization / Date:** GitHub (2018-10-21)
- **Reconstruction Scope / Completeness:** `abstract_reconstruction` / `abstract`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `57.14%` | **Bundle Digest:** `7be7ef5cbdcbe05d...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=1`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=2`, `NOT_EVALUATED=1`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-github-weighted-cascade-scope` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=0.8889, Jaccard=0.8, Precision=1.0, Recall=0.8 on 7/10 observed components (partial_ground_truth=True). |
| `chk-github-failover-without-fencing` | `default` | `failover_effectiveness` | `MATCH` | `EXACT_MATCH` | no | Predicted=False vs observed=False. |
| `chk-github-git-storage-negative-control` | `default` | `final_state_agreement` | `MATCH` | `FINAL_STATE_MATCH` | no | Matched 2/2 observed state/capability assertions (agreement=1.0). |
| `chk-github-downstream-degradation-state` | `default` | `final_state_agreement` | `PARTIAL_MATCH` | `FINAL_STATE_PARTIAL_MATCH` | no | Matched 1/2 observed state/capability assertions (agreement=0.5). |
| `chk-github-partition-duration-anti-tautology` | `default` | `quantitative_error` | `NOT_EVALUATED` | `TAUTOLOGY_EXCLUDED` | no | Anti-tautology guard excluded check 'chk-github-partition-duration-anti-tautology': keys ['partition-duration-s'] are declared as scenario inputs, calibration parameters, or imposed end states. |
| `chk-github-post-heal-divergence-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | InfraTwin Iteration 1 engines do not yet implement an autonomous Raft/Orchestrator failover election state machine that induces irreversible asynchronous binlog divergence after a transient 43s WAN partition heals; scripting target states via custom transition_rules is prohibited by the anti-scripting guard. |
| `chk-github-recovery-time-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Extended max_sim_time_ms supports >24h simulation clocks, but predicting actual 24h 11m MySQL backup restoration and binlog reconciliation duration requires operational throughput modeling not present in Iteration 1 engines. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 2; assumption-sensitive checks: 2.
- Empirically invariant checks: `chk-github-weighted-cascade-scope, chk-github-git-storage-negative-control`
- Assumption-sensitive checks: `chk-github-downstream-degradation-state, chk-github-failover-without-fencing`

### GitLab.com Production Database Outage (2017) (`gitlab-2017-db-outage` v1.0.0)

- **Organization / Date:** GitLab (2017-01-31)
- **Reconstruction Scope / Completeness:** `partial_reconstruction` / `partial`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `66.67%` | **Bundle Digest:** `d59eb437bf03e788...`
- **Status Counts:** `MATCH=4`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=1`, `UNSUPPORTED=1`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-gitlab-cascade-classification` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 7/10 observed components (partial_ground_truth=True). |
| `chk-gitlab-negative-control-git-nfs` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 2 observed negative-control component(s) remained unaffected. |
| `chk-gitlab-failover-ineffective` | `default` | `failover_effectiveness` | `MATCH` | `EXACT_MATCH` | no | Predicted=False vs observed=False. |
| `chk-gitlab-rpo-data-loss` | `default` | `rto_rpo` | `MATCH` | `EXACT_MATCH` | no | Predicted=True vs observed=True. |
| `chk-gitlab-actual-rto-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Current deterministic engines do not derive multi-hour operational restore time (diagnosis + 300 GB cross-host copy) from first principles; supplying 18h as input would be tautological. |
| `chk-gitlab-financial-cost-unknown` | `default` | `quantitative_error` | `INSUFFICIENT_DATA` | `OBSERVED_VALUE_UNKNOWN` | no | Observed metric 'financial-outage-cost' has provenance=UNKNOWN or null value. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 3; assumption-sensitive checks: 1.
- Empirically invariant checks: `chk-gitlab-cascade-classification, chk-gitlab-negative-control-git-nfs, chk-gitlab-rpo-data-loss`
- Assumption-sensitive checks: `chk-gitlab-failover-ineffective`

### Google Cloud Service Control Global Outage (2025) (`google-cloud-2025-service-control` v1.0.0)

- **Organization / Date:** Google Cloud (2025-06-12)
- **Reconstruction Scope / Completeness:** `partial_reconstruction` / `partial`
- **Engine Support Status:** `PARTIALLY_SUPPORTED`
- **Validation Coverage:** `75.0%` | **Bundle Digest:** `c8fbb1fe0c8d82b7...`
- **Status Counts:** `MATCH=3`, `PARTIAL_MATCH=0`, `MISMATCH=0`, `INSUFFICIENT_DATA=0`, `UNSUPPORTED=1`, `NOT_EVALUATED=0`

| Check ID | Variant | Metric Type | Status | Reason | Assumptions? | Summary |
|---|---|---|---|---|---|---|
| `chk-gcp-sc-multi-region-cascade` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 10/10 observed components (partial_ground_truth=False). |
| `chk-gcp-sc-vm-dataplane-negative-control` | `default` | `propagation_scope` | `MATCH` | `NEGATIVE_CONTROLS_PRESERVED` | no | All 1 observed negative-control component(s) remained unaffected. |
| `chk-gcp-sc-runtime-consistency` | `default` | `component_classification` | `MATCH` | `CLASSIFICATION_WITHIN_THRESHOLD` | no | F1=1.0, Jaccard=1.0, Precision=1.0, Recall=1.0 on 10/10 observed components (partial_ground_truth=False). |
| `chk-gcp-sc-retry-herd-unsupported` | `default` | `unsupported_capability` | `UNSUPPORTED` | `ENGINE_UNSUPPORTED` | no | Client retry-herd congestion dynamics in us-central1 and total 3-hour mitigation duration require queueing/load-redistribution simulation outside current topological engines. |

**Sensitivity Analysis:** Evaluated 2 assumption/topology sensitivity scenario(s) and 1 3VL UnknownDataPolicy sweep(s). Empirically invariant checks: 2; assumption-sensitive checks: 1.
- Empirically invariant checks: `chk-gcp-sc-vm-dataplane-negative-control, chk-gcp-sc-runtime-consistency`
- Assumption-sensitive checks: `chk-gcp-sc-multi-region-cascade`
