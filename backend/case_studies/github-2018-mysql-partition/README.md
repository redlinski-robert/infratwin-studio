# GitHub Database and Network Incident (2018-10-21)

- **Case ID:** `github-2018-mysql-partition` (`v1.0.0`)
- **Reconstruction Scope:** `abstract_reconstruction` (`completeness_status: abstract`)
- **Primary Source:**
  - [October 21 post-incident analysis](https://github.blog/news-insights/company-news/oct21-post-incident-analysis/) (GitHub, 2018-10-30)

## Validated Aspects
- Asymmetric write vs read degradation under `failure_sim` `weighted_cascade` (`F1=0.8889`, hard `WRITES_TO` vs soft `READS_FROM` weight `0.45`).
- Unfenced `FailoverContract` rejection (`failover_effective=False`) and quorum evaluation under `SimulationRuntime(mode="propagation")` + `fm.network_partition`.
- Negative-control preservation of `git-storage-fleet` (`data=consistent`, `availability=available`).
- Explicit anti-tautology guard demonstrating exclusion of the 43-second input parameter (`NOT_EVALUATED` / `TAUTOLOGY_EXCLUDED`).

## Explicitly Unsupported / Honest Partial Gaps
- Autonomous Raft/Orchestrator failover election state machine inducing irreversible asynchronous binlog divergence after a transient 43s WAN heal (`UNSUPPORTED` — scripting downstream states via custom `transition_rules` is prohibited by the anti-scripting guard).
- Predicting the 24h 11m backup restoration and binlog reconciliation duration (`UNSUPPORTED`).
- Differentiated `capability_read` vs `capability_write` propagation inside `SimulationRuntime` `PropagationEngine` (`PARTIAL_MATCH`, 1/2).
