# CrowdStrike Falcon Channel File 291 Windows Outage (2024-07-19)

- **Case ID:** `crowdstrike-2024-falcon-update` (`v1.0.0`)
- **Reconstruction Scope:** `abstract_reconstruction` (`completeness_status: abstract`)
- **Primary Source:**
  - [Technical Details: Falcon Content Update for Windows Hosts](https://www.crowdstrike.com/en-us/blog/falcon-update-for-windows-hosts-technical-details/) (CrowdStrike, 2024-07-20)

## Validated Aspects
- Common-cause Windows failure domain (`falcon-windows-channel-291`) crashing Windows Server hosts and Windows endpoints, cascading via `HOSTED_ON` to Active Directory, .NET API, Exchange, and Windows Enterprise Operations.
- Explicit negative-control isolation of Ubuntu Linux hosts and Linux services (`MANAGED_BY.fail_safe_data_plane=true` for non-Windows sensors).
- Counterfactual sensitivity showing how staged rollout rings protect Domain Controllers.

## Explicitly Unsupported
- Dynamic OS/agent predicate failure-domain derivation (`os_family == windows AND agent == falcon_sensor`) (`UNSUPPORTED`).
- Fleet-scale manual Safe Mode & BitLocker key recovery duration (`UNSUPPORTED`).
