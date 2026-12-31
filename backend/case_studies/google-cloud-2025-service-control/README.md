# Google Cloud Service Control Global Outage (2025-06-12)

- **Case ID:** `google-cloud-2025-service-control` (`v1.0.0`)
- **Reconstruction Scope:** `partial_reconstruction` (`completeness_status: partial`)
- **Primary Source:**
  - [Google Cloud Incident ow5i3PPK96RduMcb1SsW](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW) (Google Cloud, 2025-06-13)

## Validated Aspects
- Synchronous global quota/policy replication (`gcp-global-policy-replication`) collapsing multi-region isolation across `us-central1`, `europe-west1`, and `asia-east1` Service Control planes simultaneously.
- Fail-closed `AUTHENTICATES_VIA` cascade across API Gateway, Compute Engine Control API, Cloud Run, BigQuery, and Workspace APIs.
- Counterfactual sensitivity demonstrating how regionalized canary policy isolation preserves EU and Asia planes.
- Negative-control isolation of pre-existing running VM data-plane workloads.

## Explicitly Unsupported
- Unprotected null-pointer code-path activation, `us-central1` retry-herd congestion lag, and ~3-hour total recovery duration (`UNSUPPORTED`).
