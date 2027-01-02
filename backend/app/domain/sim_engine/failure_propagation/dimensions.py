"""Multidimensional ComponentState projection for Failure Propagation models.

Preserves InfraTwin Studio's nine-dimensional ComponentState model (availability, execution,
connectivity, integrity, data, replication, recovery, confidentiality, security) instead of
collapsing state into a single scalar degradation number. Failure mode semantics (crash,
hardware destruction, data corruption, network partition, performance degradation, disk
exhaustion, DNS, IAM, TLS cert expiry) selectively impact their semantically relevant dimensions.
"""
from __future__ import annotations

from app.domain.sim_engine.failure_modes import FailureModeDefinition
from app.domain.sim_engine.failure_propagation.models import FailureNodeStatus
from app.domain.sim_engine.failure_propagation.topology import SharedFailureTopology


def initial_component_dimensions(cid: str, topology: SharedFailureTopology) -> dict[str, str]:
    """Build baseline healthy 9-dimensional state for a component before failure injection."""
    has_rep = bool(topology.replication_edges.get(cid))
    has_backup = bool(topology.backup_targets.get(cid)) or topology.nodes[cid].properties.get("backup_enabled") is True
    return {
        "availability": "operational",
        "execution": "running",
        "connectivity": "reachable",
        "integrity": "intact",
        "data": "consistent",
        "replication": "in_sync" if has_rep else "not_applicable",
        "recovery": "ready" if (has_backup or topology.failover_edges.get(cid)) else "unknown",
        "confidentiality": "intact",
        "security": "trusted",
    }


def derive_final_component_dimensions(
    cid: str,
    *,
    status: FailureNodeStatus,
    degradation: float,
    mode_def: FailureModeDefinition,
    topology: SharedFailureTopology,
    is_direct: bool,
    corruption_impacted: bool = False,
    replica_or_standby_lost: bool = False,
    backup_lost: bool = False,
) -> dict[str, str]:
    """Derive 9-dimensional ComponentState honoring failure mode nuance and status."""
    dims = initial_component_dimensions(cid, topology)
    mode_code = mode_def.legacy_key

    if status == "indeterminate":
        dims["availability"] = "unknown"
        dims["execution"] = "unknown"
        return dims

    # Non-availability dimension impacts even if service stays operational (e.g., lost standby/replica/backup)
    if replica_or_standby_lost:
        if dims["replication"] != "not_applicable":
            dims["replication"] = "broken"
        dims["recovery"] = "degraded"
    if backup_lost:
        dims["recovery"] = "unavailable"
    if corruption_impacted:
        dims["integrity"] = "corrupted" if status in ("failed_direct", "failed_cascade") else "tampered"
        dims["data"] = "corrupted" if status in ("failed_direct", "failed_cascade") else "stale"

    if status == "healthy":
        return dims

    if status == "protected_failover":
        dims["availability"] = "operational"
        dims["execution"] = "running"
        dims["recovery"] = "degraded"  # redundancy consumed during failover
        return dims

    if is_direct:
        # Apply failure-mode-specific direct dimension semantics (Section 9)
        if mode_code == "crash_outage":
            dims["availability"] = "unavailable"
            dims["execution"] = "crashed"
        elif mode_code == "power_outage":
            dims["availability"] = "unavailable"
            dims["execution"] = "stopped"
            dims["connectivity"] = "unreachable"
        elif mode_code == "hardware_destruction":
            dims["availability"] = "unavailable"
            dims["execution"] = "stopped"
            dims["data"] = "lost"
            dims["connectivity"] = "unreachable"
            dims["recovery"] = "degraded" if dims["recovery"] == "ready" else "unavailable"
        elif mode_code == "data_corruption":
            dims["integrity"] = "corrupted"
            dims["data"] = "corrupted"
            dims["availability"] = "unavailable" if status == "failed_direct" else "degraded"
            dims["execution"] = "degraded"
            if dims["replication"] != "not_applicable":
                dims["replication"] = "broken"
        elif mode_code == "network_partition":
            dims["connectivity"] = "partitioned"
            dims["availability"] = "unavailable" if status == "failed_direct" else "degraded"
            if dims["replication"] != "not_applicable":
                dims["replication"] = "split_brain"
        elif mode_code == "degradation_50pct":
            dims["availability"] = "degraded" if degradation < 0.999 else "unavailable"
            dims["execution"] = "degraded"
        elif mode_code == "disk_exhaustion":
            dims["data"] = "read_only"
            dims["availability"] = "degraded"
            dims["execution"] = "throttled"
        elif mode_code == "dns_failure":
            dims["connectivity"] = "unreachable"
            dims["availability"] = "unavailable"
        elif mode_code == "iam_outage":
            dims["availability"] = "unavailable"
            dims["security"] = "unknown"
        elif mode_code == "certificate_expiration":
            dims["connectivity"] = "unreachable"
            dims["availability"] = "unavailable"
        else:
            dims["availability"] = "unavailable" if status == "failed_direct" else "degraded"
        return dims

    # Cascading failure or partial degradation
    if status == "failed_cascade":
        dims["availability"] = "unavailable"
        if mode_code == "hardware_destruction":
            # Downstream hosted components stop; functional dependents become unavailable without losing own disks
            is_hosted_on_failed = cid in topology.host_of
            dims["execution"] = "stopped" if is_hosted_on_failed else "degraded"
            dims["connectivity"] = "unreachable"
        elif mode_code == "network_partition":
            dims["connectivity"] = "partitioned"
            dims["execution"] = "running"
        elif mode_code == "data_corruption":
            dims["integrity"] = "corrupted" if corruption_impacted else "tampered"
            dims["data"] = "corrupted" if corruption_impacted else "stale"
            dims["execution"] = "degraded"
        else:
            dims["execution"] = "stopped" if cid in topology.host_of else "degraded"
    elif status == "degraded":
        dims["availability"] = "degraded"
        dims["execution"] = "throttled" if degradation < 0.5 else "degraded"
        if mode_code == "network_partition":
            dims["connectivity"] = "degraded"
        elif mode_code == "data_corruption" and corruption_impacted:
            dims["integrity"] = "tampered"
            dims["data"] = "stale"

    return dims
