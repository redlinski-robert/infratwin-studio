"""Deterministic content-addressed AttackPath identity separated from evaluation versioning."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping, Sequence

from app.domain.sim_engine.ranking.models import MetricValue


def compute_attack_path_id(
    node_ids: Sequence[str],
    edge_ids: Sequence[str],
    edge_types: Sequence[str] = (),
    *,
    scenario_identity: Mapping[str, Any] | None = None,
) -> str:
    """Compute a stable, deterministic, rank-independent path identifier.

    Includes ordered node IDs, ordered edge IDs (preserving distinct parallel relationships
    between identical components), ordered edge types, and structural scenario context.
    Explicitly independent of discovery order, rank position, and evaluation version.
    """
    payload = {
        "nodes": list(node_ids),
        "edges": list(edge_ids),
        "edge_types": list(edge_types),
        "scenario": dict(sorted((scenario_identity or {}).items())),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]
    return f"ap_{digest}"


def compute_evaluation_digest(
    path_id: str,
    evaluation_version: str,
    metrics: Mapping[str, MetricValue],
    validation_status: str,
) -> str:
    """Compute a deterministic digest of one evaluation version for a given AttackPath."""
    metric_summary = {
        k: {
            "presence": mv.presence.value,
            "value": mv.value,
            "method": mv.evaluation_method,
        }
        for k, mv in sorted(metrics.items())
    }
    payload = {
        "path_id": path_id,
        "evaluation_version": evaluation_version,
        "validation_status": validation_status,
        "metrics": metric_summary,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]
