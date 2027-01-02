"""Modular Simulation Events / Disruptions library domain service, YAML loader, and deterministic evaluator.

Design invariants (ADR-006, ADR-015, ADR-016, INFRA-104):
- Versioned built-in 6-domain YAML catalog (`backend/registry/events/*.yaml`) merged with
  DB-persisted `EventDefinition` rows supporting identical scopes (`builtin`, `private`, `project`, `org`).
- Modular composition:
  * Stochastic timing / probability via `SignalDefinition` (`duration_signal_key`,
    `mitigation_failure_signal_key`, `intensity_signal_key`, `occurrence_signal_key`).
  * Visual Unreal-style `event_flow` (`BehaviorFlow` with `flow_kind="event_flow"`) for local
    event mechanics (ATS transfer, UPS battery runtime, thermal buffer, DNS TTL grace).
- Hard ADR-015 anti-scripting boundary: `event_flow` governs ONLY local event initiation &
  protective buffers; downstream cascade propagation is ALWAYS computed by native `failure_sim`
  or `PropagationEngine`.
- Hard 3VL honesty: missing required/grace properties are explicitly returned in
  `indeterminate_inputs` rather than silently fabricated.
- Zero mutation of input `Model` or library definitions during evaluation.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, ValidationError, model_validator
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.core.auth import Actor
from app.core.config import get_events_registry_dir
from app.domain.base_schemas import StrictModel
from app.domain.behavioral_libraries import (
    BUILTIN_BEHAVIOR_FLOWS,
    BUILTIN_SIGNALS,
    BehavioralConflictError,
    BehavioralLibraryError,
    KEY_PATTERN,
    LibraryCloneRequest,
    LibraryScope,
    PersistedScope,
    ValidationStatus,
    compute_canonical_digest,
    list_behavior_flows,
    list_signals,
)
from app.domain.schemas import Model
from app.domain.sim_engine.behavioral.flow_eval import evaluate_block_flow_graph
from app.domain.sim_engine.behavioral.signal_eval import evaluate_signal_value
from app.domain.sim_engine.events import SimulationEvent
from app.persistence.models import EventDefinition, utcnow

EventDomain = Literal[
    "physical",
    "os_process",
    "network",
    "data_storage",
    "application",
    "operational",
]
EventKind = Literal[
    "disruption",
    "degradation",
    "environmental",
    "maintenance",
    "operational_change",
    "recovery",
]
EventSeverity = Literal["low", "medium", "high", "critical"]
EventTargetScope = Literal["component", "failure_domain", "location", "relationship", "architecture"]
EventSimulationSupport = Literal[
    "SIMULATION_SUPPORTED",
    "PARTIALLY_SUPPORTED",
    "DETECTION_ONLY",
    "NOT_SUPPORTED",
]
SupportedFailureModeCode = Literal[
    "crash_outage",
    "hardware_destruction",
    "degradation_50pct",
    "network_partition",
    "data_corruption",
    "disk_exhaustion",
    "dns_failure",
    "iam_outage",
    "certificate_expiration",
    "power_outage",
]

_SEVERITY_SCORE: dict[str, float] = {
    "low": 1.0,
    "medium": 2.0,
    "high": 3.0,
    "critical": 4.0,
}
_BUILTIN_TIMESTAMP = datetime(2027, 1, 2, 0, 0, 0, tzinfo=timezone.utc)
_MAX_SEED = 2**62


class EventSecondaryTemplate(StrictModel):
    event_type: str = Field(min_length=2, max_length=80)
    trigger: Literal["on_start", "on_revert", "delayed"] = "on_revert"
    delay_min: float = Field(default=0.0, ge=0.0, le=525_600.0)
    description: str = Field(default="", max_length=500)


class EventSpec(StrictModel):
    """Strict, validated specification for a modular Simulation Event definition."""

    failure_mode: SupportedFailureModeCode = "power_outage"
    default_duration_min: float = Field(default=45.0, gt=0.0, le=525_600.0)
    reversible: bool = True
    replace_mult: float = Field(default=0.0, ge=0.0, le=1.0)
    data_loss_risk: bool = False
    degrade_only: bool = False
    force_failover_works: bool | None = None
    force_ha_works: bool | None = None

    grace_period_property: str | None = Field(default=None, max_length=80)
    applicable_domain_kinds: list[str] = Field(default_factory=list, max_length=20)
    applicable_component_types: list[str] = Field(default_factory=list, max_length=60)
    required_properties: list[str] = Field(default_factory=list, max_length=32)

    # Modular stochastic signal & Unreal-style Event Flow bindings
    duration_signal_key: str | None = Field(default=None, max_length=80)
    mitigation_failure_signal_key: str | None = Field(default=None, max_length=80)
    intensity_signal_key: str | None = Field(default=None, max_length=80)
    occurrence_signal_key: str | None = Field(default=None, max_length=80)
    event_flow_key: str | None = Field(default=None, max_length=80)

    direct_effects: dict[str, str] = Field(default_factory=dict)
    secondary_events: list[EventSecondaryTemplate] = Field(default_factory=list, max_length=16)
    mitigating_controls: list[str] = Field(default_factory=list, max_length=32)
    reference_case_studies: list[str] = Field(default_factory=list, max_length=20)
    limitations: list[str] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def clean_empty_optional_refs(self) -> "EventSpec":
        for attr in (
            "grace_period_property",
            "duration_signal_key",
            "mitigation_failure_signal_key",
            "intensity_signal_key",
            "occurrence_signal_key",
            "event_flow_key",
        ):
            val = getattr(self, attr)
            if isinstance(val, str) and not val.strip():
                setattr(self, attr, None)
        return self


def validate_event_spec(spec: dict[str, Any]) -> tuple[dict[str, Any], str]:
    if not isinstance(spec, dict):
        raise BehavioralLibraryError("Event spec must be a JSON object")
    try:
        validated = EventSpec.model_validate(spec)
    except (ValidationError, ValueError) as exc:
        raise BehavioralLibraryError(f"Invalid event spec: {exc}") from exc
    normalized = validated.model_dump(mode="json")
    return normalized, compute_canonical_digest(normalized)


class EventCreate(StrictModel):
    key: str = Field(min_length=2, max_length=80, pattern=KEY_PATTERN)
    name: str = Field(min_length=1, max_length=120)
    name_pl: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1500)
    domain: EventDomain = "physical"
    event_kind: EventKind = "disruption"
    severity: EventSeverity = "high"
    target_scope: EventTargetScope = "component"
    simulation_support: EventSimulationSupport = "SIMULATION_SUPPORTED"
    scope: PersistedScope = "project"
    spec: dict[str, Any] = Field(default_factory=dict)
    validation_status: ValidationStatus = "valid"


class EventUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    name_pl: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=1500)
    domain: EventDomain | None = None
    event_kind: EventKind | None = None
    severity: EventSeverity | None = None
    target_scope: EventTargetScope | None = None
    simulation_support: EventSimulationSupport | None = None
    scope: PersistedScope | None = None
    spec: dict[str, Any] | None = None
    validation_status: ValidationStatus | None = None


class EventEvaluateRequest(StrictModel):
    twin_id: str | None = Field(default=None, max_length=36)
    model: Model | None = None
    target_component_ids: list[str] = Field(default_factory=list, max_length=200)
    target_domain_ids: list[str] = Field(default_factory=list, max_length=100)
    duration_minutes: float | None = Field(default=None, gt=0.0, le=525_600.0)
    seed: int = Field(default=42, ge=0, le=_MAX_SEED)
    monte_carlo_runs: int = Field(default=1, ge=1, le=50)
    use_stochastic_duration: bool = False


# ---------------------------------------------------------------------------
# Versioned YAML Built-in Event Catalog Loader
# ---------------------------------------------------------------------------

_YAML_CACHE: tuple[str, dict[str, dict[str, Any]], str] | None = None


def _load_builtin_events_from_yaml(directory: Path | None = None) -> tuple[dict[str, dict[str, Any]], str]:
    global _YAML_CACHE
    src_dir = directory or get_events_registry_dir()
    cache_key = str(src_dir.resolve()) if src_dir.exists() else str(src_dir)
    if directory is None and _YAML_CACHE is not None and _YAML_CACHE[0] == cache_key:
        return _YAML_CACHE[1], _YAML_CACHE[2]

    items: dict[str, dict[str, Any]] = {}
    hasher = hashlib.sha256()
    if src_dir.exists():
        files = sorted([*src_dir.glob("*.yaml"), *src_dir.glob("*.yml")], key=lambda p: p.name.lower())
        for path in files:
            raw_bytes = path.read_bytes()
            hasher.update(path.name.encode("utf-8"))
            hasher.update(b"\x00")
            hasher.update(raw_bytes)
            hasher.update(b"\x00")
            doc = yaml.safe_load(raw_bytes) or {}
            if not isinstance(doc, dict):
                continue
            for raw_evt in doc.get("events") or []:
                if not isinstance(raw_evt, dict) or not raw_evt.get("key"):
                    continue
                key = str(raw_evt["key"]).strip()
                spec_norm, digest = validate_event_spec(dict(raw_evt.get("spec") or {}))
                items[key] = {
                    "id": key,
                    "project_id": None,
                    "key": key,
                    "name": str(raw_evt.get("name") or key)[:120],
                    "name_pl": str(raw_evt.get("name_pl") or raw_evt.get("name") or key)[:120],
                    "description": str(raw_evt.get("description") or ""),
                    "domain": str(raw_evt.get("domain") or doc.get("domain") or "physical"),
                    "event_kind": str(raw_evt.get("event_kind") or "disruption"),
                    "severity": str(raw_evt.get("severity") or "high"),
                    "target_scope": str(raw_evt.get("target_scope") or "component"),
                    "simulation_support": str(raw_evt.get("simulation_support") or "SIMULATION_SUPPORTED"),
                    "scope": "builtin",
                    "owner_user_id": "system",
                    "spec": spec_norm,
                    "compiled_digest": digest,
                    "validation_status": "valid",
                    "version": 1,
                    "is_builtin": True,
                    "created_at": _BUILTIN_TIMESTAMP,
                    "updated_at": _BUILTIN_TIMESTAMP,
                }
    digest_hex = hasher.hexdigest()
    if directory is None:
        _YAML_CACHE = (cache_key, items, digest_hex)
    return items, digest_hex


def get_builtin_events_map() -> dict[str, dict[str, Any]]:
    items, _ = _load_builtin_events_from_yaml()
    return items


def get_builtin_event(event_id_or_key: str) -> dict[str, Any] | None:
    item = get_builtin_events_map().get(event_id_or_key)
    return _serialize_builtin(item) if item else None


def get_simulation_events_catalog_meta(db: Session, project_id: str, actor: Actor) -> dict[str, Any]:
    builtins, catalog_digest = _load_builtin_events_from_yaml()
    visible = list_simulation_events(db, project_id, actor)
    by_domain: dict[str, int] = {}
    by_support: dict[str, int] = {}
    for ev in visible:
        by_domain[ev["domain"]] = by_domain.get(ev["domain"], 0) + 1
        by_support[ev["simulation_support"]] = by_support.get(ev["simulation_support"], 0) + 1
    return {
        "catalog_version": "1.0.0",
        "catalog_digest": catalog_digest,
        "builtin_count": len(builtins),
        "total_visible": len(visible),
        "domains": ["physical", "os_process", "network", "data_storage", "application", "operational"],
        "event_kinds": ["disruption", "degradation", "environmental", "maintenance", "operational_change", "recovery"],
        "severities": ["low", "medium", "high", "critical"],
        "target_scopes": ["component", "failure_domain", "location", "relationship", "architecture"],
        "simulation_support_statuses": [
            "SIMULATION_SUPPORTED",
            "PARTIALLY_SUPPORTED",
            "DETECTION_ONLY",
            "NOT_SUPPORTED",
        ],
        "counts_by_domain": by_domain,
        "counts_by_support": by_support,
    }


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _serialize_builtin(item: dict[str, Any]) -> dict[str, Any]:
    out = dict(item)
    out["spec"] = json.loads(json.dumps(item["spec"]))
    out["created_at"] = _iso(item["created_at"]) if isinstance(item["created_at"], datetime) else item["created_at"]
    out["updated_at"] = _iso(item["updated_at"]) if isinstance(item["updated_at"], datetime) else item["updated_at"]
    return out


def serialize_event_definition(row: EventDefinition) -> dict[str, Any]:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "key": row.key,
        "name": row.name,
        "name_pl": row.name_pl or row.name,
        "description": row.description or "",
        "domain": row.domain,
        "event_kind": row.event_kind,
        "severity": row.severity,
        "target_scope": row.target_scope,
        "simulation_support": row.simulation_support,
        "scope": row.scope,
        "owner_user_id": row.owner_user_id,
        "spec": dict(row.spec_json or {}),
        "compiled_digest": row.compiled_digest or "",
        "validation_status": row.validation_status,
        "version": int(row.version),
        "is_builtin": bool(row.is_builtin),
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def _visibility_filter(project_id: str, actor: Actor):
    return or_(
        EventDefinition.scope == "org",
        and_(EventDefinition.scope == "project", EventDefinition.project_id == project_id),
        and_(
            EventDefinition.scope == "private",
            EventDefinition.project_id == project_id,
            EventDefinition.owner_user_id == actor.id,
        ),
    )


def _ensure_unique_event_key(
    db: Session,
    *,
    scope: PersistedScope,
    project_id: str | None,
    owner_user_id: str,
    key: str,
    exclude_id: str | None = None,
) -> None:
    if key in get_builtin_events_map():
        raise BehavioralConflictError(f"Key '{key}' is reserved by a built-in simulation event")
    conds = [EventDefinition.scope == scope, EventDefinition.key == key]
    if scope == "project":
        conds.append(EventDefinition.project_id == project_id)
    elif scope == "private":
        conds.append(EventDefinition.project_id == project_id)
        conds.append(EventDefinition.owner_user_id == owner_user_id)
    if exclude_id is not None:
        conds.append(EventDefinition.id != exclude_id)
    existing = db.scalar(select(EventDefinition.id).where(*conds).limit(1))
    if existing is not None:
        raise BehavioralConflictError(f"Simulation event key '{key}' already exists in scope '{scope}'")


def list_simulation_events(
    db: Session,
    project_id: str,
    actor: Actor,
    *,
    scope: LibraryScope | None = None,
    domain: EventDomain | None = None,
    event_kind: EventKind | None = None,
    severity: EventSeverity | None = None,
    simulation_support: EventSimulationSupport | None = None,
    q: str | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    ql = (q or "").strip().lower()

    def _matches(item: dict[str, Any]) -> bool:
        if domain and item["domain"] != domain:
            return False
        if event_kind and item["event_kind"] != event_kind:
            return False
        if severity and item["severity"] != severity:
            return False
        if simulation_support and item["simulation_support"] != simulation_support:
            return False
        if ql:
            hay = f"{item['key']} {item['name']} {item['name_pl']} {item['description']} {item['domain']}".lower()
            if ql not in hay:
                return False
        return True

    if scope in (None, "builtin"):
        for item in get_builtin_events_map().values():
            serialized = _serialize_builtin(item)
            if _matches(serialized):
                results.append(serialized)

    if scope != "builtin":
        stmt = select(EventDefinition).where(_visibility_filter(project_id, actor))
        if scope is not None:
            stmt = stmt.where(EventDefinition.scope == scope)
        if domain is not None:
            stmt = stmt.where(EventDefinition.domain == domain)
        if event_kind is not None:
            stmt = stmt.where(EventDefinition.event_kind == event_kind)
        if severity is not None:
            stmt = stmt.where(EventDefinition.severity == severity)
        if simulation_support is not None:
            stmt = stmt.where(EventDefinition.simulation_support == simulation_support)
        rows = db.scalars(stmt.order_by(EventDefinition.domain, EventDefinition.name)).all()
        for row in rows:
            serialized = serialize_event_definition(row)
            if _matches(serialized):
                results.append(serialized)

    return results


def lookup_accessible_event(
    db: Session,
    project_id: str,
    actor: Actor,
    event_id_or_key: str,
) -> dict[str, Any] | None:
    builtin = get_builtin_event(event_id_or_key)
    if builtin is not None:
        return builtin
    row = db.scalar(
        select(EventDefinition)
        .where(
            _visibility_filter(project_id, actor),
            or_(EventDefinition.id == event_id_or_key, EventDefinition.key == event_id_or_key),
        )
        .limit(1)
    )
    return serialize_event_definition(row) if row is not None else None


def create_simulation_event(
    db: Session,
    project_id: str,
    actor: Actor,
    body: EventCreate,
) -> EventDefinition:
    spec_norm, digest = validate_event_spec(body.spec)
    persisted_pid = None if body.scope == "org" else project_id
    _ensure_unique_event_key(
        db,
        scope=body.scope,
        project_id=persisted_pid,
        owner_user_id=actor.id,
        key=body.key,
    )
    now = utcnow()
    row = EventDefinition(
        project_id=persisted_pid,
        key=body.key,
        name=body.name,
        name_pl=body.name_pl or body.name,
        description=body.description,
        domain=body.domain,
        event_kind=body.event_kind,
        severity=body.severity,
        target_scope=body.target_scope,
        simulation_support=body.simulation_support,
        scope=body.scope,
        owner_user_id=actor.id,
        spec_json=spec_norm,
        compiled_digest=digest,
        validation_status=body.validation_status,
        version=1,
        is_builtin=False,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    return row


def update_simulation_event(
    db: Session,
    project_id: str,
    actor: Actor,
    row: EventDefinition,
    body: EventUpdate,
) -> EventDefinition:
    next_scope = body.scope or row.scope
    next_pid = None if next_scope == "org" else project_id
    next_owner = actor.id if (next_scope == "private" and row.scope != "private") else row.owner_user_id
    if next_scope != row.scope:
        _ensure_unique_event_key(
            db,
            scope=next_scope,  # type: ignore[arg-type]
            project_id=next_pid,
            owner_user_id=next_owner,
            key=row.key,
            exclude_id=row.id,
        )
        row.scope = next_scope
        row.project_id = next_pid
        row.owner_user_id = next_owner

    if body.name is not None:
        row.name = body.name
    if body.name_pl is not None:
        row.name_pl = body.name_pl
    if body.description is not None:
        row.description = body.description
    if body.domain is not None:
        row.domain = body.domain
    if body.event_kind is not None:
        row.event_kind = body.event_kind
    if body.severity is not None:
        row.severity = body.severity
    if body.target_scope is not None:
        row.target_scope = body.target_scope
    if body.simulation_support is not None:
        row.simulation_support = body.simulation_support
    if body.spec is not None:
        spec_norm, digest = validate_event_spec(body.spec)
        row.spec_json = spec_norm
        row.compiled_digest = digest
    if body.validation_status is not None:
        row.validation_status = body.validation_status
    row.version = int(row.version) + 1
    row.updated_at = utcnow()
    db.flush()
    return row


def clone_simulation_event_source(
    db: Session,
    project_id: str,
    actor: Actor,
    source: dict[str, Any],
    req: LibraryCloneRequest,
) -> EventDefinition:
    base_key = req.key or f"{source['key'][:68]}_copy"
    persisted_pid = None if req.scope == "org" else project_id
    candidate_key = base_key
    suffix = 2
    while True:
        try:
            _ensure_unique_event_key(
                db,
                scope=req.scope,
                project_id=persisted_pid,
                owner_user_id=actor.id,
                key=candidate_key,
            )
            break
        except BehavioralConflictError:
            if req.key is not None:
                raise
            candidate_key = f"{base_key[:72]}_{suffix}"
            suffix += 1
    body = EventCreate(
        key=candidate_key,
        name=req.name or f"{source['name']} (Copy)",
        name_pl=req.name_pl or f"{source.get('name_pl') or source['name']} (Kopia)",
        description=source.get("description") or "",
        domain=source["domain"],
        event_kind=source["event_kind"],
        severity=source["severity"],
        target_scope=source["target_scope"],
        simulation_support=source["simulation_support"],
        scope=req.scope,
        spec=dict(source.get("spec") or {}),
        validation_status="valid",
    )
    return create_simulation_event(db, project_id, actor, body)


# ---------------------------------------------------------------------------
# Deterministic & Stochastic Event Evaluation Engine (Zero Model Mutation)
# ---------------------------------------------------------------------------


_CONSERVATIVE_MIN_NUMERIC_PROPS = frozenset(
    {
        "battery_runtime_minutes",
        "thermal_buffer_minutes",
        "dns_ttl_seconds",
        "failover_timeout_sec",
    }
)


def _safe_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        parsed = float(val)
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) else None


def _safe_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)) and math.isfinite(val):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"true", "1", "yes", "ok"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    return None


def _normalize_domain_id(raw: str) -> str:
    s = raw.strip()
    return s[3:] if s.startswith("fd:") else s


def _resolve_targets_and_properties(
    model: Model | None,
    spec: dict[str, Any],
    *,
    target_scope: str,
    target_component_ids: list[str],
    target_domain_ids: list[str],
) -> tuple[list[str], list[str], dict[str, Any], dict[str, Any], dict[str, dict[str, Any]]]:
    """Resolve effective target components/domains and collect non-mutating 3VL target properties."""
    if model is None:
        return (
            sorted(set(target_component_ids)),
            sorted(set(target_domain_ids)),
            {},
            {},
            {},
        )

    nodes_by_id = {c.id: c for c in model.components}
    resolved_domains: set[str] = {_normalize_domain_id(d) for d in target_domain_ids if d and d.strip()}
    resolved_comps: set[str] = {cid for cid in target_component_ids if cid in nodes_by_id}

    # Expand explicit domain targets into member components
    if resolved_domains:
        for comp in model.components:
            fd = comp.properties.get("failure_domain")
            if isinstance(fd, str) and _normalize_domain_id(fd) in resolved_domains:
                resolved_comps.add(comp.id)

    # Auto-suggest matching targets only when caller passed none
    applicable_types = set(spec.get("applicable_component_types") or [])
    if not resolved_comps and not resolved_domains and applicable_types:
        matched = [c for c in model.components if c.type_key in applicable_types]
        if target_scope == "failure_domain":
            for c in matched:
                fd = c.properties.get("failure_domain")
                if isinstance(fd, str) and fd.strip():
                    resolved_domains.add(_normalize_domain_id(fd))
            if resolved_domains:
                for comp in model.components:
                    fd = comp.properties.get("failure_domain")
                    if isinstance(fd, str) and _normalize_domain_id(fd) in resolved_domains:
                        resolved_comps.add(comp.id)
        if not resolved_comps and matched:
            resolved_comps.add(matched[0].id)

    # Collect properties from target components, upstream physical/infrastructure providers (BFS up to 3 hops,
    # e.g. server -> POWERED_BY -> ups -> POWERED_BY -> power_feed or dc -> CONTAINS -> rack -> CONTAINS -> server),
    # plus 1-hop directly attached power/cooling buffers so UPS/ATS properties are discovered without mutating the model.
    inspect_ids: set[str] = set(resolved_comps)
    upstream_adj: dict[str, set[str]] = {}
    for rel in model.relationships:
        if rel.source not in nodes_by_id or rel.target not in nodes_by_id:
            continue
        if rel.type_key in {"POWERED_BY", "COOLED_BY", "HOSTED_ON", "PART_OF"}:
            upstream_adj.setdefault(rel.source, set()).add(rel.target)
            # Direct 1-hop attached buffers/members when targeting a provider (e.g. targeting power_feed finds attached UPS)
            if rel.target in resolved_comps:
                inspect_ids.add(rel.source)
        elif rel.type_key == "CONTAINS":
            # Container -> Contained: walk upward from contained component to its parent rack/datacenter
            upstream_adj.setdefault(rel.target, set()).add(rel.source)
            if rel.source in resolved_comps:
                inspect_ids.add(rel.target)

    bfs_q: deque[tuple[str, int]] = deque((cid, 0) for cid in sorted(resolved_comps))
    visited_up: set[str] = set(resolved_comps)
    while bfs_q:
        cur_id, depth = bfs_q.popleft()
        if depth >= 3:
            continue
        for nxt in sorted(upstream_adj.get(cur_id, ())):
            if nxt not in visited_up:
                visited_up.add(nxt)
                inspect_ids.add(nxt)
                bfs_q.append((nxt, depth + 1))

    aggregated_props: dict[str, Any] = {}
    aggregated_controls: dict[str, Any] = {}
    per_comp_props: dict[str, dict[str, Any]] = {}

    # Deterministic ordering by component id
    for cid in sorted(inspect_ids):
        comp = nodes_by_id.get(cid)
        if comp is None:
            continue
        cprops = dict(comp.properties or {})
        per_comp_props[cid] = cprops
        for k, v in cprops.items():
            if v is None:
                continue
            if k in _CONSERVATIVE_MIN_NUMERIC_PROPS:
                # Multiple buffers/feeds: conservative minimum (bottleneck); skip unparseable/boolean values for 3VL honesty
                parsed_num = _safe_finite_float(v)
                if parsed_num is None:
                    continue
                if k not in aggregated_props:
                    aggregated_props[k] = parsed_num
                else:
                    aggregated_props[k] = min(float(aggregated_props[k]), parsed_num)
            elif k == "auto_transfer_switch":
                # Boolean OR across power feeds in inspected scope; skip ambiguous strings for 3VL honesty
                parsed_bool = _safe_bool(v)
                if parsed_bool is None:
                    continue
                aggregated_props[k] = bool(aggregated_props.get(k, False)) or parsed_bool
                aggregated_controls[k] = aggregated_props[k]
            elif k not in aggregated_props:
                aggregated_props[k] = v
                if isinstance(v, bool):
                    aggregated_controls[k] = v

    return (
        sorted(resolved_comps),
        sorted(resolved_domains),
        aggregated_props,
        aggregated_controls,
        per_comp_props,
    )


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 3)


def evaluate_event_for_simulation(
    event_def: dict[str, Any],
    *,
    model: Model | None = None,
    target_component_ids: list[str] | None = None,
    target_domain_ids: list[str] | None = None,
    signals_by_key: dict[str, dict[str, Any]] | None = None,
    flows_by_key: dict[str, dict[str, Any]] | None = None,
    duration_minutes_override: float | None = None,
    seed: int = 42,
    monte_carlo_runs: int = 1,
    use_stochastic_duration: bool = False,
) -> dict[str, Any]:
    """Deterministically evaluate a modular Simulation Event (with optional SignalRef & event_flow).

    NEVER mutates `model`, `event_def`, `signals_by_key`, or `flows_by_key`.
    """
    spec = dict(event_def.get("spec") or {})
    signals = signals_by_key or {}
    flows = flows_by_key or {}

    resolved_comps, resolved_domains, target_props, target_controls, per_comp_props = (
        _resolve_targets_and_properties(
            model,
            spec,
            target_scope=str(event_def.get("target_scope") or "component"),
            target_component_ids=list(target_component_ids or []),
            target_domain_ids=list(target_domain_ids or []),
        )
    )

    dur_signal_key = spec.get("duration_signal_key")
    mit_signal_key = spec.get("mitigation_failure_signal_key")
    int_signal_key = spec.get("intensity_signal_key")
    flow_key = spec.get("event_flow_key")
    bound_flow = flows.get(flow_key) if flow_key else None
    sev_score = _SEVERITY_SCORE.get(str(event_def.get("severity") or "high"), 3.0)

    def _run_once(run_seed: int, run_idx: int) -> dict[str, Any]:
        # 1. Resolve duration:
        #    explicit stochastic mode > explicit fixed override > Monte Carlo auto-stochastic > event default
        sampled_signals: dict[str, float] = {}
        if use_stochastic_duration and dur_signal_key and dur_signal_key in signals:
            raw_d = evaluate_signal_value(
                signals[dur_signal_key],
                time_sec=float(run_idx + 1),
                dt_sec=1.0,
                consumer_id=f"{event_def['key']}::duration",
                base_seed=run_seed,
            )
            eff_dur_min = max(0.5, float(raw_d))
            sampled_signals[dur_signal_key] = round(eff_dur_min, 3)
            dur_source = f"signal:{dur_signal_key}"
        elif duration_minutes_override is not None:
            eff_dur_min = float(duration_minutes_override)
            dur_source = "explicit_override"
        elif monte_carlo_runs > 1 and dur_signal_key and dur_signal_key in signals:
            raw_d = evaluate_signal_value(
                signals[dur_signal_key],
                time_sec=float(run_idx + 1),
                dt_sec=1.0,
                consumer_id=f"{event_def['key']}::duration",
                base_seed=run_seed,
            )
            eff_dur_min = max(0.5, float(raw_d))
            sampled_signals[dur_signal_key] = round(eff_dur_min, 3)
            dur_source = f"signal:{dur_signal_key}"
        else:
            eff_dur_min = float(spec.get("default_duration_min") or 45.0)
            dur_source = "event_default"

        if int_signal_key and int_signal_key in signals:
            sampled_signals[int_signal_key] = round(
                evaluate_signal_value(
                    signals[int_signal_key],
                    time_sec=min(60.0, eff_dur_min),
                    dt_sec=1.0,
                    consumer_id=f"{event_def['key']}::intensity",
                    base_seed=run_seed,
                ),
                4,
            )

        if mit_signal_key and mit_signal_key in signals:
            sampled_signals[mit_signal_key] = round(
                evaluate_signal_value(
                    signals[mit_signal_key],
                    time_sec=float(run_idx + 1),
                    dt_sec=1.0,
                    consumer_id=f"{event_def['key']}::mitigation",
                    base_seed=run_seed,
                ),
                4,
            )

        # 2. Check declared required_properties (3VL honesty)
        indeterminate: list[str] = []
        for req_prop in spec.get("required_properties") or []:
            if req_prop not in target_props and req_prop != "failure_domain":
                if req_prop not in indeterminate:
                    indeterminate.append(req_prop)
            elif req_prop == "failure_domain" and not resolved_domains:
                if req_prop not in indeterminate:
                    indeterminate.append(req_prop)

        # 3. Execute bound event_flow (if any)
        event_absorbed = False
        absorbed_reason: str | None = None
        grace_delay_min = 0.0
        eff_failure_mode = str(spec.get("failure_mode") or "crash_outage")
        eff_reversible = bool(spec.get("reversible", True))
        eff_replace_mult = float(spec.get("replace_mult", 0.0))
        eff_degrade_only = bool(spec.get("degrade_only", False))
        eff_data_loss = bool(spec.get("data_loss_risk", False))
        emitted_effects: list[dict[str, Any]] = []
        secondary_events: list[dict[str, Any]] = [
            dict(se) for se in (spec.get("secondary_events") or [])
        ]
        flow_trace: dict[str, Any] | None = None

        if bound_flow is not None and isinstance(bound_flow.get("graph"), dict):
            signal_overrides = {
                role_k: sig_k
                for role_k, sig_k in (
                    ("mitigation_failure", mit_signal_key),
                    ("duration", dur_signal_key),
                    ("intensity", int_signal_key),
                )
                if sig_k
            }
            fres = evaluate_block_flow_graph(
                bound_flow["graph"],
                signals_by_key=signals,
                event_context={
                    "duration_min": eff_dur_min,
                    "severity_score": sev_score,
                    "target_properties": target_props,
                    "target_controls": target_controls,
                    "component_properties": per_comp_props,
                    "signal_overrides": signal_overrides,
                },
                time_sec=float(run_idx + 1),
                dt_sec=1.0,
                seed=run_seed,
                consumer_id=f"event::{event_def['key']}",
            )
            flow_trace = fres.to_dict()
            for mp in fres.indeterminate_inputs:
                if mp not in indeterminate:
                    indeterminate.append(mp)
            event_absorbed = bool(fres.event_absorbed)
            absorbed_reason = fres.absorbed_reason
            grace_delay_min = float(fres.grace_delay_min)
            if fres.emitted_effects:
                emitted_effects = list(fres.emitted_effects)
                primary = fres.emitted_effects[0]
                eff_failure_mode = str(primary.get("failure_mode") or eff_failure_mode)
                eff_reversible = bool(primary.get("reversible", eff_reversible))
                eff_replace_mult = float(primary.get("replace_mult", eff_replace_mult))
                eff_degrade_only = bool(primary.get("degrade_only", eff_degrade_only))
            if fres.emitted_secondary_events:
                secondary_events = list(fres.emitted_secondary_events)
        else:
            # Declarative grace-period evaluation if no custom event_flow is bound
            grace_prop = spec.get("grace_period_property")
            if grace_prop and grace_prop in target_props:
                raw_grace = _safe_finite_float(target_props[grace_prop])
                if raw_grace is None:
                    if grace_prop not in indeterminate:
                        indeterminate.append(grace_prop)
                else:
                    grace_min = raw_grace / 60.0 if grace_prop.endswith("_sec") or grace_prop.endswith("_seconds") else raw_grace
                    if grace_min >= eff_dur_min:
                        event_absorbed = True
                        absorbed_reason = f"Local buffer '{grace_prop}' ({round(grace_min, 2)} min) exceeded outage duration ({round(eff_dur_min, 2)} min)."
                    else:
                        grace_delay_min = round(max(0.0, grace_min), 3)
            elif grace_prop and grace_prop not in indeterminate:
                indeterminate.append(grace_prop)

            if not event_absorbed:
                emitted_effects = [
                    {
                        "failure_mode": eff_failure_mode,
                        "reversible": eff_reversible,
                        "replace_mult": eff_replace_mult,
                        "degrade_only": eff_degrade_only,
                        "grace_delay_min": grace_delay_min,
                        **dict(spec.get("direct_effects") or {}),
                    }
                ]

        # 4. Build native SimulationEvent descriptors for SimulationRuntime compatibility
        eff_outage_min = 0.0 if event_absorbed else max(0.0, eff_dur_min - grace_delay_min)
        sim_events_json: list[dict[str, Any]] = []
        if not event_absorbed:
            target_uids = resolved_comps or ["target_domain"]
            dur_ms = Decimal(str(round(max(0.01, eff_outage_min) * 60_000.0, 2)))
            delay_ms = Decimal(str(round(max(0.0, grace_delay_min) * 60_000.0, 2)))
            for tuid in target_uids[:20]:
                se = SimulationEvent(
                    event_type=f"event.{event_def['key']}",
                    target_component_uid=tuid[:80],
                    occurred_at_ms=delay_ms,
                    delay_ms=delay_ms,
                    duration_ms=dur_ms,
                    reversible=eff_reversible,
                    payload={
                        "event_key": event_def["key"],
                        "domain": event_def["domain"],
                        "failure_mode": eff_failure_mode,
                        "replace_mult": eff_replace_mult,
                    },
                )
                sim_events_json.append(
                    {
                        "event_id": se.event_id,
                        "event_type": se.event_type,
                        "target_component_uid": se.target_component_uid,
                        "occurred_at_ms": float(se.occurred_at_ms),
                        "duration_ms": float(se.duration_ms) if se.duration_ms is not None else None,
                        "reversible": se.reversible,
                    }
                )

        return {
            "seed": run_seed,
            "duration_minutes": round(eff_dur_min, 3),
            "duration_hours": round(eff_dur_min / 60.0, 4),
            "duration_source": dur_source,
            "grace_delay_minutes": round(grace_delay_min, 3),
            "effective_outage_minutes": round(eff_outage_min, 3),
            "event_absorbed": event_absorbed,
            "absorbed_reason": absorbed_reason,
            "effective_failure_mode": eff_failure_mode,
            "reversible": eff_reversible,
            "replace_mult": eff_replace_mult,
            "data_loss_risk": eff_data_loss,
            "degrade_only": eff_degrade_only,
            "force_failover_works": spec.get("force_failover_works"),
            "force_ha_works": spec.get("force_ha_works"),
            "sampled_signals": sampled_signals,
            "emitted_effects": emitted_effects,
            "secondary_events": secondary_events,
            "indeterminate_inputs": indeterminate,
            "flow_trace": flow_trace,
            "simulation_events": sim_events_json,
        }

    runs_count = max(1, min(50, int(monte_carlo_runs)))
    primary_run = _run_once(seed, 0)

    stochastic_summary: dict[str, Any] | None = None
    if runs_count > 1:
        samples = [primary_run] + [_run_once(seed + i, i) for i in range(1, runs_count)]
        durs = sorted(s["duration_minutes"] for s in samples)
        graces = sorted(s["grace_delay_minutes"] for s in samples)
        triggered = sum(1 for s in samples if not s["event_absorbed"])
        absorbed = runs_count - triggered
        stochastic_summary = {
            "runs": runs_count,
            "seed_start": seed,
            "seed_end": seed + runs_count - 1,
            "outage_triggered_count": triggered,
            "absorbed_count": absorbed,
            "outage_probability_pct": round((triggered / runs_count) * 100.0, 2),
            "duration_p50_min": _percentile(durs, 50.0),
            "duration_p95_min": _percentile(durs, 95.0),
            "duration_max_min": round(durs[-1], 3),
            "grace_delay_p50_min": _percentile(graces, 50.0),
        }

    return {
        "event_id": event_def["id"],
        "event_key": event_def["key"],
        "event_name": event_def["name"],
        "event_name_pl": event_def.get("name_pl") or event_def["name"],
        "domain": event_def["domain"],
        "event_kind": event_def["event_kind"],
        "severity": event_def["severity"],
        "target_scope": event_def["target_scope"],
        "simulation_support": event_def["simulation_support"],
        "event_flow_key": flow_key,
        "resolved_target_component_ids": resolved_comps,
        "resolved_target_domain_ids": resolved_domains,
        "observed_target_properties": target_props,
        "limitations": list(spec.get("limitations") or []),
        "mitigating_controls": list(spec.get("mitigating_controls") or []),
        "reference_case_studies": list(spec.get("reference_case_studies") or []),
        **primary_run,
        "stochastic_summary": stochastic_summary,
    }


def load_project_signals_and_flows_maps(
    db: Session,
    project_id: str,
    actor: Actor,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    sigs = {
        s["key"]: s
        for s in list_signals(db, project_id, actor)
        if not s.get("is_builtin") and s["key"] not in BUILTIN_SIGNALS
    }
    sigs.update(BUILTIN_SIGNALS)
    flws = {
        f["key"]: f
        for f in list_behavior_flows(db, project_id, actor)
        if not f.get("is_builtin") and f["key"] not in BUILTIN_BEHAVIOR_FLOWS
    }
    flws.update(BUILTIN_BEHAVIOR_FLOWS)
    return sigs, flws
