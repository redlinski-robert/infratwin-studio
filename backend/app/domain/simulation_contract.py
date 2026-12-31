"""VIEW-MS-C2 (INFRA-169, INFRA-170): Simulation-Visualization Contract, Scope Opt-In & Off-View Impact.

Implements:
- Typed SimulationVisualizationOutput with durable component_uid / relationship_uid references
- Canonical domain_signature matching frontend computeDomainSignature()
- 7 independent state dimensions (availability, confidentiality, integrity, performance,
  reachability, security, recoverability) so switching dimensions never re-runs simulations
  (e.g. a compromised component can still be availability='operational')
- Chronological BFS-depth SimulationTrace ordering & deterministic causal direction
- Backward-compatible adapters from legacy attack_sim.py and failure_sim.py outputs
- True Snapshot / revision consistency validation (stale_result detection, zero tautology)
- Explicit View Scope Opt-In (VIEW-SIM-20): default simulation ALWAYS runs on full_model;
  scoping to active view requires confirmed_view_scope=True and an explicit boundary_policy
- O(V+E) multi-source BFS RBAC-safe Off-View Impact summary & shortest causal path extractor
"""
from __future__ import annotations

import json
from collections import deque
from typing import Any, Literal

from pydantic import Field

from app.domain.base_schemas import StrictModel
from app.domain.schemas import Model
from app.domain.validation import InvalidModel

SimulationDimension = Literal[
    "availability",
    "confidentiality",
    "integrity",
    "performance",
    "reachability",
    "security",
    "recoverability",
]

ScopeMode = Literal["full_model", "view_subset"]
BoundaryPolicy = Literal["include_external_dependencies", "closed_boundary_with_warning"]

_VISUAL_NODE_KEYS = {"custom_ports"}
_VISUAL_EDGE_KEYS = {"source_handle", "target_handle"}


def compute_model_domain_signature(model: Model) -> str:
    """Canonical domain-only JSON signature matching frontend computeDomainSignature()."""
    comps = []
    for c in sorted(model.components, key=lambda item: item.id):
        raw_props = c.properties or {}
        clean_props = {k: raw_props[k] for k in sorted(raw_props) if k not in _VISUAL_NODE_KEYS}
        comps.append(
            {
                "id": c.id,
                "uid": c.component_uid if c.component_uid is not None else None,
                "name": c.name,
                "type_key": c.type_key,
                "type_version": c.type_version,
                "parent_id": c.parent_id if c.parent_id is not None else None,
                "properties": clean_props,
            }
        )
    rels = []
    for r in sorted(model.relationships, key=lambda item: item.id):
        raw_props = r.properties or {}
        clean_props = {k: raw_props[k] for k in sorted(raw_props) if k not in _VISUAL_EDGE_KEYS}
        rels.append(
            {
                "id": r.id,
                "uid": r.relationship_uid if r.relationship_uid is not None else None,
                "source": r.source,
                "target": r.target,
                "type_key": r.type_key,
                "properties": clean_props,
            }
        )
    return json.dumps({"comps": comps, "rels": rels}, separators=(",", ":"), ensure_ascii=False)


class SimulationDimensions(StrictModel):
    availability: Literal["operational", "degraded", "failed", "unknown"] = "operational"
    confidentiality: Literal["intact", "at_risk", "breached", "unknown"] = "intact"
    integrity: Literal["intact", "at_risk", "compromised", "unknown"] = "intact"
    performance: Literal["normal", "degraded", "saturated", "unknown"] = "normal"
    reachability: Literal["reachable", "isolated", "exposed", "unknown"] = "reachable"
    security: Literal["secure", "exposed", "compromised", "blocked", "unknown"] = "secure"
    recoverability: Literal["recoverable", "degraded_rto", "unrecoverable", "unknown"] = "unknown"


class SimulationComponentState(StrictModel):
    component_id: str
    component_uid: str | None = None
    name: str
    effect_kind: Literal["root_cause", "direct", "secondary", "mitigated", "unaffected"] = "unaffected"
    dimensions: SimulationDimensions = Field(default_factory=SimulationDimensions)
    blocking_conditions: list[str] = Field(default_factory=list)
    controls_applied: list[str] = Field(default_factory=list)
    recovery_actions: list[str] = Field(default_factory=list)
    unknown_data: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


class SimulationRelationshipTrace(StrictModel):
    relationship_id: str
    relationship_uid: str | None = None
    source_id: str
    target_id: str
    type_key: str
    role: Literal["attack_step", "failure_propagation", "blocked_path", "recovery_link", "blast_radius"]
    step_index: int | None = None
    rule_label: str = ""


class SimulationTraceStep(StrictModel):
    step_index: int
    source_id: str | None = None
    target_id: str
    relationship_id: str | None = None
    relationship_uid: str | None = None
    transition_rule: str
    outcome: str
    effect_kind: Literal["root_cause", "direct", "secondary", "mitigated"]
    dimension_changes: dict[str, str] = Field(default_factory=dict)


class SimulationVisualizationOutput(StrictModel):
    schema_version: str = "1.0"
    simulation_kind: Literal["attack", "failure", "impact", "custom"]
    twin_id: str
    model_revision: int
    snapshot_id: str | None = None
    domain_signature: str | None = None
    scope_mode: ScopeMode = "full_model"
    boundary_policy: BoundaryPolicy = "include_external_dependencies"
    scope_warnings: list[str] = Field(default_factory=list)
    root_cause_ids: list[str] = Field(default_factory=list)
    affected_ids: list[str] = Field(default_factory=list)
    components: dict[str, SimulationComponentState] = Field(default_factory=dict)
    relationships: list[SimulationRelationshipTrace] = Field(default_factory=list)
    trace: list[SimulationTraceStep] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    raw_summary: dict[str, Any] = Field(default_factory=dict)


def evaluate_simulation_freshness(
    *,
    sim_revision: int,
    current_revision: int,
    sim_snapshot_id: str | None = None,
    current_snapshot_id: str | None = None,
    sim_domain_signature: str | None = None,
    current_domain_signature: str | None = None,
) -> dict[str, Any]:
    """Validate snapshot/revision/signature parity between simulation result and active view."""
    reasons: list[str] = []
    if sim_revision != current_revision:
        reasons.append(
            f"Wynik symulacji pochodzi z rewizji {sim_revision}, a aktywny model ma rewizje {current_revision}."
        )
    if (sim_snapshot_id or current_snapshot_id) and sim_snapshot_id != current_snapshot_id:
        if sim_snapshot_id is None and current_snapshot_id is not None:
            reasons.append(
                f"Wynik pochodzi z modelu biezacego (live), a aktywny widok oczekuje snapshotu '{current_snapshot_id}'."
            )
        elif sim_snapshot_id is not None and current_snapshot_id is None:
            reasons.append(
                f"Wynik pochodzi ze snapshotu '{sim_snapshot_id}', a aktywny widok prezentuje model biezacy (live)."
            )
        else:
            reasons.append(
                f"Niezgodnosc snapshot_id ('{sim_snapshot_id}' != '{current_snapshot_id}')."
            )
    if sim_domain_signature and current_domain_signature and sim_domain_signature != current_domain_signature:
        reasons.append("Wykryto niezapisane zmiany w modelu domeny od czasu uruchomienia symulacji.")
    is_stale = len(reasons) > 0
    return {
        "is_stale": is_stale,
        "stale_result": is_stale,
        "reason": " ".join(reasons) if reasons else None,
        "sim_revision": sim_revision,
        "current_revision": current_revision,
        "sim_snapshot_id": sim_snapshot_id,
        "current_snapshot_id": current_snapshot_id,
    }


def resolve_simulation_scope(
    *,
    model: Model,
    scope_mode: ScopeMode = "full_model",
    visible_component_ids: list[str] | None = None,
    confirmed_view_scope: bool = False,
    boundary_policy: BoundaryPolicy = "include_external_dependencies",
) -> tuple[Model, list[str]]:
    """Enforce VIEW-SIM-20: default simulation ALWAYS evaluates full_model.

    Scoping to a visible subset requires explicit confirmed_view_scope=True and a clear boundary_policy.
    """
    if scope_mode == "full_model":
        return model, []

    if not confirmed_view_scope:
        raise InvalidModel(
            "Uruchomienie symulacji dla zakresu biezacego widoku wymaga jawnego potwierdzenia (confirmed_view_scope=true)."
        )

    all_by_id = {c.id: c for c in model.components}
    requested_ids = {cid for cid in (visible_component_ids or []) if cid in all_by_id}
    if not requested_ids:
        raise InvalidModel("Wybrany zakres widoku nie zawiera zadnych istniejacych komponentow modelu.")

    warnings: list[str] = []
    effective_ids = set(requested_ids)

    if boundary_policy == "include_external_dependencies":
        causal_types = {
            "HOSTED_ON",
            "DEPENDS_ON",
            "READS_WRITES",
            "ROUTES_TO",
            "BACKED_UP_BY",
            "FAILOVER_TO",
            "REPLICATES_TO",
            "PROTECTED_BY",
            "AUTHENTICATES_WITH",
        }
        adj: dict[str, set[str]] = {}
        for rel in model.relationships:
            if rel.type_key in causal_types:
                adj.setdefault(rel.source, set()).add(rel.target)
                if rel.type_key == "HOSTED_ON":
                    adj.setdefault(rel.target, set()).add(rel.source)
        queue: deque[str] = deque(sorted(requested_ids))
        while queue:
            cur = queue.popleft()
            for nxt in sorted(adj.get(cur, set())):
                if nxt not in effective_ids and nxt in all_by_id:
                    effective_ids.add(nxt)
                    queue.append(nxt)
        added_ext = len(effective_ids - requested_ids)
        if added_ext > 0:
            warnings.append(
                f"Polityka 'include_external_dependencies': dolaczono {added_ext} zewnetrznych zaleznosci poza widokiem dla ciaglosci przyczynowej."
            )
    else:
        severed = [
            rel
            for rel in model.relationships
            if (rel.source in effective_ids) ^ (rel.target in effective_ids)
        ]
        if severed:
            warnings.append(
                f"Polityka 'closed_boundary_with_warning': zamknieto granice widoku i odcieto {len(severed)} zaleznosci wychodzacych poza widok."
            )

    scoped_components = [c for c in model.components if c.id in effective_ids]
    scoped_relationships = [
        rel
        for rel in model.relationships
        if rel.source in effective_ids and rel.target in effective_ids
    ]
    scoped_model = Model(
        schema_version=model.schema_version,
        components=scoped_components,
        relationships=scoped_relationships,
    )
    return scoped_model, warnings


def _recoverability_for_component(comp_props: dict[str, Any], has_backup_rel: bool, permanent_loss: bool = False) -> str:
    if permanent_loss:
        return "unrecoverable"
    rto = comp_props.get("rto_target_minutes")
    backup = comp_props.get("backup_enabled")
    if backup is True or has_backup_rel:
        if isinstance(rto, (int, float)) and not isinstance(rto, bool) and rto > 240:
            return "degraded_rto"
        return "recoverable"
    if backup is False:
        return "degraded_rto"
    return "unknown"


def _dimension_changes_for_component(state: SimulationComponentState) -> dict[str, str]:
    """Return every dimension that differs from healthy operational baseline for exact timeline replay."""
    baseline = {
        "availability": "operational",
        "confidentiality": "intact",
        "integrity": "intact",
        "performance": "normal",
        "reachability": "reachable",
        "security": "secure",
    }
    dims = state.dimensions.model_dump()
    changes: dict[str, str] = {}
    for key, base_val in baseline.items():
        val = dims.get(key)
        if val is not None and val != base_val:
            changes[key] = str(val)
    return changes


def _compute_propagation_depths(root_ids: set[str], edges: list[Any]) -> dict[str, int]:
    """Single multi-source BFS over active propagation edges to establish chronological causal depth."""
    adj: dict[str, list[str]] = {}
    for rel in edges:
        adj.setdefault(rel.source, []).append(rel.target)
        adj.setdefault(rel.target, []).append(rel.source)
    for k in adj:
        adj[k].sort()

    dist: dict[str, int] = {}
    queue: deque[str] = deque()
    for rid in sorted(root_ids):
        dist[rid] = 0
        queue.append(rid)

    while queue:
        cur = queue.popleft()
        d = dist[cur]
        for nxt in adj.get(cur, ()):
            if nxt not in dist:
                dist[nxt] = d + 1
                queue.append(nxt)
    return dist


def build_simulation_visualization_from_attack(
    *,
    model: Model,
    twin_id: str,
    model_revision: int,
    attack_result: dict[str, Any],
    snapshot_id: str | None = None,
    domain_signature: str | None = None,
    scope_mode: ScopeMode = "full_model",
    boundary_policy: BoundaryPolicy = "include_external_dependencies",
    scope_warnings: list[str] | None = None,
) -> SimulationVisualizationOutput:
    """Adapt legacy attack_sim.py output into typed multidimensional SimulationVisualizationOutput."""
    overlay = attack_result.get("graph_overlay") or {}
    breached_entries = set(overlay.get("breached_entry_ids") or [])
    blocked_entries = set(overlay.get("blocked_entry_ids") or [])
    compromised = set(overlay.get("compromised_ids") or [])
    defended = set(overlay.get("defended_ids") or [])
    breached_data = set(overlay.get("data_breach_ids") or [])
    disrupted = set(overlay.get("disrupted_ids") or [])
    attack_edge_ids = set(overlay.get("attack_edge_ids") or [])
    blocked_edge_ids = set(overlay.get("blocked_edge_ids") or [])
    backup_sources = {r.source for r in model.relationships if r.type_key == "BACKED_UP_BY"}

    profile = str(attack_result.get("attack_profile") or "")
    is_destructive = profile in ("ransomware", "wiper", "ddos")

    components_map: dict[str, SimulationComponentState] = {}
    affected_ids: list[str] = []
    for comp in model.components:
        cid = comp.id
        is_entry = cid in breached_entries
        is_comp = cid in compromised
        is_data = cid in breached_data
        is_disrupted = cid in disrupted
        is_mit = cid in defended or cid in blocked_entries

        unknown_data: list[str] = []
        if comp.properties.get("rto_target_minutes") is None and comp.properties.get("backup_enabled") is None:
            unknown_data.append("recoverability_metadata")

        recov = _recoverability_for_component(comp.properties, cid in backup_sources)
        if is_entry or is_comp:
            avail: Literal["operational", "degraded", "failed", "unknown"] = (
                "failed" if (is_destructive and is_disrupted) else "degraded" if is_disrupted else "operational"
            )
            dims = SimulationDimensions(
                availability=avail,
                confidentiality="breached" if is_data else "at_risk",
                integrity="compromised",
                performance="degraded" if is_disrupted else "normal",
                reachability="exposed" if is_entry else "reachable",
                security="compromised",
                recoverability=recov,  # type: ignore[arg-type]
            )
            eff: Literal["root_cause", "direct", "secondary", "mitigated", "unaffected"] = (
                "root_cause" if is_entry else "secondary"
            )
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind=eff,
                dimensions=dims,
                unknown_data=unknown_data,
            )
        elif is_data:
            # Data breach without direct host compromise must never be dropped as unaffected
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="secondary",
                dimensions=SimulationDimensions(
                    availability="degraded" if is_disrupted else "operational",
                    confidentiality="breached",
                    integrity="at_risk",
                    performance="degraded" if is_disrupted else "normal",
                    reachability="reachable",
                    security="exposed",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                unknown_data=unknown_data,
            )
        elif is_disrupted:
            dims = SimulationDimensions(
                availability="degraded",
                confidentiality="intact",
                integrity="intact",
                performance="degraded",
                reachability="reachable",
                security="secure",
                recoverability=recov,  # type: ignore[arg-type]
            )
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="secondary",
                dimensions=dims,
                unknown_data=unknown_data,
            )
        elif is_mit:
            dims = SimulationDimensions(
                availability="operational",
                confidentiality="intact",
                integrity="intact",
                performance="normal",
                reachability="exposed" if cid in blocked_entries else "reachable",
                security="blocked",
                recoverability=recov,  # type: ignore[arg-type]
            )
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="mitigated",
                dimensions=dims,
                blocking_conditions=["security_controls_blocked_progression"],
                controls_applied=["perimeter_or_lateral_defense"],
                unknown_data=unknown_data,
            )
        else:
            dims = SimulationDimensions(
                availability="operational",
                confidentiality="intact",
                integrity="intact",
                performance="normal",
                reachability="exposed" if comp.properties.get("exposed_public") is True else "reachable",
                security="exposed" if comp.properties.get("exposed_public") is True else "secure",
                recoverability=recov,  # type: ignore[arg-type]
            )
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="unaffected",
                dimensions=dims,
                unknown_data=unknown_data,
            )

    rel_traces: list[SimulationRelationshipTrace] = []
    trace_steps: list[SimulationTraceStep] = []
    step_idx = 0

    covered_targets: set[str] = set()
    for entry_id in sorted(breached_entries):
        if entry_id in components_map:
            step_idx += 1
            covered_targets.add(entry_id)
            trace_steps.append(
                SimulationTraceStep(
                    step_index=step_idx,
                    source_id=None,
                    target_id=entry_id,
                    transition_rule=f"initial_access:{profile or 'attack'}",
                    outcome="breached_entry",
                    effect_kind="root_cause",
                    dimension_changes=_dimension_changes_for_component(components_map[entry_id])
                    or {"security": "compromised", "integrity": "compromised"},
                )
            )

    active_rels = [r for r in model.relationships if r.id in attack_edge_ids or r.id in blocked_edge_ids]
    hop_depths = _compute_propagation_depths(breached_entries, active_rels)

    ordered_edges: list[tuple[int, int, str, str, str, Any, str, str, bool]] = []
    for rel in active_rels:
        is_blocked = rel.id in blocked_edge_ids and rel.id not in attack_edge_ids
        d_src = hop_depths.get(rel.source, 9999)
        d_dst = hop_depths.get(rel.target, 9999)
        if d_dst < d_src:
            cause_id, victim_id, edge_depth = rel.target, rel.source, d_dst
        else:
            cause_id, victim_id, edge_depth = rel.source, rel.target, d_src
        ordered_edges.append(
            (edge_depth, 1 if is_blocked else 0, cause_id, victim_id, rel.id, rel, cause_id, victim_id, is_blocked)
        )
    ordered_edges.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))

    for _, _, _, _, _, rel, cause_id, victim_id, is_blocked in ordered_edges:
        step_idx += 1
        covered_targets.add(victim_id)
        victim_changes = (
            _dimension_changes_for_component(components_map[victim_id])
            if victim_id in components_map
            else {}
        )
        if not is_blocked:
            rel_traces.append(
                SimulationRelationshipTrace(
                    relationship_id=rel.id,
                    relationship_uid=rel.relationship_uid,
                    source_id=rel.source,
                    target_id=rel.target,
                    type_key=rel.type_key,
                    role="attack_step",
                    step_index=step_idx,
                    rule_label=f"lateral_movement:{rel.type_key}",
                )
            )
            trace_steps.append(
                SimulationTraceStep(
                    step_index=step_idx,
                    source_id=cause_id,
                    target_id=victim_id,
                    relationship_id=rel.id,
                    relationship_uid=rel.relationship_uid,
                    transition_rule=f"lateral_movement:{rel.type_key}",
                    outcome="compromised",
                    effect_kind="secondary",
                    dimension_changes=victim_changes or {"security": "compromised", "integrity": "compromised"},
                )
            )
        else:
            rel_traces.append(
                SimulationRelationshipTrace(
                    relationship_id=rel.id,
                    relationship_uid=rel.relationship_uid,
                    source_id=rel.source,
                    target_id=rel.target,
                    type_key=rel.type_key,
                    role="blocked_path",
                    step_index=step_idx,
                    rule_label=f"blocked:{rel.type_key}",
                )
            )
            trace_steps.append(
                SimulationTraceStep(
                    step_index=step_idx,
                    source_id=cause_id,
                    target_id=victim_id,
                    relationship_id=rel.id,
                    relationship_uid=rel.relationship_uid,
                    transition_rule=f"blocked:{rel.type_key}",
                    outcome="blocked",
                    effect_kind="mitigated",
                    dimension_changes=victim_changes or {"security": "blocked"},
                )
            )

    # Ensure every affected or mitigated component without an explicit propagation edge has a trace step
    for cid in sorted(components_map.keys()):
        st = components_map[cid]
        if st.effect_kind == "unaffected" or cid in covered_targets:
            continue
        step_idx += 1
        eff_step: Literal["root_cause", "direct", "secondary", "mitigated"] = (
            st.effect_kind if st.effect_kind != "unaffected" else "secondary"
        )
        trace_steps.append(
            SimulationTraceStep(
                step_index=step_idx,
                source_id=None,
                target_id=cid,
                transition_rule="perimeter_defense" if st.effect_kind == "mitigated" else "secondary_impact",
                outcome="blocked" if st.effect_kind == "mitigated" else "impacted",
                effect_kind=eff_step,
                dimension_changes=_dimension_changes_for_component(st),
            )
        )

    return SimulationVisualizationOutput(
        simulation_kind="attack",
        twin_id=twin_id,
        model_revision=model_revision,
        snapshot_id=snapshot_id,
        domain_signature=domain_signature,
        scope_mode=scope_mode,
        boundary_policy=boundary_policy,
        scope_warnings=list(scope_warnings or []),
        root_cause_ids=sorted(breached_entries),
        affected_ids=sorted(set(affected_ids)),
        components=components_map,
        relationships=rel_traces,
        trace=trace_steps,
        assumptions=[
            f"attack_profile={profile or 'default'}",
            f"attacker_skill={attack_result.get('attacker_skill', 'unknown')}",
        ],
        raw_summary=dict(attack_result.get("summary") or {}),
    )


def build_simulation_visualization_from_failure(
    *,
    model: Model,
    twin_id: str,
    model_revision: int,
    failure_result: dict[str, Any],
    snapshot_id: str | None = None,
    domain_signature: str | None = None,
    scope_mode: ScopeMode = "full_model",
    boundary_policy: BoundaryPolicy = "include_external_dependencies",
    scope_warnings: list[str] | None = None,
) -> SimulationVisualizationOutput:
    """Adapt legacy failure_sim.py output into typed multidimensional SimulationVisualizationOutput."""
    overlay = failure_result.get("graph_overlay") or {}
    direct_ids = set(overlay.get("failed_direct_ids") or [])
    cascade_ids = set(overlay.get("failed_cascade_ids") or [])
    degraded_ids = set(overlay.get("degraded_ids") or [])
    protected_ids = set(overlay.get("protected_ids") or [])
    indeterminate_ids = set(overlay.get("indeterminate_ids") or [])
    protection_kind_by_id = dict(overlay.get("protection_kind_by_id") or {})
    cascade_edge_ids = set(overlay.get("cascade_edge_ids") or [])
    prop_meta = failure_result.get("propagation_model") if isinstance(failure_result.get("propagation_model"), dict) else {}
    prop_model_id = str(prop_meta.get("id") or "deterministic_bfs")
    backup_sources = {r.source for r in model.relationships if r.type_key == "BACKED_UP_BY"}
    perm_loss_cids = {
        str(ev.get("component_id"))
        for ev in (failure_result.get("data_loss_events") or [])
        if ev.get("permanent_loss") and ev.get("component_id")
    }
    failure_mode = str(failure_result.get("failure_mode") or "crash")
    is_corruption = failure_mode == "data_corruption"

    components_map: dict[str, SimulationComponentState] = {}
    affected_ids: list[str] = []
    for comp in model.components:
        cid = comp.id
        recov = _recoverability_for_component(
            comp.properties, cid in backup_sources, permanent_loss=cid in perm_loss_cids
        )
        unknown_data: list[str] = []
        if comp.properties.get("rto_target_minutes") is None and comp.properties.get("backup_enabled") is None:
            unknown_data.append("recoverability_metadata")

        if cid in direct_ids:
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="root_cause",
                dimensions=SimulationDimensions(
                    availability="failed",
                    confidentiality="intact",
                    integrity="compromised" if is_corruption else "intact",
                    performance="saturated",
                    reachability="isolated",
                    security="secure",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                unknown_data=unknown_data,
            )
        elif cid in cascade_ids:
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="secondary",
                dimensions=SimulationDimensions(
                    availability="failed",
                    confidentiality="intact",
                    integrity="at_risk" if is_corruption else "intact",
                    performance="saturated",
                    reachability="isolated",
                    security="secure",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                unknown_data=unknown_data,
            )
        elif cid in degraded_ids:
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="secondary",
                dimensions=SimulationDimensions(
                    availability="degraded",
                    confidentiality="intact",
                    integrity="intact",
                    performance="degraded",
                    reachability="reachable",
                    security="secure",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                unknown_data=unknown_data,
            )
        elif cid in indeterminate_ids:
            affected_ids.append(cid)
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="secondary",
                dimensions=SimulationDimensions(
                    availability="unknown",
                    confidentiality="intact",
                    integrity="at_risk" if is_corruption else "unknown",
                    performance="unknown",
                    reachability="unknown",
                    security="secure",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                unknown_data=[*unknown_data, "propagation_non_convergent"],
            )
        elif cid in protected_ids:
            prot_kind = str(protection_kind_by_id.get(cid) or "ha")
            action_label = (
                "active_standby_failover"
                if prot_kind == "failover"
                else ("replication_promotion" if prot_kind == "replication" else "ha_or_failover_mitigation")
            )
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="mitigated",
                dimensions=SimulationDimensions(
                    availability="operational",
                    confidentiality="intact",
                    integrity="intact",
                    performance="normal",
                    reachability="reachable",
                    security="secure",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                recovery_actions=[action_label],
                unknown_data=unknown_data,
            )
        else:
            components_map[cid] = SimulationComponentState(
                component_id=cid,
                component_uid=comp.component_uid,
                name=comp.name,
                effect_kind="unaffected",
                dimensions=SimulationDimensions(
                    availability="operational",
                    confidentiality="intact",
                    integrity="intact",
                    performance="normal",
                    reachability="reachable",
                    security="secure",
                    recoverability=recov,  # type: ignore[arg-type]
                ),
                unknown_data=unknown_data,
            )

    rel_traces: list[SimulationRelationshipTrace] = []
    trace_steps: list[SimulationTraceStep] = []
    step_idx = 0
    covered_failure_targets: set[str] = set()
    for root_id in sorted(direct_ids):
        if root_id in components_map:
            step_idx += 1
            covered_failure_targets.add(root_id)
            trace_steps.append(
                SimulationTraceStep(
                    step_index=step_idx,
                    source_id=None,
                    target_id=root_id,
                    transition_rule=f"direct_failure:{failure_mode}",
                    outcome="failed_direct",
                    effect_kind="root_cause",
                    dimension_changes=_dimension_changes_for_component(components_map[root_id])
                    or {"availability": "failed", "reachability": "isolated"},
                )
            )

    cascade_rels = [r for r in model.relationships if r.id in cascade_edge_ids]
    hop_depths = _compute_propagation_depths(direct_ids, cascade_rels)

    ordered_cascade: list[tuple[int, str, str, str, Any, str, str]] = []
    for rel in cascade_rels:
        d_src = hop_depths.get(rel.source, 9999)
        d_dst = hop_depths.get(rel.target, 9999)
        if d_dst < d_src:
            cause_id, victim_id, edge_depth = rel.target, rel.source, d_dst
        elif d_src < d_dst:
            cause_id, victim_id, edge_depth = rel.source, rel.target, d_src
        else:
            # Equal depth tie-break: dependency target (provider) drives failure of dependent source
            cause_id, victim_id, edge_depth = rel.target, rel.source, d_dst
        ordered_cascade.append((edge_depth, cause_id, victim_id, rel.id, rel, cause_id, victim_id))
    ordered_cascade.sort(key=lambda item: (item[0], item[1], item[2], item[3]))

    for _, _, _, _, rel, cause_id, victim_id in ordered_cascade:
        step_idx += 1
        covered_failure_targets.add(victim_id)
        victim_changes = (
            _dimension_changes_for_component(components_map[victim_id])
            if victim_id in components_map
            else {}
        )
        rel_traces.append(
            SimulationRelationshipTrace(
                relationship_id=rel.id,
                relationship_uid=rel.relationship_uid,
                source_id=rel.source,
                target_id=rel.target,
                type_key=rel.type_key,
                role="failure_propagation",
                step_index=step_idx,
                rule_label=f"cascade:{rel.type_key}",
            )
        )
        trace_steps.append(
            SimulationTraceStep(
                step_index=step_idx,
                source_id=cause_id,
                target_id=victim_id,
                relationship_id=rel.id,
                relationship_uid=rel.relationship_uid,
                transition_rule=f"cascade:{rel.type_key}",
                outcome="degraded" if victim_id in degraded_ids else "failed_cascade",
                effect_kind="secondary",
                dimension_changes=victim_changes
                or {"availability": "degraded" if victim_id in degraded_ids else "failed"},
            )
        )

    for cid in sorted(components_map.keys()):
        st = components_map[cid]
        if st.effect_kind == "unaffected" or cid in covered_failure_targets:
            continue
        step_idx += 1
        eff_step: Literal["root_cause", "direct", "secondary", "mitigated"] = (
            st.effect_kind if st.effect_kind != "unaffected" else "secondary"
        )
        trace_steps.append(
            SimulationTraceStep(
                step_index=step_idx,
                source_id=None,
                target_id=cid,
                transition_rule="ha_mitigation" if st.effect_kind == "mitigated" else "cascade_impact",
                outcome="mitigated" if st.effect_kind == "mitigated" else ("degraded" if cid in degraded_ids else "failed_cascade"),
                effect_kind=eff_step,
                dimension_changes=_dimension_changes_for_component(st),
            )
        )

    return SimulationVisualizationOutput(
        simulation_kind="failure",
        twin_id=twin_id,
        model_revision=model_revision,
        snapshot_id=snapshot_id,
        domain_signature=domain_signature,
        scope_mode=scope_mode,
        boundary_policy=boundary_policy,
        scope_warnings=list(scope_warnings or []),
        root_cause_ids=sorted(direct_ids),
        affected_ids=sorted(set(affected_ids)),
        components=components_map,
        relationships=rel_traces,
        trace=trace_steps,
        assumptions=[
            f"propagation_model={prop_model_id}",
            f"failure_mode={failure_mode}",
            f"ha_works={failure_result.get('ha_works')}",
            f"failover_works={failure_result.get('failover_works')}",
            f"replication_works={failure_result.get('replication_works')}",
        ],
        raw_summary=dict(failure_result.get("summary") or {}),
    )


def compute_off_view_impact(
    *,
    sim_output: SimulationVisualizationOutput,
    visibility_by_component_id: dict[str, Literal["visible", "ghost", "hidden"]],
    allowed_component_ids: set[str] | None = None,
    max_path_hops: int = 12,
) -> dict[str, Any]:
    """VIEW-SIM-09, VIEW-SIM-10: O(V+E) multi-source BFS RBAC-safe off-view impact & causal paths."""
    allowed = (
        set(allowed_component_ids)
        if allowed_component_ids is not None
        else set(sim_output.components.keys())
    )
    affected = [cid for cid in sim_output.affected_ids if cid in allowed]
    root_causes = [cid for cid in sim_output.root_cause_ids if cid in allowed]

    visible_affected: list[str] = []
    ghost_affected: list[str] = []
    hidden_affected: list[str] = []
    for cid in affected:
        vis = visibility_by_component_id.get(cid, "visible")
        if vis == "hidden":
            hidden_affected.append(cid)
        elif vis == "ghost":
            ghost_affected.append(cid)
        else:
            visible_affected.append(cid)

    hidden_roots = [cid for cid in root_causes if visibility_by_component_id.get(cid, "visible") == "hidden"]
    ghost_roots = [cid for cid in root_causes if visibility_by_component_id.get(cid, "visible") == "ghost"]

    # Build authorized adjacency once (O(E))
    adj: dict[str, list[tuple[str, str | None]]] = {}
    seen_pairs: set[tuple[str, str, str | None]] = set()

    def _add_edge(a: str, b: str, rel_id: str | None) -> None:
        key = (a, b, rel_id)
        if key in seen_pairs:
            return
        seen_pairs.add(key)
        adj.setdefault(a, []).append((b, rel_id))

    for step in sim_output.trace:
        if step.source_id and step.source_id in allowed and step.target_id in allowed:
            _add_edge(step.source_id, step.target_id, step.relationship_id)
            _add_edge(step.target_id, step.source_id, step.relationship_id)
    for rel in sim_output.relationships:
        if rel.source_id in allowed and rel.target_id in allowed:
            _add_edge(rel.source_id, rel.target_id, rel.relationship_id)
            _add_edge(rel.target_id, rel.source_id, rel.relationship_id)

    # Single multi-source BFS from root_causes (O(V+E) total regardless of affected count!)
    root_set = set(root_causes)
    parent: dict[str, tuple[str | None, str | None]] = {}
    dist: dict[str, int] = {}
    queue: deque[str] = deque()
    for rid in sorted(root_set):
        parent[rid] = (None, None)
        dist[rid] = 0
        queue.append(rid)

    while queue:
        cur = queue.popleft()
        d = dist[cur]
        if d >= max_path_hops:
            continue
        for nxt, rel_id in adj.get(cur, ()):
            if nxt not in dist:
                dist[nxt] = d + 1
                parent[nxt] = (cur, rel_id)
                queue.append(nxt)

    causal_paths: dict[str, dict[str, Any]] = {}
    for vis_cid in visible_affected:
        if vis_cid in root_set or vis_cid not in parent:
            continue
        rev_nodes: list[str] = []
        rev_edges: list[str] = []
        cur_node: str | None = vis_cid
        while cur_node is not None:
            rev_nodes.append(cur_node)
            prev_node, rel_id = parent[cur_node]
            if rel_id is not None:
                rev_edges.append(rel_id)
            cur_node = prev_node
        p_nodes = list(reversed(rev_nodes))
        p_edges = list(reversed(rev_edges))
        hidden_on_path = [
            nid for nid in p_nodes if visibility_by_component_id.get(nid, "visible") != "visible"
        ]
        if hidden_on_path:
            causal_paths[vis_cid] = {
                "target_id": vis_cid,
                "root_cause_id": p_nodes[0],
                "component_ids": p_nodes,
                "edge_ids": p_edges,
                "hidden_component_ids": hidden_on_path,
            }

    off_view_cnt = len(hidden_affected)
    off_view_roots_cnt = len(hidden_roots)
    banner_message: str | None = None
    if off_view_cnt > 0:
        noun = (
            "dotkniety komponent"
            if off_view_cnt == 1
            else "dotkniete komponenty"
            if 2 <= off_view_cnt <= 4
            else "dotknietych komponentow"
        )
        root_note = (
            f" (w tym {off_view_roots_cnt} przyczyn zrodlowych w ukrytych warstwach)"
            if off_view_roots_cnt > 0
            else ""
        )
        banner_message = f"+{off_view_cnt} {noun} poza aktualnym widokiem{root_note}"

    return {
        "total_affected_count": len(affected),
        "visible_affected_count": len(visible_affected),
        "ghost_affected_count": len(ghost_affected),
        "off_view_affected_count": off_view_cnt,
        "off_view_root_cause_count": off_view_roots_cnt,
        "hidden_affected_ids": hidden_affected,
        "ghost_affected_ids": ghost_affected,
        "hidden_root_cause_ids": hidden_roots,
        "ghost_root_cause_ids": ghost_roots,
        "banner_message": banner_message,
        "causal_paths_by_component_id": causal_paths,
    }
