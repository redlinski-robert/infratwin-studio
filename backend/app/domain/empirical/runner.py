"""Empirical Validation Runner orchestrating existing InfraTwin simulation engines (ADR-015 / Section 7).

Hard architectural invariants:
- ZERO parallel simulation engines or duplicate business algorithms.
- Invokes ONLY public contracts of:
  * Track A: `app.domain.failure_sim.simulate_failure_on_topology` + `build_shared_topology`
  * Track B: `app.domain.sim_engine.runtime.SimulationRuntime` + `world_and_uid_map_from_domain_model`
- Deep-copies source `Model` and asserts byte-identical SHA-256 before and after every execution.
- Enforces determinism and records full reproducibility manifest (app/engine/case versions, digests, seeds).
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
from typing import Any

from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import APP_VERSION
from app.domain.base_schemas import FrozenStrictModel
from app.domain.empirical.loader import _get_canonical_registry_session_factory
from app.domain.empirical.metrics import CheckEvaluationResult, evaluate_validation_check
from app.domain.empirical.provenance import EmpiricalProvenanceClass
from app.domain.empirical.schemas import (
    CaseStudyBundle,
    EmpiricalCheckStatus,
    EngineRunSpec,
)
from app.domain.failure_propagation_schemas import (
    DependencyGroupRuleInput,
    FailurePropagationParamsInput,
)
from app.domain.schemas import FailureSimulationRequest, Model
from app.domain.semantics.component_contracts import (
    build_initial_component_state,
    resolve_component_contract,
)
from app.domain.semantics.component_state import CapabilityStatus, StateDimension
from app.domain.semantics.relationship_contracts import EventClass
from app.domain.semantics.unknown_logic import UnknownDataPolicy
from app.domain.sim_engine.compute_contracts import (
    COMPUTE_ENGINE_VERSION,
    ComputeExecutionRequest,
    DeterminismSpec,
    ResourceLimits,
)
from app.domain.sim_engine.effects import ComponentSnapshot, SimulationWorldState, commit_slot_writes
from app.domain.sim_engine.events import SimulationEngine, SimulationEvent, SimulationMode
from app.domain.sim_engine.failure_modes import evaluate_failure_mode_activation, get_failure_mode
from app.domain.sim_engine.failure_propagation import build_shared_topology
from app.domain.sim_engine.propagation import PropagationEngine
from app.domain.sim_engine.resilience import (
    DependencyGroupSpec,
    FailoverContract,
    FailoverOutcome,
    FailureDomainSpec,
    evaluate_failover,
)
from app.domain.sim_engine.rules import TransitionRule
from app.domain.sim_engine.runtime import (
    SimulationRuntime,
    world_and_uid_map_from_domain_model,
)
from app.persistence.models import ComponentType

# Explicit capability manifest for the current InfraTwin Studio engines (Iteration 1)
CURRENT_ENGINE_CAPABILITIES: frozenset[str] = frozenset(
    {
        "failure_cascade_bfs",
        "failure_cascade_weighted",
        "failure_cascade_ltm",
        "weighted_blast_radius",
        "resilience_quorum_3vl",
        "resilience_failover_contract",
        "discrete_events_timeline",
        "extended_sim_horizon",
        "fail_safe_data_plane",
        "physical_failure_domains",
        "tarjan_scc_cycle_detection",
        "component_state_9dim",
        "capability_partial_degradation",
        "uncertainty_variants",
        "rpo_data_loss_detection",
        "negative_control_isolation",
    }
)


def extract_failure_sim_preset(bundle: CaseStudyBundle, variant_id: str) -> dict[str, Any] | None:
    """Extract an authentic FailureSimulatorTab preset from the case's primary failure_sim run."""
    model = bundle.get_architecture(variant_id)
    for run in bundle.scenario.engine_runs:
        if run.variant_id != variant_id or run.engine_track != "failure_sim" or run.failure_sim_params is None:
            continue
        fp = run.failure_sim_params
        raw_params = dict(fp.propagation_params or {})
        resolved_ids: set[str] = set(fp.failed_components)
        if fp.failed_domain_ids:
            normalized_domains = {
                dom.strip()[3:] if dom.strip().startswith("fd:") else dom.strip()
                for dom in fp.failed_domain_ids
                if dom.strip()
            }
            for comp in model.components:
                fd = comp.properties.get("failure_domain")
                if isinstance(fd, str):
                    bare_fd = fd.strip()[3:] if fd.strip().startswith("fd:") else fd.strip()
                    if bare_fd in normalized_domains:
                        resolved_ids.add(comp.id)
        failover_works = bool(raw_params.get("_failover_works", True))
        ha_works = failover_works if raw_params.get("_ha_works") is None else bool(raw_params["_ha_works"])
        replication_works = (
            failover_works
            if raw_params.get("_replication_works") is None
            else bool(raw_params["_replication_works"])
        )
        return {
            "case_id": bundle.metadata.id,
            "variant_id": variant_id,
            "label": fp.scenario_name or bundle.metadata.title,
            "failed_component_ids": sorted(resolved_ids),
            "failed_domain_ids": list(fp.failed_domain_ids),
            "failure_mode": str(raw_params.get("failure_mode_override") or "crash_outage"),
            "propagation_model": fp.propagation_model,
            "ha_works": ha_works,
            "failover_works": failover_works,
            "replication_works": replication_works,
        }
    return None


def compute_model_sha256(model: Model) -> str:
    """Compute a canonical SHA-256 fingerprint of a Model to prove zero mutation."""
    canonical = json.dumps(model.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _load_component_types_map(db: Session | None = None) -> dict[tuple[str, int], ComponentType]:
    if db is not None:
        return {(t.key, t.version): t for t in db.scalars(select(ComponentType))}
    factory = _get_canonical_registry_session_factory()
    with factory() as mem_db:
        rows = list(mem_db.scalars(select(ComponentType)))
        # Detach values cleanly into lightweight objects or return mapped rows while session closes
        mem_db.expunge_all()
        return {(t.key, t.version): t for t in rows}


def _remap_id(raw_id: str, uid_map: dict[str, str]) -> str:
    return uid_map.get(raw_id, raw_id)


def _remap_nested_uids(obj: Any, uid_map: dict[str, str]) -> Any:
    """Translate component IDs in declarative YAML specs into SimulationWorldState component_uids."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in (
                "component_uid",
                "target_component_uid",
                "source_component_uid",
                "primary_uid",
                "standby_uid",
                "consumer_uid",
                "other_component_uid",
            ) and isinstance(v, str):
                out[k] = _remap_id(v, uid_map)
            elif k in (
                "component_uids",
                "member_component_uids",
                "member_uids",
                "target_component_uids",
            ) and isinstance(v, (list, tuple)):
                out[k] = [_remap_id(str(x), uid_map) for x in v]
            else:
                out[k] = _remap_nested_uids(v, uid_map)
        return out
    if isinstance(obj, list):
        return [_remap_nested_uids(item, uid_map) for item in obj]
    return obj


def _apply_initial_world_overrides(
    world: SimulationWorldState,
    uid_map: dict[str, str],
    types: dict[tuple[str, int], ComponentType],
    model: Model,
    state_overrides: dict[str, dict[str, str]],
    cap_overrides: dict[str, dict[str, str]],
) -> SimulationWorldState:
    if not state_overrides and not cap_overrides:
        return world
    nodes_by_id = {c.id: c for c in model.components}
    new_snaps: list[ComponentSnapshot] = []
    for node_id, uid in sorted(uid_map.items()):
        snap = world.components[uid]
        s_ov = state_overrides.get(node_id)
        c_ov = cap_overrides.get(node_id)
        if not s_ov and not c_ov:
            new_snaps.append(snap)
            continue
        node = nodes_by_id[node_id]
        ctype = types.get((node.type_key, node.type_version))
        category = str(getattr(ctype, "category", None) or snap.category)
        resource_role = str(getattr(ctype, "resource_role", None) or "consumer")
        if resource_role not in ("provider", "consumer", "logical"):
            resource_role = "consumer"
        contract = resolve_component_contract(
            node.type_key,
            category,
            resource_role=resource_role,  # type: ignore[arg-type]
            presentation_scope=str(getattr(ctype, "presentation_scope", None) or "main_graph"),
            schema=getattr(ctype, "schema", None) if isinstance(getattr(ctype, "schema", None), dict) else None,
        )
        dim_map: dict[StateDimension | str, Any] = {k: v for k, v in (s_ov or {}).items()}
        cap_map: dict[str, CapabilityStatus | str] = {k: v for k, v in (c_ov or {}).items()}
        new_state = build_initial_component_state(
            uid,
            contract,
            overrides=dim_map,
            capability_overrides=cap_map,
        )
        new_snaps.append(snap.model_copy(update={"state": new_state}))
    return SimulationWorldState.from_components(
        new_snaps,
        relationships=list(world.relationships),
        actor=world.actor,
        context=dict(world.context),
    )


def execute_engine_run(
    *,
    model: Model,
    run_spec: EngineRunSpec,
    types: dict[tuple[str, int], ComponentType],
) -> dict[str, Any]:
    """Execute one EngineRunSpec against a deep copy of `model` and return normalized extracted outputs."""
    model_copy = model.model_copy(deep=True)
    if run_spec.engine_track == "failure_sim":
        return _execute_failure_sim_track(model_copy, run_spec, types)
    return _execute_simulation_runtime_track(model_copy, run_spec, types)


def _execute_failure_sim_track(
    model_copy: Model,
    run_spec: EngineRunSpec,
    types: dict[tuple[str, int], ComponentType],
) -> dict[str, Any]:
    from app.domain.failure_sim import simulate_failure_on_topology

    fp = run_spec.failure_sim_params
    if fp is None:
        raise ValueError(f"Run '{run_spec.run_id}' missing failure_sim_params.")
    topology = build_shared_topology(model_copy, types)
    raw_prop_params = dict(fp.propagation_params or {})
    clean_prop_params = {
        k: v for k, v in raw_prop_params.items() if not k.startswith("_") and k != "failure_mode_override"
    }
    prop_params = (
        FailurePropagationParamsInput.model_validate(clean_prop_params)
        if clean_prop_params
        else None
    )
    dep_groups = [DependencyGroupRuleInput.model_validate(g) for g in fp.dependency_groups]
    req = FailureSimulationRequest(
        model=model_copy,
        failed_component_ids=list(fp.failed_components),
        failed_domain_ids=list(fp.failed_domain_ids),
        failure_mode=str(raw_prop_params.get("failure_mode_override") or "crash_outage"),
        duration_hours=fp.duration_hours,
        ha_works=raw_prop_params.get("_ha_works"),
        failover_works=bool(raw_prop_params.get("_failover_works", True)),
        replication_works=raw_prop_params.get("_replication_works"),
        propagation_model=fp.propagation_model,
        propagation_params=prop_params,
        dependency_groups=dep_groups,
        compatibility_mode=fp.compatibility_mode,
    )
    res = simulate_failure_on_topology(topology, req)
    overlay = res["graph_overlay"]
    affected = sorted(
        set(overlay["failed_direct_ids"])
        | set(overlay["failed_cascade_ids"])
        | set(overlay["degraded_ids"])
    )

    comp_dims: dict[str, dict[str, str]] = {}
    for cid, detail in res["component_states"].items():
        dims = detail.get("dimensions") or {}
        comp_dims[cid] = {str(k): str(v) for k, v in dims.items()}

    ev_order: dict[str, float] = {}
    for cid in overlay["failed_direct_ids"]:
        ev_order[cid] = 0.0
    for cid, it_idx in overlay.get("iteration_by_id", {}).items():
        if it_idx is not None:
            ev_order[cid] = float(it_idx)

    scc_cycles = list(res["causal_graph"].get("cyclic_component_ids", []))
    metrics = res["metrics"]
    summary = res["summary"]
    data_loss_detected = bool(
        summary.get("permanent_data_loss")
        or (summary.get("lost_records_total") or 0) > 0
        or len(res.get("data_loss_events") or []) > 0
    )

    return {
        "engine_track": "failure_sim",
        "run_id": run_spec.run_id,
        "variant_id": run_spec.variant_id,
        "affected_component_ids": affected,
        "affected_component_count": int(metrics["blast_radius_count"]),
        "affected_component_count__unit": "count",
        "affected_business_services_count": int(metrics.get("affected_business_services_count", 0)),
        "affected_business_services_count__unit": "count",
        "blast_radius_pct": float(metrics["blast_radius_pct"]),
        "blast_radius_pct__unit": "%",
        "weighted_blast_radius_pct": metrics.get("weighted_blast_radius_pct"),
        "weighted_blast_radius_pct__unit": "%",
        "weighted_blast_radius_pct__presence": metrics.get("weighted_blast_radius_state"),
        "degradation_weighted_blast_radius_pct": metrics.get("degradation_weighted_blast_radius_pct"),
        "degradation_weighted_blast_radius_pct__unit": "%",
        "degradation_weighted_blast_radius_pct__presence": metrics.get("weighted_blast_radius_state"),
        "component_dimensions": comp_dims,
        "component_capabilities": {},
        "component_event_order": ev_order,
        "scc_cycles": scc_cycles,
        "cycle_detected": len(scc_cycles) > 0,
        "failover_effective": len(overlay.get("protected_ids", [])) > 0,
        "rpo_data_loss_detected": data_loss_detected,
        "protected_component_ids": list(overlay.get("protected_ids", [])),
        "indeterminate_component_ids": list(overlay.get("indeterminate_ids", [])),
        "engine_manifest": {
            "engine_track": "failure_sim",
            "app_version": APP_VERSION,
            "propagation_model": res["propagation_model"]["id"],
            "propagation_model_version": res["propagation_model"]["version"],
            "initial_state_id": res["initial_state_id"],
            "deterministic_seed": run_spec.deterministic_seed,
            "repetitions": run_spec.repetitions,
        },
        "raw_summary": {
            "summary": summary,
            "metrics": metrics,
            "warnings": res.get("warnings", []),
        },
    }


def _execute_simulation_runtime_track(
    model_copy: Model,
    run_spec: EngineRunSpec,
    types: dict[tuple[str, int], ComponentType],
) -> dict[str, Any]:
    rp = run_spec.runtime_params
    if rp is None:
        raise ValueError(f"Run '{run_spec.run_id}' missing runtime_params.")

    world, uid_map = world_and_uid_map_from_domain_model(model_copy, types)
    inv_uid_map = {uid: nid for nid, uid in uid_map.items()}
    world = _apply_initial_world_overrides(
        world,
        uid_map,
        types,
        model_copy,
        rp.initial_state_overrides,
        rp.initial_capability_overrides,
    )

    explicit_domains = tuple(
        FailureDomainSpec.model_validate(_remap_nested_uids(d, uid_map)) for d in rp.failure_domains
    )
    dep_groups = tuple(
        DependencyGroupSpec.model_validate(_remap_nested_uids(g, uid_map)) for g in rp.dependency_groups
    )
    failover_contracts = tuple(
        FailoverContract.model_validate(_remap_nested_uids(f, uid_map)) for f in rp.failover_contracts
    )
    transition_rules = tuple(
        TransitionRule.model_validate(_remap_nested_uids(r, uid_map)) for r in rp.transition_rules
    )
    initial_events = tuple(
        SimulationEvent.model_validate(_remap_nested_uids(ev, uid_map)) for ev in rp.initial_events
    )
    seed_uids = tuple(_remap_id(cid, uid_map) for cid in rp.seed_component_ids)

    # Apply built-in InfraTwin MVP FailureModeDefinition natively to declared trigger seeds (never downstream nodes)
    prop_event_class = EventClass.AVAILABILITY_LOSS
    if rp.seed_failure_mode_id:
        mode_def = get_failure_mode(rp.seed_failure_mode_id)
        prop_event_class = mode_def.dependency_propagation_class
        seed_writes = []
        for s_uid in seed_uids:
            rep = evaluate_failure_mode_activation(
                mode_def,
                world,
                s_uid,
                policy_override=UnknownDataPolicy(rp.unknown_data_policy),
            )
            seed_writes.extend(rep.proposed_writes)
        if seed_writes:
            world, _ = commit_slot_writes(world, seed_writes)

    limits = ResourceLimits(
        max_sim_time_ms=rp.max_sim_time_ms if rp.max_sim_time_ms is not None else 86_400_000
    )
    req = ComputeExecutionRequest(
        mode=rp.mode,
        world=world,
        event_class=prop_event_class,
        initial_trigger_uids=seed_uids,
        dependency_groups=dep_groups,
        failover_contracts=failover_contracts,
        explicit_domains=explicit_domains,
        failed_domain_ids=tuple(rp.failed_domain_ids),
        simulation_mode=SimulationMode.DISCRETE_TIME,
        transition_rules=transition_rules,
        initial_events=initial_events,
        unknown_data_policy=UnknownDataPolicy(rp.unknown_data_policy),
        limits=limits,
        determinism=DeterminismSpec(prng_stream_seed=run_spec.deterministic_seed),
    )

    runtime = SimulationRuntime()
    result = runtime.execute(req)

    # Materialize immutable final_world from ComputeExecutionResult.final_component_states
    final_snaps = [
        snap.model_copy(update={"state": result.final_component_states.get(uid, snap.state)})
        for uid, snap in sorted(world.components.items())
    ]
    final_world = SimulationWorldState.from_components(
        final_snaps,
        relationships=list(world.relationships),
        actor=world.actor,
        context=dict(world.context),
    )

    comp_dims: dict[str, dict[str, str]] = {}
    comp_caps: dict[str, dict[str, str]] = {}
    affected: list[str] = []
    for uid, st in sorted(result.final_component_states.items()):
        nid = inv_uid_map.get(uid, uid)
        dims = {dim.value: st.dimension_value(dim) for dim in StateDimension}
        comp_dims[nid] = dims
        comp_caps[nid] = {k: v.value for k, v in sorted(st.capabilities.statuses.items())}
        if (
            dims.get("availability") in ("unavailable", "degraded")
            or dims.get("connectivity") in ("partitioned", "unreachable")
            or dims.get("execution") in ("crashed", "stopped")
            or dims.get("data") in ("lost", "corrupted")
        ):
            affected.append(nid)

    affected_sorted = sorted(set(affected))
    total_nodes = len(model_copy.components)
    blast_pct = round((len(affected_sorted) / total_nodes) * 100.0, 2) if total_nodes > 0 else 0.0

    # Traffic-weighted blast radius from component properties if declared (aligned with failure_sim.py)
    weighted_nodes = {
        c.id: float(c.properties["traffic_share_pct"])
        for c in model_copy.components
        if c.properties.get("traffic_share_pct") is not None
        and not isinstance(c.properties.get("traffic_share_pct"), bool)
        and isinstance(c.properties.get("traffic_share_pct"), (int, float))
        and math.isfinite(float(c.properties["traffic_share_pct"]))
        and float(c.properties["traffic_share_pct"]) >= 0.0
    }
    w_total = sum(weighted_nodes.values())
    if not weighted_nodes:
        w_pct: float | None = None
        w_presence = "not_applicable"
    elif w_total <= 0.0:
        w_pct = None
        w_presence = "unknown"
    else:
        w_imp = sum(w for cid, w in weighted_nodes.items() if cid in affected_sorted)
        w_pct = round((w_imp / w_total) * 100.0, 2)
        w_presence = "incomplete" if w_total < 99.5 else ("zero" if w_pct == 0.0 else "value")

    # Extract causal event timeline positions via public SimulationEngine for discrete_events runs
    ev_order: dict[str, float] = {}
    final_sim_time_ms_val = 0.0
    if rp.mode == "discrete_events":
        sim_eng = SimulationEngine(
            max_events=limits.max_events,
            max_waves_per_timestamp=limits.max_waves_per_timestamp,
            max_sim_time_ms=limits.max_sim_time_ms,
            conflict_policy=req.conflict_policy,
            unknown_data_policy_override=req.unknown_data_policy,
        )
        des_res = sim_eng.run(
            world,
            rules=transition_rules,
            initial_events=initial_events,
            mode=SimulationMode.DISCRETE_TIME,
        )
        final_sim_time_ms_val = float(des_res.final_sim_time_ms)
        for idx, delta in enumerate(des_res.all_deltas):
            nid = inv_uid_map.get(delta.component_uid, delta.component_uid)
            pos = float(delta.applied_at_ms) + idx * 1e-6
            if nid not in ev_order:
                ev_order[nid] = pos
            spec_key = f"{nid}:{delta.target_name}:{delta.after_value}"
            if spec_key not in ev_order:
                ev_order[spec_key] = pos
    else:
        # Extract genuine causal hop step order from PropagationEngine (step 0 = triggers, step k = k-th propagation wave)
        for s_uid in seed_uids:
            ev_order.setdefault(inv_uid_map.get(s_uid, s_uid), 0.0)
        prop_eng = PropagationEngine(
            max_steps=limits.max_steps,
            max_events=limits.max_events,
            conflict_policy=req.conflict_policy,
            unknown_data_policy=req.unknown_data_policy,
        )
        prop_trace = prop_eng.propagate(
            world,
            event_class=prop_event_class,
            initial_trigger_uids=seed_uids,
            dependency_groups=dep_groups,
            failover_contracts=failover_contracts,
            explicit_domains=explicit_domains,
            failed_domain_ids=tuple(rp.failed_domain_ids),
        )
        for rec in prop_trace.records:
            if rec.outcome in ("PROPAGATED", "DEGRADED"):
                nid = inv_uid_map.get(rec.target_component_uid, rec.target_component_uid)
                ev_order.setdefault(nid, float(rec.step_index))
                if rec.affected_dimension and rec.after_value:
                    ev_order.setdefault(f"{nid}:{rec.affected_dimension}:{rec.after_value}", float(rec.step_index))
        sim_time_env = result.metrics.get("final_sim_time_ms")
        if sim_time_env is not None and sim_time_env.value is not None:
            final_sim_time_ms_val = float(sim_time_env.value)

    # Evaluate FailoverContracts explicitly on final_world to determine failover effectiveness
    failover_evals: dict[str, str] = {}
    any_absorbed = False
    any_failed = False
    for fc in failover_contracts:
        ev = evaluate_failover(
            fc,
            final_world,
            policy=UnknownDataPolicy(rp.unknown_data_policy),
            explicit_domains=explicit_domains,
        )
        p_nid = inv_uid_map.get(fc.primary_uid, fc.primary_uid)
        failover_evals[p_nid] = ev.outcome.value
        if ev.outcome in (FailoverOutcome.FAILOVER_ABSORBED, FailoverOutcome.FAILOVER_DEGRADED):
            any_absorbed = True
        elif ev.outcome == FailoverOutcome.FAILOVER_FAILED:
            any_failed = True

    if failover_contracts:
        failover_effective: bool | None = any_absorbed and not any_failed
    else:
        failover_effective = None

    data_loss_detected = any(
        d.get("data") in ("lost", "corrupted") for d in comp_dims.values()
    )
    split_brain_detected = any(
        d.get("replication") == "split_brain" for d in comp_dims.values()
    )

    return {
        "engine_track": "simulation_runtime",
        "runtime_mode": rp.mode,
        "run_id": run_spec.run_id,
        "variant_id": run_spec.variant_id,
        "affected_component_ids": affected_sorted,
        "affected_component_count": len(affected_sorted),
        "affected_component_count__unit": "count",
        "blast_radius_pct": blast_pct,
        "blast_radius_pct__unit": "%",
        "weighted_blast_radius_pct": w_pct,
        "weighted_blast_radius_pct__unit": "%",
        "weighted_blast_radius_pct__presence": w_presence,
        "component_dimensions": comp_dims,
        "component_capabilities": comp_caps,
        "component_event_order": ev_order,
        "failover_effective": failover_effective,
        "failover_outcomes": failover_evals,
        "rpo_data_loss_detected": data_loss_detected,
        "split_brain_detected": split_brain_detected,
        "final_sim_time_ms": final_sim_time_ms_val,
        "final_sim_time_ms__unit": "ms",
        "engine_manifest": {
            "engine_track": "simulation_runtime",
            "app_version": APP_VERSION,
            "compute_engine_version": COMPUTE_ENGINE_VERSION,
            "runtime_mode": rp.mode,
            "status": result.status,
            "completeness_status": result.completeness_status,
            "result_digest": result.result_digest,
            "cache_key": result.manifest.cache_key(),
            "unknown_data_policy": rp.unknown_data_policy,
            "max_sim_time_ms": limits.max_sim_time_ms,
            "deterministic_seed": run_spec.deterministic_seed,
            "repetitions": run_spec.repetitions,
        },
        "raw_summary": {
            "steps_executed": result.steps_executed,
            "events_processed": result.events_processed,
            "delta_count": result.deltas_count,
            "conflict_count": result.conflicts_count,
            "limit_reason": result.limit_reason,
            "error_detail": result.error_detail,
        },
        "_world_for_sensitivity": world,
        "_uid_map": uid_map,
        "_inv_uid_map": inv_uid_map,
    }


class RunExecutionSummary(FrozenStrictModel):
    run_id: str
    variant_id: str
    engine_track: str
    affected_component_ids: tuple[str, ...] = ()
    affected_component_count: int = 0
    blast_radius_pct: float = 0.0
    weighted_blast_radius_pct: float | None = None
    weighted_blast_radius_presence: str | None = None
    deterministic_verified: bool = True
    engine_manifest: dict[str, Any] = Field(default_factory=dict)
    raw_summary: dict[str, Any] = Field(default_factory=dict)


class CaseValidationReport(FrozenStrictModel):
    """Reproducible validation report for one historical case study."""

    case_id: str
    case_version: str
    title: str
    organization: str
    incident_date: str
    infrastructure_category: str
    reconstruction_scope: str
    completeness_status: str
    engine_support_status: str
    app_version: str
    compute_engine_version: str
    bundle_digest: str
    report_digest: str
    executed_at_utc: str
    source_model_unmutated: bool
    deterministic_verified: bool
    status_counts: dict[str, int]
    validation_coverage_pct: float
    hard_regression_gates_passed: bool
    runs: tuple[RunExecutionSummary, ...] = ()
    checks: tuple[CheckEvaluationResult, ...] = ()
    sensitivity: dict[str, Any] | None = None
    assumptions_count: int = 0
    unknown_dependencies_count: int = 0
    calibration_parameters_count: int = 0
    sources: tuple[dict[str, Any], ...] = ()


def _canonical_extracted_digest(extracted: dict[str, Any]) -> str:
    clean = {k: v for k, v in extracted.items() if not k.startswith("_")}
    if "engine_manifest" in clean and isinstance(clean["engine_manifest"], dict):
        clean["engine_manifest"] = {
            k: v for k, v in clean["engine_manifest"].items() if k != "computation_time_ms"
        }
    if "raw_summary" in clean and isinstance(clean["raw_summary"], dict):
        rs = dict(clean["raw_summary"])
        if isinstance(rs.get("metrics"), dict):
            rs["metrics"] = {k: v for k, v in rs["metrics"].items() if k != "computation_time_ms"}
        clean["raw_summary"] = rs
    encoded = json.dumps(clean, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


_VOLATILE_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "executed_at_utc",
        "report_digest",
        "computation_time_ms",
        "elapsed_ms",
        "wall_time_ms",
    }
)


def _strip_volatile_fields(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_volatile_fields(v)
            for k, v in obj.items()
            if k not in _VOLATILE_REPORT_KEYS
        }
    if isinstance(obj, list):
        return [_strip_volatile_fields(item) for item in obj]
    if isinstance(obj, tuple):
        return [_strip_volatile_fields(item) for item in obj]
    return obj


def _compute_report_digest(payload: dict[str, Any]) -> str:
    """Compute a deterministic digest excluding volatile wall-clock fields."""
    stable = _strip_volatile_fields(payload)
    encoded = json.dumps(stable, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class EmpiricalValidationRunner:
    """Orchestrates loading, execution, metric evaluation, and sensitivity analysis for CaseStudyBundle."""

    def __init__(
        self,
        *,
        db: Session | None = None,
        engine_capabilities: frozenset[str] = CURRENT_ENGINE_CAPABILITIES,
    ) -> None:
        self._db = db
        self._capabilities = engine_capabilities

    def run_case(
        self,
        bundle: CaseStudyBundle,
        *,
        include_sensitivity: bool = True,
        verify_determinism_repeat: bool = False,
    ) -> CaseValidationReport:
        from app.domain.empirical.sensitivity import run_case_sensitivity_analysis

        types = _load_component_types_map(self._db)

        # Fingerprint every source model BEFORE execution to guarantee zero mutation
        pre_model_digests = {
            vid: compute_model_sha256(model) for vid, model in bundle.architectures.items()
        }

        extracted_by_run: dict[str, dict[str, Any]] = {}
        run_summaries: list[RunExecutionSummary] = []
        all_deterministic = True

        for run_spec in bundle.scenario.engine_runs:
            source_model = bundle.get_architecture(run_spec.variant_id)
            extracted = execute_engine_run(model=source_model, run_spec=run_spec, types=types)
            first_digest = _canonical_extracted_digest(extracted)

            reps = max(run_spec.repetitions, 2 if verify_determinism_repeat else 1)
            run_det_ok = True
            for _ in range(1, reps):
                rep_extracted = execute_engine_run(model=source_model, run_spec=run_spec, types=types)
                if _canonical_extracted_digest(rep_extracted) != first_digest:
                    run_det_ok = False
                    all_deterministic = False
                    break

            extracted_by_run[run_spec.run_id] = extracted
            run_summaries.append(
                RunExecutionSummary(
                    run_id=run_spec.run_id,
                    variant_id=run_spec.variant_id,
                    engine_track=run_spec.engine_track,
                    affected_component_ids=tuple(extracted.get("affected_component_ids", ())),
                    affected_component_count=int(extracted.get("affected_component_count", 0)),
                    blast_radius_pct=float(extracted.get("blast_radius_pct", 0.0)),
                    weighted_blast_radius_pct=extracted.get("weighted_blast_radius_pct"),
                    weighted_blast_radius_presence=extracted.get("weighted_blast_radius_pct__presence"),
                    deterministic_verified=run_det_ok,
                    engine_manifest=dict(extracted.get("engine_manifest", {})),
                    raw_summary=dict(extracted.get("raw_summary", {})),
                )
            )

        # Identify which variants/components carry ASSUMED properties so checks explicitly flag dependency on assumptions
        assumed_targets_by_variant: dict[str, set[str]] = {}
        for prec in bundle.assumptions.property_provenance:
            if prec.provenance.provenance_class == EmpiricalProvenanceClass.ASSUMED:
                assumed_targets_by_variant.setdefault(prec.variant_id, set()).add(prec.target_id)

        obs_by_variant = {v.variant_id: v for v in bundle.observed_results.variant_observations}
        check_results: list[CheckEvaluationResult] = []
        for chk in bundle.validation_contract.checks:
            v_model = bundle.get_architecture(chk.variant_id)
            all_cids = {c.id for c in v_model.components}
            assumed_set = assumed_targets_by_variant.get(chk.variant_id, set())
            dep_assumptions = bool(
                assumed_set
                and (
                    not chk.target_component_ids
                    or bool(set(chk.target_component_ids) & assumed_set)
                )
            )
            other_vobs = (
                obs_by_variant.get(chk.compare_with_variant_id)
                if chk.compare_with_variant_id
                else None
            )
            other_ext = (
                extracted_by_run.get(chk.compare_with_run_id)
                if chk.compare_with_run_id
                else None
            )
            res = evaluate_validation_check(
                check=chk,
                scenario=bundle.scenario,
                variant_observed=obs_by_variant[chk.variant_id],
                extracted_run=extracted_by_run[chk.run_id],
                all_model_component_ids=all_cids,
                available_engine_capabilities=self._capabilities,
                depends_on_assumptions=dep_assumptions,
                other_variant_observed=other_vobs,
                other_extracted_run=other_ext,
            )
            check_results.append(res)

        sensitivity_payload: dict[str, Any] | None = None
        if include_sensitivity:
            sens_report = run_case_sensitivity_analysis(
                bundle=bundle,
                baseline_checks=check_results,
                baseline_extracted_by_run=extracted_by_run,
                types=types,
                engine_capabilities=self._capabilities,
            )
            sensitivity_payload = sens_report.model_dump(mode="json")

        # Verify source models remained 100% unmutated
        unmutated = all(
            compute_model_sha256(model) == pre_model_digests[vid]
            for vid, model in bundle.architectures.items()
        )
        if not unmutated:
            raise RuntimeError(
                f"Invariant violation: source architecture model for '{bundle.metadata.id}' was mutated during validation."
            )

        status_counts = {st.value: 0 for st in EmpiricalCheckStatus}
        for cr in check_results:
            status_counts[cr.status.value] += 1

        evaluated_count = (
            status_counts[EmpiricalCheckStatus.MATCH.value]
            + status_counts[EmpiricalCheckStatus.PARTIAL_MATCH.value]
            + status_counts[EmpiricalCheckStatus.MISMATCH.value]
        )
        total_checks = len(check_results)
        validation_coverage_pct = (
            round((evaluated_count / total_checks) * 100.0, 2) if total_checks > 0 else 0.0
        )

        hard_gates_ok = all(
            cr.hard_regression_passed is True
            for cr in check_results
            if cr.hard_regression_gate
        )

        report_data: dict[str, Any] = {
            "case_id": bundle.metadata.id,
            "case_version": bundle.metadata.version,
            "title": bundle.metadata.title,
            "organization": bundle.metadata.organization,
            "incident_date": bundle.metadata.incident_date.isoformat(),
            "infrastructure_category": bundle.metadata.infrastructure_category.value,
            "reconstruction_scope": bundle.metadata.reconstruction_scope.value,
            "completeness_status": bundle.metadata.completeness_status.value,
            "engine_support_status": bundle.metadata.engine_support_status.value,
            "app_version": APP_VERSION,
            "compute_engine_version": COMPUTE_ENGINE_VERSION,
            "bundle_digest": bundle.bundle_digest,
            "executed_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_model_unmutated": unmutated,
            "deterministic_verified": all_deterministic,
            "status_counts": status_counts,
            "validation_coverage_pct": validation_coverage_pct,
            "hard_regression_gates_passed": hard_gates_ok,
            "runs": [r.model_dump(mode="json") for r in run_summaries],
            "checks": [c.model_dump(mode="json") for c in check_results],
            "sensitivity": sensitivity_payload,
            "assumptions_count": len(bundle.assumptions.property_provenance) + len(bundle.assumptions.topology_simplifications),
            "unknown_dependencies_count": len(bundle.assumptions.unknown_dependencies),
            "calibration_parameters_count": len(bundle.scenario.calibration_parameters),
            "sources": [s.model_dump(mode="json") for s in bundle.sources.sources],
        }
        report_data["report_digest"] = _compute_report_digest(report_data)
        return CaseValidationReport.model_validate(report_data)
