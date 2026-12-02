"""Production benchmark harness & Performance Regression Gate for InfraTwin Studio (INFRA-366).

Measures real production code paths (never isolated PoC stubs) with:
- Exact Git commit SHA, environment metadata, and deterministic dataset seed;
- Latency statistics (p50, p95, mean, min in ms);
- Peak memory allocation (tracemalloc KiB) and process RSS (MiB);
- Exact SQL query counts for DB-backed scenarios;
- Canonical semantic result digests so `--compare` enforces 100% equivalence.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable

# Ensure backend root is importable when invoked as `python scripts/benchmark_production.py`
BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Parse optional --database-url early before importing app.persistence.db so PG 17 mode works seamlessly (REV-15)
def _early_database_url(argv: list[str]) -> str | None:
    for idx, arg in enumerate(argv):
        if arg == "--database-url" and idx + 1 < len(argv):
            return argv[idx + 1]
        if arg.startswith("--database-url="):
            return arg.split("=", 1)[1]
    return None


_CLI_DB_URL = _early_database_url(sys.argv[1:])
if _CLI_DB_URL:
    os.environ["DATABASE_URL"] = _CLI_DB_URL

# Configure isolated temporary SQLite database only when DATABASE_URL is not already provided
_TMP_DIR = tempfile.TemporaryDirectory(prefix="infratwin_bench_")
_USING_TEMP_SQLITE = "DATABASE_URL" not in os.environ or not os.environ["DATABASE_URL"].strip()
if _USING_TEMP_SQLITE:
    os.environ["DATABASE_URL"] = f"sqlite:///{Path(_TMP_DIR.name) / 'bench.db'}"
os.environ.setdefault("AUTO_CREATE_SCHEMA", "1" if _USING_TEMP_SQLITE else "0")
os.environ.setdefault("INFRATWIN_ENV", "test")

import pydantic  # noqa: E402
import sqlalchemy  # noqa: E402
from sqlalchemy import event  # noqa: E402

from app.domain.attack_sim import simulate_attack  # noqa: E402
from app.domain.failure_sim import simulate_failure  # noqa: E402
from app.domain.repository import read_model, write_model  # noqa: E402
from app.domain.schemas import (  # noqa: E402
    AttackSimulationRequest,
    Edge,
    FailureSimulationRequest,
    Model,
    Node,
    Position,
)
from app.domain.semantics.component_state import (  # noqa: E402
    AvailabilityState,
    CapabilitySet,
    CapabilityStatus,
    ComponentState,
    ConfidentialityState,
    ExecutionState,
    SecurityState,
    StateDimension,
)
from app.domain.semantics.relationship_contracts import EventClass  # noqa: E402
from app.domain.sim_engine import (  # noqa: E402
    CompareCondition,
    ComponentSnapshot,
    DependencyGroupSpec,
    DependencyOperator,
    FailoverContract,
    FailureDomainKind,
    FailureDomainSpec,
    FieldRefExpr,
    LiteralScalarExpr,
    PropagationEngine,
    RelationshipSnapshot,
    RuleApplicability,
    SetDimensionEffect,
    SimulationEngine,
    SimulationEvent,
    SimulationMode,
    SimulationWorldState,
    TransitionRule,
    clear_rule_ir_cache,
    detect_spof_findings,
)
from app.domain.threat_engine import assign_component_codes  # noqa: E402
from app.domain.validation import validate_model  # noqa: E402
from app.domain.vulnerabilities import (  # noqa: E402
    detect_misconfigurations_with_unknowns,
    seed_vulnerabilities,
)
from app.domain.misconfigurations import seed_misconfigurations  # noqa: E402
from app.persistence.db import Base, SessionLocal, engine  # noqa: E402
from app.persistence.models import Environment, Project, Twin  # noqa: E402
from app.registry.loader import seed as seed_registry  # noqa: E402
from app.registry.security_loader import seed_security_catalog  # noqa: E402


def _git_info() -> dict[str, Any]:
    """Read current Git commit SHA and branch directly from .git without spawning subprocesses."""
    repo_root = BACKEND_ROOT.parent
    sha = "unknown"
    branch = "unknown"
    git_dir = repo_root / ".git"
    head_file = git_dir / "HEAD"
    if head_file.is_file():
        head_txt = head_file.read_text(encoding="utf-8").strip()
        if head_txt.startswith("ref: "):
            ref = head_txt[5:].strip()
            if ref.startswith("refs/heads/"):
                branch = ref[len("refs/heads/") :]
            ref_file = git_dir / ref
            if ref_file.is_file():
                sha = ref_file.read_text(encoding="utf-8").strip()
            else:
                packed = git_dir / "packed-refs"
                if packed.is_file():
                    for line in packed.read_text(encoding="utf-8").splitlines():
                        if not line.startswith("#") and " " in line:
                            h, r = line.split(" ", 1)
                            if r.strip() == ref:
                                sha = h.strip()
                                break
        elif len(head_txt) >= 7:
            sha = head_txt

    return {
        "git_commit_sha": sha,
        "git_branch": branch,
    }


def _process_rss_mib() -> float:
    try:
        with open("/proc/self/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    kib = int(line.split()[1])
                    return round(kib / 1024.0, 2)
    except OSError:
        pass
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports KiB, macOS reports bytes
        div = 1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0
        return round(usage / div, 2)
    except Exception:
        return 0.0


def _digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _measure(
    fn: Callable[[], Any],
    *,
    warmup: int = 1,
    iterations: int = 5,
    count_sql: bool = False,
    before_iter: Callable[[], None] | None = None,
) -> dict[str, Any]:
    for _ in range(warmup):
        if before_iter is not None:
            before_iter()
        fn()

    times_ms: list[float] = []
    peak_kib = 0.0
    sql_counts: list[int] = []
    last_digest = ""

    counter = {"n": 0}

    def _before_cursor(*_args: Any, **_kwargs: Any) -> None:
        counter["n"] += 1

    if count_sql:
        event.listen(engine, "before_cursor_execute", _before_cursor)

    try:
        for _i in range(iterations):
            if before_iter is not None:
                before_iter()
            gc.collect()
            counter["n"] = 0
            t0 = time.perf_counter()
            out = fn()
            dt_ms = (time.perf_counter() - t0) * 1000.0
            times_ms.append(dt_ms)
            if count_sql:
                sql_counts.append(counter["n"])
            last_digest = out if isinstance(out, str) else _digest(out)
    finally:
        if count_sql:
            event.remove(engine, "before_cursor_execute", _before_cursor)

    # Dedicated untimed pass for tracemalloc so memory tracing never distorts p50/p95 latency
    if before_iter is not None:
        before_iter()
    gc.collect()
    tracemalloc.start()
    try:
        fn()
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kib = peak_bytes / 1024.0
    finally:
        tracemalloc.stop()

    sorted_t = sorted(times_ms)
    res: dict[str, Any] = {
        "iterations": iterations,
        "p50_ms": round(statistics.median(sorted_t), 3),
        "p95_ms": round(_percentile(sorted_t, 95.0), 3),
        "min_ms": round(sorted_t[0], 3),
        "mean_ms": round(statistics.mean(sorted_t), 3),
        "peak_tracemalloc_kib": round(peak_kib, 1),
        "rss_mib": _process_rss_mib(),
        "result_digest": last_digest,
    }
    if count_sql:
        res["sql_queries_median"] = int(statistics.median(sql_counts))
    return res


# ---------------------------------------------------------------------------
# Deterministic workload builders
# ---------------------------------------------------------------------------


def _build_sim_world(
    n_nodes: int,
    *,
    with_controls: bool = False,
) -> tuple[
    SimulationWorldState,
    list[DependencyGroupSpec],
    list[FailoverContract],
    list[FailureDomainSpec],
]:
    comps: list[ComponentSnapshot] = []
    rels: list[RelationshipSnapshot] = []
    groups: list[DependencyGroupSpec] = []
    failovers: list[FailoverContract] = []
    domains: list[FailureDomainSpec] = []

    n_hosts = max(5, n_nodes // 20)
    for h in range(n_hosts):
        uid = f"host-{h:04d}"
        comps.append(
            ComponentSnapshot(
                state=ComponentState(
                    component_uid=uid,
                    type_key="server",
                    availability=AvailabilityState.OPERATIONAL,
                    execution=ExecutionState.RUNNING,
                    security=SecurityState.TRUSTED,
                    confidentiality=ConfidentialityState.INTACT,
                    capabilities=CapabilitySet(statuses={"compute": CapabilityStatus.AVAILABLE}),
                ),
                category="Compute",
                properties={"failure_domain": f"rack-{h % 4}", "replica_count": 1},
            )
        )

    n_ctrl = max(4, n_nodes // 25) if with_controls else 0
    for c in range(n_ctrl):
        uid = f"ctrl-{c:04d}"
        comps.append(
            ComponentSnapshot(
                state=ComponentState(
                    component_uid=uid,
                    type_key="firewall",
                    availability=AvailabilityState.OPERATIONAL,
                    execution=ExecutionState.RUNNING,
                    security=SecurityState.TRUSTED,
                    confidentiality=ConfidentialityState.INTACT,
                ),
                category="Security",
                properties={"mode": "enforce"},
            )
        )

    n_svcs = n_nodes - n_hosts - n_ctrl
    type_cycle = ("web_app", "api_service", "database", "cache", "queue")
    for s in range(n_svcs):
        uid = f"svc-{s:04d}"
        tkey = type_cycle[s % len(type_cycle)]
        comps.append(
            ComponentSnapshot(
                state=ComponentState(
                    component_uid=uid,
                    type_key=tkey,
                    availability=AvailabilityState.OPERATIONAL,
                    execution=ExecutionState.RUNNING,
                    security=SecurityState.TRUSTED,
                    confidentiality=ConfidentialityState.INTACT,
                    capabilities=CapabilitySet(statuses={"request_handling": CapabilityStatus.AVAILABLE}),
                ),
                category="Application" if tkey != "database" else "Database",
                properties={"tier": s % 5, "replica_count": 1},
            )
        )
        host_uid = f"host-{s % n_hosts:04d}"
        rels.append(
            RelationshipSnapshot(
                relationship_id=f"rel-host-{s:04d}",
                source_uid=uid,
                target_uid=host_uid,
                type_key="HOSTED_ON",
            )
        )
        # Forward dependency chain + fan-in across tiers
        if s >= 3:
            dep_a = f"svc-{s - 1:04d}"
            rels.append(
                RelationshipSnapshot(
                    relationship_id=f"rel-req-{s:04d}",
                    source_uid=uid,
                    target_uid=dep_a,
                    type_key="REQUIRES",
                )
            )
        if s >= 6 and s % 4 == 0:
            dep_b = f"svc-{s - 3:04d}"
            rels.append(
                RelationshipSnapshot(
                    relationship_id=f"rel-route-{s:04d}",
                    source_uid=uid,
                    target_uid=dep_b,
                    type_key="ROUTES_TO",
                )
            )
        if with_controls and s % 3 == 0:
            ctrl_uid = f"ctrl-{s % n_ctrl:04d}"
            rels.append(
                RelationshipSnapshot(
                    relationship_id=f"rel-prot-{s:04d}",
                    source_uid=uid,
                    target_uid=ctrl_uid,
                    type_key="PROTECTED_BY",
                    properties={"status": "implemented", "mode": "enforce", "effectiveness": 0.9},
                )
            )

    # Dependency groups (OR redundancy) & failover contracts
    for g in range(0, min(n_svcs - 5, 60), 3):
        consumer = f"svc-{g + 3:04d}"
        m1 = f"svc-{g:04d}"
        m2 = f"svc-{g + 1:04d}"
        groups.append(
            DependencyGroupSpec(
                group_id=f"grp-{g:04d}",
                consumer_uid=consumer,
                member_uids=(m1, m2),
                operator=DependencyOperator.OR,
            )
        )
    for f in range(0, min(n_svcs - 2, 30), 2):
        primary = f"svc-{f:04d}"
        standby = f"svc-{f + 1:04d}"
        failovers.append(
            FailoverContract(
                primary_uid=primary,
                standby_uid=standby,
                failover_mechanism_works=True,
                failover_mode="automatic",
            )
        )

    for r in range(4):
        members = tuple(f"host-{h:04d}" for h in range(n_hosts) if h % 4 == r)
        if members:
            domains.append(
                FailureDomainSpec(
                    domain_id=f"fd.custom.rack_{r}",
                    name=f"Rack {r}",
                    kind=FailureDomainKind.RACK,
                    member_component_uids=members,
                )
            )

    world = SimulationWorldState.from_components(comps, relationships=rels)
    return world, groups, failovers, domains


def _build_rules_and_events(
    world: SimulationWorldState,
    *,
    n_rules: int = 40,
    n_events: int = 250,
) -> tuple[list[TransitionRule], list[SimulationEvent]]:
    event_types = [f"evt.kind_{i % 10}" for i in range(10)]
    type_keys = ("web_app", "api_service", "database", "cache", "queue")
    rules: list[TransitionRule] = []

    for r in range(n_rules):
        ev_type = event_types[r % len(event_types)]
        tkey = type_keys[r % len(type_keys)]
        rules.append(
            TransitionRule(
                rule_id=f"rule.bench_{r:03d}",
                version="1.0.0",
                trigger_event_types=(ev_type,),
                applicability=RuleApplicability(type_keys=(tkey,)),
                preconditions=CompareCondition(
                    op="eq",
                    left=FieldRefExpr(path="component.state.availability"),
                    right=LiteralScalarExpr(value="operational"),
                ),
                direct_effects=(
                    SetDimensionEffect(
                        dimension=StateDimension.AVAILABILITY,
                        value="degraded" if r % 2 == 0 else "unavailable",
                    ),
                ),
                priority=100 + (r % 5),
            )
        )

    svc_uids = [u for u in sorted(world.components.keys()) if u.startswith("svc-")]
    events: list[SimulationEvent] = []
    for i in range(n_events):
        uid = svc_uids[i % len(svc_uids)]
        ev_type = event_types[i % len(event_types)]
        events.append(
            SimulationEvent(
                event_type=ev_type,
                target_component_uid=uid,
                occurred_at_ms=Decimal(str((i // 5) * 10)),
                priority=100,
            )
        )
    return rules, events


def _build_domain_model(n_nodes: int, *, with_misconfigs: bool = False) -> Model:
    comps: list[Node] = []
    rels: list[Edge] = []

    n_hosts = max(4, n_nodes // 10)
    for h in range(n_hosts):
        comps.append(
            Node(
                id=f"h-{h:04d}",
                name=f"Host-{h:04d}",
                type_key="physical_server",
                type_version=1,
                properties={
                    "cpu_cores": 16,
                    "memory_gb": 64,
                    "storage_gb": 500,
                    "monthly_cost_pln": 800,
                },
                layout=Position(x=float(h * 180), y=0.0),
            )
        )

    n_svcs = n_nodes - n_hosts
    misconfig_codes = ["RMQ_GUEST_DEFAULT", "RMQ_LOOPBACK_USERS_DISABLED"]
    for s in range(n_svcs):
        is_db = s % 5 == 0
        tkey = "postgresql" if is_db else "fastapi"
        props: dict[str, Any] = {
            "cpu_cores": 2,
            "memory_gb": 4,
            "storage_gb": 40,
            "monthly_cost_pln": 120,
            "exposed_public": (s < 3),
        }
        if with_misconfigs and s % 4 == 0:
            props["active_misconfigs"] = [misconfig_codes[s % len(misconfig_codes)]]
        comps.append(
            Node(
                id=f"c-{s:04d}",
                name=f"Comp-{s:04d}",
                type_key=tkey,
                type_version=1,
                properties=props,
                layout=Position(x=float((s % 20) * 160), y=float((s // 20 + 1) * 140)),
            )
        )
        rels.append(
            Edge(
                id=f"rh-{s:04d}",
                source=f"c-{s:04d}",
                target=f"h-{s % n_hosts:04d}",
                type_key="HOSTED_ON",
                properties={},
            )
        )
        if s >= 2:
            rels.append(
                Edge(
                    id=f"rd-{s:04d}",
                    source=f"c-{s:04d}",
                    target=f"c-{s - 1:04d}",
                    type_key="REQUIRES",
                    properties={},
                )
            )
    return Model(components=comps, relationships=rels)


def _init_bench_db() -> tuple[str, str, str]:
    from uuid import uuid4

    if _USING_TEMP_SQLITE:
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
    else:
        Base.metadata.create_all(engine)
    run_tag = uuid4().hex[:8]
    with SessionLocal() as db:
        seed_registry(db)
        seed_vulnerabilities(db)
        seed_misconfigurations(db)
        seed_security_catalog(db)
        proj = Project(name=f"BenchProject-{run_tag}", description="Benchmark project")
        db.add(proj)
        db.flush()
        env = Environment(project_id=proj.id, name="BENCH")
        db.add(env)
        db.flush()
        twin = Twin(project_id=proj.id, environment_id=env.id, name="BenchTwinWarm")
        db.add(twin)
        db.commit()
        return proj.id, env.id, twin.id


def _cleanup_bench_project(project_id: str) -> None:
    if _USING_TEMP_SQLITE:
        return
    with SessionLocal() as db:
        proj = db.get(Project, project_id)
        if proj is not None:
            db.delete(proj)
            db.commit()


def run_benchmarks(*, quick: bool = False) -> dict[str, Any]:
    proj_id, env_id, warm_twin_id = _init_bench_db()
    try:
        return _run_benchmarks_inner(proj_id=proj_id, env_id=env_id, warm_twin_id=warm_twin_id, quick=quick)
    finally:
        _cleanup_bench_project(proj_id)


def _run_benchmarks_inner(*, proj_id: str, env_id: str, warm_twin_id: str, quick: bool) -> dict[str, Any]:
    n_prop = 200 if quick else 500
    n_ev_nodes = 100 if quick else 200
    n_rules = 25 if quick else 40
    n_events = 120 if quick else 300
    n_fail = 150 if quick else 400
    n_atk = 80 if quick else 160
    n_db = 100 if quick else 250
    iters = 3 if quick else 5

    scenarios: dict[str, Any] = {}

    # 1. sim_engine failure propagation (explicitly split COLD vs WARM — REV-15)
    world_prop, groups, failovers, domains = _build_sim_world(n_prop, with_controls=False)
    trig_uids = ["host-0000", "svc-0000", "svc-0006"]
    prop_engine = PropagationEngine(max_steps=200, max_events=20_000)

    def _reset_prop_index() -> None:
        world_prop._cached_index = None

    def _run_prop_avail() -> str:
        res = prop_engine.propagate(
            world_prop,
            initial_trigger_uids=trig_uids,
            event_class=EventClass.AVAILABILITY_LOSS,
            dependency_groups=groups,
            failover_contracts=failovers,
            explicit_domains=domains,
        )
        return _digest(
            {
                "term": res.termination_status.value,
                "steps": res.steps_executed,
                "events": res.events_processed,
                "avail": {
                    u: c.state.availability.value for u, c in sorted(res.final_world.components.items())
                },
                "deltas": len(res.deltas),
            }
        )

    scenarios["sim_engine_propagation_avail_cold"] = _measure(
        _run_prop_avail, warmup=1, iterations=iters, before_iter=_reset_prop_index
    )
    scenarios["sim_engine_propagation_avail_warm"] = _measure(
        _run_prop_avail, warmup=1, iterations=iters
    )

    # 2. sim_engine lateral movement propagation with PROTECTED_BY controls (COLD vs WARM)
    world_lat, _, _, _ = _build_sim_world(n_prop, with_controls=True)

    def _reset_lat_index() -> None:
        world_lat._cached_index = None

    def _run_prop_lateral() -> str:
        res = prop_engine.propagate(
            world_lat,
            initial_trigger_uids=["svc-0000", "svc-0001", "svc-0002"],
            event_class=EventClass.LATERAL_MOVEMENT,
        )
        return _digest(
            {
                "term": res.termination_status.value,
                "steps": res.steps_executed,
                "sec": {
                    u: c.state.security.value for u, c in sorted(res.final_world.components.items())
                },
                "records": len(res.records),
            }
        )

    scenarios["sim_engine_propagation_lateral_cold"] = _measure(
        _run_prop_lateral, warmup=1, iterations=iters, before_iter=_reset_lat_index
    )
    scenarios["sim_engine_propagation_lateral_warm"] = _measure(
        _run_prop_lateral, warmup=1, iterations=iters
    )

    # 3. sim_engine SPOF detection (derive_failure_domains hotspot)
    def _run_spof() -> str:
        findings = detect_spof_findings(world_prop, explicit_domains=domains)
        return _digest([(f.component_uid, f.kind, f.shared_domain_id, len(f.dependent_uids)) for f in findings])

    scenarios["sim_engine_spof"] = _measure(_run_spof, iterations=iters)

    # 4. SimulationEngine.run() with rules & events (COLD includes IR compile; WARM measures steady-state IR)
    world_ev, _, _, _ = _build_sim_world(n_ev_nodes, with_controls=False)
    rules, init_events = _build_rules_and_events(world_ev, n_rules=n_rules, n_events=n_events)
    sim_engine = SimulationEngine(max_events=5000)

    def _reset_events_caches() -> None:
        # Clears both _COMPILED_RULE_CACHE and _RULE_FP_BY_ID so cold runs include full fingerprinting (REV-15).
        clear_rule_ir_cache()
        world_ev._cached_index = None

    def _run_events() -> str:
        res = sim_engine.run(world_ev, rules, init_events, mode=SimulationMode.DISCRETE_TIME)
        return res.canonical_digest()

    scenarios["sim_engine_events_rules_cold"] = _measure(
        _run_events, warmup=1, iterations=iters, before_iter=_reset_events_caches
    )
    scenarios["sim_engine_events_rules_warm"] = _measure(
        _run_events, warmup=1, iterations=iters
    )

    # 5. Legacy failure_sim (fixed exact keys: affected_components + graph_overlay + summary — REV-15)
    fail_model = _build_domain_model(n_fail, with_misconfigs=False)
    fail_req = FailureSimulationRequest(
        model=fail_model,
        failed_component_ids=["h-0000", "c-0000"],
        failure_mode="crash_outage",
    )

    def _run_legacy_failure() -> str:
        with SessionLocal() as db:
            res = simulate_failure(db, fail_req)
        overlay = res.get("graph_overlay", {})
        return _digest(
            {
                "affected": sorted(
                    (c["component_id"], c.get("status"))
                    for c in res.get("affected_components", [])
                    if c.get("status") != "healthy"
                ),
                "failed_direct": sorted(overlay.get("failed_direct_ids", [])),
                "failed_cascade": sorted(overlay.get("failed_cascade_ids", [])),
                "degraded": sorted(overlay.get("degraded_ids", [])),
                "protected": sorted(overlay.get("protected_ids", [])),
                "summary": res.get("summary", {}),
            }
        )

    scenarios["legacy_failure_sim"] = _measure(_run_legacy_failure, iterations=iters)

    # 6. Legacy attack_sim (fixed exact keys: compromised_components, disrupted_business_count, graph_overlay.disrupted_ids — REV-15)
    atk_model = _build_domain_model(n_atk, with_misconfigs=True)
    atk_req = AttackSimulationRequest(
        model=atk_model,
        entry_component_ids=["c-0000", "c-0001"],
        attack_profile="opportunistic",
    )

    def _run_legacy_attack() -> str:
        with SessionLocal() as db:
            res = simulate_attack(db, atk_req)
        comp_details = res.get("compromised_components", [])
        summary = res.get("summary", {})
        overlay = res.get("graph_overlay", {})
        return _digest(
            {
                "compromised": sorted(c["component_id"] for c in comp_details),
                "compromised_count": summary.get("compromised_count"),
                "disrupted_business_count": summary.get("disrupted_business_count"),
                "disrupted_ids": sorted(overlay.get("disrupted_ids", [])),
                "misconfigs": sum(len(c.get("misconfigurations", [])) for c in comp_details),
            }
        )

    scenarios["legacy_attack_sim"] = _measure(_run_legacy_attack, iterations=iters, count_sql=True)

    # 7. DB & validation cycle split cleanly into COLD full-insert (fresh twin per iter) vs WARM 1-node edit (REV-15)
    db_model = _build_domain_model(n_db, with_misconfigs=True)
    db_model_edited = Model(
        components=[
            c.model_copy(update={"properties": {**c.properties, "cpu_cores": 4}})
            if idx == 0
            else c
            for idx, c in enumerate(db_model.components)
        ],
        relationships=list(db_model.relationships),
    )

    cold_state = {"twin_id": "", "seq": 0}

    def _prepare_cold_twin() -> None:
        cold_state["seq"] += 1
        with SessionLocal() as db:
            t = Twin(
                project_id=proj_id,
                environment_id=env_id,
                name=f"BenchTwinCold-{cold_state['seq']}",
            )
            db.add(t)
            db.commit()
            cold_state["twin_id"] = t.id

    def _run_db_cycle_cold() -> str:
        with SessionLocal() as db:
            twin = db.get(Twin, cold_state["twin_id"])
            if twin is None:
                raise RuntimeError("Cold benchmark twin not found")
            types = validate_model(db, db_model)
            write_model(db, twin, db_model)
            db.flush()
            loaded = read_model(db, twin.id)
            codes = assign_component_codes(db, twin.id, loaded, types, persist=True)
            mis_found, mis_unk = detect_misconfigurations_with_unknowns(loaded, types, db=db)
            db.commit()
            return _digest(
                {
                    "n_comp": len(loaded.components),
                    "n_rel": len(loaded.relationships),
                    "codes_count": len(codes),
                    "mis_found": len(mis_found),
                    "mis_unk": len(mis_unk),
                }
            )

    scenarios["db_validate_write_codes_misconfigs_cold"] = _measure(
        _run_db_cycle_cold, warmup=1, iterations=iters, count_sql=True, before_iter=_prepare_cold_twin
    )

    # Pre-seed warm_twin_id once so warm_edit measures steady-state incremental 1-node diff + code lookup
    with SessionLocal() as db:
        wt = db.get(Twin, warm_twin_id)
        if wt is None:
            raise RuntimeError(f"Warm benchmark twin not found: {warm_twin_id}")
        wt_types = validate_model(db, db_model)
        write_model(db, wt, db_model)
        db.flush()
        assign_component_codes(db, wt.id, read_model(db, wt.id), wt_types, persist=True)
        db.commit()

    def _reset_warm_twin() -> None:
        with SessionLocal() as db:
            wt = db.get(Twin, warm_twin_id)
            if wt is not None:
                write_model(db, wt, db_model)
                db.commit()

    def _run_db_cycle_warm_edit() -> str:
        with SessionLocal() as db:
            wt = db.get(Twin, warm_twin_id)
            if wt is None:
                raise RuntimeError(f"Warm benchmark twin not found: {warm_twin_id}")
            types = validate_model(db, db_model_edited)
            write_model(db, wt, db_model_edited)
            db.flush()
            loaded = read_model(db, wt.id)
            codes = assign_component_codes(db, wt.id, loaded, types, persist=True)
            mis_found, mis_unk = detect_misconfigurations_with_unknowns(loaded, types, db=db)
            db.commit()
            return _digest(
                {
                    "n_comp": len(loaded.components),
                    "n_rel": len(loaded.relationships),
                    "codes_count": len(codes),
                    "mis_found": len(mis_found),
                    "mis_unk": len(mis_unk),
                }
            )

    scenarios["db_validate_write_codes_misconfigs_warm_edit"] = _measure(
        _run_db_cycle_warm_edit, warmup=1, iterations=iters, count_sql=True, before_iter=_reset_warm_twin
    )

    report = {
        "schema_version": "1.0.0",
        "benchmark_mode": "quick" if quick else "standard",
        "dataset_seed": "deterministic-fixed-v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **_git_info(),
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "pydantic_version": pydantic.__version__,
            "sqlalchemy_version": sqlalchemy.__version__,
            "database_backend": engine.dialect.name,
        },
        "scales": {
            "propagation_nodes": n_prop,
            "events_nodes": n_ev_nodes,
            "rules": n_rules,
            "events": n_events,
            "legacy_failure_nodes": n_fail,
            "legacy_attack_nodes": n_atk,
            "db_cycle_nodes": n_db,
        },
        "scenarios": scenarios,
    }
    return report


def compare_reports(before_path: Path, after_path: Path) -> int:
    before = json.loads(before_path.read_text(encoding="utf-8"))
    after = json.loads(after_path.read_text(encoding="utf-8"))

    print(
        f"Comparing BEFORE ({before.get('git_commit_sha', '?')[:10]}) -> "
        f"AFTER ({after.get('git_commit_sha', '?')[:10]})\n"
    )
    print(
        f"{'Scenario':36s} | {'Before p50':>10s} | {'After p50':>10s} | "
        f"{'Speedup':>8s} | {'Mem Delta':>10s} | {'SQL Delta':>12s} | {'Digest':>8s}"
    )
    print("-" * 114)

    mismatches = 0
    for name, b_sc in before["scenarios"].items():
        a_sc = after["scenarios"].get(name)
        if not a_sc:
            print(f"{name:36s} | MISSING IN AFTER")
            mismatches += 1
            continue
        b_ms = b_sc["p50_ms"]
        a_ms = a_sc["p50_ms"]
        speedup = (b_ms / a_ms) if a_ms > 0 else float("inf")
        b_mem = b_sc["peak_tracemalloc_kib"]
        a_mem = a_sc["peak_tracemalloc_kib"]
        mem_pct = ((a_mem - b_mem) / b_mem * 100.0) if b_mem > 0 else 0.0
        sql_str = "-"
        if "sql_queries_median" in b_sc and "sql_queries_median" in a_sc:
            sql_str = f"{b_sc['sql_queries_median']}->{a_sc['sql_queries_median']}"
        same_digest = b_sc["result_digest"] == a_sc["result_digest"]
        if not same_digest:
            mismatches += 1
        print(
            f"{name:36s} | {b_ms:8.2f}ms | {a_ms:8.2f}ms | {speedup:7.2f}x | "
            f"{mem_pct:+9.1f}% | {sql_str:>12s} | {'OK' if same_digest else 'MISMATCH':>8s}"
        )

    if mismatches:
        print(f"\nFAIL: {mismatches} semantic digest mismatch(es) detected!")
        return 2
    print("\nPASS: 100% semantic digest parity verified across all scenarios.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="InfraTwin Studio Production Benchmark Harness (INFRA-366)")
    parser.add_argument("--quick", action="store_true", help="Run smaller scales for fast local checks")
    parser.add_argument("--database-url", type=str, default=None, help="Override DATABASE_URL (e.g. PostgreSQL 17)")
    parser.add_argument("--output", type=Path, help="Write JSON report to file")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"), help="Compare two benchmark JSON files")
    args = parser.parse_args()

    if args.compare:
        return compare_reports(Path(args.compare[0]), Path(args.compare[1]))

    report = run_benchmarks(quick=args.quick)
    text = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"Wrote benchmark report to {args.output}")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
