"""Fair, bounded, contract-respecting, parallel-edge-aware multi-entry attack path candidate search."""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from app.domain.semantics.relationship_contracts import EventClass
from app.domain.sim_engine.attack_paths.constraints import (
    HopConstraintDecision,
    evaluate_hop_contract,
)
from app.domain.sim_engine.attack_paths.identity import compute_attack_path_id
from app.domain.sim_engine.attack_paths.models import (
    CandidatePath,
    CandidateSearchOptions,
    TerminationReason,
)


@dataclass(frozen=True)
class CandidateSearchResult:
    candidates: tuple[CandidatePath, ...]
    expansions: int
    search_complete: bool
    termination_reason: TerminationReason
    depth_pruned: bool
    slack_pruned: bool
    visit_cap_pruned: bool
    entry_coverage: dict[str, dict[str, int]]
    wall_time_ms: float
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class _PreparedEdge:
    target_id: str
    edge_id: str
    edge_type: str
    status: str  # "allowed" | "conditional" | "blocked"
    missing_inputs: tuple[str, ...]
    blocking_controls: tuple[str, ...]
    rationale: str


def search_attack_path_candidates(
    *,
    entries: Iterable[str],
    targets: set[str],
    adjacency: Mapping[str, list[tuple[str, str, str, dict[str, Any]]]],
    options: CandidateSearchOptions | None = None,
    event_class: EventClass = EventClass.LATERAL_MOVEMENT,
    node_type_keys: Mapping[str, str] | None = None,
    protected_by_map: Mapping[str, list[tuple[str, str, str, dict[str, Any]]]] | None = None,
    attack_profile: str = "apt_data_exfiltration",
    scenario_identity: Mapping[str, Any] | None = None,
) -> CandidateSearchResult:
    """Round-robin fair bounded BFS candidate path finder obeying RelationshipContracts.

    Key properties:
    - Balanced expansion budget across all entry points (round-robin frontier queues).
    - Preserves parallel edges / distinct relationship types between the same two components.
    - Enforces simple-path cycle protection (no repeated nodes).
    - Respects RelationshipContracts and target PROTECTED_BY controls.
    - Decouples candidate generation budget (`max_candidates`) from display `top_k`.
    - Reports exact completeness, termination reason, pruning flags, and per-entry coverage.
    """
    t0 = time.perf_counter()
    opts = options or CandidateSearchOptions()
    unique_entries = sorted(dict.fromkeys(e for e in entries if e))

    if not unique_entries:
        return CandidateSearchResult(
            candidates=(),
            expansions=0,
            search_complete=True,
            termination_reason="no_entries",
            depth_pruned=False,
            slack_pruned=False,
            visit_cap_pruned=False,
            entry_coverage={},
            wall_time_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            warnings=("Brak punktów wejścia do wyszukiwania ścieżek ataku.",),
        )

    if not targets:
        return CandidateSearchResult(
            candidates=(),
            expansions=0,
            search_complete=True,
            termination_reason="no_targets",
            depth_pruned=False,
            slack_pruned=False,
            visit_cap_pruned=False,
            entry_coverage={e: {"expansions": 0, "candidates": 0} for e in unique_entries},
            wall_time_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            warnings=("Brak komponentów docelowych (targets) do wyszukiwania ścieżek ataku.",),
        )

    # Pre-filter edges through RelationshipContract + target PROTECTED_BY once per adjacency edge.
    type_lookup = node_type_keys or {}
    prot_lookup = protected_by_map or {}
    filtered_adj: dict[str, list[_PreparedEdge]] = {}
    for src, raw_edges in adjacency.items():
        prepared: list[_PreparedEdge] = []
        for tgt, eid, rtype, eprops in raw_edges:
            if tgt == src:
                continue
            dec: HopConstraintDecision = evaluate_hop_contract(
                edge_id=eid,
                edge_type=rtype,
                edge_properties=eprops,
                event_class=event_class,
                target_id=tgt,
                target_type_key=type_lookup.get(tgt),
                target_protected_by=prot_lookup.get(tgt),
                attack_profile=attack_profile,
            )
            if dec.status == "non_propagating":
                continue
            if dec.status == "blocked" and not opts.include_blocked:
                continue
            if dec.status == "conditional" and not opts.include_conditional:
                continue
            prepared.append(
                _PreparedEdge(
                    target_id=tgt,
                    edge_id=eid,
                    edge_type=rtype,
                    status=dec.status,
                    missing_inputs=dec.missing_inputs,
                    blocking_controls=dec.blocking_controls,
                    rationale=dec.rationale,
                )
            )
        if prepared:
            prepared.sort(key=lambda item: (item.target_id, item.edge_id, item.edge_type))
            filtered_adj[src] = prepared

    # Round-robin queues per entry point for fair budget utilization.
    # Queue item: (cur_node, node_tuple, edge_tuple, edge_type_tuple, status_tuple, missing_tuple, blocker_tuple, rationale_tuple)
    QueueItem = tuple[
        str,
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[tuple[str, ...], ...],
        tuple[tuple[str, ...], ...],
        tuple[str, ...],
    ]
    entry_queues: dict[str, deque[QueueItem]] = {}
    best_dist: dict[str, dict[str, int]] = {}
    visit_counts: dict[str, dict[str, int]] = {}
    blocked_visit_counts: dict[str, dict[str, int]] = {}
    entry_coverage: dict[str, dict[str, int]] = {}

    for start in unique_entries:
        entry_queues[start] = deque([(start, (start,), (), (), (), (), (), ())])
        best_dist[start] = {start: 0}
        visit_counts[start] = defaultdict(int)
        visit_counts[start][start] = 1
        blocked_visit_counts[start] = defaultdict(int)
        entry_coverage[start] = {"expansions": 0, "candidates": 0}

    candidates: list[CandidatePath] = []
    seen_sigs: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    expansions = 0
    depth_pruned = False
    slack_pruned = False
    visit_cap_pruned = False
    termination_reason: TerminationReason = "exhausted"

    deadline = (
        (time.perf_counter() + opts.max_wall_time_ms / 1000.0)
        if opts.max_wall_time_ms is not None
        else None
    )
    max_mem_bytes = (opts.max_memory_mb * 1024 * 1024) if opts.max_memory_mb is not None else None

    active_entries: deque[str] = deque(unique_entries)

    while active_entries:
        if len(candidates) >= opts.max_candidates:
            termination_reason = "candidate_limit_reached"
            break
        if expansions >= opts.max_expansions:
            termination_reason = "expansion_budget_exhausted"
            break
        if deadline is not None and (expansions & 31) == 0 and time.perf_counter() >= deadline:
            termination_reason = "time_limit_reached"
            break
        if max_mem_bytes is not None and (expansions & 63) == 0:
            queued_items = sum(len(q) for q in entry_queues.values())
            est_bytes = len(candidates) * 4096 + queued_items * 2048 + len(seen_sigs) * 1024
            if est_bytes > max_mem_bytes:
                termination_reason = "memory_limit_reached"
                break

        start = active_entries.popleft()
        q = entry_queues[start]
        if not q:
            continue

        (
            cur,
            node_path,
            edge_path,
            edge_types,
            statuses,
            missings,
            blockers,
            rationales,
        ) = q.popleft()
        expansions += 1
        entry_coverage[start]["expansions"] += 1
        cur_hops = len(edge_path)

        if cur in targets and (len(node_path) > 1 or cur == start):
            # Edge-aware deduplication: parallel edges between identical nodes stay distinct!
            sig = (node_path, edge_path)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                pid = compute_attack_path_id(
                    node_path,
                    edge_path,
                    edge_types,
                    scenario_identity=scenario_identity,
                )
                candidates.append(
                    CandidatePath(
                        id=pid,
                        entry_component_id=start,
                        target_component_id=cur,
                        node_ids=node_path,
                        edge_ids=edge_path,
                        edge_types=edge_types,
                        hop_count=cur_hops,
                        edge_statuses=statuses,  # type: ignore[arg-type]
                        edge_missing_inputs=missings,
                        edge_blocking_controls=blockers,
                        edge_rationales=rationales,
                    )
                )
                entry_coverage[start]["candidates"] += 1
                if len(candidates) >= opts.max_candidates:
                    termination_reason = "candidate_limit_reached"
                    break

        # Blocked edges are only present when opts.include_blocked=True; allow them to complete
        # to targets so analysts see full blocked scenarios without polluting allowed best_dist/visit_counts.
        path_already_blocked = "blocked" in statuses
        if cur_hops >= opts.max_depth:
            if filtered_adj.get(cur):
                depth_pruned = True
        else:
            bdist = best_dist[start]
            vcounts = visit_counts[start]
            bvcounts = blocked_visit_counts[start]
            for pe in filtered_adj.get(cur, ()):
                nxt = pe.target_id
                if nxt in node_path:
                    continue
                nxt_hops = cur_hops + 1
                is_blocked_branch = path_already_blocked or pe.status == "blocked"
                if not is_blocked_branch:
                    prev_best = bdist.get(nxt)
                    if prev_best is None:
                        bdist[nxt] = nxt_hops
                    elif nxt_hops > prev_best + opts.max_slack_hops:
                        slack_pruned = True
                        continue
                    if vcounts[nxt] >= opts.max_visits_per_node:
                        visit_cap_pruned = True
                        continue
                    vcounts[nxt] += 1
                else:
                    prev_best = bdist.get(nxt)
                    if prev_best is not None and nxt_hops > prev_best + opts.max_slack_hops:
                        slack_pruned = True
                        continue
                    if bvcounts[nxt] >= opts.max_visits_per_node:
                        visit_cap_pruned = True
                        continue
                    bvcounts[nxt] += 1
                q.append(
                    (
                        nxt,
                        (*node_path, nxt),
                        (*edge_path, pe.edge_id),
                        (*edge_types, pe.edge_type),
                        (*statuses, pe.status),
                        (*missings, pe.missing_inputs),
                        (*blockers, pe.blocking_controls),
                        (*rationales, pe.rationale),
                    )
                )

        if q:
            active_entries.append(start)

    any_remaining = any(bool(q) for q in entry_queues.values())
    search_complete = (
        termination_reason == "exhausted"
        and not any_remaining
        and not depth_pruned
        and not slack_pruned
        and not visit_cap_pruned
    )

    warnings: list[str] = []
    if termination_reason == "expansion_budget_exhausted":
        warnings.append(
            f"Osiągnięto budżet rozwinięć wyszukiwania (max_expansions={opts.max_expansions}); "
            "ranking dotyczy wyłącznie ocenionego podzbioru kandydatów, nie globalnego optimum."
        )
    elif termination_reason == "candidate_limit_reached":
        warnings.append(
            f"Osiągnięto limit liczby kandydatów (max_candidates={opts.max_candidates}); "
            "ranking dotyczy ocenionych kandydatów."
        )
    elif termination_reason == "time_limit_reached":
        warnings.append(
            f"Przerwano wyszukiwanie po przekroczeniu limitu czasu ({opts.max_wall_time_ms} ms)."
        )
    elif termination_reason == "memory_limit_reached":
        warnings.append(
            f"Przerwano wyszukiwanie po osiągnięciu limitu pamięci ({opts.max_memory_mb} MB)."
        )
    if depth_pruned:
        warnings.append(f"Część gałęzi została przycięta na limicie głębokości max_depth={opts.max_depth}.")
    if slack_pruned:
        warnings.append(
            f"Część alternatywnych ścieżek została pominięta przez limit odchylenia max_slack_hops={opts.max_slack_hops}."
        )
    if visit_cap_pruned:
        warnings.append(
            f"Część ścieżek została ograniczona przez limit odwiedzin węzła max_visits_per_node={opts.max_visits_per_node}."
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return CandidateSearchResult(
        candidates=tuple(candidates),
        expansions=expansions,
        search_complete=search_complete,
        termination_reason=termination_reason,
        depth_pruned=depth_pruned,
        slack_pruned=slack_pruned,
        visit_cap_pruned=visit_cap_pruned,
        entry_coverage=entry_coverage,
        wall_time_ms=elapsed_ms,
        warnings=tuple(warnings),
    )
