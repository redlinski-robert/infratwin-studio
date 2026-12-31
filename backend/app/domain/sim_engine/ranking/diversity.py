"""Jaccard-based path/scenario diversity filtering for Diverse Ranking mode."""
from __future__ import annotations

from typing import Sequence, TypeVar

T = TypeVar("T")


def jaccard_similarity(set_a: frozenset[str], set_b: frozenset[str]) -> float:
    """Compute Jaccard similarity in [0.0, 1.0] between two identifier sets."""
    if not set_a and not set_b:
        return 1.0
    union_len = len(set_a | set_b)
    if union_len == 0:
        return 0.0
    return len(set_a & set_b) / union_len


def combined_scenario_similarity(
    nodes_a: frozenset[str],
    edges_a: frozenset[str],
    nodes_b: frozenset[str],
    edges_b: frozenset[str],
    *,
    node_weight: float = 0.5,
    edge_weight: float = 0.5,
) -> float:
    """Weighted Jaccard similarity over both component sets and relationship sets.

    When neither path has edges (0-hop direct entry==target), falls back cleanly to node Jaccard.
    """
    node_sim = jaccard_similarity(nodes_a, nodes_b)
    if not edges_a and not edges_b:
        return round(node_sim, 4)
    edge_sim = jaccard_similarity(edges_a, edges_b)
    total_w = node_weight + edge_weight
    if total_w <= 0.0:
        return round(node_sim, 4)
    return round((node_weight * node_sim + edge_weight * edge_sim) / total_w, 4)


def select_diverse_entries(
    sorted_ids: Sequence[str],
    features_by_id: dict[str, tuple[frozenset[str], frozenset[str]]],
    *,
    top_k: int,
    max_similarity: float = 0.70,
) -> tuple[list[tuple[str, float | None]], int]:
    """Select up to top_k diverse scenarios preserving strict primary ordering among accepted items.

    Returns ([(item_id, max_sim_to_higher_ranked_or_None), ...], filtered_count).
    Never silently disguises diverse selection as strict Top-K; callers must mark ranking_mode='diverse'.
    """
    if top_k <= 0 or not sorted_ids:
        return [], 0

    selected: list[tuple[str, float | None]] = []
    selected_features: list[tuple[frozenset[str], frozenset[str]]] = []
    filtered_count = 0

    for item_id in sorted_ids:
        if len(selected) >= top_k:
            break
        cur_nodes, cur_edges = features_by_id.get(item_id, (frozenset(), frozenset()))
        if not selected_features:
            selected.append((item_id, None))
            selected_features.append((cur_nodes, cur_edges))
            continue

        max_sim = max(
            combined_scenario_similarity(cur_nodes, cur_edges, prev_n, prev_e)
            for prev_n, prev_e in selected_features
        )
        if max_sim <= max_similarity + 1e-9:
            selected.append((item_id, round(max_sim, 4)))
            selected_features.append((cur_nodes, cur_edges))
        else:
            filtered_count += 1

    return selected, filtered_count
