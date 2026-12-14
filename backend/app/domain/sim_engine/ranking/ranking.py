"""Generic multi-criteria ranking engine with independent Top-K, custom weights, diversity, and Pareto hooks."""
from __future__ import annotations

from typing import Any, Iterable, Sequence

from app.domain.sim_engine.ranking.diversity import select_diverse_entries
from app.domain.sim_engine.ranking.models import (
    CriterionAvailabilityReport,
    CriterionAvailabilityStatus,
    CriterionRankingResult,
    CustomWeightConfig,
    MissingDataPolicy,
    MultiCriteriaRankingOutput,
    OptimizationDirection,
    RankableItem,
    RankedEntry,
    ScoreContribution,
)
from app.domain.sim_engine.ranking.normalization import (
    NormalizedCriterionScale,
    normalize_criterion_values,
    validate_and_normalize_weights,
)
from app.domain.sim_engine.ranking.registry import DEFAULT_CRITERION_REGISTRY, CriterionRegistry

# Orthogonal 4-pillar definition for `overall_risk` (prevents double counting of correlated criteria).
_OVERALL_RISK_PILLARS: tuple[tuple[str, float, tuple[str, ...]], ...] = (
    ("exposure", 0.35, ("residual_risk", "modelled_success_score")),
    ("operational_consequence", 0.25, ("availability_impact", "blast_radius")),
    ("data_business_consequence", 0.25, ("confidentiality_impact", "business_impact", "worst_case_financial_loss")),
    ("topological_ease", 0.15, ("shortest_path",)),
)


class MultiCriteriaRanker:
    """Domain-agnostic ranker producing independent Top-K lists per criterion over shared scenario items."""

    def __init__(self, registry: CriterionRegistry = DEFAULT_CRITERION_REGISTRY) -> None:
        self.registry = registry

    def _collect_raw_values(
        self,
        items: Sequence[RankableItem],
        criterion_id: str,
    ) -> dict[str, float]:
        out: dict[str, float] = {}
        for item in items:
            mv = item.metrics.get(criterion_id)
            if mv is not None and mv.is_available and mv.value is not None:
                out[item.item_id] = float(mv.value)
        return out

    def _compute_composite_scores(
        self,
        *,
        composite_id: str,
        items: Sequence[RankableItem],
        raw_weights: dict[str, float],
        normalized_weights: dict[str, float],
        missing_policy: MissingDataPolicy,
        min_weight_coverage: float,
    ) -> tuple[
        dict[str, tuple[float, tuple[ScoreContribution, ...], str]],
        tuple[str, ...],
        tuple[str, ...],
        int,
    ]:
        """Compute composite scores (0..100) + per-criterion contributions without mutating items."""
        scales: dict[str, NormalizedCriterionScale] = {}
        norm_notes: list[str] = []
        warnings: list[str] = []

        for cid, norm_w in normalized_weights.items():
            if norm_w <= 0.0:
                continue
            defn = self.registry.get(cid)
            raw_vals = self._collect_raw_values(items, cid)
            scale = normalize_criterion_values(defn, raw_vals)
            scales[cid] = scale
            if scale.note:
                norm_notes.append(scale.note)

        scores: dict[str, tuple[float, tuple[ScoreContribution, ...], str]] = {}
        excluded_missing = 0

        for item in items:
            available_weight = 0.0
            missing_cids: list[str] = []
            for cid, norm_w in normalized_weights.items():
                if norm_w <= 0.0:
                    continue
                if item.item_id in scales[cid].values:
                    available_weight += norm_w
                else:
                    missing_cids.append(cid)

            if available_weight <= 0.0:
                excluded_missing += 1
                continue

            if missing_cids and missing_policy == MissingDataPolicy.EXCLUDE_INCOMPLETE:
                excluded_missing += 1
                continue

            if available_weight + 1e-9 < min_weight_coverage:
                excluded_missing += 1
                continue

            contributions: list[ScoreContribution] = []
            weighted_sum = 0.0

            for cid in sorted(normalized_weights.keys()):
                norm_w = normalized_weights[cid]
                raw_w = raw_weights.get(cid, norm_w)
                if norm_w <= 0.0:
                    continue
                defn = self.registry.get(cid)
                scale = scales[cid]
                mv = item.metrics.get(cid)
                if item.item_id in scale.values and mv is not None and mv.value is not None:
                    norm_v = scale.values[item.item_id]
                    if missing_policy == MissingDataPolicy.RENORMALIZE_AVAILABLE:
                        eff_w = norm_w / available_weight
                    else:
                        # PENALIZE_MISSING keeps original normalized weight without renormalization:
                        # missing weight forms an uncompensated gap reducing the maximum achievable score.
                        eff_w = norm_w
                    contrib_pts = round(norm_v * eff_w * 100.0, 4)
                    weighted_sum += contrib_pts
                    contributions.append(
                        ScoreContribution(
                            criterion_id=cid,
                            raw_value=float(mv.value),
                            unit=defn.unit,
                            direction=defn.direction,
                            normalized_value=norm_v,
                            raw_weight=raw_w,
                            normalized_weight=norm_w,
                            effective_weight=round(eff_w, 6),
                            weighted_contribution=contrib_pts,
                            normalization_method=scale.strategy_used,
                            snapshot_comparable=scale.snapshot_comparable,
                            missing=False,
                        )
                    )
                else:
                    miss_reason = (
                        mv.unavailable_reason
                        if mv is not None and mv.unavailable_reason
                        else f"Brak danych dla kryterium '{cid}'."
                    )
                    contributions.append(
                        ScoreContribution(
                            criterion_id=cid,
                            raw_value=None,
                            unit=defn.unit,
                            direction=defn.direction,
                            normalized_value=None,
                            raw_weight=raw_w,
                            normalized_weight=norm_w,
                            effective_weight=0.0,
                            weighted_contribution=None,
                            normalization_method=scale.strategy_used,
                            snapshot_comparable=scale.snapshot_comparable,
                            missing=True,
                            missing_reason=miss_reason,
                        )
                    )

            eval_status = item.evaluation_status
            if missing_cids:
                eval_status = "partial_missing_inputs"
            scores[item.item_id] = (round(min(100.0, max(0.0, weighted_sum)), 2), tuple(contributions), eval_status)

        if excluded_missing > 0:
            warnings.append(
                f"Wykluczono {excluded_missing} ścieżek z rankingu '{composite_id}' z powodu brakujących danych "
                f"(polityka: {missing_policy.value}, minimalne pokrycie wag: {int(round(min_weight_coverage * 100))}%)."
            )
        if missing_policy == MissingDataPolicy.PENALIZE_MISSING and any(
            any(c.missing for c in contribs) for _val, contribs, _st in scores.values()
        ):
            warnings.append(
                f"Polityka 'penalize_missing' dla '{composite_id}' pozostawia niekompensowaną lukę wagową "
                "(obniża maksymalny możliwy wynik ścieżki o sumę wag brakujących kryteriów zamiast renormalizować)."
            )

        return scores, tuple(dict.fromkeys(norm_notes)), tuple(dict.fromkeys(warnings)), excluded_missing

    def _compute_overall_risk(
        self,
        items: Sequence[RankableItem],
    ) -> tuple[
        dict[str, tuple[float, tuple[ScoreContribution, ...], str]],
        tuple[str, ...],
        tuple[str, ...],
        int,
        str | None,
    ]:
        """Select one available orthogonal representative per pillar for `overall_risk` without double counting."""
        chosen: dict[str, float] = {}
        for _pillar_name, weight, candidates in _OVERALL_RISK_PILLARS:
            for cid in candidates:
                if self._collect_raw_values(items, cid):
                    chosen[cid] = weight
                    break

        if len(chosen) < 2:
            return (
                {},
                (),
                (),
                len(items),
                "Kryterium overall_risk wymaga co najmniej 2 dostępnych ortogonalnych filarów metryk.",
            )

        total_w = sum(chosen.values())
        norm_w = {cid: round(w / total_w, 6) for cid, w in sorted(chosen.items())}
        pos_keys = [k for k, v in norm_w.items() if v > 0.0]
        if pos_keys:
            largest_k = max(pos_keys, key=lambda k: (norm_w[k], k))
            drift = round(1.0 - sum(norm_w.values()), 6)
            if abs(drift) > 0.0:
                norm_w[largest_k] = round(norm_w[largest_k] + drift, 6)
        scores, norm_notes, warnings, excluded = self._compute_composite_scores(
            composite_id="overall_risk",
            items=items,
            raw_weights=chosen,
            normalized_weights=norm_w,
            missing_policy=MissingDataPolicy.RENORMALIZE_AVAILABLE,
            min_weight_coverage=0.5,
        )
        return scores, norm_notes, warnings, excluded, None

    def build_availability_catalog(
        self,
        items: Sequence[RankableItem],
        *,
        domain: str = "attack_path",
        selected_criteria: frozenset[str] = frozenset(),
        evaluated_stages: frozenset[str] | None = None,
        custom_weights: CustomWeightConfig | None = None,
        overall_risk_available_count: int | None = None,
        overall_risk_unavailable_reason: str | None = None,
        custom_available_count: int | None = None,
        custom_unavailable_reason: str | None = None,
        global_unavailable_reasons: dict[str, str] | None = None,
    ) -> tuple[CriterionAvailabilityReport, ...]:
        """Build complete catalog availability report across all registered criteria for this domain.

        Distinguishes genuinely `unavailable` criteria (missing required domain data or unsupported model)
        from `not_evaluated` criteria whose lazy evaluation stage was skipped because the user did not select them.
        """
        total = len(items)
        reports: list[CriterionAvailabilityReport] = []
        global_reasons = global_unavailable_reasons or {}

        for defn in self.registry.list_all(domain=domain):
            if defn.id == "overall_risk":
                if "overall_risk" not in selected_criteria:
                    avail_cnt = 0
                    if total == 0:
                        status = CriterionAvailabilityStatus.UNAVAILABLE
                        reason: str | None = "Brak kandydatów ścieżek do oceny."
                    else:
                        status = CriterionAvailabilityStatus.NOT_EVALUATED
                        reason = (
                            "Kryterium złożone nie zostało jeszcze wybrane (leniwa ewaluacja — "
                            "zaznacz i przelicz, aby obliczyć)."
                        )
                else:
                    avail_cnt = overall_risk_available_count or 0
                    reason = overall_risk_unavailable_reason
                    if total == 0:
                        status = CriterionAvailabilityStatus.UNAVAILABLE
                        reason = reason or "Brak kandydatów ścieżek do oceny."
                    elif avail_cnt == 0:
                        status = CriterionAvailabilityStatus.UNAVAILABLE
                    elif avail_cnt < total:
                        status = CriterionAvailabilityStatus.PARTIALLY_AVAILABLE
                    else:
                        status = CriterionAvailabilityStatus.AVAILABLE
            elif defn.id == "custom_weighted_score":
                if custom_weights is None:
                    avail_cnt = 0
                    status = CriterionAvailabilityStatus.NOT_EVALUATED
                    reason = "Skonfiguruj własne wagi (custom_weights), aby uruchomić ten ranking."
                else:
                    avail_cnt = custom_available_count or 0
                    reason = custom_unavailable_reason
                    if total == 0 or avail_cnt == 0:
                        status = CriterionAvailabilityStatus.UNAVAILABLE
                        reason = reason or "Brak ścieżek spełniających wymagania danych dla wybranych wag."
                    elif avail_cnt < total:
                        status = CriterionAvailabilityStatus.PARTIALLY_AVAILABLE
                    else:
                        status = CriterionAvailabilityStatus.AVAILABLE
            else:
                global_reason = global_reasons.get(defn.id)
                avail_cnt = 0
                evaluated_cnt = 0
                sample_reason: str | None = global_reason
                for item in items:
                    mv = item.metrics.get(defn.id)
                    if mv is not None:
                        evaluated_cnt += 1
                        if mv.is_available:
                            avail_cnt += 1
                        elif sample_reason is None and mv.unavailable_reason:
                            sample_reason = mv.unavailable_reason

                stages_skipped = (
                    evaluated_stages is not None
                    and bool(defn.required_eval_stages)
                    and not set(defn.required_eval_stages).issubset(evaluated_stages)
                )
                was_requested = defn.id in selected_criteria or (
                    custom_weights is not None and defn.id in custom_weights.weights
                )

                if global_reason is not None:
                    status = CriterionAvailabilityStatus.UNAVAILABLE
                    reason = global_reason
                elif total == 0:
                    status = CriterionAvailabilityStatus.UNAVAILABLE
                    reason = sample_reason or "Brak kandydatów ścieżek do oceny."
                elif evaluated_cnt == 0 and (stages_skipped or not was_requested):
                    status = CriterionAvailabilityStatus.NOT_EVALUATED
                    reason = (
                        "Kryterium nie zostało jeszcze wybrane (leniwa ewaluacja — "
                        "zaznacz i przelicz, aby obliczyć)."
                    )
                elif avail_cnt == 0:
                    status = CriterionAvailabilityStatus.UNAVAILABLE
                    reason = sample_reason or (
                        f"Brak wymaganych danych dla kryterium '{defn.id}' "
                        f"({', '.join(defn.required_inputs)})."
                    )
                elif avail_cnt < total:
                    status = CriterionAvailabilityStatus.PARTIALLY_AVAILABLE
                    reason = sample_reason
                else:
                    status = CriterionAvailabilityStatus.AVAILABLE
                    reason = None

            reports.append(
                CriterionAvailabilityReport(
                    criterion_id=defn.id,
                    name=defn.name,
                    name_en=defn.name_en,
                    description=defn.description,
                    description_en=defn.description_en,
                    category=defn.category,
                    unit=defn.unit,
                    direction=defn.direction,
                    status=status,
                    available_count=avail_cnt,
                    total_candidates=total,
                    reason=reason,
                    required_inputs=defn.required_inputs,
                    provider_module=defn.provider_module,
                    evaluation_method=defn.evaluation_method,
                    methodology=defn.methodology,
                    limitations=defn.limitations,
                    is_composite=defn.is_composite,
                    correlation_group=defn.correlation_group,
                )
            )
        return tuple(reports)

    def rank(
        self,
        items: Sequence[RankableItem],
        *,
        selected_criteria: Iterable[str],
        top_k: int = 5,
        domain: str = "attack_path",
        custom_weights: CustomWeightConfig | None = None,
        diversity_enabled: bool = False,
        diversity_max_similarity: float = 0.70,
        global_unavailable_reasons: dict[str, str] | None = None,
        evaluated_stages: frozenset[str] | None = None,
    ) -> MultiCriteriaRankingOutput:
        """Independently rank shared scenarios across all selected criteria with deterministic tie-breaking."""
        validated_criteria = self.registry.validate_ids(selected_criteria, domain=domain)
        if custom_weights is not None and "custom_weighted_score" not in validated_criteria:
            validated_criteria = (*validated_criteria, "custom_weighted_score")

        item_by_id = {it.item_id: it for it in items}
        features_by_id = {
            it.item_id: (frozenset(it.feature_nodes), frozenset(it.feature_edges))
            for it in items
        }

        global_warnings: list[str] = []
        ranking_mode: str = "diverse" if diversity_enabled else "strict"

        # Precompute composite scores strictly ONLY when requested (lazy evaluation)
        overall_scores: dict[str, tuple[float, tuple[ScoreContribution, ...], str]] = {}
        overall_norm_notes: tuple[str, ...] = ()
        overall_warnings: tuple[str, ...] = ()
        overall_excluded = 0
        overall_unavail_reason: str | None = None
        if "overall_risk" in validated_criteria:
            overall_scores, overall_norm_notes, overall_warnings, overall_excluded, overall_unavail_reason = (
                self._compute_overall_risk(items)
            )

        custom_scores: dict[str, tuple[float, tuple[ScoreContribution, ...], str]] = {}
        custom_norm_notes: tuple[str, ...] = ()
        custom_warnings: tuple[str, ...] = ()
        custom_excluded = 0
        custom_unavail_reason: str | None = None
        custom_weight_summary: dict[str, Any] | None = None

        if custom_weights is not None:
            norm_weights, corr_warnings = validate_and_normalize_weights(
                custom_weights.weights, self.registry, domain=domain
            )
            custom_scores, custom_norm_notes, c_warns, custom_excluded = self._compute_composite_scores(
                composite_id="custom_weighted_score",
                items=items,
                raw_weights=custom_weights.weights,
                normalized_weights=norm_weights,
                missing_policy=custom_weights.missing_data_policy,
                min_weight_coverage=custom_weights.min_weight_coverage,
            )
            custom_warnings = tuple(dict.fromkeys((*corr_warnings, *c_warns)))
            global_warnings.extend(corr_warnings)
            if not custom_scores:
                custom_unavail_reason = (
                    "Żadna ścieżka nie posiada wystarczającego pokrycia dostępnych metryk dla skonfigurowanych wag."
                )
            custom_weight_summary = {
                "name": custom_weights.name,
                "raw_weights": {k: float(v) for k, v in sorted(custom_weights.weights.items())},
                "normalized_weights": norm_weights,
                "missing_data_policy": custom_weights.missing_data_policy.value,
                "min_weight_coverage": custom_weights.min_weight_coverage,
                "correlation_warnings": list(corr_warnings),
                "normalization_notes": list(custom_norm_notes),
            }

        rankings: dict[str, CriterionRankingResult] = {}

        for cid in validated_criteria:
            defn = self.registry.get(cid)
            eligible: list[tuple[str, float, str, str, tuple[ScoreContribution, ...]]] = []
            excluded_missing = 0
            norm_notes: tuple[str, ...] = ()
            crit_warnings: list[str] = []
            unavail_reason: str | None = (global_unavailable_reasons or {}).get(cid)

            if cid == "overall_risk":
                norm_notes = overall_norm_notes
                crit_warnings.extend(overall_warnings)
                excluded_missing = overall_excluded
                unavail_reason = overall_unavail_reason
                for item_id, (val, contribs, eval_st) in overall_scores.items():
                    eligible.append((item_id, val, eval_st, "composite_weighted", contribs))
            elif cid == "custom_weighted_score":
                if custom_weights is None:
                    unavail_reason = "Brak konfiguracji własnych wag (custom_weights) w żądaniu analizy."
                    excluded_missing = len(items)
                else:
                    norm_notes = custom_norm_notes
                    crit_warnings.extend(custom_warnings)
                    excluded_missing = custom_excluded
                    unavail_reason = custom_unavail_reason
                    for item_id, (val, contribs, eval_st) in custom_scores.items():
                        eligible.append((item_id, val, eval_st, "composite_weighted", contribs))
            else:
                for it in items:
                    mv = it.metrics.get(cid)
                    if mv is not None and mv.is_available and mv.value is not None:
                        eligible.append((it.item_id, float(mv.value), it.evaluation_status, mv.evaluation_method, ()))
                    else:
                        excluded_missing += 1
                        if unavail_reason is None and mv is not None and mv.unavailable_reason:
                            unavail_reason = mv.unavailable_reason

            if not items:
                availability = CriterionAvailabilityStatus.UNAVAILABLE
                unavail_reason = unavail_reason or "Brak kandydatów ścieżek do oceny."
            elif not eligible:
                availability = CriterionAvailabilityStatus.UNAVAILABLE
                unavail_reason = unavail_reason or (
                    f"Brak dostępnych wartości dla kryterium '{cid}' (wymagane dane: {', '.join(defn.required_inputs)})."
                )
            elif excluded_missing > 0:
                availability = CriterionAvailabilityStatus.PARTIALLY_AVAILABLE
            else:
                availability = CriterionAvailabilityStatus.AVAILABLE

            # Deterministic sorting with explicit criterion-independent tie-breakers:
            # 1) Primary metric (asc for MINIMIZE, desc for MAXIMIZE)
            # 2) Shorter hop_count first (structural simplicity, independent of other criteria)
            # 3) Lexicographical item_id (guaranteed total order, permutation-invariant)
            minimize = defn.direction == OptimizationDirection.MINIMIZE
            eligible.sort(
                key=lambda row: (
                    row[1] if minimize else -row[1],
                    item_by_id[row[0]].hop_count,
                    row[0],
                )
            )

            eligible_map = {row[0]: row for row in eligible}
            filtered_diversity = 0
            if diversity_enabled:
                selected_pairs, filtered_diversity = select_diverse_entries(
                    [row[0] for row in eligible],
                    features_by_id,
                    top_k=top_k,
                    max_similarity=diversity_max_similarity,
                )
                if filtered_diversity > 0:
                    crit_warnings.append(
                        f"Tryb Diverse Ranking (Jaccard <= {diversity_max_similarity:.2f}): "
                        f"pominięto {filtered_diversity} zbliżonych wariantów ścieżek."
                    )
            else:
                selected_pairs = [(row[0], None) for row in eligible[:top_k]]

            ranked_entries: list[RankedEntry] = []
            for idx, (item_id, sim_val) in enumerate(selected_pairs, start=1):
                _, val, eval_st, eval_method, contribs = eligible_map[item_id]
                tie_note: str | None = None
                if idx > 1:
                    prev_val = ranked_entries[-1].value
                    if abs(val - prev_val) <= 1e-9:
                        tie_note = "hop_count_asc, path_id_asc"
                dir_lbl = "MIN" if minimize else "MAX"
                rationale = f"Pozycja #{idx} wg {defn.name} ({dir_lbl}): {val:g} {defn.unit}"
                if tie_note:
                    rationale += " (remis rozstrzygnięty deterministycznie wg liczby przejść i ID)"
                if diversity_enabled and sim_val is not None:
                    rationale += f" · maks. podobieństwo Jaccard={sim_val:.2f}"

                ranked_entries.append(
                    RankedEntry(
                        path_id=item_id,
                        rank=idx,
                        criterion_id=cid,
                        value=val,
                        unit=defn.unit,
                        direction=defn.direction,
                        evaluation_status=eval_st,
                        evaluation_method=eval_method,  # type: ignore[arg-type]
                        ranking_mode="diverse" if diversity_enabled else "strict",
                        rationale=rationale,
                        tie_breaker_used=tie_note,
                        diversity_similarity_to_higher=sim_val,
                        contributions=contribs,
                    )
                )

            rankings[cid] = CriterionRankingResult(
                criterion_id=cid,
                criterion_name=custom_weights.name if (cid == "custom_weighted_score" and custom_weights) else defn.name,
                criterion_name_en=custom_weights.name if (cid == "custom_weighted_score" and custom_weights) else defn.name_en,
                category=defn.category,
                direction=defn.direction,
                unit=defn.unit,
                availability=availability,
                unavailable_reason=unavail_reason if availability == CriterionAvailabilityStatus.UNAVAILABLE else None,
                ranking_mode="diverse" if diversity_enabled else "strict",
                diversity_max_similarity=diversity_max_similarity if diversity_enabled else None,
                top_k_requested=top_k,
                total_eligible=len(eligible),
                excluded_missing_count=excluded_missing,
                filtered_by_diversity_count=filtered_diversity,
                items=tuple(ranked_entries),
                normalization_notes=norm_notes,
                warnings=tuple(dict.fromkeys(crit_warnings)),
                methodology=defn.methodology,
                limitations=defn.limitations,
            )

        catalog = self.build_availability_catalog(
            items,
            domain=domain,
            selected_criteria=frozenset(validated_criteria),
            evaluated_stages=evaluated_stages,
            custom_weights=custom_weights,
            overall_risk_available_count=len(overall_scores),
            overall_risk_unavailable_reason=overall_unavail_reason,
            custom_available_count=len(custom_scores),
            custom_unavailable_reason=custom_unavail_reason,
            global_unavailable_reasons=global_unavailable_reasons,
        )

        return MultiCriteriaRankingOutput(
            selected_criteria=validated_criteria,
            top_k=top_k,
            ranking_mode=ranking_mode,  # type: ignore[arg-type]
            diversity_max_similarity=diversity_max_similarity if diversity_enabled else None,
            rankings=rankings,
            criteria_catalog=catalog,
            custom_weight_summary=custom_weight_summary,
            warnings=tuple(dict.fromkeys(global_warnings)),
        )


def extract_pareto_front(
    items: Sequence[RankableItem],
    criterion_ids: Sequence[str],
    registry: CriterionRegistry = DEFAULT_CRITERION_REGISTRY,
) -> tuple[str, ...]:
    """Future-ready non-dominated Pareto front extractor across multiple criteria (Section 9)."""
    defs = [registry.get(cid) for cid in criterion_ids]
    vectors: list[tuple[str, tuple[float, ...]]] = []
    for it in items:
        vec: list[float] = []
        complete = True
        for defn in defs:
            mv = it.metrics.get(defn.id)
            if mv is None or not mv.is_available or mv.value is None:
                complete = False
                break
            # Orient so larger is always better for dominance check
            vec.append(-float(mv.value) if defn.direction == OptimizationDirection.MINIMIZE else float(mv.value))
        if complete:
            vectors.append((it.item_id, tuple(vec)))

    front: list[str] = []
    for idx_a, (id_a, vec_a) in enumerate(vectors):
        dominated = False
        for idx_b, (_id_b, vec_b) in enumerate(vectors):
            if idx_a == idx_b:
                continue
            if all(b >= a for a, b in zip(vec_a, vec_b, strict=True)) and any(
                b > a for a, b in zip(vec_a, vec_b, strict=True)
            ):
                dominated = True
                break
        if not dominated:
            front.append(id_a)
    return tuple(sorted(front))
