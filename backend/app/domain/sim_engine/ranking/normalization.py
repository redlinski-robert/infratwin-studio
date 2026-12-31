"""Metric normalization, direction orientation, and custom weight validation/normalization."""
from __future__ import annotations

import math
from dataclasses import dataclass

from app.domain.sim_engine.ranking.models import (
    CriterionDefinition,
    NormalizationStrategy,
    OptimizationDirection,
)
from app.domain.sim_engine.ranking.registry import CriterionRegistry, UnknownCriterionError


class InvalidWeightConfigError(ValueError):
    """Raised when custom weights violate domain, finiteness, positivity, or registry rules."""


@dataclass(frozen=True)
class NormalizedCriterionScale:
    criterion_id: str
    values: dict[str, float]
    strategy_used: str
    snapshot_comparable: bool
    note: str | None = None


def validate_and_normalize_weights(
    raw_weights: dict[str, float],
    registry: CriterionRegistry,
    *,
    domain: str | None = "attack_path",
    disallow_composite: bool = True,
) -> tuple[dict[str, float], tuple[str, ...]]:
    """Strictly validate custom weights against CriterionRegistry and normalize to sum == 1.0."""
    if not isinstance(raw_weights, dict) or not raw_weights:
        raise InvalidWeightConfigError("custom_weights.weights must be a non-empty mapping of criterion_id -> weight.")

    cleaned: dict[str, float] = {}
    for raw_key, raw_val in raw_weights.items():
        cid = str(raw_key).strip()
        if not cid:
            raise InvalidWeightConfigError("Criterion ID in weights must be non-empty.")
        try:
            defn = registry.get(cid)
        except UnknownCriterionError as exc:
            raise InvalidWeightConfigError(str(exc)) from exc
        if domain is not None and domain not in defn.supported_domains:
            raise InvalidWeightConfigError(f"Criterion '{cid}' is not supported for domain '{domain}'.")
        if disallow_composite and defn.is_composite:
            raise InvalidWeightConfigError(
                f"Composite criterion '{cid}' cannot be nested inside custom_weights to prevent circular/double weighting."
            )
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise InvalidWeightConfigError(f"Weight for '{cid}' must be a finite number.")
        fval = float(raw_val)
        if not math.isfinite(fval):
            raise InvalidWeightConfigError(f"Weight for '{cid}' must be finite (no NaN/Infinity).")
        if fval < 0.0:
            raise InvalidWeightConfigError(f"Weight for '{cid}' must be >= 0 (got {fval}).")
        cleaned[cid] = fval

    total = sum(cleaned.values())
    if total <= 0.0:
        raise InvalidWeightConfigError("At least one weight in custom_weights.weights must be strictly > 0.")

    # Drop exact-zero weights after validation? Keep them with normalized_weight=0.0 only if caller passed them,
    # or retain sorted keys deterministically for transparent reporting.
    normalized = {cid: round(val / total, 6) for cid, val in sorted(cleaned.items())}
    # Correct floating rounding drift on the largest positive weight so sum is exact 1.000000
    pos_keys = [k for k, v in normalized.items() if v > 0.0]
    if pos_keys:
        largest_k = max(pos_keys, key=lambda k: (normalized[k], k))
        drift = round(1.0 - sum(normalized.values()), 6)
        if abs(drift) > 0.0:
            normalized[largest_k] = round(normalized[largest_k] + drift, 6)

    active_ids = [cid for cid, w in cleaned.items() if w > 0.0]
    warnings = registry.detect_correlation_warnings(active_ids)
    return normalized, warnings


def normalize_criterion_values(
    defn: CriterionDefinition,
    raw_values: dict[str, float],
) -> NormalizedCriterionScale:
    """Normalize finite numeric values to [0.0, 1.0] oriented so higher == better per defn.direction.

    Explicitly records whether the resulting normalized scale is comparable across snapshots
    (FIXED_BOUNDS -> True; CANDIDATE_MIN_MAX / LOG_CANDIDATE_MIN_MAX -> False).
    """
    if not raw_values:
        return NormalizedCriterionScale(
            criterion_id=defn.id,
            values={},
            strategy_used=defn.normalization.value,
            snapshot_comparable=defn.normalization == NormalizationStrategy.FIXED_BOUNDS,
            note="Brak dostępnych wartości do normalizacji.",
        )

    minimize = defn.direction == OptimizationDirection.MINIMIZE

    if (
        defn.normalization == NormalizationStrategy.FIXED_BOUNDS
        and defn.fixed_min is not None
        and defn.fixed_max is not None
        and defn.fixed_max > defn.fixed_min
    ):
        span = defn.fixed_max - defn.fixed_min
        out: dict[str, float] = {}
        for item_id, val in raw_values.items():
            clamped = min(defn.fixed_max, max(defn.fixed_min, float(val)))
            ratio = (clamped - defn.fixed_min) / span
            oriented = (1.0 - ratio) if minimize else ratio
            out[item_id] = round(min(1.0, max(0.0, oriented)), 6)
        return NormalizedCriterionScale(
            criterion_id=defn.id,
            values=out,
            strategy_used=f"fixed_bounds[{defn.fixed_min:g}..{defn.fixed_max:g}]",
            snapshot_comparable=True,
            note=None,
        )

    # Candidate-relative normalization (min-max or log1p min-max for wide-range units like PLN / records)
    use_log = defn.normalization == NormalizationStrategy.LOG_CANDIDATE_MIN_MAX
    transformed: dict[str, float] = {}
    for item_id, val in raw_values.items():
        fv = float(val)
        transformed[item_id] = math.log1p(max(0.0, fv)) if use_log else fv

    min_v = min(transformed.values())
    max_v = max(transformed.values())
    span = max_v - min_v

    out = {}
    if span <= 1e-12:
        # All candidates share the exact same value on this criterion: assign neutral 0.5 without /0
        # so an undifferentiating metric does not artificially inflate composite scores to 100%.
        for item_id in raw_values:
            out[item_id] = 0.5
        note = (
            f"Kryterium '{defn.id}' ma identyczną wartość dla wszystkich ocenionych kandydatów "
            "(przypisano neutralną wartość znormalizowaną 0.5; wynik zależy od bieżącego zbioru kandydatów)."
        )
    else:
        for item_id, tv in transformed.items():
            ratio = (tv - min_v) / span
            oriented = (1.0 - ratio) if minimize else ratio
            out[item_id] = round(min(1.0, max(0.0, oriented)), 6)
        strat_lbl = "log1p min-max" if use_log else "min-max"
        note = (
            f"Normalizacja '{defn.id}' ({strat_lbl}) została wyliczona względem aktualnego zbioru "
            "kandydatów — wartości znormalizowane nie są bezpośrednio porównywalne między różnymi snapshotami."
        )

    return NormalizedCriterionScale(
        criterion_id=defn.id,
        values=out,
        strategy_used="log_candidate_min_max" if use_log else "candidate_min_max",
        snapshot_comparable=False,
        note=note,
    )
