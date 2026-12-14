"""Extensible criterion registry supporting multiple simulation domains."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from app.domain.sim_engine.ranking.criteria import BUILTIN_ATTACK_PATH_CRITERIA
from app.domain.sim_engine.ranking.models import CriterionCategory, CriterionDefinition


class UnknownCriterionError(ValueError):
    """Raised when a requested criterion ID is not registered."""


class CriterionRegistry:
    """Thread-safe-by-immutability-after-init registry of ranking criteria."""

    def __init__(self, initial: Iterable[CriterionDefinition] = ()) -> None:
        self._criteria: dict[str, CriterionDefinition] = {}
        for defn in initial:
            self.register(defn)

    def register(self, defn: CriterionDefinition, *, overwrite: bool = False) -> None:
        if defn.id in self._criteria and not overwrite:
            raise ValueError(f"Criterion '{defn.id}' is already registered.")
        self._criteria[defn.id] = defn

    def get(self, criterion_id: str) -> CriterionDefinition:
        try:
            return self._criteria[criterion_id]
        except KeyError as exc:
            raise UnknownCriterionError(
                f"Unknown ranking criterion '{criterion_id}'. Available criteria: {', '.join(sorted(self._criteria))}."
            ) from exc

    def has(self, criterion_id: str) -> bool:
        return criterion_id in self._criteria

    def list_all(self, *, domain: str | None = None) -> tuple[CriterionDefinition, ...]:
        items = list(self._criteria.values())
        if domain is not None:
            items = [c for c in items if domain in c.supported_domains]
        return tuple(items)

    def list_ids(self, *, domain: str | None = None) -> tuple[str, ...]:
        return tuple(c.id for c in self.list_all(domain=domain))

    def list_by_category(self, *, domain: str | None = None) -> dict[CriterionCategory, tuple[CriterionDefinition, ...]]:
        grouped: dict[CriterionCategory, list[CriterionDefinition]] = defaultdict(list)
        for defn in self.list_all(domain=domain):
            grouped[defn.category].append(defn)
        return {cat: tuple(vals) for cat, vals in grouped.items()}

    def validate_ids(self, criterion_ids: Iterable[str], *, domain: str | None = None) -> tuple[str, ...]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in criterion_ids:
            cid = str(raw).strip()
            if not cid:
                raise UnknownCriterionError("Criterion ID must be a non-empty string.")
            defn = self.get(cid)
            if domain is not None and domain not in defn.supported_domains:
                raise UnknownCriterionError(
                    f"Criterion '{cid}' is not supported for domain '{domain}'."
                )
            if cid not in seen:
                seen.add(cid)
                out.append(cid)
        return tuple(out)

    def required_eval_stages(
        self,
        criterion_ids: Iterable[str],
        *,
        custom_weight_keys: Iterable[str] = (),
    ) -> frozenset[str]:
        """Compute minimal set of evaluation stages needed to satisfy selected criteria (lazy evaluation)."""
        stages: set[str] = {"topology"}
        all_ids = set(criterion_ids) | set(custom_weight_keys)
        for cid in all_ids:
            if not self.has(cid):
                continue
            defn = self.get(cid)
            stages.update(defn.required_eval_stages)
        return frozenset(stages)

    def detect_correlation_warnings(self, criterion_ids: Iterable[str]) -> tuple[str, ...]:
        """Identify potentially double-counted correlated criteria within a custom weight profile."""
        by_group: dict[str, list[str]] = defaultdict(list)
        for cid in criterion_ids:
            if not self.has(cid):
                continue
            grp = self.get(cid).correlation_group
            if grp:
                by_group[grp].append(cid)
        warnings: list[str] = []
        for grp, members in sorted(by_group.items()):
            if len(members) > 1:
                warnings.append(
                    f"Współwystępujące skorelowane kryteria w grupie '{grp}' ({', '.join(sorted(members))}): "
                    "możliwe podwójne uwzględnianie tych samych czynników ryzyka/konsekwencji."
                )
        return tuple(warnings)


DEFAULT_CRITERION_REGISTRY = CriterionRegistry(BUILTIN_ATTACK_PATH_CRITERIA)
