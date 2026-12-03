"""Precomputed immutable graph and failure-domain indices for SimulationWorldState (INFRA-362 / INFRA-385).

Provides O(1) adjacency, PROTECTED_BY control lookup, component-type lookup, cached read-only
EvaluationContext relationship views, and O(deg_dom) shared failure-domain queries without
mutating or duplicating underlying SimulationWorldState snapshots.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
import threading
from typing import TYPE_CHECKING, Any, Iterable

if TYPE_CHECKING:
    from app.domain.sim_engine.effects import RelationshipSnapshot, SimulationWorldState
    from app.domain.sim_engine.resilience import FailureDomainSpec


class ReadOnlyDict(dict[str, Any]):
    """Read-only dict subclass preventing cache poisoning while preserving JSON/Pydantic/deepcopy compatibility (NEW-06)."""

    __slots__ = ()

    def _readonly(self, *_args: Any, **_kwargs: Any) -> Any:
        raise TypeError("'ReadOnlyDict' object does not support item mutation")

    __setitem__ = _readonly
    __delitem__ = _readonly
    pop = _readonly
    popitem = _readonly
    clear = _readonly
    update = _readonly
    setdefault = _readonly
    __ior__ = _readonly

    def copy(self) -> dict[str, Any]:
        return dict(self)

    def __copy__(self) -> dict[str, Any]:
        return dict(self)

    def __deepcopy__(self, memo: dict[int, Any]) -> dict[str, Any]:
        return {copy.deepcopy(k, memo): copy.deepcopy(v, memo) for k, v in self.items()}

    def __reduce__(self) -> tuple[Any, ...]:
        return (dict, (dict(self),))


def _freeze_read_only(obj: Any) -> Any:
    """Recursively wrap dicts/lists/tuples into read-only ReadOnlyDict/tuple views to prevent cache poisoning (REV-11/NEW-06)."""
    if isinstance(obj, ReadOnlyDict):
        return obj
    if isinstance(obj, Mapping):
        return ReadOnlyDict({k: _freeze_read_only(v) for k, v in obj.items()})
    if isinstance(obj, (list, tuple)):
        return tuple(_freeze_read_only(v) for v in obj)
    return obj


def _build_frozen_rel_eval_dict(rel: RelationshipSnapshot) -> ReadOnlyDict:
    return ReadOnlyDict(
        {
            "id": rel.relationship_id,
            "relationship_id": rel.relationship_id,
            "source_uid": rel.source_uid,
            "target_uid": rel.target_uid,
            "type_key": rel.type_key,
            "properties": _freeze_read_only(rel.properties),
        }
    )


@dataclass(slots=True, frozen=True)
class PreparedWorldIndex:
    """Compact read-only topology index attached lazily to SimulationWorldState."""

    idx_to_uid: tuple[str, ...]
    uid_to_idx: dict[str, int]
    outgoing_by_uid: dict[str, tuple[RelationshipSnapshot, ...]]
    incoming_by_uid: dict[str, tuple[RelationshipSnapshot, ...]]
    protected_by_uid: dict[str, tuple[RelationshipSnapshot, ...]]
    component_type_by_uid: dict[str, str]
    _outgoing_eval_cache: dict[str, tuple[Mapping[str, Any], ...]] = field(
        default_factory=dict, repr=False, compare=False, hash=False
    )
    _incoming_eval_cache: dict[str, tuple[Mapping[str, Any], ...]] = field(
        default_factory=dict, repr=False, compare=False, hash=False
    )
    _eval_cache_lock: threading.Lock = field(
        default_factory=threading.Lock, repr=False, compare=False, hash=False
    )

    def __deepcopy__(self, _memo: dict[int, Any]) -> PreparedWorldIndex:
        return self

    def outgoing(self, component_uid: str) -> tuple[RelationshipSnapshot, ...]:
        return self.outgoing_by_uid.get(component_uid, ())

    def incoming(self, component_uid: str) -> tuple[RelationshipSnapshot, ...]:
        return self.incoming_by_uid.get(component_uid, ())

    def protected_by(self, component_uid: str) -> tuple[RelationshipSnapshot, ...]:
        return self.protected_by_uid.get(component_uid, ())

    def outgoing_eval_dicts(self, component_uid: str) -> tuple[Mapping[str, Any], ...]:
        cached = self._outgoing_eval_cache.get(component_uid)
        if cached is not None:
            return cached
        rels = self.outgoing_by_uid.get(component_uid, ())
        built = tuple(_build_frozen_rel_eval_dict(r) for r in rels) if rels else ()
        with self._eval_cache_lock:
            existing = self._outgoing_eval_cache.get(component_uid)
            if existing is not None:
                return existing
            self._outgoing_eval_cache[component_uid] = built
        return built

    def incoming_eval_dicts(self, component_uid: str) -> tuple[Mapping[str, Any], ...]:
        cached = self._incoming_eval_cache.get(component_uid)
        if cached is not None:
            return cached
        rels = self.incoming_by_uid.get(component_uid, ())
        built = tuple(_build_frozen_rel_eval_dict(r) for r in rels) if rels else ()
        with self._eval_cache_lock:
            existing = self._incoming_eval_cache.get(component_uid)
            if existing is not None:
                return existing
            self._incoming_eval_cache[component_uid] = built
        return built


def build_world_index(world: SimulationWorldState) -> PreparedWorldIndex:
    """Build a PreparedWorldIndex in a single O(V + E) pass over a SimulationWorldState."""
    idx_to_uid = tuple(world.components.keys())
    uid_to_idx = {uid: i for i, uid in enumerate(idx_to_uid)}
    component_type_by_uid = {uid: snap.type_key for uid, snap in world.components.items()}

    out_lists: dict[str, list[RelationshipSnapshot]] = defaultdict(list)
    in_lists: dict[str, list[RelationshipSnapshot]] = defaultdict(list)
    prot_lists: dict[str, list[RelationshipSnapshot]] = defaultdict(list)

    for rel in world.relationships:
        out_lists[rel.source_uid].append(rel)
        in_lists[rel.target_uid].append(rel)
        if rel.type_key == "PROTECTED_BY":
            prot_lists[rel.source_uid].append(rel)

    return PreparedWorldIndex(
        idx_to_uid=idx_to_uid,
        uid_to_idx=uid_to_idx,
        outgoing_by_uid={k: tuple(v) for k, v in out_lists.items()},
        incoming_by_uid={k: tuple(v) for k, v in in_lists.items()},
        protected_by_uid={k: tuple(v) for k, v in prot_lists.items()},
        component_type_by_uid=component_type_by_uid,
    )


@dataclass(slots=True, frozen=True)
class FailureDomainIndex:
    """Precomputed failure-domain lookup index eliminating repeated derive_failure_domains() scans."""

    domains: tuple[FailureDomainSpec, ...]
    domains_by_id: dict[str, FailureDomainSpec]
    domains_by_uid: dict[str, tuple[FailureDomainSpec, ...]]
    domains_by_provider_uid: dict[str, tuple[FailureDomainSpec, ...]]
    domain_order_rank: dict[tuple[str, str], int]

    @classmethod
    def from_domains(
        cls,
        domains: Iterable[FailureDomainSpec],
        component_uids: set[str] | frozenset[str] | dict[str, Any],
    ) -> FailureDomainIndex:
        dom_tuple = tuple(domains)
        by_id: dict[str, FailureDomainSpec] = {}
        by_uid_lists: dict[str, list[FailureDomainSpec]] = defaultdict(list)
        by_provider_lists: dict[str, list[FailureDomainSpec]] = defaultdict(list)
        order_rank: dict[tuple[str, str], int] = {}

        for rank_idx, dom in enumerate(dom_tuple):
            by_id[dom.domain_id] = dom
            order_rank[(dom.domain_id, dom.kind.value)] = rank_idx
            for uid in dom.member_component_uids:
                by_uid_lists[uid].append(dom)
            parts = dom.domain_id.split(".", 2)
            if len(parts) == 3 and parts[0] == "fd" and parts[2] in component_uids:
                by_provider_lists[parts[2]].append(dom)

        return cls(
            domains=dom_tuple,
            domains_by_id=by_id,
            domains_by_uid={k: tuple(v) for k, v in by_uid_lists.items()},
            domains_by_provider_uid={k: tuple(v) for k, v in by_provider_lists.items()},
            domain_order_rank=order_rank,
        )

    def find_shared(self, component_uids: Iterable[str]) -> tuple[FailureDomainSpec, ...]:
        """Return FailureDomains shared by 2+ specified components in canonical derive_failure_domains order."""
        target_set = set(component_uids)
        if len(target_set) < 2:
            return ()

        counts: dict[tuple[str, str], int] = {}
        matched_doms: dict[tuple[str, str], FailureDomainSpec] = {}
        for uid in target_set:
            for dom in self.domains_by_uid.get(uid, ()):
                key = (dom.domain_id, dom.kind.value)
                new_cnt = counts.get(key, 0) + 1
                counts[key] = new_cnt
                if new_cnt == 2:
                    matched_doms[key] = dom

        if not matched_doms:
            return ()

        ordered_keys = sorted(matched_doms.keys(), key=lambda k: self.domain_order_rank.get(k, 0))
        return tuple(matched_doms[k] for k in ordered_keys)


def build_failure_domain_index(
    world: SimulationWorldState,
    explicit_domains: Iterable[FailureDomainSpec] = (),
) -> FailureDomainIndex:
    """Derive canonical FailureDomains once and wrap them in a FailureDomainIndex."""
    from app.domain.sim_engine.resilience import derive_failure_domains

    domains = derive_failure_domains(world, explicit_domains)
    return FailureDomainIndex.from_domains(domains, world.components)


__all__ = [
    "FailureDomainIndex",
    "PreparedWorldIndex",
    "build_failure_domain_index",
    "build_world_index",
]
