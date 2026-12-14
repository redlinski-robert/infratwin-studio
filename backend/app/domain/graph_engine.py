"""ADR-012: Graph engine abstraction, PostgreSQL-native graph engine, and revision-keyed cache.

Replaces the mandatory local Neo4j projection with an in-process Python graph engine backed by
PostgreSQL as the single source of truth, using:
- Immutable `(bind_key, twin_id, revision, project_id, type_meta_sig)` cache keys (`stale_reads = 0`)
- Thread-safe memory-bounded LRU eviction (`memory_bounded_rev`)
- Single-flight coalescing preventing cold-miss cache stampedes
- Clean `GraphEngine` protocol preserving `GRAPH_ENGINE=neo4j` as a zero-downtime rollback path
"""
from __future__ import annotations

from collections import OrderedDict, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
import logging
import threading
from typing import Any, Protocol

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.core.config import (
    get_graph_cache_max_bytes,
    get_graph_cache_max_entries,
    get_graph_engine,
)
from app.domain.repository import read_model
from app.domain.schemas import Model
from app.domain.semantics.relationship_contracts import (
    propagates_availability_failure_for_edge,
)
from app.domain.validation import InvalidModel, compute_impact_from_model
from app.persistence.models import ComponentType, Environment, Twin

log = logging.getLogger("infratwin.graph_engine")

TypeMetaEntry = tuple[str, str | None]
TypeMetaSig = tuple[tuple[str, int, str, str | None], ...]
CacheKey = tuple[str, str, int, str | None, TypeMetaSig]


class GraphProjectionPendingError(RuntimeError):
    """Raised in legacy Neo4j mode when projection lags behind PostgreSQL revision (HTTP 409)."""


class GraphBackendUnavailableError(RuntimeError):
    """Raised in legacy Neo4j mode when the external graph database is unavailable (HTTP 503)."""


class GraphHistoricalRevisionUnsupportedError(RuntimeError):
    """Raised in legacy Neo4j mode when a caller requests a historical revision (`revision != twin.revision`)."""


class GraphEngine(Protocol):
    """Technology-neutral graph query adapter for `/graph` and `/impact` endpoints."""

    name: str

    def read_graph(
        self,
        db: Session,
        twin: Twin,
        *,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Return projected graph (`revision`, `project_id`, `projected_revision`, `nodes`, `edges`, `containment`)."""

    def query_component_impact(
        self,
        db: Session,
        twin: Twin,
        component_id: str,
        *,
        max_depth: int = 6,
        revision: int | None = None,
    ) -> dict[str, Any]:
        """Return upstream blast radius and downstream dependencies for `component_id`."""

    def invalidate(self, twin_id: str) -> int:
        """Evict any process-local cached entries for `twin_id`."""


@dataclass(frozen=True, slots=True)
class _CachedNode:
    id: str
    component_uid: str | None
    name: str
    type_key: str
    type_version: int
    parent_id: str | None
    presentation_scope: str
    blueprint_domain: str | None


@dataclass(frozen=True, slots=True)
class _CachedEdge:
    id: str
    source: str
    target: str
    type_key: str


@dataclass(frozen=True, slots=True)
class PreparedGraphSnapshot:
    """Immutable, indexed in-memory graph view scoped to a single `(twin_id, revision)`."""

    twin_id: str
    project_id: str | None
    revision: int
    ordered_nodes: tuple[_CachedNode, ...]
    ordered_edges: tuple[_CachedEdge, ...]
    ordered_containment: tuple[tuple[str, str], ...]
    nodes_by_id: dict[str, _CachedNode]
    outgoing: dict[str, tuple[tuple[str, str], ...]]
    incoming_avail: dict[str, tuple[tuple[str, str], ...]]
    children_of: dict[str, tuple[str, ...]]
    estimated_bytes: int


class _InFlightSlot:
    __slots__ = ("event", "value", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.value: PreparedGraphSnapshot | None = None
        self.error: BaseException | None = None


class RevisionGraphCache:
    """Thread-safe, memory-bounded LRU cache keyed by immutable revision with single-flight guard."""

    def __init__(
        self,
        *,
        max_entries_provider: Callable[[], int] = get_graph_cache_max_entries,
        max_bytes_provider: Callable[[], int] = get_graph_cache_max_bytes,
    ) -> None:
        self._lock = threading.Lock()
        self._entries: OrderedDict[CacheKey, PreparedGraphSnapshot] = OrderedDict()
        self._inflight: dict[CacheKey, _InFlightSlot] = {}
        self._current_bytes = 0
        self._max_entries_provider = max_entries_provider
        self._max_bytes_provider = max_bytes_provider
        self._hits = 0
        self._misses = 0
        self._coalesced = 0
        self._evictions = 0

    def get_or_load(
        self,
        key: CacheKey,
        loader: Callable[[], PreparedGraphSnapshot],
        *,
        is_historical: bool = False,
    ) -> PreparedGraphSnapshot:
        """Return cached snapshot or execute `loader` once across concurrent callers for `key`."""
        with self._lock:
            cached = self._entries.get(key)
            if cached is not None:
                self._entries.move_to_end(key)
                self._hits += 1
                return cached
            inflight = self._inflight.get(key)
            if inflight is not None:
                self._coalesced += 1
                is_leader = False
            else:
                inflight = _InFlightSlot()
                self._inflight[key] = inflight
                self._misses += 1
                is_leader = True

        if not is_leader:
            inflight.event.wait()
            if inflight.error is not None:
                raise inflight.error
            if inflight.value is None:
                raise RuntimeError("Single-flight graph cache slot completed without a value")
            return inflight.value

        try:
            snapshot = loader()
        except BaseException as exc:
            with self._lock:
                inflight.error = exc
                self._inflight.pop(key, None)
                inflight.event.set()
            raise

        with self._lock:
            self._store_locked(key, snapshot, is_historical=is_historical)
            inflight.value = snapshot
            self._inflight.pop(key, None)
            inflight.event.set()
        return snapshot

    def _store_locked(
        self,
        key: CacheKey,
        snapshot: PreparedGraphSnapshot,
        *,
        is_historical: bool = False,
    ) -> None:
        bind_key, twin_id, rev = key[0], key[1], key[2]
        if not is_historical:
            # Never allow a late load of an older live revision to evict or overwrite a newer cached revision.
            if any(k[0] == bind_key and k[1] == twin_id and k[2] > rev for k in self._entries):
                return

        existing = self._entries.pop(key, None)
        if existing is not None:
            self._current_bytes = max(0, self._current_bytes - existing.estimated_bytes)

        if is_historical:
            # Historical reads coexist with live revisions in LRU; drop only stale type_meta entries for the same rev.
            stale_keys = [
                k for k in self._entries if k[0] == bind_key and k[1] == twin_id and k[2] == rev and k != key
            ]
        else:
            # Drop superseded revisions (or stale type_meta signatures of the same revision) for (bind_key, twin_id).
            stale_keys = [
                k for k in self._entries if k[0] == bind_key and k[1] == twin_id and k[2] <= rev and k != key
            ]
        for stale_key in stale_keys:
            removed = self._entries.pop(stale_key)
            self._current_bytes = max(0, self._current_bytes - removed.estimated_bytes)

        self._entries[key] = snapshot
        self._current_bytes += snapshot.estimated_bytes

        max_entries = max(1, int(self._max_entries_provider()))
        max_bytes = max(1, int(self._max_bytes_provider()))
        while len(self._entries) > max_entries or (
            self._current_bytes > max_bytes and len(self._entries) > 1
        ):
            _, evicted = self._entries.popitem(last=False)
            self._current_bytes = max(0, self._current_bytes - evicted.estimated_bytes)
            self._evictions += 1

    def invalidate(self, twin_id: str) -> int:
        """Remove all cached entries belonging to `twin_id`."""
        with self._lock:
            keys = [k for k in self._entries if k[1] == twin_id]
            for key in keys:
                removed = self._entries.pop(key)
                self._current_bytes = max(0, self._current_bytes - removed.estimated_bytes)
            return len(keys)

    def clear(self) -> None:
        """Clear all entries and reset telemetry counters (used in tests)."""
        with self._lock:
            self._entries.clear()
            self._inflight.clear()
            self._current_bytes = 0
            self._hits = 0
            self._misses = 0
            self._coalesced = 0
            self._evictions = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._entries),
                "estimated_bytes": self._current_bytes,
                "hits": self._hits,
                "misses": self._misses,
                "coalesced": self._coalesced,
                "evictions": self._evictions,
            }


def _bind_cache_key(db: Session) -> str:
    bind = db.get_bind()
    if bind is None:
        return "default"
    # Resolve underlying Engine when Session is bound to a Connection so cache hits survive across connections.
    engine = getattr(bind, "engine", bind)
    url = getattr(engine, "url", None)
    return f"{id(engine)}:{url}" if url is not None else str(id(engine))


def _resolve_twin_project_id(db: Session, twin: Twin) -> str | None:
    project_id = twin.project_id
    if not project_id and twin.environment_id:
        env = db.get(Environment, twin.environment_id)
        project_id = env.project_id if env else None
    return project_id


def _load_type_meta(db: Session) -> tuple[TypeMetaSig, dict[tuple[str, int], TypeMetaEntry]]:
    """Fetch lightweight ComponentType presentation metadata & deterministic signature (REV-14)."""
    rows = db.execute(
        select(
            ComponentType.key,
            ComponentType.version,
            ComponentType.presentation_scope,
            ComponentType.blueprint_domain,
        ).order_by(ComponentType.key, ComponentType.version)
    ).all()
    sig: TypeMetaSig = tuple(
        (str(key), int(version), str(presentation_scope or "main_graph"), blueprint_domain)
        for key, version, presentation_scope, blueprint_domain in rows
    )
    meta: dict[tuple[str, int], TypeMetaEntry] = {
        (key, version): (presentation_scope, blueprint_domain)
        for key, version, presentation_scope, blueprint_domain in sig
    }
    return sig, meta


def _estimate_snapshot_bytes(
    nodes: tuple[_CachedNode, ...],
    edges: tuple[_CachedEdge, ...],
    containment: tuple[tuple[str, str], ...],
) -> int:
    # Conservative in-memory Python object footprint estimate for memory-bounded LRU eviction.
    node_bytes = sum(
        320
        + len(n.id)
        + len(n.name)
        + len(n.type_key)
        + len(n.presentation_scope)
        + (len(n.component_uid) if n.component_uid else 0)
        + (len(n.parent_id) if n.parent_id else 0)
        + (len(n.blueprint_domain) if n.blueprint_domain else 0)
        for n in nodes
    )
    edge_bytes = sum(220 + len(e.id) + len(e.source) + len(e.target) + len(e.type_key) for e in edges)
    containment_bytes = len(containment) * 128
    return max(512, 1024 + node_bytes + edge_bytes + containment_bytes)


def _build_prepared_snapshot_from_model(
    model: Model,
    *,
    twin_id: str,
    revision: int,
    project_id: str | None,
    type_meta: dict[tuple[str, int], TypeMetaEntry],
) -> PreparedGraphSnapshot:
    cached_nodes: list[_CachedNode] = []
    nodes_by_id: dict[str, _CachedNode] = {}
    for comp in model.components:
        presentation_scope, blueprint_domain = type_meta.get(
            (comp.type_key, comp.type_version), ("main_graph", None)
        )
        cnode = _CachedNode(
            id=comp.id,
            component_uid=comp.component_uid,
            name=comp.name,
            type_key=comp.type_key,
            type_version=comp.type_version,
            parent_id=comp.parent_id,
            presentation_scope=presentation_scope or "main_graph",
            blueprint_domain=blueprint_domain,
        )
        cached_nodes.append(cnode)
        nodes_by_id[cnode.id] = cnode

    outgoing_mut: dict[str, list[tuple[str, str]]] = defaultdict(list)
    incoming_avail_mut: dict[str, list[tuple[str, str]]] = defaultdict(list)
    children_mut: dict[str, list[str]] = defaultdict(list)
    cached_edges: list[_CachedEdge] = []

    for rel in model.relationships:
        cached_edges.append(
            _CachedEdge(
                id=rel.id,
                source=rel.source,
                target=rel.target,
                type_key=rel.type_key,
            )
        )
        outgoing_mut[rel.source].append((rel.target, rel.type_key))
        if propagates_availability_failure_for_edge(rel.type_key, rel.properties):
            incoming_avail_mut[rel.target].append((rel.source, rel.type_key))

    containment_pairs: list[tuple[str, str]] = []
    for cnode in cached_nodes:
        if cnode.parent_id and cnode.parent_id in nodes_by_id:
            children_mut[cnode.parent_id].append(cnode.id)
            outgoing_mut[cnode.id].append((cnode.parent_id, "PART_OF_PARENT"))
            containment_pairs.append((cnode.parent_id, cnode.id))

    ordered_nodes = tuple(sorted(cached_nodes, key=lambda n: (n.name, n.id)))
    ordered_edges = tuple(sorted(cached_edges, key=lambda e: e.id))
    ordered_containment = tuple(sorted(containment_pairs))

    outgoing = {k: tuple(v) for k, v in outgoing_mut.items()}
    incoming_avail = {k: tuple(v) for k, v in incoming_avail_mut.items()}
    children_of = {k: tuple(v) for k, v in children_mut.items()}

    return PreparedGraphSnapshot(
        twin_id=twin_id,
        project_id=project_id,
        revision=int(revision),
        ordered_nodes=ordered_nodes,
        ordered_edges=ordered_edges,
        ordered_containment=ordered_containment,
        nodes_by_id=nodes_by_id,
        outgoing=outgoing,
        incoming_avail=incoming_avail,
        children_of=children_of,
        estimated_bytes=_estimate_snapshot_bytes(ordered_nodes, ordered_edges, ordered_containment),
    )


def _build_prepared_snapshot(
    db: Session,
    twin: Twin,
    project_id: str | None,
    type_meta: dict[tuple[str, int], TypeMetaEntry],
) -> PreparedGraphSnapshot:
    model = read_model(db, twin.id)
    return _build_prepared_snapshot_from_model(
        model,
        twin_id=twin.id,
        revision=int(twin.revision),
        project_id=project_id,
        type_meta=type_meta,
    )


def _compute_impact_from_snapshot(
    snapshot: PreparedGraphSnapshot,
    component_id: str,
    *,
    max_depth: int = 6,
) -> dict[str, Any]:
    """Compute upstream blast radius & downstream dependencies directly on indexed RAM snapshot.

    Semantically identical to `app.domain.validation.compute_impact_from_model`, including the
    sibling-bounce guard for upward `INTERNAL_RESOURCE` propagation and availability contracts.
    """
    nodes = snapshot.nodes_by_id
    if component_id not in nodes:
        raise InvalidModel(f"Component not found: {component_id}")

    depth = max(1, min(int(max_depth), 10))

    # 1. Upstream blast radius with sibling-bounce guard
    aff_best_dist: dict[str, int] = {}
    aff_paths: dict[str, list[list[str]]] = defaultdict(list)
    q_aff: deque[tuple[str, int, list[str], bool]] = deque([(component_id, 0, [], False)])
    seen_aff_state: set[tuple[str, bool]] = {(component_id, False)}

    while q_aff:
        cur, dist, path, up_only = q_aff.popleft()
        if dist >= depth:
            continue
        transitions: list[tuple[str, str, bool]] = [
            (nxt, kind, False) for nxt, kind in snapshot.incoming_avail.get(cur, ())
        ]
        if not up_only:
            for ch_id in snapshot.children_of.get(cur, ()):
                transitions.append((ch_id, "CONTAINS", False))
        cur_parent = nodes[cur].parent_id
        if cur_parent and cur_parent in nodes:
            transitions.append((cur_parent, "INTERNAL_RESOURCE", True))

        for nxt, kind, nxt_up_only in transitions:
            if nxt == component_id:
                continue
            new_dist = dist + 1
            new_path = [*path, kind]
            if nxt not in aff_best_dist or new_dist <= aff_best_dist[nxt]:
                if nxt not in aff_best_dist:
                    aff_best_dist[nxt] = new_dist
                if len(aff_paths[nxt]) < 5 and new_path not in aff_paths[nxt]:
                    aff_paths[nxt].append(new_path)
            if (nxt, nxt_up_only) not in seen_aff_state and new_dist <= aff_best_dist.get(nxt, new_dist):
                seen_aff_state.add((nxt, nxt_up_only))
                q_aff.append((nxt, new_dist, new_path, nxt_up_only))

    def _item_view(cid: str, dist: int, paths: list[list[str]]) -> dict[str, Any]:
        node = nodes[cid]
        parent = nodes.get(node.parent_id) if node.parent_id else None
        return {
            "id": cid,
            "name": node.name,
            "type_key": node.type_key,
            "parent_id": node.parent_id,
            "parent_name": parent.name if parent else None,
            "is_internal": bool(node.parent_id),
            "distance": dist,
            "paths": [list(p) for p in paths],
        }

    affected_items = sorted(
        [_item_view(cid, d, aff_paths[cid]) for cid, d in aff_best_dist.items()],
        key=lambda item: (item["distance"], item["name"]),
    )

    # 2. Downstream dependencies BFS
    dep_best_dist: dict[str, int] = {}
    dep_paths: dict[str, list[list[str]]] = defaultdict(list)
    q_dep: deque[tuple[str, int, list[str]]] = deque([(component_id, 0, [])])
    while q_dep:
        cur, dist, path = q_dep.popleft()
        if dist >= depth:
            continue
        for nxt, kind in snapshot.outgoing.get(cur, ()):
            if nxt == component_id:
                continue
            new_dist = dist + 1
            new_path = [*path, kind]
            if nxt not in dep_best_dist or new_dist <= dep_best_dist[nxt]:
                if nxt not in dep_best_dist:
                    dep_best_dist[nxt] = new_dist
                    q_dep.append((nxt, new_dist, new_path))
                if len(dep_paths[nxt]) < 5 and new_path not in dep_paths[nxt]:
                    dep_paths[nxt].append(new_path)

    dep_items = sorted(
        [_item_view(cid, d, dep_paths[cid]) for cid, d in dep_best_dist.items()],
        key=lambda item: (item["distance"], item["name"]),
    )

    return {
        "projection_stale": False,
        "source": "postgresql",
        "component_id": component_id,
        "affected_components": affected_items,
        "dependencies": dep_items,
    }


class PgNativeGraphEngine:
    """Default PostgreSQL-native Python graph engine with revision-keyed single-flight LRU cache."""

    name = "pg_native"

    def __init__(self, cache: RevisionGraphCache) -> None:
        self._cache = cache

    def _get_snapshot(
        self,
        db: Session,
        twin: Twin,
        *,
        revision: int | None = None,
    ) -> PreparedGraphSnapshot:
        target_rev = int(twin.revision) if revision is None else int(revision)
        is_historical = target_rev != int(twin.revision)
        project_id = _resolve_twin_project_id(db, twin)
        type_meta_sig, type_meta = _load_type_meta(db)
        key: CacheKey = (
            _bind_cache_key(db),
            twin.id,
            target_rev,
            project_id,
            type_meta_sig,
        )

        def _load() -> PreparedGraphSnapshot:
            if is_historical:
                from app.domain.graph_revisions import reconstruct_model_at_revision

                hist_model, _ = reconstruct_model_at_revision(
                    db, twin.id, target_rev, verify_hash=True
                )
                return _build_prepared_snapshot_from_model(
                    hist_model,
                    twin_id=twin.id,
                    revision=target_rev,
                    project_id=project_id,
                    type_meta=type_meta,
                )
            return _build_prepared_snapshot(db, twin, project_id, type_meta)

        return self._cache.get_or_load(key, _load, is_historical=is_historical)

    def read_graph(
        self,
        db: Session,
        twin: Twin,
        *,
        revision: int | None = None,
    ) -> dict[str, Any]:
        snapshot = self._get_snapshot(db, twin, revision=revision)
        return {
            "revision": snapshot.revision,
            "project_id": snapshot.project_id,
            "projected_revision": snapshot.revision,
            "nodes": [
                {
                    "id": n.id,
                    "component_uid": n.component_uid,
                    "project_id": snapshot.project_id,
                    "name": n.name,
                    "type_key": n.type_key,
                    "type_version": n.type_version,
                    "parent_id": n.parent_id,
                    "presentation_scope": n.presentation_scope,
                    "blueprint_domain": n.blueprint_domain,
                }
                for n in snapshot.ordered_nodes
            ],
            "edges": [
                {
                    "id": e.id,
                    "source": e.source,
                    "target": e.target,
                    "type_key": e.type_key,
                }
                for e in snapshot.ordered_edges
            ],
            "containment": [
                {"parent_id": parent_id, "child_id": child_id}
                for parent_id, child_id in snapshot.ordered_containment
            ],
        }

    def query_component_impact(
        self,
        db: Session,
        twin: Twin,
        component_id: str,
        *,
        max_depth: int = 6,
        revision: int | None = None,
    ) -> dict[str, Any]:
        snapshot = self._get_snapshot(db, twin, revision=revision)
        return _compute_impact_from_snapshot(snapshot, component_id, max_depth=max_depth)

    def invalidate(self, twin_id: str) -> int:
        return self._cache.invalidate(twin_id)


class Neo4jLegacyGraphEngine:
    """Legacy rollback adapter reading from asynchronous Neo4j projection (`GRAPH_ENGINE=neo4j`)."""

    name = "neo4j"

    def read_graph(
        self,
        db: Session,
        twin: Twin,
        *,
        revision: int | None = None,
    ) -> dict[str, Any]:
        if revision is not None and int(revision) != int(twin.revision):
            raise GraphHistoricalRevisionUnsupportedError(
                "Odczyt historycznych rewizji grafu wymaga silnika GRAPH_ENGINE=pg_native."
            )
        if twin.graph_revision != twin.revision:
            raise GraphProjectionPendingError(
                f"Graf zależności oczekuje na aktualizację do rewizji {twin.revision}."
            )
        from app.persistence.neo4j_graph import StaleProjectionError, read_graph

        try:
            result = read_graph(twin.id, expected_revision=twin.revision)
        except StaleProjectionError as exc:
            raise GraphProjectionPendingError(
                f"Graf zależności w Neo4j jest nieaktualny dla rewizji {twin.revision}: {exc}"
            ) from exc
        except Exception as exc:
            raise GraphBackendUnavailableError(
                "Graf zależności jest chwilowo niedostępny."
            ) from exc
        return {"revision": twin.graph_revision, **result}

    def query_component_impact(
        self,
        db: Session,
        twin: Twin,
        component_id: str,
        *,
        max_depth: int = 6,
        revision: int | None = None,
    ) -> dict[str, Any]:
        if revision is not None and int(revision) != int(twin.revision):
            raise GraphHistoricalRevisionUnsupportedError(
                "Analiza wpływu dla historycznych rewizji wymaga silnika GRAPH_ENGINE=pg_native."
            )
        model = read_model(db, twin.id)
        if not any(c.id == component_id for c in model.components):
            raise InvalidModel(f"Component not found: {component_id}")

        projection_stale = twin.graph_revision != twin.revision
        if not projection_stale:
            try:
                from app.persistence.neo4j_graph import query_component_impact

                res = query_component_impact(twin.id, component_id, max_depth=max_depth)
                return {"projection_stale": False, **res}
            except Exception as exc:
                log.debug(
                    "Neo4j impact query failed for twin=%s; falling back to PostgreSQL: %s",
                    twin.id,
                    exc,
                )

        pg_res = compute_impact_from_model(model, component_id, max_depth=max_depth)
        return {"projection_stale": projection_stale, **pg_res}

    def invalidate(self, twin_id: str) -> int:
        return 0


_GRAPH_CACHE = RevisionGraphCache()
_PG_NATIVE_ENGINE = PgNativeGraphEngine(_GRAPH_CACHE)
_NEO4J_LEGACY_ENGINE = Neo4jLegacyGraphEngine()


def get_graph_engine_adapter() -> GraphEngine:
    """Return the active graph engine adapter according to `GRAPH_ENGINE`."""
    if get_graph_engine() == "neo4j":
        return _NEO4J_LEGACY_ENGINE
    return _PG_NATIVE_ENGINE


_PENDING_INVALIDATE_KEY = "_adr012_invalidate_twin_ids"


@event.listens_for(Session, "after_commit")
def _on_session_after_commit(session: Session) -> None:
    twin_ids = session.info.pop(_PENDING_INVALIDATE_KEY, None)
    if twin_ids:
        for twin_id in twin_ids:
            invalidate_graph_cache(twin_id)


@event.listens_for(Session, "after_rollback")
def _on_session_after_rollback(session: Session) -> None:
    session.info.pop(_PENDING_INVALIDATE_KEY, None)


def schedule_graph_cache_invalidation(db: Session, twin_id: str) -> None:
    """Schedule process-local graph cache invalidation for `twin_id` once `db` commits (discarded on rollback)."""
    pending = db.info.setdefault(_PENDING_INVALIDATE_KEY, set())
    pending.add(twin_id)


def invalidate_graph_cache(twin_id: str) -> int:
    """Evict cached in-process graph snapshots for `twin_id`."""
    return _GRAPH_CACHE.invalidate(twin_id)


def reset_graph_engine_cache() -> None:
    """Clear process-local graph snapshot cache and telemetry counters (for test isolation)."""
    _GRAPH_CACHE.clear()


def get_graph_cache_stats() -> dict[str, int]:
    """Return process-local graph cache metrics (entries, estimated_bytes, hits, misses, coalesced, evictions)."""
    return _GRAPH_CACHE.stats()
