"""Neo4j graph projection and query service."""
import json
import logging
import os
import threading
from uuid import uuid4
from neo4j import GraphDatabase
from app.core.config import (
    NEO4J_CONNECTION_ACQUISITION_TIMEOUT,
    NEO4J_MAX_CONNECTION_POOL_SIZE,
)

log = logging.getLogger("infratwin.neo4j")

_SHARED_DRIVER_LOCK = threading.Lock()
_SHARED_DRIVER = None
_SHARED_DRIVER_KEY: tuple[str, str, str] | None = None


def _driver_config() -> tuple[str, str, str]:
    password = os.environ.get("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is not configured")
    uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    return uri, user, password


def driver():
    uri, user, password = _driver_config()
    return GraphDatabase.driver(
        uri,
        auth=(user, password),
        connection_timeout=5,
        max_connection_pool_size=NEO4J_MAX_CONNECTION_POOL_SIZE,
        connection_acquisition_timeout=NEO4J_CONNECTION_ACQUISITION_TIMEOUT,
    )


def get_shared_driver():
    """Return a process-wide pooled Neo4j driver reused across HTTP requests (INFRA-386)."""
    global _SHARED_DRIVER, _SHARED_DRIVER_KEY
    cfg_key = _driver_config()
    with _SHARED_DRIVER_LOCK:
        if _SHARED_DRIVER is not None and _SHARED_DRIVER_KEY == cfg_key:
            return _SHARED_DRIVER
        if _SHARED_DRIVER is not None:
            try:
                _SHARED_DRIVER.close()
            except Exception as exc:
                log.debug("Failed closing previous shared Neo4j driver cleanly: %s", exc)
            _SHARED_DRIVER = None
            _SHARED_DRIVER_KEY = None
        uri, user, password = cfg_key
        _SHARED_DRIVER = GraphDatabase.driver(
            uri,
            auth=(user, password),
            connection_timeout=5,
            max_connection_pool_size=NEO4J_MAX_CONNECTION_POOL_SIZE,
            connection_acquisition_timeout=NEO4J_CONNECTION_ACQUISITION_TIMEOUT,
        )
        _SHARED_DRIVER_KEY = cfg_key
        return _SHARED_DRIVER


def close_shared_driver() -> None:
    """Close and reset the process-wide pooled Neo4j driver on application shutdown."""
    global _SHARED_DRIVER, _SHARED_DRIVER_KEY
    with _SHARED_DRIVER_LOCK:
        if _SHARED_DRIVER is not None:
            try:
                _SHARED_DRIVER.close()
            finally:
                _SHARED_DRIVER = None
                _SHARED_DRIVER_KEY = None


class StaleProjectionError(RuntimeError):
    """Raised when Neo4j TwinProjection revision lags behind PostgreSQL authoritative revision."""


def init_graph(drv) -> None:
    drv.execute_query(
        "CREATE CONSTRAINT twin_projection_identity IF NOT EXISTS "
        "FOR (p:TwinProjection) REQUIRE p.twin_id IS UNIQUE"
    )
    drv.execute_query(
        "CREATE CONSTRAINT component_identity IF NOT EXISTS "
        "FOR (n:Component) REQUIRE (n.twin_id, n.component_id) IS UNIQUE"
    )
    drv.execute_query(
        "CREATE CONSTRAINT trust_boundary_identity IF NOT EXISTS "
        "FOR (n:TrustBoundary) REQUIRE (n.twin_id, n.boundary_id) IS UNIQUE"
    )
    drv.execute_query(
        "CREATE CONSTRAINT threat_finding_identity IF NOT EXISTS "
        "FOR (n:ThreatFinding) REQUIRE (n.twin_id, n.finding_id) IS UNIQUE"
    )
    drv.execute_query(
        "CREATE CONSTRAINT security_control_identity IF NOT EXISTS "
        "FOR (n:SecurityControl) REQUIRE (n.twin_id, n.instance_id) IS UNIQUE"
    )


def project(
    drv,
    twin_id: str,
    model,
    type_meta: dict[tuple[str, int], dict] | None = None,
    *,
    project_id: str | None = None,
    revision: int | None = None,
) -> bool:
    """Atomically and incrementally synchronize the graph projection scoped to a single twin_id (INFRA-386).

    Enforces revision monotonicity inside the Neo4j write transaction: if TwinProjection already holds a
    strictly higher revision than `revision`, the stale projection is ignored and False is returned.
    """
    type_meta = type_meta or {}
    sync_marker = f"rev:{revision}:{uuid4().hex[:12]}"

    def txfn(tx) -> bool:
        if model is None:
            tx.run(
                "MATCH (n:Component {twin_id: $twin}) DETACH DELETE n",
                twin=twin_id,
            ).consume()
            tx.run(
                "MATCH (p:TwinProjection {twin_id: $twin}) DETACH DELETE p",
                twin=twin_id,
            ).consume()
            return True
        rev_res = tx.run(
            "MERGE (p:TwinProjection {twin_id: $twin}) "
            "SET p._lock = $sync_marker "
            "RETURN p.revision AS prev_rev",
            twin=twin_id,
            sync_marker=sync_marker,
        )
        rev_rec = rev_res.single() if hasattr(rev_res, "single") else None
        prev_rev = rev_rec["prev_rev"] if rev_rec is not None else None
        if prev_rev is not None and revision is not None and int(prev_rev) > int(revision):
            tx.run(
                "MATCH (p:TwinProjection {twin_id: $twin}) REMOVE p._lock",
                twin=twin_id,
            ).consume()
            return False
        tx.run(
            "MATCH (p:TwinProjection {twin_id: $twin}) "
            "SET p.project_id = $project_id, p.revision = $revision "
            "REMOVE p._lock",
            twin=twin_id,
            project_id=project_id,
            revision=revision,
        ).consume()
        nodes = []
        active_node_ids = []
        containment_edges = []
        for n in model.components:
            tm = type_meta.get((n.type_key, n.type_version), {})
            parent_id = getattr(n, "parent_id", None)
            active_node_ids.append(n.id)
            nodes.append(
                {
                    "id": n.id,
                    "component_uid": getattr(n, "component_uid", None),
                    "name": n.name,
                    "type_key": n.type_key,
                    "type_version": n.type_version,
                    "parent_id": parent_id,
                    "presentation_scope": tm.get("presentation_scope", "main_graph"),
                    "blueprint_domain": tm.get("blueprint_domain"),
                    "properties_json": json.dumps(n.properties),
                }
            )
            if parent_id:
                containment_edges.append({"parent": parent_id, "child": n.id})

        from app.domain.semantics.relationship_contracts import (
            propagates_availability_failure_for_edge,
        )

        edges = [
            {
                "id": e.id,
                "source": e.source,
                "target": e.target,
                "kind": e.type_key,
                "propagates_availability": propagates_availability_failure_for_edge(
                    e.type_key, e.properties
                ),
                "properties_json": json.dumps(e.properties),
            }
            for e in model.relationships
        ]
        # 1. Upsert active components in place (avoids blind DETACH DELETE on unchanged nodes)
        if nodes:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (n:Component {twin_id: $twin, component_id: row.id}) "
                "SET n.project_id = $project_id, n.component_uid = row.component_uid, "
                "n.projected_revision = $revision, "
                "n.name = row.name, n.type_key = row.type_key, "
                "n.type_version = row.type_version, n.parent_id = row.parent_id, "
                "n.presentation_scope = row.presentation_scope, "
                "n.blueprint_domain = row.blueprint_domain, "
                "n.properties_json = row.properties_json",
                rows=nodes,
                twin=twin_id,
                project_id=project_id,
                revision=revision,
            ).consume()
            tx.run(
                "MATCH (n:Component {twin_id: $twin}) "
                "WHERE NOT n.component_id IN $active_ids "
                "DETACH DELETE n",
                twin=twin_id,
                active_ids=active_node_ids,
            ).consume()
        else:
            tx.run(
                "MATCH (n:Component {twin_id: $twin}) DETACH DELETE n",
                twin=twin_id,
            ).consume()

        # 2. Incrementally reconcile :CONTAINS edges based on updated parent_id
        tx.run(
            "MATCH (p:Component {twin_id: $twin})-[r:CONTAINS]->(c:Component {twin_id: $twin}) "
            "WHERE c.parent_id IS NULL OR c.parent_id <> p.component_id "
            "DELETE r",
            twin=twin_id,
        ).consume()
        if containment_edges:
            tx.run(
                "UNWIND $rows AS row "
                "MATCH (p:Component {twin_id: $twin, component_id: row.parent}), "
                "(c:Component {twin_id: $twin, component_id: row.child}) "
                "MERGE (p)-[r:CONTAINS]->(c) "
                "SET r.implicit = true, r.kind = 'CONTAINS'",
                rows=containment_edges,
                twin=twin_id,
            ).consume()

        # 3. Incrementally reconcile :RELATES_TO edges via sync_marker (handles edits, re-wiring, and deletes)
        if edges:
            tx.run(
                "UNWIND $rows AS row "
                "MATCH (a:Component {twin_id: $twin, component_id: row.source}), "
                "(b:Component {twin_id: $twin, component_id: row.target}) "
                "MERGE (a)-[r:RELATES_TO {id: row.id}]->(b) "
                "SET r.kind = row.kind, "
                "r.propagates_availability = row.propagates_availability, "
                "r.properties_json = row.properties_json, "
                "r._sync_marker = $sync_marker",
                rows=edges,
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
        tx.run(
            "MATCH (a:Component {twin_id: $twin})-[r:RELATES_TO]->(b:Component {twin_id: $twin}) "
            "WHERE coalesce(r._sync_marker, '') <> $sync_marker "
            "DELETE r",
            twin=twin_id,
            sync_marker=sync_marker,
        ).consume()
        return True

    with drv.session() as session:
        result = session.execute_write(txfn)
        return True if result is None else bool(result)


def read_graph(twin_id: str, *, expected_revision: int | None = None) -> dict:
    drv = get_shared_driver()
    with drv.session() as session:
        def txfn(tx):
            meta_rec = tx.run(
                "MATCH (p:TwinProjection {twin_id: $twin}) "
                "RETURN p.project_id AS project_id, p.revision AS revision",
                twin=twin_id,
            ).single()
            projected_revision = meta_rec["revision"] if meta_rec else None
            project_id = meta_rec["project_id"] if meta_rec else None
            if (
                expected_revision is not None
                and projected_revision is not None
                and int(projected_revision) != int(expected_revision)
            ):
                raise StaleProjectionError(
                    f"Neo4j projection for twin '{twin_id}' is at revision {projected_revision}, expected {expected_revision}."
                )
            nodes = [
                dict(r)
                for r in tx.run(
                    "MATCH (n:Component {twin_id: $twin}) "
                    "RETURN n.component_id AS id, n.component_uid AS component_uid, "
                    "n.project_id AS project_id, n.name AS name, "
                    "n.type_key AS type_key, n.type_version AS type_version, "
                    "n.parent_id AS parent_id, "
                    "coalesce(n.presentation_scope, 'main_graph') AS presentation_scope, "
                    "n.blueprint_domain AS blueprint_domain "
                    "ORDER BY n.name",
                    twin=twin_id,
                )
            ]
            edges = [
                dict(r)
                for r in tx.run(
                    "MATCH (a:Component {twin_id: $twin})-[r:RELATES_TO]->(b:Component {twin_id: $twin}) "
                    "RETURN r.id AS id, a.component_id AS source, b.component_id AS target, r.kind AS type_key "
                    "ORDER BY r.id",
                    twin=twin_id,
                )
            ]
            containment = [
                dict(r)
                for r in tx.run(
                    "MATCH (p:Component {twin_id: $twin})-[:CONTAINS]->(c:Component {twin_id: $twin}) "
                    "RETURN p.component_id AS parent_id, c.component_id AS child_id "
                    "ORDER BY p.component_id, c.component_id",
                    twin=twin_id,
                )
            ]
            return {
                "project_id": project_id,
                "projected_revision": projected_revision,
                "nodes": nodes,
                "edges": edges,
                "containment": containment,
            }

        return session.execute_read(txfn)


def query_component_impact(twin_id: str, component_id: str, max_depth: int = 6) -> dict:
    """Query Neo4j for upstream dependents (blast radius) and downstream dependencies across hierarchy.

    Filters RELATES_TO edges by the authoritative availability-propagating relationship contracts
    so non-propagating relationships (OPTIONAL, MONITORED_BY, BACKED_UP_BY, FAILOVER_TO, etc.)
    never inflate blast radius.
    """
    from app.domain.semantics.relationship_contracts import AVAILABILITY_BLAST_RADIUS_REL_KINDS

    depth = max(1, min(int(max_depth), 10))
    impact_kinds = sorted(AVAILABILITY_BLAST_RADIUS_REL_KINDS)
    drv = get_shared_driver()
    with drv.session() as session:
        def txfn(tx):
            # Impact traversal:
            # 1) Direct/transitive incoming availability-propagating RELATES_TO + downward CONTAINS from failed parent
            # 2) Upward propagation from failed internal child to parent and parent's incoming RELATES_TO dependents
            affected = [
                dict(r)
                for r in tx.run(
                    f"MATCH (target:Component {{twin_id: $twin, component_id: $cid}}) "
                    "CALL { "
                    f"  WITH target "
                    f"  MATCH p = (dep:Component {{twin_id: $twin}})-[:RELATES_TO|CONTAINS*1..{depth}]->(target) "
                    "  WHERE dep.component_id <> $cid "
                    "    AND ALL(r IN relationships(p) WHERE type(r) = 'CONTAINS' "
                    "      OR coalesce(r.propagates_availability, r.kind IN $impact_kinds) = true) "
                    "  RETURN dep, length(p) AS d, [rel IN relationships(p) | coalesce(rel.kind, type(rel))] AS path_kinds "
                    "  UNION "
                    f"  WITH target "
                    f"  MATCH p = (target)-[:CONTAINS*1..{depth}]->(child:Component {{twin_id: $twin}}) "
                    "  WHERE child.component_id <> $cid "
                    "  RETURN child AS dep, length(p) AS d, [rel IN relationships(p) | 'CONTAINS'] AS path_kinds "
                    "  UNION "
                    f"  WITH target "
                    f"  MATCH p1 = (target)-[:CONTAINS*1..3]->(child:Component {{twin_id: $twin}}), "
                    f"        p2 = (dep:Component {{twin_id: $twin}})-[:RELATES_TO*1..{max(1, depth - 1)}]->(child) "
                    "  WHERE dep.component_id <> $cid "
                    "    AND ALL(r IN relationships(p2) WHERE coalesce(r.propagates_availability, r.kind IN $impact_kinds) = true) "
                    "  RETURN dep, length(p1) + length(p2) AS d, "
                    "    [r1 IN relationships(p1) | 'CONTAINS'] + [r2 IN relationships(p2) | r2.kind] AS path_kinds "
                    "} "
                    "OPTIONAL MATCH (par:Component {twin_id: $twin, component_id: dep.parent_id}) "
                    "RETURN dep.component_id AS id, dep.name AS name, dep.type_key AS type_key, "
                    "dep.parent_id AS parent_id, par.name AS parent_name, "
                    "(dep.parent_id IS NOT NULL) AS is_internal, "
                    "min(d) AS distance, collect(DISTINCT path_kinds)[0..5] AS paths "
                    "ORDER BY distance, name",
                    twin=twin_id,
                    cid=component_id,
                    impact_kinds=impact_kinds,
                )
            ]
            # Outgoing dependencies: RELATES_TO plus child -> parent ownership (reverse CONTAINS)
            dependencies = [
                dict(r)
                for r in tx.run(
                    f"MATCH p = (src:Component {{twin_id: $twin, component_id: $cid}})"
                    f"-[:RELATES_TO|CONTAINS*1..{depth}]-(dep:Component {{twin_id: $twin}}) "
                    "WHERE dep.component_id <> $cid "
                    "AND ALL(idx IN range(0, size(relationships(p)) - 1) WHERE "
                    "  (type(relationships(p)[idx]) = 'RELATES_TO' AND startNode(relationships(p)[idx]) = nodes(p)[idx]) "
                    "  OR (type(relationships(p)[idx]) = 'CONTAINS' AND endNode(relationships(p)[idx]) = nodes(p)[idx]) "
                    ") "
                    "OPTIONAL MATCH (par:Component {twin_id: $twin, component_id: dep.parent_id}) "
                    "RETURN dep.component_id AS id, dep.name AS name, dep.type_key AS type_key, "
                    "dep.parent_id AS parent_id, par.name AS parent_name, "
                    "(dep.parent_id IS NOT NULL) AS is_internal, "
                    "min(length(p)) AS distance, "
                    "collect(DISTINCT [rel IN relationships(p) | CASE WHEN type(rel)='CONTAINS' THEN 'PART_OF_PARENT' ELSE rel.kind END])[0..5] AS paths "
                    "ORDER BY distance, name",
                    twin=twin_id,
                    cid=component_id,
                )
            ]
            return {
                "source": "neo4j",
                "component_id": component_id,
                "affected_components": affected,
                "dependencies": dependencies,
            }

        return session.execute_read(txfn)


def project_security(
    drv,
    twin_id: str,
    boundaries: list,
    findings: list,
    controls: list,
    *,
    revision: int | None = None,
) -> bool:
    """Atomically and incrementally synchronize Security & Threat Modeling projection for twin_id (INFRA-386)."""
    sync_marker = uuid4().hex

    def txfn(tx) -> bool:
        has_security_rows = bool(boundaries or findings or controls)
        if revision is not None or has_security_rows:
            # Acquire exclusive Neo4j write-lock on TwinProjection before checking revision or mutating security nodes (NEW-04).
            rev_res = tx.run(
                "MERGE (p:TwinProjection {twin_id: $twin}) "
                "SET p._lock = $sync_marker "
                "RETURN p.revision AS prev_rev",
                twin=twin_id,
                sync_marker=sync_marker,
            )
            rev_rec = rev_res.single() if hasattr(rev_res, "single") else None
            prev_rev = rev_rec["prev_rev"] if rev_rec is not None else None
            if revision is not None and prev_rev is not None and int(prev_rev) > int(revision):
                tx.run(
                    "MATCH (p:TwinProjection {twin_id: $twin}) REMOVE p._lock",
                    twin=twin_id,
                ).consume()
                return False
        else:
            # Deletion cleanup path (revision=None, empty lists): lock only if TwinProjection still exists (no orphan creation).
            tx.run(
                "MATCH (p:TwinProjection {twin_id: $twin}) SET p._lock = $sync_marker",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
        b_rows = [
            {
                "id": b.id,
                "code": b.code,
                "name": b.name,
                "boundary_type": b.boundary_type,
                "members": list(b.member_component_ids or []),
            }
            for b in boundaries
        ]
        if b_rows:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (tb:TrustBoundary {twin_id: $twin, boundary_id: row.id}) "
                "SET tb.code = row.code, tb.name = row.name, tb.boundary_type = row.boundary_type",
                rows=b_rows,
                twin=twin_id,
            ).consume()
            b_member_rows = [
                {"boundary_id": row["id"], "cid": cid}
                for row in b_rows
                for cid in row["members"]
            ]
            if b_member_rows:
                tx.run(
                    "UNWIND $rows AS row "
                    "MATCH (tb:TrustBoundary {twin_id: $twin, boundary_id: row.boundary_id}), "
                    "(c:Component {twin_id: $twin, component_id: row.cid}) "
                    "MERGE (c)-[r:IN_BOUNDARY]->(tb) "
                    "SET r._sync_marker = $sync_marker",
                    rows=b_member_rows,
                    twin=twin_id,
                    sync_marker=sync_marker,
                ).consume()
            tx.run(
                "MATCH (tb:TrustBoundary {twin_id: $twin}) "
                "WHERE NOT tb.boundary_id IN $active_ids "
                "DETACH DELETE tb",
                twin=twin_id,
                active_ids=[r["id"] for r in b_rows],
            ).consume()
            tx.run(
                "MATCH (:Component {twin_id: $twin})-[r:IN_BOUNDARY]->(:TrustBoundary {twin_id: $twin}) "
                "WHERE coalesce(r._sync_marker, '') <> $sync_marker "
                "DELETE r",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
        else:
            tx.run("MATCH (n:TrustBoundary {twin_id: $twin}) DETACH DELETE n", twin=twin_id).consume()

        f_rows = [
            {
                "id": f.id,
                "code": f.code,
                "threat_id": f.threat_id,
                "stride": f.stride_category,
                "status": f.status,
                "severity": f.severity,
                "residual_risk": float(f.residual_risk_score),
                "title": f.title,
                "affected": list(f.affected_component_ids or ([] if not f.target_component_id else [f.target_component_id])),
            }
            for f in findings
        ]
        if f_rows:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (tf:ThreatFinding {twin_id: $twin, finding_id: row.id}) "
                "SET tf.code = row.code, tf.threat_id = row.threat_id, tf.stride = row.stride, "
                "tf.status = row.status, tf.severity = row.severity, "
                "tf.residual_risk = row.residual_risk, tf.title = row.title",
                rows=f_rows,
                twin=twin_id,
            ).consume()
            f_affected_rows = [
                {"finding_id": row["id"], "cid": cid}
                for row in f_rows
                for cid in row["affected"]
            ]
            if f_affected_rows:
                tx.run(
                    "UNWIND $rows AS row "
                    "MATCH (tf:ThreatFinding {twin_id: $twin, finding_id: row.finding_id}), "
                    "(c:Component {twin_id: $twin, component_id: row.cid}) "
                    "MERGE (c)-[r:HAS_THREAT]->(tf) "
                    "SET r._sync_marker = $sync_marker",
                    rows=f_affected_rows,
                    twin=twin_id,
                    sync_marker=sync_marker,
                ).consume()
            tx.run(
                "MATCH (tf:ThreatFinding {twin_id: $twin}) "
                "WHERE NOT tf.finding_id IN $active_ids "
                "DETACH DELETE tf",
                twin=twin_id,
                active_ids=[r["id"] for r in f_rows],
            ).consume()
            tx.run(
                "MATCH (:Component {twin_id: $twin})-[r:HAS_THREAT]->(:ThreatFinding {twin_id: $twin}) "
                "WHERE coalesce(r._sync_marker, '') <> $sync_marker "
                "DELETE r",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
        else:
            tx.run("MATCH (n:ThreatFinding {twin_id: $twin}) DETACH DELETE n", twin=twin_id).consume()

        c_rows = [
            {
                "id": ci.id,
                "code": ci.code,
                "control_id": ci.control_id,
                "scope_kind": ci.scope_kind,
                "target_id": ci.target_id,
                "status": ci.status,
                "effectiveness": float(ci.effectiveness),
            }
            for ci in controls
        ]
        if c_rows:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (sc:SecurityControl {twin_id: $twin, instance_id: row.id}) "
                "SET sc.code = row.code, sc.control_id = row.control_id, "
                "sc.scope_kind = row.scope_kind, sc.target_id = row.target_id, "
                "sc.status = row.status, sc.effectiveness = row.effectiveness",
                rows=c_rows,
                twin=twin_id,
            ).consume()
            tx.run(
                "MATCH (sc:SecurityControl {twin_id: $twin}) "
                "WHERE NOT sc.instance_id IN $active_ids "
                "DETACH DELETE sc",
                twin=twin_id,
                active_ids=[r["id"] for r in c_rows],
            ).consume()
            tx.run(
                "MATCH (sc:SecurityControl {twin_id: $twin}) "
                "WHERE sc.scope_kind = 'component' AND sc.target_id IS NOT NULL "
                "MATCH (c:Component {twin_id: $twin, component_id: sc.target_id}) "
                "MERGE (sc)-[r:PROTECTS]->(c) "
                "SET r._sync_marker = $sync_marker",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
            tx.run(
                "MATCH (:SecurityControl {twin_id: $twin})-[r:PROTECTS]->(:Component {twin_id: $twin}) "
                "WHERE coalesce(r._sync_marker, '') <> $sync_marker "
                "DELETE r",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
            tx.run(
                "MATCH (sc:SecurityControl {twin_id: $twin})-[:PROTECTS]->(c:Component {twin_id: $twin})-[:HAS_THREAT]->(tf:ThreatFinding {twin_id: $twin}) "
                "WHERE sc.status IN ['implemented', 'partial'] "
                "MERGE (sc)-[r:MITIGATES]->(tf) "
                "SET r._sync_marker = $sync_marker",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
            tx.run(
                "MATCH (:SecurityControl {twin_id: $twin})-[r:MITIGATES]->(:ThreatFinding {twin_id: $twin}) "
                "WHERE coalesce(r._sync_marker, '') <> $sync_marker "
                "DELETE r",
                twin=twin_id,
                sync_marker=sync_marker,
            ).consume()
        else:
            tx.run("MATCH (n:SecurityControl {twin_id: $twin}) DETACH DELETE n", twin=twin_id).consume()
        tx.run(
            "MATCH (p:TwinProjection {twin_id: $twin}) REMOVE p._lock",
            twin=twin_id,
        ).consume()
        return True

    with drv.session() as session:
        result = session.execute_write(txfn)
        return True if result is None else bool(result)


def project_security_safe(
    twin_id: str,
    boundaries: list,
    findings: list,
    controls: list,
    *,
    revision: int | None = None,
) -> bool:
    """Safe wrapper that projects security nodes only when NEO4J_PASSWORD is configured."""
    if not os.environ.get("NEO4J_PASSWORD"):
        return False
    try:
        drv = get_shared_driver()
        return bool(project_security(drv, twin_id, boundaries, findings, controls, revision=revision))
    except Exception:
        return False
