"""Neo4j graph projection and query service."""
import json
import os
from neo4j import GraphDatabase


def driver():
    password = os.environ.get("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is not configured")
    return GraphDatabase.driver(
        os.getenv("NEO4J_URI", "bolt://localhost:7687"),
        auth=(os.getenv("NEO4J_USER", "neo4j"), password),
        connection_timeout=5,
    )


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
) -> None:
    """Atomically replace the graph projection scoped to a single twin_id (including project identity & revision)."""
    type_meta = type_meta or {}

    def txfn(tx):
        tx.run(
            "MATCH (n:Component {twin_id: $twin}) DETACH DELETE n",
            twin=twin_id,
        ).consume()
        if model is None:
            tx.run(
                "MATCH (p:TwinProjection {twin_id: $twin}) DETACH DELETE p",
                twin=twin_id,
            ).consume()
            return
        tx.run(
            "MERGE (p:TwinProjection {twin_id: $twin}) "
            "SET p.project_id = $project_id, p.revision = $revision",
            twin=twin_id,
            project_id=project_id,
            revision=revision,
        ).consume()
        nodes = []
        containment_edges = []
        for n in model.components:
            tm = type_meta.get((n.type_key, n.type_version), {})
            parent_id = getattr(n, "parent_id", None)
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
        if containment_edges:
            tx.run(
                "UNWIND $rows AS row "
                "MATCH (p:Component {twin_id: $twin, component_id: row.parent}), "
                "(c:Component {twin_id: $twin, component_id: row.child}) "
                "CREATE (p)-[:CONTAINS {implicit: true, kind: 'CONTAINS'}]->(c)",
                rows=containment_edges,
                twin=twin_id,
            ).consume()
        if edges:
            tx.run(
                "UNWIND $rows AS row "
                "MATCH (a:Component {twin_id: $twin, component_id: row.source}), "
                "(b:Component {twin_id: $twin, component_id: row.target}) "
                "CREATE (a)-[:RELATES_TO {id: row.id, kind: row.kind, "
                "propagates_availability: row.propagates_availability, "
                "properties_json: row.properties_json}]->(b)",
                rows=edges,
                twin=twin_id,
            ).consume()

    with drv.session() as session:
        session.execute_write(txfn)


def read_graph(twin_id: str, *, expected_revision: int | None = None) -> dict:
    with driver() as drv, drv.session() as session:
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
    with driver() as drv, drv.session() as session:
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


def project_security(drv, twin_id: str, boundaries: list, findings: list, controls: list) -> None:
    """Atomically replace Security & Threat Modeling read projection scoped to a single twin_id."""

    def txfn(tx):
        tx.run("MATCH (n:TrustBoundary {twin_id: $twin}) DETACH DELETE n", twin=twin_id).consume()
        tx.run("MATCH (n:ThreatFinding {twin_id: $twin}) DETACH DELETE n", twin=twin_id).consume()
        tx.run("MATCH (n:SecurityControl {twin_id: $twin}) DETACH DELETE n", twin=twin_id).consume()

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
                "SET tb.code = row.code, tb.name = row.name, tb.boundary_type = row.boundary_type "
                "WITH tb, row "
                "UNWIND row.members AS cid "
                "MATCH (c:Component {twin_id: $twin, component_id: cid}) "
                "MERGE (c)-[:IN_BOUNDARY]->(tb)",
                rows=b_rows,
                twin=twin_id,
            ).consume()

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
                "tf.residual_risk = row.residual_risk, tf.title = row.title "
                "WITH tf, row "
                "UNWIND row.affected AS cid "
                "MATCH (c:Component {twin_id: $twin, component_id: cid}) "
                "MERGE (c)-[:HAS_THREAT]->(tf)",
                rows=f_rows,
                twin=twin_id,
            ).consume()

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
                "WHERE sc.scope_kind = 'component' AND sc.target_id IS NOT NULL "
                "MATCH (c:Component {twin_id: $twin, component_id: sc.target_id}) "
                "MERGE (sc)-[:PROTECTS]->(c)",
                twin=twin_id,
            ).consume()
            tx.run(
                "MATCH (sc:SecurityControl {twin_id: $twin})-[:PROTECTS]->(c:Component {twin_id: $twin})-[:HAS_THREAT]->(tf:ThreatFinding {twin_id: $twin}) "
                "WHERE sc.status IN ['implemented', 'partial'] "
                "MERGE (sc)-[:MITIGATES]->(tf)",
                twin=twin_id,
            ).consume()

    with drv.session() as session:
        session.execute_write(txfn)


def project_security_safe(twin_id: str, boundaries: list, findings: list, controls: list) -> bool:
    """Safe wrapper that projects security nodes only when NEO4J_PASSWORD is configured."""
    if not os.environ.get("NEO4J_PASSWORD"):
        return False
    try:
        with driver() as drv:
            project_security(drv, twin_id, boundaries, findings, controls)
        return True
    except Exception:
        return False
