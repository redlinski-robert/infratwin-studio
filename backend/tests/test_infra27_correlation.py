"""INFRA-27 (LOG-02): Event identity, W3C Trace Context normalization, anti-spoofing, concurrent isolation, and outbox/worker correlation."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import select

from app.core.correlation import (
    CorrelationContext,
    correlation_scope,
    new_event_id,
    new_span_id,
    new_trace_id,
    normalize_incoming_context,
    parse_w3c_traceparent,
)
from app.core.structured_logging import emit_event, query_structured_events
from app.db import SessionLocal
from app.models import AuditLog, Outbox
from app.workers import graph_worker


@pytest.mark.contract
@pytest.mark.security
def test_log02_w3c_traceparent_normalization_and_untrusted_actor_headers_blocked(client):
    incoming_trace = new_trace_id()
    incoming_parent_span = new_span_id()
    incoming_tp = f"00-{incoming_trace}-{incoming_parent_span}-01"
    incoming_corr = f"corr-{uuid.uuid4().hex[:16]}"

    # Valid W3C traceparent + spoofed client actor headers -> trace_id kept, new span_id issued, actor headers ignored
    res = client.get(
        "/api/v1/projects",
        headers={
            "traceparent": incoming_tp,
            "X-Correlation-Id": incoming_corr,
            "X-Actor-Id": "spoofed-root",
            "X-Actor-Type": "agent",
            "X-User-Role": "admin",
            "X-Session-Id": "forged-session-999",
        },
    )
    assert res.status_code == 200
    assert res.headers["X-Correlation-Id"] == incoming_corr
    assert res.headers["X-Request-Id"]
    resp_tp = parse_w3c_traceparent(res.headers.get("traceparent"))
    assert resp_tp is not None
    assert resp_tp[0] == incoming_trace
    assert resp_tp[1] != incoming_parent_span  # fresh server hop span_id

    with SessionLocal() as db:
        access_events = query_structured_events(db, correlation_id=incoming_corr, action="http.access")
        assert len(access_events) >= 1
        ev = access_events[0]
        assert ev["trace_id"] == incoming_trace
        assert ev["actor_id"] == "local-admin"  # NEVER spoofed-root
        assert ev["actor_type"] == "local_admin"  # NEVER agent
        assert ev["session_id"] is None  # NEVER forged-session-999
        assert ev["details"]["spoofed_headers_count"] == 4

        spoof_alerts = query_structured_events(
            db, correlation_id=incoming_corr, action="context.spoofed_header_ignored", category="SECURITY"
        )
        assert len(spoof_alerts) == 1
        assert "x-actor-id" in spoof_alerts[0]["details"]["ignored_headers"]

    # Malformed / all-zero traceparent and CRLF-injected correlation ID are replaced with fresh valid IDs
    bad_ctx = normalize_incoming_context(
        {
            "traceparent": "00-00000000000000000000000000000000-0000000000000000-01",
            "X-Correlation-Id": "bad\r\ninjected",
            "X-Actor-Id": "evil",
        },
        trusted_boundary=False,
    )
    assert bad_ctx.trace_id != "0" * 32
    assert len(bad_ctx.trace_id) == 32
    assert "\n" not in bad_ctx.correlation_id
    assert bad_ctx.actor_id is None
    assert bad_ctx.actor_type is None
    assert bad_ctx.spoofed_headers == ("x-actor-id",)


@pytest.mark.integration
def test_log02_end_to_end_api_audit_outbox_worker_and_retry_correlation(client, monkeypatch):
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    proj = client.post("/api/v1/projects", json={"name": "Corr-Project"}).json()
    env = client.post(f"/api/v1/projects/{proj['id']}/environments", json={"name": "PROD"}).json()
    twin = client.post(f"/api/v1/environments/{env['id']}/twins", json={"name": "Corr-Twin"}).json()

    corr_id = str(uuid.uuid4())
    op_id = str(uuid.uuid4())
    trace_id = new_trace_id()
    parent_span = new_span_id()

    save_res = client.put(
        f"/api/v1/twins/{twin['id']}/model",
        headers={
            "X-Correlation-Id": corr_id,
            "X-Operation-Id": op_id,
            "traceparent": f"00-{trace_id}-{parent_span}-01",
        },
        json={
            "schema_version": "0.1",
            "components": [{"id": "api-1", "name": "API", "type_key": "fastapi", "properties": {}}],
            "relationships": [],
            "expected_revision": 0,
        },
    )
    assert save_res.status_code == 200, save_res.text

    with SessionLocal() as db:
        audit_row = db.scalar(
            select(AuditLog).where(AuditLog.action == "model.save", AuditLog.correlation_id == corr_id)
        )
        assert audit_row is not None
        assert audit_row.operation_id == op_id
        assert audit_row.request_id == save_res.headers["X-Request-Id"]

        outbox_row = db.scalar(
            select(Outbox).where(Outbox.twin_id == twin["id"], Outbox.revision == 1)
        )
        assert outbox_row is not None
        assert outbox_row.correlation_id == corr_id
        assert outbox_row.trace_id == trace_id
        assert outbox_row.operation_id == op_id
        assert outbox_row.parent_event_id == audit_row.event_id

    # Attempt 1: transient Neo4j failure keeps outbox row and emits failed GRAPH event with same correlation/operation
    def _fail_once(*_a, **_kw):
        raise ConnectionError("Neo4j temporarily unreachable")

    monkeypatch.setattr(graph_worker, "project", _fail_once)
    with pytest.raises(ConnectionError):
        graph_worker.process_one(SimpleNamespace())

    # Attempt 2 (retry): succeeds and emits completed GRAPH event with same correlation/operation & NEW event_id/span_id
    monkeypatch.setattr(graph_worker, "project", lambda *_a, **_kw: None)
    monkeypatch.setattr(graph_worker, "project_security", lambda *_a, **_kw: None)
    assert graph_worker.process_one(SimpleNamespace()) is True

    with SessionLocal() as db:
        chain = query_structured_events(db, correlation_id=corr_id, limit=50)
        actions = {e["action"] for e in chain}
        assert {"http.access", "graph.projection.failed", "graph.projection.completed"}.issubset(actions)

        failed_ev = next(e for e in chain if e["action"] == "graph.projection.failed")
        ok_ev = next(e for e in chain if e["action"] == "graph.projection.completed")

        assert failed_ev["correlation_id"] == corr_id
        assert ok_ev["correlation_id"] == corr_id
        assert failed_ev["trace_id"] == trace_id
        assert ok_ev["trace_id"] == trace_id
        assert failed_ev["operation_id"] == op_id
        assert ok_ev["operation_id"] == op_id
        assert failed_ev["parent_event_id"] == audit_row.event_id
        assert ok_ev["parent_event_id"] == audit_row.event_id
        assert failed_ev["event_id"] != ok_ev["event_id"]
        assert failed_ev["span_id"] != ok_ev["span_id"]


@pytest.mark.integration
def test_log02_parallel_requests_keep_strict_context_isolation(client):
    pairs = [(f"par-corr-{i}-{uuid.uuid4().hex[:8]}", new_trace_id()) for i in range(6)]

    def _call(pair: tuple[str, str]):
        cid, tid = pair
        r = client.get(
            "/api/v1/projects",
            headers={"X-Correlation-Id": cid, "traceparent": f"00-{tid}-{new_span_id()}-01"},
        )
        return cid, tid, r.status_code, r.headers.get("X-Correlation-Id"), r.headers.get("traceparent")

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_call, pairs))

    for cid, tid, status, resp_cid, resp_tp in results:
        assert status == 200
        assert resp_cid == cid
        parsed = parse_w3c_traceparent(resp_tp)
        assert parsed is not None and parsed[0] == tid

    with SessionLocal() as db:
        for cid, tid in pairs:
            evs = query_structured_events(db, correlation_id=cid, action="http.access")
            assert len(evs) == 1
            assert evs[0]["trace_id"] == tid


@pytest.mark.contract
def test_log02_full_agent_mcp_snapshot_iac_git_pr_chain_contract(client):
    """Verify Agent -> MCP -> API -> snapshot -> IaC -> Git -> PR identifiers fit the contract without changes."""
    corr_id = new_event_id()
    trace_id = new_trace_id()
    op_id = new_event_id()
    snap_id = str(uuid.uuid4())
    ctx = CorrelationContext(
        correlation_id=corr_id,
        trace_id=trace_id,
        span_id=new_span_id(),
        request_id=new_event_id(),
        operation_id=op_id,
        actor_id="agent-infra-01",
        actor_type="agent",
        project_id=str(uuid.uuid4()),
        component_id="edge-nginx",
        change_id="chg-2026-001",
        snapshot_id=snap_id,
        repository_id="github.com/redlinski-robert/infratwin-studio",
        job_id="pr-job-42",
    )
    headers = ctx.to_propagation_headers()
    assert headers["X-Correlation-Id"] == corr_id
    assert parse_w3c_traceparent(headers["traceparent"])[0] == trace_id  # type: ignore[index]

    with correlation_scope(ctx):
        ev1 = emit_event(
            module="infratwin.mcp",
            source="mcp",
            action="mcp.iac.export",
            category="MCP",
            level="INFO",
            outcome="success",
        )
        assert ev1 is not None
        ev2 = emit_event(
            module="infratwin.git",
            source="git",
            action="git.pr.create",
            category="GIT",
            level="INFO",
            outcome="success",
            parent_event_id=ev1.event_id,
        )
        assert ev2 is not None

    with SessionLocal() as db:
        chain = query_structured_events(db, correlation_id=corr_id, snapshot_id=snap_id, job_id="pr-job-42")
        assert len(chain) == 2
        git_ev = next(e for e in chain if e["action"] == "git.pr.create")
        assert git_ev["actor_type"] == "agent"
        assert git_ev["component_id"] == "edge-nginx"
        assert git_ev["change_id"] == "chg-2026-001"
        assert git_ev["repository_id"] == "github.com/redlinski-robert/infratwin-studio"
        assert git_ev["parent_event_id"] == ev1.event_id
