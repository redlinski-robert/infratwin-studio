"""INFRA-29 (LOG-03) & INFRA-31 (QA-LOG-01): End-to-end Event Explorer, RBAC scoping, CSV/JSON safe export,
correlation timeline (API -> Audit -> Outbox -> Worker retry), failure/overflow/tamper/retention, concurrency, and p95 latency tests.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import time
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import select, text

from app.core.audit import (
    AuditLockTimeoutError,
    archive_and_prune_audit_logs,
    get_audit_write_failure_count,
    record_audit,
    record_audit_durable,
    reset_audit_write_failure_count,
    verify_audit_chain,
)
from app.core.auth import (
    Actor,
    ROLE_PERMISSIONS,
    _is_critical_deny_permission,
    reset_auth_deny_throttle,
)
from app.core.correlation import new_span_id, new_trace_id
from app.core.structured_logging import (
    StructuredEventSink,
    emit_event,
    prune_structured_events,
)
from app.db import SessionLocal
from app.domain.event_explorer import (
    encode_cursor,
    escape_csv_cell,
    get_correlation_timeline,
    query_event_explorer,
    reset_audit_read_dedupe_cache,
)
from app.models import AuditLog, Outbox, ProjectMembership, StructuredEvent
from app.workers import graph_worker

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _create_user_and_login(
    client,
    admin_hdr: dict[str, str],
    username: str,
    password: str,
    *,
    global_role: str = "member",
) -> tuple[str, dict[str, str]]:
    u = client.post(
        f"{P}/auth/users",
        headers=admin_hdr,
        json={
            "username": username,
            "display_name": username.title(),
            "password": password,
            "global_role": global_role,
        },
    )
    assert u.status_code == 201, u.text
    uid = u.json()["id"]
    return uid, _login(client, username, password)


def _setup_rbac_two_projects(client, monkeypatch):
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "QaLog01TestMasterKey2026Strong!")
    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "single_user")
    admin_u = client.post(
        f"{P}/auth/users",
        json={
            "username": "qa_admin",
            "display_name": "QA Admin",
            "password": "AdminPassword123!",
            "global_role": "admin",
        },
    )
    assert admin_u.status_code == 201, admin_u.text

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    admin_hdr = _login(client, "qa_admin", "AdminPassword123!")

    proj_a = client.post(f"{P}/projects", headers=admin_hdr, json={"name": "LogProj-Alpha"}).json()
    proj_b = client.post(f"{P}/projects", headers=admin_hdr, json={"name": "LogProj-Beta"}).json()

    roles_map: dict[str, dict[str, str]] = {"admin": admin_hdr}
    for uname, role, pid in (
        ("viewer_a", "viewer", proj_a["id"]),
        ("arch_a", "architect", proj_a["id"]),
        ("auditor_a", "auditor", proj_a["id"]),
        ("sec_a", "security_analyst", proj_a["id"]),
        ("devops_b", "devops", proj_b["id"]),
    ):
        uid, hdr = _create_user_and_login(client, admin_hdr, uname, "UserPass12345!")
        m = client.put(
            f"{P}/projects/{pid}/members",
            headers=admin_hdr,
            json={"user_id": uid, "role": role},
        )
        assert m.status_code == 200, m.text
        roles_map[uname] = hdr

    return proj_a, proj_b, roles_map


@pytest.mark.integration
@pytest.mark.contract
def test_log03_tabs_filters_exact_id_search_and_deterministic_cursor_pagination(client):
    proj = client.post(f"{P}/projects", json={"name": "ExplorerFilterProj"}).json()
    pid = proj["id"]
    corr_target = f"corr-{uuid.uuid4().hex[:16]}"
    req_target = f"req-{uuid.uuid4().hex[:16]}"

    # Seed deterministic technical & security events with distinct timestamps
    base_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    seeded_ids: list[str] = []
    with SessionLocal() as db:
        for i in range(7):
            eid = str(uuid.uuid4())
            seeded_ids.append(eid)
            db.add(
                StructuredEvent(
                    event_id=eid,
                    schema_version="1.0",
                    timestamp=base_ts + timedelta(seconds=i * 10),
                    category="COMPONENT" if i % 2 == 0 else "SIMULATION",
                    level="ERROR" if i == 5 else "INFO",
                    module="infratwin.models",
                    source="api",
                    action=f"component.op.{i}",
                    outcome="failure" if i == 5 else "success",
                    duration_ms=float(10 + i),
                    correlation_id=corr_target if i == 3 else f"corr-other-{i}",
                    request_id=req_target if i == 4 else None,
                    actor_id="alice-dev",
                    actor_type="user",
                    project_id=pid,
                    component_id="db-primary" if i in (2, 5) else "web-01",
                    details={"seq": i},
                )
            )
        sec_eid = str(uuid.uuid4())
        db.add(
            StructuredEvent(
                event_id=sec_eid,
                schema_version="1.0",
                timestamp=base_ts + timedelta(seconds=100),
                category="SECURITY",
                level="WARNING",
                module="infratwin.security",
                source="api",
                action="security.alert.probe",
                outcome="denied",
                actor_id="suspicious-user",
                actor_type="user",
                project_id=pid,
                details={"reason": "test_probe"},
            )
        )
        db.commit()

    # 1. Meta endpoint returns tab capabilities & registered categories
    meta = client.get(f"{P}/events/meta")
    assert meta.status_code == 200
    assert meta.json()["tabs"] == {"technical": True, "security": True, "audit": True}

    # 2. Tab separation: technical excludes SECURITY/AUDIT; security returns only security categories
    tech = client.get(f"{P}/events", params={"tab": "technical", "project_id": pid, "actor_id": "alice-dev"}).json()
    assert tech["total_count"] == 7
    assert all(item["category"] not in ("SECURITY", "AUTHENTICATION", "AUTHORIZATION", "AUDIT") for item in tech["items"])

    sec = client.get(f"{P}/events", params={"tab": "security", "project_id": pid}).json()
    assert any(item["event_id"] == sec_eid for item in sec["items"])
    assert all(item["category"] in ("SECURITY", "AUTHENTICATION", "AUTHORIZATION") for item in sec["items"])

    # 3. Filters: component_id, level, time range, exact full-ID search (event_id, correlation_id, request_id)
    comp_res = client.get(
        f"{P}/events",
        params={"tab": "technical", "project_id": pid, "component_id": "db-primary", "level": "ERROR"},
    ).json()
    assert comp_res["total_count"] == 1
    assert comp_res["items"][0]["event_id"] == seeded_ids[5]

    by_eid = client.get(f"{P}/events", params={"tab": "technical", "project_id": pid, "q": seeded_ids[2]}).json()
    assert by_eid["total_count"] == 1
    assert by_eid["items"][0]["event_id"] == seeded_ids[2]

    by_req = client.get(f"{P}/events", params={"tab": "technical", "project_id": pid, "q": req_target}).json()
    assert by_req["total_count"] == 1
    assert by_req["items"][0]["event_id"] == seeded_ids[4]

    detail = client.get(f"{P}/events/{seeded_ids[5]}")
    assert detail.status_code == 200
    assert detail.json()["event_id"] == seeded_ids[5]
    assert detail.json()["details"] == {"seq": 5}

    # 4. Deterministic keyset cursor pagination across 3 pages even when a newer event arrives mid-pagination
    p1 = client.get(
        f"{P}/events",
        params={"tab": "technical", "project_id": pid, "actor_id": "alice-dev", "limit": 3, "order": "desc"},
    ).json()
    assert len(p1["items"]) == 3
    assert p1["has_more"] is True
    assert p1["next_cursor"]

    # Insert brand-new event while paginating older pages -> keyset cursor MUST NOT shift or duplicate items
    with SessionLocal() as db:
        db.add(
            StructuredEvent(
                event_id=str(uuid.uuid4()),
                schema_version="1.0",
                timestamp=base_ts + timedelta(seconds=999),
                category="COMPONENT",
                level="INFO",
                module="infratwin.models",
                source="api",
                action="component.newer",
                outcome="success",
                actor_id="alice-dev",
                actor_type="user",
                project_id=pid,
                details={},
            )
        )
        db.commit()

    p2 = client.get(
        f"{P}/events",
        params={
            "tab": "technical",
            "project_id": pid,
            "actor_id": "alice-dev",
            "limit": 3,
            "order": "desc",
            "cursor": p1["next_cursor"],
        },
    ).json()
    assert len(p2["items"]) == 3
    assert p2["has_more"] is True

    p3 = client.get(
        f"{P}/events",
        params={
            "tab": "technical",
            "project_id": pid,
            "actor_id": "alice-dev",
            "limit": 3,
            "order": "desc",
            "cursor": p2["next_cursor"],
        },
    ).json()
    assert len(p3["items"]) == 1
    assert p3["has_more"] is False
    collected = [x["event_id"] for x in (p1["items"] + p2["items"] + p3["items"])]
    assert collected == list(reversed(seeded_ids))

    # 5. Invalid filter / tampered cursor / cross-tab cursor replay return 422
    assert (
        client.get(
            f"{P}/events",
            params={"tab": "audit", "cursor": p1["next_cursor"]},
        ).status_code
        == 422
    )
    assert client.get(f"{P}/events", params={"tab": "technical", "cursor": "not-valid-base64!!!"}).status_code == 422
    assert (
        client.get(
            f"{P}/events",
            params={
                "tab": "technical",
                "from_time": "2026-12-02T00:00:00Z",
                "to_time": "2026-12-01T00:00:00Z",
            },
        ).status_code
        == 422
    )
    assert client.get(f"{P}/events", params={"tab": "technical", "level": "BOGUS"}).status_code == 422


@pytest.mark.security
@pytest.mark.integration
def test_log03_rbac_six_role_isolation_dedicated_audit_view_and_export_scope(client, monkeypatch):
    proj_a, proj_b, roles = _setup_rbac_two_projects(client, monkeypatch)
    pid_a, pid_b = proj_a["id"], proj_b["id"]
    shared_corr_a = f"corr-alpha-{uuid.uuid4().hex[:12]}"

    # Seed distinct events in Project A, Project B, and Global (project_id=None)
    eid_a = str(uuid.uuid4())
    eid_b = str(uuid.uuid4())
    eid_global = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(
            StructuredEvent(
                event_id=eid_a,
                schema_version="1.0",
                timestamp=datetime.now(timezone.utc),
                category="COMPONENT",
                level="INFO",
                module="infratwin.models",
                source="api",
                action="alpha.comp.event",
                outcome="success",
                correlation_id=shared_corr_a,
                actor_id="qa_admin",
                actor_type="user",
                project_id=pid_a,
                component_id="comp-alpha",
                details={"env": "alpha"},
            )
        )
        db.add(
            StructuredEvent(
                event_id=eid_b,
                schema_version="1.0",
                timestamp=datetime.now(timezone.utc),
                category="COMPONENT",
                level="INFO",
                module="infratwin.models",
                source="api",
                action="beta.comp.event",
                outcome="success",
                actor_id="qa_admin",
                actor_type="user",
                project_id=pid_b,
                component_id="comp-beta",
                details={"env": "beta"},
            )
        )
        db.add(
            StructuredEvent(
                event_id=eid_global,
                schema_version="1.0",
                timestamp=datetime.now(timezone.utc),
                category="SYSTEM",
                level="INFO",
                module="infratwin.system",
                source="system",
                action="system.global.heartbeat",
                outcome="success",
                actor_id="system",
                actor_type="system",
                project_id=None,
                details={"scope": "global"},
            )
        )
        record_audit(
            db,
            actor_id="qa_admin",
            actor_name="qa_admin",
            actor_role="admin",
            action="alpha.model.save",
            resource_type="twin",
            resource_id="twin-a",
            project_id=pid_a,
            correlation_id=shared_corr_a,
            details={"note": "alpha-audit"},
        )
        record_audit(
            db,
            actor_id="qa_admin",
            actor_name="qa_admin",
            actor_role="admin",
            action="beta.model.save",
            resource_type="twin",
            resource_id="twin-b",
            project_id=pid_b,
            details={"note": "beta-audit"},
        )
        db.commit()

    # 1. Project viewer/architect on A see ONLY Project A technical events (never B, never global)
    for role_key in ("viewer_a", "arch_a"):
        hdr = roles[role_key]
        tech = client.get(f"{P}/events", headers=hdr, params={"tab": "technical"}).json()
        returned_pids = {item["project_id"] for item in tech["items"]}
        assert returned_pids <= {pid_a}
        assert all(item["event_id"] not in (eid_b, eid_global) for item in tech["items"])

        # Foreign project_id filter is denied with 403
        assert client.get(f"{P}/events", headers=hdr, params={"tab": "technical", "project_id": pid_b}).status_code == 403
        assert (
            client.get(f"{P}/events/export", headers=hdr, params={"tab": "technical", "format": "json", "project_id": pid_b}).status_code
            == 403
        )
        # Dedicated audit view & audit export are strictly 403 for viewer/architect
        assert client.get(f"{P}/events", headers=hdr, params={"tab": "audit"}).status_code == 403
        assert client.get(f"{P}/events/export", headers=hdr, params={"tab": "audit", "format": "csv"}).status_code == 403
        # Foreign event_id lookup returns 404 (no cross-project existence leak)
        assert client.get(f"{P}/events/{eid_b}", headers=hdr).status_code == 404
        assert client.get(f"{P}/events/{eid_global}", headers=hdr).status_code == 404

        # Correlation timeline for Project A strips AuditLog rows for roles without audit:read
        tl = client.get(f"{P}/events/correlations/{shared_corr_a}", headers=hdr).json()
        assert any(i["event_id"] == eid_a for i in tl["items"])
        assert all(i["source_store"] != "audit_log" for i in tl["items"])

    # 2. Auditor & security_analyst on A have dedicated audit view scoped strictly to Project A
    for role_key in ("auditor_a", "sec_a"):
        hdr = roles[role_key]
        meta = client.get(f"{P}/events/meta", headers=hdr).json()
        assert meta["tabs"]["audit"] is True

        aud = client.get(f"{P}/events", headers=hdr, params={"tab": "audit"})
        assert aud.status_code == 200
        aud_items = aud.json()["items"]
        assert any(i["action"] == "alpha.model.save" for i in aud_items)
        assert all(i["project_id"] == pid_a for i in aud_items)
        assert all(i["action"] != "beta.model.save" for i in aud_items)

        # Cannot query or export Project B audit logs
        assert client.get(f"{P}/events", headers=hdr, params={"tab": "audit", "project_id": pid_b}).status_code == 403
        assert (
            client.get(f"{P}/events/export", headers=hdr, params={"tab": "audit", "format": "json", "project_id": pid_b}).status_code
            == 403
        )

        # Correlation timeline includes AuditLog for Project A
        tl = client.get(f"{P}/events/correlations/{shared_corr_a}", headers=hdr).json()
        assert any(i["source_store"] == "structured_event" and i["event_id"] == eid_a for i in tl["items"])
        assert any(i["source_store"] == "audit_log" and i["action"] == "alpha.model.save" for i in tl["items"])

    # 3. Admin sees global + A + B across all 3 tabs
    adm_tech = client.get(f"{P}/events", headers=roles["admin"], params={"tab": "technical", "limit": 200}).json()
    adm_eids = {i["event_id"] for i in adm_tech["items"]}
    assert {eid_a, eid_b, eid_global} <= adm_eids


@pytest.mark.security
@pytest.mark.contract
def test_log03_export_json_csv_secret_redaction_and_csv_formula_injection_defense(client):
    proj = client.post(f"{P}/projects", json={"name": "ExportSafetyProj"}).json()
    pid = proj["id"]

    # Unit check on OWASP CSV injection vectors
    for payload in ("=CMD|' /C calc'!A0", "+1+1", "-2+3", "@SUM(1+1)", "\t=1+1", "  =EVIL()"):
        escaped = escape_csv_cell(payload)
        assert escaped.startswith("'"), f"Failed to escape CSV formula: {payload!r} -> {escaped!r}"

    # Seed event with nested secrets (injected directly into DB to verify export-time defense-in-depth redaction)
    # AND CSV formula injection payloads in fields
    secret_sk = "sk-" + "proj-" + ("0" * 20)
    secret_bearer = "Bearer " + ("a" * 24) + "." + ("b" * 24) + ".sig"
    secret_pve = "PVEAPIToken=root@pam!ci=" + ("0" * 8) + "-aaaa-bbbb-cccc-" + ("0" * 12)
    secret_url = "https://dbadmin:UltraSecretPass!@pg.internal:5432/prod"
    dirty_eid = str(uuid.uuid4())
    with SessionLocal() as db:
        db.add(
            StructuredEvent(
                event_id=dirty_eid,
                schema_version="1.0",
                timestamp=datetime.now(timezone.utc),
                category="COMPONENT",
                level="WARNING",
                module="infratwin.test",
                source="api",
                action="=HYPERLINK(\"http://evil\",\"click\")",
                outcome="partial",
                actor_id="+evil_actor",
                actor_type="user",
                project_id=pid,
                component_id="@comp_formula",
                details={
                    "formula": "-2+5",
                    "nested": {
                        "api_key": secret_sk,
                        "deep_list": [
                            {"token": secret_bearer},
                            {"pve": secret_pve},
                            {"dsn": secret_url},
                        ],
                    },
                },
            )
        )
        db.commit()

    # 1. JSON Export: zero secret leaks + AuditLog event.export recorded
    json_res = client.get(
        f"{P}/events/export",
        params={"tab": "technical", "format": "json", "project_id": pid, "q": dirty_eid},
    )
    assert json_res.status_code == 200
    assert json_res.headers.get("X-Content-Type-Options") == "nosniff"
    assert "attachment; filename=\"infratwin-events-technical-" in json_res.headers.get("Content-Disposition", "")
    raw_json = json_res.text
    for leak in (secret_sk, secret_bearer, secret_pve, "UltraSecretPass!"):
        assert leak not in raw_json
    parsed = json.loads(raw_json)
    assert parsed["exported_count"] == 1
    assert parsed["items"][0]["details"]["nested"]["api_key"] == "[REDACTED]"

    # 2. CSV Export: zero secret leaks + all formula cells neutralized with leading apostrophe
    csv_res = client.get(
        f"{P}/events/export",
        params={"tab": "technical", "format": "csv", "project_id": pid, "q": dirty_eid},
    )
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers.get("content-type", "")
    for leak in (secret_sk, secret_bearer, secret_pve, "UltraSecretPass!"):
        assert leak not in csv_res.text

    reader = list(csv.DictReader(io.StringIO(csv_res.text)))
    assert len(reader) == 1
    row = reader[0]
    assert row["action"].startswith("'=")
    assert row["actor_id"].startswith("'+")
    assert row["component_id"].startswith("'@")

    # 3. Verify export actions recorded in AuditLog
    with SessionLocal() as db:
        export_audits = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "event.export", AuditLog.project_id == pid))
        )
        assert len(export_audits) >= 2


@pytest.mark.integration
def test_qa_log01_e2e_request_outbox_worker_retry_audit_and_correlation_timeline(client, monkeypatch):
    """QA-LOG-01: Full E2E flow from HTTP request (with spoofed headers) -> Audit -> Outbox -> Worker fail & retry -> Event Explorer timeline."""
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    proj = client.post(f"{P}/projects", json={"name": "QaLog01E2ECorp"}).json()
    pid = proj["id"]
    twin = client.post(f"{P}/projects/{pid}/twins", json={"name": "MainTwin"}).json()
    tid = twin["id"]

    corr_id = f"corr-e2e-{uuid.uuid4().hex[:14]}"
    trace_id = new_trace_id()
    parent_span = new_span_id()

    # 1. Save model with W3C traceparent, correlation_id, and spoofed X-Actor-Id header
    save = client.put(
        f"{P}/twins/{tid}/model",
        headers={
            "X-Correlation-Id": corr_id,
            "traceparent": f"00-{trace_id}-{parent_span}-01",
            "X-Actor-Id": "forged-attacker",
            "X-User-Role": "root",
        },
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": [
                {
                    "id": "api-node",
                    "name": "Orders API",
                    "type_key": "app_basic",
                    "type_version": 1,
                    "properties": {},
                    "layout": {"x": 10, "y": 20},
                }
            ],
            "relationships": [],
        },
    )
    assert save.status_code == 200, save.text
    assert save.headers["X-Correlation-Id"] == corr_id

    # 2. Simulate graph worker failure on first attempt, then successful retry on second attempt
    calls = {"count": 0}

    def flaky_project(*_args, **_kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("Transient Neo4j connection reset sk-proj-WorkerSecret1234567890")

    monkeypatch.setattr(graph_worker, "project", flaky_project)
    monkeypatch.setattr(graph_worker, "project_security", lambda *_a, **_kw: None)

    # Attempt 1: fails transiently -> records graph.projection.failed with correlation_id & redacted error
    with pytest.raises(RuntimeError):
        graph_worker.process_one(SimpleNamespace())

    # Attempt 2: succeeds -> records graph.projection.completed with same correlation_id
    assert graph_worker.process_one(SimpleNamespace()) is True
    assert calls["count"] == 2

    # 3. Verify unified chronological timeline via Event Explorer API
    tl_res = client.get(f"{P}/events/correlations/{corr_id}")
    assert tl_res.status_code == 200, tl_res.text
    tl = tl_res.json()
    actions = [item["action"] for item in tl["items"]]
    assert "context.spoofed_header_ignored" in actions
    assert "model.save" in actions
    assert "component.changed" in actions
    assert "http.access" in actions
    assert "graph.projection.failed" in actions
    assert "graph.projection.completed" in actions

    # Verify secret inside worker exception was redacted in timeline AND offsets are monotonic
    failed_ev = next(i for i in tl["items"] if i["action"] == "graph.projection.failed")
    assert failed_ev["error"] is not None
    assert "WorkerSecret" not in failed_ev["error"]["message"]
    assert "[REDACTED]" in failed_ev["error"]["message"]
    offsets = [i["offset_ms"] for i in tl["items"]]
    assert offsets == sorted(offsets)

    # Verify embedded component logs lookup returns the component.changed event
    comp_logs = client.get(
        f"{P}/events",
        params={"tab": "technical", "project_id": pid, "component_id": "api-node"},
    ).json()
    assert any(i["action"] == "component.changed" and i["correlation_id"] == corr_id for i in comp_logs["items"])

    # Verify Outbox was drained after successful retry
    with SessionLocal() as db:
        assert list(db.scalars(select(Outbox).where(Outbox.twin_id == tid))) == []


@pytest.mark.integration
@pytest.mark.security
def test_qa_log01_failure_overflow_tamper_retention_concurrency_and_p95_budget(client, monkeypatch):
    """QA-LOG-01: Validates queue overflow drop signaling, audit tamper & archival retention, concurrency safety, and p95 latency."""
    monkeypatch.setenv("INFRATWIN_LOG_QUEUE_MAX", "5")
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    def broken_factory():
        raise RuntimeError("Simulated DB outage")

    sink = StructuredEventSink(
        stdout_stream=stdout_buf,
        stderr_stream=stderr_buf,
        session_factory=broken_factory,
    )
    for i in range(12):
        emit_event(
            module="infratwin.resilience",
            source="worker",
            action="resilience.test",
            category="TASK",
            level="INFO",
            details={"idx": i, "secret_token": "sk-" + "proj-NeverLeak" + ("0" * 16)},
            persist_now=True,
            sink=sink,
        )
    st = sink.stats()
    assert st["emitted_count"] == 12
    assert st["dropped_count"] > 0
    assert st["storage_error_count"] > 0
    assert "NeverLeak" not in stdout_buf.getvalue()
    assert "logging.dropped" in stderr_buf.getvalue()

    # Seed projects and run concurrent audit + technical writes alongside concurrent Event Explorer reads
    proj1 = client.post(f"{P}/projects", json={"name": "PerfProj-1"}).json()
    proj2 = client.post(f"{P}/projects", json={"name": "PerfProj-2"}).json()
    pid1, pid2 = proj1["id"], proj2["id"]

    def worker_audit_write(idx: int) -> None:
        record_audit_durable(
            actor_id="qa-worker",
            actor_name="qa-worker",
            actor_role="admin",
            action=f"concurrent.op.{idx}",
            resource_type="twin",
            resource_id=f"twin-{idx}",
            project_id=pid1 if idx % 2 == 0 else pid2,
            details={"idx": idx},
        )

    def worker_read(idx: int) -> int:
        res = client.get(f"{P}/events", params={"tab": "technical", "project_id": pid1, "limit": 25})
        return res.status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        write_futs = [pool.submit(worker_audit_write, i) for i in range(12)]
        read_futs = [pool.submit(worker_read, i) for i in range(6)]
        for f in write_futs:
            f.result()
        read_codes = [f.result() for f in read_futs]
    assert all(code == 200 for code in read_codes)

    with SessionLocal() as db:
        chain_ok = verify_audit_chain(db)
        assert chain_ok["valid"] is True, chain_ok["issues"]

    # Retention pruning on StructuredEvent NEVER removes AuditLog entries
    old_ts = datetime.now(timezone.utc) - timedelta(days=45)
    with SessionLocal() as db:
        audit_before = len(list(db.scalars(select(AuditLog))))
        db.add(
            StructuredEvent(
                event_id=str(uuid.uuid4()),
                schema_version="1.0",
                timestamp=old_ts,
                category="TASK",
                level="INFO",
                module="infratwin.retention",
                source="worker",
                action="old.task",
                outcome="success",
                project_id=pid1,
                details={},
            )
        )
        db.commit()
        pruned = prune_structured_events(db, retention_days=30, max_rows=50000)
        assert pruned >= 1
        assert len(list(db.scalars(select(AuditLog)))) == audit_before

        # Authorized audit archival anchors checkpoint and preserves chain continuity
        arch = archive_and_prune_audit_logs(
            db,
            before_timestamp=datetime.now(timezone.utc) + timedelta(seconds=1),
            created_by="qa-retention",
        )
        assert arch["archived_count"] > 0
        assert arch["checkpoint"] is not None
        record_audit(
            db,
            actor_id="qa-worker",
            actor_name="qa-worker",
            actor_role="admin",
            action="post.archive.event",
            resource_type="project",
            resource_id=pid1,
            project_id=pid1,
        )
        db.commit()
        post_arch_verify = verify_audit_chain(db)
        assert post_arch_verify["valid"] is True, post_arch_verify["issues"]

    # Representative volume p95 benchmark (500 structured events -> measure p95 filtered query & write)
    write_samples_ms: list[float] = []
    now_ref = datetime.now(timezone.utc)
    with SessionLocal() as db:
        batch_rows = [
            StructuredEvent(
                event_id=str(uuid.uuid4()),
                schema_version="1.0",
                timestamp=now_ref - timedelta(seconds=i),
                category="COMPONENT" if i % 3 == 0 else "ACCESS",
                level="WARNING" if i % 10 == 0 else "INFO",
                module="infratwin.bench",
                source="api",
                action="bench.event",
                outcome="success",
                project_id=pid1 if i % 2 == 0 else pid2,
                component_id=f"comp-{i % 15}",
                details={"i": i},
            )
            for i in range(500)
        ]
        db.add_all(batch_rows)
        db.commit()

    # Measure 20 individual write samples and 30 filtered Event Explorer queries for p95
    for i in range(20):
        t0 = time.perf_counter()
        with SessionLocal() as db:
            db.add(
                StructuredEvent(
                    event_id=str(uuid.uuid4()),
                    schema_version="1.0",
                    timestamp=datetime.now(timezone.utc),
                    category="COMPONENT",
                    level="INFO",
                    module="infratwin.bench",
                    source="api",
                    action="bench.single.write",
                    outcome="success",
                    project_id=pid1,
                    component_id="comp-0",
                    details={"n": i},
                )
            )
            db.commit()
        write_samples_ms.append((time.perf_counter() - t0) * 1000.0)

    query_samples_ms: list[float] = []
    for _ in range(30):
        t0 = time.perf_counter()
        qres = client.get(
            f"{P}/events",
            params={
                "tab": "technical",
                "project_id": pid1,
                "category": "COMPONENT",
                "component_id": "comp-0",
                "limit": 50,
            },
        )
        assert qres.status_code == 200
        query_samples_ms.append((time.perf_counter() - t0) * 1000.0)

    write_samples_ms.sort()
    query_samples_ms.sort()
    p95_write = write_samples_ms[int(len(write_samples_ms) * 0.95) - 1]
    p95_query = query_samples_ms[int(len(query_samples_ms) * 0.95) - 1]
    assert p95_write < 250.0, f"Write p95 regression: {p95_write:.2f} ms"
    assert p95_query < 500.0, f"Event Explorer query p95 regression: {p95_query:.2f} ms"

    # Finally verify tamper detection still catches raw SQL mutation on latest audit row
    with SessionLocal() as db:
        last_row = db.scalar(select(AuditLog).order_by(AuditLog.chain_seq.desc()).limit(1))
        assert last_row is not None
        db.execute(
            text("UPDATE audit_logs SET action = 'tampered.qa' WHERE id = :rid"),
            {"rid": last_row.id},
        )
        db.commit()
        tampered = verify_audit_chain(db)
        assert tampered["valid"] is False
        assert any(i["issue"] == "hash_mismatch" for i in tampered["issues"])


@pytest.mark.contract
@pytest.mark.security
def test_log03_review_cursor_bounds_audit_read_dedupe_bounded_count_and_correlation_limit(client, monkeypatch):
    """Covers review findings: cursor overflow/bigint bounds -> 422, auto_refresh ignored on tab=audit,
    per-page audit.read deduplication & post-write cache marking, bounded COUNT(*) without WHERE (admin Audit),
    and SQL-limited correlation timeline.
    """
    proj = client.post(f"{P}/projects", json={"name": "ReviewBoundsProj"}).json()
    pid = proj["id"]

    # 1. Manipulated out-of-bounds cursors MUST return 422 (never 500 OverflowError / PG DataError)
    bad_cursors = [
        ("technical", {"tab": "technical", "order": "desc", "ts_us": 10**20, "id": 1}),
        ("technical", {"tab": "technical", "order": "desc", "ts_us": -1, "id": 1}),
        ("technical", {"tab": "technical", "order": "desc", "ts_us": 4_102_444_800_000_001, "id": 1}),
        ("technical", {"tab": "technical", "order": "desc", "ts_us": 1_700_000_000_000_000, "id": 1 << 63}),
        ("technical", {"tab": "technical", "order": "desc", "ts_us": 1_700_000_000_000_000, "id": 0}),
        ("technical", {"tab": "technical", "order": "desc", "ts_us": True, "id": 1}),
        ("audit", {"tab": "audit", "order": "desc", "chain_seq": 1 << 63}),
        ("audit", {"tab": "audit", "order": "desc", "chain_seq": 0}),
        ("audit", {"tab": "audit", "order": "desc", "chain_seq": True}),
    ]
    for tab_name, payload in bad_cursors:
        tok = encode_cursor(payload)
        res = client.get(f"{P}/events", params={"tab": tab_name, "cursor": tok})
        assert res.status_code == 422, f"Expected 422 for {payload!r}, got {res.status_code}: {res.text}"

    # 2. Seed enough audit & technical rows for dedupe, bounded count, and correlation SQL limit checks
    corr_flood = f"corr-flood-{uuid.uuid4().hex[:12]}"
    base_ts = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    with SessionLocal() as db:
        for i in range(18):
            db.add(
                StructuredEvent(
                    event_id=str(uuid.uuid4()),
                    schema_version="1.0",
                    timestamp=base_ts + timedelta(seconds=i),
                    category="COMPONENT",
                    level="INFO",
                    module="infratwin.review",
                    source="api",
                    action=f"flood.tech.{i}",
                    outcome="success",
                    correlation_id=corr_flood,
                    actor_id="local-admin",
                    actor_type="local_admin",
                    project_id=pid,
                    details={"i": i},
                )
            )
        for i in range(6):
            record_audit(
                db,
                actor_id="local-admin",
                actor_name="local-admin",
                actor_role="admin",
                action=f"flood.audit.{i}",
                resource_type="project",
                resource_id=pid,
                project_id=pid,
                correlation_id=corr_flood,
                details={"i": i},
            )
        db.commit()

    # 3. HIGH-2: Global admin querying Audit with ZERO filters (no WHERE clause) MUST return accurate total_count (>1)
    reset_audit_read_dedupe_cache()
    with SessionLocal() as db:
        actual_audit_total = len(list(db.scalars(select(AuditLog))))
    assert actual_audit_total >= 7
    unfiltered_audit = client.get(f"{P}/events", params={"tab": "audit", "limit": 2})
    assert unfiltered_audit.status_code == 200
    assert unfiltered_audit.json()["total_count"] == actual_audit_total
    assert unfiltered_audit.json()["total_count_capped"] is False

    # 4. HIGH-1: auto_refresh=true on tab=audit MUST NOT bypass audit.read logging!
    reset_audit_read_dedupe_cache()
    with SessionLocal() as db:
        before_reads = len(list(db.scalars(select(AuditLog).where(AuditLog.action == "audit.read"))))

    ar = client.get(f"{P}/events", params={"tab": "audit", "project_id": pid, "limit": 2, "auto_refresh": "true"})
    assert ar.status_code == 200
    with SessionLocal() as db:
        assert len(list(db.scalars(select(AuditLog).where(AuditLog.action == "audit.read")))) == before_reads + 1

    # Repeating the EXACT SAME page 1 within 60s is deduplicated (no second audit.read)
    p1_repeat = client.get(f"{P}/events", params={"tab": "audit", "project_id": pid, "limit": 2})
    assert p1_repeat.status_code == 200
    with SessionLocal() as db:
        assert len(list(db.scalars(select(AuditLog).where(AuditLog.action == "audit.read")))) == before_reads + 1

    # Turning to page 2 (distinct cursor) DOES record audit.read with cursor_present & chain_seq range
    p2 = client.get(
        f"{P}/events",
        params={"tab": "audit", "project_id": pid, "limit": 2, "cursor": ar.json()["next_cursor"]},
    )
    assert p2.status_code == 200
    with SessionLocal() as db:
        audit_reads = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "audit.read").order_by(AuditLog.chain_seq.asc()))
        )
        assert len(audit_reads) == before_reads + 2
        assert audit_reads[-1].details["cursor_present"] is True
        assert audit_reads[-1].details["first_chain_seq"] is not None
        assert audit_reads[-1].details["last_chain_seq"] is not None

    # Repeating page 2 with the same cursor within 60s is deduplicated
    p2_repeat = client.get(
        f"{P}/events",
        params={"tab": "audit", "project_id": pid, "limit": 2, "cursor": ar.json()["next_cursor"]},
    )
    assert p2_repeat.status_code == 200
    with SessionLocal() as db:
        assert len(list(db.scalars(select(AuditLog).where(AuditLog.action == "audit.read")))) == before_reads + 2

    # Post-write cache marking: a failed record_audit_durable MUST NOT silence the retry!
    reset_audit_read_dedupe_cache()
    orig_durable = __import__("app.domain.event_explorer", fromlist=["record_audit_durable"]).record_audit_durable
    fail_once = {"failed": False}

    def flaky_durable(*args, **kwargs):
        if not fail_once["failed"]:
            fail_once["failed"] = True
            raise AuditLockTimeoutError("transient lock timeout")
        return orig_durable(*args, **kwargs)

    monkeypatch.setattr("app.domain.event_explorer.record_audit_durable", flaky_durable)
    retry_1 = client.get(f"{P}/events", params={"tab": "audit", "project_id": pid, "limit": 2, "outcome": "allowed"})
    assert retry_1.status_code == 503
    assert retry_1.headers.get("Retry-After") == "1"

    with SessionLocal() as db:
        before_retry = len(list(db.scalars(select(AuditLog).where(AuditLog.action == "audit.read"))))
    retry_2 = client.get(f"{P}/events", params={"tab": "audit", "project_id": pid, "limit": 2, "outcome": "allowed"})
    assert retry_2.status_code == 200
    with SessionLocal() as db:
        assert len(list(db.scalars(select(AuditLog).where(AuditLog.action == "audit.read")))) == before_retry + 1

    # 5. Bounded COUNT(*) cap reports total_count_capped=True cleanly
    admin_actor = Actor(
        id="local-admin",
        username="local-admin",
        display_name="Local Admin",
        global_role="admin",
        auth_mode="single_user",
    )
    with SessionLocal() as db:
        capped = query_event_explorer(
            db,
            admin_actor,
            tab="technical",
            project_id=pid,
            limit=3,
            count_cap=5,
            record_audit_read=False,
        )
        assert capped["total_count"] == 5
        assert capped["total_count_capped"] is True
        assert capped["has_more"] is True

        # 6. Correlation timeline enforces SQL LIMIT (bounded + 1) and bounded total count
        tl_full = get_correlation_timeline(db, admin_actor, corr_flood, limit=5)
        assert len(tl_full["items"]) == 5
        assert tl_full["truncated"] is True
        assert tl_full["total_count"] == 24
        assert tl_full["total_count_capped"] is False

        tl_capped = get_correlation_timeline(db, admin_actor, corr_flood, limit=5, count_cap=10)
        assert len(tl_capped["items"]) == 5
        assert tl_capped["total_count"] == 10
        assert tl_capped["total_count_capped"] is True
        assert tl_capped["truncated"] is True


@pytest.mark.security
@pytest.mark.integration
def test_log03_review_auth_denied_non_member_isolation_failed_login_and_technical_field_scope(
    client, monkeypatch
):
    """Covers review findings:
    - Non-member auth.denied tagged global (project_id=None) + throttled (never pollutes victim project logs)
    - Failed login with unknown username never stores raw username (prevents mistyped password leak)
    - Role with project:read but without security:read gets narrowed technical fields
    """
    proj_a, proj_b, roles = _setup_rbac_two_projects(client, monkeypatch)
    pid_a = proj_a["id"]
    reset_auth_deny_throttle()

    # 1. Non-member (devops_b) repeatedly probes victim project A -> 403 every time, zero pollution in Project A
    for _ in range(8):
        res = client.get(f"{P}/events", headers=roles["devops_b"], params={"tab": "technical", "project_id": pid_a})
        assert res.status_code == 403

    # Auditor on Project A sees ZERO auth.denied rows created by non-member devops_b
    aud_a_sec = client.get(f"{P}/events", headers=roles["auditor_a"], params={"tab": "security", "project_id": pid_a}).json()
    aud_a_aud = client.get(f"{P}/events", headers=roles["auditor_a"], params={"tab": "audit", "project_id": pid_a}).json()
    assert not any(
        i["action"] == "auth.denied" and i["actor_name"] == "devops_b" for i in aud_a_sec["items"]
    )
    assert not any(
        i["action"] == "auth.denied" and i["actor_name"] == "devops_b" for i in aud_a_aud["items"]
    )

    # Global admin sees the denial tagged project_id=None (global) with target_project_id,
    # throttled to 1 auth.denied + 1 aggregated auth.denied.suppressed marker (never silently vanished)
    with SessionLocal() as db:
        non_member_denies = list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "auth.denied",
                    AuditLog.actor_name == "devops_b",
                    AuditLog.resource_id == pid_a,
                )
            )
        )
        suppressed_markers = list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "auth.denied.suppressed",
                    AuditLog.actor_name == "devops_b",
                )
            )
        )
        assert len(non_member_denies) == 1
        assert non_member_denies[0].project_id is None
        assert non_member_denies[0].details.get("target_project_id") == pid_a
        assert len(suppressed_markers) == 1
        assert suppressed_markers[0].project_id is None
        assert suppressed_markers[0].details["suppressed_count"] >= 1

    # Burning cheap project:read denials past burst limit MUST NOT suppress a subsequent CRITICAL denial (audit:read)
    monkeypatch.setenv("INFRATWIN_AUTH_DENY_MAX_PER_WINDOW", "3")
    reset_auth_deny_throttle()
    for i in range(6):
        fake_pid = f"00000000-0000-4000-8000-{i:012d}"
        assert (
            client.get(f"{P}/events", headers=roles["devops_b"], params={"tab": "technical", "project_id": fake_pid}).status_code
            == 403
        )
    # Critical audit:read probe immediately after burst exhaustion MUST still be recorded in AuditLog!
    # AND repeating that exact same critical denial 5 times aggregates repeats (1 auth.denied + auth.denied.suppressed)
    for _ in range(5):
        assert (
            client.get(f"{P}/events", headers=roles["devops_b"], params={"tab": "audit", "project_id": pid_a}).status_code
            == 403
        )
    with SessionLocal() as db:
        critical_audit_denies = list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "auth.denied",
                    AuditLog.actor_name == "devops_b",
                    AuditLog.resource_type == "events.audit",
                )
            )
        )
        critical_suppressed = list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "auth.denied.suppressed",
                    AuditLog.actor_name == "devops_b",
                    AuditLog.resource_type == "events.audit",
                )
            )
        )
        assert len(critical_audit_denies) == 1
        assert critical_audit_denies[0].details.get("required_permission") == "audit:read"
        assert critical_audit_denies[0].details.get("suppressed_prior_count", 0) >= 3
        assert len(critical_suppressed) == 1

    # Verify view:write_shared, security:simulate, discovery:run, ai:assist are classified as critical
    for crit_perm in ("view:write_shared", "view:write_personal", "security:simulate", "discovery:run", "ai:assist"):
        assert _is_critical_deny_permission(crit_perm) is True

    # Lock timeout inside _deny MUST still return 403 (never 500), increment failure counter, and surface in /health/ready
    reset_audit_write_failure_count()
    reset_auth_deny_throttle()
    orig_auth_durable = __import__("app.core.auth", fromlist=["record_audit_durable"]).record_audit_durable
    monkeypatch.setattr(
        "app.core.auth.record_audit_durable",
        lambda *_a, **_kw: (_ for _ in ()).throw(AuditLockTimeoutError("simulated lock timeout")),
    )
    deny_under_timeout = client.get(
        f"{P}/events", headers=roles["devops_b"], params={"tab": "audit", "project_id": pid_a}
    )
    assert deny_under_timeout.status_code == 403
    assert get_audit_write_failure_count() == 1
    health_res = client.get("/health/ready")
    assert health_res.status_code == 200
    assert health_res.json()["audit_write_failures"] == 1
    monkeypatch.setattr("app.core.auth.record_audit_durable", orig_auth_durable)

    # Lock timeout during failed /auth/login MUST still preserve 401 contract (not 503) and increment failure counter
    orig_access_durable = __import__("app.api.v1.access", fromlist=["record_audit_durable"]).record_audit_durable
    monkeypatch.setattr(
        "app.api.v1.access.record_audit_durable",
        lambda *_a, **_kw: (_ for _ in ()).throw(AuditLockTimeoutError("simulated login lock timeout")),
    )
    login_under_timeout = client.post(f"{P}/auth/login", json={"username": "no_such_user", "password": "wrong"})
    assert login_under_timeout.status_code == 401
    assert get_audit_write_failure_count() == 2
    monkeypatch.setattr("app.api.v1.access.record_audit_durable", orig_access_durable)

    # 2. Failed login with unknown username uses keyed HMAC (never raw string or unsalted SHA-256)
    mistyped_password = "MistypedPassword!99Secret"
    unsalted_sha256_prefix = hashlib.sha256(mistyped_password.encode("utf-8")).hexdigest()[:16]
    bad_login = client.post(f"{P}/auth/login", json={"username": mistyped_password, "password": "wrong"})
    assert bad_login.status_code == 401

    with SessionLocal() as db:
        login_audits = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "auth.login", AuditLog.outcome == "denied"))
        )
        assert len(login_audits) >= 1
        latest_audit = login_audits[-1]
        assert latest_audit.actor_name == "anonymous"
        assert mistyped_password not in json.dumps(latest_audit.details)
        assert latest_audit.details["account_exists"] is False
        assert latest_audit.details["username_length"] == len(mistyped_password)
        assert len(latest_audit.details["username_hash"]) == 16
        assert latest_audit.details["username_hash"] != unsalted_sha256_prefix

        login_events = list(
            db.scalars(select(StructuredEvent).where(StructuredEvent.action == "auth.login", StructuredEvent.outcome == "denied"))
        )
        assert len(login_events) >= 1
        latest_ev = login_events[-1]
        assert mistyped_password not in json.dumps(latest_ev.details)
        assert "username" not in latest_ev.details
        assert latest_ev.details["account_exists"] is False
        assert latest_ev.details["username_hash"] != unsalted_sha256_prefix

    # Failed login for EXISTING username records account_exists=True and the known account name safely
    known_bad = client.post(f"{P}/auth/login", json={"username": "viewer_a", "password": "WrongPassword!"})
    assert known_bad.status_code == 401
    with SessionLocal() as db:
        latest_known = list(
            db.scalars(select(StructuredEvent).where(StructuredEvent.action == "auth.login", StructuredEvent.outcome == "denied"))
        )[-1]
        assert latest_known.details.get("account_exists") is True
        assert latest_known.details.get("username") == "viewer_a"

    # 3. Role with ONLY project:read (no security:read) receives narrowed Technical fields
    # AND cannot use actor_id= / q= as an oracle to probe other users' actor_id
    monkeypatch.setitem(ROLE_PERMISSIONS, "basic_reader", {"project:read"})
    basic_uid, basic_hdr = _create_user_and_login(client, roles["admin"], "basic_a", "BasicPass12345!")
    with SessionLocal() as db:
        db.add(ProjectMembership(project_id=pid_a, user_id=basic_uid, role="basic_reader"))
        tech_eid = str(uuid.uuid4())
        tech_corr = f"corr-scope-{uuid.uuid4().hex[:10]}"
        db.add(
            StructuredEvent(
                event_id=tech_eid,
                schema_version="1.0",
                timestamp=datetime.now(timezone.utc),
                category="COMPONENT",
                level="ERROR",
                module="infratwin.models",
                source="api",
                action="scoped.tech.err",
                outcome="failure",
                correlation_id=tech_corr,
                trace_id="abcdef0123456789abcdef0123456789",
                span_id="0123456789abcdef",
                request_id="req-sensitive-123",
                session_id="sess-sensitive-456",
                operation_id="op-sensitive-789",
                job_id="job-sensitive-000",
                actor_id="another-user-id",
                actor_type="user",
                project_id=pid_a,
                error_type="RuntimeError",
                error_message="Internal stack detail",
                details={"ok": False},
            )
        )
        db.commit()

    basic_list = client.get(
        f"{P}/events",
        headers=basic_hdr,
        params={"tab": "technical", "project_id": pid_a, "q": tech_eid},
    ).json()
    assert len(basic_list["items"]) == 1
    item = basic_list["items"][0]
    assert item["actor_id"] == "[restricted]"
    assert item["actor_name"] == "[restricted]"
    assert item["request_id"] is None
    assert item["trace_id"] is None
    assert item["session_id"] is None
    assert item["operation_id"] is None
    assert item["job_id"] is None
    assert item["error"] == {"type": "RuntimeError", "message": "[restricted]"}

    # Probing other users' actor_id via q= returns 0 matches; actor_id= filter is ignored (no oracle diff)
    probe_q = client.get(
        f"{P}/events",
        headers=basic_hdr,
        params={"tab": "technical", "project_id": pid_a, "q": "another-user-id"},
    ).json()
    assert probe_q["total_count"] == 0
    probe_actor_real = client.get(
        f"{P}/events",
        headers=basic_hdr,
        params={"tab": "technical", "project_id": pid_a, "actor_id": "another-user-id"},
    ).json()
    probe_actor_fake = client.get(
        f"{P}/events",
        headers=basic_hdr,
        params={"tab": "technical", "project_id": pid_a, "actor_id": "nonexistent-actor-xyz"},
    ).json()
    assert probe_actor_real["total_count"] == probe_actor_fake["total_count"]

    # Detail & correlation endpoints apply the exact same narrowing
    basic_detail = client.get(f"{P}/events/{tech_eid}", headers=basic_hdr).json()
    assert basic_detail["actor_id"] == "[restricted]"
    assert basic_detail["request_id"] is None
    assert basic_detail["error"]["message"] == "[restricted]"

    basic_tl = client.get(f"{P}/events/correlations/{tech_corr}", headers=basic_hdr).json()
    assert basic_tl["items"][0]["actor_id"] == "[restricted]"
    assert basic_tl["items"][0]["trace_id"] is None


@pytest.mark.contract
@pytest.mark.security
def test_log03_review_csv_unicode_numeric_like_wildcards_and_component_changed_truncation(client):
    """Covers review findings:
    - CSV invisible/Unicode whitespace prefixes before formula characters are neutralized
    - Purely numeric negative values are preserved without leading apostrophe
    - SQL LIKE wildcards '%' and '_' in q are escaped literally
    - Saving >20 changed components emits component.changed.summary with truncated=True and omitted_count
    """
    # 1. Unicode whitespace / invisible char CSV formula vectors
    for vec in (
        "\u00a0=CMD()",
        "\x0b=1+1",
        "\x0c+2+2",
        "\ufeff=HYPERLINK(\"http://x\",\"y\")",
        "\u200b=EVIL()",
        "\u200f@SUM(1,2)",
        "\u2060-1+1",
    ):
        esc = escape_csv_cell(vec)
        assert esc.startswith("'"), f"Expected apostrophe escape for {vec!r}, got {esc!r}"

    # 2. Pure numeric negative values stay numeric; formula strings in numeric columns are still escaped
    assert escape_csv_cell(-42) == "-42"
    assert escape_csv_cell(-12.5, numeric_column=True) == "-12.5"
    assert escape_csv_cell("-99.25", numeric_column=True) == "-99.25"
    assert escape_csv_cell("-1+1", numeric_column=True).startswith("'")
    assert escape_csv_cell("=1+1", numeric_column=True).startswith("'")

    proj = client.post(f"{P}/projects", json={"name": "CsvWildcardProj"}).json()
    pid = proj["id"]
    twin = client.post(f"{P}/projects/{pid}/twins", json={"name": "BulkTwin"}).json()
    tid = twin["id"]

    # Seed events for LIKE wildcard escaping + negative duration_ms CSV check
    with SessionLocal() as db:
        db.add_all(
            [
                StructuredEvent(
                    event_id=str(uuid.uuid4()),
                    schema_version="1.0",
                    timestamp=datetime.now(timezone.utc),
                    category="COMPONENT",
                    level="INFO",
                    module="infratwin.wildcard",
                    source="api",
                    action="metric.100%_cpu_spike",
                    outcome="success",
                    duration_ms=-3.5,
                    actor_id="\ufeff=EVIL_ACTOR",
                    actor_type="user",
                    project_id=pid,
                    details={},
                ),
                StructuredEvent(
                    event_id=str(uuid.uuid4()),
                    schema_version="1.0",
                    timestamp=datetime.now(timezone.utc),
                    category="COMPONENT",
                    level="INFO",
                    module="infratwin.wildcard",
                    source="api",
                    action="metric.100X_cpuYspike",
                    outcome="success",
                    duration_ms=10.0,
                    actor_id="normal",
                    actor_type="user",
                    project_id=pid,
                    details={},
                ),
            ]
        )
        db.commit()

    # Wildcard search for "100%_cpu_" must match ONLY the literal '%' and '_' row
    wild_res = client.get(
        f"{P}/events",
        params={"tab": "technical", "project_id": pid, "q": "100%_cpu_"},
    ).json()
    assert wild_res["total_count"] == 1
    assert wild_res["items"][0]["action"] == "metric.100%_cpu_spike"

    # CSV export keeps negative numeric duration_ms unprefixed while escaping BOM+'=' in actor_id
    csv_res = client.get(
        f"{P}/events/export",
        params={"tab": "technical", "format": "csv", "project_id": pid, "q": "100%_cpu_"},
    )
    assert csv_res.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_res.text)))
    assert len(rows) == 1
    assert rows[0]["duration_ms"] == "-3.5"
    assert rows[0]["actor_id"].startswith("'\ufeff=")

    # 3. Bulk save with 22 added + 2 modified + 2 removed (total 26) emits balanced round-robin
    # component.changed events (all 3 kinds represented) + component.changed.summary with breakdown
    base_components = [
        {
            "id": f"base-node-{i}",
            "name": f"Base Node {i}",
            "type_key": "app_basic",
            "type_version": 1,
            "properties": {},
            "layout": {"x": i * 20, "y": 10},
        }
        for i in range(4)
    ]
    init_res = client.put(
        f"{P}/twins/{tid}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 0,
            "components": base_components,
            "relationships": [],
        },
    )
    assert init_res.status_code == 200, init_res.text

    updated_components = [
        # Keep base-node-0 and base-node-1 modified; drop base-node-2 and base-node-3 (2 removed)
        {**base_components[0], "name": "Base Node 0 Modified"},
        {**base_components[1], "name": "Base Node 1 Modified"},
        # Add 22 brand-new components
        *[
            {
                "id": f"bulk-node-{i:02d}",
                "name": f"Bulk Node {i:02d}",
                "type_key": "app_basic",
                "type_version": 1,
                "properties": {},
                "layout": {"x": i * 20, "y": 100},
            }
            for i in range(22)
        ],
    ]
    save_res = client.put(
        f"{P}/twins/{tid}/model",
        json={
            "schema_version": "0.1",
            "expected_revision": 1,
            "components": updated_components,
            "relationships": [],
        },
    )
    assert save_res.status_code == 200, save_res.text

    with SessionLocal() as db:
        changed_ev = list(
            db.scalars(
                select(StructuredEvent).where(
                    StructuredEvent.project_id == pid,
                    StructuredEvent.action == "component.changed",
                )
            )
        )
        rev2_changed = [ev for ev in changed_ev if ev.details.get("revision") == 2]
        rev2_kinds = {ev.details.get("change_kind") for ev in rev2_changed}
        summary_ev = list(
            db.scalars(
                select(StructuredEvent).where(
                    StructuredEvent.project_id == pid,
                    StructuredEvent.action == "component.changed.summary",
                )
            )
        )
        assert len(rev2_changed) == 20
        assert rev2_kinds == {"added", "modified", "removed"}
        assert len(summary_ev) == 1
        assert summary_ev[0].details["truncated"] is True
        assert summary_ev[0].details["emitted_count"] == 20
        assert summary_ev[0].details["omitted_count"] == 6
        assert summary_ev[0].details["total_changed"] == 26
        assert summary_ev[0].details["added_count"] == 22
        assert summary_ev[0].details["modified_count"] == 2
        assert summary_ev[0].details["removed_count"] == 2
        assert len(summary_ev[0].details["omitted_component_ids"]) == 6
