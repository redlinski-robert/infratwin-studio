"""INFRA-26 (LOG-01): Unit and integration tests for versioned JSON logging, redaction, levels, limits, retention, and storage failure."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.core.audit import record_audit
from app.core.structured_logging import (
    BASE_EVENT_CATEGORIES,
    EVENT_SCHEMA_VERSION,
    MAX_DETAILS_BYTES,
    MAX_STRING_LEN,
    EventSchemaError,
    StructuredEventSink,
    build_event,
    emit_event,
    get_event_sink,
    prune_structured_events,
    query_structured_events,
    register_event_category,
    sanitize_details,
    sanitize_value,
    should_emit,
    validate_event_payload,
)
from app.db import SessionLocal
from app.models import AuditLog, StructuredEvent
from app.workers import graph_worker


@pytest.mark.contract
def test_log01_schema_validation_valid_and_invalid_contracts():
    # Every base category in catalog is valid and independent of level
    for cat in BASE_EVENT_CATEGORIES:
        env = build_event(
            module="infratwin.tests",
            source="api",
            action="test.ping",
            category=cat,
            level="TRACE",
            outcome="success",
            duration_ms=12.3456,
        )
        line = env.to_json_line()
        parsed = json.loads(line)
        assert parsed["schema_version"] == EVENT_SCHEMA_VERSION
        assert parsed["category"] == cat
        assert parsed["level"] == "TRACE"
        assert parsed["outcome"] == "success"
        assert parsed["duration_ms"] == 12.346
        assert parsed["timestamp"].endswith("Z")
        assert "." in parsed["timestamp"]

    # Extensible category catalog
    added = register_event_category("COMPLIANCE_CUSTOM")
    assert added == "COMPLIANCE_CUSTOM"
    ext_env = build_event(
        module="infratwin.tests",
        source="system",
        action="compliance.check",
        category="COMPLIANCE_CUSTOM",
        level="INFO",
    )
    assert ext_env.category == "COMPLIANCE_CUSTOM"

    with pytest.raises(EventSchemaError):
        register_event_category("bad-category!")

    # Unknown schema version -> controlled EventSchemaError
    with pytest.raises(EventSchemaError):
        validate_event_payload(
            {
                "schema_version": "9.9",
                "module": "infratwin.api",
                "source": "api",
                "action": "http.access",
                "category": "ACCESS",
                "level": "INFO",
                "outcome": "success",
            }
        )

    # Invalid types, unknown level/category, negative duration, extra fields -> controlled EventSchemaError
    invalid_payloads = [
        "not-a-dict",
        {
            "schema_version": "1.0",
            "module": "infratwin.api",
            "source": "api",
            "action": "test",
            "category": "UNKNOWN_CAT",
            "level": "INFO",
        },
        {
            "schema_version": "1.0",
            "module": "infratwin.api",
            "source": "api",
            "action": "test",
            "category": "SYSTEM",
            "level": "VERBOSE",
        },
        {
            "schema_version": "1.0",
            "module": "infratwin.api",
            "source": "api",
            "action": "test",
            "category": "SYSTEM",
            "level": "INFO",
            "duration_ms": -5.0,
        },
        {
            "schema_version": "1.0",
            "module": "infratwin.api",
            "source": "api",
            "action": "test",
            "category": "SYSTEM",
            "level": "INFO",
            "timestamp": "2026-11-30T12:00:00Z",  # missing sub-second precision
        },
        {
            "schema_version": "1.0",
            "module": "infratwin.api",
            "source": "api",
            "action": "test",
            "category": "SYSTEM",
            "level": "INFO",
            "unexpected_extra": "forged",
        },
    ]
    for bad in invalid_payloads:
        with pytest.raises(EventSchemaError):
            validate_event_payload(bad)  # type: ignore[arg-type]


@pytest.mark.security
@pytest.mark.contract
def test_log01_sanitization_redaction_multiline_exceptions_and_limits():
    secret_key = "sk-live-secret-token-abcdef1234567890"
    secret_url = "https://dbadmin:SuperSecretDbPass99@pg.internal:5432/prod"
    secret_pve = "PVEAPIToken=root@pam!audit=9f8e7d6c-secret-val"
    forged_multiline = f"user-input\n{{\"level\":\"CRITICAL\",\"action\":\"forged\"}}\r\n\x00token={secret_key}"

    class _NonJsonObj:
        def __str__(self) -> str:
            return f"Connector({secret_url})"

    err = RuntimeError(f"Failed connect to {secret_url}\nusing Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig")
    env = build_event(
        module="infratwin.security",
        source="api",
        action="custom.inspect",
        category="SECURITY",
        level="ERROR",
        outcome="failure",
        error=err,
        details={
            "nested": {
                "password": "MyPassword123!",
                "authorization": "Bearer supersecretbearervalue1234567890",
                "cookie": "session=abc123secret",
                "pesel": "90010112345",
                "note": forged_multiline,
                "pve": secret_pve,
                "obj": _NonJsonObj(),
            },
            "raw_body": "should be stripped",
            "secret_id": "sec-meta-123",  # safe metadata key must survive
            "deep": {"a": {"b": {"c": {"d": {"e": {"f": {"g": "too-deep"}}}}}}},
            "huge_text": "A" * 2000,
            "huge_list": list(range(120)),
        },
    )

    line = env.to_json_line()
    # Must be strictly a single JSON line (zero log injection)
    assert "\n" not in line
    assert "\r" not in line
    assert len(line.splitlines()) == 1

    parsed = json.loads(line)
    dumped = json.dumps(parsed)
    for leaked in (
        secret_key,
        "SuperSecretDbPass99",
        "MyPassword123!",
        "supersecretbearervalue1234567890",
        "abc123secret",
        "90010112345",
        "9f8e7d6c-secret-val",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    ):
        assert leaked not in dumped, f"Secret leaked in structured log: {leaked}"

    assert parsed["error"]["type"] == "RuntimeError"
    assert "[REDACTED]" in parsed["error"]["message"]
    assert parsed["details"]["secret_id"] == "sec-meta-123"
    assert "raw_body" not in parsed["details"]
    assert parsed["details"]["_filtered_keys"] == 1
    assert len(parsed["details"]["huge_text"]) <= MAX_STRING_LEN
    assert parsed["details"]["huge_text"].endswith("...[truncated]")
    assert len(parsed["details"]["huge_list"]) == 51
    assert parsed["details"]["deep"]["a"]["b"]["c"]["d"]["e"]["f"] == "[max_depth_reached]"

    # Allowlist enforcement for known action (`http.access`)
    clean_http = sanitize_details(
        "http.access",
        {
            "method": "GET",
            "route": "/api/v1/projects",
            "status_code": 200,
            "authorization": "Bearer 1234567890123456789012345",
            "raw_query": "token=secret",
        },
    )
    assert set(clean_http.keys()) == {"method", "route", "status_code", "_filtered_keys"}
    assert clean_http["_filtered_keys"] == 2

    # Byte cap enforcement on oversized details dictionary
    oversized = {f"field_{i}": "X" * 400 for i in range(40)}
    bounded = sanitize_details("custom.bulk", oversized)
    assert len(json.dumps(bounded).encode("utf-8")) <= MAX_DETAILS_BYTES
    assert bounded.get("_truncated_fields", 0) > 0

    # Non-JSON arbitrary object sanitization never raises
    assert "[REDACTED]" in sanitize_value(_NonJsonObj())


@pytest.mark.contract
def test_log01_global_and_per_module_level_thresholds(monkeypatch):
    monkeypatch.setenv("INFRATWIN_LOG_LEVEL", "WARNING")
    monkeypatch.setenv(
        "INFRATWIN_LOG_MODULE_LEVELS",
        "infratwin.graph-worker=DEBUG,infratwin.security=TRACE,infratwin.api=ERROR",
    )

    assert should_emit("infratwin.other", "INFO") is False
    assert should_emit("infratwin.other", "WARNING") is True
    assert should_emit("infratwin.graph-worker", "DEBUG") is True
    assert should_emit("infratwin.graph-worker", "TRACE") is False
    assert should_emit("infratwin.security.rules", "TRACE") is True
    assert should_emit("infratwin.api", "WARNING") is False
    assert should_emit("infratwin.api", "ERROR") is True

    stdout = io.StringIO()
    sink = StructuredEventSink(stdout_stream=stdout, stderr_stream=io.StringIO())
    monkeypatch.setenv("INFRATWIN_LOG_DB_ENABLED", "0")

    skipped = emit_event(
        module="infratwin.api",
        source="api",
        action="test.skip",
        category="APPLICATION",
        level="WARNING",
        sink=sink,
    )
    assert skipped is None
    assert stdout.getvalue() == ""

    kept = emit_event(
        module="infratwin.security.audit",
        source="api",
        action="test.trace",
        category="SECURITY",
        level="TRACE",
        sink=sink,
    )
    assert kept is not None
    assert len(stdout.getvalue().strip().splitlines()) == 1


@pytest.mark.integration
def test_log01_queue_limits_storage_failure_drop_signal_and_recovery(client, monkeypatch):
    monkeypatch.setenv("INFRATWIN_LOG_LEVEL", "INFO")
    monkeypatch.setenv("INFRATWIN_LOG_DB_ENABLED", "1")
    monkeypatch.setenv("INFRATWIN_LOG_QUEUE_MAX", "3")

    stdout = io.StringIO()
    stderr = io.StringIO()

    def _broken_factory():
        raise RuntimeError("Simulated PostgreSQL outage")

    sink = StructuredEventSink(
        stdout_stream=stdout,
        stderr_stream=stderr,
        session_factory=_broken_factory,
    )

    # Emit 5 events while DB is unavailable -> never raises, drops overflow, emits JSON drop signal to stderr
    for idx in range(5):
        env = emit_event(
            module="infratwin.api",
            source="api",
            action="test.overload",
            category="PERFORMANCE",
            level="INFO",
            details={"seq": idx},
            sink=sink,
        )
        assert env is not None

    st = sink.stats()
    assert st["emitted_count"] == 5
    assert st["persisted_count"] == 0
    assert st["storage_error_count"] == 5
    assert st["dropped_count"] == 2
    assert st["queued_count"] == 3

    stderr_lines = [line for line in stderr.getvalue().splitlines() if line.strip()]
    assert len(stderr_lines) >= 1
    drop_signal = json.loads(stderr_lines[-1])
    assert drop_signal["schema_version"] == EVENT_SCHEMA_VERSION
    assert drop_signal["category"] == "SYSTEM"
    assert drop_signal["action"] == "logging.dropped"
    assert drop_signal["level"] == "WARNING"
    assert drop_signal["outcome"] == "partial"

    # Storage recovers -> buffered 3 events drain cleanly into DB
    sink._session_factory = SessionLocal
    flushed = sink.flush()
    assert flushed == 3
    assert sink.stats()["queued_count"] == 0
    assert sink.stats()["persisted_count"] == 3


@pytest.mark.integration
def test_log01_api_middleware_utc_storage_filters_and_retention(client, monkeypatch):
    monkeypatch.setenv("INFRATWIN_LOG_LEVEL", "INFO")
    monkeypatch.setenv("INFRATWIN_LOG_DB_ENABLED", "1")
    sink = get_event_sink()
    stdout = io.StringIO()
    stderr = io.StringIO()
    sink.reset_for_tests(stdout_stream=stdout, stderr_stream=stderr)

    try:
        proj = client.post("/api/v1/projects", json={"name": "Log-Project"}).json()
        leaked_query_secret = "sk-live-query-secret-value-99999999"
        res = client.get(
            f"/api/v1/projects/{proj['id']}/environments",
            params={"token": leaked_query_secret, "filter": "prod"},
        )
        assert res.status_code == 200

        # Verify stdout contains valid single-line JSON ACCESS event without raw query values
        lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        access_events = [
            ev
            for ev in lines
            if ev.get("action") == "http.access"
            and ev.get("details", {}).get("route") == "/api/v1/projects/{project_id}/environments"
        ]
        assert len(access_events) >= 1
        ev = access_events[-1]
        assert ev["category"] == "ACCESS"
        assert ev["outcome"] == "success"
        assert ev["project_id"] == proj["id"]
        assert ev["duration_ms"] >= 0.0
        assert ev["details"]["query_keys"] == ["filter", "token"]
        assert leaked_query_secret not in stdout.getvalue()

        # Verify persisted UTC storage + indexed filter queries
        with SessionLocal() as db:
            by_proj = query_structured_events(db, category="ACCESS", project_id=proj["id"])
            assert len(by_proj) >= 1
            assert by_proj[0]["timestamp"].endswith("Z")

            # Seed an old event + audit log, then verify retention prunes ONLY technical events
            old_ts = datetime.now(timezone.utc) - timedelta(days=45)
            db.add(
                StructuredEvent(
                    event_id="00000000-0000-4000-8000-000000000001",
                    schema_version="1.0",
                    timestamp=old_ts,
                    category="SYSTEM",
                    level="INFO",
                    module="infratwin.retention",
                    source="system",
                    action="old.event",
                    outcome="success",
                    details={},
                )
            )
            record_audit(
                db,
                actor_id="local-admin",
                actor_name="local-admin",
                actor_role="admin",
                action="audit.preserved",
                resource_type="project",
                resource_id=proj["id"],
                project_id=proj["id"],
            )
            db.commit()

            # Time-range filter excludes the 45-day-old event
            recent_only = query_structured_events(
                db,
                start_time=datetime.now(timezone.utc) - timedelta(hours=1),
                end_time=datetime.now(timezone.utc) + timedelta(minutes=1),
            )
            assert all(item["action"] != "old.event" for item in recent_only)

            # Retention by age + max_rows
            for i in range(6):
                db.add(
                    StructuredEvent(
                        event_id=f"00000000-0000-4000-8000-00000000010{i}",
                        schema_version="1.0",
                        timestamp=datetime.now(timezone.utc) - timedelta(seconds=60 - i),
                        category="PERFORMANCE",
                        level="INFO",
                        module="infratwin.perf",
                        source="api",
                        action=f"perf.tick.{i}",
                        outcome="success",
                        details={},
                    )
                )
            db.commit()

            audit_before = len(list(db.scalars(select(AuditLog))))
            deleted = prune_structured_events(db, retention_days=30, max_rows=4)
            assert deleted >= 3
            remaining = list(db.scalars(select(StructuredEvent)))
            assert len(remaining) == 4
            assert all(row.action != "old.event" for row in remaining)

            # Audit trail is strictly untouched by technical log pruning
            audit_after = len(list(db.scalars(select(AuditLog))))
            assert audit_after == audit_before
    finally:
        sink.reset_for_tests()


@pytest.mark.integration
def test_log01_graph_worker_emits_structured_graph_events(client, monkeypatch):
    monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
    monkeypatch.setenv("INFRATWIN_LOG_LEVEL", "INFO")
    monkeypatch.setenv("INFRATWIN_LOG_DB_ENABLED", "1")
    sink = get_event_sink()
    stdout = io.StringIO()
    sink.reset_for_tests(stdout_stream=stdout, stderr_stream=io.StringIO())

    try:
        proj = client.post("/api/v1/projects", json={"name": "GraphLogProj"}).json()
        env = client.post(f"/api/v1/projects/{proj['id']}/environments", json={"name": "DEV"}).json()
        twin = client.post(f"/api/v1/environments/{env['id']}/twins", json={"name": "WorkerTwin"}).json()
        assert client.put(
            f"/api/v1/twins/{twin['id']}/model",
            json={
                "schema_version": "0.1",
                "components": [{"id": "c1", "name": "API", "type_key": "fastapi", "properties": {}}],
                "relationships": [],
                "expected_revision": 0,
            },
        ).status_code == 200

        monkeypatch.setattr(graph_worker, "project", lambda *_a, **_kw: None)
        monkeypatch.setattr(graph_worker, "project_security", lambda *_a, **_kw: None)

        processed = graph_worker.process_one(SimpleNamespace())
        assert processed is True

        with SessionLocal() as db:
            graph_events = query_structured_events(
                db, category="GRAPH", action="graph.projection.completed", project_id=proj["id"]
            )
            assert len(graph_events) >= 1
            assert graph_events[0]["source"] == "graph-worker"
            assert graph_events[0]["outcome"] == "success"
            assert graph_events[0]["duration_ms"] >= 0.0
            assert graph_events[0]["details"]["twin_id"] == twin["id"]
            assert graph_events[0]["details"]["revision"] == 1

        # Failure path: emit sanitized GRAPH ERROR event without leaking credentials
        assert client.put(
            f"/api/v1/twins/{twin['id']}/model",
            json={
                "schema_version": "0.1",
                "components": [{"id": "c1", "name": "API-2", "type_key": "fastapi", "properties": {}}],
                "relationships": [],
                "expected_revision": 1,
            },
        ).status_code == 200

        def _failing_project(*_a, **_kw):
            raise ConnectionError("Neo4j auth failed https://neo4j:SecretNeoPass99@neo4j:7687")

        monkeypatch.setattr(graph_worker, "project", _failing_project)
        with pytest.raises(ConnectionError):
            graph_worker.process_one(SimpleNamespace())

        with SessionLocal() as db:
            failed = query_structured_events(db, category="GRAPH", action="graph.projection.failed", level="ERROR")
            assert len(failed) >= 1
            assert failed[0]["outcome"] == "failure"
            assert failed[0]["error"]["type"] == "ConnectionError"
            assert "SecretNeoPass99" not in failed[0]["error"]["message"]
            assert "[REDACTED]" in failed[0]["error"]["message"]
    finally:
        sink.reset_for_tests()
