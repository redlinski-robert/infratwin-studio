"""INFRA-28 (AUD-01): Append-only Audit Trail, canonical hash-chain verification, tamper detection, checkpoints, archival retention, and layout-noise separation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from app.core.audit import (
    AuditImmutabilityError,
    archive_and_prune_audit_logs,
    create_audit_checkpoint,
    record_audit,
    verify_audit_chain,
)
from app.db import SessionLocal
from app.models import AuditLog

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.mark.security
@pytest.mark.integration
def test_aud01_hash_chain_independent_event_id_and_tamper_detection(client):
    proj = client.post(f"{P}/projects", json={"name": "Audit-Chain-Proj"}).json()
    env = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "PROD"}).json()
    twin = client.post(f"{P}/environments/{env['id']}/twins", json={"name": "Baseline"}).json()
    assert client.post(f"{P}/twins/{twin['id']}/snapshots", json={"name": "v1"}).status_code == 201

    verify_res = client.get(f"{P}/audit-logs/verify")
    assert verify_res.status_code == 200, verify_res.text
    report = verify_res.json()
    assert report["valid"] is True
    assert report["checked_count"] >= 4
    assert report["issues"] == []

    # Verify independent event_id vs event_hash and monotonic chain_seq
    logs = client.get(f"{P}/audit-logs").json()
    assert len(logs) >= 4
    seqs = [row["chain_seq"] for row in logs]
    assert seqs == sorted(seqs, reverse=True)
    for row in logs:
        assert row["event_id"] != row["event_hash"]
        assert len(row["event_hash"]) == 64
        assert len(row["previous_event_hash"]) == 64

    # Audit read itself was recorded (next query sees `audit.read`)
    with SessionLocal() as db:
        actions = {r.action for r in db.scalars(select(AuditLog))}
        assert "audit.read" in actions
        assert "audit.verify" in actions

        # Tamper 1: raw SQL modification of historical entry -> verifier detects hash_mismatch
        target = db.scalar(select(AuditLog).where(AuditLog.chain_seq == 2))
        assert target is not None
        db.execute(
            text("UPDATE audit_logs SET action = 'tampered.action' WHERE id = :rid"),
            {"rid": target.id},
        )
        db.commit()

        tampered_report = verify_audit_chain(db)
        assert tampered_report["valid"] is False
        assert any(
            i["chain_seq"] == 2 and i["issue"] == "hash_mismatch" for i in tampered_report["issues"]
        )

        # Tamper 2: raw SQL deletion creating a gap -> verifier detects sequence_gap & previous_hash_mismatch
        db.execute(text("DELETE FROM audit_logs WHERE chain_seq = 2"))
        db.commit()
        gap_report = verify_audit_chain(db)
        assert gap_report["valid"] is False
        issue_types = {i["issue"] for i in gap_report["issues"]}
        assert "sequence_gap" in issue_types
        assert "previous_hash_mismatch" in issue_types


@pytest.mark.security
@pytest.mark.integration
def test_aud01_orm_immutability_signed_checkpoints_and_authorized_archival(client, monkeypatch):
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "AuditTrailHmacSigningKey2026Safe!")

    proj = client.post(f"{P}/projects", json={"name": "Archive-Proj"}).json()
    client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "DEV"})
    client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "PROD"})

    # ORM mutation and unauthorized deletion must raise AuditImmutabilityError
    with SessionLocal() as db:
        row = db.scalar(select(AuditLog).order_by(AuditLog.chain_seq.asc()).limit(1))
        assert row is not None
        row.action = "illegal.update"
        with pytest.raises(AuditImmutabilityError):
            db.flush()
        db.rollback()

        row2 = db.scalar(select(AuditLog).order_by(AuditLog.chain_seq.asc()).limit(1))
        assert row2 is not None
        db.delete(row2)
        with pytest.raises(AuditImmutabilityError):
            db.flush()
        db.rollback()

    # Signed HMAC checkpoint via API
    cp_res = client.post(f"{P}/audit-logs/checkpoints")
    assert cp_res.status_code == 201, cp_res.text
    cp = cp_res.json()
    assert cp["signature_alg"] == "hmac-sha256"
    assert len(cp["signature"]) == 64

    cp_list = client.get(f"{P}/audit-logs/checkpoints").json()
    assert any(item["checkpoint_id"] == cp["checkpoint_id"] for item in cp_list)

    # Authorized retention archival: age the first 2 entries, archive & prune them, then append new entries -> chain stays VALID
    with SessionLocal() as db:
        old_ts = datetime.now(timezone.utc) - timedelta(days=90)
        # Re-seed clean timestamps? No: archive cutoff in the future for the first N entries without mutating timestamps!
        all_rows = list(db.scalars(select(AuditLog).order_by(AuditLog.chain_seq.asc())))
        assert len(all_rows) >= 4
        # Cut strictly after row 2's timestamp (append a new entry after sleeping/offset isn't needed; use row[2].timestamp)
        cutoff = (
            all_rows[2].timestamp.replace(tzinfo=timezone.utc)
            if all_rows[2].timestamp.tzinfo is None
            else all_rows[2].timestamp
        )
        assert cutoff > old_ts
        archived = archive_and_prune_audit_logs(db, before_timestamp=cutoff, created_by="retention-admin")
        assert archived["archived_count"] >= 1
        assert archived["checkpoint"]["reason"] == "retention_archive"
        assert archived["checkpoint"]["signature_alg"] == "hmac-sha256"

        # Append a brand new entry after pruning and verify continuity from archive checkpoint
        record_audit(
            db,
            actor_id="local-admin",
            actor_name="local-admin",
            actor_role="admin",
            action="post.archive.event",
            resource_type="system",
        )
        db.commit()

        after_report = verify_audit_chain(db)
        assert after_report["valid"] is True, after_report
        assert after_report["issues"] == []


@pytest.mark.security
@pytest.mark.integration
def test_aud01_presentation_layout_noise_excluded_and_before_after_refs_redacted(client):
    proj = client.post(f"{P}/projects", json={"name": "Layout-Noise-Proj"}).json()
    env = client.post(f"{P}/projects/{proj['id']}/environments", json={"name": "PROD"}).json()
    twin = client.post(f"{P}/environments/{env['id']}/twins", json={"name": "Canvas"}).json()

    secret_val = "sk-live-secret-token-abcdef1234567890"
    model_v1 = {
        "schema_version": "0.1",
        "components": [
            {
                "id": "svc-1",
                "name": "Orders-API",
                "type_key": "fastapi",
                "type_version": 1,
                "properties": {"description": f"Uses {secret_val}"},
                "layout": {"x": 100, "y": 100},
            }
        ],
        "relationships": [],
        "expected_revision": 0,
    }
    assert client.put(f"{P}/twins/{twin['id']}/model", json=model_v1).status_code == 200

    with SessionLocal() as db:
        saves_after_v1 = list(db.scalars(select(AuditLog).where(AuditLog.action == "model.save")))
        assert len(saves_after_v1) == 1
        assert saves_after_v1[0].before_ref["revision"] == 0
        assert saves_after_v1[0].after_ref["revision"] == 1
        assert "svc-1" in saves_after_v1[0].after_ref["added_components"]
        assert secret_val not in str(saves_after_v1[0].after_ref)
        assert secret_val not in str(saves_after_v1[0].details)

    # Pure presentation move (ONLY layout.x / layout.y changed) -> MUST NOT create an AuditLog row
    model_v2_layout_only = {
        **model_v1,
        "components": [{**model_v1["components"][0], "layout": {"x": 450, "y": 320}}],
        "expected_revision": 1,
    }
    assert client.put(f"{P}/twins/{twin['id']}/model", json=model_v2_layout_only).status_code == 200

    with SessionLocal() as db:
        saves_after_layout = list(db.scalars(select(AuditLog).where(AuditLog.action == "model.save")))
        assert len(saves_after_layout) == 1  # ZERO presentation noise in Audit Trail!

    # Meaningful domain change (add component) -> MUST create AuditLog row with before/after refs
    model_v3_domain = {
        **model_v2_layout_only,
        "components": [
            *model_v2_layout_only["components"],
            {"id": "db-1", "name": "Orders-DB", "type_key": "postgresql", "type_version": 1, "properties": {}, "layout": {"x": 700, "y": 320}},
        ],
        "expected_revision": 2,
    }
    assert client.put(f"{P}/twins/{twin['id']}/model", json=model_v3_domain).status_code == 200

    with SessionLocal() as db:
        saves_after_domain = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "model.save").order_by(AuditLog.chain_seq.asc()))
        )
        assert len(saves_after_domain) == 2
        assert saves_after_domain[1].before_ref["component_count"] == 1
        assert saves_after_domain[1].after_ref["component_count"] == 2
        assert saves_after_domain[1].after_ref["added_components"] == ["db-1"]
        assert verify_audit_chain(db)["valid"] is True


@pytest.mark.security
@pytest.mark.integration
def test_aud01_rollback_leaves_no_orphan_and_rbac_audit_read_isolation(client, monkeypatch):
    proj_a = client.post(f"{P}/projects", json={"name": "Aud-Alpha"}).json()
    proj_b = client.post(f"{P}/projects", json={"name": "Aud-Beta"}).json()

    client.post(
        f"{P}/auth/users",
        json={"username": "aud_admin", "display_name": "Admin", "password": "AdminPassword123!", "global_role": "admin"},
    )
    auditor_a = client.post(
        f"{P}/auth/users",
        json={"username": "auditor_alpha", "display_name": "Auditor A", "password": "AuditorPassword123!", "global_role": "member"},
    ).json()
    viewer_b = client.post(
        f"{P}/auth/users",
        json={"username": "viewer_beta", "display_name": "Viewer B", "password": "ViewerPassword123!", "global_role": "member"},
    ).json()
    assert client.put(f"{P}/projects/{proj_a['id']}/members", json={"user_id": auditor_a["id"], "role": "auditor"}).status_code == 200
    assert client.put(f"{P}/projects/{proj_b['id']}/members", json={"user_id": viewer_b["id"], "role": "viewer"}).status_code == 200

    # Rollback atomicity: rolled-back audit insert leaves zero orphan row and preserves unbroken chain
    with SessionLocal() as db:
        before_count = len(list(db.scalars(select(AuditLog))))
        record_audit(
            db,
            actor_id="local-admin",
            actor_name="local-admin",
            actor_role="admin",
            action="rolled.back.mutation",
            resource_type="project",
        )
        db.rollback()
        after_count = len(list(db.scalars(select(AuditLog))))
        assert after_count == before_count
        assert verify_audit_chain(db)["valid"] is True

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "Aud01RbacIsolationMasterKey2026!")

    h_auditor_a = _login(client, "auditor_alpha", "AuditorPassword123!")
    h_viewer_b = _login(client, "viewer_beta", "ViewerPassword123!")
    h_admin = _login(client, "aud_admin", "AdminPassword123!")

    # Auditor A can read Alpha audit logs and verify chain, CANNOT read Beta audit logs or create checkpoints
    assert client.get(f"{P}/audit-logs", params={"project_id": proj_a["id"]}, headers=h_auditor_a).status_code == 200
    assert client.get(f"{P}/audit-logs/verify", headers=h_auditor_a).status_code == 200
    assert client.get(f"{P}/audit-logs", params={"project_id": proj_b["id"]}, headers=h_auditor_a).status_code == 403
    assert client.post(f"{P}/audit-logs/checkpoints", headers=h_auditor_a).status_code == 403

    # Viewer B cannot read audit logs or verify chain; denials are durably committed in Audit Trail
    assert client.get(f"{P}/audit-logs", headers=h_viewer_b).status_code == 403
    assert client.get(f"{P}/audit-logs/verify", headers=h_viewer_b).status_code == 403

    # Admin verifies chain stays 100% valid including all durable auth.denied and audit.read entries
    final_verify = client.get(f"{P}/audit-logs/verify", headers=h_admin)
    assert final_verify.status_code == 200
    assert final_verify.json()["valid"] is True

    # Verify create_audit_checkpoint refuses to sign a tampered chain
    with SessionLocal() as db:
        first = db.scalar(select(AuditLog).order_by(AuditLog.chain_seq.asc()).limit(1))
        assert first is not None
        db.execute(text("UPDATE audit_logs SET outcome = 'forged' WHERE id = :rid"), {"rid": first.id})
        db.commit()
        with pytest.raises(ValueError, match="tampered"):
            create_audit_checkpoint(db, created_by="admin")
