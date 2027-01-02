"""Regression tests for consolidated Alembic migration chain 0001..0015 and ADR numbering (INFRA-368, INFRA-370)."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from alembic.config import Config
from alembic.script import ScriptDirectory
import pytest
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models as _models  # noqa: F401 - register all SQLAlchemy tables on Base.metadata
from app.persistence.db import Base
from app.persistence.models import (
    GraphRevision,
    InfrastructureObservation,
    Misconfiguration,
    MisconfigurationInstance,
    Project,
    ProjectComponentIdentity,
    SimulationExecution,
    Snapshot,
    Twin,
    Vulnerability,
    VulnerabilityInstance,
)

BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent


def _run_alembic(db_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DATABASE_URL": db_url}
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_alembic_single_linear_head_0014():
    """Verify zero colliding revision IDs, single head == 0021, and strict linear chain 0011..0021."""
    cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    script = ScriptDirectory.from_config(cfg)

    heads = script.get_heads()
    assert heads == ["0024"], f"Expected single Alembic head ['0024'], got {heads}"

    revisions = list(script.walk_revisions(base="base", head="heads"))
    rev_ids = [r.revision for r in revisions]
    assert len(rev_ids) == len(set(rev_ids)), f"Duplicate revision IDs detected: {rev_ids}"

    rev_map = {r.revision: r for r in revisions}
    assert rev_map["0012"].down_revision == "0011"
    assert rev_map["0013"].down_revision == "0012"
    assert rev_map["0014"].down_revision == "0013"
    assert rev_map["0015"].down_revision == "0014"
    assert rev_map["0016"].down_revision == "0015"
    assert rev_map["0017"].down_revision == "0016"
    assert rev_map["0018"].down_revision == "0017"
    assert rev_map["0019"].down_revision == "0018"
    assert rev_map["0020"].down_revision == "0019"
    assert rev_map["0021"].down_revision == "0020"
    assert rev_map["0022"].down_revision == "0021"
    assert rev_map["0023"].down_revision == "0022"
    assert rev_map["0024"].down_revision == "0023"
    assert "0012_dom02_dom03" in Path(rev_map["0012"].path).name
    assert "0013_view_ms_a" in Path(rev_map["0013"].path).name
    assert "0014_sim_sem" in Path(rev_map["0014"].path).name
    assert "0015_sim_vuln_nullable_cvss" in Path(rev_map["0015"].path).name
    assert "0016_perf_db_indexes" in Path(rev_map["0016"].path).name
    assert "0017_sim_runtime_executions" in Path(rev_map["0017"].path).name
    assert "0018_ui_workspaces_settings_and_layer_cleanup" in Path(rev_map["0018"].path).name
    assert "0019_graph_revisions_p07" in Path(rev_map["0019"].path).name
    assert "0020_adr012_drop_legacy_neo4j_outbox" in Path(rev_map["0020"].path).name
    assert "0021_dom05_drop_legacy_environments" in Path(rev_map["0021"].path).name
    assert "0022_adr016_behavioral_libraries" in Path(rev_map["0022"].path).name
    assert "0023_behavioral_scenarios_org_scope" in Path(rev_map["0023"].path).name
    assert "0024_simulation_events_library" in Path(rev_map["0024"].path).name


def test_sqlite_migration_0014_upgrade_downgrade_upgrade(tmp_path: Path):
    """Verify 0014..0020 upgrade cleanly on top of 0013, downgrade cleanly back to 0013, and re-upgrade on SQLite."""
    db_file = tmp_path / "migration_0014_sqlite.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    sim_sem_tables = [
        "event_definitions",
        "behavioral_scenarios",
        "actor_definitions",
        "behavior_flows",
        "signal_definitions",
        "graph_revisions",
        "app_settings_entries",
        "user_workspace_preferences",
        "simulation_executions",
        "misconfiguration_instances",
        "vulnerability_instances",
        "infrastructure_observations",
    ]
    surviving_perf_indexes_0016 = [
        ("components", "ix_components_twin_parent"),
        ("relationships", "ix_relationships_twin_target"),
        ("relationships", "ix_relationships_twin_type"),
    ]
    engine = sa.create_engine(db_url)
    try:
        # Bootstrap schema through 0013 (0004 uses PG-only ALTER CONSTRAINT, tested on PG17 below)
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            for tbl in sim_sem_tables:
                conn.execute(sa.text(f"DROP TABLE {tbl}"))
            for _tbl, idx_name in surviving_perf_indexes_0016:
                conn.execute(sa.text(f"DROP INDEX IF EXISTS {idx_name}"))
            # Restore pre-0020/0021 legacy schema elements present at revision 0013
            conn.execute(
                sa.text(
                    """
                    CREATE TABLE environments (
                        id VARCHAR(36) NOT NULL PRIMARY KEY,
                        project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                        name VARCHAR(120) NOT NULL,
                        UNIQUE (project_id, name)
                    )
                    """
                )
            )
            conn.execute(sa.text("CREATE INDEX ix_environments_project_id ON environments (project_id)"))
            conn.execute(sa.text("DROP TABLE digital_twins"))
            conn.execute(
                sa.text(
                    """
                    CREATE TABLE digital_twins (
                        id VARCHAR(36) NOT NULL PRIMARY KEY,
                        project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                        environment_id VARCHAR(36) REFERENCES environments(id) ON DELETE CASCADE,
                        legacy_environment_name VARCHAR(120),
                        name VARCHAR(120) NOT NULL,
                        revision INTEGER NOT NULL,
                        graph_revision INTEGER NOT NULL DEFAULT -1,
                        UNIQUE (environment_id, name)
                    )
                    """
                )
            )
            conn.execute(sa.text("CREATE INDEX ix_digital_twins_project_id ON digital_twins (project_id)"))
            conn.execute(sa.text("CREATE INDEX ix_digital_twins_environment_id ON digital_twins (environment_id)"))
            conn.execute(
                sa.text(
                    "CREATE UNIQUE INDEX uq_digital_twins_project_direct_name "
                    "ON digital_twins (project_id, name) WHERE environment_id IS NULL"
                )
            )
            conn.execute(
                sa.text(
                    """
                    CREATE TABLE outbox_events (
                        id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                        twin_id VARCHAR(36) NOT NULL,
                        revision INTEGER NOT NULL,
                        correlation_id VARCHAR(64),
                        parent_event_id VARCHAR(36),
                        trace_id VARCHAR(32),
                        span_id VARCHAR(16),
                        operation_id VARCHAR(64),
                        actor_id VARCHAR(80),
                        actor_type VARCHAR(24),
                        job_id VARCHAR(80),
                        created_at DATETIME NOT NULL
                    )
                    """
                )
            )
            conn.execute(sa.text("CREATE INDEX ix_outbox_events_twin_id ON outbox_events (twin_id)"))
            conn.execute(
                sa.text("CREATE INDEX ix_outbox_events_correlation_id ON outbox_events (correlation_id)")
            )
    finally:
        engine.dispose()

    stamp = _run_alembic(db_url, "stamp", "0013")
    assert stamp.returncode == 0, stamp.stderr + stamp.stdout

    up1 = _run_alembic(db_url, "upgrade", "head")
    assert up1.returncode == 0, up1.stderr + up1.stdout

    down = _run_alembic(db_url, "downgrade", "0013")
    assert down.returncode == 0, down.stderr + down.stdout

    engine = sa.create_engine(db_url)
    try:
        insp_0013 = sa.inspect(engine)
        tables_at_0013 = set(insp_0013.get_table_names())
        for tbl in sim_sem_tables:
            assert tbl not in tables_at_0013
        assert "outbox_events" in tables_at_0013
        assert "environments" in tables_at_0013
        twin_cols_0013 = {c["name"] for c in insp_0013.get_columns("digital_twins")}
        assert "graph_revision" in twin_cols_0013
        assert "environment_id" in twin_cols_0013
        assert "legacy_environment_name" in twin_cols_0013
        for tbl, idx_name in surviving_perf_indexes_0016 + [("outbox_events", "ix_outbox_twin_revision")]:
            idx_names = {i["name"] for i in insp_0013.get_indexes(tbl)}
            assert idx_name not in idx_names, f"0016 index {idx_name} still present after downgrade 0013"
    finally:
        engine.dispose()

    up2 = _run_alembic(db_url, "upgrade", "head")
    assert up2.returncode == 0, up2.stderr + up2.stdout

    engine = sa.create_engine(db_url)
    try:
        insp_head = sa.inspect(engine)
        tables = set(insp_head.get_table_names())
        missing = set(Base.metadata.tables.keys()) - tables
        assert not missing, f"Tables missing after alembic upgrade head: {sorted(missing)}"
        assert "outbox_events" not in tables, "Legacy outbox_events table should be dropped by 0020"
        assert "environments" not in tables, "Legacy environments table should be dropped by 0021"
        twin_cols_head = {c["name"] for c in insp_head.get_columns("digital_twins")}
        assert "graph_revision" not in twin_cols_head, "Legacy graph_revision column should be dropped by 0020"
        assert "environment_id" not in twin_cols_head, "Legacy environment_id column should be dropped by 0021"
        assert "legacy_environment_name" not in twin_cols_head, "Legacy legacy_environment_name should be dropped by 0021"
        for tbl, idx_name in surviving_perf_indexes_0016:
            idx_names = {i["name"] for i in insp_head.get_indexes(tbl)}
            assert idx_name in idx_names, f"0016 index {idx_name} missing after upgrade head"
        with engine.connect() as conn:
            ver = conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
            assert ver == "0024"
    finally:
        engine.dispose()


@pytest.mark.integration
def test_pg17_full_chain_base_to_0014_downgrade_and_alembic_check():
    """Real PostgreSQL 17 check: base -> 0015 -> alembic check -> 0014/0015 data/FK/unique checks -> downgrade 0011 -> upgrade head -> alembic check."""
    db_url = os.getenv("PG_MIGRATION_TEST_DATABASE_URL", "").strip()
    if not db_url or not db_url.startswith("postgresql"):
        pytest.skip("Set PG_MIGRATION_TEST_DATABASE_URL to a PostgreSQL 17 database to run full PG17 chain test.")

    up1 = _run_alembic(db_url, "upgrade", "head")
    assert up1.returncode == 0, up1.stderr + up1.stdout

    chk1 = _run_alembic(db_url, "check")
    assert chk1.returncode == 0, chk1.stderr + chk1.stdout

    sim_sem_tables = {
        "infrastructure_observations",
        "vulnerability_instances",
        "misconfiguration_instances",
    }
    engine = sa.create_engine(db_url)
    try:
        tables_at_0014 = set(sa.inspect(engine).get_table_names())
        assert sim_sem_tables.issubset(tables_at_0014)

        now = datetime.now(timezone.utc)
        proj_id = str(uuid4())
        comp_uid = str(uuid4())
        obs_id = str(uuid4())
        vuln_inst_id = str(uuid4())
        mis_inst_id = str(uuid4())

        # Insert realistic rows into all 3 tables created by 0014 and verify constraints + ON DELETE SET NULL
        with Session(engine) as sess:
            sess.add(Project(id=proj_id, name="PG17Chain0014", description=""))
            sess.add(
                ProjectComponentIdentity(
                    uid=comp_uid,
                    project_id=proj_id,
                    canonical_key="db-0014",
                    type_key="postgresql",
                    name="DB 0014",
                    is_shared=False,
                    created_at=now,
                    updated_at=now,
                )
            )
            sess.add(
                Vulnerability(
                    cve_id="CVE-2099-0014",
                    sources=["test"],
                    title="PG17 Migration Test CVE",
                    description="Test",
                    product_key="postgresql",
                    vendor="PostgreSQL",
                    product_name="PostgreSQL",
                    affected_versions="<=17",
                    cvss_score=None,
                    severity="UNKNOWN",
                    attack_vector="NETWORK",
                    exploit_maturity="poc",
                    cisa_kev=False,
                    ransomware_use=False,
                    impact_types=["confidentiality"],
                    remediation="Patch",
                    references=[],
                    updated_at=now,
                )
            )
            sess.add(
                Misconfiguration(
                    code="MIS-PG17-0014",
                    product_key="postgresql",
                    title="PG17 Migration Test Misconfig",
                    severity="medium",
                    area="config",
                    source_ref="CIS",
                    detail="Test",
                    remediation="Fix",
                    exploit_bonus=0.1,
                    impact_types=["integrity"],
                    doc_url="https://example.invalid/cis",
                    is_custom=False,
                    updated_at=now,
                )
            )
            sess.flush()

            obs = InfrastructureObservation(
                id=obs_id,
                project_id=proj_id,
                component_uid=comp_uid,
                observation_kind="vulnerability_scan",
                subject_definition_id="CVE-2099-0014",
                source="pg17-migration-test",
                observed_at=now,
                scope_json={"scope": "component"},
                evidence_json={"matched": True},
                freshness_status="fresh",
                verification_status="verified",
                uncertainty_level="low",
                uncertainty_notes="",
                created_at=now,
            )
            sess.add(obs)
            sess.flush()

            sess.add(
                VulnerabilityInstance(
                    id=vuln_inst_id,
                    project_id=proj_id,
                    component_uid=comp_uid,
                    cve_id="CVE-2099-0014",
                    status="detected",
                    source_observation_id=obs_id,
                    evidence_ref="obs://pg17",
                    notes="",
                    detected_at=now,
                    updated_at=now,
                )
            )
            sess.add(
                MisconfigurationInstance(
                    id=mis_inst_id,
                    project_id=proj_id,
                    component_uid=comp_uid,
                    misconfiguration_code="MIS-PG17-0014",
                    status="detected",
                    source_observation_id=obs_id,
                    evidence_ref="obs://pg17",
                    notes="",
                    detected_at=now,
                    updated_at=now,
                )
            )
            sess.commit()

        # Verify unique constraints uq_vuln_instances_proj_comp_cve and uq_misconfig_instances_proj_comp_code
        with pytest.raises(IntegrityError):
            with Session(engine) as sess:
                sess.add(
                    VulnerabilityInstance(
                        id=str(uuid4()),
                        project_id=proj_id,
                        component_uid=comp_uid,
                        cve_id="CVE-2099-0014",
                        status="detected",
                        evidence_ref="",
                        notes="",
                        detected_at=now,
                        updated_at=now,
                    )
                )
                sess.commit()

        with pytest.raises(IntegrityError):
            with Session(engine) as sess:
                sess.add(
                    MisconfigurationInstance(
                        id=str(uuid4()),
                        project_id=proj_id,
                        component_uid=comp_uid,
                        misconfiguration_code="MIS-PG17-0014",
                        status="detected",
                        evidence_ref="",
                        notes="",
                        detected_at=now,
                        updated_at=now,
                    )
                )
                sess.commit()

        # Verify 0017 simulation_executions table: JSONB columns, CHECK constraints, and FK ON DELETE SET NULL / CASCADE
        insp_0017 = sa.inspect(engine)
        assert "simulation_executions" in set(insp_0017.get_table_names())
        se_cols = {c["name"]: c for c in insp_0017.get_columns("simulation_executions")}
        for jcol in ("manifest_json", "request_json", "result_json"):
            assert "JSONB" in str(se_cols[jcol]["type"]).upper(), f"{jcol} should be JSONB on PG 17"

        twin_id = str(uuid4())
        snap_id = str(uuid4())
        exec_id = str(uuid4())
        with Session(engine) as sess:
            sess.add(Twin(id=twin_id, project_id=proj_id, name="Twin0017", revision=1))
            sess.flush()
            sess.add(Snapshot(id=snap_id, twin_id=twin_id, name="Snap0017", revision=1, model={}, created_at=now))
            sess.flush()
            sess.add(
                SimulationExecution(
                    id=exec_id,
                    project_id=proj_id,
                    twin_id=twin_id,
                    snapshot_id=snap_id,
                    cache_key="a" * 64,
                    input_digest="b" * 64,
                    result_digest="c" * 64,
                    manifest_json={"ok": True},
                    request_json={"mode": "propagation"},
                    result_json={"status": "COMPLETED"},
                    created_at=now,
                )
            )
            sess.commit()

        # Check constraints ck_sim_exec_status and ck_sim_exec_completeness
        with pytest.raises(IntegrityError):
            with Session(engine) as sess:
                sess.add(
                    SimulationExecution(
                        id=str(uuid4()),
                        project_id=proj_id,
                        status="INVALID_STATUS",
                        cache_key="d" * 64,
                        input_digest="e" * 64,
                        result_digest="f" * 64,
                        manifest_json={},
                        request_json={},
                        result_json={},
                        created_at=now,
                    )
                )
                sess.commit()

        with pytest.raises(IntegrityError):
            with Session(engine) as sess:
                sess.add(
                    SimulationExecution(
                        id=str(uuid4()),
                        project_id=proj_id,
                        completeness_status="INVALID_COMPLETENESS",
                        cache_key="d" * 64,
                        input_digest="e" * 64,
                        result_digest="f" * 64,
                        manifest_json={},
                        request_json={},
                        result_json={},
                        created_at=now,
                    )
                )
                sess.commit()

        # Verify ON DELETE SET NULL for snapshot_id and twin_id on simulation_executions
        with engine.begin() as conn:
            conn.execute(sa.text("DELETE FROM snapshots WHERE id = :sid"), {"sid": snap_id})
            conn.execute(sa.text("DELETE FROM digital_twins WHERE id = :tid"), {"tid": twin_id})
            row = conn.execute(
                sa.text("SELECT twin_id, snapshot_id, status, model_revision FROM simulation_executions WHERE id = :eid"),
                {"eid": exec_id},
            ).one()
            assert row[0] is None and row[1] is None and row[2] == "COMPLETED" and row[3] == 0

        # Verify FK ON DELETE SET NULL on source_observation_id
        with engine.begin() as conn:
            conn.execute(sa.text("DELETE FROM infrastructure_observations WHERE id = :oid"), {"oid": obs_id})
            v_src = conn.execute(
                sa.text("SELECT source_observation_id FROM vulnerability_instances WHERE id = :vid"),
                {"vid": vuln_inst_id},
            ).scalar_one()
            m_src = conn.execute(
                sa.text("SELECT source_observation_id FROM misconfiguration_instances WHERE id = :mid"),
                {"mid": mis_inst_id},
            ).scalar_one()
            assert v_src is None
            assert m_src is None
    finally:
        engine.dispose()

    down = _run_alembic(db_url, "downgrade", "0011")
    assert down.returncode == 0, down.stderr + down.stdout

    engine = sa.create_engine(db_url)
    try:
        tables_at_0011 = set(sa.inspect(engine).get_table_names())
        assert not (sim_sem_tables & tables_at_0011), f"0014 tables left after downgrade 0011: {sim_sem_tables & tables_at_0011}"
        assert "simulation_executions" not in tables_at_0011
        assert "view_definitions" not in tables_at_0011
        assert "systems" not in tables_at_0011
    finally:
        engine.dispose()

    up2 = _run_alembic(db_url, "upgrade", "head")
    assert up2.returncode == 0, up2.stderr + up2.stdout

    engine = sa.create_engine(db_url)
    try:
        tables_after_reup = set(sa.inspect(engine).get_table_names())
        assert sim_sem_tables.issubset(tables_after_reup)
        assert "simulation_executions" in tables_after_reup
        with engine.connect() as conn:
            version_num = str(conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one())
            assert version_num.isdigit() and int(version_num) >= 21, f"Unexpected Alembic head: {version_num}"
            assert "graph_revisions" in tables_after_reup
            assert "outbox_events" not in tables_after_reup
            assert "environments" not in tables_after_reup
            twin_cols_reup = {c["name"] for c in sa.inspect(engine).get_columns("digital_twins")}
            assert "graph_revision" not in twin_cols_reup
            assert "environment_id" not in twin_cols_reup
            assert "legacy_environment_name" not in twin_cols_reup
            gr_cols = {c["name"]: c for c in sa.inspect(engine).get_columns("graph_revisions")}
            assert "BYTEA" in str(gr_cols["payload"]["type"]).upper()
            cols = {c["name"]: c for c in sa.inspect(engine).get_columns("vulnerabilities")}
            assert cols["cvss_score"]["nullable"] is True
        # Verify 0019 graph_revisions CHECK constraints on PG 17
        gr_twin_id = str(uuid4())
        with Session(engine) as sess:
            sess.add(Twin(id=gr_twin_id, project_id=proj_id, name="Twin0019", revision=1))
            sess.commit()
        with pytest.raises(IntegrityError):
            with Session(engine) as sess:
                sess.add(
                    GraphRevision(
                        twin_id=gr_twin_id,
                        revision=0,
                        kind="invalid_kind",
                        checkpoint_revision=0,
                        codec="json+zlib",
                        state_hash="a" * 64,
                        created_at=now,
                    )
                )
                sess.commit()
        with pytest.raises(IntegrityError):
            with Session(engine) as sess:
                sess.add(
                    GraphRevision(
                        twin_id=gr_twin_id,
                        revision=1,
                        kind="delta",
                        checkpoint_revision=2,  # violates checkpoint_revision <= revision
                        codec="json+zlib",
                        state_hash="a" * 64,
                        created_at=now,
                    )
                )
                sess.commit()
    finally:
        engine.dispose()

    chk2 = _run_alembic(db_url, "check")
    assert chk2.returncode == 0, chk2.stderr + chk2.stdout


def test_architecture_adr_numbering_is_unique_and_sequential():
    """Verify docs/ARCHITECTURE.md keeps unique sequential ADR numbering starting at ADR-001."""
    arch_text = (REPO_ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    adr_headings = re.findall(r"^## (ADR-\d+):", arch_text, flags=re.MULTILINE)
    assert len(adr_headings) >= 10, f"Expected at least ADR-001..ADR-010, got: {adr_headings}"
    expected = [f"ADR-{i:03d}" for i in range(1, len(adr_headings) + 1)]
    assert adr_headings == expected, f"Unexpected ADR sequence: {adr_headings}"
    assert "ADR-006-simulation-semantics-domain-model.md" in arch_text
    assert "## ADR-007: rozdzielenie 4 obszarow odpowiedzialnosci" in arch_text
    assert "## ADR-008: audyt renderera @xyflow/react" in arch_text
    assert "## ADR-009:" in arch_text
    assert "ADR-009-cicd-security-pipeline.md" in arch_text
    assert "## ADR-010: Rozdzielenie modelu infrastruktury od modelu wdrożenia" in arch_text


@pytest.mark.regression
def test_alembic_0020_offline_sql_downgrade_emits_backfill_and_drop_default():
    """H2 regression: offline `alembic downgrade 0020:0019 --sql` must emit UPDATE backfill and PG DROP DEFAULT."""
    pg_down = _run_alembic(
        "postgresql+psycopg://user:pass@localhost:5432/infratwin",
        "downgrade",
        "0020:0019",
        "--sql",
    )
    assert pg_down.returncode == 0, pg_down.stderr + pg_down.stdout
    assert "UPDATE digital_twins SET graph_revision = revision" in pg_down.stdout
    assert "ALTER TABLE digital_twins ALTER COLUMN graph_revision DROP DEFAULT" in pg_down.stdout

    sqlite_down = _run_alembic(
        "sqlite:///:memory:",
        "downgrade",
        "0020:0019",
        "--sql",
    )
    assert sqlite_down.returncode == 0, sqlite_down.stderr + sqlite_down.stdout
    assert "UPDATE digital_twins SET graph_revision = revision" in sqlite_down.stdout


@pytest.mark.regression
def test_alembic_0021_disambiguates_duplicate_twin_names_and_offline_sql(tmp_path: Path):
    """DOM-05 migration 0021 must preserve twins with colliding names across legacy environments and emit valid offline SQL."""
    db_file = tmp_path / "migration_0021_collision.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    engine = sa.create_engine(db_url)
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    """
                    CREATE TABLE environments (
                        id VARCHAR(36) NOT NULL PRIMARY KEY,
                        project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                        name VARCHAR(120) NOT NULL,
                        UNIQUE (project_id, name)
                    )
                    """
                )
            )
            conn.execute(sa.text("CREATE INDEX ix_environments_project_id ON environments (project_id)"))
            conn.execute(sa.text("DROP TABLE digital_twins"))
            conn.execute(
                sa.text(
                    """
                    CREATE TABLE digital_twins (
                        id VARCHAR(36) NOT NULL PRIMARY KEY,
                        project_id VARCHAR(36) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                        environment_id VARCHAR(36) REFERENCES environments(id) ON DELETE CASCADE,
                        legacy_environment_name VARCHAR(120),
                        name VARCHAR(120) NOT NULL,
                        revision INTEGER NOT NULL,
                        UNIQUE (environment_id, name)
                    )
                    """
                )
            )
            conn.execute(sa.text("CREATE INDEX ix_digital_twins_project_id ON digital_twins (project_id)"))
            conn.execute(sa.text("CREATE INDEX ix_digital_twins_environment_id ON digital_twins (environment_id)"))
            conn.execute(
                sa.text(
                    "CREATE UNIQUE INDEX uq_digital_twins_project_direct_name "
                    "ON digital_twins (project_id, name) WHERE environment_id IS NULL"
                )
            )
            conn.execute(sa.text("INSERT INTO projects (id, name, description) VALUES ('p1', 'LegacyCorp', '')"))
            conn.execute(sa.text("INSERT INTO environments (id, project_id, name) VALUES ('e1', 'p1', 'DEV')"))
            conn.execute(sa.text("INSERT INTO environments (id, project_id, name) VALUES ('e2', 'p1', 'PROD')"))
            conn.execute(
                sa.text(
                    "INSERT INTO digital_twins (id, project_id, environment_id, legacy_environment_name, name, revision) "
                    "VALUES ('t1', 'p1', 'e1', 'DEV', 'Baseline', 1)"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO digital_twins (id, project_id, environment_id, legacy_environment_name, name, revision) "
                    "VALUES ('t2', 'p1', 'e2', 'PROD', 'Baseline', 2)"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO digital_twins (id, project_id, environment_id, legacy_environment_name, name, revision) "
                    "VALUES ('t3', 'p1', 'e2', 'PROD', 'Baseline [PROD]', 3)"
                )
            )
    finally:
        engine.dispose()

    assert _run_alembic(db_url, "stamp", "0020").returncode == 0
    up = _run_alembic(db_url, "upgrade", "0021")
    assert up.returncode == 0, up.stderr + up.stdout

    engine = sa.create_engine(db_url)
    try:
        with engine.connect() as conn:
            names = [r[0] for r in conn.execute(sa.text("SELECT name FROM digital_twins ORDER BY id")).fetchall()]
            assert names == ["Baseline", "Baseline (2)", "Baseline [PROD]"]
        insp = sa.inspect(engine)
        assert "environments" not in set(insp.get_table_names())
    finally:
        engine.dispose()

    pg_up = _run_alembic(
        "postgresql+psycopg://user:pass@localhost:5432/infratwin", "upgrade", "0020:0021", "--sql"
    )
    assert pg_up.returncode == 0, pg_up.stderr + pg_up.stdout
    assert "DROP TABLE environments" in pg_up.stdout
    assert "uq_digital_twins_project_name" in pg_up.stdout

    pg_down = _run_alembic(
        "postgresql+psycopg://user:pass@localhost:5432/infratwin", "downgrade", "0021:0020", "--sql"
    )
    assert pg_down.returncode == 0, pg_down.stderr + pg_down.stdout
    assert "CREATE TABLE environments" in pg_down.stdout
