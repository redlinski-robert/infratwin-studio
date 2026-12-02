"""PostgreSQL 17 integration test for migrations 0012 & 0013 (INFRA-191, INFRA-194, INFRA-195):
- Upgrades 0011 -> 0012 -> 0013 against real PostgreSQL with existing relationships & snapshots
- Verifies relationship_uid backfill, FK ON DELETE SET NULL, composite cross-project FKs, CHECK constraints,
  partial unique indexes (shared keys & is_default), downgrade 0013 -> 0012 -> upgrade 0013, and alembic check == clean.
"""
from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError

BACKEND_ROOT = Path(__file__).resolve().parents[1]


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


@pytest.mark.integration
def test_pg17_migration_0013_upgrade_downgrade_upgrade_with_data_and_constraints():
    db_url = os.getenv("PG_MIGRATION_TEST_DATABASE_URL", "").strip()
    if not db_url or not db_url.startswith("postgresql"):
        pytest.skip("Set PG_MIGRATION_TEST_DATABASE_URL to a PostgreSQL 17 database to run 0013 migration test.")

    # 1. Start at revision 0012 with realistic project/twin/component/relationship/snapshot data
    res = _run_alembic(db_url, "upgrade", "0012")
    assert res.returncode == 0, res.stderr + res.stdout

    engine = sa.create_engine(db_url)
    now = datetime.now(timezone.utc)
    pid_a, pid_b = str(uuid4()), str(uuid4())
    tid_a, tid_b = str(uuid4()), str(uuid4())
    cuid_a1, cuid_a2, cuid_b1 = str(uuid4()), str(uuid4()), str(uuid4())
    snap_a = str(uuid4())

    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO component_types (key, version, label, category, schema, resource_role, presentation_scope, hierarchy_rules) "
                "VALUES ('server_basic', 1, 'Server', 'compute', CAST(:s AS jsonb), 'provider', 'main_graph', CAST(:s AS jsonb))"
            ),
            {"s": "{}"},
        )
        conn.execute(
            sa.text(
                "INSERT INTO relationship_types (key, label, schema) "
                "VALUES ('REQUIRES', 'Requires', CAST(:s AS jsonb))"
            ),
            {"s": "{}"},
        )
        for pid, name in ((pid_a, "MigProjA"), (pid_b, "MigProjB")):
            conn.execute(
                sa.text("INSERT INTO projects (id, name, description) VALUES (:id, :n, '')"),
                {"id": pid, "n": name},
            )
        for tid, pid, name in ((tid_a, pid_a, "TwinA"), (tid_b, pid_b, "TwinB")):
            conn.execute(
                sa.text(
                    "INSERT INTO digital_twins (id, project_id, name, revision, graph_revision) "
                    "VALUES (:id, :pid, :n, 1, 0)"
                ),
                {"id": tid, "pid": pid, "n": name},
            )
        for cuid, pid, key, name in (
            (cuid_a1, pid_a, "gw-1", "GW"),
            (cuid_a2, pid_a, "db-1", "DB"),
            (cuid_b1, pid_b, "gw-b", "GWB"),
        ):
            conn.execute(
                sa.text(
                    "INSERT INTO project_components (uid, project_id, canonical_key, type_key, name, is_shared, created_at, updated_at) "
                    "VALUES (:uid, :pid, :k, 'server_basic', :n, false, :ts, :ts)"
                ),
                {"uid": cuid, "pid": pid, "k": key, "n": name, "ts": now},
            )
        for tid, cid, cuid, name in (
            (tid_a, "gw-1", cuid_a1, "GW"),
            (tid_a, "db-1", cuid_a2, "DB"),
            (tid_b, "gw-b", cuid_b1, "GWB"),
        ):
            conn.execute(
                sa.text(
                    "INSERT INTO components (twin_id, id, component_uid, name, type_key, type_version, properties, layout) "
                    "VALUES (:tid, :cid, :cuid, :n, 'server_basic', 1, CAST(:props AS jsonb), CAST(:layout AS jsonb))"
                ),
                {"tid": tid, "cid": cid, "cuid": cuid, "n": name, "props": "{}", "layout": '{"x":0,"y":0}'},
            )
        conn.execute(
            sa.text(
                "INSERT INTO relationships (twin_id, id, source, target, type_key, properties) "
                "VALUES (:tid, 'rel-1', 'gw-1', 'db-1', 'REQUIRES', '{}'::jsonb)"
            ),
            {"tid": tid_a},
        )
        conn.execute(
            sa.text(
                "INSERT INTO snapshots (id, twin_id, name, revision, model, created_at) "
                "VALUES (:id, :tid, 'S1', 1, '{}'::jsonb, :ts)"
            ),
            {"id": snap_a, "tid": tid_a, "ts": now},
        )

    # 2. Upgrade 0012 -> 0013 and verify backfill + alembic check clean
    res = _run_alembic(db_url, "upgrade", "head")
    assert res.returncode == 0, res.stderr + res.stdout
    chk = _run_alembic(db_url, "check")
    assert chk.returncode == 0, chk.stderr + chk.stdout

    with engine.begin() as conn:
        ruid = conn.execute(
            sa.text("SELECT relationship_uid FROM relationships WHERE twin_id = :tid AND id = 'rel-1'"),
            {"tid": tid_a},
        ).scalar_one()
        assert ruid is not None

        # Verify FK ON DELETE SET NULL on project_relationships -> relationships.relationship_uid
        conn.execute(sa.text("DELETE FROM project_relationships WHERE uid = :u"), {"u": ruid})
        after_del = conn.execute(
            sa.text("SELECT relationship_uid FROM relationships WHERE twin_id = :tid AND id = 'rel-1'"),
            {"tid": tid_a},
        ).scalar_one()
        assert after_del is None

        # Verify ViewDefinition snapshot FK ON DELETE SET NULL
        vid_a = str(uuid4())
        conn.execute(
            sa.text(
                "INSERT INTO view_definitions "
                "(id, project_id, twin_id, key, name, view_mode, perspective, scope, owner_user_id, snapshot_id, "
                "description, config_json, view_version, is_default, created_at, updated_at) "
                "VALUES (:id, :pid, :tid, 'v-main', 'Main', 'snapshot', 'architecture', 'project', 'u1', :sid, "
                "'', '{}'::jsonb, 1, true, :ts, :ts)"
            ),
            {"id": vid_a, "pid": pid_a, "tid": tid_a, "sid": snap_a, "ts": now},
        )
        conn.execute(sa.text("DELETE FROM snapshots WHERE id = :sid"), {"sid": snap_a})
        snap_after = conn.execute(
            sa.text("SELECT snapshot_id FROM view_definitions WHERE id = :vid"), {"vid": vid_a}
        ).scalar_one()
        assert snap_after is None

    # 3. Verify PostgreSQL DDL constraints: partial unique index on shared key, is_default, CHECK, and composite cross-project FK
    with pytest.raises(IntegrityError):
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO view_definitions "
                    "(id, project_id, key, name, view_mode, perspective, scope, owner_user_id, description, config_json, "
                    "view_version, is_default, created_at, updated_at) "
                    "VALUES (:id, :pid, 'v-main', 'Dup Shared Key Different Owner', 'live', 'architecture', 'project', 'u2', '', '{}'::jsonb, 1, false, :ts, :ts)"
                ),
                {"id": str(uuid4()), "pid": pid_a, "ts": now},
            )

    with pytest.raises(IntegrityError):
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO view_definitions "
                    "(id, project_id, key, name, view_mode, perspective, scope, owner_user_id, description, config_json, "
                    "view_version, is_default, created_at, updated_at) "
                    "VALUES (:id, :pid, 'v-second-def', 'Second Default', 'live', 'architecture', 'project', 'u2', '', '{}'::jsonb, 1, true, :ts, :ts)"
                ),
                {"id": str(uuid4()), "pid": pid_a, "ts": now},
            )

    with pytest.raises(IntegrityError):
        with engine.begin() as conn:
            # Composite FK MUST block inserting Project B component_uid into Project A view_layouts
            conn.execute(
                sa.text(
                    "INSERT INTO view_layouts (id, project_id, view_id, component_uid, x, y, collapsed, locked, layout_version, updated_at) "
                    "VALUES (:id, :pid, :vid, :cuid_b, 0, 0, false, false, 1, :ts)"
                ),
                {"id": str(uuid4()), "pid": pid_a, "vid": vid_a, "cuid_b": cuid_b1, "ts": now},
            )

    with pytest.raises(IntegrityError):
        with engine.begin() as conn:
            # CHECK constraint MUST block invalid scope
            conn.execute(
                sa.text(
                    "INSERT INTO layer_definitions "
                    "(id, project_id, key, name, layer_kind, scope, owner_user_id, description, rules_json, version, is_builtin, created_at, updated_at) "
                    "VALUES (:id, :pid, 'bad-scope', 'Bad', 'static', 'global_invalid', 'u1', '', '{}'::jsonb, 1, false, :ts, :ts)"
                ),
                {"id": str(uuid4()), "pid": pid_a, "ts": now},
            )

    # 4. Downgrade 0013 -> 0012 -> Upgrade 0013 -> alembic check clean (re-backfills rel-1!)
    down = _run_alembic(db_url, "downgrade", "0012")
    assert down.returncode == 0, down.stderr + down.stdout
    up_again = _run_alembic(db_url, "upgrade", "head")
    assert up_again.returncode == 0, up_again.stderr + up_again.stdout
    chk2 = _run_alembic(db_url, "check")
    assert chk2.returncode == 0, chk2.stderr + chk2.stdout

    with engine.begin() as conn:
        re_backfilled = conn.execute(
            sa.text("SELECT relationship_uid FROM relationships WHERE twin_id = :tid AND id = 'rel-1'"),
            {"tid": tid_a},
        ).scalar_one()
        assert re_backfilled is not None
    engine.dispose()
