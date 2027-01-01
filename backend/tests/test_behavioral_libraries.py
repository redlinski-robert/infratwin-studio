"""ADR-016 Phase 1 tests: Persistent BAS libraries (Signals, Behavior Flows incl. business_process, Actors, Scenarios),
6-role RBAC + scope isolation, validation/immutability, and Alembic migration 0022 roundtrip.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import sqlalchemy as sa

from app import models as _models  # noqa: F401
from app.persistence.db import Base

P = "/api/v1"


def _login(client, username: str, password: str) -> dict[str, str]:
    res = client.post(f"{P}/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _bootstrap_project_and_twin(client, name: str = "BAS-Project"):
    proj = client.post(f"{P}/projects", json={"name": name}).json()
    twin = client.post(f"{P}/projects/{proj['id']}/twins", json={"name": f"{name}-Twin"}).json()
    return proj, twin


@pytest.mark.integration
def test_builtin_catalogs_and_clone_immutability(client):
    proj, twin = _bootstrap_project_and_twin(client, "BAS-Builtins")
    pid = proj["id"]

    # 1. Built-in Signals cover all 4 kinds and are read-only
    signals = client.get(f"{P}/projects/{pid}/signals").json()
    assert len(signals) >= 4
    kinds = {s["kind"] for s in signals}
    assert {"noise", "curve", "expression", "distribution"} <= kinds
    assert all(s["is_builtin"] and s["scope"] == "builtin" for s in signals)

    assert client.patch(
        f"{P}/projects/{pid}/signals/builtin_gaussian_jitter", json={"name": "Tampered"}
    ).status_code == 403
    assert client.delete(f"{P}/projects/{pid}/signals/builtin_gaussian_jitter").status_code == 403

    cloned_sig = client.post(
        f"{P}/projects/{pid}/signals/builtin_gaussian_jitter/clone",
        json={"scope": "project", "key": "custom_jitter"},
    )
    assert cloned_sig.status_code == 201, cloned_sig.text
    sig_body = cloned_sig.json()
    assert sig_body["key"] == "custom_jitter"
    assert sig_body["scope"] == "project"
    assert sig_body["is_builtin"] is False

    # 2. Built-in Behavior Flows include business_process, bot_workflow, ai_agent_policy
    flows = client.get(f"{P}/projects/{pid}/behavior-flows").json()
    flow_kinds = {f["flow_kind"] for f in flows}
    assert {"business_process", "bot_workflow", "ai_agent_policy"} <= flow_kinds
    biz_flows = [f for f in flows if f["flow_kind"] == "business_process"]
    assert len(biz_flows) >= 2
    assert all(len(f["compiled_digest"]) == 64 for f in flows)

    assert client.patch(
        f"{P}/projects/{pid}/behavior-flows/builtin_checkout_order_process", json={"name": "Tampered"}
    ).status_code == 403
    assert client.delete(
        f"{P}/projects/{pid}/behavior-flows/builtin_checkout_order_process"
    ).status_code == 403

    cloned_flow = client.post(
        f"{P}/projects/{pid}/behavior-flows/builtin_checkout_order_process/clone",
        json={"scope": "project"},
    )
    assert cloned_flow.status_code == 201, cloned_flow.text
    assert cloned_flow.json()["flow_kind"] == "business_process"
    assert cloned_flow.json()["is_builtin"] is False

    # 3. Built-in Actors cover all 3 archetypes (human, bot, ai_agent) with zero cohort/granularity fields
    actors = client.get(f"{P}/projects/{pid}/actors").json()
    archetypes = {a["archetype"] for a in actors}
    assert archetypes == {"human", "bot", "ai_agent"}
    for actor_item in actors:
        assert "granularity" not in actor_item
        assert "cohort" not in actor_item
        assert actor_item["default_instance_count"] >= 1
    bot_actor = next(a for a in actors if a["archetype"] == "bot")
    assert "patience" not in bot_actor["archetype_spec"]
    assert "frustration_accumulation" not in bot_actor["archetype_spec"]

    assert client.patch(
        f"{P}/projects/{pid}/actors/builtin_retry_api_bot", json={"name": "Tampered"}
    ).status_code == 403
    cloned_actor = client.post(
        f"{P}/projects/{pid}/actors/builtin_ai_coordinator/clone",
        json={"scope": "project", "key": "swarm_coord_v1"},
    )
    assert cloned_actor.status_code == 201, cloned_actor.text
    assert cloned_actor.json()["archetype"] == "ai_agent"

    # ADR-007 immutability: Twin.revision remains untouched (0)
    twin_after = client.get(f"{P}/projects/{pid}/twins").json()[0]
    assert twin_after["id"] == twin["id"]
    assert twin_after["revision"] == 0


@pytest.mark.contract
def test_crud_validation_conflicts_and_business_process_flows(client):
    proj, twin = _bootstrap_project_and_twin(client, "BAS-CRUD")
    other_proj, other_twin = _bootstrap_project_and_twin(client, "BAS-Other")
    pid = proj["id"]

    # Reject unsafe AST expression (zero eval)
    bad_expr = client.post(
        f"{P}/projects/{pid}/signals",
        json={
            "key": "evil_expr",
            "name": "Evil",
            "kind": "expression",
            "spec": {"id": "evil_expr", "name": "Evil", "expression": "__import__('os').system('id')"},
        },
    )
    assert bad_expr.status_code == 422

    # Reject invalid distribution bounds
    bad_dist = client.post(
        f"{P}/projects/{pid}/signals",
        json={
            "key": "bad_dist",
            "name": "Bad Dist",
            "kind": "distribution",
            "spec": {"dist_kind": "normal", "param_a": 1.0, "param_b": 0.5, "min_value": 10.0, "max_value": 2.0},
        },
    )
    assert bad_dist.status_code == 422

    # Create valid expression signal -> update -> conflict -> delete
    sig_res = client.post(
        f"{P}/projects/{pid}/signals",
        json={
            "key": "peak_wave",
            "name": "Peak Wave",
            "name_pl": "Fala szczytowa",
            "kind": "expression",
            "unit": "ratio",
            "spec": {"id": "peak_wave", "name": "Peak Wave", "expression": "1.0 + 0.5 * sin(t * 0.1)"},
        },
    )
    assert sig_res.status_code == 201, sig_res.text
    sig = sig_res.json()
    assert sig["version"] == 1

    # Duplicate key -> 409
    dup_res = client.post(
        f"{P}/projects/{pid}/signals",
        json={
            "key": "peak_wave",
            "name": "Duplicate",
            "kind": "noise",
            "spec": {},
        },
    )
    assert dup_res.status_code == 409

    upd_res = client.patch(
        f"{P}/projects/{pid}/signals/{sig['id']}",
        json={"name": "Peak Wave Updated"},
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["version"] == 2

    # Create custom business_process Behavior Flow referencing components & actor roles
    biz_res = client.post(
        f"{P}/projects/{pid}/behavior-flows",
        json={
            "key": "order_fulfillment_flow",
            "name": "Order Fulfillment Process",
            "name_pl": "Proces realizacji zamówienia",
            "flow_kind": "business_process",
            "graph": {
                "schema_version": "block_flow_v1",
                "entry_node_id": "intake",
                "sla_target_ms": 4000,
                "actor_role_tags": ["end_user", "worker"],
                "target_component_uids": ["comp-checkout-api", "comp-orders-db"],
                "nodes": [
                    {"id": "intake", "block_type": "business_trigger", "label": "Order Intake", "actor_role_tag": "end_user"},
                    {"id": "persist", "block_type": "component_call", "label": "Persist Order", "component_uid": "comp-orders-db"},
                ],
                "edges": [
                    {"id": "e1", "source": "intake", "target": "persist", "condition": "valid_cart"},
                ],
            },
        },
    )
    assert biz_res.status_code == 201, biz_res.text
    biz_flow = biz_res.json()
    assert biz_flow["flow_kind"] == "business_process"
    assert len(biz_flow["compiled_digest"]) == 64

    # Reject dangling edge in behavior flow
    bad_flow = client.post(
        f"{P}/projects/{pid}/behavior-flows",
        json={
            "key": "broken_flow",
            "name": "Broken Flow",
            "flow_kind": "business_process",
            "graph": {
                "schema_version": "block_flow_v1",
                "nodes": [{"id": "n1", "block_type": "business_trigger", "label": "Start"}],
                "edges": [{"id": "e1", "source": "n1", "target": "missing_node"}],
            },
        },
    )
    assert bad_flow.status_code == 422

    # Reject human dimension outside [0, 1]
    bad_actor = client.post(
        f"{P}/projects/{pid}/actors",
        json={
            "key": "bad_human",
            "name": "Bad Human",
            "archetype": "human",
            "archetype_spec": {"dimensions": {"patience": 1.5}},
        },
    )
    assert bad_actor.status_code == 422

    # Create bot actor without any psychological fields
    bot_res = client.post(
        f"{P}/projects/{pid}/actors",
        json={
            "key": "webhook_dispatcher",
            "name": "Webhook Dispatcher Bot",
            "archetype": "bot",
            "role_tag": "api_client",
            "default_instance_count": 30,
            "archetype_spec": {
                "trigger_kind": "event_driven",
                "workflow_flow_key": "builtin_exp_backoff_cb_bot",
                "circuit_breaker_enabled": True,
                "max_retries": 4,
            },
        },
    )
    assert bot_res.status_code == 201, bot_res.text
    bot = bot_res.json()

    # Behavioral Scenario: reject cross-project twin_id and out-of-range seed
    bad_scen = client.post(
        f"{P}/projects/{pid}/behavioral-scenarios",
        json={
            "key": "cross_twin_scen",
            "name": "Cross Twin",
            "twin_id": other_twin["id"],
        },
    )
    assert bad_scen.status_code == 422

    bad_seed = client.post(
        f"{P}/projects/{pid}/behavioral-scenarios",
        json={"key": "neg_seed", "name": "Neg Seed", "seed": -5},
    )
    assert bad_seed.status_code == 422

    scen_res = client.post(
        f"{P}/projects/{pid}/behavioral-scenarios",
        json={
            "key": "checkout_peak_test",
            "name": "Checkout Peak Load",
            "twin_id": twin["id"],
            "duration_sec": 180,
            "dt_sec": 1.0,
            "seed": 42,
            "actor_bindings": [
                {
                    "actor_id": bot["id"],
                    "actor_version": bot["version"],
                    "instance_count": 50,
                    "business_flow_id": biz_flow["id"],
                }
            ],
            "mas_topology": {
                "blackboards": [{"id": "bb_orders", "backing_component_uid": "comp-orders-db"}],
            },
        },
    )
    assert scen_res.status_code == 201, scen_res.text
    scen = scen_res.json()
    assert scen["version"] == 1
    assert scen["seed"] == 42

    assert client.patch(
        f"{P}/projects/{pid}/behavioral-scenarios/{scen['id']}",
        json={"duration_sec": 240},
    ).json()["version"] == 2

    # Clean deletions
    assert client.delete(f"{P}/projects/{pid}/behavioral-scenarios/{scen['id']}").status_code == 204
    assert client.delete(f"{P}/projects/{pid}/actors/{bot['id']}").status_code == 204
    assert client.delete(f"{P}/projects/{pid}/behavior-flows/{biz_flow['id']}").status_code == 204
    assert client.delete(f"{P}/projects/{pid}/signals/{sig['id']}").status_code == 204
    _ = other_proj


@pytest.mark.security
def test_behavioral_libraries_6_role_rbac_and_scope_isolation(client, monkeypatch):
    proj_a, _ = _bootstrap_project_and_twin(client, "RBAC-Alpha")
    proj_b, _ = _bootstrap_project_and_twin(client, "RBAC-Beta")
    pid_a, pid_b = proj_a["id"], proj_b["id"]

    # Create all 6 role users + foreign project member
    users = {}
    for uname, grole in (
        ("bas_admin", "admin"),
        ("bas_arch", "member"),
        ("bas_devops", "member"),
        ("bas_analyst", "member"),
        ("bas_auditor", "member"),
        ("bas_viewer", "member"),
        ("bas_beta_arch", "member"),
    ):
        u = client.post(
            f"{P}/auth/users",
            json={
                "username": uname,
                "display_name": uname,
                "password": "StrongPassword123!",
                "global_role": grole,
            },
        )
        assert u.status_code == 201, u.text
        users[uname] = u.json()

    for uname, role in (
        ("bas_arch", "architect"),
        ("bas_devops", "devops"),
        ("bas_analyst", "security_analyst"),
        ("bas_auditor", "auditor"),
        ("bas_viewer", "viewer"),
    ):
        assert client.put(
            f"{P}/projects/{pid_a}/members",
            json={"user_id": users[uname]["id"], "role": role},
        ).status_code == 200
    assert client.put(
        f"{P}/projects/{pid_b}/members",
        json={"user_id": users["bas_beta_arch"]["id"], "role": "architect"},
    ).status_code == 200

    monkeypatch.setenv("INFRATWIN_AUTH_MODE", "rbac")
    monkeypatch.setenv("INFRATWIN_SECRETS_KEY", "BasRbacTestMasterKey2027!")

    headers = {uname: _login(client, uname, "StrongPassword123!") for uname in users}

    # 1. Anonymous rejected with 401
    for path in (
        f"{P}/projects/{pid_a}/signals",
        f"{P}/projects/{pid_a}/behavior-flows",
        f"{P}/projects/{pid_a}/actors",
        f"{P}/projects/{pid_a}/behavioral-scenarios",
    ):
        assert client.get(path).status_code == 401

    # 2. All 6 Alpha members can READ Alpha libraries; Beta architect gets 403 on Alpha
    for uname in ("bas_admin", "bas_arch", "bas_devops", "bas_analyst", "bas_auditor", "bas_viewer"):
        assert client.get(f"{P}/projects/{pid_a}/actors", headers=headers[uname]).status_code == 200
    assert client.get(f"{P}/projects/{pid_a}/actors", headers=headers["bas_beta_arch"]).status_code == 403

    # 3. `project` scope write: allowed for admin, architect, devops, security_analyst; denied (403) for auditor & viewer
    for uname in ("bas_admin", "bas_arch", "bas_devops", "bas_analyst"):
        r = client.post(
            f"{P}/projects/{pid_a}/behavior-flows",
            headers=headers[uname],
            json={
                "key": f"proj_flow_{uname}",
                "name": f"Flow {uname}",
                "flow_kind": "business_process",
                "scope": "project",
            },
        )
        assert r.status_code == 201, f"{uname}: {r.text}"

    for uname in ("bas_auditor", "bas_viewer"):
        r = client.post(
            f"{P}/projects/{pid_a}/behavior-flows",
            headers=headers[uname],
            json={
                "key": f"denied_proj_flow_{uname}",
                "name": "Denied",
                "flow_kind": "business_process",
                "scope": "project",
            },
        )
        assert r.status_code == 403

    # 4. `private` scope write: allowed for ALL 6 roles (including viewer & auditor), strictly hidden from other users
    viewer_priv = client.post(
        f"{P}/projects/{pid_a}/actors",
        headers=headers["bas_viewer"],
        json={
            "key": "viewer_private_bot",
            "name": "Viewer Draft Bot",
            "archetype": "bot",
            "scope": "private",
        },
    )
    assert viewer_priv.status_code == 201, viewer_priv.text
    priv_id = viewer_priv.json()["id"]

    # Viewer sees it; architect and admin do NOT see viewer's private draft
    viewer_list_ids = {a["id"] for a in client.get(f"{P}/projects/{pid_a}/actors", headers=headers["bas_viewer"]).json()}
    arch_list_ids = {a["id"] for a in client.get(f"{P}/projects/{pid_a}/actors", headers=headers["bas_arch"]).json()}
    assert priv_id in viewer_list_ids
    assert priv_id not in arch_list_ids
    assert client.get(f"{P}/projects/{pid_a}/actors/{priv_id}", headers=headers["bas_arch"]).status_code == 404
    assert client.patch(
        f"{P}/projects/{pid_a}/actors/{priv_id}", headers=headers["bas_arch"], json={"name": "Hijack"}
    ).status_code == 404

    # 5. `org` scope write: strictly global admin ONLY; visible across BOTH Project A and Project B!
    for uname in ("bas_arch", "bas_devops", "bas_analyst", "bas_auditor", "bas_viewer"):
        r = client.post(
            f"{P}/projects/{pid_a}/signals",
            headers=headers[uname],
            json={"key": f"org_sig_{uname}", "name": "Denied Org", "kind": "noise", "scope": "org"},
        )
        assert r.status_code == 403

    org_sig = client.post(
        f"{P}/projects/{pid_a}/signals",
        headers=headers["bas_admin"],
        json={"key": "corp_sla_jitter", "name": "Corp SLA Jitter", "kind": "noise", "scope": "org"},
    )
    assert org_sig.status_code == 201, org_sig.text
    org_sig_id = org_sig.json()["id"]
    assert org_sig.json()["project_id"] is None

    # Beta architect in Project B can see org-scoped signal, CANNOT see Alpha project-scoped flow, CANNOT mutate org signal
    beta_sigs = client.get(f"{P}/projects/{pid_b}/signals", headers=headers["bas_beta_arch"]).json()
    assert any(s["id"] == org_sig_id for s in beta_sigs)
    assert client.patch(
        f"{P}/projects/{pid_b}/signals/{org_sig_id}",
        headers=headers["bas_beta_arch"],
        json={"name": "Beta Tamper"},
    ).status_code == 403

    # Cross-project isolation: Alpha project-scoped flow is invisible (404) when queried under Project B
    alpha_flows = client.get(
        f"{P}/projects/{pid_a}/behavior-flows?include_builtin=false", headers=headers["bas_arch"]
    ).json()
    alpha_flow_id = alpha_flows[0]["id"]
    assert client.get(
        f"{P}/projects/{pid_b}/behavior-flows/{alpha_flow_id}", headers=headers["bas_beta_arch"]
    ).status_code == 404


@pytest.mark.integration
def test_alembic_migration_0022_upgrade_and_downgrade(tmp_path: Path):
    backend_dir = Path(__file__).resolve().parents[1]
    db_path = tmp_path / "alembic_0022.db"
    db_url = f"sqlite:///{db_path.as_posix()}"

    def _run_alembic(url: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=str(backend_dir),
            env={**os.environ, "DATABASE_URL": url},
            capture_output=True,
            text=True,
            check=False,
        )

    new_tables = (
        "behavioral_scenarios",
        "actor_definitions",
        "behavior_flows",
        "signal_definitions",
    )

    eng = sa.create_engine(db_url)
    try:
        Base.metadata.create_all(eng)
        with eng.begin() as conn:
            for tbl in new_tables:
                conn.execute(sa.text(f"DROP TABLE {tbl}"))
    finally:
        eng.dispose()

    assert _run_alembic(db_url, "stamp", "0021").returncode == 0

    up = _run_alembic(db_url, "upgrade", "0022")
    assert up.returncode == 0, up.stderr + up.stdout

    eng = sa.create_engine(db_url)
    try:
        insp = sa.inspect(eng)
        tables = set(insp.get_table_names())
        assert set(new_tables) <= tables
        sig_idx = {i["name"] for i in insp.get_indexes("signal_definitions")}
        assert {"uq_signal_def_private_key", "uq_signal_def_project_key", "uq_signal_def_org_key"} <= sig_idx
    finally:
        eng.dispose()

    down = _run_alembic(db_url, "downgrade", "0021")
    assert down.returncode == 0, down.stderr + down.stdout

    eng = sa.create_engine(db_url)
    try:
        tables_after = set(sa.inspect(eng).get_table_names())
        for tbl in new_tables:
            assert tbl not in tables_after
    finally:
        eng.dispose()

    reup = _run_alembic(db_url, "upgrade", "head")
    assert reup.returncode == 0, reup.stderr + reup.stdout

    # Verify PostgreSQL 17 offline SQL generation for both upgrade and downgrade
    pg_up = _run_alembic(
        "postgresql+psycopg://user:pass@localhost:5432/infratwin",
        "upgrade",
        "0021:0022",
        "--sql",
    )
    assert pg_up.returncode == 0, pg_up.stderr + pg_up.stdout
    assert "CREATE TABLE signal_definitions" in pg_up.stdout
    assert "CREATE TABLE behavior_flows" in pg_up.stdout
    assert "CREATE TABLE actor_definitions" in pg_up.stdout
    assert "CREATE TABLE behavioral_scenarios" in pg_up.stdout
    assert "JSONB" in pg_up.stdout

    pg_down = _run_alembic(
        "postgresql+psycopg://user:pass@localhost:5432/infratwin",
        "downgrade",
        "0022:0021",
        "--sql",
    )
    assert pg_down.returncode == 0, pg_down.stderr + pg_down.stdout
    assert "DROP TABLE behavioral_scenarios" in pg_down.stdout
    assert "DROP TABLE signal_definitions" in pg_down.stdout
