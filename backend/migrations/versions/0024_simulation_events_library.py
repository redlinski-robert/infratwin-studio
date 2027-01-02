"""Add modular Simulation Events library (`event_definitions`) and extend `behavior_flows.flow_kind` with `event_flow`."""

import contextlib
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def _json_type() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def _table_exists(table_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    return table_name in set(inspector.get_table_names())


def _index_exists(table_name: str, index_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return index_name in {idx["name"] for idx in inspector.get_indexes(table_name)}


def _check_exists(table_name: str, constraint_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return constraint_name in {c["name"] for c in inspector.get_check_constraints(table_name)}


def _create_index_if_missing(
    index_name: str,
    table_name: str,
    columns: list[str],
    *,
    unique: bool = False,
    where_sql: str | None = None,
) -> None:
    ctx = op.get_context()
    if ctx.as_sql or not _index_exists(table_name, index_name):
        kwargs: dict[str, object] = {"unique": unique}
        if where_sql is not None:
            kwargs["postgresql_where"] = sa.text(where_sql)
            kwargs["sqlite_where"] = sa.text(where_sql)
        op.create_index(index_name, table_name, columns, **kwargs)


def _drop_index_if_exists(index_name: str, table_name: str) -> None:
    ctx = op.get_context()
    if ctx.as_sql or _index_exists(table_name, index_name):
        op.drop_index(index_name, table_name=table_name)


def _alter_behavior_flow_kind_check(allowed_values_sql: str, *, delete_event_flows: bool = False) -> None:
    bind = op.get_bind()
    ctx = op.get_context()
    if not ctx.as_sql and not _table_exists("behavior_flows"):
        return

    if bind.dialect.name == "sqlite" and not ctx.as_sql:
        with ctx.autocommit_block():
            ac_bind = op.get_bind()
            fk_was_on = bool(ac_bind.exec_driver_sql("PRAGMA foreign_keys").scalar())
            if fk_was_on:
                ac_bind.exec_driver_sql("PRAGMA foreign_keys = OFF")
            try:
                ac_bind.exec_driver_sql("BEGIN")
                try:
                    if delete_event_flows:
                        ac_bind.execute(sa.text("DELETE FROM behavior_flows WHERE flow_kind = 'event_flow'"))
                    with op.batch_alter_table("behavior_flows", recreate="always") as batch_op:
                        if _check_exists("behavior_flows", "ck_behavior_flow_kind"):
                            batch_op.drop_constraint("ck_behavior_flow_kind", type_="check")
                        batch_op.create_check_constraint(
                            "ck_behavior_flow_kind",
                            f"flow_kind IN ({allowed_values_sql})",
                        )
                    ac_bind.exec_driver_sql("COMMIT")
                except Exception:
                    with contextlib.suppress(Exception):
                        ac_bind.exec_driver_sql("ROLLBACK")
                    raise
            finally:
                if fk_was_on:
                    ac_bind.exec_driver_sql("PRAGMA foreign_keys = ON")
        return

    if delete_event_flows:
        op.execute(sa.text("DELETE FROM behavior_flows WHERE flow_kind = 'event_flow'"))
    if ctx.as_sql or _check_exists("behavior_flows", "ck_behavior_flow_kind"):
        op.drop_constraint("ck_behavior_flow_kind", "behavior_flows", type_="check")
    op.create_check_constraint(
        "ck_behavior_flow_kind",
        "behavior_flows",
        f"flow_kind IN ({allowed_values_sql})",
    )


def upgrade() -> None:
    ctx = op.get_context()
    json_t = _json_type()

    # 1. event_definitions
    if ctx.as_sql or not _table_exists("event_definitions"):
        op.create_table(
            "event_definitions",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=True),
            sa.Column("key", sa.String(length=80), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("name_pl", sa.String(length=120), nullable=False, server_default=sa.text("''")),
            sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
            sa.Column("domain", sa.String(length=32), nullable=False, server_default=sa.text("'physical'")),
            sa.Column("event_kind", sa.String(length=32), nullable=False, server_default=sa.text("'disruption'")),
            sa.Column("severity", sa.String(length=16), nullable=False, server_default=sa.text("'high'")),
            sa.Column("target_scope", sa.String(length=32), nullable=False, server_default=sa.text("'component'")),
            sa.Column(
                "simulation_support",
                sa.String(length=32),
                nullable=False,
                server_default=sa.text("'SIMULATION_SUPPORTED'"),
            ),
            sa.Column("scope", sa.String(length=20), nullable=False, server_default=sa.text("'project'")),
            sa.Column("owner_user_id", sa.String(length=80), nullable=False),
            sa.Column("spec_json", json_t, nullable=False),
            sa.Column("compiled_digest", sa.String(length=64), nullable=False, server_default=sa.text("''")),
            sa.Column("validation_status", sa.String(length=24), nullable=False, server_default=sa.text("'valid'")),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_event_def_scope"),
            sa.CheckConstraint(
                "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
                name="ck_event_def_scope_project",
            ),
            sa.CheckConstraint(
                "domain IN ('physical', 'os_process', 'network', 'data_storage', 'application', 'operational')",
                name="ck_event_def_domain",
            ),
            sa.CheckConstraint(
                "event_kind IN ('disruption', 'degradation', 'environmental', 'maintenance', 'operational_change', 'recovery')",
                name="ck_event_def_kind",
            ),
            sa.CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="ck_event_def_severity"),
            sa.CheckConstraint(
                "target_scope IN ('component', 'failure_domain', 'location', 'relationship', 'architecture')",
                name="ck_event_def_target_scope",
            ),
            sa.CheckConstraint(
                "simulation_support IN ('SIMULATION_SUPPORTED', 'PARTIALLY_SUPPORTED', 'DETECTION_ONLY', 'NOT_SUPPORTED')",
                name="ck_event_def_sim_support",
            ),
            sa.CheckConstraint(
                "validation_status IN ('draft', 'valid', 'deprecated')",
                name="ck_event_def_status",
            ),
        )
    _create_index_if_missing("ix_event_definitions_project_id", "event_definitions", ["project_id"])
    _create_index_if_missing("ix_event_definitions_owner_user_id", "event_definitions", ["owner_user_id"])
    _create_index_if_missing(
        "uq_event_def_private_key",
        "event_definitions",
        ["project_id", "owner_user_id", "key"],
        unique=True,
        where_sql="scope = 'private'",
    )
    _create_index_if_missing(
        "uq_event_def_project_key",
        "event_definitions",
        ["project_id", "key"],
        unique=True,
        where_sql="scope = 'project'",
    )
    _create_index_if_missing(
        "uq_event_def_org_key",
        "event_definitions",
        ["key"],
        unique=True,
        where_sql="scope = 'org'",
    )

    # 2. Extend behavior_flows.flow_kind with 'event_flow'
    _alter_behavior_flow_kind_check(
        "'bot_workflow', 'ai_agent_policy', 'business_process', 'decision_modifier', 'subgraph', 'event_flow'",
        delete_event_flows=False,
    )


def downgrade() -> None:
    ctx = op.get_context()
    _alter_behavior_flow_kind_check(
        "'bot_workflow', 'ai_agent_policy', 'business_process', 'decision_modifier', 'subgraph'",
        delete_event_flows=True,
    )
    if ctx.as_sql or _table_exists("event_definitions"):
        _drop_index_if_exists("uq_event_def_org_key", "event_definitions")
        _drop_index_if_exists("uq_event_def_project_key", "event_definitions")
        _drop_index_if_exists("uq_event_def_private_key", "event_definitions")
        _drop_index_if_exists("ix_event_definitions_owner_user_id", "event_definitions")
        _drop_index_if_exists("ix_event_definitions_project_id", "event_definitions")
        op.drop_table("event_definitions")
