"""ADR-016: Add persisted Behavioral Actor Simulation libraries (signals, behavior_flows, actors, behavioral_scenarios)."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0022"
down_revision = "0021"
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


def upgrade() -> None:
    ctx = op.get_context()
    json_t = _json_type()

    # 1. signal_definitions
    if ctx.as_sql or not _table_exists("signal_definitions"):
        op.create_table(
            "signal_definitions",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=True),
            sa.Column("key", sa.String(length=80), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("name_pl", sa.String(length=120), nullable=False, server_default=sa.text("''")),
            sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
            sa.Column("kind", sa.String(length=24), nullable=False, server_default=sa.text("'noise'")),
            sa.Column(
                "sharing_mode", sa.String(length=24), nullable=False, server_default=sa.text("'shared_signal'")
            ),
            sa.Column("unit", sa.String(length=24), nullable=False, server_default=sa.text("'ratio'")),
            sa.Column("scope", sa.String(length=20), nullable=False, server_default=sa.text("'project'")),
            sa.Column("owner_user_id", sa.String(length=80), nullable=False),
            sa.Column("spec_json", json_t, nullable=False),
            sa.Column("validation_status", sa.String(length=24), nullable=False, server_default=sa.text("'valid'")),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_signal_def_scope"),
            sa.CheckConstraint(
                "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
                name="ck_signal_def_scope_project",
            ),
            sa.CheckConstraint("kind IN ('noise', 'curve', 'expression', 'distribution')", name="ck_signal_def_kind"),
            sa.CheckConstraint(
                "sharing_mode IN ('shared_signal', 'independent_stream')", name="ck_signal_def_sharing"
            ),
            sa.CheckConstraint(
                "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_signal_def_status"
            ),
        )
    _create_index_if_missing("ix_signal_definitions_project_id", "signal_definitions", ["project_id"])
    _create_index_if_missing("ix_signal_definitions_owner_user_id", "signal_definitions", ["owner_user_id"])
    _create_index_if_missing(
        "uq_signal_def_private_key",
        "signal_definitions",
        ["project_id", "owner_user_id", "key"],
        unique=True,
        where_sql="scope = 'private'",
    )
    _create_index_if_missing(
        "uq_signal_def_project_key",
        "signal_definitions",
        ["project_id", "key"],
        unique=True,
        where_sql="scope = 'project'",
    )
    _create_index_if_missing(
        "uq_signal_def_org_key",
        "signal_definitions",
        ["key"],
        unique=True,
        where_sql="scope = 'org'",
    )

    # 2. behavior_flows
    if ctx.as_sql or not _table_exists("behavior_flows"):
        op.create_table(
            "behavior_flows",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=True),
            sa.Column("key", sa.String(length=80), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("name_pl", sa.String(length=120), nullable=False, server_default=sa.text("''")),
            sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
            sa.Column("flow_kind", sa.String(length=32), nullable=False, server_default=sa.text("'bot_workflow'")),
            sa.Column("scope", sa.String(length=20), nullable=False, server_default=sa.text("'project'")),
            sa.Column("owner_user_id", sa.String(length=80), nullable=False),
            sa.Column("graph_json", json_t, nullable=False),
            sa.Column("compiled_digest", sa.String(length=64), nullable=False, server_default=sa.text("''")),
            sa.Column("validation_status", sa.String(length=24), nullable=False, server_default=sa.text("'valid'")),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_behavior_flow_scope"),
            sa.CheckConstraint(
                "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
                name="ck_behavior_flow_scope_project",
            ),
            sa.CheckConstraint(
                "flow_kind IN ('bot_workflow', 'ai_agent_policy', 'business_process', 'decision_modifier', 'subgraph')",
                name="ck_behavior_flow_kind",
            ),
            sa.CheckConstraint(
                "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_behavior_flow_status"
            ),
        )
    _create_index_if_missing("ix_behavior_flows_project_id", "behavior_flows", ["project_id"])
    _create_index_if_missing("ix_behavior_flows_owner_user_id", "behavior_flows", ["owner_user_id"])
    _create_index_if_missing(
        "uq_behavior_flow_private_key",
        "behavior_flows",
        ["project_id", "owner_user_id", "key"],
        unique=True,
        where_sql="scope = 'private'",
    )
    _create_index_if_missing(
        "uq_behavior_flow_project_key",
        "behavior_flows",
        ["project_id", "key"],
        unique=True,
        where_sql="scope = 'project'",
    )
    _create_index_if_missing(
        "uq_behavior_flow_org_key",
        "behavior_flows",
        ["key"],
        unique=True,
        where_sql="scope = 'org'",
    )

    # 3. actor_definitions
    if ctx.as_sql or not _table_exists("actor_definitions"):
        op.create_table(
            "actor_definitions",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=True),
            sa.Column("key", sa.String(length=80), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("name_pl", sa.String(length=120), nullable=False, server_default=sa.text("''")),
            sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
            sa.Column("archetype", sa.String(length=24), nullable=False, server_default=sa.text("'human'")),
            sa.Column("role_tag", sa.String(length=48), nullable=False, server_default=sa.text("'end_user'")),
            sa.Column("default_instance_count", sa.Integer(), nullable=False, server_default=sa.text("10")),
            sa.Column("scope", sa.String(length=20), nullable=False, server_default=sa.text("'project'")),
            sa.Column("owner_user_id", sa.String(length=80), nullable=False),
            sa.Column("capabilities_json", json_t, nullable=False),
            sa.Column("archetype_spec_json", json_t, nullable=False),
            sa.Column("preferences_json", json_t, nullable=False),
            sa.Column("validation_status", sa.String(length=24), nullable=False, server_default=sa.text("'valid'")),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_actor_def_scope"),
            sa.CheckConstraint(
                "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
                name="ck_actor_def_scope_project",
            ),
            sa.CheckConstraint("archetype IN ('human', 'bot', 'ai_agent')", name="ck_actor_def_archetype"),
            sa.CheckConstraint(
                "default_instance_count >= 1 AND default_instance_count <= 100000",
                name="ck_actor_def_instance_count",
            ),
            sa.CheckConstraint(
                "validation_status IN ('draft', 'valid', 'deprecated')", name="ck_actor_def_status"
            ),
        )
    _create_index_if_missing("ix_actor_definitions_project_id", "actor_definitions", ["project_id"])
    _create_index_if_missing("ix_actor_definitions_owner_user_id", "actor_definitions", ["owner_user_id"])
    _create_index_if_missing(
        "uq_actor_def_private_key",
        "actor_definitions",
        ["project_id", "owner_user_id", "key"],
        unique=True,
        where_sql="scope = 'private'",
    )
    _create_index_if_missing(
        "uq_actor_def_project_key",
        "actor_definitions",
        ["project_id", "key"],
        unique=True,
        where_sql="scope = 'project'",
    )
    _create_index_if_missing(
        "uq_actor_def_org_key",
        "actor_definitions",
        ["key"],
        unique=True,
        where_sql="scope = 'org'",
    )

    # 4. behavioral_scenarios
    if ctx.as_sql or not _table_exists("behavioral_scenarios"):
        op.create_table(
            "behavioral_scenarios",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=False),
            sa.Column("twin_id", sa.String(length=36), nullable=True),
            sa.Column("key", sa.String(length=80), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
            sa.Column("scope", sa.String(length=20), nullable=False, server_default=sa.text("'project'")),
            sa.Column("owner_user_id", sa.String(length=80), nullable=False),
            sa.Column("duration_sec", sa.Integer(), nullable=False, server_default=sa.text("120")),
            sa.Column("dt_sec", sa.Float(), nullable=False, server_default=sa.text("1.0")),
            sa.Column("seed", sa.BigInteger(), nullable=False, server_default=sa.text("42")),
            sa.Column("actor_bindings_json", json_t, nullable=False),
            sa.Column("mas_topology_json", json_t, nullable=False),
            sa.Column("timeline_json", json_t, nullable=False),
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
            sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_beh_scenario_scope"),
            sa.CheckConstraint("duration_sec >= 5 AND duration_sec <= 3600", name="ck_beh_scenario_duration"),
            sa.CheckConstraint("dt_sec >= 0.25 AND dt_sec <= 5.0", name="ck_beh_scenario_dt"),
            sa.CheckConstraint("seed >= 0", name="ck_beh_scenario_seed"),
        )
    _create_index_if_missing("ix_behavioral_scenarios_project_id", "behavioral_scenarios", ["project_id"])
    _create_index_if_missing("ix_behavioral_scenarios_twin_id", "behavioral_scenarios", ["twin_id"])
    _create_index_if_missing("ix_behavioral_scenarios_owner_user_id", "behavioral_scenarios", ["owner_user_id"])
    _create_index_if_missing(
        "uq_beh_scenario_private_key",
        "behavioral_scenarios",
        ["project_id", "owner_user_id", "key"],
        unique=True,
        where_sql="scope = 'private'",
    )
    _create_index_if_missing(
        "uq_beh_scenario_shared_key",
        "behavioral_scenarios",
        ["project_id", "scope", "key"],
        unique=True,
        where_sql="scope <> 'private'",
    )


def downgrade() -> None:
    ctx = op.get_context()

    for idx_name, tbl in (
        ("uq_beh_scenario_shared_key", "behavioral_scenarios"),
        ("uq_beh_scenario_private_key", "behavioral_scenarios"),
        ("ix_behavioral_scenarios_owner_user_id", "behavioral_scenarios"),
        ("ix_behavioral_scenarios_twin_id", "behavioral_scenarios"),
        ("ix_behavioral_scenarios_project_id", "behavioral_scenarios"),
    ):
        _drop_index_if_exists(idx_name, tbl)
    if ctx.as_sql or _table_exists("behavioral_scenarios"):
        op.drop_table("behavioral_scenarios")

    for idx_name, tbl in (
        ("uq_actor_def_org_key", "actor_definitions"),
        ("uq_actor_def_project_key", "actor_definitions"),
        ("uq_actor_def_private_key", "actor_definitions"),
        ("ix_actor_definitions_owner_user_id", "actor_definitions"),
        ("ix_actor_definitions_project_id", "actor_definitions"),
    ):
        _drop_index_if_exists(idx_name, tbl)
    if ctx.as_sql or _table_exists("actor_definitions"):
        op.drop_table("actor_definitions")

    for idx_name, tbl in (
        ("uq_behavior_flow_org_key", "behavior_flows"),
        ("uq_behavior_flow_project_key", "behavior_flows"),
        ("uq_behavior_flow_private_key", "behavior_flows"),
        ("ix_behavior_flows_owner_user_id", "behavior_flows"),
        ("ix_behavior_flows_project_id", "behavior_flows"),
    ):
        _drop_index_if_exists(idx_name, tbl)
    if ctx.as_sql or _table_exists("behavior_flows"):
        op.drop_table("behavior_flows")

    for idx_name, tbl in (
        ("uq_signal_def_org_key", "signal_definitions"),
        ("uq_signal_def_project_key", "signal_definitions"),
        ("uq_signal_def_private_key", "signal_definitions"),
        ("ix_signal_definitions_owner_user_id", "signal_definitions"),
        ("ix_signal_definitions_project_id", "signal_definitions"),
    ):
        _drop_index_if_exists(idx_name, tbl)
    if ctx.as_sql or _table_exists("signal_definitions"):
        op.drop_table("signal_definitions")
