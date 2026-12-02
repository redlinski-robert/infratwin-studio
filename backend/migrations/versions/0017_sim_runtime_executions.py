"""INFRA-110 / INFRA-378: Add simulation_executions table for isolated, versioned, replayable simulation runs."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def _table_exists(table_name: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return table_name in set(inspector.get_table_names())


def upgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or not _table_exists("simulation_executions"):
        op.create_table(
            "simulation_executions",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=False),
            sa.Column("twin_id", sa.String(length=36), nullable=True),
            sa.Column("snapshot_id", sa.String(length=36), nullable=True),
            sa.Column("model_revision", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("mode", sa.String(length=32), nullable=False, server_default=sa.text("'propagation'")),
            sa.Column("status", sa.String(length=32), nullable=False, server_default=sa.text("'COMPLETED'")),
            sa.Column(
                "completeness_status",
                sa.String(length=32),
                nullable=False,
                server_default=sa.text("'COMPLETE'"),
            ),
            sa.Column("termination_status", sa.String(length=40), nullable=True),
            sa.Column("limit_reason", sa.String(length=300), nullable=True),
            sa.Column(
                "execution_implementation_id",
                sa.String(length=64),
                nullable=False,
                server_default=sa.text("'python_optimized_v1'"),
            ),
            sa.Column(
                "contract_version",
                sa.String(length=32),
                nullable=False,
                server_default=sa.text("'1.0.0'"),
            ),
            sa.Column(
                "engine_version",
                sa.String(length=32),
                nullable=False,
                server_default=sa.text("'1.0.0'"),
            ),
            sa.Column("cache_key", sa.String(length=64), nullable=False),
            sa.Column("input_digest", sa.String(length=64), nullable=False),
            sa.Column("result_digest", sa.String(length=64), nullable=False),
            sa.Column("manifest_json", _JSON_TYPE, nullable=False),
            sa.Column("request_json", _JSON_TYPE, nullable=False),
            sa.Column("result_json", _JSON_TYPE, nullable=False),
            sa.Column("wall_time_ms", sa.Float(), nullable=False, server_default=sa.text("0.0")),
            sa.Column("created_by", sa.String(length=80), nullable=False, server_default=sa.text("'system'")),
            sa.Column("correlation_id", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"], ondelete="SET NULL"),
            sa.CheckConstraint(
                "status IN ('COMPLETED', 'PARTIAL_LIMIT_EXCEEDED', 'CANCELLED', 'ERROR')",
                name="ck_sim_exec_status",
            ),
            sa.CheckConstraint(
                "completeness_status IN ('COMPLETE', 'PARTIAL_LIMIT_EXCEEDED', 'CANCELLED', 'ERROR')",
                name="ck_sim_exec_completeness",
            ),
        )
        op.create_index("ix_simulation_executions_project_id", "simulation_executions", ["project_id"])
        op.create_index("ix_simulation_executions_twin_id", "simulation_executions", ["twin_id"])
        op.create_index("ix_simulation_executions_snapshot_id", "simulation_executions", ["snapshot_id"])
        op.create_index("ix_simulation_executions_status", "simulation_executions", ["status"])
        op.create_index("ix_simulation_executions_cache_key", "simulation_executions", ["cache_key"])
        op.create_index("ix_simulation_executions_correlation_id", "simulation_executions", ["correlation_id"])
        op.create_index("ix_sim_exec_project_created", "simulation_executions", ["project_id", "created_at"])
        op.create_index("ix_sim_exec_project_cache", "simulation_executions", ["project_id", "cache_key"])


def downgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or _table_exists("simulation_executions"):
        op.drop_index("ix_sim_exec_project_cache", table_name="simulation_executions")
        op.drop_index("ix_sim_exec_project_created", table_name="simulation_executions")
        op.drop_index("ix_simulation_executions_correlation_id", table_name="simulation_executions")
        op.drop_index("ix_simulation_executions_cache_key", table_name="simulation_executions")
        op.drop_index("ix_simulation_executions_status", table_name="simulation_executions")
        op.drop_index("ix_simulation_executions_snapshot_id", table_name="simulation_executions")
        op.drop_index("ix_simulation_executions_twin_id", table_name="simulation_executions")
        op.drop_index("ix_simulation_executions_project_id", table_name="simulation_executions")
        op.drop_table("simulation_executions")
