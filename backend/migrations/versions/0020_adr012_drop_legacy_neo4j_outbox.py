"""ADR-012 Stage 3b: Drop legacy Neo4j outbox_events table and digital_twins.graph_revision column."""

from alembic import op
import sqlalchemy as sa

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def _table_exists(table_name: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return table_name in set(inspector.get_table_names())


def _column_exists(table_name: str, column_name: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table_name not in set(inspector.get_table_names()):
        return False
    return column_name in {col["name"] for col in inspector.get_columns(table_name)}


def upgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or _table_exists("outbox_events"):
        op.drop_table("outbox_events")
    if ctx.as_sql or _column_exists("digital_twins", "graph_revision"):
        op.drop_column("digital_twins", "graph_revision")


def downgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or not _column_exists("digital_twins", "graph_revision"):
        op.add_column(
            "digital_twins",
            sa.Column(
                "graph_revision",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("-1"),
            ),
        )
        op.execute(sa.text("UPDATE digital_twins SET graph_revision = revision"))
        dialect_name = ctx.dialect.name if ctx.dialect is not None else op.get_bind().dialect.name
        if dialect_name == "postgresql":
            op.alter_column("digital_twins", "graph_revision", server_default=None)

    if ctx.as_sql or not _table_exists("outbox_events"):
        op.create_table(
            "outbox_events",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("twin_id", sa.String(length=36), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("correlation_id", sa.String(length=64), nullable=True),
            sa.Column("parent_event_id", sa.String(length=36), nullable=True),
            sa.Column("trace_id", sa.String(length=32), nullable=True),
            sa.Column("span_id", sa.String(length=16), nullable=True),
            sa.Column("operation_id", sa.String(length=64), nullable=True),
            sa.Column("actor_id", sa.String(length=80), nullable=True),
            sa.Column("actor_type", sa.String(length=24), nullable=True),
            sa.Column("job_id", sa.String(length=80), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_outbox_events_twin_id", "outbox_events", ["twin_id"], unique=False)
        op.create_index(
            "ix_outbox_events_correlation_id",
            "outbox_events",
            ["correlation_id"],
            unique=False,
        )
        op.create_index(
            "ix_outbox_twin_revision",
            "outbox_events",
            ["twin_id", "revision"],
            unique=False,
        )
