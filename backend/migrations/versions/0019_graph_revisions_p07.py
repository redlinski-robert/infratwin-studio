"""ADR-012 Stage 2 (P07): Add compressed checkpoint + delta graph_revisions table."""

from alembic import op
import sqlalchemy as sa

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def _table_exists(table_name: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return table_name in set(inspector.get_table_names())


def upgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or not _table_exists("graph_revisions"):
        op.create_table(
            "graph_revisions",
            sa.Column("twin_id", sa.String(length=36), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("kind", sa.String(length=16), nullable=False),
            sa.Column("checkpoint_revision", sa.Integer(), nullable=False),
            sa.Column(
                "codec",
                sa.String(length=24),
                nullable=False,
                server_default=sa.text("'json+zlib'"),
            ),
            sa.Column("state_hash", sa.String(length=64), nullable=False),
            sa.Column("raw_bytes", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("stored_bytes", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("component_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("relationship_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("payload", sa.LargeBinary(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("twin_id", "revision"),
            sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="CASCADE"),
            sa.CheckConstraint(
                "kind IN ('checkpoint', 'delta', 'noop')",
                name="ck_graph_revisions_kind",
            ),
            sa.CheckConstraint(
                "codec IN ('json+zlib', 'none')",
                name="ck_graph_revisions_codec",
            ),
            sa.CheckConstraint(
                "revision >= 0 AND checkpoint_revision >= 0 AND checkpoint_revision <= revision",
                name="ck_graph_revisions_rev_bounds",
            ),
            sa.CheckConstraint(
                "raw_bytes >= 0 AND stored_bytes >= 0 AND component_count >= 0 AND relationship_count >= 0",
                name="ck_graph_revisions_nonneg_stats",
            ),
        )
        op.create_index(
            "ix_graph_revisions_twin_ckpt",
            "graph_revisions",
            ["twin_id", "checkpoint_revision", "revision"],
        )
        op.create_index(
            "ix_graph_revisions_twin_created",
            "graph_revisions",
            ["twin_id", "created_at"],
        )


def downgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or _table_exists("graph_revisions"):
        op.drop_index("ix_graph_revisions_twin_created", table_name="graph_revisions")
        op.drop_index("ix_graph_revisions_twin_ckpt", table_name="graph_revisions")
        op.drop_table("graph_revisions")
