"""LOG-01: Versioned structured JSON technical events storage with time, category, and project indexes."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    json_type = sa.JSON().with_variant(JSONB(), "postgresql")

    op.create_table(
        "structured_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("event_id", sa.String(36), nullable=False, unique=True),
        sa.Column("schema_version", sa.String(16), nullable=False, server_default="1.0"),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("module", sa.String(80), nullable=False),
        sa.Column("source", sa.String(40), nullable=False),
        sa.Column("action", sa.String(80), nullable=False),
        sa.Column("outcome", sa.String(20), nullable=False, server_default="success"),
        sa.Column("duration_ms", sa.Float(), nullable=True),
        sa.Column("actor_id", sa.String(80), nullable=True),
        sa.Column("project_id", sa.String(36), nullable=True),
        sa.Column("resource_type", sa.String(40), nullable=True),
        sa.Column("resource_id", sa.String(120), nullable=True),
        sa.Column("error_type", sa.String(120), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("details", json_type, nullable=False),
    )
    op.create_index("ix_structured_events_timestamp", "structured_events", ["timestamp"])
    op.create_index("ix_structured_events_category", "structured_events", ["category"])
    op.create_index("ix_structured_events_level", "structured_events", ["level"])
    op.create_index("ix_structured_events_action", "structured_events", ["action"])
    op.create_index("ix_structured_events_project_id", "structured_events", ["project_id"])
    op.create_index("ix_structured_events_ts_category", "structured_events", ["timestamp", "category"])
    op.create_index("ix_structured_events_project_ts", "structured_events", ["project_id", "timestamp"])


def downgrade():
    op.drop_index("ix_structured_events_project_ts", table_name="structured_events")
    op.drop_index("ix_structured_events_ts_category", table_name="structured_events")
    op.drop_index("ix_structured_events_project_id", table_name="structured_events")
    op.drop_index("ix_structured_events_action", table_name="structured_events")
    op.drop_index("ix_structured_events_level", table_name="structured_events")
    op.drop_index("ix_structured_events_category", table_name="structured_events")
    op.drop_index("ix_structured_events_timestamp", table_name="structured_events")
    op.drop_table("structured_events")
