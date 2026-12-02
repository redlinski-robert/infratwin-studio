"""Store Proxmox observations separately from model revisions."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    json_type = sa.JSON().with_variant(JSONB(), "postgresql")
    op.create_table(
        "proxmox_observations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("twin_id", sa.String(36), sa.ForeignKey("digital_twins.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scope_id", sa.String(80), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("model_revision", sa.Integer(), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("source_host", sa.String(1000), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("resource_count", sa.Integer(), nullable=False),
        sa.Column("warnings", json_type, nullable=False),
        sa.Column("payload", json_type, nullable=False),
    )
    op.create_index("ix_proxmox_observations_scope", "proxmox_observations", ["twin_id", "scope_id", "captured_at"])


def downgrade():
    op.drop_table("proxmox_observations")
