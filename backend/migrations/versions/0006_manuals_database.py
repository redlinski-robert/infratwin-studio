"""add documentation_manuals global registry table"""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "documentation_manuals",
        sa.Column("id", sa.String(length=140), primary_key=True),
        sa.Column("target_kind", sa.String(length=20), nullable=False),
        sa.Column("target_key", sa.String(length=100), nullable=False),
        sa.Column("product_key", sa.String(length=100), nullable=False, server_default=""),
        sa.Column("label", sa.String(length=240), nullable=False),
        sa.Column("category", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("doc_url", sa.String(length=1000), nullable=False, server_default=""),
        sa.Column("default_doc_url", sa.String(length=1000), nullable=False, server_default=""),
        sa.Column("is_custom", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("source", sa.String(length=40), nullable=False, server_default="catalog"),
        sa.Column("health_status", sa.String(length=30), nullable=False, server_default="unchecked"),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_documentation_manuals_target_kind", "documentation_manuals", ["target_kind"])
    op.create_index("ix_documentation_manuals_target_key", "documentation_manuals", ["target_key"])
    op.create_index("ix_documentation_manuals_product_key", "documentation_manuals", ["product_key"])
    op.create_index("ix_documentation_manuals_category", "documentation_manuals", ["category"])
    op.create_index("ix_documentation_manuals_is_custom", "documentation_manuals", ["is_custom"])
    op.create_index("ix_documentation_manuals_health_status", "documentation_manuals", ["health_status"])


def downgrade():
    op.drop_table("documentation_manuals")
