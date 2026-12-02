"""INFRA-386: Add composite PostgreSQL/SQLite indexes for hot twin relationship, hierarchy, and outbox queries."""

from alembic import op
import sqlalchemy as sa

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None

_INDEX_SPECS = (
    ("ix_components_twin_parent", "components", ["twin_id", "parent_id"]),
    ("ix_relationships_twin_target", "relationships", ["twin_id", "target"]),
    ("ix_relationships_twin_type", "relationships", ["twin_id", "type_key"]),
    ("ix_outbox_twin_revision", "outbox_events", ["twin_id", "revision"]),
)


def _existing_index_names(table_name: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return {idx["name"] for idx in inspector.get_indexes(table_name) if idx.get("name")}


def upgrade() -> None:
    ctx = op.get_context()
    for idx_name, table_name, cols in _INDEX_SPECS:
        if ctx.as_sql or idx_name not in _existing_index_names(table_name):
            op.create_index(idx_name, table_name, cols, unique=False)


def downgrade() -> None:
    ctx = op.get_context()
    for idx_name, table_name, _cols in reversed(_INDEX_SPECS):
        if ctx.as_sql or idx_name in _existing_index_names(table_name):
            op.drop_index(idx_name, table_name=table_name)
