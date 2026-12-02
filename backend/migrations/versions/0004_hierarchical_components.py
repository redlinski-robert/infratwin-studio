"""add hierarchical component ownership and declarative blueprint rules"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def _json_type():
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade():
    # 1. Declarative hierarchy & presentation metadata on component_types
    op.add_column(
        "component_types",
        sa.Column(
            "presentation_scope",
            sa.String(length=20),
            nullable=False,
            server_default="main_graph",
        ),
    )
    op.add_column(
        "component_types",
        sa.Column("blueprint_domain", sa.String(length=60), nullable=True),
    )
    op.add_column(
        "component_types",
        sa.Column(
            "hierarchy_rules",
            _json_type(),
            nullable=False,
            server_default="{}",
        ),
    )
    op.create_index(
        op.f("ix_component_types_blueprint_domain"),
        "component_types",
        ["blueprint_domain"],
        unique=False,
    )

    # 2. Hierarchical parent_id and scoped name uniqueness on components
    op.add_column(
        "components",
        sa.Column("parent_id", sa.String(length=80), nullable=True),
    )
    op.create_index(
        op.f("ix_components_parent_id"),
        "components",
        ["parent_id"],
        unique=False,
    )
    op.create_foreign_key(
        "fk_components_parent",
        "components",
        "components",
        ["twin_id", "parent_id"],
        ["twin_id", "id"],
        ondelete="CASCADE",
    )

    # Drop legacy global unique(twin_id, name) if present
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for uc in inspector.get_unique_constraints("components"):
        cols = uc.get("column_names") or []
        name = uc.get("name")
        if name and set(cols) == {"twin_id", "name"}:
            op.drop_constraint(name, "components", type_="unique")

    op.create_index(
        "uq_components_root_name",
        "components",
        ["twin_id", "name"],
        unique=True,
        postgresql_where=sa.text("parent_id IS NULL"),
        sqlite_where=sa.text("parent_id IS NULL"),
    )
    op.create_index(
        "uq_components_child_name",
        "components",
        ["twin_id", "parent_id", "name"],
        unique=True,
        postgresql_where=sa.text("parent_id IS NOT NULL"),
        sqlite_where=sa.text("parent_id IS NOT NULL"),
    )


def downgrade():
    op.drop_index("uq_components_child_name", table_name="components")
    op.drop_index("uq_components_root_name", table_name="components")
    op.create_unique_constraint("components_twin_id_name_key", "components", ["twin_id", "name"])
    op.drop_constraint("fk_components_parent", "components", type_="foreignkey")
    op.drop_index(op.f("ix_components_parent_id"), table_name="components")
    op.drop_column("components", "parent_id")

    op.drop_index(op.f("ix_component_types_blueprint_domain"), table_name="component_types")
    op.drop_column("component_types", "hierarchy_rules")
    op.drop_column("component_types", "blueprint_domain")
    op.drop_column("component_types", "presentation_scope")
