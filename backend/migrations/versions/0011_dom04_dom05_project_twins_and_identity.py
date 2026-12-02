"""DOM-04 & DOM-05: Direct Project->Twin ownership, nullable legacy environment_id, and durable project component identities."""

from datetime import datetime, timezone
import uuid

from alembic import op
import sqlalchemy as sa

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    # 1. Create durable project-scoped component identity registry (DOM-04)
    op.create_table(
        "project_components",
        sa.Column("uid", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("canonical_key", sa.String(length=80), nullable=False),
        sa.Column("type_key", sa.String(length=100), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("is_shared", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("uid"),
        sa.UniqueConstraint("project_id", "canonical_key", name="uq_project_components_project_key"),
    )
    op.create_index("ix_project_components_project_id", "project_components", ["project_id"], unique=False)
    op.create_index("ix_project_components_project_type", "project_components", ["project_id", "type_key"], unique=False)

    # 2. Add direct project_id + legacy_environment_name to digital_twins and make environment_id nullable (DOM-05)
    op.add_column("digital_twins", sa.Column("project_id", sa.String(length=36), nullable=True))
    op.add_column("digital_twins", sa.Column("legacy_environment_name", sa.String(length=120), nullable=True))

    # Idempotent backfill from environments -> digital_twins
    bind.execute(
        sa.text(
            "UPDATE digital_twins "
            "SET project_id = (SELECT e.project_id FROM environments e WHERE e.id = digital_twins.environment_id), "
            "legacy_environment_name = (SELECT e.name FROM environments e WHERE e.id = digital_twins.environment_id) "
            "WHERE project_id IS NULL AND environment_id IS NOT NULL"
        )
    )

    if dialect == "sqlite":
        with op.batch_alter_table("digital_twins") as batch_op:
            batch_op.alter_column("project_id", existing_type=sa.String(length=36), nullable=False)
            batch_op.alter_column("environment_id", existing_type=sa.String(length=36), nullable=True)
            batch_op.create_foreign_key(
                "fk_digital_twins_project_id", "projects", ["project_id"], ["id"], ondelete="CASCADE"
            )
    else:
        op.alter_column("digital_twins", "project_id", existing_type=sa.String(length=36), nullable=False)
        op.alter_column("digital_twins", "environment_id", existing_type=sa.String(length=36), nullable=True)
        op.create_foreign_key(
            "fk_digital_twins_project_id",
            "digital_twins",
            "projects",
            ["project_id"],
            ["id"],
            ondelete="CASCADE",
        )

    op.create_index("ix_digital_twins_project_id", "digital_twins", ["project_id"], unique=False)
    op.create_index(
        "uq_digital_twins_project_direct_name",
        "digital_twins",
        ["project_id", "name"],
        unique=True,
        postgresql_where=sa.text("environment_id IS NULL"),
        sqlite_where=sa.text("environment_id IS NULL"),
    )

    # 3. Add component_uid to components referencing project_components.uid (DOM-04)
    op.add_column("components", sa.Column("component_uid", sa.String(length=36), nullable=True))
    if dialect == "sqlite":
        with op.batch_alter_table("components") as batch_op:
            batch_op.create_foreign_key(
                "fk_components_project_component_uid",
                "project_components",
                ["component_uid"],
                ["uid"],
                ondelete="SET NULL",
            )
    else:
        op.create_foreign_key(
            "fk_components_project_component_uid",
            "components",
            "project_components",
            ["component_uid"],
            ["uid"],
            ondelete="SET NULL",
        )
    op.create_index("ix_components_component_uid", "components", ["component_uid"], unique=False)

    # 4. Idempotent backfill of project_components without implicit cross-twin merges
    now = datetime.now(timezone.utc)
    existing_keys_by_project: dict[str, set[str]] = {}
    rows = bind.execute(
        sa.text(
            "SELECT c.twin_id, c.id, c.name, c.type_key, t.project_id "
            "FROM components c JOIN digital_twins t ON t.id = c.twin_id "
            "WHERE c.component_uid IS NULL "
            "ORDER BY t.project_id, c.twin_id, c.id"
        )
    ).fetchall()
    for twin_id, comp_id, comp_name, type_key, project_id in rows:
        used = existing_keys_by_project.setdefault(project_id, set())
        canonical_key = comp_id if comp_id not in used else f"{comp_id[:71]}@{twin_id[:8]}"
        suffix = 1
        while canonical_key in used:
            canonical_key = f"{comp_id[:67]}@{twin_id[:8]}-{suffix}"
            suffix += 1
        used.add(canonical_key)
        comp_uid = str(uuid.uuid4())
        bind.execute(
            sa.text(
                "INSERT INTO project_components "
                "(uid, project_id, canonical_key, type_key, name, is_shared, created_at, updated_at) "
                "VALUES (:uid, :pid, :ckey, :tkey, :name, :shared, :ts, :ts)"
            ),
            {
                "uid": comp_uid,
                "pid": project_id,
                "ckey": canonical_key,
                "tkey": type_key,
                "name": comp_name,
                "shared": False,
                "ts": now,
            },
        )
        bind.execute(
            sa.text(
                "UPDATE components SET component_uid = :uid WHERE twin_id = :tid AND id = :cid"
            ),
            {"uid": comp_uid, "tid": twin_id, "cid": comp_id},
        )


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    op.drop_index("ix_components_component_uid", table_name="components")
    if dialect == "sqlite":
        with op.batch_alter_table("components") as batch_op:
            batch_op.drop_constraint("fk_components_project_component_uid", type_="foreignkey")
            batch_op.drop_column("component_uid")
    else:
        op.drop_constraint("fk_components_project_component_uid", "components", type_="foreignkey")
        op.drop_column("components", "component_uid")

    op.drop_index("uq_digital_twins_project_direct_name", table_name="digital_twins")
    op.drop_index("ix_digital_twins_project_id", table_name="digital_twins")
    if dialect == "sqlite":
        with op.batch_alter_table("digital_twins") as batch_op:
            batch_op.drop_constraint("fk_digital_twins_project_id", type_="foreignkey")
            batch_op.drop_column("legacy_environment_name")
            batch_op.drop_column("project_id")
    else:
        op.drop_constraint("fk_digital_twins_project_id", "digital_twins", type_="foreignkey")
        op.drop_column("digital_twins", "legacy_environment_name")
        op.drop_column("digital_twins", "project_id")

    op.drop_index("ix_project_components_project_type", table_name="project_components")
    op.drop_index("ix_project_components_project_id", table_name="project_components")
    op.drop_table("project_components")
