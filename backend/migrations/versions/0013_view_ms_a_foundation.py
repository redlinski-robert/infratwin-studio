"""VIEW-MS-A Foundation (INFRA-152, INFRA-153): Durable project_relationships.uid and View/Layer/Overlay/Layout/Preference tables."""

from datetime import datetime, timezone
import uuid

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    # 0. Composite unique key on project_components(project_id, uid) for cross-project composite FKs (INFRA-191)
    if dialect == "sqlite":
        with op.batch_alter_table("project_components") as batch_op:
            batch_op.create_unique_constraint("uq_project_components_proj_uid", ["project_id", "uid"])
    else:
        op.create_unique_constraint("uq_project_components_proj_uid", "project_components", ["project_id", "uid"])

    # 1. Durable project-scoped relationship identities (VIEW-ARCH-10 / INFRA-153)
    op.create_table(
        "project_relationships",
        sa.Column("uid", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("canonical_key", sa.String(length=80), nullable=False),
        sa.Column("source_uid", sa.String(length=36), nullable=False),
        sa.Column("target_uid", sa.String(length=36), nullable=False),
        sa.Column("type_key", sa.String(length=60), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_uid"], ["project_components.uid"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("uid"),
        sa.UniqueConstraint("project_id", "canonical_key", name="uq_project_relationships_project_key"),
    )
    op.create_index("ix_project_relationships_project_id", "project_relationships", ["project_id"], unique=False)
    op.create_index("ix_project_relationships_source_uid", "project_relationships", ["source_uid"], unique=False)
    op.create_index("ix_project_relationships_target_uid", "project_relationships", ["target_uid"], unique=False)
    op.create_index(
        "ix_project_relationships_endpoints",
        "project_relationships",
        ["project_id", "source_uid", "target_uid", "type_key"],
        unique=False,
    )

    op.add_column("relationships", sa.Column("relationship_uid", sa.String(length=36), nullable=True))
    if dialect == "sqlite":
        with op.batch_alter_table("relationships") as batch_op:
            batch_op.create_foreign_key(
                "fk_relationships_project_relationship_uid",
                "project_relationships",
                ["relationship_uid"],
                ["uid"],
                ondelete="SET NULL",
            )
    else:
        op.create_foreign_key(
            "fk_relationships_project_relationship_uid",
            "relationships",
            "project_relationships",
            ["relationship_uid"],
            ["uid"],
            ondelete="SET NULL",
        )
    op.create_index("ix_relationships_relationship_uid", "relationships", ["relationship_uid"], unique=False)

    # Idempotent backfill of existing relationships without implicit cross-twin merges
    now = datetime.now(timezone.utc)
    used_keys_by_project: dict[str, set[str]] = {}
    for existing_pid, existing_ckey in bind.execute(
        sa.text("SELECT project_id, canonical_key FROM project_relationships")
    ).fetchall():
        used_keys_by_project.setdefault(existing_pid, set()).add(existing_ckey)
    rows = bind.execute(
        sa.text(
            "SELECT r.twin_id, r.id, r.type_key, t.project_id, cs.component_uid, ct.component_uid "
            "FROM relationships r "
            "JOIN digital_twins t ON t.id = r.twin_id "
            "JOIN components cs ON cs.twin_id = r.twin_id AND cs.id = r.source "
            "JOIN components ct ON ct.twin_id = r.twin_id AND ct.id = r.target "
            "WHERE r.relationship_uid IS NULL AND cs.component_uid IS NOT NULL AND ct.component_uid IS NOT NULL "
            "ORDER BY t.project_id, r.twin_id, r.id"
        )
    ).fetchall()
    for twin_id, rel_id, type_key, project_id, src_uid, tgt_uid in rows:
        used = used_keys_by_project.setdefault(project_id, set())
        ckey = rel_id if rel_id not in used else f"{rel_id[:71]}@{twin_id[:8]}"
        suffix = 1
        while ckey in used:
            ckey = f"{rel_id[:67]}@{twin_id[:8]}-{suffix}"
            suffix += 1
        used.add(ckey)
        ruid = str(uuid.uuid4())
        bind.execute(
            sa.text(
                "INSERT INTO project_relationships "
                "(uid, project_id, canonical_key, source_uid, target_uid, type_key, created_at, updated_at) "
                "VALUES (:uid, :pid, :ckey, :suid, :tuid, :tkey, :ts, :ts)"
            ),
            {
                "uid": ruid,
                "pid": project_id,
                "ckey": ckey,
                "suid": src_uid,
                "tuid": tgt_uid,
                "tkey": type_key,
                "ts": now,
            },
        )
        bind.execute(
            sa.text(
                "UPDATE relationships SET relationship_uid = :uid WHERE twin_id = :tid AND id = :rid"
            ),
            {"uid": ruid, "tid": twin_id, "rid": rel_id},
        )

    # 2. View / Layer / Overlay / Layout / User Preferences tables (VIEW-ARCH-05..09 / INFRA-152, INFRA-191)
    op.create_table(
        "layer_definitions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("parent_group_id", sa.String(length=36), nullable=True),
        sa.Column("key", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("layer_kind", sa.String(length=24), nullable=False, server_default="static"),
        sa.Column("scope", sa.String(length=20), nullable=False, server_default="private"),
        sa.Column("owner_user_id", sa.String(length=80), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("rules_json", JSONType, nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["parent_group_id"], ["layer_definitions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "scope", "owner_user_id", "key", name="uq_layer_def_scope_key"),
        sa.UniqueConstraint("project_id", "id", name="uq_layer_def_proj_id"),
        sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_layer_def_scope"),
        sa.CheckConstraint("layer_kind IN ('static', 'dynamic', 'hybrid', 'group')", name="ck_layer_def_kind"),
    )
    op.create_index("ix_layer_definitions_project_id", "layer_definitions", ["project_id"], unique=False)
    op.create_index("ix_layer_definitions_parent_group_id", "layer_definitions", ["parent_group_id"], unique=False)
    op.create_index("ix_layer_definitions_owner_user_id", "layer_definitions", ["owner_user_id"], unique=False)
    op.create_index(
        "uq_layer_def_shared_key",
        "layer_definitions",
        ["project_id", "scope", "key"],
        unique=True,
        postgresql_where=sa.text("scope <> 'private'"),
        sqlite_where=sa.text("scope <> 'private'"),
    )

    op.create_table(
        "layer_memberships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("layer_id", sa.String(length=36), nullable=False),
        sa.Column("component_uid", sa.String(length=36), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False, server_default="include"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["project_id", "layer_id"],
            ["layer_definitions.project_id", "layer_definitions.id"],
            ondelete="CASCADE",
            name="fk_layer_mem_proj_layer",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "component_uid"],
            ["project_components.project_id", "project_components.uid"],
            ondelete="CASCADE",
            name="fk_layer_mem_proj_comp",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("layer_id", "component_uid", name="uq_layer_membership_comp"),
        sa.CheckConstraint("mode IN ('include', 'exclude')", name="ck_layer_membership_mode"),
    )
    op.create_index("ix_layer_memberships_project_id", "layer_memberships", ["project_id"], unique=False)
    op.create_index("ix_layer_memberships_layer_id", "layer_memberships", ["layer_id"], unique=False)
    op.create_index("ix_layer_memberships_component_uid", "layer_memberships", ["component_uid"], unique=False)

    op.create_table(
        "overlay_definitions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("key", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("source_kind", sa.String(length=40), nullable=False, server_default="domain_property"),
        sa.Column("scope", sa.String(length=20), nullable=False, server_default="private"),
        sa.Column("owner_user_id", sa.String(length=80), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("data_binding_json", JSONType, nullable=False),
        sa.Column("visual_mapping_json", JSONType, nullable=False),
        sa.Column("channels_json", JSONType, nullable=False),
        sa.Column("legend_json", JSONType, nullable=False),
        sa.Column("validation_status", sa.String(length=24), nullable=False, server_default="valid"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "scope", "owner_user_id", "key", name="uq_overlay_def_scope_key"),
        sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_overlay_def_scope"),
        sa.CheckConstraint("validation_status IN ('draft', 'valid', 'deprecated')", name="ck_overlay_def_status"),
    )
    op.create_index("ix_overlay_definitions_project_id", "overlay_definitions", ["project_id"], unique=False)
    op.create_index("ix_overlay_definitions_owner_user_id", "overlay_definitions", ["owner_user_id"], unique=False)
    op.create_index(
        "uq_overlay_def_shared_key",
        "overlay_definitions",
        ["project_id", "scope", "key"],
        unique=True,
        postgresql_where=sa.text("scope <> 'private'"),
        sqlite_where=sa.text("scope <> 'private'"),
    )

    op.create_table(
        "view_definitions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("twin_id", sa.String(length=36), nullable=True),
        sa.Column("key", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("view_mode", sa.String(length=24), nullable=False, server_default="live"),
        sa.Column("perspective", sa.String(length=32), nullable=False, server_default="architecture"),
        sa.Column("scope", sa.String(length=20), nullable=False, server_default="private"),
        sa.Column("owner_user_id", sa.String(length=80), nullable=False),
        sa.Column("snapshot_id", sa.String(length=36), nullable=True),
        sa.Column("simulation_run_id", sa.String(length=36), nullable=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("config_json", JSONType, nullable=False),
        sa.Column("view_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["twin_id"], ["digital_twins.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "scope", "owner_user_id", "key", name="uq_view_def_scope_key"),
        sa.UniqueConstraint("project_id", "id", name="uq_view_def_proj_id"),
        sa.CheckConstraint("scope IN ('private', 'project', 'org')", name="ck_view_def_scope"),
        sa.CheckConstraint("view_mode IN ('live', 'snapshot', 'simulation', 'comparison')", name="ck_view_def_mode"),
    )
    op.create_index("ix_view_definitions_project_id", "view_definitions", ["project_id"], unique=False)
    op.create_index("ix_view_definitions_twin_id", "view_definitions", ["twin_id"], unique=False)
    op.create_index("ix_view_definitions_owner_user_id", "view_definitions", ["owner_user_id"], unique=False)
    op.create_index("ix_view_definitions_snapshot_id", "view_definitions", ["snapshot_id"], unique=False)
    op.create_index(
        "uq_view_def_shared_key",
        "view_definitions",
        ["project_id", "scope", "key"],
        unique=True,
        postgresql_where=sa.text("scope <> 'private'"),
        sqlite_where=sa.text("scope <> 'private'"),
    )
    op.create_index(
        "uq_view_def_default_private",
        "view_definitions",
        ["project_id", "owner_user_id"],
        unique=True,
        postgresql_where=sa.text("scope = 'private' AND is_default IS TRUE"),
        sqlite_where=sa.text("scope = 'private' AND is_default = 1"),
    )
    op.create_index(
        "uq_view_def_default_shared",
        "view_definitions",
        ["project_id", "scope"],
        unique=True,
        postgresql_where=sa.text("scope <> 'private' AND is_default IS TRUE"),
        sqlite_where=sa.text("scope <> 'private' AND is_default = 1"),
    )

    op.create_table(
        "view_layouts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("view_id", sa.String(length=36), nullable=False),
        sa.Column("component_uid", sa.String(length=36), nullable=False),
        sa.Column("x", sa.Float(), nullable=False, server_default="0"),
        sa.Column("y", sa.Float(), nullable=False, server_default="0"),
        sa.Column("width", sa.Float(), nullable=True),
        sa.Column("height", sa.Float(), nullable=True),
        sa.Column("collapsed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("locked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("layout_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["project_id", "view_id"],
            ["view_definitions.project_id", "view_definitions.id"],
            ondelete="CASCADE",
            name="fk_view_layout_proj_view",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "component_uid"],
            ["project_components.project_id", "project_components.uid"],
            ondelete="CASCADE",
            name="fk_view_layout_proj_comp",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("view_id", "component_uid", name="uq_view_layout_comp"),
    )
    op.create_index("ix_view_layouts_project_id", "view_layouts", ["project_id"], unique=False)
    op.create_index("ix_view_layouts_view_id", "view_layouts", ["view_id"], unique=False)
    op.create_index("ix_view_layouts_component_uid", "view_layouts", ["component_uid"], unique=False)

    op.create_table(
        "user_view_preferences",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=80), nullable=False),
        sa.Column("default_view_id", sa.String(length=36), nullable=True),
        sa.Column("ui_mode", sa.String(length=16), nullable=False, server_default="basic"),
        sa.Column("theme", sa.String(length=24), nullable=False, server_default="dark"),
        sa.Column("reduced_motion", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("preferences_json", JSONType, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["default_view_id"], ["view_definitions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "user_id", name="uq_user_view_pref_proj_user"),
        sa.CheckConstraint("ui_mode IN ('basic', 'advanced')", name="ck_user_view_pref_ui_mode"),
        sa.CheckConstraint("theme IN ('dark', 'light', 'high_contrast')", name="ck_user_view_pref_theme"),
    )
    op.create_index("ix_user_view_preferences_project_id", "user_view_preferences", ["project_id"], unique=False)
    op.create_index("ix_user_view_preferences_user_id", "user_view_preferences", ["user_id"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    op.drop_table("user_view_preferences")
    op.drop_table("view_layouts")
    op.drop_table("view_definitions")
    op.drop_table("overlay_definitions")
    op.drop_table("layer_memberships")
    op.drop_table("layer_definitions")

    op.drop_index("ix_relationships_relationship_uid", table_name="relationships")
    if dialect == "sqlite":
        with op.batch_alter_table("relationships") as batch_op:
            batch_op.drop_constraint("fk_relationships_project_relationship_uid", type_="foreignkey")
            batch_op.drop_column("relationship_uid")
    else:
        op.drop_constraint("fk_relationships_project_relationship_uid", "relationships", type_="foreignkey")
        op.drop_column("relationships", "relationship_uid")

    op.drop_table("project_relationships")

    if dialect == "sqlite":
        with op.batch_alter_table("project_components") as batch_op:
            batch_op.drop_constraint("uq_project_components_proj_uid", type_="unique")
    else:
        op.drop_constraint("uq_project_components_proj_uid", "project_components", type_="unique")
