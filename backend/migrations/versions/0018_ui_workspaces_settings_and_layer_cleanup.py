"""INFRA-239 / INFRA-329 / INFRA-390: Add user_workspace_preferences, app_settings_entries, and sanitize legacy built-in layer keys.

Note: `downgrade()` drops the newly added tables; renaming of colliding legacy custom `layer_definitions.key`
rows performed during `upgrade()` is an intentional one-way data-sanitization backfill.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

_BUILTIN_LAYER_KEYS = frozenset({
    "physical_infrastructure",
    "network",
    "virtualization",
    "containers_orchestration",
    "applications_services",
    "data_storage",
    "security",
    "observability",
    "backup_recovery",
    "external_services",
    "business_services",
})


def _table_exists(table_name: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return table_name in set(inspector.get_table_names())


def upgrade() -> None:
    ctx = op.get_context()

    if ctx.as_sql or not _table_exists("user_workspace_preferences"):
        op.create_table(
            "user_workspace_preferences",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("user_id", sa.String(length=80), nullable=False),
            sa.Column("preferred_professional_role", sa.String(length=64), nullable=True),
            sa.Column("global_workspace_key", sa.String(length=64), nullable=True),
            sa.Column("restore_last_workspace", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("last_used_workspace_key", sa.String(length=64), nullable=True),
            sa.Column("project_overrides_json", _JSON_TYPE, nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("user_id", name="uq_user_workspace_pref_user"),
        )
        op.create_index("ix_user_workspace_preferences_user_id", "user_workspace_preferences", ["user_id"])

    if ctx.as_sql or not _table_exists("app_settings_entries"):
        op.create_table(
            "app_settings_entries",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("scope", sa.String(length=24), nullable=False),
            sa.Column("scope_id", sa.String(length=120), nullable=False),
            sa.Column("setting_key", sa.String(length=120), nullable=False),
            sa.Column("value_json", _JSON_TYPE, nullable=False),
            sa.Column("updated_by", sa.String(length=80), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("scope", "scope_id", "setting_key", name="uq_app_settings_scope_key"),
            sa.CheckConstraint(
                "scope IN ('system', 'installation', 'user', 'workspace', 'project', 'simulation', 'snapshot')",
                name="ck_app_settings_scope",
            ),
        )
        op.create_index("ix_app_settings_entries_scope", "app_settings_entries", ["scope"])
        op.create_index("ix_app_settings_entries_scope_id", "app_settings_entries", ["scope_id"])
        op.create_index("ix_app_settings_entries_setting_key", "app_settings_entries", ["setting_key"])
        op.create_index("ix_app_settings_scope_lookup", "app_settings_entries", ["scope", "scope_id"])

    # INFRA-239: Deterministically rename legacy custom layer_definitions rows colliding with built-in keys
    if not ctx.as_sql and _table_exists("layer_definitions"):
        bind = op.get_bind()
        layer_tbl = sa.table(
            "layer_definitions",
            sa.column("id", sa.String(36)),
            sa.column("project_id", sa.String(36)),
            sa.column("key", sa.String(100)),
            sa.column("is_builtin", sa.Boolean()),
            sa.column("created_at", sa.DateTime(timezone=True)),
        )
        rows = bind.execute(
            sa.select(layer_tbl.c.id, layer_tbl.c.project_id, layer_tbl.c.key)
            .where(layer_tbl.c.is_builtin.is_(False))
            .order_by(layer_tbl.c.project_id, layer_tbl.c.created_at, layer_tbl.c.id)
        ).fetchall()
        used_by_project: dict[str, set[str]] = {}
        for _, proj_id, key in rows:
            used_by_project.setdefault(proj_id, set()).add(key)
        for row_id, proj_id, key in rows:
            if key not in _BUILTIN_LAYER_KEYS:
                continue
            used = used_by_project[proj_id]
            base = f"{key}_legacy"
            candidate = base
            suffix = 2
            while candidate in used or candidate in _BUILTIN_LAYER_KEYS:
                candidate = f"{base}_{suffix}"
                suffix += 1
            used.discard(key)
            used.add(candidate)
            bind.execute(
                sa.update(layer_tbl).where(layer_tbl.c.id == row_id).values(key=candidate)
            )


def downgrade() -> None:
    ctx = op.get_context()
    if ctx.as_sql or _table_exists("app_settings_entries"):
        op.drop_index("ix_app_settings_scope_lookup", table_name="app_settings_entries")
        op.drop_index("ix_app_settings_entries_setting_key", table_name="app_settings_entries")
        op.drop_index("ix_app_settings_entries_scope_id", table_name="app_settings_entries")
        op.drop_index("ix_app_settings_entries_scope", table_name="app_settings_entries")
        op.drop_table("app_settings_entries")
    if ctx.as_sql or _table_exists("user_workspace_preferences"):
        op.drop_index("ix_user_workspace_preferences_user_id", table_name="user_workspace_preferences")
        op.drop_table("user_workspace_preferences")
