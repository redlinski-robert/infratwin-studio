"""DOM-05 final cutover: Drop legacy environments table and digital_twins environment columns."""

from alembic import op
import sqlalchemy as sa

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def _table_exists(table_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    return table_name in set(inspector.get_table_names())


def _column_exists(table_name: str, column_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return column_name in {col["name"] for col in inspector.get_columns(table_name)}


def _index_exists(table_name: str, index_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return index_name in {idx["name"] for idx in inspector.get_indexes(table_name)}


def _unique_constraint_names(table_name: str, columns: tuple[str, ...]) -> list[str]:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return []
    target = tuple(columns)
    return [
        uc["name"]
        for uc in inspector.get_unique_constraints(table_name)
        if uc.get("name") and tuple(uc.get("column_names") or ()) == target
    ]


def _fk_constraint_names(table_name: str, columns: tuple[str, ...]) -> list[str]:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return []
    target = tuple(columns)
    return [
        fk["name"]
        for fk in inspector.get_foreign_keys(table_name)
        if fk.get("name") and tuple(fk.get("constrained_columns") or ()) == target
    ]


def _unique_constraint_exists(table_name: str, constraint_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return constraint_name in {
        uc["name"] for uc in inspector.get_unique_constraints(table_name) if uc.get("name")
    }


def _disambiguate_duplicate_twin_names() -> None:
    """Ensure (project_id, name) uniqueness on digital_twins before dropping legacy environment_id."""
    if not _table_exists("digital_twins"):
        return
    bind = op.get_bind()
    has_env_col = _column_exists("digital_twins", "environment_id")
    has_legacy_name_col = _column_exists("digital_twins", "legacy_environment_name")
    has_env_table = _table_exists("environments")

    env_names: dict[str, str] = {}
    if has_env_table:
        for eid, ename in bind.execute(sa.text("SELECT id, name FROM environments")).fetchall():
            env_names[str(eid)] = str(ename)

    select_cols = ["id", "project_id", "name"]
    if has_env_col:
        select_cols.append("environment_id")
    if has_legacy_name_col:
        select_cols.append("legacy_environment_name")

    rows = bind.execute(
        sa.text(f"SELECT {', '.join(select_cols)} FROM digital_twins ORDER BY project_id, name, id")
    ).fetchall()

    reserved_by_project: dict[str, set[str]] = {}
    for row in rows:
        reserved_by_project.setdefault(str(row[1]), set()).add(str(row[2]))

    seen_by_project: dict[str, set[str]] = {}
    for row in rows:
        tid = str(row[0])
        pid = str(row[1])
        name = str(row[2])
        idx = 3
        env_id = str(row[idx]) if (has_env_col and row[idx] is not None) else None
        if has_env_col:
            idx += 1
        legacy_name = str(row[idx]) if (has_legacy_name_col and row[idx] is not None) else None

        seen = seen_by_project.setdefault(pid, set())
        if name not in seen:
            seen.add(name)
            continue

        reserved = reserved_by_project[pid]
        env_label = (legacy_name or (env_names.get(env_id, "") if env_id else "")).strip()
        candidate = ""
        if env_label:
            suffix = f" [{env_label}]"
            candidate = f"{name[: max(1, 120 - len(suffix))]}{suffix}"
        if not candidate or candidate in reserved:
            counter = 2
            while True:
                suffix = f" ({counter})"
                candidate = f"{name[: max(1, 120 - len(suffix))]}{suffix}"
                if candidate not in reserved:
                    break
                counter += 1
        reserved.add(candidate)
        seen.add(candidate)
        bind.execute(
            sa.text("UPDATE digital_twins SET name = :new_name WHERE id = :tid"),
            {"new_name": candidate, "tid": tid},
        )


def upgrade() -> None:
    ctx = op.get_context()
    dialect = ctx.dialect.name if ctx.dialect is not None else op.get_bind().dialect.name

    if not ctx.as_sql:
        _disambiguate_duplicate_twin_names()

    if ctx.as_sql or _index_exists("digital_twins", "uq_digital_twins_project_direct_name"):
        op.drop_index("uq_digital_twins_project_direct_name", table_name="digital_twins")
    if ctx.as_sql or _index_exists("digital_twins", "ix_digital_twins_environment_id"):
        op.drop_index("ix_digital_twins_environment_id", table_name="digital_twins")

    if dialect == "sqlite" and not ctx.as_sql:
        drop_env = _column_exists("digital_twins", "environment_id")
        drop_legacy = _column_exists("digital_twins", "legacy_environment_name")
        add_uq = not _unique_constraint_exists("digital_twins", "uq_digital_twins_project_name")
        if drop_env or drop_legacy or add_uq:
            with op.batch_alter_table("digital_twins", recreate="always") as batch_op:
                if drop_env:
                    batch_op.drop_column("environment_id")
                if drop_legacy:
                    batch_op.drop_column("legacy_environment_name")
                if add_uq:
                    batch_op.create_unique_constraint(
                        "uq_digital_twins_project_name", ["project_id", "name"]
                    )
    else:
        if ctx.as_sql:
            op.drop_constraint(
                "digital_twins_environment_id_fkey", "digital_twins", type_="foreignkey"
            )
            op.drop_constraint(
                "digital_twins_environment_id_name_key", "digital_twins", type_="unique"
            )
            op.drop_column("digital_twins", "environment_id")
            op.drop_column("digital_twins", "legacy_environment_name")
            op.create_unique_constraint(
                "uq_digital_twins_project_name", "digital_twins", ["project_id", "name"]
            )
        else:
            for fk_name in _fk_constraint_names("digital_twins", ("environment_id",)):
                op.drop_constraint(fk_name, "digital_twins", type_="foreignkey")
            for uc_name in _unique_constraint_names("digital_twins", ("environment_id", "name")):
                op.drop_constraint(uc_name, "digital_twins", type_="unique")
            if _column_exists("digital_twins", "environment_id"):
                op.drop_column("digital_twins", "environment_id")
            if _column_exists("digital_twins", "legacy_environment_name"):
                op.drop_column("digital_twins", "legacy_environment_name")
            if not _unique_constraint_exists("digital_twins", "uq_digital_twins_project_name"):
                op.create_unique_constraint(
                    "uq_digital_twins_project_name", "digital_twins", ["project_id", "name"]
                )

    if ctx.as_sql or _index_exists("environments", "ix_environments_project_id"):
        op.drop_index("ix_environments_project_id", table_name="environments")
    if ctx.as_sql or _table_exists("environments"):
        op.drop_table("environments")


def downgrade() -> None:
    ctx = op.get_context()
    dialect = ctx.dialect.name if ctx.dialect is not None else op.get_bind().dialect.name

    if ctx.as_sql or not _table_exists("environments"):
        op.create_table(
            "environments",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("project_id", sa.String(length=36), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("project_id", "name"),
        )
        op.create_index("ix_environments_project_id", "environments", ["project_id"], unique=False)

    if dialect == "sqlite" and not ctx.as_sql:
        has_uq_proj = _unique_constraint_exists("digital_twins", "uq_digital_twins_project_name")
        has_env_col = _column_exists("digital_twins", "environment_id")
        has_legacy_col = _column_exists("digital_twins", "legacy_environment_name")
        has_env_fk = bool(_fk_constraint_names("digital_twins", ("environment_id",)))
        has_env_uq = bool(_unique_constraint_names("digital_twins", ("environment_id", "name")))
        with op.batch_alter_table("digital_twins", recreate="always") as batch_op:
            if has_uq_proj:
                batch_op.drop_constraint("uq_digital_twins_project_name", type_="unique")
            if not has_env_col:
                batch_op.add_column(sa.Column("environment_id", sa.String(length=36), nullable=True))
            if not has_legacy_col:
                batch_op.add_column(
                    sa.Column("legacy_environment_name", sa.String(length=120), nullable=True)
                )
            if not has_env_fk:
                batch_op.create_foreign_key(
                    "digital_twins_environment_id_fkey",
                    "environments",
                    ["environment_id"],
                    ["id"],
                    ondelete="CASCADE",
                )
            if not has_env_uq:
                batch_op.create_unique_constraint(
                    "digital_twins_environment_id_name_key", ["environment_id", "name"]
                )
    else:
        if ctx.as_sql or _unique_constraint_exists("digital_twins", "uq_digital_twins_project_name"):
            op.drop_constraint("uq_digital_twins_project_name", "digital_twins", type_="unique")
        if ctx.as_sql or not _column_exists("digital_twins", "environment_id"):
            op.add_column(
                "digital_twins", sa.Column("environment_id", sa.String(length=36), nullable=True)
            )
        if ctx.as_sql or not _column_exists("digital_twins", "legacy_environment_name"):
            op.add_column(
                "digital_twins",
                sa.Column("legacy_environment_name", sa.String(length=120), nullable=True),
            )
        if ctx.as_sql or not _fk_constraint_names("digital_twins", ("environment_id",)):
            op.create_foreign_key(
                "digital_twins_environment_id_fkey",
                "digital_twins",
                "environments",
                ["environment_id"],
                ["id"],
                ondelete="CASCADE",
            )
        if ctx.as_sql or not _unique_constraint_names("digital_twins", ("environment_id", "name")):
            op.create_unique_constraint(
                "digital_twins_environment_id_name_key", "digital_twins", ["environment_id", "name"]
            )

    if ctx.as_sql or not _index_exists("digital_twins", "ix_digital_twins_environment_id"):
        op.create_index(
            "ix_digital_twins_environment_id", "digital_twins", ["environment_id"], unique=False
        )
    if ctx.as_sql or not _index_exists("digital_twins", "uq_digital_twins_project_direct_name"):
        op.create_index(
            "uq_digital_twins_project_direct_name",
            "digital_twins",
            ["project_id", "name"],
            unique=True,
            postgresql_where=sa.text("environment_id IS NULL"),
            sqlite_where=sa.text("environment_id IS NULL"),
        )
