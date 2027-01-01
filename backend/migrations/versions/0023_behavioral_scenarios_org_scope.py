"""ADR-016: Align behavioral_scenarios org-scope schema with behavioral libraries (nullable project_id + global org key uniqueness)."""

from alembic import op
import sqlalchemy as sa

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def _index_exists(table_name: str, index_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return index_name in {idx["name"] for idx in inspector.get_indexes(table_name)}


def _check_exists(table_name: str, constraint_name: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    if table_name not in set(inspector.get_table_names()):
        return False
    return constraint_name in {c["name"] for c in inspector.get_check_constraints(table_name)}


def _create_index_if_missing(
    index_name: str,
    table_name: str,
    columns: list[str],
    *,
    unique: bool = False,
    where_sql: str | None = None,
) -> None:
    ctx = op.get_context()
    if ctx.as_sql or not _index_exists(table_name, index_name):
        kwargs: dict[str, object] = {"unique": unique}
        if where_sql is not None:
            kwargs["postgresql_where"] = sa.text(where_sql)
            kwargs["sqlite_where"] = sa.text(where_sql)
        op.create_index(index_name, table_name, columns, **kwargs)


def _drop_index_if_exists(index_name: str, table_name: str) -> None:
    ctx = op.get_context()
    if ctx.as_sql or _index_exists(table_name, index_name):
        op.drop_index(index_name, table_name=table_name)


def upgrade() -> None:
    bind = op.get_bind()
    ctx = op.get_context()

    if bind.dialect.name == "sqlite" and not ctx.as_sql:
        with ctx.autocommit_block():
            ac_bind = op.get_bind()
            fk_was_on = bool(ac_bind.exec_driver_sql("PRAGMA foreign_keys").scalar())
            if fk_was_on:
                ac_bind.exec_driver_sql("PRAGMA foreign_keys = OFF")
            try:
                ac_bind.exec_driver_sql("BEGIN")
                try:
                    _drop_index_if_exists("uq_beh_scenario_shared_key", "behavioral_scenarios")
                    ac_bind.execute(
                        sa.text(
                            "UPDATE behavioral_scenarios SET project_id = NULL, twin_id = NULL WHERE scope = 'org'"
                        )
                    )
                    with op.batch_alter_table("behavioral_scenarios", recreate="always") as batch_op:
                        batch_op.alter_column("project_id", existing_type=sa.String(length=36), nullable=True)
                        if not _check_exists("behavioral_scenarios", "ck_beh_scenario_scope_project"):
                            batch_op.create_check_constraint(
                                "ck_beh_scenario_scope_project",
                                "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
                            )
                    _create_index_if_missing(
                        "uq_beh_scenario_project_key",
                        "behavioral_scenarios",
                        ["project_id", "key"],
                        unique=True,
                        where_sql="scope = 'project'",
                    )
                    _create_index_if_missing(
                        "uq_beh_scenario_org_key",
                        "behavioral_scenarios",
                        ["key"],
                        unique=True,
                        where_sql="scope = 'org'",
                    )
                    ac_bind.exec_driver_sql("COMMIT")
                except Exception:
                    try:
                        ac_bind.exec_driver_sql("ROLLBACK")
                    except Exception:
                        pass
                    raise
            finally:
                if fk_was_on:
                    ac_bind.exec_driver_sql("PRAGMA foreign_keys = ON")
        return

    _drop_index_if_exists("uq_beh_scenario_shared_key", "behavioral_scenarios")
    op.execute(sa.text("UPDATE behavioral_scenarios SET project_id = NULL, twin_id = NULL WHERE scope = 'org'"))
    op.alter_column("behavioral_scenarios", "project_id", existing_type=sa.String(length=36), nullable=True)
    if ctx.as_sql or not _check_exists("behavioral_scenarios", "ck_beh_scenario_scope_project"):
        op.create_check_constraint(
            "ck_beh_scenario_scope_project",
            "behavioral_scenarios",
            "(scope = 'org' AND project_id IS NULL) OR (scope IN ('private', 'project') AND project_id IS NOT NULL)",
        )
    _create_index_if_missing(
        "uq_beh_scenario_project_key",
        "behavioral_scenarios",
        ["project_id", "key"],
        unique=True,
        where_sql="scope = 'project'",
    )
    _create_index_if_missing(
        "uq_beh_scenario_org_key",
        "behavioral_scenarios",
        ["key"],
        unique=True,
        where_sql="scope = 'org'",
    )


def downgrade() -> None:
    bind = op.get_bind()
    ctx = op.get_context()

    if bind.dialect.name == "sqlite" and not ctx.as_sql:
        with ctx.autocommit_block():
            ac_bind = op.get_bind()
            fk_was_on = bool(ac_bind.exec_driver_sql("PRAGMA foreign_keys").scalar())
            if fk_was_on:
                ac_bind.exec_driver_sql("PRAGMA foreign_keys = OFF")
            try:
                ac_bind.exec_driver_sql("BEGIN")
                try:
                    _drop_index_if_exists("uq_beh_scenario_org_key", "behavioral_scenarios")
                    _drop_index_if_exists("uq_beh_scenario_project_key", "behavioral_scenarios")
                    ac_bind.execute(sa.text("DELETE FROM behavioral_scenarios WHERE project_id IS NULL"))
                    with op.batch_alter_table("behavioral_scenarios", recreate="always") as batch_op:
                        if _check_exists("behavioral_scenarios", "ck_beh_scenario_scope_project"):
                            batch_op.drop_constraint("ck_beh_scenario_scope_project", type_="check")
                        batch_op.alter_column("project_id", existing_type=sa.String(length=36), nullable=False)
                    _create_index_if_missing(
                        "uq_beh_scenario_shared_key",
                        "behavioral_scenarios",
                        ["project_id", "scope", "key"],
                        unique=True,
                        where_sql="scope <> 'private'",
                    )
                    ac_bind.exec_driver_sql("COMMIT")
                except Exception:
                    try:
                        ac_bind.exec_driver_sql("ROLLBACK")
                    except Exception:
                        pass
                    raise
            finally:
                if fk_was_on:
                    ac_bind.exec_driver_sql("PRAGMA foreign_keys = ON")
        return

    _drop_index_if_exists("uq_beh_scenario_org_key", "behavioral_scenarios")
    _drop_index_if_exists("uq_beh_scenario_project_key", "behavioral_scenarios")
    op.execute(sa.text("DELETE FROM behavioral_scenarios WHERE project_id IS NULL"))
    if ctx.as_sql or _check_exists("behavioral_scenarios", "ck_beh_scenario_scope_project"):
        op.drop_constraint("ck_beh_scenario_scope_project", "behavioral_scenarios", type_="check")
    op.alter_column("behavioral_scenarios", "project_id", existing_type=sa.String(length=36), nullable=False)
    _create_index_if_missing(
        "uq_beh_scenario_shared_key",
        "behavioral_scenarios",
        ["project_id", "scope", "key"],
        unique=True,
        where_sql="scope <> 'private'",
    )
