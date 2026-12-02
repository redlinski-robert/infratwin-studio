"""SIM-VULN-07: allow NULL cvss_score when upstream feeds omit CVSS metrics."""

from alembic import op
import sqlalchemy as sa

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def _alter_cvss_nullable(nullable: bool, *, pre_sql: str | None = None) -> None:
    bind = op.get_bind()
    ctx = op.get_context()
    if bind.dialect.name == "sqlite" and not ctx.as_sql:
        # Per SQLite table-rebuild protocol, PRAGMA foreign_keys=OFF only takes effect
        # outside a transaction; use Alembic's autocommit_block() so Alembic preserves
        # its transaction lifecycle and reliably commits alembic_version='0015'.
        with ctx.autocommit_block():
            ac_bind = op.get_bind()
            fk_was_on = bool(ac_bind.exec_driver_sql("PRAGMA foreign_keys").scalar())
            if fk_was_on:
                ac_bind.exec_driver_sql("PRAGMA foreign_keys = OFF")
            try:
                ac_bind.exec_driver_sql("BEGIN")
                try:
                    if pre_sql:
                        ac_bind.execute(sa.text(pre_sql))
                    with op.batch_alter_table("vulnerabilities") as batch_op:
                        batch_op.alter_column("cvss_score", existing_type=sa.Float(), nullable=nullable)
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
    if pre_sql:
        op.execute(sa.text(pre_sql))
    with op.batch_alter_table("vulnerabilities") as batch_op:
        batch_op.alter_column("cvss_score", existing_type=sa.Float(), nullable=nullable)


def upgrade() -> None:
    _alter_cvss_nullable(True)


def downgrade() -> None:
    _alter_cvss_nullable(
        False,
        pre_sql="UPDATE vulnerabilities SET cvss_score = 0.0 WHERE cvss_score IS NULL",
    )
