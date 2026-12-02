"""LOG-02 & AUD-01: End-to-end correlation columns, append-only Audit Trail hash-chain, checkpoints, and PG immutability trigger."""

from datetime import datetime, timezone
import hashlib
import json
import uuid

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

GENESIS_HASH = "0" * 64


def _canonical_backfill_hash(
    *,
    chain_seq: int,
    event_id: str,
    timestamp: datetime,
    actor_id: str,
    actor_name: str,
    actor_role: str,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    project_id: str | None,
    revision_num: int | None,
    outcome: str,
    details: dict,
    previous_event_hash: str,
) -> str:
    ts = timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp.astimezone(timezone.utc)
    payload = {
        "chain_seq": chain_seq,
        "event_id": event_id,
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "actor_id": actor_id,
        "actor_name": actor_name,
        "actor_role": actor_role,
        "actor_type": actor_type,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "project_id": project_id,
        "revision": revision_num,
        "outcome": outcome,
        "correlation_id": None,
        "request_id": None,
        "operation_id": None,
        "parent_event_id": None,
        "before_ref": None,
        "after_ref": None,
        "details": details or {},
        "previous_event_hash": previous_event_hash,
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def upgrade():
    json_type = sa.JSON().with_variant(JSONB(), "postgresql")
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    # 1. Outbox correlation propagation columns (LOG-02)
    op.add_column("outbox_events", sa.Column("correlation_id", sa.String(64), nullable=True))
    op.add_column("outbox_events", sa.Column("parent_event_id", sa.String(36), nullable=True))
    op.add_column("outbox_events", sa.Column("trace_id", sa.String(32), nullable=True))
    op.add_column("outbox_events", sa.Column("span_id", sa.String(16), nullable=True))
    op.add_column("outbox_events", sa.Column("operation_id", sa.String(64), nullable=True))
    op.add_column("outbox_events", sa.Column("actor_id", sa.String(80), nullable=True))
    op.add_column("outbox_events", sa.Column("actor_type", sa.String(24), nullable=True))
    op.add_column("outbox_events", sa.Column("job_id", sa.String(80), nullable=True))
    op.create_index("ix_outbox_events_correlation_id", "outbox_events", ["correlation_id"])

    # 2. Structured events correlation columns (LOG-02)
    op.add_column("structured_events", sa.Column("correlation_id", sa.String(64), nullable=True))
    op.add_column("structured_events", sa.Column("parent_event_id", sa.String(36), nullable=True))
    op.add_column("structured_events", sa.Column("trace_id", sa.String(32), nullable=True))
    op.add_column("structured_events", sa.Column("span_id", sa.String(16), nullable=True))
    op.add_column("structured_events", sa.Column("request_id", sa.String(64), nullable=True))
    op.add_column("structured_events", sa.Column("session_id", sa.String(36), nullable=True))
    op.add_column("structured_events", sa.Column("operation_id", sa.String(64), nullable=True))
    op.add_column("structured_events", sa.Column("actor_type", sa.String(24), nullable=True))
    op.add_column("structured_events", sa.Column("component_id", sa.String(80), nullable=True))
    op.add_column("structured_events", sa.Column("change_id", sa.String(80), nullable=True))
    op.add_column("structured_events", sa.Column("snapshot_id", sa.String(36), nullable=True))
    op.add_column("structured_events", sa.Column("repository_id", sa.String(120), nullable=True))
    op.add_column("structured_events", sa.Column("job_id", sa.String(80), nullable=True))
    op.create_index("ix_structured_events_correlation_id", "structured_events", ["correlation_id"])
    op.create_index("ix_structured_events_trace_id", "structured_events", ["trace_id"])
    op.create_index("ix_structured_events_request_id", "structured_events", ["request_id"])
    op.create_index("ix_structured_events_operation_id", "structured_events", ["operation_id"])

    # 3. Audit Trail integrity hash-chain & correlation columns (AUD-01)
    op.add_column("audit_logs", sa.Column("event_id", sa.String(36), nullable=True))
    op.add_column("audit_logs", sa.Column("chain_seq", sa.Integer(), nullable=True))
    op.add_column("audit_logs", sa.Column("previous_event_hash", sa.String(64), nullable=True))
    op.add_column("audit_logs", sa.Column("event_hash", sa.String(64), nullable=True))
    op.add_column("audit_logs", sa.Column("actor_type", sa.String(24), nullable=False, server_default="user"))
    op.add_column("audit_logs", sa.Column("correlation_id", sa.String(64), nullable=True))
    op.add_column("audit_logs", sa.Column("request_id", sa.String(64), nullable=True))
    op.add_column("audit_logs", sa.Column("operation_id", sa.String(64), nullable=True))
    op.add_column("audit_logs", sa.Column("parent_event_id", sa.String(36), nullable=True))
    op.add_column("audit_logs", sa.Column("before_ref", json_type, nullable=True))
    op.add_column("audit_logs", sa.Column("after_ref", json_type, nullable=True))

    # Backfill existing audit_logs rows with valid deterministic hash-chain before enforcing NOT NULL
    existing_rows = bind.execute(
        sa.text(
            "SELECT id, timestamp, actor_id, actor_name, actor_role, action, "
            "resource_type, resource_id, project_id, revision, outcome, details "
            "FROM audit_logs ORDER BY id ASC"
        )
    ).mappings().all()

    prev_hash = GENESIS_HASH
    for seq, row in enumerate(existing_rows, start=1):
        eid = str(uuid.uuid4())
        details_val = row["details"]
        if isinstance(details_val, str):
            details_val = json.loads(details_val)
        ts_val = row["timestamp"]
        if isinstance(ts_val, str):
            ts_val = datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
        ev_hash = _canonical_backfill_hash(
            chain_seq=seq,
            event_id=eid,
            timestamp=ts_val,
            actor_id=row["actor_id"],
            actor_name=row["actor_name"],
            actor_role=row["actor_role"],
            actor_type="local_admin" if row["actor_id"] == "local-admin" else "user",
            action=row["action"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            project_id=row["project_id"],
            revision_num=row["revision"],
            outcome=row["outcome"],
            details=details_val or {},
            previous_event_hash=prev_hash,
        )
        bind.execute(
            sa.text(
                "UPDATE audit_logs SET event_id = :eid, chain_seq = :seq, "
                "previous_event_hash = :prev_h, event_hash = :ev_h, actor_type = :atype "
                "WHERE id = :row_id"
            ),
            {
                "eid": eid,
                "seq": seq,
                "prev_h": prev_hash,
                "ev_h": ev_hash,
                "atype": "local_admin" if row["actor_id"] == "local-admin" else "user",
                "row_id": row["id"],
            },
        )
        prev_hash = ev_hash

    op.alter_column("audit_logs", "event_id", existing_type=sa.String(36), nullable=False)
    op.alter_column("audit_logs", "chain_seq", existing_type=sa.Integer(), nullable=False)
    op.alter_column("audit_logs", "previous_event_hash", existing_type=sa.String(64), nullable=False)
    op.alter_column("audit_logs", "event_hash", existing_type=sa.String(64), nullable=False)
    op.create_unique_constraint("uq_audit_logs_event_id", "audit_logs", ["event_id"])
    op.create_unique_constraint("uq_audit_logs_chain_seq", "audit_logs", ["chain_seq"])
    op.create_index("ix_audit_logs_correlation_id", "audit_logs", ["correlation_id"])

    # 4. Signed audit checkpoints table (AUD-01)
    op.create_table(
        "audit_checkpoints",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("checkpoint_id", sa.String(36), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("from_chain_seq", sa.Integer(), nullable=False),
        sa.Column("to_chain_seq", sa.Integer(), nullable=False),
        sa.Column("head_event_hash", sa.String(64), nullable=False),
        sa.Column("entry_count", sa.Integer(), nullable=False),
        sa.Column("signature_alg", sa.String(32), nullable=False, server_default="sha256"),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(40), nullable=False, server_default="manual"),
        sa.Column("created_by", sa.String(80), nullable=False, server_default="system"),
    )
    op.create_index("ix_audit_checkpoints_created_at", "audit_checkpoints", ["created_at"])
    op.create_index("ix_audit_checkpoints_to_chain_seq", "audit_checkpoints", ["to_chain_seq"])

    # 5. PostgreSQL append-only DB trigger on audit_logs (blocks UPDATE and unauthorized DELETE)
    if is_pg:
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
            RETURNS trigger AS $$
            BEGIN
                IF TG_OP = 'UPDATE' THEN
                    RAISE EXCEPTION 'audit_logs is append-only: UPDATE is forbidden';
                END IF;
                IF TG_OP = 'DELETE' THEN
                    IF current_setting('infratwin.audit_retention_authorized', true) = '1' THEN
                        RETURN OLD;
                    END IF;
                    RAISE EXCEPTION 'audit_logs is append-only: DELETE requires authorized retention session';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        op.execute(
            """
            CREATE TRIGGER trg_audit_logs_append_only
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION prevent_audit_logs_mutation();
            """
        )


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;")
        op.execute("DROP FUNCTION IF EXISTS prevent_audit_logs_mutation();")

    op.drop_index("ix_audit_checkpoints_to_chain_seq", table_name="audit_checkpoints")
    op.drop_index("ix_audit_checkpoints_created_at", table_name="audit_checkpoints")
    op.drop_table("audit_checkpoints")

    op.drop_index("ix_audit_logs_correlation_id", table_name="audit_logs")
    op.drop_constraint("uq_audit_logs_chain_seq", "audit_logs", type_="unique")
    op.drop_constraint("uq_audit_logs_event_id", "audit_logs", type_="unique")
    for col in (
        "after_ref",
        "before_ref",
        "parent_event_id",
        "operation_id",
        "request_id",
        "correlation_id",
        "actor_type",
        "event_hash",
        "previous_event_hash",
        "chain_seq",
        "event_id",
    ):
        op.drop_column("audit_logs", col)

    op.drop_index("ix_structured_events_operation_id", table_name="structured_events")
    op.drop_index("ix_structured_events_request_id", table_name="structured_events")
    op.drop_index("ix_structured_events_trace_id", table_name="structured_events")
    op.drop_index("ix_structured_events_correlation_id", table_name="structured_events")
    for col in (
        "job_id",
        "repository_id",
        "snapshot_id",
        "change_id",
        "component_id",
        "actor_type",
        "operation_id",
        "session_id",
        "request_id",
        "span_id",
        "trace_id",
        "parent_event_id",
        "correlation_id",
    ):
        op.drop_column("structured_events", col)

    op.drop_index("ix_outbox_events_correlation_id", table_name="outbox_events")
    for col in (
        "job_id",
        "actor_type",
        "actor_id",
        "operation_id",
        "span_id",
        "trace_id",
        "parent_event_id",
        "correlation_id",
    ):
        op.drop_column("outbox_events", col)
