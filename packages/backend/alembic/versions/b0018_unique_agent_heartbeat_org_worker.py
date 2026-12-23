"""add unique constraint on agent_heartbeats(organization_id, worker)

Revision ID: b0018_unique_heartbeat_org_worker
Revises: b0017_grant_bypass_privileges
"""
from alembic import op
from sqlalchemy import text

revision = "b0018_unique_heartbeat_org"
down_revision = "b0017_grant_bypass_privileges"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    dups = conn.execute(
        text(
            "SELECT organization_id, worker, COUNT(*) AS cnt "
            "FROM agent_heartbeats "
            "GROUP BY organization_id, worker "
            "HAVING COUNT(*) > 1"
        )
    ).fetchall()
    if dups:
        sample = ", ".join(f"(org={r[0]}, worker={r[1]}, count={r[2]})" for r in dups[:5])
        raise RuntimeError(
            "Cannot add uq_agent_heartbeats_org_worker: duplicate (organization_id, worker) rows exist: "
            f"{sample}. Deduplicate agent_heartbeats before running this migration."
        )
    op.create_unique_constraint(
        "uq_agent_heartbeats_org_worker",
        "agent_heartbeats",
        ["organization_id", "worker"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_agent_heartbeats_org_worker",
        "agent_heartbeats",
        type_="unique",
    )
