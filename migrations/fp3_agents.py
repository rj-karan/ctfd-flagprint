"""Named AI agents, AI declarations and questions to teams."""
import sqlalchemy as sa

from CTFd.plugins.migrations import get_all_tables

revision = "fp3_agents"
down_revision = "fp2_evidence"
branch_labels = None
depends_on = None


def upgrade(op=None):
    tables = get_all_tables(op)
    if "flagprint_agents" not in tables:
        op.create_table(
            "flagprint_agents",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("account_id", sa.Integer, nullable=False),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE")),
            sa.Column("challenge_id", sa.Integer, sa.ForeignKey("challenges.id", ondelete="CASCADE")),
            sa.Column("agent", sa.String(64), nullable=False),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("evidence", sa.String(16), nullable=False),
            sa.Column("user_agent", sa.String(256), nullable=False),
            sa.Column("ip", sa.String(46)),
            sa.Column("first", sa.DateTime, nullable=False),
            sa.Column("last", sa.DateTime, nullable=False),
        )
        op.create_index("ix_flagprint_agents_account_id", "flagprint_agents", ["account_id"])
    if "flagprint_declarations" not in tables:
        op.create_table(
            "flagprint_declarations",
            sa.Column("account_id", sa.Integer, primary_key=True, autoincrement=False),
            sa.Column("level", sa.String(16), nullable=False),
            sa.Column("user_id", sa.Integer, nullable=False),
            sa.Column("date", sa.DateTime, nullable=False),
        )
    if "flagprint_questions" not in tables:
        op.create_table(
            "flagprint_questions",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("account_id", sa.Integer, nullable=False),
            sa.Column("challenge_id", sa.Integer, sa.ForeignKey("challenges.id", ondelete="CASCADE")),
            sa.Column("question", sa.Text, nullable=False),
            sa.Column("answer", sa.Text),
            sa.Column("closed", sa.Boolean, nullable=False),
            sa.Column("asked", sa.DateTime, nullable=False),
            sa.Column("answered", sa.DateTime),
        )
        op.create_index("ix_flagprint_questions_account_id", "flagprint_questions", ["account_id"])


def downgrade(op=None):
    op.drop_table("flagprint_questions")
    op.drop_table("flagprint_declarations")
    op.drop_table("flagprint_agents")
