"""Evidence tables: file downloads, submission clients and decoy-flag submissions."""
import sqlalchemy as sa

from CTFd.plugins.migrations import get_all_tables

revision = "fp2_evidence"
down_revision = "fp1_initial"
branch_labels = None
depends_on = None


def _challenge():
    return sa.Column("challenge_id", sa.Integer, sa.ForeignKey("challenges.id", ondelete="CASCADE"), nullable=False)


def _user():
    return sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)


def upgrade(op=None):
    tables = get_all_tables(op)
    if "flagprint_downloads" not in tables:
        op.create_table(
            "flagprint_downloads",
            sa.Column("id", sa.Integer, primary_key=True),
            _challenge(),
            _user(),
            sa.Column("account_id", sa.Integer, nullable=False),
            sa.Column("ip", sa.String(46), nullable=False),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("count", sa.Integer, nullable=False),
            sa.Column("first", sa.DateTime, nullable=False),
            sa.Column("last", sa.DateTime, nullable=False),
            sa.UniqueConstraint("challenge_id", "user_id", "ip", "sha256", name="uq_flagprint_download"),
        )
        op.create_index("ix_flagprint_downloads_account_id", "flagprint_downloads", ["account_id"])
        op.create_index("ix_flagprint_downloads_sha256", "flagprint_downloads", ["sha256"])
    if "flagprint_clients" not in tables:
        op.create_table(
            "flagprint_clients",
            sa.Column("id", sa.Integer, primary_key=True),
            _challenge(),
            _user(),
            sa.Column("account_id", sa.Integer, nullable=False),
            sa.Column("via_token", sa.Boolean, nullable=False),
            sa.Column("user_agent", sa.String(256), nullable=False),
            sa.Column("correct", sa.Boolean, nullable=False),
            sa.Column("date", sa.DateTime, nullable=False),
        )
        op.create_index("ix_flagprint_clients_account_id", "flagprint_clients", ["account_id"])
    if "flagprint_bait" not in tables:
        op.create_table(
            "flagprint_bait",
            sa.Column("id", sa.Integer, primary_key=True),
            _challenge(),
            _user(),
            sa.Column("submitter_account_id", sa.Integer, nullable=False),
            sa.Column("owner_account_id", sa.Integer, nullable=False),
            sa.Column("provided", sa.Text, nullable=False),
            sa.Column("ip", sa.String(46)),
            sa.Column("user_agent", sa.String(256), nullable=False),
            sa.Column("date", sa.DateTime, nullable=False),
        )
        op.create_index("ix_flagprint_bait_submitter_account_id", "flagprint_bait", ["submitter_account_id"])


def downgrade(op=None):
    op.drop_table("flagprint_bait")
    op.drop_table("flagprint_clients")
    op.drop_table("flagprint_downloads")
