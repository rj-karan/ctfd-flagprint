import datetime
import json

from CTFd.models import Challenges, db

TEAM_CODE_TOKEN = "{team}"
TEAM_CODE_LENGTH = 12
# A realistic team code (lowercase hex, like real ones) for the test run of generate.py on save.
TEST_TEAM_CODE = "0123456789ab"
DELIVERY_MODES = ("flag", "replace", "script", "variants")


class PersonalChallenge(Challenges):
    """A challenge whose flag differs per account (team in teams mode, user in users mode)."""

    __tablename__ = "flagprint_challenges"
    __mapper_args__ = {"polymorphic_identity": "classic"}
    id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"), primary_key=True)
    # e.g. "flag{st3g0_l0v3s_y0u_{team}}"; {team} becomes the account's 12-hex code
    flag_template = db.Column("personal_flag_template", db.String(255), nullable=False, default="")
    # flag: flag only (service challenges) | replace: swap the sample flag inside the uploaded file
    # script: run the author's generate.py per account | variants: fixed answers, one variant per account
    delivery = db.Column("personal_delivery", db.String(16), nullable=False, default="flag")
    filename = db.Column("personal_filename", db.String(255))
    variants_json = db.Column("personal_variants", db.Text)

    @property
    def sample_flag(self):
        return (self.flag_template or "").replace(TEAM_CODE_TOKEN, "X" * TEAM_CODE_LENGTH)

    @property
    def variants(self):
        try:
            value = json.loads(self.variants_json or "[]")
        except ValueError:
            return []
        return [v for v in value if isinstance(v, dict) and str(v.get("answer", "")).strip()]


class ShareEvent(db.Model):
    """A submission of a flag (or variant answer) that was issued to a different account."""

    __tablename__ = "flagprint_events"
    id = db.Column(db.Integer, primary_key=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    submitter_account_id = db.Column(db.Integer, nullable=False, index=True)
    owner_account_id = db.Column(db.Integer, index=True)
    variant = db.Column(db.Integer)
    provided = db.Column(db.Text, nullable=False)
    ip = db.Column(db.String(46))
    date = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow, index=True)

    challenge = db.relationship("Challenges", foreign_keys=[challenge_id], lazy="joined")
    user = db.relationship("Users", foreign_keys=[user_id], lazy="joined")


class ShameEntry(db.Model):
    """A Hall of Shame listing: added automatically from a share event, or by an admin."""

    __tablename__ = "flagprint_shame"
    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, nullable=False, index=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="SET NULL"))
    reason = db.Column(db.String(300), nullable=False)
    source = db.Column(db.String(16), nullable=False, default="manual")  # auto | manual
    visible = db.Column(db.Boolean, nullable=False, default=True)
    date = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow, index=True)


class FlagRotation(db.Model):
    """How many times an account's flag for a challenge has been regenerated (0 = never)."""

    __tablename__ = "flagprint_rotations"
    __table_args__ = (db.UniqueConstraint("challenge_id", "account_id", name="uq_flagprint_rotation"),)
    id = db.Column(db.Integer, primary_key=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id = db.Column(db.Integer, nullable=False)
    version = db.Column(db.Integer, nullable=False, default=0)
    date = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)


# Tables added after 1.1 are new tables, never new columns: CTFd skips plugin migrations on SQLite
# and only creates missing tables there, so a new column would break existing SQLite installs.


class Download(db.Model):
    """One row per distinct (challenge, player, IP, file content); repeats raise `count`."""

    __tablename__ = "flagprint_downloads"
    __table_args__ = (
        db.UniqueConstraint("challenge_id", "user_id", "ip", "sha256", name="uq_flagprint_download"),
    )
    id = db.Column(db.Integer, primary_key=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    account_id = db.Column(db.Integer, nullable=False, index=True)
    ip = db.Column(db.String(46), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    count = db.Column(db.Integer, nullable=False, default=1)
    first = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)
    last = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)

    challenge = db.relationship("Challenges", foreign_keys=[challenge_id], lazy="joined")
    user = db.relationship("Users", foreign_keys=[user_id], lazy="joined")


class SubmissionClient(db.Model):
    """What sent a submission (any challenge type): browser session or API token, and its user agent."""

    __tablename__ = "flagprint_clients"
    id = db.Column(db.Integer, primary_key=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    account_id = db.Column(db.Integer, nullable=False, index=True)
    via_token = db.Column(db.Boolean, nullable=False, default=False)
    user_agent = db.Column(db.String(256), nullable=False, default="")
    correct = db.Column(db.Boolean, nullable=False, default=False)
    date = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)


class BaitEvent(db.Model):
    """A decoy flag was submitted. No challenge has it as an answer; only the AI trap or a planted file shows it."""

    __tablename__ = "flagprint_bait"
    id = db.Column(db.Integer, primary_key=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    submitter_account_id = db.Column(db.Integer, nullable=False, index=True)
    owner_account_id = db.Column(db.Integer, nullable=False)  # whose decoy it was; usually the submitter's own
    provided = db.Column(db.Text, nullable=False)
    ip = db.Column(db.String(46))
    user_agent = db.Column(db.String(256), nullable=False, default="")
    date = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)

    challenge = db.relationship("Challenges", foreign_keys=[challenge_id], lazy="joined")
    user = db.relationship("Users", foreign_keys=[user_id], lazy="joined")


class AgentSighting(db.Model):
    """An AI agent or CTFd bot recognised on an account's requests, or on the account's private trap link."""

    __tablename__ = "flagprint_agents"
    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"))  # empty: link opened without login
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"))  # set for link visits
    agent = db.Column(db.String(64), nullable=False)
    kind = db.Column(db.String(16), nullable=False)  # ai | ctfd-bot | tool | browser
    evidence = db.Column(db.String(16), nullable=False)  # signed | link | declared
    user_agent = db.Column(db.String(256), nullable=False, default="")
    ip = db.Column(db.String(46))
    first = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)
    last = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)

    challenge = db.relationship("Challenges", foreign_keys=[challenge_id], lazy="joined")
    user = db.relationship("Users", foreign_keys=[user_id], lazy="joined")


class AiDeclaration(db.Model):
    """What a team or user says about its own AI use."""

    __tablename__ = "flagprint_declarations"
    account_id = db.Column(db.Integer, primary_key=True, autoincrement=False)
    level = db.Column(db.String(16), nullable=False)
    user_id = db.Column(db.Integer, nullable=False)
    date = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)


class Question(db.Model):
    """Organizers asking a team how it solved something, and the team's answer."""

    __tablename__ = "flagprint_questions"
    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, nullable=False, index=True)
    challenge_id = db.Column(db.Integer, db.ForeignKey("challenges.id", ondelete="CASCADE"))
    question = db.Column(db.Text, nullable=False)
    answer = db.Column(db.Text)
    closed = db.Column(db.Boolean, nullable=False, default=False)
    asked = db.Column(db.DateTime, nullable=False, default=datetime.datetime.utcnow)
    answered = db.Column(db.DateTime)

    challenge = db.relationship("Challenges", foreign_keys=[challenge_id], lazy="joined")
