"""The players' fair play page: declare AI use and answer the organizers' questions."""
import datetime

from CTFd.models import db
from CTFd.utils import get_config
from CTFd.utils.dates import ctf_ended
from CTFd.utils.modes import get_model

from .models import AiDeclaration, Question

ENABLED_KEY = "flagprint_fairplay_enabled"
PUBLIC_KEY = "flagprint_fairplay_public"
ROUTE = "fair-play"
MAX_ANSWER = 20000
MAX_ANSWER_BYTES = 65535  # MariaDB's TEXT
LEVELS = {
    "none": ("No AI", "Nobody used AI on challenges."),
    "assisted": ("AI-assisted", "People solved the challenges and used AI for help along the way."),
    "agents": ("AI agents", "AI agents solved challenges, fully or mostly on their own."),
}
DEFAULT_QUESTION = (
    "Please explain in your own words how you solved this: what you noticed first, what you tried that did not work, "
    "and how you got the flag. Screenshots or scripts can be linked."
)


def enabled():
    return bool(get_config(ENABLED_KEY, default=False))


def public():
    return bool(get_config(PUBLIC_KEY, default=False))


def level_name(level):
    return LEVELS[level][0] if level in LEVELS else None


def _of_current_accounts(model, date):
    """SQLite reuses the id of a deleted account; rows older than the account belong to the previous one."""
    account = get_model()
    return model.query.join(account, account.id == model.account_id).filter(date >= account.created)


def declarations():
    return {row.account_id: row for row in _of_current_accounts(AiDeclaration, AiDeclaration.date).all()}


def declare(account_id, user_id, level):
    """Returns an error message, or None. Closed after the event, so a label can't be changed once results are in."""
    if level not in LEVELS:
        return "Choose one of the options."
    if ctf_ended():
        return "The event is over, so this can no longer be changed."
    row = AiDeclaration.query.filter_by(account_id=account_id).first()
    if row is None:
        row = AiDeclaration(account_id=account_id)
        db.session.add(row)
    row.level, row.user_id, row.date = level, user_id, datetime.datetime.utcnow()
    db.session.commit()
    return None


def questions_for(account_id):
    return _of_current_accounts(Question, Question.asked).filter(
        Question.account_id == account_id).order_by(Question.id.desc()).all()


def answer(account_id, question_id, text):
    question = next((q for q in questions_for(account_id) if q.id == question_id), None)
    if question is None or question.closed:
        return "That question is closed."
    if not text or len(text) > MAX_ANSWER or len(text.encode()) > MAX_ANSWER_BYTES:
        return f"Write an answer of up to {MAX_ANSWER:,} characters."
    question.answer, question.answered = text, datetime.datetime.utcnow()
    db.session.commit()
    return None
