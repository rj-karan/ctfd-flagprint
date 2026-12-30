"""Optional webhook: tells the organizers' chat when a flag is shared or a decoy is submitted."""
import re
import threading
from urllib.parse import urlsplit

import requests
from flask import current_app

from CTFd.utils import get_config

WEBHOOK_KEY = "flagprint_webhook"
TIMEOUT = 5


def valid_url(url):
    try:
        parts = urlsplit(url)
        return parts.scheme == "https" and bool(parts.hostname) and "@" not in parts.netloc
    except ValueError:
        return False


def webhook_host():
    """The configured host only. The full URL is a credential, so it is never shown again."""
    url = get_config(WEBHOOK_KEY)
    return urlsplit(url).hostname if url else None


def payload(url, parts):
    """`parts` alternates fixed text and player-chosen names; names are neutralised for the target chat."""
    host = (urlsplit(url).hostname or "").lower()
    if host in ("discord.com", "discordapp.com") or host.endswith((".discord.com", ".discordapp.com")):
        text = "".join(re.sub(r"([\\`*_~|>\[\]()#<:@/-])", r"\\\1", p) if i % 2 else p for i, p in enumerate(parts))
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}  # a team called @everyone pings nobody
    text = "".join(
        p.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") if i % 2 else p for i, p in enumerate(parts))
    return {"text": text[:1900]}


def post(url, parts):
    """Send now. Returns None, or a short error without the URL (request exceptions quote it in full)."""
    try:
        response = requests.post(url, json=payload(url, parts), timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as error:
        return type(error).__name__
    return None if 200 <= response.status_code < 300 else f"HTTP {response.status_code}"


def send(parts):
    """Send in the background, so a slow or dead webhook never delays a player's submission."""
    url = get_config(WEBHOOK_KEY)
    if not url:
        return
    logger = current_app.logger

    def work():
        error = post(url, parts)
        if error:
            logger.warning("Flagprint webhook failed: %s", error)

    threading.Thread(target=work, daemon=True).start()
