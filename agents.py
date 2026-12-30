"""Which AI agent sent a request: verified signatures (Web Bot Auth, RFC 9421) and self-declared user agents.

Agents that drive a player's own browser (Claude in Chrome, Comet, Manus Browser Operator) send that browser's
ordinary headers. Nothing here can see them, so "nothing found" never means "no AI"."""
import base64
import hashlib
import json
import re
import time
from urllib.parse import quote, urlsplit

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

AI, BOT, TOOL = "ai", "ctfd-bot", "tool"

# First match wins, so specific names come before general ones.
USER_AGENTS = [(name, kind, re.compile(pattern, re.I)) for name, kind, pattern in (
    ("Manus", AI, r"Manus-User"),
    ("Claude Code", AI, r"claude-code/|claude-cli/"),
    ("Claude", AI, r"Claude-User|Claude-Agent|ClaudeBot|Claude-SearchBot"),
    ("ChatGPT", AI, r"ChatGPT-User|OAI-SearchBot|GPTBot|ChatGPT-Agent"),
    ("Gemini", AI, r"GoogleAgent|Google-Agent|Gemini-CLI|GeminiCLI"),
    ("Perplexity", AI, r"Perplexity-User|PerplexityBot"),
    ("Mistral", AI, r"MistralAI-User"),
    ("Meta AI", AI, r"meta-externalfetcher|meta-webindexer|meta-externalagent"),
    ("DuckDuckGo AI", AI, r"DuckAssistBot"),
    ("OpenCode", AI, r"\bopencode\b"),
    ("Cursor", AI, r"\bCursor/"),
    ("GitHub Copilot", AI, r"GitHubCopilot"),
    # CTFd clients made for AI agents; names taken from their source code.
    ("CTFd MCP server", BOT, r"ctfd-mcp"),
    ("ctfsolver", BOT, r"ctfsolver|ctfd-dashboard-harness"),
    ("Automated browser", TOOL, r"HeadlessChrome|PhantomJS|playwright|puppeteer|selenium"),
    ("Script", TOOL, r"python|aiohttp|httpx|curl|wget|go-http-client|\bnode\b|node-fetch|axios|undici|okhttp|java/|"
                     r"\bruby|perl|powershell|libwww"),
)]
# Chat apps and crawlers fetch any link somebody pastes; that says nothing about AI.
LINK_PREVIEW = re.compile(r"Discordbot|Slackbot|Slack-ImgProxy|TelegramBot|WhatsApp|Twitterbot|facebookexternalhit|"
                          r"LinkedInBot|SkypeUriPreview|Googlebot|bingbot|Applebot", re.I)

# Only these key directories are ever fetched: a request header never chooses where the server connects.
SIGNERS = {
    "https://api.manus.im": "Manus",
    "https://chatgpt.com": "ChatGPT",
    "https://agent.bot.goog": "Gemini",
    "https://assistbot.duckduckgo.com": "DuckDuckGo AI",
    "https://www.browserbase.com": "Browserbase",
    "https://muse.ai": "Meta AI",
}
DIRECTORY = "/.well-known/http-message-signatures-directory"
KEY_CACHE_SECONDS = 3600
KEY_RETRY_SECONDS = 300
MAX_LIFETIME = 24 * 3600
CLOCK_SKEW = 60

_NAME = r"[a-z*][a-z0-9_.*-]*"
_INPUT = re.compile(
    rf'(?:^|,)\s*({_NAME})=(\((?:[^()"]|"[^"]*")*\)((?:;\s*{_NAME}(?:=(?:"[^"]*"|[^;,"\s]+))?)*))')
_COMPONENT = re.compile(rf'"([^"]+)"((?:;{_NAME}(?:="[^"]*")?)*)')
_PARAM = re.compile(rf';\s*({_NAME})=(?:"([^"]*)"|([^;,"\s]+))')
_directories = {}  # origin -> (expires, {keyid: public key bytes})


def identify(user_agent):
    """(name, kind) from the user agent, or (None, None) for an ordinary browser."""
    for name, kind, pattern in USER_AGENTS:
        if pattern.search(user_agent or ""):
            return name, kind
    return None, None


def claimed_signer(request):
    """The trusted operator named by Signature-Agent, as (origin, name). Plain and dictionary forms both occur."""
    for value in re.findall(r'"([^"]*)"', request.headers.get("Signature-Agent", "")):
        origin = value.rstrip("/").lower()
        if origin in SIGNERS:
            return origin, SIGNERS[origin]
    return None, None


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _seconds(value):
    return value / 1000 if value > 10 ** 11 else value  # some directories publish milliseconds


def _parse_directory(document, now):
    keys = {}
    for key in document.get("keys", []):
        if key.get("kty") != "OKP" or key.get("crv") != "Ed25519" or not isinstance(key.get("x"), str):
            continue
        if _seconds(key.get("nbf", 0)) > now or _seconds(key.get("exp", now + 1)) <= now:
            continue
        raw = base64.urlsafe_b64decode(key["x"] + "=" * (-len(key["x"]) % 4))
        # RFC 7638 thumbprint, which is what keyid should be; some operators use their own kid.
        canonical = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": key["x"]}, separators=(",", ":"))
        keys[_b64url(hashlib.sha256(canonical.encode()).digest())] = raw
        if isinstance(key.get("kid"), str):
            keys[key["kid"]] = raw
    return keys


def _keys(origin):
    now = time.time()
    cached = _directories.get(origin)
    if cached and cached[0] > now:
        return cached[1]
    try:
        response = requests.get(origin + DIRECTORY, timeout=3, allow_redirects=False)
        if response.status_code != 200 or len(response.content) > 65536:
            raise ValueError
        keys, lifetime = _parse_directory(response.json(), now), KEY_CACHE_SECONDS
    except (requests.RequestException, ValueError, TypeError, AttributeError):
        keys, lifetime = (cached[1] if cached else {}), KEY_RETRY_SECONDS
    _directories[origin] = (now + lifetime, keys)
    return keys


def _raw_path(request):
    """The path as sent. Flask decodes it, and the signature covers the original bytes."""
    raw = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI")
    if raw:
        return urlsplit(raw).path if raw.startswith("http") else raw.split("?", 1)[0]
    return quote(request.script_root + request.path, safe="/:@!$&'()*+,;=~-._")


def _value(request, name, params):
    """A covered component's value, or None if this verifier does not support it."""
    if name.startswith("@"):
        if params:
            return None
        host = request.host.lower()
        authority = host[:-4] if host.endswith(":443") and request.scheme == "https" else host
        return {"@authority": authority, "@method": request.method, "@path": _raw_path(request),
                "@scheme": request.scheme, "@query": "?" + request.query_string.decode("latin-1")}.get(name)
    header = request.headers.get(name)
    if header is None:
        return None
    if not params:
        return header.strip()
    key = re.fullmatch(rf';key="({_NAME})"', params)
    member = key and re.search(rf'(?:^|,)\s*{re.escape(key.group(1))}=("[^"]*")', header)
    return member.group(1) if member else None


def verified(request, origin):
    """True if a current web-bot-auth signature on this request checks out against the operator's published key."""
    now = time.time()
    for label, value, tail in _INPUT.findall(request.headers.get("Signature-Input", "")):
        params = {name: quoted or token for name, quoted, token in _PARAM.findall(tail)}
        try:
            created, expires = int(params["created"]), int(params["expires"])
        except (KeyError, ValueError):
            continue
        if params.get("tag") != "web-bot-auth" or created > now + CLOCK_SKEW or expires <= now or \
                expires - created > MAX_LIFETIME:
            continue
        lines, names = [], set()
        for name, component_params in _COMPONENT.findall(value[1:value.index(")")]):
            content = _value(request, name, component_params)
            if content is None:
                break
            names.add(name)
            lines.append(f'"{name}"{component_params}: {content}')
        else:
            signature = re.search(rf"(?:^|,)\s*{re.escape(label)}=:([A-Za-z0-9+/=]+):", request.headers.get("Signature", ""))
            key = _keys(origin).get(params.get("keyid", ""))
            if "@authority" not in names or not signature or not key:  # without @authority it could be from another site
                continue
            lines.append(f'"@signature-params": {value}')
            try:
                Ed25519PublicKey.from_public_bytes(key).verify(
                    base64.b64decode(signature.group(1)), "\n".join(lines).encode())
                return True
            except (InvalidSignature, ValueError):
                continue
    return False
