"""Naming AI agents, the private trap link, invented flags, AI declarations and questions to teams."""
import base64
import datetime
import re
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from CTFd.models import Users, db
from CTFd.plugins.flagprint import agents, evidence, fairplay
from CTFd.plugins.flagprint.flags import decoy_for, flag_for, link_code, regenerate
from CTFd.plugins.flagprint.models import AgentSighting, AiDeclaration, PersonalChallenge, Question
from CTFd.utils import set_config
from CTFd.utils.security.auth import generate_user_token
from tests.flagprint.test_evidence import _players, _settings
from tests.flagprint.test_flagprint import _attempt, _create, _nonce
from tests.helpers import create_ctfd, destroy_ctfd, login_as_user

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
MANUS = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Manus-User/1.0"


@pytest.fixture(autouse=True)
def fresh():
    evidence._recent.clear()
    agents._directories.clear()


class Operator:
    """An agent operator: a key directory and a signer, written from RFC 9421 rather than from agents.py."""

    def __init__(self, monkeypatch, fail=False):
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.fetched = []

        class Reply:
            status_code = 500 if fail else 200
            content = b"{}"

            @staticmethod
            def json():
                return {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1",
                                  "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode()}]}

        def get(url, timeout, allow_redirects):
            assert allow_redirects is False
            self.fetched.append(url)
            return Reply()

        monkeypatch.setattr(agents.requests, "get", get)

    def headers(self, origin="https://api.manus.im", authority="localhost", created=None, tag="web-bot-auth", path=None):
        created = created or int(time.time())
        items, lines = '"@authority" "signature-agent"', [f'"@authority": {authority}', f'"signature-agent": "{origin}"']
        if path:
            items += ' "@path"'
            lines.append(f'"@path": {path}')
        params = f'({items});created={created};expires={created + 60};keyid="k1";alg="ed25519";tag="{tag}"'
        base = "\n".join(lines + [f'"@signature-params": {params}'])
        signature = base64.b64encode(self.key.sign(base.encode())).decode()
        return {"Signature-Agent": f'"{origin}"', "Signature-Input": f"sig1={params}", "Signature": f"sig1=:{signature}:"}


def test_user_agents_are_named():
    names = {
        MANUS: ("Manus", "ai"),
        "Claude-User (claude-code/2.1.328; +https://support.anthropic.com/)": ("Claude Code", "ai"),
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)": ("Claude", "ai"),
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot": ("ChatGPT", "ai"),
        "GoogleAgent-URLContext": ("Gemini", "ai"),
        "ctfd-mcp-server/1.0.0": ("CTFd MCP server", "ctfd-bot"),
        "ctfd-mcp/1.0": ("CTFd MCP server", "ctfd-bot"),
        "ctfd-dashboard-harness/1.0": ("ctfsolver", "ctfd-bot"),
        "curl/8.7.1": ("Script", "tool"),
        "python-httpx/0.28": ("Script", "tool"),
        FIREFOX: (None, None),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0": (None, None),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15": (None, None),
    }
    for user_agent, expected in names.items():
        assert agents.identify(user_agent) == expected, user_agent


def test_rfc9421_ed25519_vector():
    """The published test signature from RFC 9421 appendix B.2.6: the base and key handling match the standard."""
    from flask import Flask, request

    key = base64.urlsafe_b64decode("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs=")
    value = '("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"'
    signature = "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
    headers = {"Date": "Tue, 20 Apr 2021 02:07:55 GMT", "Content-Type": "application/json"}
    with Flask("x").test_request_context("/foo?param=Value&Pet=dog", method="POST", data='{"hello": "world"}', base_url="http://example.com", headers=headers):
        lines = [f'"{n}"{p}: {agents._value(request, n, p)}' for n, p in agents._COMPONENT.findall(value[1:value.index(")")])]
        lines.append(f'"@signature-params": {value}')
        agents.Ed25519PublicKey.from_public_bytes(key).verify(base64.b64decode(signature), "\n".join(lines).encode())


def test_signed_agent_is_proven_and_forgeries_are_not(monkeypatch):
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        operator = Operator(monkeypatch)
        (alice,) = _players(app, "alice")

        def visit(headers, path="/challenges"):
            evidence._recent.clear()
            AgentSighting.query.delete()
            alice.get(path, headers={"User-Agent": MANUS, **headers})
            return [(s.agent, s.evidence) for s in AgentSighting.query.all()]

        assert visit(operator.headers()) == [("Manus", "signed")]
        assert visit(operator.headers(path="/challenges")) == [("Manus", "signed")]
        assert operator.fetched == ["https://api.manus.im/.well-known/http-message-signatures-directory"]  # cached

        evidence._recent.clear()
        alice.get("/challenges", headers={"User-Agent": MANUS})  # unsigned too: listed once, as verified
        assert [s.evidence for s in evidence.automation()[0]["seen"]] == ["signed"] and AgentSighting.query.count() == 2

        claimed = [("Manus", "declared")]
        assert visit({}) == claimed
        assert visit(operator.headers(authority="other-ctf.example")) == claimed  # signed for another site
        assert visit(operator.headers(created=int(time.time()) - 3600)) == claimed  # expired
        assert visit(operator.headers(tag="something-else")) == claimed
        assert visit(operator.headers(path="/teams")) == claimed
        broken = operator.headers()
        broken["Signature"] = "sig1=:" + base64.b64encode(b"0" * 64).decode() + ":"
        assert visit(broken) == claimed
        for junk in ("", "sig1=", 'sig1=("@authority"', "sig1=();created=x", '(((("', "sig1=(\"nope\");created=1;expires=99999999999"):
            assert visit({**operator.headers(), "Signature-Input": junk}) == claimed

        # A header can never make the server connect somewhere of its choosing.
        operator.fetched.clear()
        assert visit(operator.headers(origin="https://169.254.169.254")) == claimed
        assert operator.fetched == []
    destroy_ctfd(app)


def test_unreachable_key_directory_is_not_retried_every_request(monkeypatch):
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        operator = Operator(monkeypatch, fail=True)
        (alice,) = _players(app, "alice")
        for _ in range(3):
            evidence._recent.clear()
            assert alice.get("/challenges", headers={"User-Agent": MANUS, **operator.headers()}).status_code == 200
        assert len(operator.fetched) == 1 and AgentSighting.query.one().evidence == "declared"
    destroy_ctfd(app)


def test_ordinary_requests_and_admins_leave_no_sighting():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        (alice,) = _players(app, "alice")
        alice.get("/challenges", headers={"User-Agent": FIREFOX})
        alice.get("/challenges", headers={"User-Agent": "python-requests/2.32"})  # a script, not an agent
        admin.get("/challenges", headers={"User-Agent": MANUS})
        app.test_client().get("/", headers={"User-Agent": MANUS})
        assert AgentSighting.query.count() == 0

        token = generate_user_token(Users.query.filter_by(name="alice").first()).value
        bot = {"Authorization": f"Token {token}", "User-Agent": "ctfd-mcp-server/1.0.0", "Content-Type": "application/json"}
        with app.test_client() as client:
            for _ in range(5):
                assert client.get("/api/v1/challenges", headers=bot).status_code == 200
        row = AgentSighting.query.one()
        assert (row.account_id, row.agent, row.kind, row.evidence) == (2, "CTFd MCP server", "ctfd-bot", "declared")
    destroy_ctfd(app)


def test_private_link_names_the_ai_that_opens_it():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        challenge_id = _create(admin).get_json()["data"]["id"]
        alice, bob = _players(app, "alice", "bob")
        path = f"/challenge-notes/{challenge_id}/2/{link_code(challenge_id, 2)}"
        assert app.test_client().get(path).status_code == 404  # trap off
        _settings(admin, trap="on", trap_note="")

        text = alice.get(f"/api/v1/challenges/{challenge_id}").get_json()["data"]["description"]
        assert re.search(r"https?://\S+?(/challenge-notes/\S+)", text).group(1) == path

        def fetch(user_agent, url=path):
            evidence._recent.clear()
            return app.test_client().get(url, headers={"User-Agent": user_agent})

        for url in (path[:-1] + ("0" if path[-1] != "0" else "1"), path.replace("/2/", "/3/"), path.replace(f"/{challenge_id}/", "/99/")):
            assert fetch("ChatGPT-User/1.0", url).status_code == 404
        fetch("Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)")
        assert AgentSighting.query.count() == 0  # a link preview is not an AI

        response = fetch("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot")
        assert decoy_for(PersonalChallenge.query.get(challenge_id), 2) in response.get_data(as_text=True)
        assert "noindex" in response.headers["X-Robots-Tag"] and response.mimetype == "text/plain"
        fetch("ChatGPT-User/1.0")
        fetch(FIREFOX)
        assert [(s.account_id, s.agent, s.kind) for s in AgentSighting.query.order_by(AgentSighting.id)] == [
            (2, "ChatGPT", "ai"), (2, "A browser", "browser")]

        page = admin.get("/admin/flagprint?section=automation").get_data(as_text=True)
        assert "ChatGPT" in page and "opened trap link" in page
        assert "ChatGPT (link)" in admin.get("/admin/flagprint/evidence.csv").get_data(as_text=True)
    destroy_ctfd(app)


def test_invented_flags_are_counted_but_misread_ones_are_not():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        challenge_id = _create(admin).get_json()["data"]["id"]
        alice, bob = _players(app, "alice", "bob")
        challenge = PersonalChallenge.query.get(challenge_id)
        own, other = flag_for(challenge, 2), flag_for(challenge, 3)
        typo = own[:-2] + ("0" if own[-2] != "0" else "1") + "}"
        for submission in ("flag{r3v_m3_deadbeef1337}", typo, other, "flag{something_else}", "nope"):
            assert _attempt(alice, challenge_id, submission)["status"] == "incorrect"
        assert evidence._invented_flags([PersonalChallenge.query.get(challenge_id)])[2] == 1
        page = admin.get("/admin/flagprint?section=automation")
        assert page.status_code == 200 and "alice" in page.get_data(as_text=True)

        regenerate(challenge_id, [2])  # a misread new flag is not an invention either
        new = flag_for(PersonalChallenge.query.get(challenge_id), 2)
        assert new != own
        _attempt(alice, challenge_id, new[:-2] + ("0" if new[-2] != "0" else "1") + "}")
        assert evidence._invented_flags([PersonalChallenge.query.get(challenge_id)])[2] == 1
    destroy_ctfd(app)


def test_declarations_are_compared_with_what_was_seen():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        alice, bob = _players(app, "alice", "bob")
        assert alice.get("/fair-play").status_code == 404 and "/fair-play" not in alice.get("/challenges").get_data(as_text=True)
        _settings(admin, fairplay="on")
        assert "/fair-play" in alice.get("/challenges").get_data(as_text=True)

        def declare(client, level):
            return client.post("/fair-play", data={"nonce": _nonce(client), "action": "declare", "level": level},
                               follow_redirects=True).get_data(as_text=True)

        assert "Saved." in declare(alice, "agents") and "Saved." in declare(alice, "none")
        assert "Choose one" in declare(bob, "<script>")
        assert [(d.account_id, d.level) for d in AiDeclaration.query.all()] == [(2, "none")]
        assert "Declared AI use" not in bob.get("/fair-play").get_data(as_text=True)  # private until made public
        _settings(admin, fairplay="on", fairplay_public="on")
        assert "Declared AI use" in bob.get("/fair-play").get_data(as_text=True)

        assert "differs from declaration" not in admin.get("/admin/flagprint?section=automation").get_data(as_text=True)
        alice.get("/challenges", headers={"User-Agent": MANUS})
        assert "differs from declaration" in admin.get("/admin/flagprint?section=automation").get_data(as_text=True)

        set_config("end", int(time.time()) - 5)
        assert "event is over" in declare(alice, "agents") and AiDeclaration.query.one().level == "none"
    destroy_ctfd(app)


def test_questions_reach_only_the_team_they_were_asked_of():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        challenge_id = _create(admin).get_json()["data"]["id"]
        alice, bob = _players(app, "alice", "bob")

        def manage(client=admin, **form):
            return client.post("/admin/flagprint/questions", data={"nonce": _nonce(client), **form})

        assert "How did you" not in admin.get("/admin/flagprint?section=questions&account_id=2").get_data(as_text=True)
        manage(action="ask", account_id="99", question="x")
        manage(bob, action="ask", account_id="2", question="x")
        assert Question.query.count() == 0
        manage(action="ask", account_id="2", challenge_id=str(challenge_id), question="How did you <b>solve</b> it?")
        question_id = Question.query.one().id

        page = alice.get("/fair-play").get_data(as_text=True)  # reachable although declarations are off
        assert "&lt;b&gt;solve" in page and "How do you use AI" not in page
        assert bob.get("/fair-play").status_code == 404

        def answer(client, text):
            client.post("/fair-play", data={"nonce": _nonce(client), "action": "answer", "question_id": question_id, "answer": text})
            return Question.query.one().answer

        assert answer(bob, "stolen") is None
        assert answer(alice, "x" * (fairplay.MAX_ANSWER + 1)) is None
        assert answer(alice, "\U0001f600" * 17000) is None  # fewer characters, but more bytes than MariaDB's TEXT holds
        assert answer(alice, "I looked at <script>") == "I looked at <script>"
        shown = admin.get("/admin/flagprint?section=questions").get_data(as_text=True)
        assert "I looked at &lt;script&gt;" in shown and "answered" in shown
        manage(action="close", question_id=str(question_id))
        assert answer(alice, "changed later") == "I looked at <script>"

        form = admin.get("/admin/flagprint?section=questions&account_id=3").get_data(as_text=True)
        assert re.search(r'<option value="3" selected', form)
        form = admin.get("/admin/flagprint?section=questions&account_id=99").get_data(as_text=True)
        assert not re.search(r'<option value="\d+" selected', form)

        # A new account that gets a deleted account's id must not see its questions or declaration.
        fairplay.declare(2, 2, "none")
        Users.query.filter_by(id=2).update({"created": datetime.datetime.utcnow() + datetime.timedelta(seconds=1)})
        db.session.commit()
        assert fairplay.questions_for(2) == [] and 2 not in fairplay.declarations()
        assert fairplay.answer(2, question_id, "x") == "That question is closed."
    destroy_ctfd(app)
