"""Download access rules, download log, file tracing, sharing cases, the AI trap, automation signals and the webhook."""
import datetime
import io
import json
import re
import time
import zipfile

from CTFd.models import Challenges, Solves, Tracking, Users, db
from CTFd.plugins.flagprint import evidence, notify
from CTFd.plugins.flagprint.flags import decoy_for, flag_for
from CTFd.plugins.flagprint.models import BaitEvent, Download, PersonalChallenge, ShareEvent, SubmissionClient
from CTFd.utils import set_config
from CTFd.utils.security.auth import generate_user_token
from tests.flagprint.test_flagprint import SAMPLE, _attempt, _create, _nonce, _upload
from tests.helpers import create_ctfd, destroy_ctfd, gen_team, login_as_user, register_user


def _file_challenge(admin, **extra):
    data = {"delivery": "replace", "upload_source": _upload("note.txt", b"x " + SAMPLE.encode()), **extra}
    return _create(admin, **data).get_json()["data"]["id"]


def _players(app, *names):
    for name in names:
        register_user(app, name=name, email=f"{name}@example.com")
    return [login_as_user(app, name=name) for name in names]


def _trace(admin, data, name="leak.bin"):
    form = {"nonce": _nonce(admin), "file": (io.BytesIO(data), name)}
    r = admin.post("/admin/flagprint/trace", data=form, content_type="multipart/form-data")
    return " ".join(re.sub(r"<[^>]+>", "", r.get_data(as_text=True)).split())


def _settings(admin, **form):
    form = {"nonce": _nonce(admin), "action": "save", "fast_seconds": "60", **form}
    return admin.post("/admin/flagprint/settings", data=form, follow_redirects=True).get_data(as_text=True)


def test_downloads_follow_ctfd_access_rules():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        challenge_id = _file_challenge(admin)
        (alice,) = _players(app, "alice")
        url = f"/download/{challenge_id}"
        assert alice.get(url).status_code == 200

        set_config("challenge_visibility", "admins")
        assert alice.get(url).status_code == 403
        assert admin.get(url).status_code == 200
        set_config("challenge_visibility", "private")

        set_config("start", int(time.time()) - 1000)
        set_config("end", int(time.time()) - 10)
        assert alice.get(url).status_code == 403
        set_config("view_after_ctf", "true")
        assert alice.get(url).status_code == 200
    destroy_ctfd(app)


def test_scheduled_challenges_are_not_downloadable_early():
    if not hasattr(Challenges, "scheduled_at"):
        return  # CTFd up to 3.8.9 has no scheduled releases
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        future = (datetime.datetime.utcnow() + datetime.timedelta(days=1)).isoformat()
        r = _create(admin, delivery="replace", upload_source=_upload("n.txt", SAMPLE.encode()), scheduled_at=future + "Z")
        assert r.status_code == 200, r.get_json()
        challenge_id = r.get_json()["data"]["id"]
        (alice,) = _players(app, "alice")
        assert alice.get(f"/download/{challenge_id}").status_code == 404
        assert admin.patch(f"/api/v1/challenges/{challenge_id}", json={"scheduled_at": None}).status_code == 200
        assert alice.get(f"/download/{challenge_id}").status_code == 200
    destroy_ctfd(app)


def test_downloads_are_logged_once_per_copy_and_a_leaked_file_is_traced():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        challenge_id = _file_challenge(admin)
        alice, bob = _players(app, "alice", "bob")
        leaked = alice.get(f"/download/{challenge_id}").data
        alice.get(f"/download/{challenge_id}")
        admin.get(f"/download/{challenge_id}")
        row = Download.query.one()  # repeats raise the count; admins are not logged
        assert (row.user_id, row.count) == (2, 2)

        assert "Exact copy downloaded by alice" in _trace(admin, leaked)

        # Edited, or quoted in a chat export: the exact match is gone, the flag inside still names her.
        page = _trace(admin, b"edited " + leaked)
        assert "Exact copy" not in page and "Contains the flag of alice" in page
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("dir/a.txt", leaked)
            z.writestr("dir/b.txt", decoy_for(PersonalChallenge.query.get(challenge_id), 3))
        page = _trace(admin, archive.getvalue())
        assert "Contains the flag of alice" in page and "in dir/a.txt" in page
        assert "Contains the decoy of bob" in page
        assert "No match" in _trace(admin, b"nothing to see " + SAMPLE.encode())

        # The log outlives a regeneration, so an old copy is still traceable.
        admin.post(f"/admin/flagprint/flags/{challenge_id}/regenerate", json={"all": True})
        page = _trace(admin, leaked)
        assert "Exact copy downloaded by alice" in page and "Contains the old flag of alice" in page

        r = bob.post("/admin/flagprint/trace", data={"nonce": _nonce(bob)})
        assert r.status_code in (302, 403) and "/admin" not in (r.location or "").split("?")[0]
        admin.delete(f"/api/v1/challenges/{challenge_id}", json={})
        assert Download.query.count() == 0
    destroy_ctfd(app)


def test_trace_survives_damaged_and_oversized_zips(monkeypatch):
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("bomb", b"0" * 5_000_000)
            z.writestr("later", b"1" * 100)
        monkeypatch.setattr(evidence, "MAX_TRACE_BYTES", 1000)
        sizes = [len(content) for name, content in evidence._contents(archive.getvalue()) if name]
        assert sizes == [1000]  # stops at the cap instead of unpacking everything
        damaged = bytearray(archive.getvalue())
        damaged[40:60] = b"\xff" * 20
        list(evidence._contents(bytes(damaged)))
    destroy_ctfd(app)


def test_cases_show_context_and_export_is_safe_for_spreadsheets():
    app = create_ctfd(enable_plugins=True, user_mode="teams")
    with app.app_context():
        admin = login_as_user(app, name="admin")
        first, second = _file_challenge(admin, name="first"), _file_challenge(admin, name="second")
        red = gen_team(app.db, name="red", email="red@example.com", member_count=1)
        evil = gen_team(app.db, name="=HYPERLINK(1)", email="evil@example.com", member_count=1)
        red_id, evil_id = red.id, evil.id
        red_name, evil_name = red.members[0].name, evil.members[0].name
        flags = {(c, t): flag_for(PersonalChallenge.query.get(c), t) for c in (first, second) for t in (red_id, evil_id)}
        red_client, evil_client = login_as_user(app, name=red_name), login_as_user(app, name=evil_name)

        assert _attempt(red_client, first, flags[first, red_id])["status"] == "correct"
        _attempt(evil_client, first, flags[first, red_id])
        evil_client.get(f"/download/{second}")
        _attempt(evil_client, second, flags[second, red_id])
        _attempt(evil_client, second, flags[second, red_id])

        case, = evidence.cases()
        assert (case["submitter"], case["owner"], case["attempts"], case["mutual"]) == (evil_id, red_id, 3, False)
        assert [c["own_file"] for c in case["challenges"]] == [False, True]
        assert case["challenges"][0]["after_owner"] is not None and case["challenges"][1]["after_owner"] is None
        assert case["shared_ips"] == ["127.0.0.1"]
        _attempt(red_client, second, flags[second, evil_id])
        assert all(c["mutual"] for c in evidence.cases())

        # Before recording began there is no download row to find, so nothing is claimed.
        set_config(evidence.SINCE_KEY, (datetime.datetime.utcnow() + datetime.timedelta(days=1)).isoformat())
        assert evidence.cases()[0]["challenges"][0]["own_file"] is None

        page = admin.get("/admin/flagprint?section=cases").get_data(as_text=True)
        assert "both ways" in page and "had own file" not in page
        export = admin.get("/admin/flagprint/evidence.csv")
        assert export.mimetype == "text/csv" and "'=HYPERLINK(1)" in export.get_data(as_text=True)
        assert red_client.get("/admin/flagprint/evidence.csv").status_code in (302, 403)
    destroy_ctfd(app)


def test_decoy_reveals_nothing_when_the_template_has_no_wrapper():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        for template, prefix in (("S3CR3T_{team}", "flag{"), ("{team}", "flag{"), ("ctf{s3cr3t_{team}}", "ctf{")):
            decoy = decoy_for(PersonalChallenge(id=1, flag_template=template), 2)
            assert decoy.startswith(prefix) and "s3cr3t" not in decoy.lower()
    destroy_ctfd(app)


def test_damaged_zip_members_use_up_the_unpacking_budget(monkeypatch):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
        for i in range(20):
            z.writestr(f"{i}.txt", f"member{i:02d}" + "a" * 90_000)
    data = archive.getvalue()
    for i in range(20):
        data = data.replace(f"member{i:02d}".encode(), b"MEMBERxx")  # wrong checksums
    monkeypatch.setattr(evidence, "MAX_TRACE_BYTES", 100_000)
    opened = []
    real = zipfile.ZipFile.open
    monkeypatch.setattr(zipfile.ZipFile, "open", lambda self, info, *a, **k: opened.append(info) or real(self, info, *a, **k))
    assert len(list(evidence._contents(data))) == 1 and len(opened) <= 2


def test_ai_trap_is_off_by_default_then_catches_its_decoy():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        challenge_id = _create(admin).get_json()["data"]["id"]
        alice, bob = _players(app, "alice", "bob")
        challenge = PersonalChallenge.query.get(challenge_id)
        decoy, bob_decoy, admin_decoy = (decoy_for(challenge, i) for i in (2, 3, 1))
        assert decoy != bob_decoy and decoy.startswith("flag{") and "r3v_m3" not in decoy  # reveals nothing of the flag

        def detail(client):
            return client.get(f"/api/v1/challenges/{challenge_id}").get_json()["data"]

        assert decoy not in json.dumps(detail(alice))
        assert "must contain" in _settings(admin, trap="on", trap_note="no token here")
        assert not evidence.trap_enabled()
        _settings(admin, trap="on", trap_note="")

        data = detail(alice)
        assert decoy in data["description"] and decoy in data["view"] and bob_decoy not in json.dumps(data)
        assert 'aria-hidden="true"' in data["view"]  # screen readers skip it
        assert "flag{" not in data["description"].replace(decoy, "")
        assert admin_decoy not in json.dumps(detail(admin))
        assert PersonalChallenge.query.get(challenge_id).description == "find it"  # never written to the challenge

        result = _attempt(alice, challenge_id, decoy)
        assert (result["status"], result["message"]) == ("incorrect", "Incorrect")
        _attempt(bob, challenge_id, decoy)  # someone else's decoy still counts, with its owner
        assert [(e.submitter_account_id, e.owner_account_id) for e in BaitEvent.query.all()] == [(2, 2), (3, 2)]
        assert ShareEvent.query.count() == 0 and Solves.query.count() == 0

        page = admin.get("/admin/flagprint?section=automation").get_data(as_text=True)
        assert "decoy of alice" in page and "nothing here proves how a challenge was solved" in page
        assert _attempt(alice, challenge_id, flag_for(PersonalChallenge.query.get(challenge_id), 2))["status"] == "correct"

        # Agents often solve first and send the decoy afterwards, when CTFd no longer calls fail().
        BaitEvent.query.delete()
        assert _attempt(alice, challenge_id, "wrong")["status"] == "already_solved"
        assert BaitEvent.query.count() == 0
        result = _attempt(alice, challenge_id, decoy)
        assert (result["status"], result["message"]) == ("already_solved", "Incorrect but you already solved this")
        assert [(e.submitter_account_id, e.owner_account_id) for e in BaitEvent.query.all()] == [(2, 2)]
    destroy_ctfd(app)


def test_token_and_script_submissions_are_recorded_on_any_challenge_type():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        admin = login_as_user(app, name="admin")
        standard = admin.post("/api/v1/challenges", json={
            "name": "std", "category": "x", "description": "x", "value": 1, "type": "standard"}).get_json()["data"]["id"]
        (alice,) = _players(app, "alice")
        browser = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"}
        body = {"challenge_id": standard, "submission": "nope"}
        assert alice.post("/api/v1/challenges/attempt", json=body, headers=browser).status_code == 200
        assert evidence.automation() == []  # a person in a browser

        token = generate_user_token(Users.query.filter_by(name="alice").first()).value
        with app.test_client() as bot:
            headers = {"Authorization": f"Token {token}", "User-Agent": "python-requests/2.32"}
            assert bot.post("/api/v1/challenges/attempt", json=body, headers=headers).status_code == 200
        assert SubmissionClient.query.count() == 2
        row, = evidence.automation()
        assert (row["account_id"], row["token"], row["script"], row["leads"]) == (2, 1, 1, 2)
        assert row["agents"] == ["python-requests/2.32"]
    destroy_ctfd(app)


def test_fast_solves_and_bursts():
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        now = datetime.datetime.utcnow()
        for i in range(1, 6):
            db.session.add(Challenges(id=i, name=f"c{i}", category="x", description="", value=1))
        for i in range(2, 8):
            db.session.add(Users(id=i, name=f"u{i}", email=f"u{i}@x.co", password="x"))
        db.session.commit()

        def solve(user, challenge, after, start=now):
            db.session.add(Tracking(type="challenges.open", user_id=user, target=challenge, ip="1.1.1.1", date=start))
            db.session.add(Solves(user_id=user, challenge_id=challenge, ip="1.1.1.1", provided="x",
                                  date=start + datetime.timedelta(seconds=after)))

        for challenge in range(2, 6):
            solve(2, challenge, 10)  # four quick solves at once
        for user in range(2, 7):
            solve(user, 1, 5)  # everyone is quick here, so it says nothing
        solve(7, 2, 3000)
        db.session.commit()
        rows = {r["account_id"]: r for r in evidence.automation()}
        assert set(rows) == {2}
        assert rows[2]["burst"] == 5 and {f["name"] for f in rows[2]["fast"]} == {"c2", "c3", "c4", "c5"}
    destroy_ctfd(app)


def test_webhook_sends_once_per_copied_flag_without_the_flag(monkeypatch):
    app = create_ctfd(enable_plugins=True)
    with app.app_context():
        sent = []

        class Now:  # run the background send in place
            def __init__(self, target, daemon):
                self.start = target

        class Reply:
            status_code = 204

        def fake_post(url, json, timeout, allow_redirects):
            assert allow_redirects is False
            sent.append(json)
            return Reply()

        monkeypatch.setattr(notify.threading, "Thread", Now)
        monkeypatch.setattr(notify.requests, "post", fake_post)
        admin = login_as_user(app, name="admin")
        challenge_id = _create(admin).get_json()["data"]["id"]
        alice, bob = _players(app, "alice", "bob")
        challenge = PersonalChallenge.query.get(challenge_id)
        alice_flag, decoy = flag_for(challenge, 2), decoy_for(challenge, 3)
        _attempt(bob, challenge_id, alice_flag)
        assert sent == []  # nothing configured

        secret = "https://discord.com/api/webhooks/1/s3cr3t"
        assert "https://" in _settings(admin, webhook="http://example.com/x") and notify.webhook_host() is None
        page = _settings(admin, webhook=secret)
        assert "discord.com" in page and "s3cr3t" not in page
        ShareEvent.query.delete()
        db.session.commit()
        _attempt(bob, challenge_id, alice_flag)
        _attempt(bob, challenge_id, alice_flag)
        _attempt(bob, challenge_id, decoy)
        assert len(sent) == 2  # one share, one decoy
        assert "bob" in sent[0]["content"] and "alice" in sent[0]["content"] and alice_flag not in str(sent)
        assert sent[0]["allowed_mentions"] == {"parse": []}

        _settings(admin)  # an empty field keeps the saved address
        assert notify.webhook_host() == "discord.com"
        _settings(admin, remove_webhook="on")
        assert notify.webhook_host() is None
    destroy_ctfd(app)


def test_webhook_text_neutralises_player_names():
    discord = notify.payload("https://discord.com/api/webhooks/1/x", ["Team ", "[x](https://evil.example)", "."])
    assert "](" not in discord["content"]
    slack = notify.payload("https://hooks.slack.com/services/x", ["Team ", "<!channel>", "."])
    assert slack == {"text": "Team &lt;!channel&gt;."}
    assert not notify.valid_url("http://a.example/x") and not notify.valid_url("https://u:p@a.example/x")
