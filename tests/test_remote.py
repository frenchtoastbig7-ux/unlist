"""Remote access: a second port that only paired devices get through, and that cannot
reach the things that belong to the computer itself."""

import datetime as dt
import json
import urllib.error
import urllib.request

import pytest
from fastapi.testclient import TestClient

from unlist.app import remote
from unlist.app.main import create_app
from unlist.core import timeutil
from unlist.db import open_db

HOST = "my-mac.example-tailnet.ts.net"
BASE = f"https://{HOST}"
SAME = {"origin": BASE}
LOCAL = {"origin": "http://testserver", "host": "testserver"}


@pytest.fixture
def app(data_dir, monkeypatch):
    monkeypatch.setenv("UNLIST_NO_NOTIFY", "1")
    monkeypatch.delenv("UNLIST_REMOTE_HOST", raising=False)
    monkeypatch.delenv("UNLIST_REMOTE_PORT", raising=False)
    return create_app(allowed_hosts=("testserver",))


@pytest.fixture
def gate(app):
    """The dashboard as a paired device's browser sees it."""
    with TestClient(remote.RemoteGate(app, {HOST}), base_url=BASE, follow_redirects=False) as c:
        yield c


def new_code(data_dir) -> str:
    conn = open_db()
    try:
        return remote.new_pairing_code(conn)
    finally:
        conn.close()


def pair(gate, data_dir, name="Test phone") -> str:
    r = gate.post("/pair", data={"code": remote.format_code(new_code(data_dir)), "name": name})
    assert r.status_code == 303 and r.headers["location"] == "/"
    return gate.cookies[remote.COOKIE]


def test_an_unpaired_visitor_gets_the_pairing_page_and_nothing_else(gate, data_dir):
    for path in ("/", "/findings", "/requests", "/audit", "/evidence/1/raw", "/settings"):
        r = gate.get(path)
        assert (r.status_code, r.headers.get("location")) == (303, "/pair"), path
    r = gate.get("/api/summary")
    assert r.status_code == 401 and r.json() == {"error": "not paired"}
    r = gate.post("/subjects", data={"id": "x", "label": "x"}, headers=SAME)
    assert r.status_code == 303 and open_db().execute("SELECT COUNT(*) FROM subjects").fetchone()[0] == 0
    page = gate.get("/pair")
    assert page.status_code == 200 and "Pairing code" in page.text
    assert page.headers["cache-control"] == "no-store" and page.headers["x-frame-options"] == "DENY"
    assert gate.get("/static/style.css").status_code == 200  # the pairing page's stylesheet


def test_the_gate_answers_only_to_the_private_name(app, data_dir):
    with TestClient(remote.RemoteGate(app, {HOST}), base_url="https://evil.example") as c:
        assert c.get("/pair").status_code == 400
    with TestClient(remote.RemoteGate(app, {HOST}), base_url="http://localhost") as c:
        assert c.get("/").status_code == 400
    with TestClient(remote.RemoteGate(app, set()), base_url=BASE) as c:  # remote access off
        assert c.get("/pair").status_code == 400


def test_pairing_gives_a_device_a_token_and_the_dashboard(gate, data_dir):
    token = pair(gate, data_dir, name="  Spencer's   Pixel  ")
    conn = open_db()
    row = conn.execute("SELECT * FROM devices").fetchone()
    assert row["name"] == "Spencer's Pixel"
    assert row["token_hash"] != token and token not in json.dumps(dict(row))  # only a hash is kept
    assert conn.execute("SELECT COUNT(*) FROM pairing").fetchone()[0] == 0  # the code is spent
    page = gate.get("/")
    assert page.status_code == 200 and "Where your data is exposed" in page.text
    assert "Private link" in page.text and "Spencer&#39;s Pixel" in page.text
    assert 'href="/settings"' not in page.text
    audit = (data_dir / "audit.jsonl").read_text()
    assert "remote.device_paired" in audit and token not in audit


def test_the_cookie_is_locked_down(gate, data_dir):
    r = gate.post("/pair", data={"code": new_code(data_dir), "name": "Phone"})
    cookie = r.headers["set-cookie"]
    for part in ("HttpOnly", "SameSite=Lax", "Secure", "Path=/"):
        assert part in cookie, part


def test_a_code_works_once_and_dies_after_five_wrong_guesses(gate, data_dir):
    code = new_code(data_dir)
    assert gate.post("/pair", data={"code": code, "name": "A"}).status_code == 303
    gate.cookies.clear()
    assert gate.post("/pair", data={"code": code, "name": "B"}).status_code == 403  # spent

    code = new_code(data_dir)
    for _ in range(remote.MAX_FAILURES):
        r = gate.post("/pair", data={"code": "AAAA-AAAA", "name": "guess"})
        assert r.status_code == 403 and "did not work" in r.text
    assert gate.post("/pair", data={"code": code, "name": "late"}).status_code == 403  # locked out
    assert open_db().execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1


def test_a_code_expires(gate, data_dir, monkeypatch):
    code = new_code(data_dir)
    later = timeutil.utcnow() + dt.timedelta(minutes=remote.CODE_MINUTES + 1)
    monkeypatch.setattr(timeutil, "_clock", lambda: later)
    assert gate.post("/pair", data={"code": code, "name": "late"}).status_code == 403
    assert gate.get("/pair", headers={"accept": "application/json"}).json()["pairing_open"] is False


def test_a_paired_device_cannot_reach_what_belongs_to_the_computer(gate, data_dir):
    pair(gate, data_dir)
    for method, path in (
        ("get", "/settings"),
        ("post", "/settings"),
        ("post", "/settings/test/smtp"),
        ("post", "/devices/pair"),
        ("post", "/devices/1/remove"),
        ("post", "/monitor/daily"),
        ("post", "/requests/1/form-open"),
    ):
        r = getattr(gate, method)(path, headers=SAME)
        assert r.status_code == 403 and "Only on the computer itself" in r.text, path
    assert not (data_dir / "settings.json").exists()
    assert open_db().execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1


def test_a_paired_device_can_work_and_cross_site_posts_are_still_refused(gate, data_dir):
    pair(gate, data_dir)
    r = gate.post("/subjects", data={"id": "me", "label": "Jane Doe"})
    assert r.status_code == 403  # no Origin: the same rule as on the computer itself
    r = gate.post("/subjects", data={"id": "me", "label": "Jane Doe"}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    r = gate.post("/subjects", data={"id": "me", "label": "Jane Doe"}, headers=SAME)
    assert r.status_code == 303
    assert open_db().execute("SELECT label FROM subjects").fetchone()[0] == "Jane Doe"


def test_companion_apps_pair_and_poll_with_json(gate, data_dir):
    info = gate.get("/pair", headers={"accept": "application/json"}).json()
    assert info["app"] == "unlist" and info["pairing_open"] is False
    code = new_code(data_dir)
    r = gate.post("/pair", json={"code": code, "name": "iPhone"}, headers={"accept": "application/json"})
    token = r.json()["token"]
    gate.cookies.clear()
    r = gate.get("/api/summary", headers={"authorization": f"Bearer {token}"})
    body = r.json()
    assert r.status_code == 200 and body["device"] == "iPhone" and body["subjects"] == []
    assert set(body["counts"]) >= {"listings_to_review", "requests_to_approve", "reappeared"}
    assert gate.get("/api/summary", headers={"authorization": "Bearer wrong"}).status_code == 401
    assert gate.get("/api/other", headers={"authorization": f"Bearer {token}"}).status_code == 404


def test_removing_a_device_locks_it_out(gate, data_dir):
    pair(gate, data_dir)
    assert gate.get("/").status_code == 200
    conn = open_db()
    assert remote.revoke(conn, 1) and not remote.revoke(conn, 1)
    assert gate.get("/").headers["location"] == "/pair"
    assert remote.list_devices(conn) == []


def test_the_local_port_is_unchanged_and_cannot_be_talked_into_remote(app, data_dir, monkeypatch):
    monkeypatch.setenv("UNLIST_REMOTE_HOST", HOST)
    with TestClient(app) as local:
        assert local.get("/", headers={"host": "testserver"}).status_code == 200
        # the private name means nothing on the local port
        assert local.get("/", headers={"host": HOST}).status_code == 400
        # nor do headers that pretend to be the gate or a proxy
        r = local.get("/", headers={"host": HOST, "x-forwarded-host": HOST, "unlist.remote": "1"})
        assert r.status_code == 400
        assert local.get("/pair", headers={"host": "testserver"}).status_code == 404
        assert local.get("/api/summary", headers={"host": "testserver"}).status_code == 404
        page = local.get("/", headers={"host": "testserver"}).text
        assert "Local only" in page and 'href="/settings"' in page


def test_pairing_from_the_settings_page_shows_the_code_once_and_never_in_a_url(app, data_dir, monkeypatch):
    with TestClient(app, follow_redirects=False) as local:
        r = local.post("/devices/pair", headers=LOCAL)
        assert r.status_code == 303 and "Set%20the%20private%20address" in r.headers["location"]
        monkeypatch.setenv("UNLIST_REMOTE_HOST", HOST)
        monkeypatch.setattr(remote, "ensure_listener", lambda app: {})
        assert local.post("/devices/pair").status_code == 403  # cross-site
        r = local.post("/devices/pair", headers=LOCAL)
        assert r.status_code == 200 and "location" not in r.headers
        import re

        shown = re.search(r'<b class="mono">([A-Z0-9]{4}-[A-Z0-9]{4})</b>', r.text)
        assert shown, "the code is on the page that answered the click"
        code = remote.normalise_code(shown.group(1))
        assert remote.redeem(open_db(), code, "Phone")
        assert code not in (data_dir / "audit.jsonl").read_text()
        page = local.get("/settings", headers={"host": "testserver"}).text
        assert "Phone" in page and code not in page and remote.format_code(code) not in page
        r = local.post("/devices/1/remove", headers=LOCAL)
        assert "Device%20removed" in r.headers["location"]


def test_the_listener_stays_off_until_a_private_address_is_set(app, data_dir, monkeypatch):
    import socket

    assert remote.ensure_listener(app)["on"] is False
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setenv("UNLIST_REMOTE_HOST", HOST)
    monkeypatch.setenv("UNLIST_REMOTE_PORT", str(port))
    state = remote.ensure_listener(app)
    try:
        assert state["on"] and state["port"] == port
        assert remote.ensure_listener(app) is state  # calling again starts nothing new
        for _ in range(100):
            if state["server"].started:
                break
            import time

            time.sleep(0.05)
        # reached directly, without the private name, it says nothing
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5)
        assert err.value.code == 400
        req = urllib.request.Request(f"http://127.0.0.1:{port}/pair", headers={"Host": HOST})
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200 and b"Pairing code" in r.read()
    finally:
        remote.stop_listener(app)
    assert state["on"] is False


def test_a_busy_port_is_reported_not_fought_over(app, data_dir, monkeypatch):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        monkeypatch.setenv("UNLIST_REMOTE_HOST", HOST)
        monkeypatch.setenv("UNLIST_REMOTE_PORT", str(s.getsockname()[1]))
        state = remote.ensure_listener(app)
        assert state["on"] is False and "in use" in state["error"]
