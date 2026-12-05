"""Settings saved in the app: where they live, what wins, and that secrets stay put."""

import json
import os
import stat

import pytest
from fastapi.testclient import TestClient

from unlist import settings as S
from unlist.app.main import create_app

ORIGIN = {"origin": "http://testserver", "host": "testserver"}
ALL = [f.name for f in S.FIELDS]


@pytest.fixture
def clean_env(data_dir, monkeypatch):
    """No setting in the environment before the test, and none left there after it:
    saving puts values into os.environ directly, which monkeypatch does not undo."""
    before = {name: os.environ.get(name) for name in ALL}
    for name in ALL:
        os.environ.pop(name, None)
    monkeypatch.setattr(S, "_applied", {})
    yield data_dir
    for name, value in before.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


@pytest.fixture
def client(clean_env, monkeypatch):
    monkeypatch.setenv("UNLIST_NO_NOTIFY", "1")
    with TestClient(create_app(allowed_hosts=("testserver",))) as c:
        yield c


def test_save_writes_a_private_file_and_fills_the_environment(clean_env):
    changed = S.save({"UNLIST_SMTP_HOST": " smtp.example.com ", "UNLIST_SMTP_PORT": "587"})
    assert changed == ["UNLIST_SMTP_HOST", "UNLIST_SMTP_PORT"]
    p = clean_env / "settings.json"
    assert json.loads(p.read_text()) == {
        "UNLIST_SMTP_HOST": "smtp.example.com",
        "UNLIST_SMTP_PORT": "587",
    }
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert os.environ["UNLIST_SMTP_HOST"] == "smtp.example.com"
    assert not list(clean_env.glob(".settings-*"))  # no temporary file left behind


def test_the_environment_wins_over_a_saved_value(clean_env, monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "from-the-shell")
    S.save({"HIBP_API_KEY": "from-the-app"})
    assert os.environ["HIBP_API_KEY"] == "from-the-shell"
    state = {st.field.name: st for st in S.describe()}["HIBP_API_KEY"]
    assert state.overridden and state.is_set and state.value == ""


def test_blank_keeps_a_secret_and_removes_an_ordinary_value(clean_env):
    S.save({"UNLIST_SMTP_PASSWORD": "hunter2-app-pw", "UNLIST_FROM_NAME": "Jane Doe"})
    assert S.save({"UNLIST_SMTP_PASSWORD": "", "UNLIST_FROM_NAME": ""}) == ["UNLIST_FROM_NAME"]
    assert S.load() == {"UNLIST_SMTP_PASSWORD": "hunter2-app-pw"}
    assert "UNLIST_FROM_NAME" not in os.environ
    assert S.save({}, clear=["UNLIST_SMTP_PASSWORD"]) == ["UNLIST_SMTP_PASSWORD"]
    assert S.load() == {} and "UNLIST_SMTP_PASSWORD" not in os.environ


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("UNLIST_SMTP_PORT", "70000"),
        ("UNLIST_SMTP_PORT", "mail"),
        ("UNLIST_SEND_DAILY_CAP", "-1"),
        ("UNLIST_SMTP_USER", "not an address"),
        ("UNLIST_SMTP_HOST", "https://smtp.example.com/"),
        ("UNLIST_FROM_NAME", "Jane\nBcc: someone@example.com"),
        ("UNLIST_DATA_DIR", "/tmp/elsewhere"),
    ],
)
def test_bad_values_are_refused_and_nothing_is_written(clean_env, name, value):
    with pytest.raises(S.SettingsError):
        S.save({"UNLIST_SMTP_HOST": "smtp.example.com", name: value})
    assert not (clean_env / "settings.json").exists()
    assert "UNLIST_SMTP_HOST" not in os.environ


def test_a_damaged_file_is_treated_as_no_settings(clean_env):
    (clean_env / "settings.json").write_text("{not json", encoding="utf-8")
    assert S.load() == {}
    (clean_env / "settings.json").write_text('{"PATH": "/evil", "BRAVE_API_KEY": "k"}')
    assert S.load() == {"BRAVE_API_KEY": "k"}  # only known settings are ever loaded


def test_a_change_made_elsewhere_reaches_a_running_process(clean_env):
    S.save({"BRAVE_API_KEY": "first"})
    (clean_env / "settings.json").write_text('{"BRAVE_API_KEY": "second"}')
    S.apply_to_env()
    assert os.environ["BRAVE_API_KEY"] == "second"
    (clean_env / "settings.json").unlink()
    S.apply_to_env()
    assert "BRAVE_API_KEY" not in os.environ


def test_checks_say_what_is_missing_without_touching_the_network(clean_env):
    assert S.check_smtp() == (
        False,
        "Fill in the outgoing server, the mailbox address and the password first.",
    )
    assert S.check_imap()[0] is False
    assert S.check_hibp() == (False, "No Have I Been Pwned key is set.")
    S.save({"UNLIST_SMTP_HOST": "h", "UNLIST_SMTP_USER": "a@b.c", "UNLIST_SMTP_PASSWORD": "p"})
    os.environ["UNLIST_SMTP_PORT"] = "0"
    try:
        ok, detail = S.check_smtp()
    finally:
        del os.environ["UNLIST_SMTP_PORT"]
    assert not ok and "port" in detail


def test_smtp_check_signs_in_and_sends_nothing(clean_env, monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            calls.append(("connect", host, port))

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self, context=None):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user))

        def quit(self):
            calls.append(("quit",))

        def send_message(self, *a, **k):  # pragma: no cover - must never be reached
            raise AssertionError("the check must not send mail")

    import smtplib

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    S.save({
        "UNLIST_SMTP_HOST": "smtp.example.com",
        "UNLIST_SMTP_USER": "optouts@example.com",
        "UNLIST_SMTP_PASSWORD": "app-password",
    })  # fmt: skip
    ok, detail = S.check_smtp()
    assert ok and "Nothing was sent" in detail
    assert [c[0] for c in calls] == ["connect", "ehlo", "starttls", "ehlo", "login", "quit"]
    assert "app-password" not in detail


def test_settings_page_never_shows_a_saved_secret(client, clean_env):
    r = client.post(
        "/settings",
        data={
            "UNLIST_SMTP_HOST": "smtp.example.com",
            "UNLIST_SMTP_USER": "optouts@example.com",
            "UNLIST_SMTP_PASSWORD": "s3cret-app-password",
            "HIBP_API_KEY": "hibp-key-value",
        },
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert r.status_code == 303 and "Saved" in r.headers["location"]
    assert "s3cret" not in r.headers["location"]
    page = client.get("/settings").text
    assert "smtp.example.com" in page and "optouts@example.com" in page
    assert "s3cret-app-password" not in page and "hibp-key-value" not in page
    assert page.count("leave blank to keep the saved one") == 2
    # the audit log names what changed and holds no value
    audit = (clean_env / "audit.jsonl").read_text()
    assert "settings.saved" in audit and "UNLIST_SMTP_PASSWORD" in audit
    assert "s3cret-app-password" not in audit and "hibp-key-value" not in audit


def test_settings_page_refuses_bad_input_and_cross_site_posts(client, clean_env):
    r = client.post(
        "/settings", data={"UNLIST_SMTP_PORT": "99999"}, headers=ORIGIN, follow_redirects=False
    )
    assert "Nothing%20saved" in r.headers["location"]
    assert not (clean_env / "settings.json").exists()
    assert client.post("/settings", data={"BRAVE_API_KEY": "x"}).status_code == 403
    assert client.post("/settings/test/smtp").status_code == 403
    assert client.post("/settings/test/nope", headers=ORIGIN).status_code == 404


def test_settings_page_marks_values_set_outside_the_app(client, monkeypatch):
    monkeypatch.setenv("BRAVE_API_KEY", "from-dotenv")
    page = client.get("/settings").text
    assert "set outside the app" in page and "from-dotenv" not in page


def test_check_button_reports_through_the_page(client):
    r = client.post("/settings/test/hibp", headers=ORIGIN, follow_redirects=True)
    assert "Did not work: Have I Been Pwned key" in r.text


def test_status_names_where_a_credential_comes_from(clean_env, monkeypatch):
    from unlist.mcp import tools

    S.save({"BRAVE_API_KEY": "saved-key"})
    monkeypatch.setenv("HIBP_API_KEY", "shell-key")
    out = tools.status()
    assert "BRAVE_API_KEY: set (Settings page)" in out
    assert "HIBP_API_KEY: set (environment)" in out
    assert "LEAKCHECK_API_KEY: missing" in out
    assert "saved-key" not in out and "shell-key" not in out


def test_browser_check_reports_which_browser_and_cleans_up(clean_env, monkeypatch):
    from unlist.scanners.brokers import browser as B

    seen = {}

    class FakeSession:
        browser_name = "Google Chrome"

        def __init__(self, profile_dir=None, headless=False):
            seen["profile"], seen["headless"] = profile_dir, headless

        def start(self):
            page = type("P", (), {"goto": lambda s, u: None, "close": lambda s: None})()
            self._ctx = type("C", (), {"new_page": lambda s: page})()

        def close(self):
            seen["closed"] = True

    monkeypatch.setattr(B, "BrowserSession", FakeSession)
    ok, detail = S.check_browser()
    assert ok and detail.startswith("Google Chrome started and closed")
    assert seen["headless"] is True and seen["closed"] is True
    assert not seen["profile"].exists()  # the throwaway profile is gone
    assert str(clean_env) not in str(seen["profile"])  # and was never the real one

    def unavailable(self):
        raise B.BrowserUnavailable("could not start a browser. Install Google Chrome")

    monkeypatch.setattr(FakeSession, "start", unavailable)
    assert S.check_browser() == (False, "could not start a browser. Install Google Chrome")


def test_doctor_lists_each_check_and_fails_when_one_does(clean_env, monkeypatch):
    from click.testing import CliRunner

    from unlist.cli import main as cli

    monkeypatch.setattr(S, "check_browser", lambda: (True, "Google Chrome started and closed."))
    r = CliRunner().invoke(cli, ["doctor"])
    assert r.exit_code == 0, r.output
    for name in ("data folder", "catalog", "audit log", "browser"):
        assert f"ok    {name}:" in r.output
    assert "mailbox" not in r.output
    monkeypatch.setattr(S, "check_browser", lambda: (False, "Install Google Chrome"))
    r = CliRunner().invoke(cli, ["doctor", "--mailbox"])
    assert r.exit_code == 1 and "FAIL  browser: Install Google Chrome" in r.output
    assert "FAIL  mailbox, sending:" in r.output
    r = CliRunner().invoke(cli, ["doctor", "--no-browser"])
    assert r.exit_code == 0 and "browser" not in r.output
