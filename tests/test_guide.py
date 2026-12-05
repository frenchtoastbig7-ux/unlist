"""The getting-started checklist is worked out from the database, not remembered."""

from datetime import date

import pytest
from fastapi.testclient import TestClient

from unlist.app import guide
from unlist.app.main import create_app
from unlist.subjects import Consent, Identifier, Subject, SubjectRepo

TODAY = date(2026, 11, 22)
MAILBOX = ("UNLIST_SMTP_HOST", "UNLIST_SMTP_USER", "UNLIST_SMTP_PASSWORD")


@pytest.fixture(autouse=True)
def no_mailbox(monkeypatch):
    for name in MAILBOX:
        monkeypatch.delenv(name, raising=False)


def done(conn) -> dict[str, bool]:
    return {s.key: s.done for s in guide.steps(conn, TODAY)}


def add_subject(conn, identifiers=(), consent=True):
    SubjectRepo(conn).add(
        Subject(
            id="me",
            label="Jane Doe",
            residency_state="CA",
            consent=Consent(
                holder="Jane",
                instrument="self-declaration: my own data",
                granted=date(2026, 1, 1),
                expires=date(2027, 1, 1),
            )
            if consent
            else None,
            identifiers=[Identifier(subject_id="me", kind=k, value=v) for k, v in identifiers],
        )
    )
    conn.commit()


def test_an_empty_install_starts_at_the_first_step(conn):
    items = guide.steps(conn, TODAY)
    assert not any(s.done for s in items)
    n_done, total, nxt = guide.summary(items)
    assert (n_done, total, nxt.key) == (0, 9, "subject")
    assert nxt.href == "/subjects/new"


def test_steps_follow_the_data(conn, monkeypatch):
    add_subject(conn, [("name", "Jane Q Doe")], consent=False)
    state = done(conn)
    assert state["subject"] and not state["consent"] and not state["identifiers"]
    missing = next(s for s in guide.steps(conn, TODAY) if s.key == "identifiers").note
    assert "address or phone" in missing and "email" in missing and "name" not in missing

    conn.execute("DELETE FROM subjects")
    add_subject(conn, [("name", "Jane Q Doe"), ("email", "j@example.com"), ("phone", "5105550100")])
    state = done(conn)
    assert state["consent"] and state["identifiers"] and not state["breaches"]

    # a scan that never finished does not count
    conn.execute("INSERT INTO scan_runs (subject_id, kind, started_at) VALUES ('me','breaches','t')")
    assert not done(conn)["breaches"]
    conn.execute("UPDATE scan_runs SET finished_at='t'")
    conn.execute(
        "INSERT INTO scan_runs (subject_id, kind, started_at, finished_at) "
        "VALUES ('me','brokers','t','t')"
    )
    state = done(conn)
    assert state["breaches"] and state["brokers"] and state["review"]  # nothing to review

    assert not state["mailbox"]
    for name in MAILBOX:
        monkeypatch.setenv(name, "x@example.com")
    assert done(conn)["mailbox"]


def test_consent_that_has_run_out_reopens_the_step(conn):
    add_subject(conn, [("name", "Jane Q Doe")])
    assert {s.key: s.done for s in guide.steps(conn, date(2027, 6, 1))}["consent"] is False


def test_overview_shows_the_guide_until_everything_is_done(data_dir, conn, monkeypatch):
    monkeypatch.setenv("UNLIST_NO_NOTIFY", "1")
    with TestClient(create_app(allowed_hosts=("testserver",))) as client:
        page = client.get("/").text
        assert "Getting started" in page and "0 of 9 done" in page
        assert 'href="/subjects/new"><button class="small">Add a subject' in page
        monkeypatch.setattr(
            guide, "steps", lambda c, today=None: [guide.Step("x", "t", "w", "/", "a", done=True)]
        )
        assert "Getting started" not in client.get("/").text


def test_about_page_and_its_documents(data_dir, monkeypatch):
    monkeypatch.setenv("UNLIST_NO_NOTIFY", "1")
    with TestClient(create_app(allowed_hosts=("testserver",))) as client:
        page = client.get("/about").text
        assert "An Edge Labs product" in page and "© 2026 Sovereign Edge Inc." in page
        assert "Nothing goes to Edge Labs or Sovereign Edge Inc." in page
        for key in ("privacy", "terms", "security", "changelog", "licence", "sources"):
            assert f'href="/about/{key}"' in page, key
            assert client.get(f"/about/{key}").status_code == 200, key
        assert "MIT License" in client.get("/about/licence").text
        assert client.get("/about/nope").status_code == 404
        assert client.get("/about/..%2f..%2fpyproject.toml").status_code == 404
