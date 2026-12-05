"""The first-run checklist on the Overview: what to do next, worked out from what is
already in the database. It asks nothing and stores nothing; a step is done when the
data says so, and the list disappears once every step is."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import date

from unlist.requests.engine import SENT_STATES
from unlist.subjects import ConsentError, Subject, SubjectRepo


@dataclass(frozen=True)
class Step:
    key: str
    title: str
    why: str
    href: str
    action: str
    done: bool
    note: str = ""  # what the data shows, when that helps


def _count(conn: sqlite3.Connection, sql: str, *args: object) -> int:
    return int(conn.execute(sql, args).fetchone()[0])


def _consent_ok(s: Subject, today: date) -> bool:
    if s.consent is None:
        return False
    try:
        s.consent.check(today)
    except ConsentError:
        return False
    return True


def _mailbox_ready() -> bool:
    from unlist.requests.mailer import SmtpSettings

    try:
        return SmtpSettings.from_env() is not None
    except ValueError:
        return False


def steps(conn: sqlite3.Connection, today: date | None = None) -> list[Step]:
    today = today or date.today()
    subjects = SubjectRepo(conn).list()
    first = subjects[0] if subjects else None
    home = f"/subjects/{first.id}" if first else "/subjects/new"

    kinds = {i.kind for s in subjects for i in s.identifiers}
    has_who = "name" in kinds
    has_where = bool(kinds & {"address", "phone"})
    has_account = bool(kinds & {"email", "username"})

    scanned = {
        row[0]
        for row in conn.execute("SELECT DISTINCT kind FROM scan_runs WHERE finished_at IS NOT NULL")
    }
    candidates = _count(conn, "SELECT COUNT(*) FROM findings WHERE status='candidate'") + _count(
        conn, "SELECT COUNT(*) FROM exposures WHERE status='candidate'"
    )
    drafted = _count(conn, "SELECT COUNT(*) FROM requests WHERE state IN ('drafted','approved')")
    marks = ",".join("?" * len(SENT_STATES))
    sent = _count(
        conn,
        f"SELECT COUNT(*) FROM requests WHERE sent_at IS NOT NULL OR state IN ({marks})",
        *SENT_STATES,
    ) + _count(conn, "SELECT COUNT(*) FROM requests WHERE closed_at IS NOT NULL")
    removed = _count(conn, "SELECT COUNT(*) FROM findings WHERE status='removed'")
    monitored = _count(conn, "SELECT COUNT(*) FROM jobs WHERE last_run IS NOT NULL")

    missing = [
        label
        for ok, label in (
            (has_who, "your name"),
            (has_where, "an address or phone number"),
            (has_account, "an email address"),
        )
        if not ok
    ]
    return [
        Step(
            "subject",
            "Add yourself",
            "Scans look only for the person you describe.",
            "/subjects/new",
            "Add a subject",
            done=bool(subjects),
        ),
        Step(
            "consent",
            "Record consent",
            "Every scan and request checks it first. For your own data it is one line: "
            "a self-declaration with an end date.",
            home,
            "Record consent",
            done=any(_consent_ok(s, today) for s in subjects),
        ),
        Step(
            "identifiers",
            "Add what to look for",
            "People-search sites index by name and place; breach sources by email. "
            "Past addresses and old emails are worth adding.",
            home,
            "Add identifiers",
            done=bool(subjects) and not missing,
            note=("Still missing: " + ", ".join(missing) + ".") if subjects and missing else "",
        ),
        Step(
            "breaches",
            "Scan breaches",
            "Free and quick. Shows which leaks hold your email, and what each one exposed.",
            home,
            "Scan breaches",
            done="breaches" in scanned,
        ),
        Step(
            "brokers",
            "Scan people-search sites",
            "The slow one: it searches each site that sells profiles for your name, phone "
            "and address. A browser window may open; solve any check it shows yourself.",
            home,
            "Scan people-search sites",
            done="brokers" in scanned,
        ),
        Step(
            "review",
            "Confirm which listings are yours",
            "Everything found is a candidate until you say so. Nothing is requested for a "
            "listing you have not confirmed.",
            "/findings?status=candidate",
            "Review candidates",
            done="brokers" in scanned and candidates == 0,
            note=f"{candidates} waiting." if candidates else "",
        ),
        Step(
            "mailbox",
            "Set up the opt-out mailbox",
            "Removal emails go out from a mailbox made for the job, and replies come back "
            "to it. Never your main account.",
            "/settings#mailbox",
            "Open Settings",
            done=_mailbox_ready(),
        ),
        Step(
            "requests",
            "Draft, approve and send removal requests",
            "Drafts are written for you under the right law. Nothing leaves until you approve it.",
            "/requests",
            "Open Requests",
            done=sent > 0,
            note=f"{drafted} drafted or approved, not yet sent." if drafted and not sent else "",
        ),
        Step(
            "monitor",
            "Keep watching",
            "Listings come back. A daily check re-verifies removals, chases deadlines and "
            "reads replies.",
            "/monitor",
            "Open Monitor",
            done=monitored > 0 and removed > 0,
            note="Runs so far; waiting for the first verified removal."
            if monitored and not removed
            else "",
        ),
    ]


def summary(items: list[Step]) -> tuple[int, int, Step | None]:
    """(done, total, the next step to take)."""
    done = sum(1 for s in items if s.done)
    nxt = next((s for s in items if not s.done), None)
    return done, len(items), nxt
