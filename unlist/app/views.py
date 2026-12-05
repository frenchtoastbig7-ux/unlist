"""Pages and form handlers. Every page reads through the same engine as the MCP tools."""

from __future__ import annotations

import json
import sqlite3
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from unlist import __version__, paths, runtime
from unlist import settings as S
from unlist.app import guide
from unlist.app.jobs import JobContext, JobRunner
from unlist.catalog import load_catalog
from unlist.core.audit import AuditLog
from unlist.db import open_db
from unlist.monitor.run import JOBS, jobs_status
from unlist.reports.score import exposure_score, label_for, record_score, trend
from unlist.requests import engine
from unlist.scanners import exposures as X
from unlist.scanners.breaches import detail as breach_detail
from unlist.scanners.brokers import findings as F
from unlist.subjects import Consent, ConsentError, Identifier, Subject, SubjectRepo

router = APIRouter()
TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
_CSS = Path(__file__).parent / "static" / "style.css"
# the stylesheet's address changes when the file does, so a browser never shows a stale one
TEMPLATES.env.globals.update(
    product_line=runtime.PRODUCT_LINE,
    publisher=runtime.PUBLISHER,
    version=__version__, css_v=int(_CSS.stat().st_mtime) if _CSS.is_file() else 0
)


def http_url(value: object) -> str:
    """The value if it is an http(s) URL, else ''. Every stored or scraped URL goes
    through this before it becomes an href, so a javascript: or data: link is never live."""
    text = str(value or "").strip()
    try:
        scheme = urlsplit(text).scheme.lower()
    except ValueError:
        return ""
    return text if scheme in ("http", "https") else ""


TEMPLATES.env.filters["http_url"] = http_url


def parse_ids(text: str) -> list[int]:
    """Ids separated by commas or spaces. Any token that is not a plain number is an
    error: a mistyped selection must never quietly shrink or widen to something else."""
    out = []
    for token in text.replace(",", " ").split():
        if not (token.isascii() and token.isdigit()):
            raise ValueError(f"{token!r} is not a numeric id")
        out.append(int(token))
    return out


def conn() -> sqlite3.Connection:
    return open_db()


def _nav_counts() -> dict[str, int]:
    """What waits for review, for the sidebar. A broken or missing database shows none."""
    queries = {
        "candidates": "SELECT COUNT(*) FROM findings WHERE status='candidate'",
        "exposures": "SELECT COUNT(*) FROM exposures WHERE status='candidate'",
        "drafted": "SELECT COUNT(*) FROM requests WHERE state='drafted'",
    }
    out = {}
    try:
        c = conn()
        try:
            for key, sql in queries.items():
                out[key] = int(c.execute(sql).fetchone()[0])
        finally:
            c.close()
    except sqlite3.Error:
        return {}
    return out


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    ctx.setdefault("msg", request.query_params.get("msg", ""))
    ctx.setdefault("nav", _nav_counts())
    # set by the remote gate, never by the client: this page is going to a paired device
    ctx.setdefault("is_remote", bool(request.scope.get("unlist.remote")))
    ctx.setdefault("remote_device", request.scope.get("unlist.device") or "")
    return TEMPLATES.TemplateResponse(request, name, ctx)


def back(url: str, msg: str = "") -> RedirectResponse:
    from urllib.parse import quote

    sep = "&" if "?" in url else "?"
    target = f"{url}{sep}msg={quote(msg)}" if msg else url
    return RedirectResponse(target, status_code=303)


def runner(request: Request) -> JobRunner:
    return request.app.state.runner


def _consent_state(s: Subject) -> str:
    if s.consent is None:
        return "none"
    today = date.today()
    try:
        s.consent.check(today)
        return f"until {s.consent.expires}"
    except ConsentError:
        if today < s.consent.granted:
            return f"NOT YET IN FORCE (starts {s.consent.granted})"
        return f"EXPIRED {s.consent.expires}"


# overview ---------------------------------------------------------------------------


@router.get("/", response_class=HTMLResponse)
def overview(request: Request):
    c = conn()
    repo = SubjectRepo(c)
    subjects = []
    for s in repo.list():
        score, _ = exposure_score(c, s.id)
        subjects.append((s, _consent_state(s), score, label_for(score)))
    counts = {
        "exposures": c.execute(
            "SELECT COUNT(*) FROM exposures WHERE status='candidate'"
        ).fetchone()[0],
        "breach_hits": c.execute("SELECT COUNT(*) FROM breach_hits").fetchone()[0],
        "candidates": c.execute(
            "SELECT COUNT(*) FROM findings WHERE status='candidate'"
        ).fetchone()[0],
        "confirmed": c.execute(
            "SELECT COUNT(*) FROM findings WHERE status IN ('confirmed','requested')"
        ).fetchone()[0],
        "removed": c.execute("SELECT COUNT(*) FROM findings WHERE status='removed'").fetchone()[0],
        "reappeared": c.execute(
            "SELECT COUNT(*) FROM findings WHERE status='reappeared'"
        ).fetchone()[0],
        "drafted": c.execute("SELECT COUNT(*) FROM requests WHERE state='drafted'").fetchone()[0],
        "open": len(engine.list_for(c, None, "open")),
        "overdue": c.execute("SELECT COUNT(*) FROM requests WHERE state='overdue'").fetchone()[0],
    }
    audit = AuditLog().entries(12)[::-1]
    jobs = JobRunner.recent(c, 5)
    guide_steps = guide.steps(c)
    return render(
        request,
        "overview.html",
        guide=guide_steps,
        guide_summary=guide.summary(guide_steps),
        subjects=subjects,
        counts=counts,
        audit=audit,
        jobs=jobs,
        data_dir=str(paths.data_dir()),
        catalog_size=len(load_catalog()),
    )


# subjects ---------------------------------------------------------------------------


@router.get("/subjects/new", response_class=HTMLResponse)
def subject_new(request: Request):
    return render(request, "subject_new.html")


@router.post("/subjects")
def subject_create(
    request: Request,
    id: str = Form(...),
    label: str = Form(...),
    kind: str = Form("self"),
    residency_state: str = Form(""),
    residency_country: str = Form("US"),
    holder: str = Form(""),
    instrument: str = Form(""),
    expires: str = Form(""),
):
    c = conn()
    repo = SubjectRepo(c)
    try:
        consent = None
        if instrument and expires:
            consent = Consent(
                holder=holder or label,
                instrument=instrument,
                granted=date.today(),
                expires=date.fromisoformat(expires),
            )
        subject = Subject(
            id=id.strip(),
            label=label.strip(),
            kind=kind,
            residency_state=residency_state or None,
            residency_country=residency_country or "US",
            consent=consent,
        )
        repo.add(subject)
    except (ValueError, sqlite3.IntegrityError) as exc:
        return back("/subjects/new", f"Not created: {exc}")
    AuditLog().append("subject.add", subject=subject.id, kind=kind, via="app")
    return back(f"/subjects/{subject.id}", "Subject created. Add consent and identifiers.")


@router.get("/subjects/{sid}", response_class=HTMLResponse)
def subject_show(request: Request, sid: str):
    c = conn()
    try:
        s = SubjectRepo(c).get(sid)
    except KeyError:
        return PlainTextResponse("no such subject", status_code=404)
    breaches = breach_detail.groups_for(c, sid)
    findings = F.list_for(c, sid)
    requests_ = engine.list_for(c, sid)
    score, comps, _ = record_score(c, sid)
    return render(
        request,
        "subject.html",
        s=s,
        consent_state=_consent_state(s),
        breaches=breaches,
        hit_count=sum(len(g.hit_ids) for g in breaches),
        exposed=breach_detail.exposed_summary,
        findings=findings,
        requests=requests_,
        json=json,
        score=score,
        label=label_for(score),
        comps=comps,
        trend=trend(c, sid),
        exposures=X.list_for(c, sid),
    )


@router.post("/subjects/{sid}/consent")
def subject_consent(
    request: Request,
    sid: str,
    holder: str = Form(...),
    instrument: str = Form(...),
    expires: str = Form(...),
    scope_note: str = Form(""),
):
    c = conn()
    try:
        SubjectRepo(c).grant_consent(
            sid,
            Consent(
                holder=holder,
                instrument=instrument,
                granted=date.today(),
                expires=date.fromisoformat(expires),
                scope_note=scope_note,
            ),
        )
    except (KeyError, ValueError) as exc:
        return back(f"/subjects/{sid}", f"Not recorded: {exc}")
    AuditLog().append(
        "consent.grant",
        subject=sid,
        holder=holder,
        instrument=instrument,
        expires=expires,
        via="app",
    )
    return back(f"/subjects/{sid}", "Consent recorded.")


@router.post("/subjects/{sid}/identifiers")
def identifier_add(
    request: Request,
    sid: str,
    kind: str = Form(...),
    value: str = Form(...),
    current: str = Form("1"),
    city: str = Form(""),
    state: str = Form(""),
    zip: str = Form(""),
    from_year: str = Form(""),
    to_year: str = Form(""),
    relation: str = Form(""),
    note: str = Form(""),
):
    meta = {
        k: v
        for k, v in (
            ("city", city),
            ("state", state),
            ("zip", zip),
            ("from_year", from_year),
            ("to_year", to_year),
            ("relation", relation),
        )
        if v
    }
    c = conn()
    try:
        ident = SubjectRepo(c).add_identifier(
            sid,
            Identifier(
                subject_id=sid, kind=kind, value=value, current=current == "1", meta=meta, note=note
            ),
        )  # type: ignore[arg-type]
    except (KeyError, ValueError) as exc:
        return back(f"/subjects/{sid}", f"Not added: {exc}")
    AuditLog().append("identifier.add", subject=sid, kind=kind, identifier_id=ident.id, via="app")
    return back(f"/subjects/{sid}", f"Added {kind}.")


@router.post("/identifiers/{iid}/delete")
def identifier_delete(request: Request, iid: int, sid: str = Form(...)):
    SubjectRepo(conn()).remove_identifier(iid)
    AuditLog().append("identifier.remove", identifier_id=iid, via="app")
    return back(f"/subjects/{sid}", "Identifier removed.")


@router.post("/subjects/{sid}/scan/breaches")
def scan_breaches(request: Request, sid: str):
    from unlist.scanners.breaches import scan_breaches as run

    def job(ctx: JobContext) -> str:
        ctx.log(f"breach scan for {sid}")
        res = run(ctx.conn, sid)
        for k, v in res.skipped.items():
            ctx.log(f"skipped {k}: {v}")
        for e in res.errors:
            ctx.log(f"problem: {e}")
        return f"{res.new_hits} new hit(s), {res.seen_hits} already known"

    jid = runner(request).submit("scan breaches", job, {"subject": sid})
    return back(f"/jobs/{jid}")


@router.post("/subjects/{sid}/scan/brokers")
def scan_brokers(
    request: Request,
    sid: str,
    use_browser: str = Form("1"),
    brokers: str = Form(""),
    kinds: str = Form(""),
):
    from unlist.scanners.brokers import scan_brokers as run
    from unlist.scanners.brokers.browser import BrowserSession, BrowserUnavailable

    ids = [b.strip() for b in brokers.split(",") if b.strip()]

    def job(ctx: JobContext) -> str:
        catalog = load_catalog()
        chosen = [catalog.get(i) for i in ids] if ids else catalog.searchable()
        ctx.log(f"people-search scan for {sid}: {len(chosen)} site(s)")
        browser = None
        if use_browser == "1":
            try:
                browser = BrowserSession()
                browser.start()
                ctx.log(
                    "browser ready; a Chromium window opens for sites that refuse plain fetches"
                )
            except BrowserUnavailable as exc:
                ctx.log(f"browser unavailable, HTTP only: {exc}")
        try:
            chosen_kinds = tuple(k for k in kinds.split(",") if k) or ("name", "phone", "address")
            res = run(ctx.conn, sid, brokers=chosen, browser=browser, kinds=chosen_kinds)
        finally:
            if browser is not None:
                browser.close()
        for n in res.notes:
            ctx.log(n)
        ctx.log(json.dumps(res.counts))
        return f"{res.new_candidates} new candidate(s), {res.reappeared} reappeared, {res.challenged} challenged, {res.refused} refused"

    jid = runner(request).submit("scan people-search sites", job, {"subject": sid})
    return back(f"/jobs/{jid}")


@router.get("/subjects/{sid}/drop", response_class=HTMLResponse)
def drop_page(request: Request, sid: str):
    from unlist.requests.drop import drop_profile, drop_status_summary

    c = conn()
    try:
        text = drop_profile(c, sid)
    except ConsentError as exc:
        text = f"Refused: {exc}"
    return render(request, "drop.html", sid=sid, text=text, status=drop_status_summary(c, sid))


@router.post("/subjects/{sid}/drop")
def drop_record(request: Request, sid: str, drop_id: str = Form(...)):
    from unlist.requests.drop import record_drop

    try:
        record_drop(conn(), sid, drop_id)
    except (ConsentError, ValueError) as exc:
        return back(f"/subjects/{sid}/drop", f"Not recorded: {exc}")
    return back(f"/subjects/{sid}/drop", "DROP ID recorded.")


@router.get("/subjects/{sid}/report", response_class=HTMLResponse)
def exposure(request: Request, sid: str):
    from unlist.reports.exposure import write_exposure_report

    try:
        path, body = write_exposure_report(conn(), sid)
    except KeyError:
        return PlainTextResponse("no such subject", status_code=404)
    return render(request, "text.html", title=f"Exposure report: {sid}", text=body, path=str(path))


# findings ---------------------------------------------------------------------------


@router.get("/findings", response_class=HTMLResponse)
def findings_list(request: Request, subject: str = "", status: str = ""):
    c = conn()
    subjects = SubjectRepo(c).list()
    rows = []
    for s in subjects:
        if subject and s.id != subject:
            continue
        rows += F.list_for(c, s.id, status or None)
    out = [(r, json.loads(r["extract_json"] or "{}")) for r in rows]
    return render(
        request,
        "findings.html",
        rows=out,
        subjects=subjects,
        subject=subject,
        status=status,
        statuses=F.STATUSES,
    )


@router.get("/findings/{fid}", response_class=HTMLResponse)
def finding_show(request: Request, fid: int):
    c = conn()
    try:
        r = F.get(c, fid)
    except KeyError:
        return PlainTextResponse("no such finding", status_code=404)
    ex = json.loads(r["extract_json"] or "{}")
    cap = (
        c.execute("SELECT * FROM captures WHERE id=?", (r["capture_id"],)).fetchone()
        if r["capture_id"]
        else None
    )
    reqs = list(engine.list_for(c, r["subject_id"], None, r["broker_id"]))
    return render(request, "finding.html", r=r, ex=ex, cap=cap, requests=reqs, statuses=F.STATUSES)


@router.post("/findings/{fid}/status")
def finding_status(
    request: Request, fid: int, status: str = Form(...), note: str = Form(""), next: str = Form("")
):
    try:
        F.set_status(conn(), fid, status, note or None)
    except (KeyError, ValueError) as exc:
        return back(next or f"/findings/{fid}", str(exc))
    return back(next or f"/findings/{fid}", f"Finding {fid} marked {status}.")


@router.post("/findings/verify")
def findings_verify(request: Request, ids: str = Form(...), use_browser: str = Form("1")):
    from unlist.scanners.brokers import verify_finding
    from unlist.scanners.brokers.browser import BrowserSession, BrowserUnavailable

    try:
        fids = parse_ids(ids)
    except ValueError as exc:
        return back("/findings", f"Nothing verified: {exc}.")
    if not fids:
        return back("/findings", "Nothing verified: no finding ids given.")

    def job(ctx: JobContext) -> str:
        browser = None
        if use_browser == "1":
            try:
                browser = BrowserSession()
            except BrowserUnavailable:
                browser = None
        try:
            for fid in fids:
                try:
                    verdict, detail = verify_finding(ctx.conn, fid, browser=browser)
                except (KeyError, ConsentError) as exc:
                    verdict, detail = "error", str(exc)
                ctx.log(f"finding {fid}: {verdict} ({detail})")
        finally:
            if browser is not None:
                browser.close()
        return f"verified {len(fids)} finding(s)"

    jid = runner(request).submit("verify listings", job, {"ids": fids})
    return back(f"/jobs/{jid}")


@router.get("/breaches/{hid}", response_class=HTMLResponse)
def breach_show(request: Request, hid: int):
    """One breach: what it held, which identifiers are in it, and links to the sources."""
    c = conn()
    found = breach_detail.group_for_hit(c, hid)
    if not found:
        return PlainTextResponse("no such breach hit", status_code=404)
    hit, g = found
    caps = {}
    for e in g.evidence:
        cap = c.execute("SELECT * FROM captures WHERE id=?", (e["capture_id"],)).fetchone()
        if cap:
            caps[e["capture_id"]] = cap
    return render(request, "breach.html", g=g, subject_id=hit["subject_id"], caps=caps)


@router.get("/evidence/{cid}/shot")
def evidence_shot(cid: int):
    cap = conn().execute("SELECT * FROM captures WHERE id=?", (cid,)).fetchone()
    if not cap or not cap["shot_path"]:
        return PlainTextResponse("no screenshot", status_code=404)
    return FileResponse(paths.data_dir() / cap["shot_path"], media_type="image/png")


@router.get("/evidence/{cid}/raw")
def evidence_raw(cid: int):
    cap = conn().execute("SELECT * FROM captures WHERE id=?", (cid,)).fetchone()
    if not cap:
        return PlainTextResponse("no capture", status_code=404)
    p = paths.data_dir() / cap["raw_path"]
    if not p.is_file():
        return PlainTextResponse("raw file missing", status_code=404)
    return PlainTextResponse(p.read_text(encoding="utf-8", errors="replace"))


# requests ---------------------------------------------------------------------------


@router.get("/requests", response_class=HTMLResponse)
def requests_list(request: Request, subject: str = "", state: str = ""):
    c = conn()
    rows = engine.list_for(c, subject or None, state or None)
    subjects = SubjectRepo(c).list()
    return render(
        request,
        "requests.html",
        rows=rows,
        subjects=subjects,
        subject=subject,
        state=state,
        states=("open", *engine.STATES),
    )


@router.get("/requests/{rid}", response_class=HTMLResponse)
def request_show(request: Request, rid: int):
    c = conn()
    try:
        r = engine.get(c, rid)
    except KeyError:
        return PlainTextResponse("no such request", status_code=404)
    events = engine.events_for(c, rid)
    replies = c.execute(
        "SELECT * FROM inbox_messages WHERE request_id=? ORDER BY id", (rid,)
    ).fetchall()
    listings = json.loads(r["listings_json"] or "[]")
    return render(
        request,
        "request.html",
        r=r,
        events=events,
        replies=replies,
        listings=listings,
        states=engine.STATES,
    )


@router.post("/requests/draft")
def requests_draft(
    request: Request,
    subject: str = Form(...),
    broker: str = Form(""),
    channel: str = Form(""),
    basis: str = Form(""),
):
    c = conn()
    try:
        if broker:
            fids = [
                f["id"]
                for f in F.list_for(c, subject, None, broker)
                if f["status"] in ("confirmed", "reappeared")
            ]
            rows = [
                engine.draft_request(
                    c, subject, broker, fids, channel=channel or None, basis=basis or None
                )
            ]
        else:
            rows = engine.draft_for_confirmed(
                c, subject, channel=channel or None, basis=basis or None
            )
    except (ConsentError, KeyError, ValueError) as exc:
        return back("/requests", f"Not drafted: {exc}")
    if not rows:
        return back("/requests", "Nothing to draft: no confirmed findings without an open request.")
    return back(
        "/requests?state=drafted", f"Drafted {len(rows)} request(s). Read and approve them."
    )


@router.post("/requests/draft-blind")
def requests_draft_blind(
    request: Request,
    subject: str = Form(...),
    category: str = Form(""),
    only_registry: str = Form("1"),
    limit: int = Form(25),
):
    if limit <= 0:
        return back("/requests", "Not drafted: limit must be at least 1.")
    try:
        rows = engine.draft_blind(
            conn(),
            subject,
            category=category or None,
            only_registry=only_registry == "1",
            limit=limit,
        )
    except (ConsentError, KeyError, ValueError) as exc:
        return back("/requests", f"Not drafted: {exc}")
    return back("/requests?state=drafted", f"Drafted {len(rows)} blind request(s).")


@router.post("/requests/{rid}/approve")
def request_approve(request: Request, rid: int, next: str = Form("")):
    rows = engine.approve(conn(), [rid])
    return back(next or f"/requests/{rid}", "Approved." if rows else "Not approved (not a draft).")


@router.post("/requests/approve-all")
def requests_approve_all(request: Request):
    c = conn()
    ids = [r["id"] for r in engine.list_for(c, None, "drafted")]
    rows = engine.approve(c, ids)
    return back("/requests?state=approved", f"Approved {len(rows)} request(s).")


@router.post("/requests/{rid}/state")
def request_state(request: Request, rid: int, state: str = Form(...), note: str = Form("")):
    c = conn()
    try:
        if state in ("sent", "submitted") and not engine.get(c, rid)["sent_at"]:
            engine.mark_sent(c, rid, state, note or None)
        else:
            engine.set_state(c, rid, state, note or None)
    except (KeyError, ValueError) as exc:
        return back(f"/requests/{rid}", str(exc))
    return back(f"/requests/{rid}", f"Now {state}.")


@router.post("/requests/send")
def requests_send(request: Request, ids: str = Form("")):
    from unlist.requests.mailer import Mailer, SmtpSettings

    try:
        chosen = parse_ids(ids) or None  # blank, and only blank, means every approved one
    except ValueError as exc:
        return back("/requests", f"Nothing sent: {exc}.")

    def job(ctx: JobContext) -> str:
        try:
            settings = SmtpSettings.from_env()
        except ValueError as exc:
            ctx.log(f"mailbox settings: {exc}")
            return "nothing sent: mailbox settings are invalid"
        if settings is None:
            ctx.log("no mailbox configured: add the opt-out mailbox under Settings")
            return "nothing sent: no mailbox configured (see Settings)"
        results = engine.send_approved(ctx.conn, Mailer(settings), chosen)
        for rid, ok, detail in results:
            ctx.log(f"request {rid}: {'sent' if ok else 'NOT sent'}: {detail}")
        return f"{sum(1 for _, ok, _ in results if ok)} of {len(results)} sent"

    jid = runner(request).submit("send approved email requests", job, {"ids": chosen})
    return back(f"/jobs/{jid}")


@router.post("/requests/{rid}/form-open")
def request_form_open(request: Request, rid: int):
    from unlist.requests.form import launch_form_assist

    c = conn()
    try:
        r = engine.get(c, rid)
    except KeyError:
        return back("/requests", "no such request")
    if r["channel"] != "form" or r["state"] not in ("approved", "awaiting_verification"):
        return back(f"/requests/{rid}", "Only approved form requests can be opened.")
    pid = launch_form_assist(rid)
    return back(
        f"/requests/{rid}",
        f"Browser opened (helper pid {pid}). Finish the form there and close the window.",
    )


@router.post("/requests/{rid}/letter")
def request_letter(request: Request, rid: int):
    from unlist.requests.pdf import write_letter

    try:
        p = write_letter(conn(), rid)
    except KeyError:
        return back("/requests", "no such request")
    except ValueError as exc:
        return back(f"/requests/{rid}", f"Letter not written: {exc}")
    return back(f"/requests/{rid}", f"Letter written to {p}")


# inbox ------------------------------------------------------------------------------


@router.get("/inbox", response_class=HTMLResponse)
def inbox(request: Request):
    from unlist.requests.inbox import ImapSettings

    c = conn()
    rows = c.execute("SELECT * FROM inbox_messages ORDER BY id DESC LIMIT 100").fetchall()
    try:
        configured = ImapSettings.from_env() is not None
    except ValueError:  # a bad port setting; the poll job reports it
        configured = True
    return render(request, "inbox.html", rows=rows, configured=configured)


@router.post("/inbox/poll")
def inbox_poll(request: Request):
    from unlist.requests.inbox import ImapInbox, ImapSettings, process_messages

    def job(ctx: JobContext) -> str:
        try:
            settings = ImapSettings.from_env()
        except ValueError as exc:
            ctx.log(f"mailbox settings: {exc}")
            return "mailbox settings are invalid"
        if settings is None:
            ctx.log("no mailbox configured: add the incoming server under Settings")
            return "not configured"
        with ImapInbox(settings) as box:
            messages = box.fetch_unseen()
            results = process_messages(ctx.conn, messages)
            unflagged = box.mark_seen_all([m.uid for m in messages])
        for r in results:
            ctx.log(f"{r['from']}: {r['kind']}; {r['action']}")
        for line in unflagged:  # processed and recorded, so not replayed; only still unread
            ctx.log(f"could not mark as read: {line}")
        return f"{len(results)} message(s)"

    jid = runner(request).submit("poll inbox", job)
    return back(f"/jobs/{jid}")


# monitor, reports, catalog, jobs ---------------------------------------------------------


@router.get("/monitor", response_class=HTMLResponse)
def monitor(request: Request):
    c = conn()
    base = paths.reports_dir()
    reports = (
        sorted(base.glob("*/*.md"), key=lambda p: p.stat().st_mtime, reverse=True)[:40]
        if base.is_dir()
        else []
    )
    from unlist.monitor import schedule

    return render(
        request,
        "monitor.html",
        jobs=jobs_status(c),
        names=list(JOBS),
        reports=[str(p.relative_to(base)) for p in reports],
        daily_supported=schedule.supported(),
        daily_on=schedule.installed(),
    )


@router.post("/monitor/daily")
def monitor_daily(request: Request, on: str = Form(...), hour: int = Form(9)):
    """Turn the daily background run on or off (a macOS LaunchAgent)."""
    from unlist.monitor import schedule

    if not schedule.supported():
        return back("/monitor", "The daily background run is available on macOS only.")
    try:
        if on == "1":
            schedule.install(hour, 0)
            AuditLog().append("monitor.daily", on=True, hour=hour)
            return back("/monitor", f"Daily check turned on. It runs at {hour:02d}:00 while this Mac is awake.")
        schedule.uninstall()
        AuditLog().append("monitor.daily", on=False)
        return back("/monitor", "Daily check turned off.")
    except schedule.ScheduleError as exc:
        return back("/monitor", f"Not changed. {exc}")


@router.post("/monitor/run")
def monitor_run(
    request: Request, force: str = Form("0"), only: str = Form(""), use_browser: str = Form("1")
):
    from unlist.monitor import run_due

    chosen = {x.strip() for x in only.split(",") if x.strip()} or None

    def job(ctx: JobContext) -> str:
        s = run_due(ctx.conn, force=force == "1", use_browser=use_browser == "1", only=chosen)
        ctx.log(
            f"ran: {', '.join(s.ran) or 'nothing due'}; skipped: {', '.join(s.skipped) or 'none'}"
        )
        for ch in s.changes:
            ctx.log(f"change: {ch}")
        for p in s.problems:
            ctx.log(f"problem: {p}")
        ctx.log(f"report: {s.report_path}")
        return f"{len(s.changes)} change(s), {len(s.problems)} problem(s)"

    jid = runner(request).submit("monitor run", job, {"force": force, "only": only})
    return back(f"/jobs/{jid}")


@router.post("/monitor/interval")
def monitor_interval(request: Request, job: str = Form(...), interval: str = Form(...)):
    from unlist.monitor.run import set_interval

    try:
        set_interval(conn(), job, interval)
    except ValueError as exc:
        return back("/monitor", str(exc))
    return back("/monitor", f"{job} every {interval}.")


@router.get("/reports/{tool}/{name}", response_class=HTMLResponse)
def report_read(request: Request, tool: str, name: str):
    base = paths.reports_dir().resolve()
    p = (base / tool / name).resolve()
    if not p.is_relative_to(base) or not p.is_file():
        return PlainTextResponse("no such report", status_code=404)
    return render(
        request,
        "text.html",
        title=f"{tool}/{name}",
        text=p.read_text(encoding="utf-8"),
        path=str(p),
    )


@router.get("/catalog", response_class=HTMLResponse)
def catalog_list(request: Request, q: str = "", category: str = "", searchable: str = ""):
    cat = load_catalog()
    brokers = cat.search(q, limit=2000) if q else list(cat)
    if category:
        brokers = [b for b in brokers if b.category == category]
    if searchable:
        brokers = [b for b in brokers if b.searchable]
    brokers.sort(key=lambda b: (not b.searchable, b.origin != "curated", b.id))
    return render(
        request,
        "catalog.html",
        brokers=brokers[:300],
        total=len(brokers),
        q=q,
        category=category,
        categories=sorted(cat.by_category()),
        searchable=searchable,
    )


@router.get("/catalog/{bid}", response_class=HTMLResponse)
def catalog_show(request: Request, bid: str):
    cat = load_catalog()
    if bid not in cat:
        return PlainTextResponse("no such broker", status_code=404)
    return render(request, "broker.html", b=cat.get(bid))


@router.get("/jobs", response_class=HTMLResponse)
def jobs_list(request: Request):
    return render(request, "jobs.html", jobs=JobRunner.recent(conn()))


@router.get("/jobs/{jid}", response_class=HTMLResponse)
def job_show(request: Request, jid: int):
    j = JobRunner.get(conn(), jid)
    if j is None:
        return PlainTextResponse("no such job", status_code=404)
    return render(request, "job.html", j=j)


@router.get("/audit", response_class=HTMLResponse)
def audit(request: Request):
    log = AuditLog()
    ok, detail = log.verify()
    return render(
        request, "audit.html", ok=ok, detail=detail, entries=log.entries(200)[::-1], json=json
    )


# footprint, clean-up ----------------------------------------------------------------


@router.post("/subjects/{sid}/scan/usernames")
def scan_usernames(request: Request, sid: str, limit: int = Form(0), categories: str = Form("")):
    from unlist.scanners.usernames import scan_usernames as run

    cats = {x.strip() for x in categories.split(",") if x.strip()} or None

    def job(ctx: JobContext) -> str:
        ctx.log(f"username scan for {sid}; one request per site, this takes a few minutes")
        res = run(ctx.conn, sid, limit=limit or None, categories=cats)
        for n in res.notes:
            ctx.log(n)
        ctx.log(json.dumps(res.counts))
        ctx.log("Uses data from the WhatsMyName project (CC BY-SA 4.0).")
        return f"{res.found} account(s) found, {res.new} new, on {res.sites} site(s)"

    jid = runner(request).submit("scan usernames", job, {"subject": sid})
    return back(f"/jobs/{jid}")


@router.post("/subjects/{sid}/scan/domains")
def scan_domains(request: Request, sid: str):
    from unlist.scanners.domains import scan_domains as run

    def job(ctx: JobContext) -> str:
        res = run(ctx.conn, sid)
        for line in (*res.issues, *res.resolved, *res.info, *res.errors):
            ctx.log(line)
        return f"{len(res.issues)} issue(s) on {len(res.domains)} domain(s)"

    jid = runner(request).submit("scan domains", job, {"subject": sid})
    return back(f"/jobs/{jid}")


@router.get("/exposures", response_class=HTMLResponse)
def exposures_list(request: Request, subject: str = "", kind: str = "", status: str = ""):
    c = conn()
    subjects = SubjectRepo(c).list()
    rows = []
    for s in subjects:
        if subject and s.id != subject:
            continue
        rows += X.list_for(c, s.id, kind or None, status or None)
    return render(
        request,
        "exposures.html",
        rows=rows,
        subjects=subjects,
        subject=subject,
        kind=kind,
        status=status,
        kinds=X.KINDS,
        statuses=X.STATUSES,
    )


@router.post("/exposures/{eid}/status")
def exposure_status(request: Request, eid: int, status: str = Form(...), next: str = Form("")):
    try:
        X.set_status(conn(), eid, status)
    except (KeyError, ValueError) as exc:
        return back(next or "/exposures", str(exc))
    return back(next or "/exposures", f"Exposure {eid} marked {status}.")


@router.get("/subjects/{sid}/mentions", response_class=HTMLResponse)
def mentions_page(request: Request, sid: str):
    import os

    return render(
        request, "mentions.html", sid=sid, result=None,
        configured=bool(os.environ.get("BRAVE_API_KEY")),
    )  # fmt: skip


@router.post("/subjects/{sid}/mentions", response_class=HTMLResponse)
def mentions_run(request: Request, sid: str):
    """Runs in the request, not as a job: results are shown and never written anywhere."""
    from unlist.scanners.mentions import scan_mentions

    try:
        result = scan_mentions(conn(), sid)
    except ConsentError as exc:
        return back(f"/subjects/{sid}/mentions", f"Refused: {exc}")
    return render(request, "mentions.html", sid=sid, result=result, configured=not result.skipped)


@router.post("/subjects/{sid}/mentions/confirm")
async def mentions_confirm(request: Request, sid: str):
    from unlist.scanners.mentions import confirm_mention

    form = await request.form()
    urls = [str(u) for u in form.getlist("url")]
    c = conn()
    n = 0
    for u in urls:
        try:
            confirm_mention(c, sid, u, title=str(form.get("title:" + u) or ""))
            n += 1
        except (ConsentError, ValueError):
            continue
    return back(f"/exposures?subject={sid}&kind=mention", f"Recorded {n} page(s) as about {sid}.")


@router.get("/subjects/{sid}/accounts", response_class=HTMLResponse)
def accounts_page(request: Request, sid: str):
    from unlist.requests.accounts import cleanup_plan

    try:
        items = cleanup_plan(conn(), sid)
    except ConsentError as exc:
        return back(f"/subjects/{sid}", f"Refused: {exc}")
    return render(request, "accounts.html", sid=sid, items=items)


@router.post("/subjects/{sid}/accounts/draft")
def accounts_draft(request: Request, sid: str, service: str = Form(...)):
    from unlist.requests.accounts import draft_account_request

    try:
        r = draft_account_request(conn(), sid, service)
    except (ConsentError, ValueError) as exc:
        return back(f"/subjects/{sid}/accounts", f"Not drafted: {exc}")
    return back(f"/requests/{r['id']}", "Drafted. Read it, then approve.")


@router.post("/subjects/{sid}/google")
def google_prepare(request: Request, sid: str):
    from unlist.requests.accounts import google_results_prepare

    try:
        _, row = google_results_prepare(conn(), sid)
    except ConsentError as exc:
        return back(f"/subjects/{sid}", f"Refused: {exc}")
    return back(
        f"/requests/{row['id']}", "Prepared. Submit at Google, then set the state to submitted."
    )


# settings ---------------------------------------------------------------------------

_CHECKS = {
    "smtp": ("sending (SMTP)", S.check_smtp),
    "imap": ("reading (IMAP)", S.check_imap),
    "hibp": ("Have I Been Pwned key", S.check_hibp),
    "browser": ("browser", S.check_browser),
}


def _settings_context(request: Request) -> dict:
    from unlist.app import remote

    states = S.describe()
    c = conn()
    try:
        devices = remote.list_devices(c)
        pairing_open = remote.pairing_open(c)
    finally:
        c.close()
    state = getattr(request.app.state, "remote", None) or {}
    port = state.get("port") or remote.remote_port()
    return {
        "groups": [
            (key, title, intro, [st for st in states if st.field.group == key])
            for key, title, intro in S.GROUPS
        ],
        "settings_file": str(S.settings_path()),
        "data_dir": str(paths.data_dir()),
        "any_override": any(st.overridden for st in states),
        "remote": {
            "hosts": sorted(remote.remote_hosts()),
            "listening": bool(state.get("on")),
            "port": port,
            "error": state.get("error", ""),
            "serve_command": remote.serve_command(port),
            "devices": devices,
            "pairing_open": pairing_open,
            "code_minutes": remote.CODE_MINUTES,
        },
    }


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    return render(request, "settings.html", **_settings_context(request))


@router.post("/devices/pair", response_class=HTMLResponse)
def device_pair(request: Request):
    """Show a new pairing code. Rendered straight into the page, never put in a URL."""
    from unlist.app import remote

    if not remote.remote_hosts():
        return back("/settings#remote", "Set the private address and save before pairing a device.")
    remote.ensure_listener(request.app)
    c = conn()
    try:
        code = remote.format_code(remote.new_pairing_code(c))
    finally:
        c.close()
    return render(request, "settings.html", pairing_code=code, **_settings_context(request))


@router.post("/devices/{did}/remove")
def device_remove(request: Request, did: int):
    from unlist.app import remote

    c = conn()
    try:
        removed = remote.revoke(c, did)
    finally:
        c.close()
    return back("/settings#remote", "Device removed. It can no longer reach this unlist." if removed else "No such device.")


@router.post("/settings")
async def settings_save(request: Request):
    form = await request.form()
    updates = {name: str(form.get(name) or "") for name in S.BY_NAME if name in form}
    clear = [str(name) for name in form.getlist("clear")]
    try:
        changed = S.save(updates, clear)
    except S.SettingsError as exc:
        return back("/settings", f"Nothing saved. {exc}.")
    if not changed:
        return back("/settings", "Nothing changed.")
    # the names of what changed, never the values
    AuditLog().append("settings.saved", fields=changed)
    labels = ", ".join(S.BY_NAME[n].label for n in changed)
    if any(n.startswith("UNLIST_REMOTE_") for n in changed):
        from unlist.app import remote

        remote.ensure_listener(request.app)  # turn the private link on without a restart
    return back("/settings", f"Saved: {labels}.")


@router.post("/settings/test/{what}")
def settings_test(request: Request, what: str):
    if what not in _CHECKS:
        return PlainTextResponse("no such check", status_code=404)
    label, check = _CHECKS[what]
    S.apply_to_env()
    ok, detail = getattr(S, check.__name__)()  # looked up now, so a test can replace it
    return back("/settings", f"{'Works' if ok else 'Did not work'}: {label}. {detail}")


# about ------------------------------------------------------------------------------

DOCS = {
    "privacy": ("Privacy", "PRIVACY.md"),
    "terms": ("Terms of use", "TERMS.md"),
    "security": ("Security", "SECURITY.md"),
    "changelog": ("Changelog", "CHANGELOG.md"),
    "licence": ("Licence", "LICENSE"),
    "sources": ("Catalog sources and credits", "CATALOG-SOURCES.md"),
}


def _doc_path(filename: str) -> Path | None:
    """A document that ships with the app: packaged under unlist/legal, or at the top of
    a source checkout."""
    package = Path(__file__).resolve().parents[1]
    for candidate in (package / "legal" / filename, package.parent / filename):
        if candidate.is_file():
            return candidate
    return None


@router.get("/about", response_class=HTMLResponse)
def about(request: Request):
    import platform

    return render(
        request,
        "about.html",
        docs=[(key, title) for key, (title, name) in DOCS.items() if _doc_path(name)],
        data_dir=str(paths.data_dir()),
        python=platform.python_version(),
        system=f"{platform.system()} {platform.release()}",
        catalog_size=len(load_catalog()),
        connector=_connector_config(),
        connector_problem=runtime.relocation_problem(),
    )


def _connector_config() -> str:
    """The entry to paste into Claude's connector settings for this copy of unlist."""
    import shutil

    if runtime.is_frozen():
        command, args = runtime.self_command("serve-mcp")[0], ["serve-mcp"]
    else:
        repo = str(Path(__file__).resolve().parents[2])
        command = shutil.which("uv") or "uv"
        args = ["--directory", repo, "run", "unlist-mcp"]
    return json.dumps({"mcpServers": {"unlist": {"command": command, "args": args}}}, indent=2)


@router.get("/about/{doc}", response_class=HTMLResponse)
def about_doc(request: Request, doc: str):
    entry = DOCS.get(doc)
    found = _doc_path(entry[1]) if entry else None
    if found is None:
        return PlainTextResponse("no such document", status_code=404)
    return render(
        request,
        "text.html",
        title=entry[0],
        text=found.read_text(encoding="utf-8"),
        path=entry[1],
        plain=True,
    )

