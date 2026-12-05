"""Reaching your own unlist from a phone or another computer, over a private link.

Off unless a private address is set in Settings. When it is on, the app opens a second
port on 127.0.0.1 and nothing else changes: the usual port stays local and open, the
new one refuses every request that does not come from a paired device. The private
link is Tailscale Serve, which carries https://<this-computer>.<tailnet>.ts.net to
that second port, so unlist itself never listens on a network interface.

Which port a request arrived on decides whether it is remote. Nothing a client sends
(a Host header, a forwarding header) can turn a remote request into a local one.

A device is paired with a code shown on the computer itself: eight characters, good for
ten minutes and five wrong guesses, used once. The device then holds a random token;
only its hash is stored here.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import timedelta
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

from unlist import __version__
from unlist.core.audit import AuditLog
from unlist.core.timeutil import iso_z, now_iso, parse_dt, utcnow
from unlist.db import open_db

DEFAULT_PORT = 8788
COOKIE = "unlist_device"
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
CODE_LENGTH = 8
CODE_MINUTES = 10
MAX_FAILURES = 5
MAX_AGE = 365 * 24 * 3600

# What a paired device may not do from afar. Secrets and the list of devices are
# changed on the computer itself; so is anything that acts on that computer's screen
# or its system configuration.
LOCAL_ONLY = (
    ("/settings", "Settings hold the mailbox password and API keys."),
    ("/devices", "Devices are paired and removed on the computer itself."),
    ("/monitor/daily", "The daily check is a setting of the computer itself."),
)
LOCAL_ONLY_SUFFIX = (
    ("/form-open", "A web form opens in a browser window on the computer. Do this one there."),
)


def remote_hosts() -> set[str]:
    """The private names this unlist answers to. Empty means remote access is off."""
    raw = os.environ.get("UNLIST_REMOTE_HOST") or ""
    return {h.strip().lower().rstrip(".") for h in raw.replace(",", " ").split() if h.strip()}


def remote_port() -> int:
    try:
        port = int(os.environ.get("UNLIST_REMOTE_PORT") or DEFAULT_PORT)
    except ValueError:
        return DEFAULT_PORT
    return port if 1 <= port <= 65535 else DEFAULT_PORT


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def normalise_code(text: str) -> str:
    return "".join(ch for ch in text.upper() if ch in CODE_ALPHABET)


def format_code(code: str) -> str:
    half = len(code) // 2
    return f"{code[:half]}-{code[half:]}"


# pairing -------------------------------------------------------------------------------


def new_pairing_code(conn: sqlite3.Connection) -> str:
    """A fresh code, replacing any earlier one. Returned once; only its hash is kept."""
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    expires = iso_z(utcnow() + timedelta(minutes=CODE_MINUTES))
    conn.execute(
        "INSERT INTO pairing (id, code_hash, expires_at, failures) VALUES (1, ?, ?, 0) "
        "ON CONFLICT(id) DO UPDATE SET code_hash=excluded.code_hash, "
        "expires_at=excluded.expires_at, failures=0",
        (_hash(code), expires),
    )
    conn.commit()
    AuditLog().append("remote.pairing_code", expires=expires)
    return code


def pairing_open(conn: sqlite3.Connection) -> bool:
    row = conn.execute("SELECT expires_at, failures FROM pairing WHERE id=1").fetchone()
    if row is None or row["failures"] >= MAX_FAILURES:
        return False
    expires = parse_dt(row["expires_at"])
    return expires is not None and utcnow() < expires


def redeem(conn: sqlite3.Connection, code: str, name: str) -> str | None:
    """Trade the current pairing code for a device token. None when the code is wrong,
    stale or spent; a wrong guess counts against the code."""
    if not pairing_open(conn):
        return None
    row = conn.execute("SELECT code_hash FROM pairing WHERE id=1").fetchone()
    if not hmac.compare_digest(row["code_hash"], _hash(normalise_code(code))):
        conn.execute("UPDATE pairing SET failures = failures + 1 WHERE id=1")
        conn.commit()
        AuditLog().append("remote.pairing_failed")
        return None
    name = " ".join(name.split())[:60] or "Unnamed device"
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM pairing WHERE id=1")  # one use
    cur = conn.execute(
        "INSERT INTO devices (name, token_hash, created_at) VALUES (?, ?, ?)",
        (name, _hash(token), now_iso()),
    )
    conn.commit()
    AuditLog().append("remote.device_paired", device=cur.lastrowid, name=name)
    return token


def device_for(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    """The paired, unrevoked device this token belongs to."""
    if not token or len(token) > 200:
        return None
    row = conn.execute(
        "SELECT * FROM devices WHERE token_hash=? AND revoked_at IS NULL", (_hash(token),)
    ).fetchone()
    if row is None:
        return None
    seen = parse_dt(row["last_seen"])
    if seen is None or utcnow() - seen > timedelta(minutes=5):
        conn.execute("UPDATE devices SET last_seen=? WHERE id=?", (now_iso(), row["id"]))
        conn.commit()
    return row


def list_devices(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT id, name, created_at, last_seen FROM devices WHERE revoked_at IS NULL ORDER BY id"
    ).fetchall()


def revoke(conn: sqlite3.Connection, device_id: int) -> bool:
    cur = conn.execute(
        "UPDATE devices SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (now_iso(), device_id)
    )
    conn.commit()
    if cur.rowcount:
        AuditLog().append("remote.device_removed", device=device_id)
    return bool(cur.rowcount)


# what a companion app polls ------------------------------------------------------------


def summary(conn: sqlite3.Connection) -> dict:
    """Counts for a phone's home screen and its alerts. No listing detail."""
    from unlist.reports.score import exposure_score, label_for
    from unlist.subjects import SubjectRepo

    def count(sql: str) -> int:
        return int(conn.execute(sql).fetchone()[0])

    subjects = []
    for s in SubjectRepo(conn).list():
        score, _ = exposure_score(conn, s.id)
        subjects.append({"id": s.id, "label": s.label, "score": score, "band": label_for(score)})
    return {
        "app": "unlist",
        "version": __version__,
        "generated_at": now_iso(),
        "subjects": subjects,
        "counts": {
            "listings_to_review": count("SELECT COUNT(*) FROM findings WHERE status='candidate'"),
            "accounts_to_review": count("SELECT COUNT(*) FROM exposures WHERE status='candidate'"),
            "requests_to_approve": count("SELECT COUNT(*) FROM requests WHERE state='drafted'"),
            "requests_overdue": count("SELECT COUNT(*) FROM requests WHERE state='overdue'"),
            "reappeared": count("SELECT COUNT(*) FROM findings WHERE status='reappeared'"),
            "removed": count("SELECT COUNT(*) FROM findings WHERE status='removed'"),
            "breaches": count("SELECT COUNT(*) FROM breach_hits"),
        },
    }


# the gate ------------------------------------------------------------------------------

_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{title} · unlist</title>
<link rel="stylesheet" href="/static/style.css">
</head><body class="gate"><main>
<div class="card panel pair">
<div class="eyebrow">unlist</div>
<h1>{title}</h1>
{body}
</div></main></body></html>"""

_PAIR_FORM = """<p class="lede">This is someone's own copy of unlist. To use it from this device,
enter the pairing code shown on the computer: <b>Settings</b>, <b>Remote access</b>,
<b>Pair a device</b>.</p>
{error}
<form method="post" action="/pair" autocomplete="off">
<label>Pairing code<input name="code" required inputmode="text" autocapitalize="characters"
 spellcheck="false" placeholder="XXXX-XXXX" maxlength="12" autofocus></label>
<label>Name for this device<input name="name" required maxlength="60"
 placeholder="My phone"></label>
<button>Pair this device</button>
</form>"""


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )


def _header(scope: dict, name: bytes) -> str:
    for key, value in scope.get("headers") or ():
        if key == name:
            return value.decode("latin-1")
    return ""


def _host(scope: dict) -> str:
    host = _header(scope, b"host").strip().lower()
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return (host.rsplit(":", 1)[0] if ":" in host else host).rstrip(".")


def _token(scope: dict) -> str:
    auth = _header(scope, b"authorization")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    jar = SimpleCookie()
    try:
        jar.load(_header(scope, b"cookie"))
    except Exception:
        return ""
    return jar[COOKIE].value if COOKIE in jar else ""


def _wants_json(scope: dict) -> bool:
    return "application/json" in _header(scope, b"accept").lower() or scope["path"].startswith(
        "/api/"
    )


async def _send(send, status: int, body: bytes, content_type: str, extra: tuple = ()) -> None:
    headers = [
        (b"content-type", content_type.encode()),
        (b"content-length", str(len(body)).encode()),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        *extra,
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _send_json(send, status: int, data: dict, extra: tuple = ()) -> None:
    await _send(send, status, json.dumps(data).encode(), "application/json", extra)


async def _send_page(send, status: int, title: str, body: str, extra: tuple = ()) -> None:
    page = _PAGE.format(title=_escape(title), body=body)
    await _send(send, status, page.encode(), "text/html; charset=utf-8", extra)


async def _read_body(receive, limit: int = 4096) -> bytes:
    chunks, size = [], 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            return b""
        chunks.append(chunk)
        if not message.get("more_body"):
            break
    return b"".join(chunks)


class RemoteGate:
    """Wraps the dashboard for the remote port: every request is from a paired device,
    is the pairing exchange itself, or is refused."""

    def __init__(self, app, hosts: set[str] | None = None) -> None:
        self.app = app
        self._hosts = hosts

    def hosts(self) -> set[str]:
        return self._hosts if self._hosts is not None else remote_hosts()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":  # only when this is the sole server, as in tests
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        hosts = self.hosts()
        if not hosts or _host(scope) not in hosts:
            await _send(send, 400, b"Bad request: unrecognised Host header", "text/plain")
            return
        path, method = scope["path"], scope["method"]
        if path.startswith("/static/"):
            await self._inner(scope, receive, send, device="")
            return
        if path == "/pair":
            await self._pair(scope, receive, send, method)
            return

        conn = open_db()
        try:
            device = device_for(conn, _token(scope))
            if device is None:
                if _wants_json(scope):
                    await _send_json(send, 401, {"error": "not paired"})
                else:
                    await _send(send, 303, b"", "text/plain", ((b"location", b"/pair"),))
                return
            if path == "/api/summary" and method == "GET":
                await _send_json(send, 200, {**summary(conn), "device": device["name"]})
                return
        finally:
            conn.close()
        if path.startswith("/api/"):
            await _send_json(send, 404, {"error": "no such endpoint"})
            return
        reason = next((why for prefix, why in LOCAL_ONLY if path.startswith(prefix)), "") or next(
            (why for suffix, why in LOCAL_ONLY_SUFFIX if path.endswith(suffix)), ""
        )
        if reason:
            body = (
                f'<p class="lede">{_escape(reason)}</p>'
                '<p><a href="/"><button class="quiet">Back to the overview</button></a></p>'
            )
            await _send_page(send, 403, "Only on the computer itself", body)
            return
        await self._inner(scope, receive, send, device=device["name"])

    async def _inner(self, scope, receive, send, *, device: str) -> None:
        scope = dict(scope)
        scope["unlist.remote"] = True
        scope["unlist.device"] = device
        await self.app(scope, receive, send)

    async def _pair(self, scope, receive, send, method: str) -> None:
        wants_json = _wants_json(scope)
        if method == "GET":
            conn = open_db()
            try:
                is_open = pairing_open(conn)
            finally:
                conn.close()
            if wants_json:
                await _send_json(
                    send, 200, {"app": "unlist", "version": __version__, "pairing_open": is_open}
                )
            else:
                await _send_page(send, 200, "Pair this device", _PAIR_FORM.format(error=""))
            return
        if method != "POST":
            await _send(send, 405, b"Method not allowed", "text/plain")
            return
        raw = await _read_body(receive)
        fields: dict[str, str] = {}
        if "application/json" in _header(scope, b"content-type").lower():
            try:
                data = json.loads(raw or b"{}")
            except ValueError:
                data = {}
            if isinstance(data, dict):
                fields = {k: str(v) for k, v in data.items() if isinstance(v, str | int)}
        else:
            parsed = parse_qs(raw.decode("utf-8", "replace"))
            fields = {k: v[0] for k, v in parsed.items() if v}
        conn = open_db()
        try:
            token = redeem(conn, fields.get("code", ""), fields.get("name", ""))
        finally:
            conn.close()
        if token is None:
            message = (
                "That code did not work. Codes last ten minutes and stop working after "
                "five wrong tries; make a new one on the computer."
            )
            if wants_json:
                await _send_json(send, 403, {"error": message})
            else:
                error = f'<p class="msg"><span>{_escape(message)}</span></p>'
                await _send_page(send, 403, "Pair this device", _PAIR_FORM.format(error=error))
            return
        secure = "; Secure" if scope.get("scheme") == "https" else ""
        cookie = f"{COOKIE}={token}; Path=/; Max-Age={MAX_AGE}; HttpOnly; SameSite=Lax{secure}"
        set_cookie = ((b"set-cookie", cookie.encode()),)
        if wants_json:
            await _send_json(send, 200, {"token": token, "cookie": COOKIE}, set_cookie)
        else:
            await _send(send, 303, b"", "text/plain", (*set_cookie, (b"location", b"/")))


# the second port -----------------------------------------------------------------------


def _port_free(port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def ensure_listener(app) -> dict:
    """Start the remote port if remote access is on and it is not already running.

    Safe to call again, for example after Settings are saved. The port is never closed
    while the app runs: with no private address set, the gate refuses everything.
    Returns the state shown on the Settings page.
    """
    import threading

    import uvicorn

    state = getattr(app.state, "remote", None) or {"on": False, "port": None, "error": ""}
    app.state.remote = state
    if state["on"]:
        return state
    if not remote_hosts():
        state["error"] = ""
        return state
    port = remote_port()
    if not _port_free(port):
        state["error"] = f"port {port} on this computer is in use by something else"
        return state
    server = uvicorn.Server(
        uvicorn.Config(
            RemoteGate(app),
            host="127.0.0.1",  # loopback only; Tailscale Serve is what reaches it
            port=port,
            lifespan="off",  # the local server owns the app's background worker
            log_level="warning",
            proxy_headers=True,  # so pages know the outer link is https
            forwarded_allow_ips="127.0.0.1",
        )
    )
    thread = threading.Thread(target=server.run, name="unlist-remote", daemon=True)
    thread.start()
    state.update(on=True, port=port, error="", server=server, thread=thread)
    AuditLog().append("remote.listening", port=port)
    return state


def stop_listener(app) -> None:
    state = getattr(app.state, "remote", None)
    if state and state.get("on"):
        state["server"].should_exit = True
        state["thread"].join(timeout=10)
        state.update(on=False, port=None)


def serve_command(port: int) -> str:
    """The one command that publishes the remote port on the owner's tailnet."""
    import shutil
    from pathlib import Path

    mac_app = Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
    binary = shutil.which("tailscale") or (str(mac_app) if mac_app.exists() else "tailscale")
    return f"{binary} serve --bg {port}"
