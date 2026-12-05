"""A visible Chromium you can watch, for sites that refuse plain fetches.

The browser does what you would do by hand: open the page, wait, save it. If the site
shows a challenge (Cloudflare, a CAPTCHA), the page stays open and the tool waits for
you to deal with it; it never attempts to solve one. The profile persists under
~/.unlist/browser so a site that remembers you does not challenge you every time.
"""

from __future__ import annotations

import contextlib
import os
import time
from dataclasses import dataclass
from pathlib import Path

from unlist import paths
from unlist.core.timeutil import now_iso
from unlist.scanners.brokers.matcher import looks_like_challenge


class BrowserUnavailable(RuntimeError):
    pass


@dataclass
class BrowserCapture:
    requested_url: str
    final_url: str
    status: int | None
    html: bytes
    png: bytes
    captured_at: str
    title: str = ""
    challenged: bool = False
    note: str | None = None


# None is the Chromium that Playwright downloads; the others are browsers already on
# the machine, driven through their own install with a profile kept apart from yours.
BROWSER_NAMES = {None: "Chromium", "chrome": "Google Chrome", "msedge": "Microsoft Edge"}
_INSTALLED = ("chrome", "msedge")


def browser_choices(pw=None) -> list[str | None]:
    """Which browsers to try, in order.

    UNLIST_BROWSER (chromium, chrome or msedge) names one and only that is tried.
    Otherwise Playwright's own Chromium goes first when it has been downloaded, then
    the installed browsers, so a copy of the app that ships no browser still has one.
    """
    wanted = (os.environ.get("UNLIST_BROWSER") or "").strip().lower()
    if wanted in ("chromium", "bundled"):
        return [None]
    if wanted in _INSTALLED:
        return [wanted]
    order: list[str | None] = list(_INSTALLED)
    bundled = False
    if pw is not None:
        with contextlib.suppress(Exception):
            bundled = Path(pw.chromium.executable_path).exists()
    return [None, *order] if bundled else [*order, None]


def _channel_profile(base: Path, channel: str) -> Path:
    return base.with_name(f"{base.name}-{channel}")


def _first_line(exc: BaseException) -> str:
    text = (str(exc) or exc.__class__.__name__).strip().splitlines()[0]
    return text if len(text) <= 200 else text[:199] + "…"


class BrowserSession:
    def __init__(
        self,
        profile_dir: Path | None = None,
        *,
        headless: bool = False,
        timeout_ms: int = 30_000,
        settle_ms: int = 2_000,
        challenge_wait_s: int = 120,
    ) -> None:
        self.profile_dir = profile_dir or paths.browser_profile_dir()
        self.headless = headless
        self.timeout_ms = timeout_ms
        self.settle_ms = settle_ms
        self.challenge_wait_s = challenge_wait_s
        self._pw = None
        self._ctx = None
        self.browser_name = ""

    def __enter__(self) -> BrowserSession:
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def start(self) -> None:
        if self._ctx is not None:
            return
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserUnavailable(
                "Playwright is not installed: uv sync --extra browser && "
                "uv run playwright install chromium"
            ) from exc
        self._pw = sync_playwright().start()
        errors = []
        for channel in browser_choices(self._pw):
            # each browser keeps its own profile: one written by a newer browser is
            # refused by an older one
            profile = (
                self.profile_dir if channel is None else _channel_profile(self.profile_dir, channel)
            )
            profile.mkdir(parents=True, exist_ok=True)
            paths.make_private(profile)
            try:
                self._ctx = self._pw.chromium.launch_persistent_context(
                    str(profile),
                    headless=self.headless,
                    viewport={"width": 1280, "height": 1600},
                    **({"channel": channel} if channel else {}),
                )
            except Exception as exc:
                errors.append(f"{BROWSER_NAMES[channel]}: {_first_line(exc)}")
                continue
            self.browser_name = BROWSER_NAMES[channel]
            break
        if self._ctx is None:
            self._pw.stop()
            self._pw = None
            raise BrowserUnavailable(
                "could not start a browser. Install Google Chrome (or Microsoft Edge) and "
                "try again. Tried " + "; ".join(errors or ["nothing"])
            )
        self._ctx.set_default_timeout(self.timeout_ms)

    def close(self) -> None:
        if self._ctx is not None:
            with contextlib.suppress(Exception):
                self._ctx.close()
            self._ctx = None
        if self._pw is not None:
            with contextlib.suppress(Exception):
                self._pw.stop()
            self._pw = None

    def capture(self, url: str) -> BrowserCapture:
        """Open url, wait for it to settle, save HTML and a full-page screenshot."""
        self.start()
        assert self._ctx is not None
        page = self._ctx.new_page()
        note = None
        # Status of each main-document response, in order: a challenge the operator
        # clears is followed by a new document whose status is not the challenge's.
        documents: list[int] = []

        def on_response(response) -> None:
            with contextlib.suppress(Exception):
                request = response.request
                if request.is_navigation_request() and request.frame == page.main_frame:
                    documents.append(response.status)

        with contextlib.suppress(Exception):
            page.on("response", on_response)
        try:
            resp = page.goto(url, wait_until="domcontentloaded")
            status = resp.status if resp else None
            page.wait_for_timeout(self.settle_ms)
            with contextlib.suppress(Exception):
                page.wait_for_load_state("networkidle", timeout=8_000)
            html = page.content()
            challenged = looks_like_challenge(html)
            if challenged:
                before = len(documents)
                deadline = time.monotonic() + self.challenge_wait_s
                while time.monotonic() < deadline:
                    page.wait_for_timeout(2_000)
                    html = page.content()
                    if not looks_like_challenge(html):
                        challenged = False
                        note = "site challenged; cleared by the operator in the browser"
                        # the page now shown is not the one the first status described
                        status = documents[-1] if len(documents) > before else None
                        break
                if challenged:
                    note = f"site challenged; not cleared within {self.challenge_wait_s}s"
            png = page.screenshot(full_page=True)
            return BrowserCapture(
                requested_url=url,
                final_url=page.url,
                status=status,
                html=html.encode("utf-8"),
                png=png,
                captured_at=now_iso(),
                title=page.title(),
                challenged=challenged,
                note=note,
            )
        finally:
            with contextlib.suppress(Exception):
                page.close()
