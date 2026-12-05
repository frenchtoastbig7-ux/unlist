"""Which browser the visible-browser paths start: the downloaded Chromium when there is
one, else a browser already installed, each with its own profile."""

import sys
import types

import pytest

from unlist.scanners.brokers import browser as B


class FakeChromium:
    def __init__(self, bundled_path, working):
        self.executable_path = str(bundled_path)
        self.working = working
        self.launches = []

    def launch_persistent_context(self, profile, **kwargs):
        channel = kwargs.get("channel")
        self.launches.append((channel, profile))
        if channel not in self.working:
            raise RuntimeError(f"Chromium distribution '{channel}' is not found\nmore detail")
        return types.SimpleNamespace(set_default_timeout=lambda ms: None, close=lambda: None)


class FakePlaywright:
    def __init__(self, chromium):
        self.chromium = chromium
        self.stopped = False

    def stop(self):
        self.stopped = True


@pytest.fixture
def fake(monkeypatch, tmp_path):
    def install(*, bundled: bool, working: set):
        path = tmp_path / "chromium-bin"
        if bundled:
            path.write_text("x")
        pw = FakePlaywright(FakeChromium(path, working))
        module = types.ModuleType("playwright.sync_api")
        module.sync_playwright = lambda: types.SimpleNamespace(start=lambda: pw)
        monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
        monkeypatch.setitem(sys.modules, "playwright.sync_api", module)
        return pw

    monkeypatch.delenv("UNLIST_BROWSER", raising=False)
    return install


def test_downloaded_chromium_is_used_when_present(fake, tmp_path):
    pw = fake(bundled=True, working={None, "chrome"})
    s = B.BrowserSession(profile_dir=tmp_path / "browser")
    s.start()
    assert pw.chromium.launches == [(None, str(tmp_path / "browser"))]
    assert s.browser_name == "Chromium"


def test_installed_chrome_is_used_when_nothing_was_downloaded(fake, tmp_path):
    pw = fake(bundled=False, working={"chrome"})
    s = B.BrowserSession(profile_dir=tmp_path / "browser")
    s.start()
    # its own profile directory, never the one another browser wrote
    assert pw.chromium.launches == [("chrome", str(tmp_path / "browser-chrome"))]
    assert s.browser_name == "Google Chrome"
    assert (tmp_path / "browser-chrome").stat().st_mode & 0o077 == 0


def test_edge_is_the_next_choice_and_failure_names_what_was_tried(fake, tmp_path):
    pw = fake(bundled=False, working={"msedge"})
    s = B.BrowserSession(profile_dir=tmp_path / "browser")
    s.start()
    assert [c for c, _ in pw.chromium.launches] == ["chrome", "msedge"]
    assert s.browser_name == "Microsoft Edge"

    pw = fake(bundled=False, working=set())
    with pytest.raises(B.BrowserUnavailable) as err:
        B.BrowserSession(profile_dir=tmp_path / "browser").start()
    message = str(err.value)
    assert "Install Google Chrome" in message and "more detail" not in message
    assert [c for c, _ in pw.chromium.launches] == ["chrome", "msedge", None]
    assert pw.stopped


def test_the_browser_can_be_pinned(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("UNLIST_BROWSER", "msedge")
    pw = fake(bundled=True, working={None, "chrome", "msedge"})
    B.BrowserSession(profile_dir=tmp_path / "browser").start()
    assert [c for c, _ in pw.chromium.launches] == ["msedge"]
    monkeypatch.setenv("UNLIST_BROWSER", "chromium")
    assert B.browser_choices() == [None]
