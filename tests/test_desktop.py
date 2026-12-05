"""The packaged app's entry point, and the pieces that depend on how unlist was started."""

import json
import plistlib
import socket
import sys
import urllib.request

import pytest
from fastapi.testclient import TestClient

from unlist import desktop, runtime
from unlist.app.main import create_app
from unlist.monitor import schedule

ORIGIN = {"origin": "http://testserver", "host": "testserver"}
APP_EXE = "/Applications/unlist.app/Contents/MacOS/unlist"


@pytest.fixture
def frozen(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", APP_EXE)


def test_a_source_install_reruns_itself_through_python():
    assert runtime.self_command("form-assist", "7") == [
        sys.executable, "-m", "unlist.cli", "form-assist", "7",
    ]  # fmt: skip
    assert runtime.relocation_problem() == "" and runtime.app_bundle() is None


def test_the_packaged_app_reruns_its_own_executable(frozen):
    assert runtime.self_command("run-due") == [APP_EXE, "run-due"]
    assert schedule.program_arguments() == [APP_EXE, "run-due"]
    assert runtime.relocation_problem() == ""


@pytest.mark.parametrize(
    "exe",
    [
        "/Volumes/unlist 0.1.0/unlist.app/Contents/MacOS/unlist",
        "/private/var/folders/ab/T/AppTranslocation/1234/d/unlist.app/Contents/MacOS/unlist",
    ],
)
def test_a_copy_that_will_move_is_not_registered_by_path(monkeypatch, data_dir, tmp_path, exe):
    from pathlib import Path

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", exe)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    assert "Applications folder" in runtime.relocation_problem()
    with pytest.raises(schedule.ScheduleError, match="Applications folder"):
        schedule.install()
    assert not schedule.plist_path().exists()


def test_the_scheduled_job_names_the_app_executable(data_dir, frozen):
    from unlist.monitor.run import launchd_plist

    job = plistlib.loads(
        launchd_plist("", "", 6, 15, program=schedule.program_arguments()).encode()
    )
    assert job["ProgramArguments"] == [APP_EXE, "run-due"]
    assert job["StartCalendarInterval"] == {"Hour": 6, "Minute": 15}
    with pytest.raises(schedule.ScheduleError):
        schedule.install(hour=24)


def test_commands_go_to_the_command_line_and_nothing_else_opens_a_window(monkeypatch, data_dir):
    opened = []
    monkeypatch.setattr(desktop, "run_window", lambda **kw: opened.append(kw))
    with pytest.raises(SystemExit) as done:
        desktop.main(["data-dir"])
    assert done.value.code == 0 and opened == []
    with pytest.raises(SystemExit):
        desktop.main(["--version"])
    assert opened == []
    desktop.main(["-psn_0_12345"])
    desktop.main([])
    desktop.main(["--no-window"])
    assert opened == [{"no_window": False}, {"no_window": False}, {"no_window": True}]


def test_free_port_steps_aside_when_the_usual_one_is_taken():
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        busy = taken.getsockname()[1]
        port = desktop.free_port(busy)
        assert port != busy and port > 0


def test_the_server_serves_on_loopback_and_stops(data_dir, monkeypatch):
    monkeypatch.setenv("UNLIST_NO_NOTIFY", "1")
    server = desktop.Server(desktop.free_port(0))
    server.start()
    try:
        with urllib.request.urlopen(server.url + "about", timeout=10) as r:
            assert r.status == 200 and b"Sovereign Edge Inc." in r.read()
    finally:
        server.stop()
    with pytest.raises(OSError), urllib.request.urlopen(server.url, timeout=2):
        pass


@pytest.fixture
def client(data_dir, monkeypatch):
    monkeypatch.setenv("UNLIST_NO_NOTIFY", "1")
    with TestClient(create_app(allowed_hosts=("testserver",))) as c:
        yield c


def test_daily_check_switch_calls_the_scheduler_and_reports_failure(client, monkeypatch):
    calls = []
    monkeypatch.setattr(schedule, "supported", lambda: True)
    monkeypatch.setattr(schedule, "installed", lambda: False)
    monkeypatch.setattr(schedule, "install", lambda h, m: calls.append(("install", h, m)))
    monkeypatch.setattr(schedule, "uninstall", lambda: calls.append(("uninstall",)) or True)
    page = client.get("/monitor").text
    assert "Daily check" in page and 'action="/monitor/daily"' in page
    assert client.post("/monitor/daily", data={"on": "1"}).status_code == 403  # cross-site
    r = client.post("/monitor/daily", data={"on": "1", "hour": "7"}, headers=ORIGIN)
    assert "Daily check turned on. It runs at 07:00" in r.text
    r = client.post("/monitor/daily", data={"on": "0"}, headers=ORIGIN)
    assert "Daily check turned off" in r.text
    assert calls == [("install", 7, 0), ("uninstall",)]

    def refuse(h, m):
        raise schedule.ScheduleError("Move unlist to the Applications folder")

    monkeypatch.setattr(schedule, "install", refuse)
    r = client.post("/monitor/daily", data={"on": "1"}, headers=ORIGIN)
    assert "Not changed. Move unlist to the Applications folder" in r.text

    monkeypatch.setattr(schedule, "supported", lambda: False)
    assert "Daily check</b>" not in client.get("/monitor").text
    r = client.post("/monitor/daily", data={"on": "1"}, headers=ORIGIN)
    assert "macOS only" in r.text and len(calls) == 2


def test_about_gives_the_connector_entry_for_this_copy(client, frozen):
    page = client.get("/about").text
    entry = {"mcpServers": {"unlist": {"command": APP_EXE, "args": ["serve-mcp"]}}}
    import html

    assert json.dumps(entry, indent=2) in html.unescape(page)
