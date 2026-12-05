"""The daily background run on macOS: a LaunchAgent that calls `unlist run-due`.

Shared by the command line and the dashboard's Monitor page so both install the same
job, pointed at whichever copy of unlist is running.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from unlist import paths, runtime
from unlist.monitor.run import LAUNCHD_LABEL, launchd_plist


class ScheduleError(RuntimeError):
    pass


def supported() -> bool:
    return sys.platform == "darwin"


def plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def program_arguments() -> list[str]:
    """What launchd should run: the packaged app's own executable, or uv in a checkout."""
    if runtime.is_frozen():
        return runtime.self_command("run-due")
    repo = Path(__file__).resolve().parents[2]
    uv = shutil.which("uv") or str(Path.home() / ".local" / "bin" / "uv")
    return [uv, "--directory", str(repo), "run", "unlist", "run-due"]


def loaded(label: str = LAUNCHD_LABEL) -> bool:
    r = subprocess.run(["launchctl", "list", label], check=False, capture_output=True)
    return r.returncode == 0


def installed() -> bool:
    """True when the job's file exists and launchd has it loaded."""
    if not supported() or not plist_path().exists():
        return False
    try:
        return loaded()
    except OSError:
        return False


def install(hour: int = 9, minute: int = 0) -> Path:
    """Write the LaunchAgent and load it. Raises ScheduleError with the reason if not."""
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ScheduleError("the time must be an hour from 0 to 23 and a minute from 0 to 59")
    problem = runtime.relocation_problem()
    if problem:
        raise ScheduleError(problem)
    plist = plist_path()
    plist.parent.mkdir(parents=True, exist_ok=True)
    (paths.data_dir() / "logs").mkdir(parents=True, exist_ok=True)
    plist.write_text(
        launchd_plist("", "", hour, minute, program=program_arguments()), encoding="utf-8"
    )
    subprocess.run(["launchctl", "unload", str(plist)], check=False, capture_output=True)
    r = subprocess.run(
        ["launchctl", "load", str(plist)], check=False, capture_output=True, text=True
    )
    # launchctl load can print an error and still exit 0, so ask launchd as well
    if r.returncode != 0 or not loaded():
        why = r.stderr.strip() or r.stdout.strip() or f"exit status {r.returncode}"
        raise ScheduleError(f"wrote {plist}, but launchctl did not load it: {why}")
    return plist


def uninstall() -> bool:
    """Unload and remove the job. False when there was nothing to remove."""
    plist = plist_path()
    if not plist.exists():
        return False
    r = subprocess.run(
        ["launchctl", "unload", str(plist)], check=False, capture_output=True, text=True
    )
    # A failed unload of a job that was never loaded is fine; one that is still loaded
    # keeps running, so the file stays for another attempt.
    if loaded():
        why = r.stderr.strip() or r.stdout.strip() or f"exit status {r.returncode}"
        raise ScheduleError(
            f"launchctl did not unload {LAUNCHD_LABEL}: {why}. Kept {plist}; try again."
        )
    plist.unlink()
    return True
