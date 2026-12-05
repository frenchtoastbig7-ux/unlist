"""How this copy of unlist was started, and how it starts itself again.

Two shapes exist: a source or pip install, where the commands are console scripts and
`python -m unlist.cli`, and the packaged Mac app, where one executable is the window,
the command line and the Claude connector depending on its arguments.
"""

from __future__ import annotations

import sys
from pathlib import Path

APP_NAME = "unlist"
PRODUCT_LINE = "Edge Labs"  # the Sovereign Edge Inc. project this product belongs to
PUBLISHER = "Sovereign Edge Inc."
BUNDLE_ID = "inc.sovereignedge.unlist"


def is_frozen() -> bool:
    """True inside the packaged app."""
    return bool(getattr(sys, "frozen", False))


def self_command(*args: str) -> list[str]:
    """The command line that runs `unlist <args>` with this same copy of the program."""
    if is_frozen():
        return [sys.executable, *args]
    return [sys.executable, "-m", "unlist.cli", *args]


def app_bundle() -> Path | None:
    """The .app this process runs from, or None when it is not the packaged Mac app."""
    if not is_frozen():
        return None
    for parent in Path(sys.executable).resolve().parents:
        if parent.suffix == ".app":
            return parent
    return None


def relocation_problem() -> str:
    """Why this copy must not be registered anywhere by path, or '' when it may be.

    A scheduled job or a Claude connector entry records where the executable is. A copy
    run straight from the disk image, or one macOS is running from a temporary
    translocated path, will not be at that path next time.
    """
    if not is_frozen():
        return ""
    where = str(Path(sys.executable).resolve())
    if "/AppTranslocation/" in where:
        return (
            "macOS is running this copy from a temporary location. Move unlist to the "
            "Applications folder, open it from there, and try again."
        )
    if where.startswith("/Volumes/"):
        return (
            "This copy is running from the disk image. Drag unlist to the Applications "
            "folder, open it from there, and try again."
        )
    return ""
