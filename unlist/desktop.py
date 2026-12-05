"""The packaged app's one executable.

With no arguments it is the app: the local dashboard in its own window. With a command
(`run-due`, `form-assist 12`, `serve-mcp`, `status`, ...) it is the command line, which
is how the scheduled job, the form helper and the Claude connector call it.
"""

from __future__ import annotations

import contextlib
import socket
import sys
import threading
import time

from unlist import paths, runtime

PREFERRED_PORT = 8787


def _cli_commands() -> set[str]:
    from unlist.cli import main as cli

    return set(cli.commands)


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    # Finder used to pass a process serial number; it is not for us
    args = [a for a in args if not a.startswith("-psn_")]
    if args and (args[0] in _cli_commands() or args[0] in ("--help", "--version")):
        from unlist.cli import main as cli

        cli.main(args=args, prog_name=runtime.APP_NAME)
        return
    run_window(no_window="--no-window" in args)


def _log_to_file() -> None:
    """A windowed app has nowhere to print. Keep what it says under the data folder."""
    if not runtime.is_frozen():
        return
    log_dir = paths.data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    stream = (log_dir / "app.log").open("a", encoding="utf-8", buffering=1)
    paths.make_private(log_dir / "app.log")
    sys.stdout = sys.stderr = stream


def free_port(preferred: int = PREFERRED_PORT) -> int:
    """The usual port when it is free, else whichever one the system hands out."""
    for port in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return int(s.getsockname()[1])
    raise OSError("no free port on 127.0.0.1")


class Server:
    """The dashboard, served from a background thread so a window can own the main one."""

    def __init__(self, port: int) -> None:
        import uvicorn

        from unlist.app.main import create_app

        self.port = port
        self.url = f"http://127.0.0.1:{port}/"
        self._server = uvicorn.Server(
            uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="warning")
        )
        self._thread = threading.Thread(target=self._server.run, name="unlist-app", daemon=True)

    def start(self, timeout: float = 20.0) -> None:
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("the dashboard did not start; see logs/app.log")
            time.sleep(0.05)

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)

    def wait(self) -> None:
        with contextlib.suppress(KeyboardInterrupt):
            while self._thread.is_alive():
                self._thread.join(timeout=0.5)


def run_window(*, no_window: bool = False) -> None:
    from unlist.mcp.server import _load_dotenv

    _load_dotenv()
    paths.data_dir()
    _log_to_file()
    server = Server(free_port())
    server.start()
    try:
        if no_window or not _open_window(server.url):
            if not no_window:
                import webbrowser

                webbrowser.open(server.url)
            print(f"unlist dashboard at {server.url} (localhost only; Ctrl-C to stop)")
            server.wait()
    finally:
        server.stop()


def _open_window(url: str) -> bool:
    """Show the dashboard in a native window and block until it is closed. False when
    no window toolkit is available, so the caller can fall back to the browser."""
    try:
        import webview
    except ImportError:
        return False
    store = paths.data_dir() / "webview"
    store.mkdir(parents=True, exist_ok=True)
    paths.make_private(store)
    # links to breach sources and brokers open in the real browser, not inside the app
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.create_window(
        runtime.APP_NAME, url, width=1320, height=880, min_size=(920, 600), text_select=True
    )
    # not private: the privacy-screen switch is remembered in the page's local storage
    webview.start(private_mode=False, storage_path=str(store))
    return True


if __name__ == "__main__":
    import multiprocessing

    # in a frozen app a multiprocessing child re-runs this file; it must stop here
    multiprocessing.freeze_support()
    main()
