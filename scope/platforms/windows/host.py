"""Windows services for the shared workbench. No services start on import."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat

from . import storage


class SessionInUse(BlockingIOError):
    pass


def prepare():
    local = Path(os.environ["LOCALAPPDATA"])
    if not local.is_absolute():
        raise ValueError("Expected an absolute local application data path.")
    return local / "Sillage"


def _regular(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Sillage requires a local folder with no linked history files.")


@contextmanager
def exclusive_session(folder):
    import msvcrt

    storage.private(folder)
    path = folder / "session.lock"
    _regular(path)
    with path.open("a+b") as handle:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as error:
            raise SessionInUse("This history is open in another Sillage window.") from error
        yield  # Closing the handle also releases the byte-range lock after a crash.


def open_history(folder):
    storage.private(folder)
    path = folder / "history.sqlite"
    for suffix in ("", "-journal", "-wal", "-shm"):
        _regular(folder / (path.name + suffix))
    db = sqlite3.connect(path, check_same_thread=False, timeout=3)
    try:
        # The Windows preview stored a placeholder zero on every socket.
        # From version 1 onward, only a measured RTT can be zero.
        if db.execute("PRAGMA user_version").fetchone()[0] == 0:
            with db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='connections'").fetchone():
                    db.execute("UPDATE connections SET rtt=NULL WHERE rtt=0")
                db.execute("PRAGMA user_version=1")
    except sqlite3.Error:
        db.close()
        raise
    return path, db


def collector():
    from .collector import Collector
    from .tcp_events import Connections
    from .udp import Datagrams
    return Collector(datagrams=Datagrams(), connections=Connections())


def browser(folder):
    from .browser import Link
    return Link(folder)


def inspect_process(pid, started, lifetime):
    from .identity import inspect_process
    return inspect_process(pid, started, lifetime)


def app_version(process):
    from .identity import app_version
    return app_version(process["pid"], process["lifetime"])


def routes():
    from . import route
    return route


def tools():
    from . import analyzers
    return dict(packetLab=True, **analyzers.available())


def analyze(path):
    from . import lab
    return lab.analyze(path)
