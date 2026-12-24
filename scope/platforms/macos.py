"""Native services for the Mac application and its private history."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import sqlite3

from . import macos_browser


class SessionInUse(BlockingIOError):
    pass


def prepare():
    os.umask(0o077)
    return Path.home() / "Library" / "Application Support" / "MacScope"


@contextmanager
def exclusive_session(folder):
    """One live sampler at a time. Never rely on a PID or a stale lock file."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SessionInUse() from error
        yield
    finally:
        os.close(descriptor)


def open_history(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    path = folder / "history.sqlite"
    db = sqlite3.connect(path, check_same_thread=False, timeout=3)
    try:
        os.chmod(path, 0o600)
    except OSError:
        db.close()
        raise
    return path, db


def browser(folder):
    return macos_browser.Link(folder)


def collector():
    from collector import Collector
    from . import macos_events

    # A source checkout has no helper. Collection then relies on polling.
    helper = Path(__file__).resolve().parents[2] / "MacOS" / "SillageEvents"
    return Collector(events=macos_events.Connections([helper]))


def inspect_process(pid, started):
    import identity
    return identity.inspect_process(pid, started)


def app_version(process):
    import identity
    return identity.app_version(process["pid"], process["started"])


def routes():
    from . import macos_route
    return macos_route


def analyze(path):
    import trace
    return trace.analyze(path)


def tools():
    return {
        "wireshark": Path("/Applications/Wireshark.app/Contents/MacOS/tshark").is_file(),
        "zeek": (Path.home() / ".local/opt/zeek-9.0.2/bin/zeek").is_file(),
    }
