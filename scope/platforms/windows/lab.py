"""Read one native picker selection and send a bounded copy to the packet worker."""

import json
import os
from pathlib import Path
import stat
import threading

from . import analyzers, sandbox, storage


_MAX_INPUT = 50 * 1024**2
_busy = threading.Lock()
_closing = threading.Event()
_LOCAL = "Select a local .pcap or .pcapng file without links or redirects."
_INVALID = "Could not analyze this capture in isolation. Try a shorter, uncompressed capture."


def _read(path):
    kernel, _ = storage._api()
    if (not path.is_absolute() or len(path.drive) != 2 or ".." in path.parts
            or ":" in str(path)[2:] or os.path.isreserved(path)
            or path.suffix.lower() not in {".pcap", ".pcapng"}
            or kernel.GetDriveTypeW(path.anchor) != 3):
        raise ValueError(_LOCAL)
    for parent in reversed(path.parents):
        if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(_LOCAL)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(_LOCAL)

    # Open the final component without following a reparse point. Share
    # reads only and check the file identity again on the open descriptor.
    try:
        stream = storage.open_reader(path)
    except OSError:
        raise ValueError("Close other writers and select a readable capture.") from None
    with stream:
        info = os.fstat(stream.fileno())
        if not os.path.samestat(info, before) or not stat.S_ISREG(info.st_mode):
            raise ValueError(_LOCAL)
        if info.st_size > _MAX_INPUT:
            raise ValueError("Choose a capture of at most 50 MiB.")
        data = stream.read(info.st_size)
        if len(data) != info.st_size:
            raise ValueError("Select a complete capture.")
        return data


def shutdown():
    # EOF stops the workbench. Give the daemon import thread time to
    # terminate the job and remove the staged interpreter and profile.
    _closing.set()
    if _busy.acquire(timeout=15):
        _busy.release()


def analyze(path):
    if not _busy.acquire(blocking=False):
        raise ValueError("Another capture is being analyzed.")
    try:
        if _closing.is_set():
            raise ValueError("Capture import canceled.")
        path = Path(path)
        data = _read(path)
        if analyzers.available()["wireshark"]:
            return analyzers.analyze(data, path.name, _closing)
        try:
            result = json.loads(sandbox.run(data, _closing))
        except (ValueError, RecursionError):
            raise ValueError(_INVALID) from None
        if "error" in result:
            raise ValueError(result["error"])
        return dict(result, filename=path.name, engine="builtin")
    except OSError:
        # Never relay a local path, worker output or raw system error to the page.
        raise ValueError(_INVALID) from None
    finally:
        _busy.release()
