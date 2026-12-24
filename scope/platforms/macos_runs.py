"""Watch the sockets of one command and everything it starts on macOS."""

import ctypes
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import time

from . import macos_events

HELPER = Path(__file__).resolve().parents[2] / "MacOS" / "SillageEvents"
_WAIT, _WAIT_AGAIN = 5, 0.5
_UNIQUE_INFO, _INCLUDE_EXITED = 17, 1
_COUNTS = ("unknown", "unaddressed", "surviving")


class _UniqueInfo(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_uint8 * 16), ("unique", ctypes.c_uint64), ("parent", ctypes.c_uint64),
                ("version", ctypes.c_int32), ("parent_version", ctypes.c_int32), ("reserved", ctypes.c_uint64 * 2)]


def unique_id(pid):
    """Return the ID macOS never reuses, also for a child that exited but was not reaped."""
    info = _UniqueInfo()
    library = ctypes.CDLL("/usr/lib/libproc.dylib")
    size = library.proc_pidinfo(pid, _UNIQUE_INFO, ctypes.c_uint64(_INCLUDE_EXITED),
                                ctypes.byref(info), ctypes.sizeof(info))
    return info.unique if size == ctypes.sizeof(info) else 0


def _row(line, wall, uptime):
    """Validate one report and place it on the wall clock."""
    row, data = macos_events.parse(line), json.loads(line)
    parents = data["parents"]
    if type(parents) is not list or any(type(name) is not str for name in parents):
        raise ValueError("Invalid parents")
    # The helper's clock stops during sleep, so measure back from now.
    return dict(
        process=row["name"], pid=row["pid"], parents=parents, proto=row["proto"],
        local=row["local"], lport=row["lport"], remote=row["remote"], rport=row["rport"],
        opened=wall - max(0, uptime - row["opened"]), closed=None if data["open"] else wall,
        measured=True, rx=row["rx"], tx=row["tx"], retrans=row["retrans"],
    )


def _marker(line):
    """Return the end of a reading, or None for any other line."""
    if not line.startswith(b"{") or b'"snapshot"' not in line:
        return None
    try:
        data = json.loads(line)
        if any(type(data[key]) is not int or data[key] < 0 for key in ("snapshot", *_COUNTS)):
            return None
        return dict(data, lost=data["lost"] is not False)
    except (ValueError, KeyError, TypeError):
        return None


class Watcher:
    protocols = ("TCP", "UDP")
    settle = 0.4  # Time for the last sockets to close after the command exits

    def __init__(self, command=None):
        command = [os.fspath(part) for part in (command or [HELPER])]
        try:
            # A separate session keeps Ctrl-C and Ctrl-Z away from the helper.
            self._process = subprocess.Popen(
                [*command, "--tree", str(os.getpid())],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=macos_events.PS_ENV, start_new_session=True,
            )
        except OSError as error:
            raise RuntimeError("Sillage's capture helper is missing. Run the copy inside Sillage.app.") from error
        self._number, self._wait, self._gaps = 0, _WAIT, {}
        self._lines = queue.Queue()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        line = self._next(time.monotonic() + _WAIT)
        if line is None or line[0].strip() != b'{"ready":true}':
            self.close()
            raise RuntimeError("This version of macOS did not start connection reports.")

    def _read(self):
        try:
            for line in iter(lambda: self._process.stdout.readline(macos_events.LINE), b""):
                self._lines.put((line, time.time(), time.clock_gettime(time.CLOCK_UPTIME_RAW)))
        except (OSError, ValueError):
            pass
        finally:
            self._lines.put(None)

    def _next(self, deadline):
        try:
            item = self._lines.get(timeout=max(0, deadline - time.monotonic()))
        except queue.Empty:
            return None
        if item is None:
            self._lines.put(None)  # Keep the end of the stream visible.
        return item

    def _send(self, text):
        try:
            self._process.stdin.write(text.encode("utf-8", "replace"))
            self._process.stdin.flush()
        except (OSError, ValueError):
            pass  # The next reading has no marker and reports the loss.

    def started(self, pid, name):
        """Identify the command itself, before its exit status is collected."""
        unique = unique_id(pid)
        if unique:
            self._send(f"={unique} {name}\n")

    def poll(self, last=False):
        """Return newly closed sockets, open sockets and what this reading could not see."""
        self._number += 1
        self._send(f"?{self._number}\n")
        closed, live, damaged, marker = [], [], False, None
        deadline = time.monotonic() + (_WAIT if last else self._wait)
        while marker is None:
            item = self._next(deadline)
            if item is None:
                # A stopped helper must not hold up every reading.
                self._wait = _WAIT_AGAIN
                break
            marker = _marker(item[0])
            if marker is not None:
                if marker["snapshot"] != self._number:
                    marker, live = None, []  # A late answer to an earlier request.
                continue
            try:
                row = _row(*item)
                (live if row["closed"] is None else closed).append(row)
            except (ValueError, KeyError, TypeError, RecursionError):
                damaged = True
        if marker is not None:
            self._wait = _WAIT
            # Programs still running matter only once the command has ended.
            self._gaps = {key: marker[key] for key in _COUNTS if last or key != "surviving"}
        return closed, live, dict(self._gaps, lost=damaged or marker is None or marker["lost"])

    def close(self):
        for action in (self._process.stdin.close, lambda: self._process.wait(2)):
            try:
                action()
            except (OSError, subprocess.TimeoutExpired):
                self._process.kill()
        self._process.wait()
        self._reader.join(2)
        self._process.stdout.close()
