"""Keep one private record for each command run through Sillage.

A record is a small file with two JSON lines. The first is a summary, so a list
of runs never has to read every connection. The second holds the connections.
Command arguments and folders are never written. A keyed digest of them lets
Sillage recognize an earlier run of the same command.
"""

from collections import OrderedDict
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time

VERSION = 1
MAX_RUNS = 500
MAX_COMPARISONS = 32
MAX_CONNECTIONS = 20000
MAX_BYTES = 32 * 1024 * 1024
MAX_PARENTS = 64
LATEST = 1e11  # Past any date a clock can show
STALE = 60  # Seconds without a checkpoint before a run counts as interrupted
STATUSES = ("running", "finished", "interrupted")
_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}")
_COUNTS = ("rx", "tx", "retrans")
_GAPS = ("unknown", "unaddressed", "surviving")
_TOTALS = ("connections", "rx", "tx")


def label(text, limit=80):
    """Return printable text on one line, or an empty string."""
    clean = "".join(c if c.isprintable() else " " for c in str(text))
    return " ".join(clean.split())[:limit]


def launcher():
    """Return the command to type, or an empty string outside a packaged app."""
    here = Path(__file__).resolve().parent
    path = here.parent / "sillage.com" if os.name == "nt" else here / "sillage"
    return str(path) if path.is_file() else ""


def new_id(when):
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime(when)) + "-" + secrets.token_hex(3)


def totals(connections):
    return dict(connections=len(connections), rx=sum(c["rx"] for c in connections),
                tx=sum(c["tx"] for c in connections))


def add(first, second):
    return {key: first[key] + second[key] for key in _TOTALS}


def coverage(protocols):
    """Return the coverage of a run that has not missed anything yet."""
    return dict(protocols=list(protocols), lost=False, truncated=False, **dict.fromkeys(_GAPS, 0))


def _number(value, name, optional=False):
    if optional and value is None:
        return None
    if type(value) not in (int, float) or not 0 <= value < LATEST:  # Also refuses NaN
        raise ValueError(f"Invalid {name} in run record.")
    return value


def _count(value, name):
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError(f"Invalid {name} in run record.")
    return value


def _connection(row):
    parents = row["parents"]
    if type(parents) is not list or len(parents) > MAX_PARENTS or row["proto"] not in ("TCP", "UDP"):
        raise ValueError("Invalid connection in run record.")
    return dict(
        process=label(row["process"]), pid=_count(row["pid"], "process ID"),
        parents=[label(name) for name in parents], proto=row["proto"],
        local=label(row["local"], 64), lport=_count(row["lport"], "port"),
        remote=label(row["remote"], 64), rport=_count(row["rport"], "port"),
        opened=_number(row["opened"], "time"), closed=_number(row["closed"], "time", True),
        measured=row["measured"] is True, **{key: _count(row[key], key) for key in _COUNTS},
    )


def _trace(value):
    if value is None:
        return None
    if (not re.fullmatch("[0-9a-f]{32}", value["trace"])
            or not re.fullmatch("[0-9a-f]{16}", value["parent"])):
        raise ValueError("Invalid trace in run record.")
    return dict(trace=value["trace"], parent=value["parent"])


def _summary(data, now):
    if data["version"] != VERSION or not _ID.fullmatch(data["id"]) or data["status"] not in STATUSES:
        raise ValueError("Unsupported run record.")
    exit_code = data["exit"]
    if exit_code is not None and type(exit_code) is not int:
        raise ValueError("Invalid exit code in run record.")
    coverage, total = data["coverage"], data["totals"]
    status, updated = data["status"], _number(data["updated"], "time")
    if status == "running" and now - updated > STALE:
        status = "interrupted"
    return dict(
        version=VERSION, id=data["id"], name=label(data["name"]) or "command", key=label(data["key"], 64),
        status=status, exit=exit_code, started=_number(data["started"], "time"), updated=updated,
        ended=_number(data["ended"], "time", True), trace=_trace(data["trace"]),
        coverage=dict(
            protocols=[p for p in coverage["protocols"] if p in ("TCP", "UDP")],
            lost=coverage["lost"] is True, truncated=coverage["truncated"] is True,
            **{key: _count(coverage[key], "count") for key in _GAPS},
        ),
        totals={key: _count(total[key], key) for key in _TOTALS},
    )


def watched(summary):
    """Whether Sillage followed the run to its end and kept every report."""
    coverage = summary["coverage"]
    return summary["status"] == "finished" and not coverage["lost"] and not coverage["truncated"]


def complete(summary):
    """Whether every connection of the run is known."""
    return watched(summary) and not any(summary["coverage"][key] for key in _GAPS)


def _patiently(action):
    """Retry while another process holds the file open. Only Windows refuses this."""
    for pause in (0.02, 0.05, 0.1, 0.2, 0.4):
        try:
            return action()
        except PermissionError:
            if os.name != "nt":
                raise
            time.sleep(pause)
    return action()


def _encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


class Store:
    def __init__(self, base):
        self.folder = Path(base) / "runs"
        self._lock = threading.RLock()
        self._comparisons = OrderedDict()

    def _path(self, run):
        # The ID can come from the dashboard, a terminal or an agent.
        if type(run) is not str or not _ID.fullmatch(run):
            raise ValueError("Unknown run.")
        return self.folder / (run + ".jsonl")

    def _write(self, path, data):
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        staged = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
        descriptor = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
            _patiently(lambda: os.replace(staged, path))
        except BaseException:
            staged.unlink(missing_ok=True)
            raise

    def _lines(self, path, count):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = _patiently(lambda: os.open(path, flags))
        with os.fdopen(descriptor, "rb") as stream:
            if os.fstat(descriptor).st_size > MAX_BYTES:
                raise ValueError("Run record is too large.")
            try:
                return [json.loads(stream.readline()) for _ in range(count)]
            except RecursionError as error:
                raise ValueError("Damaged run record.") from error

    def signature(self, argv, folder):
        """Identify a command without recording its arguments or folder."""
        path = self.folder / "key"
        try:
            key = path.read_bytes()
        except FileNotFoundError:
            key = b""
        if len(key) != 32:
            key = secrets.token_bytes(32)
            self._write(path, key)
        text = json.dumps([*argv, folder], ensure_ascii=True).encode()
        return hashlib.blake2b(text, key=key, digest_size=12).hexdigest()

    def save(self, summary, connections, beyond=None):
        """Write a run. The totals also cover connections past the limits."""
        rows, size = [], 0
        for row in connections[:MAX_CONNECTIONS]:
            rows.append(_encode(dict(row, parents=row["parents"][-MAX_PARENTS:])))
            size += len(rows[-1]) + 1
            if size > MAX_BYTES - 65536:  # Leave room for the summary.
                rows.pop()
                break
        total = add(totals(connections), beyond or totals([]))
        coverage = dict(summary["coverage"], truncated=len(rows) < total["connections"])
        record = dict(summary, version=VERSION, coverage=coverage, totals=total)
        run = summary["id"]
        data = f"{_encode(record)}\n[{','.join(rows)}]\n".encode()
        with self._lock:
            self._write(self._path(run), data)
            self._comparisons.pop(run, None)
        return record

    def summaries(self):
        """Return readable runs, newest first."""
        # The CLI and the workbench can change each other's records.
        with self._lock:
            for run in tuple(self._comparisons):
                try:
                    self.stamp(run)
                except (OSError, ValueError):
                    continue  # stamp has evicted the unreadable record.
        found, now = [], time.time()
        for path in self.folder.glob("*.jsonl"):
            if not _ID.fullmatch(path.stem):
                continue
            try:
                found.append(_summary(self._lines(path, 1)[0], now))
            except (OSError, ValueError, KeyError, TypeError):
                continue  # One damaged record must not hide the others.
        # An ID holds whole seconds. Short commands can share one.
        return sorted(found, key=lambda run: (run["started"], run["id"]), reverse=True)

    def listing(self):
        """Return what the dashboard needs to show the list of runs."""
        return dict(command=launcher(), runs=[dict(run, complete=complete(run)) for run in self.summaries()])

    def load(self, run):
        """Return the summary and connections of one run."""
        return self._read(run, 2)

    def summary(self, run):
        return self._read(run, 1)[0]

    def stamp(self, run):
        """Invalidate a comparison if another process changed the file."""
        path = self._path(run)
        with self._lock:
            try:
                info = path.lstat()
            except OSError as error:
                self._comparisons.pop(run, None)
                if isinstance(error, FileNotFoundError):
                    raise ValueError("That run is no longer saved.") from None
                raise
            stamp = info.st_ino, info.st_mtime_ns, info.st_size
            if run in self._comparisons and self._comparisons[run][0] != stamp:
                del self._comparisons[run]
            return stamp

    def compared(self, run):
        """Return the file version and any compact destinations for it."""
        with self._lock:
            stamp = self.stamp(run)
            saved = self._comparisons.get(run)
            return stamp, saved[1] if saved else None

    def remember(self, run, stamp, earlier):
        """Publish a comparison only if all its inputs survived the work."""
        with self._lock:
            if self.stamp(run) != stamp or any(self.stamp(key) != prior for key, (prior, _) in earlier.items()):
                raise ValueError("A run changed during comparison.")
            for key, entry in earlier.items():
                self._comparisons[key] = entry
                self._comparisons.move_to_end(key)
                if len(self._comparisons) > MAX_COMPARISONS:
                    self._comparisons.popitem(last=False)

    def _read(self, run, count):
        path = self._path(run)
        try:
            summary, *rest = self._lines(path, count)
            return _summary(summary, time.time()), [_connection(row) for rows in rest for row in rows]
        except FileNotFoundError:
            raise ValueError("That run is no longer saved.") from None
        except (KeyError, TypeError) as error:
            raise ValueError("Damaged run record.") from error

    def resolve(self, text):
        """Accept a full ID, the end of one, or 'last'."""
        runs = self.summaries()
        if text == "last" and runs:
            return runs[0]["id"]
        matches = [run["id"] for run in runs if text and (run["id"] == text or run["id"].endswith(text))]
        if len(matches) != 1:
            raise ValueError(f"{'More than one run matches' if matches else 'No saved run matches'} {label(text)!r}.")
        return matches[0]

    def earlier(self, summary, limit=10):
        """Return earlier runs of the same command, newest first.

        A run that was cut short says little about what is new.
        """
        return [run for run in self.summaries()
                if run["key"] == summary["key"] and run["started"] < summary["started"]
                and watched(run)][:limit]

    def remove(self, run):
        with self._lock:
            self._path(run).unlink(missing_ok=True)
            self._comparisons.pop(run, None)

    def prune(self, keep=None):
        """Drop the oldest runs, but never one in progress or the one to keep."""
        for summary in self.summaries()[MAX_RUNS:]:
            if summary["id"] != keep and summary["status"] != "running":
                self.remove(summary["id"])
        self._sweep(time.time() - STALE)

    def _sweep(self, before):
        """Delete partial files left by a write that never finished."""
        for path in self.folder.glob(".*.jsonl.*"):
            try:
                if path.lstat().st_mtime < before:
                    path.unlink()
            except FileNotFoundError:
                continue  # Its writer just finished.

    def clear(self):
        """Delete every record. A command still running writes a new one."""
        with self._lock:
            self._comparisons.clear()
            for path in self.folder.glob("*.jsonl"):
                path.unlink(missing_ok=True)
        self._sweep(time.time() - 2)  # A write in progress takes less.
