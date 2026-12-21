"""Run Packet Lab analyzers under the macOS sandbox on one private copy."""

import atexit
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time

import capture_summary as summary

WIRESHARK = Path("/Applications/Wireshark.app/Contents/MacOS")
ZEEK = Path.home() / ".local/opt/zeek-9.0.2/bin/zeek"
SANDBOX = Path("/usr/bin/sandbox-exec")
_busy = threading.Lock()
_closing = threading.Event()

# Restrict each offline parser, including its plugins, independently of the UI.
PROFILE = """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath (param "TRACEDIR")) (literal "/dev/null"))
"""
# A small exec wrapper avoids preexec_fn in the multi-threaded dashboard process.
LIMITS = """import os, resource, sys
for kind, limit in [(resource.RLIMIT_FSIZE, 56*1024**2), (resource.RLIMIT_CPU, 25),
                    (resource.RLIMIT_CORE, 0)]:
    resource.setrlimit(kind, (limit, limit))
os.execv(sys.argv[1], sys.argv[1:])
"""


def _shutdown():
    # The UI closes its pipe on exit. Give the daemon worker time to stop the
    # current parser and remove the private copy before Python exits.
    _closing.set()
    if _busy.acquire(timeout=1):
        _busy.release()


def _check(deadline):
    if _closing.is_set():
        raise ValueError("Trace import canceled.")
    if time.monotonic() >= deadline:
        raise ValueError("Trace analysis timed out. Try a shorter capture.")


def _copy_capture(path, destination, deadline):
    """Read through one non-following descriptor and never give the parsers a user path."""
    _check(deadline)
    if not path.is_absolute() or path.suffix.lower() not in {".pcap", ".pcapng"}:
        raise ValueError("Select a local .pcap or .pcapng file.")
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Select a regular capture file. Links and devices are unsupported.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > summary.MAX_INPUT:
            raise ValueError("Select a regular capture file of at most 50 MiB.")
        magic = source.read(4)
        if magic not in summary.MAGIC:
            raise ValueError("The selected file is not an uncompressed pcap or pcapng trace.")
        with destination.open("xb") as target:
            target.write(magic)
            remaining = info.st_size - len(magic)
            while remaining > 0:
                _check(deadline)
                data = source.read(min(remaining, 1024 ** 2))
                if not data:
                    raise ValueError("The capture changed during import. Select a completed file.")
                target.write(data)
                remaining -= len(data)
        final = os.fstat(source.fileno())
        if (final.st_size, final.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
            raise ValueError("The capture changed during import. Select a completed file.")


def _check_logs(root):
    # A parser may finish between polls. Check its final output as well.
    total = 0
    for log in root.glob("*.log"):
        if not stat.S_ISREG((info := log.lstat()).st_mode):
            raise ValueError("Unexpected trace log format.")
        total += info.st_size
        if total > summary.MAX_LOGS:
            raise ValueError("Trace analysis exceeded the log limit. Try a shorter capture.")


def _run(root, deadline, binary, args, output=None):
    _check(deadline)
    if not os.access(binary, os.X_OK):
        raise ValueError(f"{binary.name} is unavailable. Check the Wireshark and Zeek installations.")
    if not os.access(SANDBOX, os.X_OK):
        raise ValueError("macOS parser isolation is unavailable. Trace import is disabled.")
    env = dict(HOME=str(root), TMPDIR=str(root), PATH="/usr/bin:/bin",
               LANG="C", LC_ALL="C", ZEEK_DNS_FAKE="1", WIRESHARK_CONFIG_DIR=str(root))
    cmd = [sys.executable, "-I", "-S", "-c", LIMITS, str(SANDBOX),
           "-D", "TRACEDIR=" + str(root), "-p", PROFILE, str(binary), *args]
    # A previous tool may already have created a file in the sandbox.
    # Never truncate or follow an existing entry on the host's behalf.
    with (open(root / output, "xb") if output else open(os.devnull, "wb")) as stdout:
        with subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                              stdout=stdout, stderr=subprocess.DEVNULL) as child:
            try:
                while child.poll() is None:
                    _check(deadline)
                    if binary == ZEEK:
                        _check_logs(root)
                    try:
                        child.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
            _check(deadline)
            if binary == ZEEK:
                _check_logs(root)
            if child.returncode:
                raise ValueError(f"{binary.name} could not process this capture. Try a smaller, "
                                 "complete trace from a single interface.")


@contextmanager
def _output(path):
    """Refuse links, devices and pipes, even if the parser has already exited."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("Unexpected trace output format.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not os.path.samestat(before, info) or info.st_nlink != 1:
            raise ValueError("Trace output changed during import.")
        yield stream


def _project(root, owners, result, deadline):
    with ExitStack() as stack:
        logs = {}
        for name in summary.LOGS:
            try:
                logs[name] = stack.enter_context(_output(root / (name + ".log")))
            except FileNotFoundError:
                continue
        summary.project(logs, owners, result, lambda: _check(deadline))


def _analyze(path):
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Select a valid capture file.")
    capture = Path(path)
    deadline = time.monotonic() + summary.TIMEOUT
    try:
        with tempfile.TemporaryDirectory(prefix="macscope-") as temp:
            atexit.register(_shutdown)
            root = Path(temp).resolve()
            _copy_capture(capture, root / "input", deadline)
            _run(root, deadline, WIRESHARK / "capinfos", summary.capinfos_args(), "stats")
            with _output(root / "stats") as stats:
                result, kind = summary.stats(stats.read(summary.MAX_RECORD + 1), capture.name)
            owners = {}
            source = "input"
            if kind == "pcapng":
                _run(root, deadline, WIRESHARK / "tshark", summary.tshark_args(), "owners")
                with _output(root / "owners") as rows:
                    owners = summary.owners(rows, lambda: _check(deadline))
                _run(root, deadline, WIRESHARK / "editcap", summary.editcap_args())
                source = "converted.pcap"
            _run(root, deadline, ZEEK, summary.zeek_args(source))
            _project(root, owners, result, deadline)
            return result
    except (OSError, UnicodeError) as exc:
        raise ValueError("Unable to read this capture locally. Check permissions and file integrity.") from exc


def analyze(path: str) -> dict:
    """Return a metadata summary. The originator is 'local' even for inbound flows."""
    if not _busy.acquire(blocking=False):
        raise ValueError("A trace is already being imported. Wait for it to finish.")
    try:
        return _analyze(path)
    finally:
        atexit.unregister(_shutdown)
        _busy.release()
