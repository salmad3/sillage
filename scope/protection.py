"""One local, read-only file check. Only a bounded verdict crosses the dashboard pipe."""

import calendar
from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time

MAX_FILE = 64 * 1024**2
MAX_OUTPUT = 16384
TIMEOUT = 120
OPTIONS = (
    "--stdout", "--official-db-only=yes", "--fail-if-cvd-older-than=3",
    "--alert-encrypted=yes", "--alert-exceeds-max=yes", "--bytecode-unsigned=no",
    "--follow-file-symlinks=0", "--follow-dir-symlinks=0", "--tempdir=tmp",
    "--max-filesize=64M", "--max-scansize=128M", "--max-recursion=16",
    "--max-scantime=120000", "input",
)


class Incomplete(Exception):
    """Only fixed reason codes belong here. Never use a filename or scanner message."""


def _plain(info):
    return not (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_flags", 0) & 0x40000000  # Darwin SF_DATALESS
                or (getattr(info, "st_file_attributes", 0) or 0) & (
                    stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE
                    | 0x40000 | 0x400000))  # Windows recall on open or data access


def _program():
    if sys.platform == "darwin":
        path = Path("/usr/local/clamav/bin/clamscan")
    elif os.name == "nt":
        path = Path(r"C:\Program Files\ClamAV\clamscan.exe")
    else:
        return None
    try:
        if all(_plain(p.lstat()) for p in reversed(path.parents)) and _plain(path.lstat()):
            if path.is_file() and os.access(path, os.X_OK):
                return path
    except OSError:
        pass
    return None


def _verify_program(program):
    if sys.platform == "darwin":
        # Use the identifier and Team ID of Cisco's official macOS package.
        requirement = 'anchor apple generic and identifier "clamscan" and certificate leaf[subject.OU] = "DE8Y96K9QP"'
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, program],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env={}, check=True, timeout=5)


def _prepare(job):
    if os.name == "nt":
        from platforms.windows import clamav
        installed = job.program.parent
        job.program = job.runtime / "engine" / "clamscan.exe"
        clamav.stage(installed, job.program.parent, job.check)
        job.certs = job.program.parent / "certs"
        job.source_database = installed / "database"
        job.database = job.runtime / "database"
        # Reading the daily header alone does not establish that ClamAV
        # can resolve and authenticate every database in Program Files.
        job.source_stamps = _databases(job.source_database)
        try:
            clamav.stage_databases(job.source_database, job.database, job.check)
        except OSError:
            raise Incomplete("stale") from None
    else:
        _verify_program(job.program)


def _databases(directory):
    # An up-to-date daily file alone is not a full set of signatures.
    # Refuse to bind a result to a version that changed during the check.
    stamps = {}
    try:
        if not _plain(directory.lstat()):
            raise Incomplete("stale")
        for name in ("main", "daily", "bytecode"):
            for suffix in (".cld", ".cvd"):
                try:
                    info = (directory / (name + suffix)).lstat()
                except FileNotFoundError:
                    continue
                if not _plain(info) or not stat.S_ISREG(info.st_mode) or not info.st_size:
                    raise Incomplete("stale")
                stamps[name + suffix] = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
            if name != "bytecode" and not any(name + ext in stamps for ext in (".cld", ".cvd")):
                raise Incomplete("stale")
    except OSError:
        raise Incomplete("stale") from None
    return stamps


def _selected(value):
    if not isinstance(value, str) or not value or "\0" in value:
        raise Incomplete("invalid_file")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise Incomplete("invalid_file")
    if os.name == "nt":
        from platforms.windows import storage
        reserved = os.path.isreserved(path) if hasattr(os.path, "isreserved") else path.is_reserved()
        if (len(path.drive) != 2 or ":" in value[2:] or reserved
                or storage._api()[0].GetDriveTypeW(path.anchor) != 3):
            raise Incomplete("invalid_file")
    if any(not _plain(p.lstat()) for p in reversed(path.parents)):
        raise Incomplete("invalid_file")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not _plain(before):
        raise Incomplete("invalid_file")
    if before.st_size == 0:
        raise Incomplete("empty")
    if before.st_size > MAX_FILE:
        raise Incomplete("too_large")
    return path, before


def _unchanged(before, after, *, opening=False):
    # Windows path stat can report creation in ctime while fstat reports
    # the last metadata change. Compare birth times across those APIs and
    # retain the change-time check between two reads of the same handle.
    stamp = "st_birthtime_ns" if opening and os.name == "nt" else "st_ctime_ns"
    if (not os.path.samestat(before, after) or not _plain(after)
            or (before.st_size, before.st_mtime_ns, getattr(before, stamp, before.st_ctime_ns))
            != (after.st_size, after.st_mtime_ns, getattr(after, stamp, after.st_ctime_ns))):
        raise Incomplete("changed")


def _open(path):
    if os.name == "nt":
        from platforms.windows import storage
        return storage.open_reader(path)
    # Darwin O_NOFOLLOW_ANY protects every path component. Combining it
    # with O_NOFOLLOW is invalid.
    flags = os.O_RDONLY | os.O_NONBLOCK | (0x20000000 if sys.platform == "darwin" else os.O_NOFOLLOW)
    return os.fdopen(os.open(path, flags), "rb")


def _copy(job, path, before):
    # The child sees a fixed name. Passing a path in argv discloses it to
    # other processes, and clamscan itself writes a copy even for stdin.
    with _open(path) as stream:
        fd = stream.fileno()
        opened = os.fstat(fd)
        _unchanged(before, opened, opening=True)
        if sys.platform == "darwin":
            import ctypes as c
            # Darwin sys/mount.h puts MNT_LOCAL in f_flags at offset 64
            # for 64-bit inodes. Intel's unversioned symbol uses the old layout.
            fs = c.create_string_buffer(4096)
            libc = c.CDLL("/usr/lib/libSystem.B.dylib")
            fstatfs = getattr(libc, "fstatfs$INODE64", libc.fstatfs)
            if fstatfs(fd, fs) or not c.c_uint32.from_buffer(fs, 64).value & 0x1000:
                raise Incomplete("invalid_file")
        remaining = before.st_size
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        target = os.open(job.folder / "input", flags, 0o600)
        with os.fdopen(target, "wb") as copy:
            while remaining:
                job.check()
                chunk = stream.read(min(remaining, 1024**2))
                if not chunk:
                    raise Incomplete("changed")
                copy.write(chunk)
                remaining -= len(chunk)
        _unchanged(opened, os.fstat(fd))


def _cache(profile):
    # Only the exclusive desktop session uses the per-user cache. A replay
    # or test profile never touches another installation's pending cleanup.
    if sys.platform == "darwin":
        # A disposable app can override HOME without changing Darwin's
        # per-user cache. Check the account's actual profile before recovery.
        from pwd import getpwuid
        account = Path(getpwuid(os.getuid()).pw_dir)
        if profile == account / "Library/Application Support/MacScope":
            return Path(os.confstr(65538)).resolve() / "Sillage-FileCheck"  # _CS_DARWIN_USER_CACHE_DIR
    if os.name == "nt" and profile == Path(os.environ["LOCALAPPDATA"]) / "Sillage":
        return profile.parent / "Temp" / "Sillage-FileCheck"
    return profile / ".scan-jobs"


def _private(parent, *, create):
    if os.name == "nt":
        from platforms.windows import storage
        storage.private(parent, create=create)
    else:
        if create:
            parent.mkdir(mode=0o700, exist_ok=True)
        info = parent.lstat()
        if (not _plain(info) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise Incomplete("cleanup")


def _recover(parent):
    # Only the private workspace named by our interrupted check. Never walk
    # unrelated directories on launch. The profile lock excludes live jobs.
    marker = parent / "active"
    try:
        _private(parent, create=False)
    except FileNotFoundError:
        return
    try:
        info = marker.lstat()
    except FileNotFoundError:
        return
    if not _plain(info) or not stat.S_ISREG(info.st_mode):
        raise Incomplete("cleanup")
    with _open(marker) as stream:
        name = stream.read(64)
    if not re.fullmatch(rb"sillage-lab-[0-9a-f]{32}", name):
        raise Incomplete("cleanup")
    folder = parent / name.decode()
    try:
        info = folder.lstat()
    except FileNotFoundError:
        pass
    else:
        if not _plain(info) or not stat.S_ISDIR(info.st_mode):
            raise Incomplete("cleanup")
        shutil.rmtree(folder)
    marker.unlink()


@contextmanager
def _private_folder(job, parent):
    if os.name == "nt":
        from platforms.windows import sandbox
        # Resolve the verified runtime and public definitions inside the
        # disposable AppContainer profile. Only the selected document needs
        # the independent recovery marker outside that profile.
        with sandbox._identity() as job.sid, \
                sandbox.workspace(job.sid, sandbox.profile_root(job.sid)) as job.runtime, \
                sandbox.workspace(job.sid, parent) as job.folder:
            sandbox.output_directory(job.folder / "tmp", job.sid, scratch=True)
            yield
    else:
        job.folder = parent / ("sillage-lab-" + secrets.token_hex(16))
        job.folder.mkdir(mode=0o700)
        try:
            (job.folder / "tmp").mkdir(mode=0o700)
            yield
        finally:
            shutil.rmtree(job.folder)


@contextmanager
def _workspace(job, parent):
    try:
        _private(parent, create=True)
        _recover(parent)
    except (OSError, ValueError):
        raise Incomplete("cleanup") from None
    marker = parent / "active"
    try:
        with _private_folder(job, parent):
            with marker.open("xb") as stream:
                stream.write(job.folder.name.encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            yield
    finally:
        if hasattr(job, "folder"):
            if job.folder.exists():
                raise Incomplete("cleanup")
            try:
                marker.unlink(missing_ok=True)
            except OSError:
                raise Incomplete("cleanup") from None


def _scratch(root):
    """Bound extracted files independently of compressed input and CLI output."""
    space, entries, folders = 128 * 1024**2, 4096, [root]
    while folders:
        try:
            listing = os.scandir(folders.pop())
        except FileNotFoundError:
            continue
        with listing as children:
            for entry in children:
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue  # Normal extraction also removes files as it runs.
                space -= info.st_size
                entries -= 1
                if not _plain(info) or space < 0 or entries < 0:
                    raise Incomplete("limit")
                if stat.S_ISDIR(info.st_mode):
                    folders.append(entry.path)


# No network or process creation. The engine gets one private copy, the
# installed signatures and its system dependencies. Scratch alone is writable.
_PROFILE = """(version 1)
(deny default)
(import "dyld-support.sb")
(allow process-exec (literal (param "PROGRAM")))
(allow sysctl-read)
(allow file-map-executable
    (subpath (param "LIB")) (subpath "/System/Library") (subpath "/usr/lib"))
(allow file-read-metadata
    (path-ancestors (param "WORK") (param "DATABASE") (param "CERTS")
                    (param "LIB") (param "PROGRAM")))
(allow file-read*
    (literal (param "PROGRAM")) (subpath (param "LIB")) (subpath (param "CERTS"))
    (subpath (param "DATABASE")) (subpath (param "WORK"))
    (subpath "/System/Library") (subpath "/usr/lib") (subpath "/usr/share")
    (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom"))
(allow file-write* (subpath (param "SCRATCH")) (literal "/dev/null"))
"""


def _run(job, arguments):
    job.check()
    argv = [str(job.program), "--database=" + str(job.database), *arguments]
    scratch = str(job.folder / "tmp")
    env = dict(TZ="UTC0", LANG="C", LC_ALL="C", TMPDIR=scratch, TEMP=scratch, TMP=scratch)
    if os.name == "nt":
        from platforms.windows import sandbox
        env["CVD_CERTS_DIR"] = str(job.certs)
        return sandbox.execute(job.folder, job.sid, argv, env, job.cancelled, job.deadline,
                               memory=3072, limit=MAX_OUTPUT, diagnostics=True, cpu=TIMEOUT,
                               monitor=lambda: _scratch(scratch))
    cmd = ["/usr/bin/sandbox-exec", "-D", "SCRATCH=" + scratch, "-D", "WORK=" + str(job.folder),
           "-D", "PROGRAM=" + str(job.program), "-D", "LIB=" + str(job.library),
           "-D", "CERTS=" + str(job.certs), "-D", "DATABASE=" + str(job.database),
           "-p", _PROFILE, *argv]
    with subprocess.Popen(cmd, env=env, cwd=job.folder, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        try:
            os.set_blocking(child.stdout.fileno(), False)
            response = bytearray()
            while True:
                job.check()
                _scratch(scratch)
                block = child.stdout.read(MAX_OUTPUT + 1)
                if block:
                    response.extend(block)
                    if len(response) > MAX_OUTPUT:
                        raise Incomplete("limit")
                elif block == b"" and child.poll() is not None:
                    return child.returncode, bytes(response)
                else:
                    job.cancelled.wait(.05)
        finally:
            if child.poll() is None:
                child.kill()


def _version(job, facts):
    code, raw = _run(job, ("--version",))
    # Revisit supported branches and the minimum patched versions with
    # each upstream release. The daily stamp is printed in the child's TZ.
    version = re.fullmatch(rb"ClamAV (1\.([45])\.([0-9]{1,4}))(?:/[1-9]\d*/([^/\r\n]+))?", raw.strip())
    if code or not version or int(version[3]) < (7 if version[2] == b"4" else 5):
        raise Incomplete("unsupported")
    facts["engine"] = version[1].decode()
    try:
        date = time.strptime((version[4] or b"").decode("ascii"), "%a %b %d %H:%M:%S %Y")
        published = calendar.timegm(date)
    except ValueError:
        raise Incomplete("stale") from None
    if not -300 <= time.time() - published <= 3 * 86400:
        raise Incomplete("stale")
    facts["definitions"] = published


def _verdict(code, raw, version):
    # A skipped target or an empty signature set can exit successfully.
    # Require one affirmative file record and its matching full summary.
    if len(raw) > MAX_OUTPUT:
        raise Incomplete("limit")
    if code == 2 and b"Virus database is older than" in raw:
        raise Incomplete("stale")
    lines = raw.decode("ascii").splitlines()
    if (code not in (0, 1) or len(lines) != 13 or lines[1:3] != ["", "----------- SCAN SUMMARY -----------"]
            or not re.fullmatch(r"Known viruses: [1-9]\d*", lines[3])
            or lines[4:8] != [f"Engine version: {version}", "Scanned directories: 0", "Scanned files: 1",
                              f"Infected files: {code}"]
            or not all(line.startswith(key) for line, key in zip(lines[8:], (
                "Data scanned: ", "Data read: ", "Time: ", "Start Date: ", "End Date: ")))
            or re.search(rb"warning|error", raw, re.I)):
        raise Incomplete("failed")
    if code == 0 and lines[0] == "input: OK":
        return dict(state="no_match")
    match = re.fullmatch(r"input: ([A-Za-z0-9._-]{1,128}) FOUND", lines[0])
    if code != 1 or not match or match[1].endswith(".UNOFFICIAL"):
        raise Incomplete("failed")
    signature = match[1]
    if signature.startswith("Heuristics.Encrypted"):
        raise Incomplete("encrypted")
    if signature.startswith("Heuristics.Limits."):
        raise Incomplete("limit")
    return dict(state="match", signature=signature)


class _Job:
    def __init__(self, program):
        self.program = program
        self.database = Path("/usr/local/clamav/share/clamav")
        self.source_stamps = None
        self.library = Path("/usr/local/clamav/lib")
        self.certs = Path("/usr/local/clamav/etc/certs")
        self.cancelled = threading.Event()
        self.clear = False
        self.started = time.monotonic()
        self.deadline = self.started + TIMEOUT

    def check(self):
        if self.cancelled.is_set() or time.monotonic() >= self.deadline:
            raise Incomplete("timeout")

    def scan(self, value, parent):
        facts = {}
        try:
            self.check()
            try:
                path, before = _selected(value)
            except OSError:
                raise Incomplete("unreadable") from None
            facts["bytes"] = before.st_size
            with _workspace(self, parent):
                try:
                    _prepare(self)
                except (OSError, subprocess.SubprocessError):
                    raise Incomplete("unsupported") from None
                databases = _databases(self.database)
                _version(self, facts)
                try:
                    _copy(self, path, before)
                except OSError:
                    raise Incomplete("unreadable") from None
                code, raw = _run(self, OPTIONS)
                self.check()
                if (_databases(self.database) != databases
                        or self.source_stamps is not None and _databases(self.source_database) != self.source_stamps):
                    raise Incomplete("stale")
                try:
                    _unchanged(before, path.lstat())
                except OSError:
                    raise Incomplete("changed") from None
                answer = _verdict(code, raw, facts["engine"])
        except Incomplete as failure:
            reason = failure.args[0]
            answer = dict(state="unavailable" if reason == "unsupported" else "incomplete", reason=reason)
        except Exception:
            # Do not relay exceptions, command lines or tool diagnostics.
            answer = dict(state="incomplete", reason="timeout" if time.monotonic() >= self.deadline else "failed")
        return dict(answer, **facts, elapsed=round(time.monotonic() - self.started, 2))


class Scanner:
    """The graph and command loops never wait on the parser or history writes."""

    def __init__(self, profile):
        self.lock = threading.Lock()
        self.job = self.worker = self.result = None
        self.parent = None
        try:
            self.parent = _cache(profile)
            _recover(self.parent)
        except (KeyError, OSError, TypeError, ValueError, Incomplete):
            self.result = dict(state="incomplete", reason="cleanup")

    def status(self):
        with self.lock:
            if self.result:
                return self.result.copy()
        if not _program():
            return dict(state="unavailable", reason="missing")
        return dict(state="idle")

    def start(self, value):
        program = _program()
        with self.lock:
            if self.job:
                return dict(state="incomplete", reason="busy")
            if self.parent is None:
                return dict(state="incomplete", reason="cleanup")
            if not program:
                if self.result and self.result.get("reason") == "cleanup":
                    return self.result.copy()
                self.result = None
                return dict(state="unavailable", reason="missing")
            self.job = _Job(program)
            self.result = dict(state="running")
            self.worker = threading.Thread(target=self._work, args=(value,), daemon=True)
            try:
                self.worker.start()
            except RuntimeError:
                self.worker = self.job = self.result = None
                return dict(state="incomplete", reason="failed")
            return self.result.copy()

    def _work(self, value):
        answer = self.job.scan(value, self.parent)
        with self.lock:
            if answer.get("reason") == "cleanup":
                self.result = dict(state="incomplete", reason="cleanup")
            elif self.job.cancelled.is_set():
                self.result = None if self.job.clear else dict(state="cancelled")
            else:
                self.result = answer
            self.job = None

    def cancel(self, *, clear=False):
        with self.lock:
            if self.result and self.result.get("reason") == "cleanup":
                return self.result.copy()
            self.result = None
            if self.job:
                self.job.clear |= clear
                self.job.cancelled.set()
                self.result = dict(state="stopping")
                return self.result.copy()
            return dict(state="idle")

    def close(self):
        self.cancel(clear=True)
        if self.worker:
            self.worker.join(timeout=8 if os.name == "nt" else 1)
