"""macOS Site Inspector registration and private datagram receiver."""

import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import time

from browserlink import EXT, History, decode_packet
from browsers import DIRECTORIES
from components import SITE_INSPECTOR as FILES

ROOT = Path(__file__).resolve().parents[1]
HOST = "local.macscope.brave"
DESCRIPTION = "Sillage · Site Inspector"
# Only these exact app and registration pairs are eligible for replacement.
HOST_DESCRIPTIONS = {
    "Sillage.app": DESCRIPTION,
    "Wireglass.app": "Wireglass · Site Inspector",
    "MacScope.app": "MacScope · Brave Sources",
}


def _replace(path, data):
    if path.is_symlink() or (
        path.exists() and (not path.is_file() or path.stat().st_uid != os.getuid())
    ):
        raise ValueError("Unexpected file in the Site Inspector setup folder.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


class Link(History):
    def __init__(self, base, support=None):
        super().__init__()
        self.base = Path(base)
        self.folder = self.base / "BraveSource"
        self.path = self.base / "brave.sock"
        self.support = support or Path.home() / "Library/Application Support"
        self.registrations = tuple(
            self.support / folder / "NativeMessagingHosts" / (HOST + ".json")
            for folder in DIRECTORIES
        )
        # Chrome and Brave share the original macOS registration.
        self.registration = self.support / "Google/Chrome/NativeMessagingHosts" / (HOST + ".json")
        self.sock = None
        self.thread = None

    @property
    def listening(self):
        return self.sock is not None

    @staticmethod
    def manifest():
        return dict(
            name=HOST,
            description=DESCRIPTION,
            path=str(ROOT / "brave_host"),
            type="stdio",
            allowed_origins=["chrome-extension://" + EXT + "/"],
        )

    def safe_directory(self, directory):
        # Never follow a redirected profile root or host directory, including
        # when looking for registrations to remove after an app update.
        folder = self.support
        for part in directory.relative_to(self.support).parts:
            folder = folder / part
            try:
                meta = folder.lstat()
            except FileNotFoundError:
                break
            if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid()
                    or meta.st_mode & 0o022):
                return False
        return True

    def registered(self, moved=False, file=None):
        f = file or self.registration
        try:
            if (
                not self.safe_directory(f.parent)
                or f.is_symlink()
                or not f.is_file()
                or f.stat().st_uid != os.getuid()
                or f.stat().st_size >= 4096
            ):
                return False
            old, expected = json.loads(f.read_bytes()), self.manifest()
            if old == expected:
                return True
            if not moved or not isinstance(old, dict):
                return False
            # A previous bundle may be gone. Match its path without opening
            # it and still require the exact host, transport and sole origin.
            path = old.get("path")
            if type(path) is not str or "\x00" in path:
                return False
            parts = path.split("/")
            if (
                len(parts) < 5
                or parts[0]
                or any(p in ("", ".", "..") for p in parts[1:])
                or parts[-3:] != ["Contents", "Resources", "brave_host"]
            ):
                return False
            description = HOST_DESCRIPTIONS.get(parts[-4])
            return description is not None and old == dict(
                expected, path=path, description=description
            )
        except (OSError, ValueError, RecursionError):
            return False

    def install(self):
        host = ROOT / "brave_host"
        if not host.is_file() or not os.access(host, os.X_OK):
            raise ValueError("The Site Inspector helper is missing. Reinstall Sillage.")
        # Register in existing browser roots only. The shared Chrome path is
        # required even when only Brave is installed. Check all paths before writing.
        files = []
        for file in self.registrations:
            if file != self.registration and not file.parent.parent.is_dir():
                continue
            if not self.safe_directory(file.parent):
                raise ValueError("Cannot safely prepare the native host folder.")
            if (file.is_symlink() or file.exists()) and not self.registered(True, file):
                raise ValueError("A different native host registration already exists. No changes made.")
            files.append(file)
        self.folder.mkdir(mode=0o700, exist_ok=True)
        if self.folder.is_symlink() or self.folder.stat().st_uid != os.getuid():
            raise ValueError("Cannot safely prepare the Site Inspector folder.")
        for name in FILES:
            _replace(self.folder / name, (ROOT / "BraveSource" / name).read_bytes())
        manifest = json.dumps(self.manifest(), indent=2).encode()
        for file in files:
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _replace(file, manifest)

    def unregister(self):
        for file in self.registrations:
            if self.registered(moved=True, file=file):
                try:
                    file.unlink()
                except OSError:
                    self.error = "Receiver off. Could not remove a native host registration."

    def start(self):
        if not self.enabled or self.sock is not None:
            return
        if not any(self.registered(file=f) for f in self.registrations):
            self.error = "Use Set up again to restore the Site Inspector link."
            return
        s = None
        try:
            if len(os.fsencode(self.path)) > 103:
                raise OSError()
            if self.path.exists():
                info = self.path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                    raise OSError()
                self.path.unlink()
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            s.settimeout(0.25)
            s.bind(str(self.path))
            os.chmod(self.path, 0o600)
            self.sock = s
            self.error = ""
            self.thread = threading.Thread(
                target=self._read, args=(s, int(time.time()) + 1), daemon=True
            )
            self.thread.start()
        except OSError:
            if s:
                s.close()
            self.sock = None
            self.error = "Site Inspector receiver unavailable. Other monitoring continues."

    def _read(self, sock, since):
        while self.sock is sock:
            try:
                packet = sock.recv(2049)
            except socket.timeout:
                continue
            except OSError:
                if self.sock is sock:
                    self.sock = None
                    self.error = "Site Inspector receiver interrupted. Use Set up again."
                return
            requests = []
            rows, signals = decode_packet(packet, int(time.time()), since, requests)
            if requests:
                with self.request_lock:
                    if self.sock is not sock:
                        return
                    for row in requests:
                        if len(self.requests) == self.requests.maxlen:
                            self._remember_gap_locked(self.requests[0]["t"])
                        self.requests.append(row)
                self.last = max(self.last, max(r["t"] for r in requests))
            del requests
            if signals and self.sock is sock:
                self.signals.extend(signals)
                self.last = max(self.last, max(r["t"] for r in signals))
            del signals
            if rows and self.sock is sock:
                self.pending.extend(rows)
                self.last = max(self.last, max(r[0] for r in rows))
            del rows, packet

    def stop(self):
        s, self.sock = self.sock, None
        if s is not None:
            s.close()
            try:
                if stat.S_ISSOCK(self.path.lstat().st_mode):
                    self.path.unlink()
            except OSError:
                pass
        if self.thread:
            self.thread.join(0.6)
            self.thread = None
        super().stop()

    def record(self, db, tick, flows, valid, elapsed):
        if self.listening:
            super().record(db, tick, flows, valid, elapsed)
