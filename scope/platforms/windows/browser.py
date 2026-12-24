"""Opt-in Windows Site Inspector registration, browser evidence and Precision."""

from contextlib import closing
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time

import browserlink
from components import SITE_INSPECTOR
import popup_site

from . import browsers, native, storage

ROOT = Path(__file__).resolve().parents[2]
HOST = "local.macscope.brave"
REGISTRATIONS = tuple(
    rf"Software\{vendor}\NativeMessagingHosts\{HOST}"
    for vendor in (r"Google\Chrome", "Chromium", r"Microsoft\Edge")
)
SOURCE = ROOT.parent / "packages/windows/SiteInspector.cs"
PACKAGED = ROOT.parent / "SiteInspector.exe"


def _safe(path, *, directory=False, missing=False):
    try:
        item = path.lstat()
    except FileNotFoundError:
        return missing
    if getattr(item, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    if directory:
        return stat.S_ISDIR(item.st_mode)
    return stat.S_ISREG(item.st_mode) and item.st_nlink == 1


def _write(path, data):
    if not _safe(path, missing=True):
        raise ValueError("Unexpected Site Inspector file.")
    # Stage beside the final file to inherit the explicit account ACL.
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temp:
            temp.write(data)
        os.replace(temp.name, path)
    except BaseException:
        Path(temp.name).unlink(missing_ok=True)
        raise


def _compile(target, source=SOURCE, title="Sillage Site Inspector"):
    """Build a small console program with the Windows .NET Framework toolchain."""
    if not _safe(source):
        raise ValueError("Site Inspector helper missing. Reinstall Sillage.")
    base = Path(os.environ["SystemRoot"]) / "Microsoft.NET"
    for arch in ("Framework64", "Framework"):
        compiler = base / arch / "v4.0.30319/csc.exe"
        if compiler.is_file():
            break
    else:
        raise ValueError("Site Inspector requires the Windows .NET Framework compiler.")
    with tempfile.TemporaryDirectory(dir=target.parent) as temporary:
        staged = Path(temporary) / target.name
        version = (ROOT.parent / "VERSION").read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            raise ValueError("Invalid Sillage version.")
        metadata = staged.with_suffix(".cs")
        metadata.write_text(
            'using System.Reflection;\n'
            '[assembly: AssemblyProduct("Sillage")]\n'
            f'[assembly: AssemblyTitle("{title}")]\n'
            f'[assembly: AssemblyVersion("{version}.0")]\n'
            f'[assembly: AssemblyFileVersion("{version}.0")]\n',
            encoding="ascii",
        )
        cmd = [
            str(compiler), "/noconfig", "/nologo", "/target:exe", "/optimize+",
            "/reference:System.dll", "/reference:System.Core.dll", "/out:" + str(staged),
            str(source), str(metadata),
        ]
        try:
            subprocess.run(
                cmd, check=True, timeout=30, cwd=compiler.parent,
                creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Could not build the Site Inspector helper.") from exc
        _write(target, staged.read_bytes())


def _install_helper(target):
    # A release includes the built relay. Only development checkouts have
    # source and require a compiler at setup time.
    if _safe(PACKAGED):
        _write(target, PACKAGED.read_bytes())
    else:
        _compile(target)


def _registration(key):
    import winreg

    try:
        handle = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key)
    except FileNotFoundError:
        return None
    with handle:
        if winreg.QueryInfoKey(handle)[:2] == (0, 1):
            try:
                value, kind = winreg.QueryValueEx(handle, "")
                if kind == winreg.REG_SZ:
                    return value
            except FileNotFoundError:
                pass
    # An unexpected key is occupied even if it lacks a default value.
    return ""


def _site(base, host, app):
    path = base / "history.sqlite"
    if not _safe(base, directory=True) or not _safe(path):
        return None
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = path.with_name(path.name + suffix)
        if not _safe(sidecar, missing=True) or (suffix != "-journal" and sidecar.exists()):
            return None
    url = path.as_uri() + "?mode=ro&cache=private"
    with closing(sqlite3.connect(url, uri=True, timeout=.15)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        end = time.monotonic() + .75
        db.set_progress_handler(lambda: time.monotonic() >= end, 5000)
        db.execute("BEGIN")
        pref = db.execute("SELECT val FROM prefs WHERE key='brave'").fetchone()
        if pref and pref[0] == 1:
            return popup_site.read_site(db, host, int(time.time()), app)
    return None


def _popup(base, message, app):
    try:
        if (set(message) == {"action", "host"} and message["action"] == "site"
                and popup_site._dns(message["host"])):
            site = _site(base, message["host"], app)
            if (site and site.get("host") == message["host"] and site.get("enabled") is True):
                data = json.dumps({"site": site}, allow_nan=False, separators=(",", ":"))
                if len(data) <= native.MAX_OUTPUT:
                    return data.encode("ascii")
    except (OSError, ValueError, sqlite3.Error, OverflowError, RecursionError):
        pass
    return b'{"site":null}'


def _public(address):
    # Apply the native host's additional IPv6 exclusions before the shared
    # validator. Embedded and transition addresses are not attributable here.
    if not browserlink.canonical(address):
        return False
    ip = ipaddress.ip_address(address)
    return str(ip) == address and (
        ip.version == 4 or (int(ip) >> 125 == 1 and not ip.sixtofour and not ip.teredo)
    )


def _decode(batch, app, now, since, measuring):
    if type(batch) is not list or len(batch) > 64 or (not batch and not measuring):
        raise ValueError
    rows, signals, requests = [], [], []
    for item in batch:
        if not measuring:
            if type(item) is not dict or "request" in item:
                continue
            if "ip" in item and not _public(item["ip"]):
                continue
            if any(browserlink.canonical(item.get(k)) and not _public(item[k])
                   for k in ("source", "host")):
                continue
        packet = json.dumps({"app": app, "rows": [item]}, separators=(",", ":"))
        matches, notices = browserlink.decode_packet(packet.encode("ascii"), now, since, requests)
        rows.extend(matches)
        signals.extend(notices)
    if measuring and len(requests) != len(batch):
        raise ValueError
    return rows, signals, requests


class Link(browserlink.History):
    def __init__(self, base, *, registrations=REGISTRATIONS):
        super().__init__()
        self.base = Path(base).absolute()
        self.folder = self.base / "BraveSource"
        self.bridge = self.base / "SiteInspector"
        self.helper = self.bridge / "SiteInspector.exe"
        self.path = self.bridge / (HOST + ".json")
        self.endpoint = self.bridge / "receiver"
        self.registrations = tuple(registrations)
        self.receiver = None
        self.lock = threading.Lock()

    @property
    def listening(self):
        return self.receiver is not None and not self.receiver.stop.is_set()

    def manifest(self):
        return dict(
            name=HOST, description="Sillage · Site Inspector", type="stdio",
            path=str(self.helper),
            allowed_origins=["chrome-extension://" + browserlink.EXT + "/"],
        )

    def _owned(self):
        return (_safe(self.base, directory=True) and _safe(self.bridge, directory=True)
                and _safe(self.path) and self.path.stat().st_size < 4096
                and json.loads(self.path.read_bytes(), object_pairs_hook=browserlink._unique)
                == self.manifest())

    def install(self):
        import winreg

        registered = {key: _registration(key) for key in self.registrations}
        if any(value is not None and (value != str(self.path) or not self._owned())
               for value in registered.values()):
            raise ValueError("Another native host is registered. No registrations changed.")
        for directory in (self.base, self.bridge, self.folder):
            storage.private(directory)
        self.stop()
        _install_helper(self.helper)
        for name in SITE_INSPECTOR:
            _write(self.folder / name, (ROOT / "BraveSource" / name).read_bytes())
        _write(self.path, json.dumps(self.manifest(), indent=2).encode("ascii"))
        created = []
        try:
            for key, value in registered.items():
                if value is None:
                    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
                        if winreg.QueryInfoKey(handle)[:2] != (0, 0):
                            raise ValueError("Another native host is registered.")
                        winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(self.path))
                        created.append(key)
        except (OSError, ValueError):
            self._remove(created)
            raise

    def _remove(self, keys):
        import winreg

        for key in keys:
            try:
                if _registration(key) == str(self.path) and self._owned():
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
            except (OSError, ValueError, RecursionError):
                self.error = "Receiver off. Could not remove a native host registration."

    def unregister(self):
        self._remove(self.registrations)

    def start(self):
        if not self.enabled or self.listening:
            return
        self.stop()
        try:
            for directory in (self.base, self.bridge, self.folder):
                storage.private(directory, create=False)
            if (not self._owned() or not _safe(self.helper)
                    or not any(_registration(k) == str(self.path) for k in self.registrations)):
                self.error = "Use Set up again to restore the Site Inspector link."
                return
            self.since = int(time.time()) + 1
            self.error = ""
            self.receiver = native.Receiver(self._serve, self._interrupted)
            _write(self.endpoint, self.receiver.name.encode("ascii"))
        except (OSError, ValueError, RuntimeError, RecursionError):
            self.stop()
            self.error = "Site Inspector receiver unavailable. Other monitoring continues."

    def _interrupted(self):
        self.error = "Site Inspector receiver interrupted. Use Set up again."

    def _serve(self, channel):
        app = browsers.launcher_app(channel.pid, self.helper)
        if not app:
            return
        channel.send(b"true")
        first, measuring = True, False
        while not channel.stop.is_set():
            raw = channel.receive(7 if measuring else 75)
            message = json.loads(raw.decode("ascii"), object_pairs_hook=browserlink._unique)
            if first and type(message) is dict:
                if len(raw) <= 128 and message == {"action": "measure"}:
                    measuring = True
                    channel.send(b'{"measured":0}')
                else:
                    data = _popup(self.base, message, app) if len(raw) <= 1024 else b'{"site":null}'
                    channel.send(data)
                    return
            else:
                rows, signals, requests = _decode(
                    message, app, int(time.time()), self.since, measuring
                )
                with self.lock:
                    if channel.stop.is_set():
                        return
                    if requests:
                        with self.request_lock:
                            for row in requests:
                                if len(self.requests) == self.requests.maxlen:
                                    self._remember_gap_locked(self.requests[0]["t"])
                                self.requests.append(row)
                    self.signals.extend(signals)
                    self.pending.extend(rows)
                    for row in requests + signals:
                        self.last = max(self.last, row["t"])
                    for row in rows:
                        self.last = max(self.last, row[0])
                channel.send(json.dumps({"measured": len(requests)}).encode() if measuring else b"true")
            first = False

    def stop(self):
        receiver, self.receiver = self.receiver, None
        if receiver:
            receiver.close()
            try:
                if (_safe(self.bridge, directory=True) and _safe(self.endpoint)
                        and self.endpoint.stat().st_size == len(receiver.name)
                        and self.endpoint.read_bytes() == receiver.name.encode("ascii")):
                    self.endpoint.unlink()
            except OSError:
                pass
        with self.lock:
            super().stop()

    def record(self, db, tick, flows, valid, elapsed):
        if self.listening:
            with self.lock:
                super().record(db, tick, flows, valid, elapsed)
