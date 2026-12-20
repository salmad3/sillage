"""Optional, local Brave correlation. No listener exists until the user opts in."""

from collections import deque
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent
APP = "Brave Browser"
HOST = "local.macscope.brave"
EXT = "mcfgfbcobllidefogjblgbkkjbemmnen"
DESCRIPTION = "Sillage · Site Inspector"
# Only these exact app and registration pairs are eligible for replacement.
HOST_DESCRIPTIONS = {
    "Sillage.app": DESCRIPTION,
    "Wireglass.app": "Wireglass · Site Inspector",
    "MacScope.app": "MacScope · Brave Sources",
}
CAP = 100000
FILES = (
    "manifest.json", "worker.js", "status.html", "status.js", "status.css",
    "icon16.png", "icon32.png", "icon64.png", "icon128.png",
    "regular.ttf", "sans.ttf", "OFL.txt",
)
SCHEMA = """
CREATE TABLE IF NOT EXISTS browser_events(
    tick INTEGER, t INTEGER, ip TEXT, port INTEGER, host TEXT, kind TEXT, source TEXT,
    PRIMARY KEY(tick,t,ip,port,host,kind,source)
) WITHOUT ROWID;
"""
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def canonical(ip):
    if type(ip) is not str or len(ip) > 45 or "%" in ip:
        return ""
    try:
        a = ipaddress.ip_address(ip)
        a = getattr(a, "ipv4_mapped", None) or a
        return str(a) if a.is_global and not a.is_multicast else ""
    except ValueError:
        return ""


def valid_host(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return False
    if canonical(value):
        return True
    if "." not in value or value.endswith(
        (
            ".local",
            ".localhost",
            ".internal",
            ".lan",
            ".home.arpa",
            ".home",
            ".localdomain",
            ".intranet",
            ".corp",
        )
    ):
        return False
    return not value.split(".")[-1].isdigit() and all(
        LABEL.fullmatch(x) for x in value.split(".")
    )


def unpack(data, now, since, signals=None):
    if not data or len(data) > 2048:
        return []
    try:
        batch = json.loads(data.decode("ascii"))
    except (ValueError, RecursionError):
        return []
    if type(batch) is not list or len(batch) > 64:
        return []
    valid = []
    for row in batch:
        if signals is not None and isinstance(row, dict) and "signal" in row:
            import transport

            if transport.valid(row, now, since):
                signals.append(row)
            continue
        if type(row) is not dict or set(row) != {
            "ip",
            "port",
            "source",
            "kind",
            "t",
            "host",
        }:
            continue
        t, port, host, kind, src = (
            row[k] for k in ("t", "port", "host", "kind", "source")
        )
        ip = canonical(row["ip"])
        if (
            not ip
            or type(t) is not int
            or not max(since, now - 8) <= t <= now
            or type(port) is not int
            or not 1 <= port <= 65535
            or not valid_host(host)
            or type(src) is not str
        ):
            continue
        if (
            (kind == "site" and valid_host(src))
            or (kind == "extension" and re.fullmatch("[a-p]{32}", src) and src != EXT)
            or (kind in ("navigation", "unknown") and not src)
        ):
            valid.append((t, ip, port, host, kind, src))
    return valid


def _replace(path, data):
    if path.is_symlink() or (
        path.exists() and (not path.is_file() or path.stat().st_uid != os.getuid())
    ):
        raise ValueError("Unexpected file in the Brave setup folder.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


class Link:
    def __init__(self, base, support=None):
        self.base = Path(base)
        self.folder = self.base / "BraveSource"
        self.path = self.base / "brave.sock"
        support = support or Path.home() / "Library/Application Support"
        # BraveMainDelegate::PreSandboxStartup overrides DIR_USER_NATIVE_MESSAGING
        # on macOS to the per-user Chrome folder. Only our exact extension ID
        # is an allowed native messaging origin.
        self.registration = (
            support / "Google/Chrome/NativeMessagingHosts" / (HOST + ".json")
        )
        self.enabled = False
        self.sock = None
        self.thread = None
        self.last = 0
        self.error = ""
        self.pending = deque(maxlen=2048)
        self.signals = deque(maxlen=2048)
        self.recent = deque(maxlen=3)

    @staticmethod
    def manifest():
        return dict(
            name=HOST,
            description=DESCRIPTION,
            path=str(ROOT / "brave_host"),
            type="stdio",
            allowed_origins=["chrome-extension://" + EXT + "/"],
        )

    def registered(self, moved=False):
        f = self.registration
        try:
            if (
                f.is_symlink()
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
            raise ValueError("The Brave helper is missing. Reinstall Sillage.")
        file = self.registration
        if file.exists() and not self.registered(moved=True):
            raise ValueError(
                "A different Brave host registration already exists. No changes made."
            )
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.folder.mkdir(mode=0o700, exist_ok=True)
        if (
            self.folder.is_symlink()
            or file.parent.is_symlink()
            or self.folder.stat().st_uid != os.getuid()
            or file.parent.stat().st_uid != os.getuid()
        ):
            raise ValueError("Cannot safely prepare the Brave folder.")
        for name in FILES:
            _replace(self.folder / name, (ROOT / "BraveSource" / name).read_bytes())
        _replace(file, json.dumps(self.manifest(), indent=2).encode())

    def configure(self, engine, value):
        if type(value) is not bool:
            raise ValueError("Choose whether to enable the Brave companion.")
        if value:
            self.install()
        else:
            self.stop()
        with engine.db:
            engine.db.execute(
                "INSERT OR REPLACE INTO prefs VALUES('brave',?)", (int(value),)
            )
            if not value:
                engine.db.execute("DELETE FROM browser_events")
                import transport

                transport.erase(engine)
        self.enabled = value
        self.error = ""
        if value and engine.live:
            self.start()
        if not value and self.registered(moved=True):
            try:
                self.registration.unlink()
            except OSError:
                self.error = (
                    "Receiver off. Could not remove the Brave host registration."
                )
        return self.status()

    def status(self):
        return dict(
            enabled=self.enabled,
            listening=self.sock is not None,
            last=self.last,
            error=self.error,
        )

    def start(self):
        if not self.enabled or self.sock is not None:
            return
        if not self.registered():
            self.error = "Use Set up again to restore the local Brave link."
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
            self.error = "Brave receiver unavailable. Other monitoring continues."

    def _read(self, sock, since):
        while self.sock is sock:
            try:
                packet = sock.recv(2049)
            except socket.timeout:
                continue
            except OSError:
                if self.sock is sock:
                    self.sock = None
                    self.error = "Brave receiver interrupted. Use Set up again."
                return
            signals = []
            rows = unpack(packet, int(time.time()), since, signals)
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
        self.last = 0
        self.signals.clear()
        self.pending.clear()
        self.recent.clear()

    def drain_signals(self, tick):
        items = []
        for _ in range(len(self.signals)):
            row = self.signals.popleft()
            if row["t"] <= tick:
                items.append(row)
            elif row["t"] <= tick + 3:
                self.signals.append(row)
        return items

    def record(self, db, tick, flows, valid, elapsed):
        if not self.enabled or self.sock is None:
            return
        if not valid or not 0 < elapsed <= 4:
            self.recent.clear()
            self.pending.clear()
            return
        pairs = {
            (canonical(f["remote"]), f["rport"])
            for f in flows
            if f["app"] == APP and f["scope"] == "Internet" and (f["drx"] or f["dtx"])
        }
        self.recent.append((tick, max(1, min(3, round(elapsed))), pairs))
        records = set()
        # A browser event can arrive one poll late. Keep only events that match
        # an actual transfer in the corresponding interval. Seconds are rounded.
        for _ in range(len(self.pending)):
            row = self.pending.popleft()
            t, ip, port = row[:3]
            if t > tick:
                if t <= tick + 3:
                    self.pending.append(row)
                continue
            for poll, duration, endpoints in self.recent:
                if poll - duration <= t <= poll and (ip, port) in endpoints:
                    records.add((poll,) + row)
                    break
            else:
                if t >= tick - 2:
                    self.pending.append(row)
        if records:
            db.executemany(
                "INSERT OR IGNORE INTO browser_events VALUES(?,?,?,?,?,?,?)", records
            )

    @staticmethod
    def prune(db, cutoff):
        db.execute("DELETE FROM browser_events WHERE tick < ?", (cutoff + 3,))
        if db.execute("SELECT count(*) FROM browser_events").fetchone()[0] > CAP:
            db.execute(
                "DELETE FROM browser_events WHERE tick <= (SELECT tick FROM browser_events ORDER BY tick DESC LIMIT 1 OFFSET ?)",
                (CAP,),
            )

    def matches(self, engine, note, peers, now=None):
        if note["app"] != APP:
            return None
        out = dict(self.status(), matches=[], truncated=False)
        # Failed handshakes often have no socket we can identify. The only
        # initiators for connection alerts come from the linked report rows.
        # Nearby successful requests may belong to unrelated windows.
        if not self.enabled or dict(note).get("kind") == "transport":
            return out
        by_ip = {
            canonical(p["remote"]): p
            for p in peers
            if p["scope"] == "Internet" and (p["rx"] or p["tx"])
        }
        if not by_ip:
            return out
        end = note["t"]
        floor = (end if now is None else now) - engine.retention
        rows = engine.db.execute(
            """SELECT ip,port,host,kind,source,min(b.t) AS first,max(b.t) AS last,
            count(*) AS observations,max(tick)=? AS atEvent FROM browser_events b
            JOIN detail_ticks d ON d.t=b.tick
            WHERE tick>? AND tick<=? AND b.t>? AND b.t<=?
            GROUP BY ip,port,host,kind,source ORDER BY atEvent DESC,last DESC,ip,host LIMIT 401""",
            (end, max(end - 60, floor - 1), end, max(end - 60, floor - 1), end),
        )
        for index, r in enumerate(rows):
            if index == 400:
                out["truncated"] = True
                break
            p = by_ip.get(r["ip"])
            if not p or r["port"] not in p["ports"]:
                continue
            if len(out["matches"]) == 100:
                out["truncated"] = True
                break
            out["matches"].append(
                dict(r, appeared=bool(p.get("arrived") and r["atEvent"]))
            )
        return out
