"""Read closed sockets from the bundled helper. Any failure leaves polling alone.

The helper reports the same counters as nettop through a private framework. It
runs as a separate process, so a change in macOS cannot stop the engine.
"""

import ipaddress
import json
import math
import os
import subprocess
import threading
import time

from collector import PS_ENV
from procnames import app_label

LIMIT = 20000
LINE = 16384
_COUNTS = ("rx", "tx", "retrans", "ppid", "started")


def _count(value):
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise ValueError("Invalid count")
    return value


def _address(value):
    host, port = value
    if type(host) is not str or type(port) is not int or not 0 < port <= 65535:
        raise ValueError("Invalid endpoint")
    address = ipaddress.ip_address(host)
    # Match the poll, which counts a mapped address as its IPv4 destination.
    return str(getattr(address, "ipv4_mapped", None) or address), port, address.version


def parse(line):
    """Validate one event and reduce the executable path to its app label."""
    try:
        data = json.loads(line)
        if type(data["pid"]) is not int or data["pid"] <= 0 or data["proto"] not in ("TCP", "UDP"):
            raise ValueError("Invalid owner or protocol")
        opened = data["opened"]
        if type(opened) not in (int, float) or not math.isfinite(opened) or opened < 0:
            raise ValueError("Invalid time")
        if any(type(data[key]) is not str for key in ("name", "path", "interface")):
            raise ValueError("Invalid text")
        local, lport, family = _address(data["local"])
        remote, rport, _ = _address(data["remote"])
        app, name = app_label(data["path"] or data["name"])
        return dict(
            app=app, name=name, pid=data["pid"], proto=data["proto"], family=family,
            local=local, lport=lport, remote=remote, rport=rport,
            interface=data["interface"][:32], opened=opened,
            **{key: _count(data[key]) for key in _COUNTS},
        )
    except (KeyError, TypeError, RecursionError) as error:
        raise ValueError("Unrecognized event") from error


class Connections:
    """Keep one helper for one monitoring session."""

    def __init__(self, command):
        self.lock = threading.Lock()
        self.rows, self.ready, self.lost, self.ended = [], False, False, False
        self.process = self.reader = None
        try:
            self.process = subprocess.Popen(
                [os.fspath(part) for part in command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env=PS_ENV,
            )
        except OSError:
            self.ended = True
            return
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            while line := self.process.stdout.readline(LINE):
                self._receive(line)
        except (OSError, ValueError):
            pass  # close() can close the pipe during a read.
        finally:
            with self.lock:
                self.ended = True

    def _receive(self, line):
        if not self.ready:
            # Sockets listed before the helper is ready predate this session.
            with self.lock:
                self.ready = line.strip() == b'{"ready":true}'
            return
        try:
            row = parse(line)
        except ValueError:
            return  # The poll still covers a socket whose event is unusable.
        with self.lock:
            if self.lost:
                return
            if len(self.rows) >= LIMIT:
                self.rows, self.lost = [], True
            else:
                self.rows.append(row)

    def clock(self):
        """Return the clock the helper uses for opening times."""
        return time.clock_gettime(time.CLOCK_UPTIME_RAW)

    def drain(self):
        """Return events since the last call and whether that list is complete."""
        with self.lock:
            rows, self.rows = self.rows, []
            lost, self.lost = self.lost, False
            available = self.ready and not self.ended and not lost
        return (rows if available else []), available

    def close(self):
        with self.lock:
            self.ended, self.rows = True, []
        process = self.process
        if process is None:
            return
        try:
            process.stdin.close()
        except OSError:
            pass
        try:
            process.wait(2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        self.reader.join(2)
        process.stdout.close()
