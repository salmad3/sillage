"""Exercise a disposable minimized desktop with its native collector and SQLite writer."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time

DURATION = 300
MIB = 1024 * 1024


def observe_history(db, seen):
    # Exhaust the cursor before waiting so the probe never holds a reader
    # lock across ticks. Catch-up commits can make many polls visible at once.
    rows = db.execute("SELECT t FROM readings WHERE t>? ORDER BY t LIMIT 128",
                      (max(seen, default=0),)).fetchall()
    observed = time.time()
    seen.update((t, observed) for t, in rows)


def watch_history(path, stop):
    seen = {}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=.05)) as db:
        while not stop.wait(.5):
            try:
                observe_history(db, seen)
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) and "busy" not in str(exc):
                    raise
    return seen


def verify_visibility(db, seen, start, end, blocked):
    ticks = [t for t, in db.execute("SELECT t FROM readings WHERE t BETWEEN ? AND ?",
                                    (int(start), int(end)))]
    if not ticks or any(t not in seen for t in ticks):
        raise AssertionError("Missing history observation during disk load")
    worst = 0
    for t in ticks:
        # Allow for subsecond truncation. The stall marker ends after ingest,
        # so exclude only the overlap with the scheduled 127-second lock.
        overlap = max(0, min(seen[t], blocked + 127) - max(t + 1, blocked))
        lag = seen[t] - (t + 1) - overlap
        if lag > 12:
            raise AssertionError(f"History lag {lag:.2f}s at {t-start:.1f}s into the load")
        worst = max(worst, lag)
    return worst


def verify_history(db, start, end, sender_port, port, physical):
    """Check every interval, including the two crossing the load boundaries."""
    rows = db.execute("""
        SELECT r.t, r.elapsed, i.t IS NOT NULL, d.t IS NOT NULL,
               EXISTS (SELECT 1 FROM socket_delta s JOIN connections c ON c.id=s.session
                       WHERE s.t=r.t AND c.pid=? AND c.proto='TCP'
                         AND c.local='127.0.0.1' AND c.lport=?
                         AND c.remote='127.0.0.1' AND c.rport=? AND s.tx>0)
        FROM readings r LEFT JOIN interface_gaps i ON i.t=r.t LEFT JOIN detail_ticks d ON d.t=r.t
        WHERE r.t BETWEEN (SELECT MAX(t) FROM readings WHERE t<?)
                      AND (SELECT MIN(t) FROM readings WHERE t>?)
        ORDER BY r.t
    """, (os.getpid(), sender_port, port, int(start), int(end))).fetchall()
    if len(rows) < 2:
        raise AssertionError("Missing a reading before or after the load")
    # A VM can have only software adapters. A change in coverage still fails.
    physical = physical or any(not row[2] for row in rows)
    elapsed = []
    span = 0.0
    for prev, (t, seconds, missing, detail, transfer) in zip(rows, rows[1:]):
        # t is truncated to whole seconds. elapsed uses the monotonic clock.
        gap = t - prev[0]
        offset = f"{t - start:.1f}s into the load"
        if not 0 < seconds <= 4.5 or abs(gap - seconds) >= 1.01:
            raise AssertionError(f"Sampling gap {offset}: wall {gap}s, elapsed {seconds:.3f}s")
        if missing and physical:
            raise AssertionError(f"Physical counters unavailable {offset}")
        if not detail:
            raise AssertionError(f"Missing socket coverage at {offset}")
        if not transfer:
            raise AssertionError(f"Missing loopback bytes at {offset}")
        # Opposite timing errors can cancel out by the end of the run.
        span += seconds
        if abs(span - (t - rows[0][0])) >= 1.01:
            raise AssertionError(f"Elapsed times do not cover the recorded span at {offset}")
        elapsed.append(seconds)
    if statistics.mean(elapsed) > 3.15:
        raise AssertionError("Sustained sampling drift above 5%")
    return (f"{len(elapsed)} intervals, median {statistics.median(elapsed):.3f}s, "
            f"maximum {max(elapsed):.3f}s, physical counters "
            + ("verified" if physical else "unavailable on virtual-only host"))


def install_probe(scope):
    # Only the disposable copy gets the slow SQLite writer.
    engine = scope / "engine.py"
    engine.rename(scope / "workbench.py")
    shutil.copyfile(Path(__file__).with_name("slow_history.py"), engine)


def transfer(sender, receiver, stop):
    # A slow flush must not starve the test socket and impersonate a lost poll.
    payload = bytes(16384)
    last = time.monotonic()
    longest = 0
    while not stop.is_set():
        sender.sendall(payload)
        pending = len(payload)
        while pending:
            chunk = receiver.recv(pending)
            if not chunk:
                raise AssertionError("Loopback peer disconnected")
            pending -= len(chunk)
        now = time.monotonic()
        longest = max(longest, now - last)
        if longest > 2:
            raise AssertionError("Test traffic generator stalled")
        last = now
        stop.wait(.1)
    return longest


def load(folder, process, traffic):
    # Reuse a small private working set. Flush writes on both platforms and
    # bypass the file cache on macOS. Hosted disk speeds vary substantially.
    with tempfile.TemporaryDirectory(dir=folder) as scratch:
        path = Path(scratch) / "load"
        with path.open("xb", buffering=0) as data:
            for _ in range(8):
                data.write(os.urandom(4 * MIB))
            os.fsync(data.fileno())
        with path.open("r+b", buffering=0) as data:
            if sys.platform == "darwin":
                import fcntl
                fcntl.fcntl(data, fcntl.F_NOCACHE, 1)
            block = bytearray(4 * MIB)
            # Warm up the socket and baseline before the first interval.
            time.sleep(10)
            start = time.time()
            began = flush = time.monotonic()
            reads = writes = 0
            stall = False
            while time.monotonic() - began < DURATION:
                if process.poll() is not None:
                    raise AssertionError("Desktop exited during the minimized test")
                tick = time.monotonic()
                if not stall and tick - began >= 30:
                    (folder / "stall-history").touch(exist_ok=False)
                    stall = True
                if traffic.done():
                    traffic.result()
                    raise AssertionError("Test traffic stopped early")
                if data.readinto(block) != len(block):
                    raise AssertionError("Short scratch read")
                reads += 1
                if tick >= flush:
                    data.seek(-len(block), os.SEEK_CUR)
                    if data.write(memoryview(block)[:MIB]) != MIB:
                        raise AssertionError("Short scratch write")
                    os.fsync(data.fileno())
                    data.seek(len(block) - MIB, os.SEEK_CUR)
                    writes += 1
                    flush = tick + .5
                if reads % 8 == 0:
                    data.seek(0)
                time.sleep(max(0, .025 - (time.monotonic() - tick)))
    end = time.time()
    if end - start < DURATION - .1 or reads < DURATION * 2 or writes < DURATION:
        raise AssertionError("Incomplete disk load")
    print(f"Minimized for {end-start:.1f}s under load, {reads*4} MiB read, {writes} MiB flushed")
    return start, end


def measure(folder, process, physical):
    with socket.create_server(("127.0.0.1", 0)) as server, \
            socket.create_connection(server.getsockname(), timeout=5) as sender, \
            server.accept()[0] as receiver, ThreadPoolExecutor(max_workers=2) as pool:
        receiver.settimeout(5)
        port = server.getsockname()[1]
        path = folder / "history.sqlite"
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            stop = threading.Event()
            traffic = pool.submit(transfer, sender, receiver, stop)
            observer = pool.submit(watch_history, path, stop)
            try:
                start, end = load(folder, process, traffic)
                # Let the writer catch up without requesting a dashboard refresh.
                deadline = time.monotonic() + 45
                while db.execute("SELECT MAX(t) FROM readings").fetchone()[0] <= end:
                    if time.monotonic() > deadline or process.poll() is not None:
                        raise AssertionError("History did not catch up after the disk load")
                    time.sleep(.2)
            finally:
                stop.set()
                longest = traffic.result()
            print(f"Longest interval between loopback transfers: {longest:.3f}s")
            seen = observer.result()
            observe_history(db, seen)
            marker = folder / "stall-times"
            if not marker.is_file():
                raise AssertionError("The test writer never completed its blocked transaction")
            blocked, released = map(float, marker.read_text().split())
            if not start < blocked < released < end or released - blocked < 126.9:
                raise AssertionError("The SQLite writer did not stall for 127 seconds under load")
            # Only the disposable probe emits these fixed source names. Never
            # dump the desktop pipe or process and connection rows into CI.
            for source in ("processes", "network", "networkRates"):
                marker = folder / ("missing-" + source)
                if marker.exists():
                    offset = float(marker.read_text()) - start
                    print(f"First unavailable {source} sample at {offset:.1f}s")
            summary = verify_history(db, start, end, sender.getsockname()[1], port, physical)
            lag = verify_visibility(db, seen, start, end, blocked)
            print(f"Writer blocked {released-blocked:.1f}s. Maximum history lag outside the lock "
                  f"{lag:.2f}s. {summary}", flush=True)


def run(command, home, env, physical=True):
    marker = "*/Sillage/minimized" if sys.platform == "win32" else "Library/Application Support/MacScope/minimized"
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace") as process:
        folder = None
        try:
            deadline = time.monotonic() + 90
            while process.poll() is None and time.monotonic() < deadline:
                ready = next(home.glob(marker), None)
                if ready:
                    folder = ready.parent
                    measure(folder, process, physical)
                    break
                time.sleep(.2)
        finally:
            if folder is not None and folder.exists():
                (folder / "finished").touch()
            try:
                output = process.communicate(timeout=60)[0]
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        if folder is None or process.returncode:
            raise AssertionError("Minimized desktop verification failed: " + output)
        return output


if __name__ == "__main__":
    if sys.platform != "win32":
        sys.exit("Use tests/test_closing_live.py for the Mac build.")
    package = Path(os.environ["SILLAGE_DESKTOP"])
    sys.path.insert(0, str(package / "scope"))
    from platforms.windows import system
    from windows_workbench import verification_directory

    with verification_directory() as home:
        desktop = home / "desktop"
        shutil.copytree(package, desktop, ignore=shutil.ignore_patterns("Zeek"))
        install_probe(desktop / "scope")
        physical = any(link["kind"] == "physical" for link in system.interfaces().values())
        # The --verify child creates a unique directory inside this temp root.
        env = dict(os.environ, TEMP=str(home), TMP=str(home), TMPDIR=str(home), SILLAGE_VERIFY_SAMPLING="1")
        run([desktop / "Sillage.exe", "--verify"], home, env, physical)
