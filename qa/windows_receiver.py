"""Drive the packaged Windows engine in disposable storage for Chromium CI."""

import json
from pathlib import Path
import queue
import sys
import tempfile
import threading
import time

APP = "Chromium"
SITE = "meter.example"


def emit(**data):
    print(json.dumps(data, allow_nan=False, separators=(",", ":")), flush=True)


def commands(events):
    # Keep the test sampler running while the JS driver opens browser profiles.
    for line in sys.stdin.buffer.raw:
        events.put(line.strip())
    events.put(None)


def sample(engine, port, totals, standard):
    reading = engine.collector.sample()
    for flow in reading["flows"]:
        if (flow["app"] == APP and flow["proto"] == "UDP" and flow["measured"]
                and flow["remote"] == "127.0.0.1" and flow["rport"] == port):
            totals["udpRx"] += flow["drx"]
            totals["udpTx"] += flow["dtx"]
            if standard:
                # Same test-only mapping as simulatePublicPeer. No request
                # leaves loopback. Preserve the app, ports and actual bytes.
                flow["remote"] = "8.8.8.8"
    engine.ingest(reading)
    if engine.browser.error:
        raise RuntimeError(engine.browser.error)
    if standard:
        result = engine.handle(dict(action="siteTraffic", browser=APP, span=60))
        row = next((item for item in result["rows"] if item["name"] == SITE), None)
        if row and row["rx"] and row["tx"]:
            assert row["rx"] <= totals["udpRx"] and row["tx"] <= totals["udpTx"]
            emit(matched=True, rx=row["rx"], tx=row["tx"])


def report(engine, totals):
    protocols = engine.rows(
        "SELECT DISTINCT protocol FROM tab_requests WHERE app=? AND site=? AND host=?",
        (APP, SITE, SITE),
    )
    if not protocols:
        return
    tabs = engine.handle(dict(action="tabTraffic", browser=APP, span=300))
    if any(row["site"] != SITE for row in tabs["rows"]):
        raise RuntimeError("Unexpected site measured in the isolated profile.")
    query = dict(action="siteTraffic", browser=APP, span=300)
    measured = engine.handle(dict(query, group="measured"))
    drilldowns = []
    for tab in measured["details"]:
        detail = engine.handle(dict(query, group="measured", select="site:" + SITE, tabKey=tab["key"]))
        drilldowns.append(dict(tab=detail["selectedTab"], hosts=detail["hosts"]))
    sockets = engine.handle(query)
    emit(
        summary=tabs["summary"], rows=tabs["rows"], measured=measured,
        drilldowns=drilldowns, estimated=sockets["summary"]["public"]["traffic"],
        protocol=protocols[0]["protocol"] if len(protocols) == 1 else "mixed",
        **totals,
    )


def main(root, parent, port, standard):
    sys.path.insert(0, str(root.resolve(strict=True) / "scope"))
    import engine
    from platforms.windows import browser, host

    events = queue.Queue()
    totals = dict(udpRx=0, udpTx=0)
    with tempfile.TemporaryDirectory(dir=parent, prefix="Sillage test ") as folder:
        base = Path(folder) / "Sillage"
        with host.exclusive_session(base):
            service = engine.Engine(base, host=host, collector_factory=host.collector)
            try:
                # Chrome for Testing uses Google's key. Chromium also checks
                # it. Do not touch the other browser registrations on this runner.
                service.browser.registrations = (rf"Software\Google\Chrome\NativeMessagingHosts\{browser.HOST}",)
                status = service.handle(dict(action="braveLink", enabled=True))
                if not status["listening"]:
                    raise RuntimeError(status["error"])
                if service.browser.helper.read_bytes() != browser.PACKAGED.read_bytes():
                    raise RuntimeError("Expected the packaged native relay.")
                sample(service, port, totals, standard)
                emit(ready=True, extension=str(service.browser.folder))
                threading.Thread(target=commands, args=(events,), daemon=True).start()
                deadline = time.monotonic() + engine.PERIOD
                while True:
                    try:
                        command = events.get(timeout=max(0, deadline - time.monotonic()) if service.live else None)
                    except queue.Empty:
                        deadline = time.monotonic() + engine.PERIOD
                        sample(service, port, totals, standard)
                        report(service, totals)
                        continue
                    if command is None:
                        break
                    if command != b"pause":
                        raise ValueError("Unknown test command")
                    service.handle(dict(action="pause"))
                    if service.browser.listening:
                        raise RuntimeError("Receiver still listening while paused.")
                    emit(paused=True)
            finally:
                try:
                    service.stop()
                finally:
                    service.browser.unregister()


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4] == "standard")
