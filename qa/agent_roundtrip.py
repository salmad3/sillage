"""Exercise two packaged MCP adapters against one synthetic desktop session."""

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading

CLOCK = 1800000000
APP = "Synthetic private app"
PEER = "8.8.8.8"
NOTE = "Private alert text"
TOOLS = {"access", "live", "history", "alerts", "case", "evidence", "compare", "disconnect"}


class Replay:
    @staticmethod
    def open_history(base):
        path = base / "replay.sqlite"
        return path, sqlite3.connect(path, check_same_thread=False)

    @staticmethod
    def browser(base):
        import browserlink
        return browserlink.History()

    @staticmethod
    def app_version(process):
        return None

    @staticmethod
    def tools():
        return {"wireshark": False, "zeek": False}

    @staticmethod
    def routes():
        raise AssertionError("A synthetic MCP read must never trace a route.")


def seed(app):
    for i in range(101):
        process = dict(app=APP, name=APP, pid=17, ppid=1, started=CLOCK-360, cpu=1.0, rss=1024)
        flow = dict(app=APP, name=APP, pid=17, proto="TCP", local="192.0.2.100", lport=23004,
                    remote=PEER, rport=443, family=4, interface="en0", state="ESTABLISHED",
                    rx=i*600, tx=i*300, drx=600, dtx=300, rtt=20, retrans=0)
        link = dict(name="en0", kind="physical", up=True, rx=i*3300, tx=i*1500, drx=3300, dtx=1500)
        app.ingest(dict(ts=CLOCK-300+3*i, elapsed=3, interfaces=[link], processes=[process],
                        flows=[flow] if i else [], system=dict(cpu=18, usedRam=1024, ram=4096, cores=8)))
    with app.db:
        app.alert(CLOCK, "burst", APP, NOTE, NOTE)
    note = app.val("SELECT max(id) FROM notes WHERE kind='burst'")
    first = app.val("SELECT id FROM notes WHERE kind='first'")
    return [app.handle(dict(action="eventDetail", note=n))["shareId"] for n in (note, first)]


@contextmanager
def client(scope, base, name):
    command = [sys.executable, "-IB", scope / "sillage_mcp.py", "--client", name, "--base", base]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        # Limit the entire exchange, including blocking pipe reads on Windows.
        watchdog = threading.Timer(45, proc.kill)
        watchdog.start()
        seq = 0

        def rpc(method, **params):
            nonlocal seq
            seq += 1
            request = dict(jsonrpc="2.0", method=method, params=params)
            if method != "notifications/initialized":
                request["id"] = seq
            proc.stdin.write(json.dumps(request).encode() + b"\n")
            proc.stdin.flush()
            if "id" not in request:
                return
            line = proc.stdout.readline(327681)
            assert line.endswith(b"\n"), f"{name} failed to reply to {method}"
            reply = json.loads(line)
            assert reply["jsonrpc"] == "2.0" and reply["id"] == seq
            for private in (APP, PEER, NOTE, "192.0.2.100", str(CLOCK), '"token"', '"pid"', '"path"'):
                assert private not in json.dumps(reply), "Private fixture field in MCP output"
            return reply["result"]

        def call(tool, denied=False, **args):
            result = rpc("tools/call", name="sillage_" + tool, arguments=args)
            assert result["isError"] is denied, f"{name} unexpected access decision for {tool}"
            if denied:
                assert "structuredContent" not in result
                return
            data = result["structuredContent"]
            assert json.loads(result["content"][0]["text"]) == data
            return data

        try:
            init = rpc("initialize", protocolVersion="2025-11-25", capabilities={},
                       clientInfo=dict(name="synthetic", version="1"))
            assert init["protocolVersion"] == "2025-11-25"
            rpc("notifications/initialized")
            assert {tool["name"] for tool in rpc("tools/list")["tools"]} == {"sillage_" + t for t in TOOLS}
            yield call
            proc.stdin.close()
            assert proc.wait(timeout=10) == 0
            assert not proc.stderr.read() and not proc.stdout.read()
        finally:
            watchdog.cancel()
            if proc.poll() is None:
                proc.kill()


def exercise(scope, base, app):
    def desktop(op, **options):
        return app.handle(dict(action="agentAccess", op=op, **options))

    revision, saved = seed(app)
    assert not desktop("status")["enabled"]
    with client(scope, base, "codex") as traffic, client(scope, base, "claude") as case:
        traffic("access", denied=True)
        desktop("enable")
        assert not desktop("status")["pending"]
        first, second = traffic("access"), case("access")
        assert first["status"] == second["status"] == "pending" and first["code"] != second["code"]
        pending = {r["code"]: r["id"] for r in desktop("status")["pending"]}
        traffic("live", denied=True)
        case("case", denied=True)
        desktop("approve", accessId=pending[first["code"]], scopes=["live", "history", "alerts"],
                minutes=5, duration=5, names=False)
        case("live", denied=True)
        desktop("approve", accessId=pending[second["code"]], scopes=["case"], revision=revision,
                minutes=5, duration=5, names=False)
        live = traffic("live")
        assert live["connectionCount"] == 1 and live["connections"][0]["up"] == 100
        alias = live["apps"][0]["app"]
        history = traffic("history", minutes=1, offsetMinutes=2)["window"]
        assert history["rx"] == 66000 and history["apps"][0]["app"] == alias
        assert traffic("compare")["comparable"]
        assert any(a["rule"] == "burst" and a["app"] == alias for a in traffic("alerts")["alerts"])
        traffic("history", minutes=6, denied=True)
        traffic("case", denied=True)
        traffic("evidence", section="windows", denied=True)
        for tool in ("live", "history", "alerts"):
            case(tool, denied=True)
        summary = case("case")
        assert summary["rule"] == "burst" and summary["app"] != alias
        windows = case("evidence", section="windows")
        assert windows["total"] == 3 and windows["rows"] == case("compare")["windows"]
        desktop("revoke", accessId=pending[first["code"]])
        traffic("live", denied=True)
        assert case("case") == summary
        desktop("closeCase", revision=revision)
        case("case", denied=True)
        assert case("disconnect")["status"] == "disconnected"
        third = case("access")
        request, = desktop("status")["pending"]
        assert third["code"] == request["code"]
        desktop("approve", accessId=request["id"], scopes=["snapshot"], revision=saved,
                minutes=5, duration=5, names=False)
        snapshot = case("case")
        assert snapshot["kind"] == "snapshot" and snapshot["sections"] == {"windows": 1}
        assert case("evidence", section="windows")["rows"][0]["tx"] == 300
        case("compare", denied=True)
        case("evidence", section="peers", denied=True)
        traffic("case", denied=True)
        app.handle(dict(action="alertSnapshots", clear=True))
        case("case", denied=True)
        desktop("disable")
        traffic("access", denied=True)


def main(scope):
    if not __debug__:
        raise RuntimeError("Run this test with assertions enabled.")
    sys.path.insert(0, str(scope))
    import engine
    engine.now = lambda: CLOCK
    with tempfile.TemporaryDirectory(prefix="Sillage MCP ") as folder:
        base = Path(folder) / "Sillage"
        if sys.platform == "win32":
            from platforms.windows import storage
            storage.private(base)
        else:
            base.mkdir(mode=0o700)
        app = engine.Engine(base, host=Replay)
        try:
            exercise(scope, base, app)
        finally:
            app.stop()
    print("Packaged MCP adapters passed discovery, scoped reads, privacy and revocation.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
