"""Run synthetic tests or build the UI fixture without opening a real monitoring session."""

import argparse
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"

# Import only the shared analysis and fixture suites. Some Mac tests load
# platform libraries at module scope, before unittest could skip a test.
PORTABLE = (
    "test_browserlink.EnvelopeTests", "test_bundles", "test_capture_summary", "test_casefile", "test_changes", "test_check", "test_closures", "test_companies",
    "test_collector.PollTests", "test_deep_captures", "test_documentation", "test_interface",
    "test_engine.EngineTest", "test_engine.EngineProtocolTest", "test_engine_closures",
    "test_evidence", "test_history_recovery", "test_poll_codec", "test_insights", "test_platforms",
    "test_pathmap", "test_populated_history", "test_popup_site", "test_provider", "test_precision", "test_route_packets", "test_routing", "test_run_access", "test_run_batch",
    "test_protection", "test_runner", "test_runs", "test_sign_macos", "test_sign_windows",
    "test_alert_snapshots", "test_alert_minute", "test_alert_findings", "test_alert_tools", "test_investigations", "test_investigator", "test_local_model",
    "test_transfer", "test_transfer_baseline", "test_transfer_owner", "test_transfer_service",
    "test_agent_access", "test_agent_ipc", "test_sillage_mcp",
    "test_sampling", "test_spells", "test_spike", "test_tabtraffic.MeasurementTests",
    "test_tracer", "test_traffic", "test_transport", "test_triage", "test_verdict", "test_versions", "test_watch", "test_windows_tcp", "test_windows_closed",
    "test_windows_browser", "test_windows_native", "test_windows_collector", "test_windows_udp_unit",
    "test_windows_estats", "test_windows_process", "test_windows_monitor", "test_windows_view",
    "test_windows_analyzers", "test_windows_packet", "test_windows_protocols", "test_windows_runs",
    "test_windows_workbench",
)


def configure_imports(home):
    # These overrides belong to this test process only. The app and its
    # sandbox retain their own parser paths and restrictions.
    import trace

    trace.WIRESHARK = Path(os.getenv("WG_TEST_WIRESHARK", str(trace.WIRESHARK)))
    default = home / ".local/opt/zeek-9.0.2/bin/zeek"
    trace.ZEEK = Path(os.getenv("WG_TEST_ZEEK", str(default)))
    tools = [trace.WIRESHARK / name for name in ("capinfos", "tshark", "editcap")]
    for tool in [trace.SANDBOX, *tools, trace.ZEEK]:
        if not tool.is_absolute() or not tool.is_file() or not os.access(tool, os.X_OK):
            raise SystemExit(
                f"Missing executable {tool}. Use macOS with sandbox-exec and set "
                "WG_TEST_WIRESHARK to the Wireshark bin directory and WG_TEST_ZEEK "
                "to the full Zeek executable path. Both paths must be absolute."
            )


def deny_live(*args, **kwargs):
    raise AssertionError("Live collection is disabled in synthetic tests")


def fixture():
    runpy.run_path(str(ROOT / "qa" / "fixture.py"), run_name="__main__")
    # The snapshot probes the installed app's fixed paths. In this isolated
    # fixture the two tools have just completed a real import at test paths.
    path = ROOT / "qa" / "fixture.json"
    data = json.loads(path.read_text())
    if data["trace"]["packets"] != 12 or len(data["trace"]["flows"]) != 2:
        raise SystemExit("The sample did not produce the expected capture summary")
    for name in ("snapshot", "snapshotLong"):
        data[name]["tools"].update(wireshark=True, zeek=True)
    path.write_text(json.dumps(data, separators=(",", ":"), allow_nan=False))


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("mode", choices=("unit", "portable", "import", "fixture"))
    mode = args.parse_args().mode
    if mode != "portable" and sys.platform != "darwin":
        args.error("Sillage tests require macOS and Apple Command Line Tools.")
    os.chdir(ROOT)
    sys.path[:0] = [str(TESTS), str(ROOT / "scope"), str(ROOT)]
    original_home = Path.home()
    with tempfile.TemporaryDirectory(prefix="wg-test-", dir=None if mode == "portable" else "/tmp") as home:
        # Set before importing engine, browserlink or the test decorators.
        os.environ.update(HOME=home, MAC_COLLECTOR_SMOKE="0", MAC_ENGINE_SMOKE="0")
        if mode == "portable":
            os.environ["USERPROFILE"] = home
        else:
            import collector

            # Collector tests replace both hooks with synthetic implementations.
            collector._Mach = collector._run = deny_live
        if mode in ("import", "fixture"):
            configure_imports(original_home)
        if mode == "fixture":
            fixture()
            return 0

        modules = PORTABLE if mode == "portable" else [
            path.stem for path in sorted(TESTS.glob("test_*.py"))
            if (path.stem == "test_trace") == (mode == "import")
        ]
        suite = unittest.defaultTestLoader.loadTestsFromNames(modules)
        if not suite.countTestCases():
            raise SystemExit(f"No {mode} tests discovered")
        result = unittest.TextTestRunner().run(suite)
        return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
