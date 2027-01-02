"""Stage desktop resources or build a reproducible Windows package."""

import argparse
from pathlib import Path
import shutil
import sys
import tempfile
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ROOT / "scope"
sys.path.insert(0, str(SCOPE))
from components import SITE_INSPECTOR, desktop_title, numeric_version

# Never copy a directory recursively. A checkout may contain caches, local
# history, test output or an optional extension with broader permissions.
SHARED = (
    "engine.py", "pending.py", "poll_codec.py", "browserlink.py", "casefile.py", "addresses.py", "closures.py", "evidence.py", "insights.py",
    "investigations.py", "alert_findings.py", "spike.py", "protection.py",
    "alert_minute.py", "alert_snapshots.py", "snapshot_evidence.py", "alert_tools.py", "investigator.py", "local_model.py",
    "transfer_baseline.py", "transfer_owner.py", "transfer_service.py",
    "agent_access.py", "agent_views.py", "agent_tools.py", "agent_ipc.py",
    "routing.py", "routes.bin", "tabtraffic.py", "traffic.py", "transport.py",
    "triage.py", "platforms/__init__.py", "index.html",
    "changes.py", "companies.py", "habits.py", "versions.py", "pathmap.py", "tracer.py", "check.py", "verdict.py", "provider.py", "spells.py", "watch.py",
    "runs.py", "run_compare.py", "run_trace.py", "run_mcp.py", "run_batch.py", "runner.py", "run_cli.py",
)
MACOS = (
    "components.py", "platforms/macos.py", "platforms/macos_browser.py", "platforms/macos_events.py", "platforms/macos_route.py",
    "platforms/macos_runs.py", "sillage", "sillage_mcp.py",
    "collector.py", "procnames.py", "identity.py", "trace.py", "capture_summary.py", "Network-demo.pcapng",
    "brave_host", "browsers.py", "popup_site.py",
) + tuple("BraveSource/" + name for name in SITE_INSPECTOR)
EXECUTABLE = ("brave_host", "sillage")
WINDOWS_LIVE = (
    "platforms/__init__.py", "platforms/windows/__init__.py", "platforms/windows/tcp.py",
    "platforms/windows/process.py", "platforms/windows/estats.py",
    "platforms/windows/monitor.py", "platforms/windows/view.py",
)


def source(path, *, allow_empty=False):
    if path.is_symlink() or not path.is_file() or (not allow_empty and not path.stat().st_size):
        raise ValueError(f"Expected a nonempty regular file at {path}")
    return path


def stage_macos(destination):
    """The caller owns a fresh staging directory and signs the finished app."""
    destination.mkdir()
    shutil.copyfile(source(ROOT / "qa/closing/graph.js"), destination / "graph.js")
    for name in ("LICENSE", "VERSION"):
        shutil.copyfile(source(ROOT / name), destination / name)
    for name in SHARED + MACOS:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source(SCOPE / name), target)
    for name in EXECUTABLE:
        (destination / name).chmod(0o755)


def windows(directory):
    """The live viewer has no history, packet tools or browser helper."""
    files = {name: SCOPE / name for name in WINDOWS_LIVE}
    files["sillage.py"] = SCOPE / "windows_live.py"
    files["README.md"] = ROOT / "packages/windows/README.md"
    return _archive(directory, "sillage-windows.zip", files)


def windows_dev(directory):
    files = {
        "README.md": ROOT / "packages/windows/development.md",
        "tests/test_windows_tcp.py": ROOT / "tests/test_windows_tcp.py",
    }
    # The shared engine checks for an interrupted scan at startup, even
    # when replaying an empty history without a native dashboard.
    for name in SHARED + (
        "platforms/replay.py", "platforms/windows/__init__.py", "platforms/windows/tcp.py",
        "platforms/windows/storage.py", "platforms/windows/sandbox.py", "platforms/windows/clamav.py",
    ):
        files["scope/" + name] = SCOPE / name
    return _archive(directory, "sillage-windows-dev.zip", files)


def _archive(directory, filename, files):
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / filename
    files["LICENSE"] = ROOT / "LICENSE"
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / destination.name
        with ZipFile(staged, "w") as archive:
            for name, path in sorted(files.items()):
                # Stable timestamps, modes and uncompressed bytes across hosts.
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                # Zeek generates a valid empty loader for an empty plugin set.
                loader = name.startswith("Packet Lab/Zeek/scripts/") and name.endswith("/__load__.zeek")
                archive.writestr(info, source(path, allow_empty=loader).read_bytes())
        staged.replace(destination)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("macos-resources", "windows", "windows-dev"))
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.target == "macos-resources":
        title = desktop_title((ROOT / "VERSION").read_text(encoding="ascii").strip())
        stage_macos(args.destination)
        print(title)
    elif args.target == "windows":
        print(windows(args.destination))
    else:
        print(windows_dev(args.destination))
