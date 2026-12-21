"""Stage the desktop resources or build a standalone Windows development archive."""

import argparse
from pathlib import Path
import shutil
import sys
import tempfile
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ROOT / "scope"
sys.path.insert(0, str(SCOPE))
from components import SITE_INSPECTOR

# Never copy a directory recursively. A checkout may contain caches, local
# history, test output or an optional extension with broader permissions.
SHARED = (
    "engine.py", "browserlink.py", "casefile.py", "evidence.py", "insights.py",
    "routing.py", "routes.bin", "tabtraffic.py", "traffic.py", "transport.py",
    "triage.py", "platforms/__init__.py", "index.html",
)
MACOS = (
    "components.py", "platforms/macos.py", "platforms/macos_browser.py",
    "collector.py", "identity.py", "trace.py", "Network-demo.pcapng",
    "brave_host", "browsers.py", "popup_site.py",
) + tuple("BraveSource/" + name for name in SITE_INSPECTOR)
WINDOWS_DEV = (
    "platforms/replay.py", "platforms/windows/__init__.py", "platforms/windows/tcp.py",
)


def source(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError(f"Expected a nonempty regular file at {path}")
    return path


def stage_macos(destination):
    """The caller owns a fresh staging directory and signs the finished app."""
    destination.mkdir()
    shutil.copyfile(source(ROOT / "LICENSE"), destination / "LICENSE")
    for name in SHARED + MACOS:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source(SCOPE / name), target)
    (destination / "brave_host").chmod(0o755)


def windows_dev(directory):
    """Both Windows architectures run the same Python sources."""
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / "sillage-windows-dev.zip"
    files = {
        "LICENSE": ROOT / "LICENSE",
        "README.md": ROOT / "packages/windows/README.md",
        "tests/test_windows_tcp.py": ROOT / "tests/test_windows_tcp.py",
    }
    for name in SHARED + WINDOWS_DEV:
        files["scope/" + name] = SCOPE / name
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / destination.name
        with ZipFile(staged, "w") as archive:
            for name, path in sorted(files.items()):
                # Stable timestamps, modes and uncompressed bytes across hosts.
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, source(path).read_bytes())
        staged.replace(destination)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("macos-resources", "windows-dev"))
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.target == "macos-resources":
        stage_macos(args.destination)
    else:
        print(windows_dev(args.destination))
