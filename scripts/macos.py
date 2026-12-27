"""Build and verify the universal Mac download in an empty staging directory."""

from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import precision
from bundle import EXECUTABLE, ROOT, desktop_title, numeric_version, source


def verify(directory):
    app = directory / "Sillage.app"
    binary = app / "Contents/MacOS/Sillage"
    events = app / "Contents/MacOS/SillageEvents"
    scripts = [app / "Contents/Resources" / name for name in EXECUTABLE]
    for path in (binary, events, *scripts):
        if path.stat().st_mode & 0o777 != 0o755:
            raise ValueError(f"Incorrect executable permissions for {path.name}")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    release = (ROOT / "VERSION").read_text(encoding="ascii").strip()
    if (info["CFBundleShortVersionString"] != numeric_version(release)
            or info["SillageReleaseVersion"] != release or info["SillageWindowTitle"] != desktop_title(release)
            or (app / "Contents/Resources/VERSION").read_text(encoding="ascii").strip() != release):
        raise ValueError("Unexpected app version")
    for path in (binary, events):
        subprocess.run(["/usr/bin/lipo", path, "-verify_arch", "arm64", "x86_64"], check=True)
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict",
                    "--all-architectures", app], check=True)


def build(output):
    output.mkdir(parents=True, exist_ok=True)
    destination = output / "sillage-macos-universal.zip"
    with tempfile.TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        payload = stage / "payload"
        subprocess.run(["/bin/bash", ROOT / "scripts/build.sh", payload, "--universal"], check=True)
        precision.build(payload)
        archive = stage / destination.name
        with ZipFile(archive, "w", compression=ZIP_DEFLATED) as package:
            for path in sorted(payload.rglob("*")):
                if path.is_symlink() or path.name.startswith("."):
                    raise ValueError("Unexpected link or hidden file in the Mac build")
                if not path.is_dir():
                    package.write(source(path), path.relative_to(payload))
        unpacked = stage / "unpacked"
        subprocess.run(["/usr/bin/ditto", "-x", "-k", archive, unpacked], check=True)
        verify(unpacked)
        archive.replace(destination)
    return destination


if __name__ == "__main__":
    if sys.platform != "darwin" or len(sys.argv) != 2:
        sys.exit("On macOS, run python3 -IB scripts/macos.py OUTPUT_DIRECTORY")
    print(build(Path(sys.argv[1]).resolve()))
