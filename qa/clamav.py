"""Provision only an empty, disposable GitHub-hosted runner for File check.

Nothing from this job goes into the app, a cache or a workflow artifact.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from windows import download

PACKAGES = {
    "darwin": ("1.5.5", "macos.universal.pkg", "b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51"),
    "win-amd64": ("1.4.7", "win.x64.zip", "f2c027084974674dbd8db5ae57fa3f14bde0a54450cafa10b7cc05ad20131ecf"),
    "win-arm64": ("1.5.5", "win.arm64.zip", "e930d55a682128f44d0330b847503323c2174bebee1a18caf394a163d86c9003"),
}


def provision(root):
    mac = sys.platform == "darwin"
    platform = "darwin" if mac else sysconfig.get_platform()
    version, suffix, digest = PACKAGES[platform]
    directory = Path("/usr/local/clamav" if mac else r"C:\Program Files\ClamAV")
    if directory.exists() or directory.is_symlink():
        raise FileExistsError("Expected a fresh runner without ClamAV")
    package = root / f"clamav-{version}.{suffix}"
    url = f"https://github.com/Cisco-Talos/clamav/releases/download/clamav-{version}/{package.name}"
    download(package, url, digest)
    print(f"Verified {package.name}", flush=True)
    if mac:
        # Extract the pinned payload without invoking installer scripts.
        subprocess.run(["pkgutil", "--expand-full", package, root / "pkg"], check=True)
        subprocess.run(["sudo", "-n", "mkdir", directory], check=True)
        for component in ("libraries", "programs"):
            payload, = (root / "pkg").glob(f"*-{component}.pkg/Payload/usr/local/clamav")
            subprocess.run(["sudo", "-n", "ditto", payload, directory], check=True)
        updater = directory / "bin/freshclam"
        certificates = directory / "etc/certs"
        destination = directory / "share/clamav"
    else:
        with ZipFile(package) as archive:
            archive.extractall(root)
        shutil.copytree(package.with_suffix(""), directory)
        updater = directory / "freshclam.exe"
        certificates = directory / "certs"
        destination = directory / "database"

    config = root / "freshclam.conf"
    config.write_text("DatabaseMirror database.clamav.net\nMaxAttempts 1\n", encoding="ascii")
    signatures = root / "signatures"
    signatures.mkdir()
    command = [updater, "--stdout", f"--config-file={config}", f"--datadir={signatures}"]
    environment = os.environ.copy()
    # FreshClam 1.5 also needs the cert directory in its database test child.
    if version.startswith("1.5."):
        command.append(f"--cvdcertsdir={certificates}")
        environment["CVD_CERTS_DIR"] = str(certificates)
    subprocess.run(command, timeout=360, check=True, env=environment)
    if destination.exists():
        raise FileExistsError("Expected an empty signature location")
    if mac:
        subprocess.run(["sudo", "-n", "ditto", signatures, destination], check=True)
    else:
        shutil.copytree(signatures, destination)


if __name__ == "__main__":
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("This setup runs on disposable GitHub-hosted workers only.")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temporary:
        provision(Path(temporary))
