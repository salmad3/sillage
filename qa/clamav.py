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

RELEASE = "clamav-1.5.5"
PACKAGES = {
    "darwin": ("macos.universal.pkg", "b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51"),
    "win-amd64": ("win.x64.zip", "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"),
    "win-arm64": ("win.arm64.zip", "e930d55a682128f44d0330b847503323c2174bebee1a18caf394a163d86c9003"),
}


def provision(root):
    mac = sys.platform == "darwin"
    platform = "darwin" if mac else sysconfig.get_platform()
    suffix, digest = PACKAGES[platform]
    directory = Path("/usr/local/clamav" if mac else r"C:\Program Files\ClamAV")
    if directory.exists() or directory.is_symlink():
        raise FileExistsError("Expected a fresh runner without ClamAV")
    package = root / f"{RELEASE}.{suffix}"
    url = f"https://github.com/Cisco-Talos/clamav/releases/download/{RELEASE}/{package.name}"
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
    # Use only the official updater. Its database test also needs the path
    # of the certificate directory in the child process.
    subprocess.run([updater, "--stdout", f"--config-file={config}", f"--datadir={signatures}",
                    f"--cvdcertsdir={certificates}"], timeout=360, check=True,
                   env={**os.environ, "CVD_CERTS_DIR": str(certificates)})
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
