"""Build a native Windows workbench ZIP from allowlisted inputs."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bundle import ROOT, SCOPE, SHARED, WINDOWS_LIVE, SITE_INSPECTOR, _archive
import precision
from platforms.windows import browser

WINDOWS = ROOT / "packages/windows"
VERSION = "1.0.4402.50"
CHECKSUM = "ce932a5fc2e49a050839434eec3d31f8ff0b7cb8e2ffcc79cb541b256f4b1f2b"
PYTHON = "3.14.11"
RUNTIMES = {
    "win-amd64": ("amd64", "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"),
    "win-arm64": ("arm64", "e3468b4af2bec7dd6390a271f347213b1a18658b0bf33a9d2b73554a2fba536e"),
}
MODULES = (
    "browser", "browsers", "collector", "host", "identity", "lab", "native", "packet",
    "protocols", "sandbox", "storage", "system", "udp", "udp_etw", "worker",
)
DESKTOP = (
    *SHARED, *WINDOWS_LIVE, "components.py", "popup_site.py", "windows_workbench.py", "Network-demo.pcapng",
    *("platforms/windows/" + name + ".py" for name in MODULES),
    *("BraveSource/" + name for name in SITE_INSPECTOR),
)
LIBRARIES = {
    "lib/net462/Microsoft.Web.WebView2.Core.dll": "Microsoft.Web.WebView2.Core.dll",
    "lib/net462/Microsoft.Web.WebView2.WinForms.dll": "Microsoft.Web.WebView2.WinForms.dll",
    "LICENSE.txt": "WebView2/LICENSE.txt",
    "NOTICE.txt": "WebView2/NOTICE.txt",
}
for arch in ("arm64", "x64"):
    loader = f"runtimes/win-{arch}/native/WebView2Loader.dll"
    LIBRARIES[loader] = loader


def download(package, url, digest):
    with urlopen(url, timeout=90) as response, package.open("wb") as output:
        shutil.copyfileobj(response, output)
    if hashlib.sha256(package.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Unexpected digest for {package.name}")


def runtime(directory, files, arch, digest):
    # The embeddable distribution has an isolated import path and includes
    # its own license. Ship the verified archive contents without site packages.
    name = f"python-{PYTHON}-embed-{arch}.zip"
    package = directory / name
    download(package, f"https://www.python.org/ftp/python/{PYTHON}/{name}", digest)
    (directory / "runtime").mkdir()
    with ZipFile(package) as archive:
        for item in archive.namelist():
            if item != Path(item).name or ":" in item:
                raise ValueError("Unexpected path in embedded Python")
            target = directory / "runtime" / item
            target.write_bytes(archive.read(item))
            files["runtime/" + item] = target


def sdk(directory):
    package = directory / "sdk.zip"
    url = (f"https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/{VERSION}/"
           f"microsoft.web.webview2.{VERSION}.nupkg")
    download(package, url, CHECKSUM)
    with ZipFile(package) as archive:
        for source, name in LIBRARIES.items():
            target = directory / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(source))


def build(directory):
    files = {"scope/" + name: SCOPE / name for name in DESKTOP if not name.endswith("/view.py")}
    files["README.md"] = WINDOWS / "workbench.md"
    with tempfile.TemporaryDirectory() as root:
        stage = Path(root)
        files["SiteInspector.exe"] = stage / "SiteInspector.exe"
        browser._compile(files["SiteInspector.exe"])
        runtime(stage, files, *RUNTIMES[sysconfig.get_platform()])
        sdk(stage)
        for name in LIBRARIES.values():
            files[name] = stage / name
        subprocess.run([
            "dotnet", "build", str(WINDOWS / "Sillage.csproj"), "-c", "Release",
            "--artifacts-path", str(stage / "build"), "-o", str(stage / "bin"),
            "-p:WebViewSdk=" + str(stage),
        ], check=True)
        files["Sillage.exe"] = stage / "bin/Sillage.exe"
        extension = precision.build(stage)
        for path in extension.iterdir():
            files["Sillage Precision/" + path.name] = path
        return _archive(directory, "sillage-workbench-windows.zip", files)


if __name__ == "__main__":
    if sys.platform != "win32" or len(sys.argv) != 2:
        sys.exit("On Windows, run python -X utf8 -IB scripts/windows.py OUTPUT_DIRECTORY")
    print(build(Path(sys.argv[1])))
