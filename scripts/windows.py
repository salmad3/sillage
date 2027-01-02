"""Build a native Windows workbench ZIP from allowlisted inputs."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bundle import ROOT, SCOPE, SHARED, WINDOWS_LIVE, SITE_INSPECTOR, _archive, desktop_title
import precision
from platforms.windows import browser

WINDOWS = ROOT / "packages/windows"
NOTICES = (
    "civetweb.txt", "doctest.txt", "libpcap-1.10.6.txt", "libuuid-1.0.3.txt",
    "nlohmann-json.txt", "pcre-8.45.txt", "utf8proc.txt",
)
VERSION = "1.0.4402.50"
CHECKSUM = "ce932a5fc2e49a050839434eec3d31f8ff0b7cb8e2ffcc79cb541b256f4b1f2b"
PYTHON = "3.14.11"
RUNTIMES = {
    "win-amd64": ("amd64", "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"),
    "win-arm64": ("arm64", "e3468b4af2bec7dd6390a271f347213b1a18658b0bf33a9d2b73554a2fba536e"),
}
MODULES = (
    "analyzers", "browser", "browsers", "clamav", "collector", "host", "identity", "lab", "native", "packet",
    "protocols", "sandbox", "storage", "system",
    "closed", "route", "runs", "tcp_etw", "tcp_events", "udp", "udp_etw", "worker",
)
DESKTOP = (
    *SHARED, *WINDOWS_LIVE, "capture_summary.py", "components.py", "popup_site.py", "sillage_mcp.py",
    "windows_workbench.py", "Network-demo.pcapng",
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


def _check_resource(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Linked analyzer resources cannot be packaged.")
    return info


def packet_lab(directory, stage):
    """Package only Zeek, runtime scripts, notices and the Wireshark setup command."""
    files = {
        "Set up Packet Lab.cmd": WINDOWS / "Set up Packet Lab.cmd",
        "Packet Lab/wireshark.py": Path(__file__).with_name("wireshark.py"),
    }
    for name in NOTICES:
        files["Packet Lab/Notices/" + name] = WINDOWS / "notices" / name
    required = {
        "zeek.exe", "COPYING", "COPYING-3rdparty", "scripts/base/init-default.zeek",
        "scripts/base/misc/installation.zeek", "scripts/base/bif/__load__.zeek",
        "scripts/base/bif/plugins/__load__.zeek", "scripts/builtin-plugins/__load__.zeek",
        *(f"licenses/vcpkg-{name}.txt" for name in ("c-ares", "libpcap", "openssl", "pcre", "zlib")),
    }
    inventory = {}
    if not stat.S_ISDIR(_check_resource(directory).st_mode):
        raise ValueError("Expected a Zeek directory.")
    for path in directory.rglob("*"):
        info = _check_resource(path)
        name = path.relative_to(directory).as_posix()
        if not (name in required or
                (name.startswith("scripts/") and path.suffix in {".zeek", ".sig", ".fp"}) or
                (path.parent == directory / "licenses" and
                 name.endswith((".txt", "-COPYING", "-LICENSE", "-LICENSE.3rdparty")))):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Unexpected analyzer resource.")
        files["Packet Lab/Zeek/" + name] = path
        inventory[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not required.issubset(inventory):
        raise ValueError("Expected the complete Zeek runtime from scripts/zeek.ps1.")
    manifest = stage / "files.json"
    manifest.write_text(json.dumps(inventory, sort_keys=True), encoding="ascii")
    files["Packet Lab/Zeek/files.json"] = manifest
    return files


def build(directory, zeek=None):
    files = {"scope/" + name: SCOPE / name for name in DESKTOP if not name.endswith("/view.py")}
    files["README.md"] = WINDOWS / "workbench.md"
    files["scope/VERSION"] = ROOT / "VERSION"
    with tempfile.TemporaryDirectory() as root:
        stage = Path(root)
        if zeek is not None:
            files.update(packet_lab(zeek, stage))
        files["SiteInspector.exe"] = stage / "SiteInspector.exe"
        browser._compile(files["SiteInspector.exe"])
        files["sillage.com"] = stage / "sillage.com"
        browser._compile(files["sillage.com"], WINDOWS / "Launcher.cs", "Sillage command")
        runtime(stage, files, *RUNTIMES[sysconfig.get_platform()])
        sdk(stage)
        for name in LIBRARIES.values():
            files[name] = stage / name
        version = files["scope/VERSION"].read_text(encoding="ascii").strip()
        subprocess.run([
            "dotnet", "build", str(WINDOWS / "Sillage.csproj"), "-c", "Release",
            "-p:Version=" + version, "-p:AssemblyTitle=" + desktop_title(version),
            "--artifacts-path", str(stage / "build"), "-o", str(stage / "bin"),
            "-p:WebViewSdk=" + str(stage),
        ], check=True)
        files["Sillage.exe"] = stage / "bin/Sillage.exe"
        extension = precision.build(stage)
        for path in extension.iterdir():
            files["Sillage Precision/" + path.name] = path
        return _archive(directory, "sillage-workbench-windows.zip", files)


if __name__ == "__main__":
    if sys.platform != "win32":
        sys.exit("The Windows workbench must be compiled on Windows.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--zeek", type=Path, help="Zeek directory built by scripts/zeek.ps1")
    args = parser.parse_args()
    print(build(args.output, args.zeek))
