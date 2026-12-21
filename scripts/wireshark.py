"""Stage the pinned Windows offline analyzers without running any installer."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
from urllib.request import urlopen


VERSION = "5.0.1"
# https://lists.wireshark.org/archives/wireshark-announce/202612/msg00001.html
WIRESHARK = {
    "x64": "7663c5ee8e7d3b4155ff165916c7948866d7d5743cb76a962e9640171776f56b",
    "arm64": "63d19da4b815be184b52f0f163e5a95c31a86c5dfc8d3d4e172039a951598247",
}
# The standalone 7zr extracts the native 7-Zip console program. Only the
# latter understands Wireshark's NSIS format. Both stay in temporary storage.
SEVEN_ZIP = "https://github.com/ip7z/7zip/releases/download/26.06"
EXTRACTORS = {
    "7zr.exe": "e80db2dad715a6c5adabe292d31ed54e11f4e9b99ca349827b50573b175891bc",
    "7z2606-x64.exe": "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec",
    "7z2606-arm64.exe": "036a00d478ef81f4b4b85fb37b0f934d558341f3f51aa7d36d2a26454740e625",
}

# Keep the shared dissectors, wiretap formats and protocol dictionaries.
# No dumpcap, extcap, drivers, GUI, update services or setup executables.
TOOLS = ("capinfos.exe", "editcap.exe", "tshark.exe")
LIBRARIES = """
    brotlicommon brotlidec cares comerr64 glib-2.0-0 gmodule-2.0-0 iconv-2
    intl-8 k5sprt64 krb5_64 libbcg729 libffi-8 libgcrypt-20 libgmp-10
    libgnutls-30 libgpg-error-0 libhogweed-7 libiconv-2 libilbc-2 libintl-8
    libnettle-9 libopencore-amrnb-0 libopencore-amrwb-0 libp11-kit-0 libsbc-1
    libsmi-2 libspandsp-2 libtasn1-6 libwinpthread-1 libwireshark libwiretap
    libwsutil libxml2 lua lz4 nghttp2 nghttp3 opus pcre2-8 sfparse snappy
    xxhash z zlib-ng2 zstd
""".split()
FILES = (*TOOLS, *(name + ".dll" for name in LIBRARIES), "COPYING.txt", "README.txt", "smi_modules", "wka")
DATA = ("diameter", "dtds", "json", "plugins", "protobuf", "qualcomm", "radius",
        "snmp", "tpncp", "trdp", "wimaxasncp")


def _download(folder, base, name, expected):
    target = folder / name
    digest = hashlib.sha256()
    with urlopen(f"{base}/{name}", timeout=120) as response, target.open("xb") as output:
        while block := response.read(1024**2):
            if output.tell() + len(block) > 128 * 1024**2:
                raise ValueError(f"Unexpected download size for {name}")
            digest.update(block)
            output.write(block)
    if digest.hexdigest() != expected:
        raise ValueError(f"Unexpected digest for {name}")
    return target


def stage(directory):
    arch = {"win-amd64": "x64", "win-arm64": "arm64"}.get(sysconfig.get_platform())
    if not arch:
        raise OSError("Use native x64 or ARM64 Python on Windows.")
    directory = Path(directory).resolve()
    destination = directory / "Wireshark"
    if destination.exists():
        raise FileExistsError("Choose a directory without an existing Wireshark folder.")
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        root = Path(tmp)
        bootstrap = _download(root, SEVEN_ZIP, "7zr.exe", EXTRACTORS["7zr.exe"])
        archive = f"7z2606-{arch}.exe"
        tools = _download(root, SEVEN_ZIP, archive, EXTRACTORS[archive])
        package = _download(root, "https://www.wireshark.org/download/win64/all-versions",
                            f"Wireshark-{VERSION}-{arch}.exe", WIRESHARK[arch])
        subprocess.run([bootstrap, "x", "-t7z", "-y", tools, "7z.exe", "7z.dll"],
                       cwd=root, check=True, timeout=60)
        subprocess.run([root / "7z.exe", "x", "-y", "-ooffline", package, *FILES, *DATA],
                       cwd=root, check=True, timeout=180)
        staged = root / "offline"
        for name in FILES:
            if not (staged / name).is_file():
                raise ValueError(f"Wireshark package is missing {name}")
        for name in DATA:
            if not (staged / name).is_dir():
                raise ValueError(f"Wireshark package is missing {name}")
        inventory = {f.relative_to(staged).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
                     for f in staged.rglob("*") if f.is_file()}
        (staged / "files.json").write_text(json.dumps(inventory, sort_keys=True), encoding="ascii")
        staged.rename(destination)
    return destination


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python -X utf8 -IB scripts/wireshark.py OUTPUT_DIRECTORY")
    print(stage(Path(sys.argv[1])))
