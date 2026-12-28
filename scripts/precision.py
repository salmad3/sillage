"""Build the alternate unpacked extension without modifying an installed profile."""

import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "scope/BraveSource"
EXTRA = ROOT / "scope/Precision"
ASSETS = ("icon16.png", "icon32.png", "icon64.png", "icon128.png", "regular.ttf", "sans.ttf", "OFL.txt")
NAME = "Sillage · Site Inspector Precision"


def generate(out):
    manifest = json.loads((BASE / "manifest.json").read_bytes())
    if (set(manifest["permissions"]) != {"nativeMessaging", "webRequest"}
            or set(manifest["host_permissions"]) != {"https://*/*", "http://*/*"}
            or manifest["incognito"] != "not_allowed"):
        raise ValueError("Unexpected standard permissions")
    manifest.update(
        name=NAME, version="1.6.5", minimum_chrome_version="125",
        description="Measure received bytes on tabs you choose. Requires the Sillage desktop app.",
    )
    manifest["permissions"].extend(["storage", "debugger"])
    (out / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    for file in ASSETS + ("status.js", "status.css"):
        shutil.copyfile(BASE / file, out / file)
    for file in ("meter.js", "relay.js", "panel.js", "panel.css"):
        shutil.copyfile(EXTRA / file, out / file)
    worker = (BASE / "worker.js").read_text(encoding="utf-8")
    (out / "worker.js").write_bytes((worker + "\nimportScripts('meter.js', 'relay.js');\n").encode("utf-8"))
    html = (BASE / "status.html").read_text(encoding="utf-8")
    for marker, addition in (
        ("</head>", '<link rel="stylesheet" href="panel.css" />\n    <script src="panel.js" defer></script>\n  '),
        ('<button class="compact" type="button" id="showLink"',
         '<button class="compact" id="showMeter" type="button">This tab</button>\n      '),
        ('<div class="siteHead">', '<div class="legend" id="siteScope">Site across tabs and profiles</div>\n        '),
        ('<main id="site" hidden>', (EXTRA / "panel.html").read_text(encoding="utf-8") + '    '),
    ):
        if html.count(marker) != 1:
            raise ValueError("The standard popup layout changed")
        html = html.replace(marker, addition + marker)
    (out / "status.html").write_bytes(html.encode("utf-8"))


def build(directory):
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / "Sillage Precision"
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        stage = Path(tmp) / "extension"
        stage.mkdir()
        generate(stage)
        if destination.is_symlink():
            raise ValueError("Cannot replace a symlink")
        if destination.exists():
            # Replace only a previous build of this package.
            if (not destination.is_dir() or any(p.is_symlink() or not p.is_file()
                    or not (stage / p.name).exists() for p in destination.iterdir())
                    or json.loads((destination / "manifest.json").read_bytes()).get("name") != NAME):
                raise ValueError("Unexpected files in the Precision output directory")
            old = destination.rename(Path(tmp) / "previous")
            try:
                stage.rename(destination)
            except OSError:
                old.rename(destination)
                raise
        else:
            stage.rename(destination)
    return destination


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB scripts/precision.py OUTPUT_DIRECTORY")
    print(build(Path(sys.argv[1])))
