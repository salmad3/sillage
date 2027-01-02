"""Assemble the dashboard and its licensed assets as one offline page."""

import base64
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
ICONS = ROOT / "qa/node_modules/lucide-static"
SCRIPTS = (
    "power", "timeline", "paths", "investigate", "instrument", "studio", "bench",
    "tracks", "columns", "triage", "workspace", "cases", "transport", "traffic", "sitegraph", "tabs", "measured",
    "investigations", "transfer", "advisor", "agent", "runs", "changes", "pathlines", "pathmap", "check", "provider",
    "protection",
)
STYLES = (
    "main", "power", "studio", "columns", "bench", "workspace", "triage",
    "cases", "transport", "traffic", "sitegraph", "tabs", "measured", "primitives", "system", "investigations", "advisor", "agent", "runs",
    "changes", "pathmap", "check", "provider", "protection",
)


def insert(source, marker, text):
    if source.count(marker) != 1:
        raise ValueError(f"Expected exactly one {marker} in dashboard source")
    return source.replace(marker, text)


def styles():
    css = "\n".join((WEB / f"{name}.css").read_text(encoding="utf-8") for name in STYLES)
    for name, weight in (("regular", 430), ("book", 465), ("sans", 535)):
        data = base64.b64encode((ROOT / "fonts" / f"{name}.ttf").read_bytes()).decode("ascii")
        css += (
            "@font-face{font-family:Instrument;src:url(data:font/ttf;base64,"
            + data + ") format('truetype');font-weight:" + str(weight) + ";font-display:swap}"
        )
    return css + "/* " + (ROOT / "fonts/instrument-sans-LICENSE.txt").read_text(encoding="utf-8") + " */"


def icons(script):
    if not (ICONS / "icons").is_dir():
        raise SystemExit("Run make deps before packing the dashboard.")
    names = set(re.findall(r"""['"]([a-z]+(?:-[a-z0-9]+)*)['"]""", script))
    data = {}
    for name in sorted(names):
        path = ICONS / "icons" / (name + ".svg")
        if path.is_file():
            svg = re.search(r"<svg.*?>(.*)</svg>", path.read_text(encoding="utf-8"), re.S)
            if not svg:
                raise ValueError(f"Invalid icon {name}")
            data[name] = re.sub(r"\s+", " ", svg[1])
    return data


def main():
    # The additional modules share the main script's scope and initialize
    # before the first shortcut bindings run.
    scripts = "\n".join((WEB / f"{name}.js").read_text(encoding="utf-8") for name in SCRIPTS)
    marker = "installHotkeys();"
    script = insert((WEB / "main.js").read_text(encoding="utf-8"), marker, scripts + "\n" + marker)
    names = re.findall(r"^(?:async )?function (\w+)", script, re.M)
    repeated = {name for name in names if names.count(name) > 1}
    if repeated:
        raise ValueError(f"The modules share one scope. Rename {', '.join(sorted(repeated))}.")
    symbols = icons(script)
    notice = (ICONS / "LICENSE").read_text(encoding="utf-8")
    html = insert((WEB / "main.html").read_text(encoding="utf-8"), "/*ICONS*/",
                  "/* " + notice + " */\nconst icons=" + json.dumps(symbols) + ";")
    html = insert(html, "/*CSS*/", styles())
    html = insert(html, "/*JS*/", script)
    if html.lower().count("</script>") != 1:
        raise ValueError("Unexpected script boundary")
    (ROOT / "scope/index.html").write_bytes(html.encode("utf-8"))
    print(len(symbols), "icons,", len(html), "characters")


if __name__ == "__main__":
    main()
