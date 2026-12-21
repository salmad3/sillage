"""Supported macOS browser bundles and their per-user native host locations."""

import ctypes
import os
from pathlib import Path
import plistlib
from xml.parsers.expat import ExpatError


# Keys match the collector's outermost .app label. Lookup is deliberately
# independent of request fields, user-agent strings and the frontmost app.
# Brave uses Chrome's native host directory on macOS.
BROWSERS = {
    "Brave Browser": ("com.brave.Browser", "Google/Chrome"),
    "Google Chrome": ("com.google.Chrome", "Google/Chrome"),
    "Chromium": ("org.chromium.Chromium", "Chromium"),
    "Microsoft Edge": ("com.microsoft.edgemac", "Microsoft Edge"),
    "Vivaldi": ("com.vivaldi.Vivaldi", "Vivaldi"),
    "Arc": ("company.thebrowser.Browser", "Arc/User Data"),
    "Dia": ("company.thebrowser.dia", "Dia"),
    "Google Chrome for Testing": ("com.google.chrome.for.testing", "Google/ChromeForTesting"),
}
APPS = tuple(BROWSERS)
DIRECTORIES = tuple(dict.fromkeys(folder for _, folder in BROWSERS.values()))


def browser_for_executable(executable):
    """Require a known bundle name, identifier and main executable."""
    path = Path(executable)
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 5:
        return None
    bundle = path.parents[2]
    if (bundle.suffix != ".app" or path.parent != bundle / "Contents/MacOS"
            or any(p.suffix == ".app" for p in bundle.parents)):
        return None
    app = bundle.stem
    if app not in BROWSERS:
        return None
    try:
        with (bundle / "Contents/Info.plist").open("rb") as file:
            data = file.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            return None
        info = plistlib.loads(data)
        if (isinstance(info, dict) and info.get("CFBundleIdentifier") == BROWSERS[app][0]
                and info.get("CFBundleExecutable") == path.name):
            return app
    except (OSError, ValueError, ExpatError, plistlib.InvalidFileException):
        pass
    return None


def parent_app():
    """Identify the process that created this native messaging session."""
    parent = os.getppid()
    if parent <= 1:
        return None
    proc_pidpath = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
    proc_pidpath.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    proc_pidpath.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(4096)
    if proc_pidpath(parent, buf, len(buf)) <= 0:
        return None
    app = browser_for_executable(os.fsdecode(buf.value))
    return app if os.getppid() == parent else None
