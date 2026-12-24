"""Name the program behind a macOS process, whatever the process calls itself.

A process can replace the name that ps prints, often with its arguments. Those
are never kept. macOS itself knows which file a process was started from.
"""

import ctypes
from functools import lru_cache
import os
import posixpath
import re

_BUNDLE = re.compile(r"(?:^|/)([^/]+?)\.app/", re.I)
_SPACES = re.compile(r"[\x00-\x1f\x7f]+")
_VERSION = re.compile(r"v?\d+(?:\.\d+)+")
# System Integrity Protection keeps other software out of these folders. Tools
# such as curl, and the apps in /System/Applications, do what a person asks.
_SERVICES = ("/System/Library/", "/usr/libexec/", "/Library/Apple/System/Library/",
             "/System/Volumes/Preboot/Cryptexes/OS/System/Library/", "/System/Cryptexes/OS/System/Library/")


def label(value):
    return _SPACES.sub(" ", value).strip()[:200] or "Unknown"


def app_label(executable):
    """Return the app and process names without keeping the path."""
    name = label(os.path.basename(executable))
    # Preserve independent executables (including CLI children of a shell)
    # while grouping nested helpers by their outermost macOS app bundle.
    bundle = _BUNDLE.search(executable)
    return (label(bundle.group(1)) if bundle else name), name


@lru_cache(maxsize=1)
def _library():
    library = ctypes.CDLL("/usr/lib/libproc.dylib")
    library.proc_pidpath.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    return library


def executable(pid):
    """Return the file a process runs, or None if macOS does not tell."""
    buffer = ctypes.create_string_buffer(4096)
    if _library().proc_pidpath(pid, buffer, len(buffer)) <= 0:
        return None
    return os.fsdecode(buffer.value)


def _in_services(path):
    return path.startswith(_SERVICES) and posixpath.normpath(path) == path


def _service(shown, pid, find):
    """Tell whether this is part of macOS, or None if that is uncertain."""
    if not _in_services(shown):
        return False
    path = find(pid)
    return None if path is None else _in_services(path)


def _closing(shown):
    return shown == "<defunct>" or (shown.startswith("(") and shown.endswith(")"))


def _names(shown, pid, find):
    if shown.startswith("/") or not re.search(r"[\s/]", shown):
        return app_label(shown)
    path = find(pid)
    if path and not _VERSION.fullmatch(os.path.basename(path)):
        return app_label(path)
    # Only the first word is a name. The rest can be arguments.
    return app_label(shown.split()[0].rstrip(":"))


def identify(shown, pid, former, find=executable):
    """Return the app, process name and service flag for one process.

    macOS prints a short name in brackets while a process is closing. The
    former sample of the same process still has the full one.
    """
    if _closing(shown):
        if former:
            return dict(app=former["app"], name=former["name"], system=former["system"])
        return dict(app=label(shown), name=label(shown), system=None)
    app, name = _names(shown, pid, find)
    return dict(app=app, name=name, system=_service(shown, pid, find))
