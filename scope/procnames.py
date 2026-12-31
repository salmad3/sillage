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


def _closing(shown):
    return shown == "<defunct>" or (shown.startswith("(") and shown.endswith(")"))


def resolved(path, service):
    """Return only the fields a kernel path can confirm for this process."""
    if service:
        return dict(system=None if path is None else _in_services(path))
    if path and not _VERSION.fullmatch(os.path.basename(path)):
        app, name = app_label(path)
        return dict(app=app, name=name)
    return {}


def accounting(shown, former):
    """Match a kernel accounting name only within the same process lifetime."""
    name = label(shown)
    result = dict(app=name, name=name, system=None)
    # Darwin's MAXCOMLEN truncates ucomm at 16 bytes. A shorter prefix
    # cannot confirm a label. A name alone never confirms a system service.
    if former and (former["name"] == name or os.fsencode(former["name"])[:16] == os.fsencode(name)):
        result.update(app=former["app"], name=former["name"])
        if "_alias" in former:
            result["_alias"] = former["_alias"]
    return result


def identify(shown, pid, former, find=executable, pending=None):
    """Return the app, process name and service flag for one process.

    macOS prints a short name in brackets while a process is closing. The
    former sample of the same process still has the full one.
    """
    if _closing(shown):
        if former:
            return dict(app=former["app"], name=former["name"], system=former["system"])
        return dict(app=label(shown), name=label(shown), system=None)
    service = _in_services(shown)
    renamed = not shown.startswith("/") and re.search(r"[\s/]", shown)
    # Only the first word is a name. The rest can be arguments.
    app, name = app_label(shown.split()[0].rstrip(":") if renamed else shown)
    identity = dict(app=app, name=name, system=None if service else False)
    if service or renamed:
        if pending is None:
            identity.update(resolved(find(pid), service))
        else:
            pending[pid] = service
            if renamed:
                # A temporary lookup failure must not split one socket into
                # two sessions. The caller already matched PID and start time.
                identity["_alias"] = (app, name)
                if former and former.get("_alias") == identity["_alias"]:
                    identity.update(app=former["app"], name=former["name"])
    return identity
