"""Bounded offline inspection of one live Windows executable."""

import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import uuid

_CHANGED = "The process exited or changed. Select it again from the live list."
_UNAVAILABLE = "Offline inspection is unavailable for this executable."
_HASH_LIMIT = 32 * 1024 * 1024
_DRIVE_FIXED = 3
_WTD_UI_NONE = 2
_WTD_CHOICE_FILE = 1
_WTD_REVOCATION_CHECK_NONE = 0x10
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000
_TRUST_E_NOSIGNATURE = 0x800B0100
_TRUST_E_BAD_DIGEST = 0x80096010


class _File(c.Structure):
    # WINTRUST_FILE_INFO
    _fields_ = [
        ("size", c.c_uint32), ("name", c.c_wchar_p), ("handle", c.c_void_p),
        ("subject", c.c_void_p),
    ]


class _Data(c.Structure):
    # WINTRUST_DATA, with the union set to pFile
    _fields_ = [
        ("size", c.c_uint32), ("policy", c.c_void_p), ("client", c.c_void_p),
        ("ui", c.c_uint32), ("revocation", c.c_uint32), ("choice", c.c_uint32),
        ("file", c.POINTER(_File)), ("action", c.c_uint32), ("state", c.c_void_p),
        ("url", c.c_wchar_p), ("flags", c.c_uint32), ("context", c.c_uint32),
        ("settings", c.c_void_p),
    ]


def _signature(path, handle):
    # WINTRUST_ACTION_GENERIC_VERIFY_V2 checks the embedded Authenticode
    # signature. A catalog signature may exist even when this check finds none.
    action = uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee")
    guid = (c.c_ubyte * 16).from_buffer_copy(action.bytes_le)
    file = _File(c.sizeof(_File), str(path), handle, None)
    data = _Data(
        size=c.sizeof(_Data), ui=_WTD_UI_NONE, choice=_WTD_CHOICE_FILE,
        file=c.pointer(file), flags=_WTD_CACHE_ONLY_URL_RETRIEVAL | _WTD_REVOCATION_CHECK_NONE,
    )
    verify = c.WinDLL("wintrust.dll", winmode=0x800).WinVerifyTrust
    verify.argtypes = [c.c_void_p, c.c_void_p, c.POINTER(_Data)]
    verify.restype = c.c_uint32
    code = verify(-1, guid, c.byref(data))
    return {
        0: "valid",
        _TRUST_E_NOSIGNATURE: "no embedded signature",
        _TRUST_E_BAD_DIGEST: "invalid digest",
    }.get(code, "unverified")


def _check_local(path):
    # Screen each directory in order before following its children. Exclude
    # mapped drives, network paths, alternate streams and reparse points.
    if (len(path.drive) != 2 or not path.is_absolute() or ".." in path.parts
            or ":" in str(path)[2:]):
        raise ValueError(_UNAVAILABLE)
    drive_type = c.WinDLL("kernel32.dll", winmode=0x800).GetDriveTypeW
    drive_type.argtypes = [c.c_wchar_p]
    drive_type.restype = c.c_uint32
    if drive_type(path.anchor) != _DRIVE_FIXED:
        raise ValueError(_UNAVAILABLE)
    for item in (*reversed(path.parents), path):
        if item.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(_UNAVAILABLE)


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _inspect(path):
    import msvcrt

    _check_local(path)
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(_UNAVAILABLE)
        warnings = ["Embedded Authenticode signature only. Revocation was not checked."]
        digest = ""
        if info.st_size <= _HASH_LIMIT:
            digest = hashlib.sha256(stream.read(_HASH_LIMIT + 1)).hexdigest()
            stream.seek(0)
        else:
            warnings.append("SHA-256 skipped for executables over 32 MiB.")
        status = _signature(path, msvcrt.get_osfhandle(stream.fileno()))
        if _fingerprint(info) != _fingerprint(path.lstat()):
            raise ValueError(_CHANGED)
    return dict(path=str(path), size=info.st_size, sha256=digest, signature=status,
                signing="Authenticode", warnings=warnings)


def inspect_process(pid, started, lifetime):
    """Use only the image from a verified process handle. Never accept a file path."""
    from . import process
    from .collector import _started

    def inspect(owner, handle, path, ticks):
        if str(owner.created) != lifetime or _started(owner.created) != started:
            raise ValueError(_CHANGED)
        try:
            # Bound file I/O and the platform signature parser. The path is
            # sent privately over stdin and never included on a command line.
            result = subprocess.run(
                [sys.executable, "-IBS", str(Path(__file__).resolve())],
                input=json.dumps(path).encode(), stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=4.5, check=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            return json.loads(result.stdout)
        except subprocess.TimeoutExpired:
            raise ValueError("Executable inspection timed out.") from None
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ValueError(_UNAVAILABLE) from None

    result = process.query(pid, inspect)
    if result is None:
        raise ValueError(_CHANGED)
    return result


if __name__ == "__main__":
    path = Path(json.loads(sys.stdin.buffer.read(512 * 1024)))
    print(json.dumps(_inspect(path)))
