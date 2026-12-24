"""Resolve one socket owner without retaining process handles or image paths."""

import ctypes as c
from functools import lru_cache
from hashlib import blake2b
import ntpath
import secrets
from string import ascii_uppercase
import sys
from typing import NamedTuple

# Group only exact image paths. The token is local to one monitor invocation,
# so snapshots need neither a stored path nor an identifier stable across runs.
_IMAGE_KEY = secrets.token_bytes(32)
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000
_WAIT_ENDED, _WAIT_TIMEOUT = 0, 0x102
_ERROR_INVALID_PARAMETER = 87  # OpenProcess found no such process.
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800


class Process(NamedTuple):
    pid: int
    created: int  # Exact FILETIME ticks. Never round to seconds when comparing PIDs.
    name: str
    image_id: str


class _FileTime(c.Structure):
    _fields_ = [("low", c.c_uint32), ("high", c.c_uint32)]


@lru_cache(maxsize=1)
def _kernel():
    if sys.platform != "win32":
        return None
    api = c.WinDLL("kernel32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32, use_last_error=True)
    api.OpenProcess.argtypes = [c.c_uint32, c.c_int, c.c_uint32]
    api.OpenProcess.restype = c.c_void_p
    api.GetProcessTimes.argtypes = [c.c_void_p] + [c.POINTER(_FileTime)] * 4
    api.GetProcessTimes.restype = c.c_int
    api.QueryFullProcessImageNameW.argtypes = [
        c.c_void_p, c.c_uint32, c.POINTER(c.c_wchar), c.POINTER(c.c_uint32),
    ]
    api.QueryFullProcessImageNameW.restype = c.c_int
    api.QueryDosDeviceW.argtypes = [c.c_wchar_p, c.POINTER(c.c_wchar), c.c_uint32]
    api.QueryDosDeviceW.restype = c.c_uint32
    api.WaitForSingleObject.argtypes = [c.c_void_p, c.c_uint32]
    api.WaitForSingleObject.restype = c.c_uint32
    api.CloseHandle.argtypes = [c.c_void_p]
    api.CloseHandle.restype = c.c_int
    return api


def image_id(path):
    """Return a private token for one exact image path."""
    return blake2b(path.encode("utf-16-le", errors="surrogatepass"),
                   key=_IMAGE_KEY, digest_size=16).hexdigest()


def drives():
    """Map each native volume name to its drive letter."""
    api = _kernel()
    result = {}
    target = c.create_unicode_buffer(1024)
    for letter in ascii_uppercase if api else ():
        if api.QueryDosDeviceW(letter + ":", target, len(target)):
            result[target.value] = letter + ":"
    return result


def dos_path(native, volumes):
    """Convert a native event path so it matches the path of a live process."""
    root = "\\".join(native.split("\\", 3)[:3])
    return volumes[root] + native[len(root):] if root in volumes else native


def query(pid, read):
    """Read on one handle, then check that the same process is still alive.

    The callback receives the process, handle, path and CPU time in FILETIME
    ticks. Never retain the handle or include the path in monitoring records.
    """
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return None
    api = _kernel()
    if api is None:
        return None
    handle = api.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, False, pid)
    if not handle:
        return None
    try:
        started, exited, kernel, user = _FileTime(), _FileTime(), _FileTime(), _FileTime()
        if not api.GetProcessTimes(handle, c.byref(started), c.byref(exited), c.byref(kernel), c.byref(user)):
            return None
        created = (started.high << 32) | started.low
        if not created:
            return None

        image = c.create_unicode_buffer(32768)
        size = c.c_uint32(len(image))
        if not api.QueryFullProcessImageNameW(handle, 0, image, c.byref(size)):
            return None
        if not 0 < size.value < len(image):
            return None
        name = ntpath.basename(image.value)
        if not name or not name.isprintable():
            return None

        ticks = ((kernel.high << 32) | kernel.low) + ((user.high << 32) | user.low)
        result = read(Process(pid, created, name, image_id(image.value)), handle, image.value, ticks)

        # Check this same handle last. An exit code of STILL_ACTIVE is also a
        # legal application exit code and cannot establish liveness by itself.
        if api.WaitForSingleObject(handle, 0) != _WAIT_TIMEOUT:
            return None
        return result
    finally:
        api.CloseHandle(handle)


def lookup(pid):
    """Return a live process identity or None if ownership cannot be verified."""
    return query(pid, lambda owner, *_: owner)


def ended(pid, created):
    """Whether the process that began at this time is gone. Any doubt counts as no.

    An ID alone cannot tell. Another program can hold a finished process open,
    and Windows soon gives the ID to a new one.
    """
    api = _kernel()
    if api is None:
        return False
    handle = api.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, False, pid)
    if not handle:
        return c.get_last_error() == _ERROR_INVALID_PARAMETER
    try:
        if api.WaitForSingleObject(handle, 0) == _WAIT_ENDED:
            return True
        started, *others = (_FileTime() for _ in range(4))
        if not created or not api.GetProcessTimes(handle, c.byref(started), *map(c.byref, others)):
            return False
        return (started.high << 32) | started.low != created
    finally:
        api.CloseHandle(handle)
