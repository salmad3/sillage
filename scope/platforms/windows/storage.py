"""Windows ACLs shared by the local history, browser bridge and receiver."""

from contextlib import contextmanager
import ctypes as c
from functools import lru_cache
import os
import stat

_DWORD = c.c_uint32
_PTR = c.c_void_p
_OWNER_AND_DACL = 0x00000005
_SE_FILE_OBJECT = 1
_DACL_PROTECTED = 0x1000
_FILE_ALL_ACCESS = 0x001F01FF
_INHERIT_FILES_AND_DIRECTORIES = 3
_ALREADY_EXISTS = 183
_DRIVE_FIXED = 3
_UNSAFE = "Use a private local Sillage folder owned by this Windows account."


class Attributes(c.Structure):
    _fields_ = [("length", _DWORD), ("descriptor", _PTR), ("inherit", c.c_int)]


class _ACL(c.Structure):
    _fields_ = [("revision", c.c_ubyte), ("reserved", c.c_ubyte),
                ("size", c.c_uint16), ("count", c.c_uint16), ("reserved2", c.c_uint16)]


class _Allow(c.Structure):
    _fields_ = [("kind", c.c_ubyte), ("flags", c.c_ubyte), ("size", c.c_uint16),
                ("mask", _DWORD), ("sid", _DWORD)]


@lru_cache(maxsize=1)
def _api():
    kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    security = c.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    kernel.LocalFree.argtypes = [_PTR]
    kernel.LocalFree.restype = _PTR
    kernel.GetDriveTypeW.argtypes = [c.c_wchar_p]
    kernel.GetDriveTypeW.restype = _DWORD
    kernel.CreateDirectoryW.argtypes = [c.c_wchar_p, c.POINTER(Attributes)]
    security.GetTokenInformation.argtypes = [_PTR, _DWORD, _PTR, _DWORD, c.POINTER(_DWORD)]
    security.ConvertSidToStringSidW.argtypes = [_PTR, c.POINTER(c.c_wchar_p)]
    security.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        c.c_wchar_p, _DWORD, c.POINTER(_PTR), c.POINTER(_DWORD),
    ]
    security.GetNamedSecurityInfoW.argtypes = [
        c.c_wchar_p, _DWORD, _DWORD, c.POINTER(_PTR), _PTR, c.POINTER(c.POINTER(_ACL)),
        _PTR, c.POINTER(_PTR),
    ]
    security.GetNamedSecurityInfoW.restype = _DWORD
    security.GetSecurityDescriptorControl.argtypes = [_PTR, c.POINTER(c.c_uint16), c.POINTER(_DWORD)]
    security.GetAce.argtypes = [c.POINTER(_ACL), _DWORD, c.POINTER(c.POINTER(_Allow))]
    return kernel, security


def open_reader(path):
    """Open the picked file without following a reparse point. Share reads only."""
    import msvcrt

    kernel, _ = _api()
    kernel.CreateFileW.argtypes = [c.c_wchar_p, c.c_uint32, c.c_uint32, c.c_void_p,
                                   c.c_uint32, c.c_uint32, c.c_void_p]
    kernel.CreateFileW.restype = c.c_void_p
    kernel.CloseHandle.argtypes = [c.c_void_p]
    handle = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == c.c_void_p(-1).value:
        raise OSError("Close other writers and select a readable file.")
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb")


def _sid(pointer):
    kernel, security = _api()
    text = c.c_wchar_p()
    if not pointer or not security.ConvertSidToStringSidW(pointer, c.byref(text)):
        raise ValueError(_UNSAFE)
    try:
        return text.value
    finally:
        kernel.LocalFree(text)


def user_sid():
    # TokenUser begins with a SID pointer. Use the process token pseudo-handle.
    token = c.create_string_buffer(256)
    if not _api()[1].GetTokenInformation(-4, 1, token, len(token), c.byref(_DWORD())):
        raise c.WinError(c.get_last_error())
    return _sid(_PTR.from_buffer(token))


@contextmanager
def attributes(sddl):
    kernel, security = _api()
    descriptor = _PTR()
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, c.byref(descriptor), None
    ):
        raise c.WinError(c.get_last_error())
    try:
        yield Attributes(c.sizeof(Attributes), descriptor, 0)
    finally:
        kernel.LocalFree(descriptor)


def _verify(path, user, *, grants=None):
    """Never repair an existing ACL. Reject inherited or unexpected grants."""
    kernel, security = _api()
    owner, descriptor, acl = _PTR(), _PTR(), c.POINTER(_ACL)()
    status = security.GetNamedSecurityInfoW(
        str(path), _SE_FILE_OBJECT, _OWNER_AND_DACL,
        c.byref(owner), None, c.byref(acl), None, c.byref(descriptor),
    )
    if status:
        raise c.WinError(status)
    try:
        control = c.c_uint16()
        if not security.GetSecurityDescriptorControl(descriptor, c.byref(control), c.byref(_DWORD())):
            raise c.WinError(c.get_last_error())
        if not control.value & _DACL_PROTECTED or _sid(owner) != user or not acl:
            raise ValueError(_UNSAFE)
        if grants is None:
            grants = {"S-1-5-18": _FILE_ALL_ACCESS, "S-1-5-32-544": _FILE_ALL_ACCESS}
        expected = {user: _FILE_ALL_ACCESS, **grants}
        for i in range(acl.contents.count):
            entry = c.POINTER(_Allow)()
            if not security.GetAce(acl, i, c.byref(entry)):
                raise c.WinError(c.get_last_error())
            ace = entry.contents
            if ace.kind != 0 or ace.flags != _INHERIT_FILES_AND_DIRECTORIES:
                raise ValueError(_UNSAFE)
            principal = _sid(c.byref(ace, _Allow.sid.offset))
            if expected.pop(principal, None) != ace.mask:
                raise ValueError(_UNSAFE)
        if expected:
            raise ValueError(_UNSAFE)
    finally:
        kernel.LocalFree(descriptor)


def private(path, *, create=True):
    """Create a protected directory usable by the same account before and after UAC."""
    kernel, _ = _api()
    if (not path.is_absolute() or len(path.drive) != 2 or ":" in str(path)[2:]
            or ".." in path.parts or kernel.GetDriveTypeW(path.anchor) != _DRIVE_FIXED):
        raise ValueError(_UNSAFE)
    for parent in reversed(path.parents):
        if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(_UNSAFE)
    user = user_sid()
    if create:
        # OWNER RIGHTS can resolve to Administrators in an elevated session.
        # Name the token user explicitly for both ownership and child grants.
        sddl = f"O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})"
        with attributes(sddl) as attrs:
            if not kernel.CreateDirectoryW(str(path), c.byref(attrs)):
                error = c.get_last_error()
                if error != _ALREADY_EXISTS:
                    raise c.WinError(error)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(_UNSAFE)
    _verify(path, user)
