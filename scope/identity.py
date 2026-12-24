"""On-demand identity of one selected macOS process. No history, cache or server."""

import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import struct
import subprocess
import sys
import unicodedata


_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/var/empty"}
_PROFILE = '(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (literal "/dev/null"))'
_CHANGED = "The process exited or changed. Choose it again from the live list."
_DENIED = "macOS did not allow access to this executable."
_UNAVAILABLE = "Offline inspection is unavailable for this process."
_HASH_LIMIT = 32 * 1024 * 1024


def _valid(pid, started):
    return type(pid) is int and 0 < pid < 2**31 and type(started) is int and 0 < started < 2**63


def _verify_start(pid, expected):
    # Only the parent invokes ps. Keep the isolated worker independent of the collector.
    from collector import PS_ENV, process_start

    # Read lstart only. No command line, arguments or target environment.
    try:
        raw = subprocess.check_output(
            ["/bin/ps", "-p", str(pid), "-o", "lstart="], stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=PS_ENV, timeout=1,
        )
        _, month, day, clock, year = raw.decode("ascii").split()
        start = process_start(month, day, clock, year)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, OverflowError):
        raise ValueError(_CHANGED) from None
    if start != expected:
        raise ValueError(_CHANGED)


def _proc(pid):
    # Darwin sys/proc_info.h: PROC_PIDPATHINFO_MAXSIZE, PROC_PIDTBSDINFO.
    lib = c.CDLL("/usr/lib/libproc.dylib")
    buf = c.create_string_buffer(4096)
    lib.proc_pidpath.argtypes = (c.c_int, c.c_void_p, c.c_uint32)
    if lib.proc_pidpath(pid, buf, len(buf)) <= 0:
        raise ValueError(_DENIED)
    path = os.fsdecode(buf.value)
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise ValueError(_DENIED)
    # Optional kernel start stamp distinguishes PID reuse within one second.
    # Sandboxed or other-user processes may expose only their path.
    info = c.create_string_buffer(136)
    lib.proc_pidinfo.argtypes = (c.c_int, c.c_int, c.c_uint64, c.c_void_p, c.c_int)
    stamp = None
    if lib.proc_pidinfo(pid, 3, 0, info, len(info)) == len(info):
        stamp = struct.unpack_from("=QQ", info, 120)
    return Path(path), stamp


def _local(path):
    # Darwin statfs64 layout from sys/mount.h. MNT_NOWAIT consults the mount
    # table without probing remote volumes. Select the most specific mount.
    class StatFS(c.Structure):
        _fields_ = [("before_flags", c.c_byte * 64), ("flags", c.c_uint32),
                    ("subtype", c.c_uint32), ("fstype", c.c_char * 16),
                    ("mount", c.c_char * 1024), ("source", c.c_char * 1024),
                    ("reserved", c.c_uint32 * 8)]
    libc = c.CDLL("/usr/lib/libSystem.B.dylib")
    getmntinfo = getattr(libc, "getmntinfo$INODE64", libc.getmntinfo)
    entries = c.POINTER(StatFS)()
    count = getmntinfo(c.byref(entries), 2)
    matches = []
    for i in range(count):
        prefix = os.fsdecode(entries[i].mount)
        if prefix.startswith("/") and path.is_relative_to(prefix):
            matches.append((len(prefix), bool(entries[i].flags & 0x1000)))  # MNT_LOCAL
    return bool(matches and max(matches)[1])


def _label(value):
    if not isinstance(value, (str, int, float)):
        return ""
    return "".join(ch for ch in str(value)[:256] if not unicodedata.category(ch).startswith("C")).strip()


def _open_regular(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(_DENIED)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(_DENIED)
    return os.fdopen(fd, "rb")


def _bundle(path, result):
    app = next((dir_ for dir_ in path.parents if dir_.suffix.lower() == ".app"), None)
    if app is None:
        return
    result.update(bundlePath=str(app), bundleName=_label(app.stem))
    plist = app / "Contents" / "Info.plist"
    try:
        if plist.parent.is_symlink() or not _local(plist):
            raise ValueError
        with _open_regular(plist) as handle:
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError
        info = plistlib.loads(raw)
        result.update(
            bundleName=_label(info.get("CFBundleDisplayName") or info.get("CFBundleName")) or result["bundleName"],
            bundleID=_label(info.get("CFBundleIdentifier")),
            version=_label(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")),
        )
    except Exception:
        result["warnings"].append("Bundle metadata could not be read.")


def app_version(pid, started):
    """Return the (product, version) an app was started from, or None if that is uncertain."""
    path, stamp = _proc(pid)
    app = next((folder for folder in reversed(path.parents) if folder.suffix.lower() == ".app"), None)
    if stamp is None or stamp[0] != started or app is None or path.parent != app / "Contents" / "MacOS":
        return None  # Only the app's own process speaks for it, not a bundled tool.
    # An update can replace the files while the old version is still running.
    if (app / "Contents" / "Info.plist").lstat().st_ctime > started + 1:
        return None
    found = dict(warnings=[])
    _bundle(path, found)
    return found.get("bundleID", ""), found.get("version", "")


def _architectures(header):
    # Fallback for unsigned binaries whose codesign output omits Format.
    if len(header) < 12:
        return []
    magic = header[:4]
    entries = []
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        stride = 20 if magic[-1] == 190 else 32
        count = min(struct.unpack_from(">I", header, 4)[0], 32)
        entries = [struct.unpack_from(">II", header, 8+i*stride)
                   for i in range(count) if 16+i*stride <= len(header)]
    elif magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        entries = [struct.unpack_from("<II", header, 4)]
    result = []
    for arch, subtype in entries:
        name = {7: "i386", 12: "arm", 0x1000007: "x86_64", 0x100000c: "arm64"}.get(arch)
        if name == "arm64" and subtype & 0xffffff == 2:
            name = "arm64e"
        if name and name not in result:
            result.append(name)
    return result


def _metadata(path, result):
    try:
        proc = subprocess.run(
            ["/usr/bin/codesign", "-dvv", str(path)], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=_ENV, timeout=1.5,
        )
    except (OSError, subprocess.SubprocessError):
        result["warnings"].append("Signing details could not be read.")
        return
    if proc.returncode:
        return
    fields = {}
    for line in proc.stderr[:65536].decode("utf-8", "replace").splitlines():
        key, _, val = line.partition("=")
        fields.setdefault(key, val)
    team = fields.get("TeamIdentifier", "")
    result["teamID"] = team if re.fullmatch("[A-Z0-9]{10}", team) else ""
    result["identifier"] = _label(fields.get("Identifier"))
    flags = re.search(r"flags=0x([a-fA-F0-9]{1,8})", fields.get("CodeDirectory v", ""))
    if flags:
        result["hardened"] = bool(int(flags[1], 16) & 0x10000)
    fmt = re.search(r"Mach-O (?:thin|universal) \(([\w ._-]+)\)", fields.get("Format", ""))
    if fmt:
        result["architectures"] = fmt[1].split()[:32]
    authority = _label(fields.get("Authority"))
    if fields.get("Signature") == "adhoc":
        result["signing"] = "Ad hoc"
    elif authority.startswith("Developer ID Application: "):
        result["signing"] = "Developer ID"
        result["developer"] = re.sub(r" \([A-Z0-9]{10}\)$", "", authority.split(": ", 1)[1])
    elif authority in {"Software Signing", "macOS Software Signing"}:
        result.update(signing="Apple", developer="Apple")
    elif authority:
        result.update(signing="Other", developer=authority)


def _integrity(path):
    """Offline static integrity only. This does not evaluate notarization or app safety."""
    cf = c.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    sec = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
    cf.CFURLCreateFromFileSystemRepresentation.argtypes = [c.c_void_p, c.c_char_p, c.c_long, c.c_bool]
    cf.CFURLCreateFromFileSystemRepresentation.restype = c.c_void_p
    cf.CFRelease.argtypes = [c.c_void_p]
    cf.CFRelease.restype = None
    sec.SecStaticCodeCreateWithPath.argtypes = [c.c_void_p, c.c_uint32, c.POINTER(c.c_void_p)]
    sec.SecStaticCodeCheckValidity.argtypes = [c.c_void_p, c.c_uint32, c.c_void_p]
    raw = os.fsencode(path)
    url = cf.CFURLCreateFromFileSystemRepresentation(None, raw, len(raw), False)
    if not url:
        return "unavailable"
    code = c.c_void_p()
    try:
        status = sec.SecStaticCodeCreateWithPath(url, 0, c.byref(code))
        if status == 0 and code:
            # Security.framework CSCommon.h and SecStaticCode.h:
            # kSecCSNoNetworkAccess | kSecCSCheckAllArchitectures | kSecCSDoNotValidateResources
            status = sec.SecStaticCodeCheckValidity(code, (1 << 29) | 1 | 4, None)
            if status == 0:
                return "valid"
        if status == -67062:
            return "unsigned"
        if status in {-67061, -67045, -67034, -67030, -67050, -66994}:
            return "invalid"
        return "unavailable"
    finally:
        if code:
            cf.CFRelease(code)
        cf.CFRelease(url)


def _fingerprint(meta):
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def _inspect(pid, started):
    if not _valid(pid, started):
        raise ValueError(_CHANGED)
    path, stamp = _proc(pid)
    if stamp and stamp[0] != started:
        raise ValueError(_CHANGED)
    if not _local(path):
        raise ValueError("Only executables on locally mounted filesystems can be inspected.")
    result = dict(pid=pid, started=started, executable=path.name, path=str(path), bundlePath="",
                  bundleName="", bundleID="", version="", developer="", teamID="", identifier="",
                  hardened=None, signature="unavailable", signing="Unknown", architectures=[],
                  size=0, sha256="", warnings=[])
    with _open_regular(path) as f:
        before = os.fstat(f.fileno())
        result["size"] = before.st_size
        result["architectures"] = _architectures(f.read(1024))
        if 0 < before.st_size <= _HASH_LIMIT:
            f.seek(0)
            digest = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                chunk = f.read(min(remaining, 1024**2))
                if not chunk:
                    raise ValueError(_CHANGED)
                digest.update(chunk)
                remaining -= len(chunk)
            result["sha256"] = digest.hexdigest()
        elif before.st_size > _HASH_LIMIT:
            result["warnings"].append("SHA-256 skipped for executables over 32 MiB.")
        _bundle(path, result)
        _metadata(path, result)
        result["signature"] = _integrity(path)
        if result["signature"] == "unavailable":
            result["warnings"].append("macOS could not complete the offline signature check.")
        if _proc(pid) != (path, stamp) or _fingerprint(before) != _fingerprint(path.lstat()):
            raise ValueError(_CHANGED)
    return result


def inspect_process(pid: int, started: int) -> dict:
    """Accept a selected process identity, never a user-provided file path."""
    if not _valid(pid, started):
        raise ValueError("Select a visible process with a known start time.")
    _verify_start(pid, started)
    try:
        # A bounded worker contains native parser time, hashing and filesystem I/O.
        # Its stdin receives no app metadata, arguments or environment.
        worker = subprocess.run(
            ["/usr/bin/sandbox-exec", "-p", _PROFILE, sys.executable, "-IBS",
             str(Path(__file__).resolve())],
            input=json.dumps([pid, started]).encode(), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=_ENV, timeout=4.5, check=True,
        )
        result = json.loads(worker.stdout)
    except subprocess.TimeoutExpired:
        raise ValueError("Inspection timed out. Try again with this process selected.") from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError(_UNAVAILABLE) from None
    _verify_start(pid, started)
    if "error" in result:
        raise ValueError(result["error"])
    return result


if __name__ == "__main__":
    try:
        response = _inspect(*json.loads(sys.stdin.buffer.read(128)))
    except ValueError as exc:
        response = {"error": str(exc)}
    except OSError:
        response = {"error": _DENIED}
    print(json.dumps(response, ensure_ascii=True))
