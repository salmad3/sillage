"""Stage only a reviewed Cisco runtime in the scanner's read-only AppContainer."""

import hashlib
import os
import re
import stat
import sysconfig

from . import storage


# The distributed clamscan.exe has no embedded Authenticode signature.
# Derived from the official Cisco-Talos/clamav release ZIPs after checking
# their published SHA-256. Each inventory covers clamscan.exe, all adjacent
# DLLs and all files in certs/. Never copy executable code after verification.
# 1.5.5 cannot resolve the signature path inside a Server 2025 x64
# AppContainer. Keep the supported LTS engine on x64 and retain isolation.
INVENTORIES = {
    "win-amd64": "2b6b749fc1bda427f343955b12c378256e97b930321500af7bb1c07e75e468d3",  # 1.4.7
    "win-arm64": "bf30621a38d1785b13545efe868c5a37eff0a8c94e1e954237c7499eaede6d1c",  # 1.5.5
}


def _plain(path, kind):
    info = path.lstat()
    if (not kind(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not path.name.isascii() or ":" in path.name):
        raise OSError()
    return info


def stage_databases(source, target, check):
    """Give the isolated process a bounded, read-only view of the official databases."""
    _plain(source, stat.S_ISDIR)
    target.mkdir()
    remaining = 512 * 1024**2
    for index, path in enumerate(source.iterdir()):
        check()
        if index >= 256:
            raise OSError()
        if not re.fullmatch(r"(main|daily|bytecode)(?:\.c[vl]d|-\d{1,12}\.c[vl]d\.sign)", path.name):
            continue
        size = _plain(path, stat.S_ISREG).st_size
        remaining -= size
        if not size or remaining < 0:
            raise OSError()
        reader = storage.open_reader(path) if os.name == "nt" else path.open("rb")
        with reader, (target / path.name).open("xb") as output:
            while size:
                check()
                chunk = reader.read(min(size, 1024**2))
                if not chunk:
                    raise OSError()
                output.write(chunk)
                size -= len(chunk)


def stage(source, target, check):
    """Copy and hash exactly the bytes that will run. Never launch from the source directory."""
    _plain(source, stat.S_ISDIR)
    target.mkdir()
    names = []
    for entry in source.iterdir():
        name = entry.name.lower()
        if name == "clamscan.exe" or name.endswith(".dll"):
            names.append(entry)
        elif name == "certs":
            _plain(entry, stat.S_ISDIR)
            (target / "certs").mkdir()
            names.extend(entry.iterdir())
    if not 1 <= len(names) <= 64:
        raise OSError()
    remaining = 128 * 1024**2
    inventory = hashlib.sha256()
    for path in sorted(names, key=lambda item: item.relative_to(source).as_posix().lower()):
        check()
        name = path.relative_to(source).as_posix().lower()
        size = _plain(path, stat.S_ISREG).st_size
        remaining -= size
        if not size or remaining < 0:
            raise OSError()
        digest = hashlib.sha256()
        reader = storage.open_reader(path) if os.name == "nt" else path.open("rb")
        with reader, (target / name).open("xb") as output:
            while size:
                check()
                chunk = reader.read(min(size, 1024**2))
                if not chunk:
                    raise OSError()
                output.write(chunk)
                digest.update(chunk)
                size -= len(chunk)
        inventory.update(name.encode("ascii") + b"\0" + digest.digest())
    if inventory.hexdigest() != INVENTORIES.get(sysconfig.get_platform()):
        raise OSError()
