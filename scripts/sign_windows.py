"""Stage the CI-built executables and verify the signed Windows workbench."""

import argparse
import copy
import filecmp
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
from zipfile import ZipFile, ZIP_STORED

ROOT = Path(__file__).resolve().parents[1]
ZEEK = "Packet Lab/Zeek/"
MANIFEST = ZEEK + "files.json"
TARGETS = ("Sillage.exe", "SiteInspector.exe", "sillage.com", ZEEK + "zeek.exe")
MACHINE = {"x64": 0x8664, "arm64": 0xaa64}


def pe_header(data, machine):
    offset, = struct.unpack_from("<I", data, 0x3c)
    signature, actual = struct.unpack_from("<4sH", data, offset)
    if data[:2] != b"MZ" or offset < 64 or signature != b"PE\0\0" or actual != machine:
        raise ValueError("Unexpected Windows executable or architecture.")
    return offset + 24


def check_image(name, original, signed=None):
    """Allow only the PE checksum, certificate table entry and appended signature to change."""
    # The AnyCPU programs are PE32. Both packages use the x64 Zeek build.
    zeek = name.startswith(ZEEK)
    header = pe_header(original, MACHINE["x64"] if zeek else 0x14c)
    magic, = struct.unpack_from("<H", original, header)
    checksum = header + 64
    table = header + (144 if zeek else 128)
    if magic != (0x20b if zeek else 0x10b) or original[table:table + 8] != bytes(8):
        raise ValueError(f"Expected an unsigned PE image for {name}.")
    if signed is None:
        return
    size = len(original)
    if (len(signed) <= size or struct.unpack_from("<II", signed, table) != (size, len(signed) - size)
            or signed[:checksum] != original[:checksum]
            or signed[checksum + 4:table] != original[checksum + 4:table]
            or memoryview(signed)[table + 8:size] != memoryview(original)[table + 8:]):
        raise ValueError(f"Signature missing or tested executable changed for {name}.")


def validate(archive, arch):
    """Check the package layout and every entry in Packet Lab's runtime inventory."""
    names = archive.namelist()
    if (len(set(n.lower() for n in names)) != len(names) or names != sorted(names)
            or not set(TARGETS + (MANIFEST, "runtime/python.exe", "scope/windows_workbench.py")) <= set(names)
            or sum(info.file_size for info in archive.infolist()) > 512 * 1024**2):
        raise ValueError("Unexpected Windows workbench inventory.")
    for info in archive.infolist():
        if (info.orig_filename != info.filename or not re.fullmatch(r"[a-zA-Z0-9_./ -]+", info.filename)
                or any(not p or p.endswith((" ", ".")) for p in info.filename.split("/"))
                or info.create_system != 3 or info.external_attr != 0o100644 << 16 or info.compress_type != ZIP_STORED
                or info.extra or info.flag_bits):
            raise ValueError(f"Unexpected ZIP entry {info.filename!r}.")
    pe_header(archive.read("runtime/python.exe"), MACHINE[arch])
    inventory = {
        name[len(ZEEK):]: hashlib.sha256(archive.read(name)).hexdigest()
        for name in names if name.startswith(ZEEK) and name != MANIFEST
    }
    if archive.read(MANIFEST) != json.dumps(inventory, sort_keys=True).encode("ascii"):
        raise ValueError("Zeek files do not match the packaged inventory.")
    return inventory


def verify(directory, *, unsigned, runtime=None):
    subprocess.run([
        "pwsh.exe", "-NoProfile", "-NonInteractive", "-File", ROOT / "scripts/verify_windows.ps1",
        "-Directory", directory.resolve(), *(["-Unsigned"] if unsigned else []),
        *(["-CheckRuntime", runtime.resolve()] if runtime else []),
    ], check=True, timeout=180)


def prepare(source, stage, arch):
    if stage.resolve().is_relative_to(ROOT):
        raise ValueError("Use a fresh signing directory outside the checkout.")
    with ZipFile(source) as archive:
        validate(archive, arch)
        stage.mkdir()
        for name in TARGETS:
            original = archive.read(name)
            check_image(name, original)
            (stage / Path(name).name).write_bytes(original)
    verify(stage, unsigned=True)


def staged_files(stage):
    root = stage.lstat()
    if not stat.S_ISDIR(root.st_mode) or getattr(root, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Expected a regular signing directory.")
    files = list(stage.iterdir())
    if {p.name for p in files} != {Path(n).name for n in TARGETS}:
        raise ValueError("Unexpected signing stage inventory.")
    for path in files:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("Unexpected link or directory in signing stage.")
    return {name: (stage / Path(name).name).read_bytes() for name in TARGETS}


def repack(source, stage, arch, output, *, rehearsal=False):
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    changes = staged_files(stage)
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(source) as original, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        inventory = validate(original, arch)
        for name, image in changes.items():
            check_image(name, original.read(name), None if rehearsal else image)
        inventory["zeek.exe"] = hashlib.sha256(changes[ZEEK + "zeek.exe"]).hexdigest()
        changes[MANIFEST] = json.dumps(inventory, sort_keys=True).encode("ascii")
        package = Path(tmp) / "workbench.zip"
        with ZipFile(package, "w") as result:
            for info in original.infolist():
                name = info.filename
                result.writestr(copy.copy(info), changes[name] if name in changes else original.read(info))

        # Verify only files read back from the final ZIP, in a clean directory.
        inspection = Path(tmp) / "verify"
        inspection.mkdir()
        runtime = Path(tmp) / "python.exe" if rehearsal else None
        with ZipFile(package) as result:
            validate(result, arch)
            if result.namelist() != original.namelist():
                raise ValueError("Repackaging changed the file inventory.")
            for name in result.namelist():
                data = result.read(name)
                if data != (changes[name] if name in changes else original.read(name)):
                    raise ValueError(f"Unexpected packaged bytes for {name}.")
                if name in TARGETS:
                    (inspection / Path(name).name).write_bytes(data)
                elif runtime and name == "runtime/python.exe":
                    runtime.write_bytes(data)
        verify(inspection, unsigned=rehearsal, runtime=runtime)
        if rehearsal:
            if not filecmp.cmp(source, package, shallow=False):
                raise ValueError("Unsigned round trip changed the CI build.")
        else:
            package.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "prepare", "finish"):
        command = commands.add_parser(name)
        command.add_argument("archive", type=Path)
        command.add_argument("--arch", choices=MACHINE, type=str.lower, required=True)
        if name != "check":
            command.add_argument("stage", type=Path)
        if name == "finish":
            command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "check":
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            prepare(args.archive, stage, args.arch)
            repack(args.archive, stage, args.arch, Path(tmp) / "check.zip", rehearsal=True)
    elif args.command == "prepare":
        prepare(args.archive, args.stage, args.arch)
    else:
        repack(args.archive, args.stage, args.arch, args.output)


if __name__ == "__main__":
    main()
