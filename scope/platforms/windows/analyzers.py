"""Run Wireshark and Zeek on a private copy of one saved capture."""

from contextlib import ExitStack
import hashlib
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
import stat
import time

import capture_summary as summary
from . import sandbox


TOOLS = Path(__file__).resolve().parents[3] / "Packet Lab"
_INVALID = "The Packet Lab tools are incomplete or have changed. Check the installation."
_MAX_TOOL_BYTES = 512 * 1024**2
_MAX_CONVERSION = 56 * 1024**2


def available():
    """Only recognize the package beside this app. Never consult PATH."""
    return {
        "wireshark": (TOOLS / "Wireshark").exists(),
        "zeek": (TOOLS / "Zeek").exists(),
    }


def _plain(path, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (not expected(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (not directory and info.st_nlink != 1)):
        raise ValueError(_INVALID)
    return info


def _invalid_part(part):
    if not part or part.endswith((" ", ".")) or not part.isprintable():
        return True
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved() or any(c in part for c in '<>"|?*')


def _copy_program(source, target, check):
    """Copy only the installed inventory. Ignore later plugins and local configuration."""
    _plain(source.parent, True)
    _plain(source, True)
    manifest = source / "files.json"
    if _plain(manifest).st_size > 2 * 1024**2:
        raise ValueError(_INVALID)
    try:
        inventory = json.loads(manifest.read_bytes())
    except (ValueError, RecursionError):
        raise ValueError(_INVALID) from None
    if not isinstance(inventory, dict) or not 1 <= len(inventory) <= 5000:
        raise ValueError(_INVALID)
    target.mkdir()
    remaining = _MAX_TOOL_BYTES
    directories = set()
    for name, expected in inventory.items():
        check()
        if (not name or not name.isascii() or any(c in name for c in ":\\\0")
                or any(_invalid_part(p) for p in name.split("/"))):
            raise ValueError(_INVALID)
        path = source / name
        for parent in reversed(Path(name).parents):
            if parent not in directories:
                _plain(source / parent, True)
                (target / parent).mkdir(exist_ok=True)
                directories.add(parent)
        size = _plain(path).st_size
        remaining -= size
        if remaining < 0:
            raise ValueError(_INVALID)
        digest = hashlib.sha256()
        with path.open("rb") as reader, (target / name).open("xb") as writer:
            while size:
                check()
                chunk = reader.read(min(size, 1024**2))
                if not chunk:
                    raise ValueError(_INVALID)
                digest.update(chunk)
                writer.write(chunk)
                size -= len(chunk)
        if digest.hexdigest() != expected:
            raise ValueError(_INVALID)


def _logs(directory):
    # Never follow a log reparse point or accept a redirect to another file.
    _plain(directory, True)
    total = 0
    limit = "Trace analysis exceeded the log limit. Try a shorter capture."
    with os.scandir(directory) as entries:
        for index, entry in enumerate(entries):
            if index >= 512:
                raise ValueError(limit)
            try:
                total += _plain(Path(entry)).st_size
            except FileNotFoundError:
                continue  # A transient log can disappear while the parser runs.
            if total > summary.MAX_LOGS:
                raise ValueError(limit)


def _project(directory, owners, result, check):
    # The child job has exited. Only the four fixed, bounded log streams
    # enter the same projection used by the Mac workbench.
    _logs(directory)
    with ExitStack() as stack:
        logs = {}
        for name in summary.LOGS:
            path = directory / (name + ".log")
            try:
                _plain(path)
                logs[name] = stack.enter_context(path.open("rb"))
            except FileNotFoundError:
                continue
        summary.project(logs, owners, result, check)


def _environment(root):
    # Use only the deployed scripts. Search paths are relative to Zeek's
    # working directory, so a semicolon in the user's temp path is harmless.
    return dict(LC_ALL="C", LANG="C", WIRESHARK_CONFIG_DIR=str(root / "empty"),
                ZEEK_DNS_FAKE="1", ZEEK_PLUGIN_PATH="../empty",
                ZEEK_SPICY_MODULE_PATH="../empty",
                ZEEKPATH=";".join("../Zeek/scripts" + suffix for suffix in
                                  ("", "/policy", "/site", "/builtin-plugins")))


def analyze(data, filename, closing):
    deadline = time.monotonic() + summary.TIMEOUT

    def check():
        if closing.is_set():
            raise ValueError("Capture import canceled.")
        if time.monotonic() >= deadline:
            raise ValueError("Capture analysis timed out. Try a shorter file.")

    check()
    if len(data) > summary.MAX_INPUT or data[:4] not in summary.MAGIC:
        raise ValueError("Select an uncompressed PCAP or PCAPNG file of at most 50 MiB.")
    with sandbox._identity() as sid, sandbox.workspace(sid) as root:
        try:
            for name in ("Wireshark", "Zeek"):
                _copy_program(TOOLS / name, root / name, check)
        except OSError:
            raise ValueError(_INVALID) from None
        (root / "input").write_bytes(data)
        (root / "empty").mkdir()
        logs = root / "logs"

        def run(tool, args, limit):
            check()
            zeek = tool == "zeek"
            program = root / ("Zeek" if zeek else "Wireshark") / (tool + ".exe")
            try:
                output = sandbox.execute(
                    logs if zeek else root, sid, [program, *args], _environment(root), closing, deadline,
                    limit=limit, monitor=(lambda: _logs(logs)) if zeek else None,
                )
            except OSError:
                check()
                raise ValueError(f"{tool} could not analyze the capture in isolation.") from None
            check()
            return output

        result, kind = summary.stats(run("capinfos", summary.capinfos_args(), summary.MAX_RECORD), filename)
        owners = {}
        source = "input"
        if kind == "pcapng":
            owners = summary.owners(run("tshark", summary.tshark_args(), _MAX_CONVERSION), check)
            source = "converted.pcap"
            converted = run("editcap", summary.editcap_args(destination="-"), _MAX_CONVERSION)
            if not converted or bytes(converted[:4]) not in summary.MAGIC:
                raise ValueError("Wireshark could not convert this capture.")
            (root / source).write_bytes(converted)
        # No earlier parser can seed the log directory with files or DLLs.
        sandbox.output_directory(logs, sid)
        run("zeek", summary.zeek_args("../" + source), summary.MAX_RECORD)
        _project(logs, owners, result, check)
        check()
        return dict(result, engine="zeek")
