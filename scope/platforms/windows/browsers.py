"""Map the collector and Site Inspector to the same installed browser images."""

import ntpath
import os

_IMAGES = {
    r"Google\Chrome\Application\chrome.exe": "Google Chrome",
    r"Microsoft\Edge\Application\msedge.exe": "Microsoft Edge",
    r"BraveSoftware\Brave-Browser\Application\brave.exe": "Brave Browser",
    r"Chromium\Application\chrome.exe": "Chromium",
    r"Vivaldi\Application\vivaldi.exe": "Vivaldi",
}


def browser_for_executable(executable):
    """Never infer a browser from a basename, request field or window title."""
    if not executable:
        return None
    image = ntpath.normcase(executable)
    for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(key)
        if root and ntpath.isabs(root):
            for relative, app in _IMAGES.items():
                if image == ntpath.normcase(ntpath.join(root, relative)):
                    return app
    return None


def launcher_app(pid, relay):
    """Verify a live process chain, including the shell used by older Chromium."""
    from .system import identity

    client = identity(pid)
    if not client or ntpath.normcase(client[0]) != ntpath.normcase(relay):
        return None
    parent = identity(client[2])
    if not parent or parent[1] > client[1]:
        return None
    root = os.environ.get("SystemRoot")
    if root and ntpath.normcase(parent[0]) in (
        ntpath.normcase(ntpath.join(root, directory, "cmd.exe"))
        for directory in ("System32", "SysWOW64")
    ):
        shell, parent = parent, identity(parent[2])
        if not parent or parent[1] > shell[1]:
            return None
    return browser_for_executable(parent[0])
