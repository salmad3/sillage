"""Select a live host explicitly. Replay is only for synthetic inputs."""

import sys


def native():
    if sys.platform == "darwin":
        from . import macos
        return macos
    if sys.platform == "win32":
        from .windows import host
        return host
    raise RuntimeError("Live monitoring requires macOS or Windows.")
