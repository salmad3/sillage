"""Select a live host explicitly. Replay is only for synthetic inputs."""

import sys


def native():
    if sys.platform != "darwin":
        raise RuntimeError("Live monitoring is currently available only on macOS.")
    from . import macos
    return macos
