"""Select a live host explicitly. Replay is only for synthetic inputs."""

import sys


def native():
    if sys.platform != "darwin":
        raise RuntimeError("The history workbench requires macOS. On Windows, run the standalone TCP monitor.")
    from . import macos
    return macos
