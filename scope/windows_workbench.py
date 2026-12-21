"""Private child process of the Windows workbench. EOF ends the session."""

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

import engine
from platforms.windows import host, lab


def run(folder, reader, writer):
    with host.exclusive_session(folder):
        print(json.dumps({"folder": str(folder)}), file=writer, flush=True)
        # The desktop asks for its first reading only after WebView2 loads.
        # Runtime errors and dismissed startup dialogs must not start a trace.
        if reader.readline().strip() == "start":
            try:
                engine.main(host, folder, reader=reader, writer=writer)
            finally:
                lab.shutdown()


def verify():
    directory = tempfile.TemporaryDirectory()
    try:
        run(Path(directory.name) / "Sillage", sys.stdin, sys.stdout)
    finally:
        # WebView2 releases profile handles asynchronously after the form exits.
        for attempt in range(60):
            try:
                directory.cleanup()
                break
            except OSError as error:
                if error.winerror not in (5, 32, 145) or attempt == 59:
                    raise
                time.sleep(.25)


if __name__ == "__main__":
    if sys.platform != "win32":
        sys.exit("This launcher requires Windows.")
    try:
        if sys.argv[1:] == ["--verify"]:
            verify()
        elif sys.argv[1:] == ["--desktop"]:
            run(host.prepare(), sys.stdin, sys.stdout)
        else:
            sys.exit("Open Sillage.exe to start monitoring.")
    except BrokenPipeError:
        pass  # The window closed during a reply.
    except host.SessionInUse:
        sys.exit(73)
    except (OSError, ValueError, sqlite3.Error):
        sys.exit(1)
