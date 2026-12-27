"""Stand in for engine.py in the disposable Mac test bundle."""

from pathlib import Path
import sqlite3
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workbench


class SlowHistory(workbench.Engine):
    def ingest(self, sample):
        signal = Path.home() / "stall-history"
        if not signal.exists():
            return super().ingest(sample)
        signal.unlink()
        # Make SQLite wait for a second writer in this test's own database.
        # Only this copy waits long enough for the blocked commit to succeed.
        self.db.execute("PRAGMA busy_timeout=60000")
        blocker = sqlite3.connect(self.history_path, check_same_thread=False)
        blocker.execute("BEGIN IMMEDIATE")
        start = time.time()
        threading.Timer(30, blocker.close).start()
        super().ingest(sample)
        (Path.home() / "stall-times").write_text(f"{start} {time.time()}")


workbench.Engine = SlowHistory
host = workbench.platforms.native()
folder = host.prepare()
with host.exclusive_session(folder):
    workbench.main(host, folder)
