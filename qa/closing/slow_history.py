"""Stand in for engine.py only in the disposable desktop test copies."""

from pathlib import Path
import sqlite3
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workbench

if Path(__file__).with_name("populated.py").is_file():
    import populated
else:
    populated = None


class SlowHistory(workbench.Engine):
    def __init__(self, folder, *, host, **kwargs):
        if populated:
            populated.seed(workbench, host, folder)
        super().__init__(folder, host=host, **kwargs)

    def ingest(self, sample):
        # Note the first missing source separately from a healthy idle poll.
        if sample["elapsed"] > 0:
            for source in ("processes", "network", "networkRates"):
                if sample["sources"].get(source) is False:
                    marker = self.base / ("missing-" + source)
                    if not marker.exists():
                        marker.write_text(str(sample["ts"]))
        signal = self.base / "stall-history"
        if populated:
            if signal.exists():
                raise AssertionError("Unexpected lock injection during populated test")
            super().ingest(sample)
            populated.churn(self, int(sample["ts"]))
            return
        if not signal.exists():
            return super().ingest(sample)
        signal.unlink()
        # Make SQLite wait for a second writer in this test's own database.
        # Only this copy waits long enough for the blocked commit to succeed.
        self.db.execute("PRAGMA busy_timeout=160000")
        blocker = sqlite3.connect(self.history_path, check_same_thread=False)
        blocker.execute("BEGIN IMMEDIATE")
        start = time.time()
        # The original 32-poll queue stopped collecting for 31 seconds here.
        threading.Timer(127, blocker.close).start()
        super().ingest(sample)
        (self.base / "stall-times").write_text(f"{start} {time.time()}")


workbench.Engine = SlowHistory
main = workbench.main  # The Windows launcher imports engine and calls main.

if __name__ == "__main__":
    host = workbench.platforms.native()
    folder = host.prepare()
    with host.exclusive_session(folder):
        main(host, folder)
