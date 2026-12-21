"""Run Sillage's on-demand Windows TCP monitor. No service or history database."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from platforms.windows.monitor import Monitor


def stream(monitor, interval, samples):
    remaining = samples
    while True:
        start = time.monotonic()
        frame = monitor.sample()
        # FILETIME ticks exceed JavaScript's safe integer range. Keep even
        # adjacent process or connection lifetimes distinct in JSON readers.
        for app in frame["applications"]:
            # Each socket appears once, beneath its actual process.
            del app["connections"]
        for proc in frame["processes"]:
            if proc["created"] is not None:
                proc["created"] = str(proc["created"])
            for row in proc["connections"]:
                if row["created"] is not None:
                    row["created"] = str(row["created"])
        frame["sampled"] = datetime.now(timezone.utc).isoformat()
        frame["schema"] = "sillage.tcp/v1"
        print(json.dumps(frame, allow_nan=False, separators=(",", ":")), flush=True)
        if remaining is not None:
            remaining -= 1
            if not remaining:
                break
        time.sleep(max(0.1, interval - (time.monotonic() - start)))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Byte counters may require administrator rights. TCP only. "
               "The first observation of each connection establishes a baseline.",
    )
    parser.add_argument("--pid", type=int, action="append", help="limit to a process ID (repeatable)")
    parser.add_argument("--interval", type=float, default=1, help="seconds between polls (0.25 to 60)")
    parser.add_argument("--json", action="store_true", help="emit one JSON object per poll instead of opening a window")
    parser.add_argument("--samples", type=int, help="stop after N polls in JSON mode")
    args = parser.parse_args()
    if not 0.25 <= args.interval <= 60:
        parser.error("Choose an interval between 0.25 and 60 seconds.")
    if args.samples is not None and (args.samples < 1 or not args.json):
        parser.error("--samples needs a positive count and --json.")
    if args.pid and any(not 0 < pid <= 0xFFFFFFFF for pid in args.pid):
        parser.error("Invalid process ID.")
    if sys.platform != "win32":
        parser.error("Live TCP monitoring requires Windows.")

    def factory():
        return Monitor(pids=args.pid, interval=args.interval)

    try:
        if args.json:
            stream(factory(), args.interval, args.samples)
        else:
            try:
                import tkinter
            except ImportError:
                parser.error("Install Python with Tcl/Tk or use --json for terminal output.")
            from platforms.windows import view
            try:
                view.run(factory, args.interval)
            except tkinter.TclError:
                parser.error("Cannot open the monitor window. Use --json for terminal output.")
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
