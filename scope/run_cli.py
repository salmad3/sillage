"""Record what a command does on the network, then compare it with earlier runs."""

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import platforms
import run_compare
import run_mcp
import run_trace
import runner
import runs

NEW = 3  # Exit status of --fail-on-new. The command's own failure comes first.
UNCHECKED = 125  # --fail-on-new could not see or compare every connection.


def _version():
    here = Path(__file__).resolve().parent
    packaged = here / "VERSION"
    return (packaged if packaged.is_file() else here.parent / "VERSION").read_text(encoding="ascii").strip()


def _store():
    """Open the private history folder without changing the command's umask."""
    mask = os.umask(0)
    os.umask(mask)
    try:
        folder = platforms.native().prepare()
    finally:
        os.umask(mask)
    if os.name == "nt":
        from platforms.windows import storage
        storage.private(folder)
    else:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return runs.Store(folder)


def _watch():
    if os.name == "nt":
        from platforms.windows.runs import Watcher
    else:
        from platforms.macos_runs import Watcher
    return Watcher()


def _bytes(count):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if count < 1024 or unit == "GiB":
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.3g} {unit}" if count < 1000 else f"{count:.0f} {unit}"
        count /= 1024


def _duration(seconds):
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, seconds = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {seconds} s"


def _note(row, earlier):
    if not earlier:
        return ""
    if row["new"]:
        return "NEW"
    if row["newPrograms"]:
        return "new program: " + ", ".join(row["newPrograms"])
    return f"{row['seen']} of {earlier}"


def _gaps(run):
    coverage = run["coverage"]
    notes = []
    if run["status"] == "interrupted":
        notes.append("Sillage stopped before the command finished.")
    if coverage["lost"]:
        notes.append("Some connection reports were lost.")
    if coverage["truncated"]:
        notes.append("Only part of the connection list was saved.")
    if coverage["surviving"]:
        count = coverage["surviving"]
        notes.append(f"{count} program{'s' if count > 1 else ''} it started kept running. "
                     "Later connections are not included.")
    if coverage["unaddressed"]:
        count = coverage["unaddressed"]
        notes.append(f"{count} UDP socket{'s' if count > 1 else ''} sent data without a fixed destination.")
    if coverage["unknown"]:
        count = coverage["unknown"]
        notes.append(f"{count} connection{'s' if count > 1 else ''} on this computer came from a process "
                     "that exited before Sillage could tell whether this command started it.")
    return notes


def describe(report):
    """Return a report as plain text."""
    run, earlier = report["run"], len(report["earlier"])
    length = (run["ended"] or run["updated"]) - run["started"]
    state = f"exit {run['exit']}" if run["status"] == "finished" else run["status"]
    total = run["totals"]
    lines = [f"{run['name']} · {state} · {_duration(length)} · ↓ {_bytes(total['rx'])} ↑ {_bytes(total['tx'])}"]
    if not report["rows"]:
        lines.append("No connections.")
    cells = [("Destination", "Port", "Down", "Up", "Program", "Earlier runs" if earlier else "")]
    for row in report["rows"]:
        port = f"{row['port'] or 'high'}/{row['proto'].lower()}"
        measured = row["unmeasured"] < row["connections"]
        cells.append((runs.label(row["name"], 34), port, _bytes(row["rx"]) if measured else "—",
                      _bytes(row["tx"]) if measured else "—", runs.label(", ".join(row["programs"]), 30),
                      _note(row, earlier)))
    if report["rows"]:
        widths = [max(len(cell[column]) for cell in cells) for column in range(6)]
        for cell in cells:
            lines.append("  ".join(text.rjust(width) if column in (2, 3) else text.ljust(width)
                                   for column, (text, width) in enumerate(zip(cell, widths))).rstrip())
    for row in report["absent"]:
        lines.append(f"Not reached this time: {runs.label(row['name'], 34)} ({row['seen']} of {earlier} earlier runs)")
    return "\n".join((*lines, *_gaps(run)))


def _say(text):
    """Print to standard error. Its reader can be gone, as in a closed pipe."""
    try:
        print(text, file=sys.stderr, flush=True)
    except (OSError, ValueError):
        _discard(sys.stderr)


def _discard(stream):
    """Drop what a stream still holds, so that Python can exit without an error."""
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
    except (OSError, ValueError):
        pass


def _run(store, options):
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if not command:
        raise ValueError("Give a command to run, such as: sillage run -- npm install")
    unchecked = UNCHECKED if options.fail_on_new else 0
    try:
        status, summary = runner.run(command, store, _watch, name=options.name or "")
    except runner.CannotRun as error:
        _say(f"sillage: {error}")
        return error.status or unchecked
    # The command has finished. From here on nothing may replace its status.
    try:
        store.prune(keep=summary["id"])
        report = run_compare.load(store, summary["id"])
    except (OSError, ValueError) as error:
        _say(f"sillage: Could not compare this run. {error}")
        return status or unchecked
    if not options.quiet:
        _say(f"\nsillage  {describe(report)}\nSaved as {summary['id']}")
    elif options.fail_on_new and not report["run"]["complete"]:
        _say("\n".join(f"sillage: {note}" for note in _gaps(report["run"])))
    if not options.fail_on_new:
        return status
    return status or (NEW if report["new"] else 0 if runs.watched(summary) else UNCHECKED)


def _list(store, options):
    found = store.summaries()[:options.limit]
    if options.json:
        print(json.dumps(found, indent=2))
        return 0
    for run in found:
        when = time.strftime("%b %d %H:%M", time.localtime(run["started"]))
        total = run["totals"]
        state = str(run["exit"]) if run["status"] == "finished" else run["status"]
        print(f"{run['id']}  {when}  {state:>11}  ↓ {_bytes(total['rx']):>9}  ↑ {_bytes(total['tx']):>9}  {run['name']}")
    if not found:
        print("No runs yet. Record one with: sillage run -- <command>")
    return 0


def _show(store, options):
    against = getattr(options, "against", None)
    report = run_compare.load(store, store.resolve(options.run), store.resolve(against) if against else None)
    try:
        print(json.dumps(report, indent=2) if options.json else describe(report), flush=True)
    except BrokenPipeError:
        _discard(sys.stdout)  # A reader such as head closed early. The answer stands.
    return NEW if getattr(options, "fail_on_new", False) and report["new"] else 0


def _export(store, options):
    print(json.dumps(run_trace.export(*store.load(store.resolve(options.run)), _version()), separators=(",", ":")))
    return 0


def _remove(store, options):
    run = store.resolve(options.run)
    store.remove(run)
    print(f"Removed {run}")
    return 0


def _mcp(store, _):
    run_mcp.serve(store, _version(), sys.stdin, sys.stdout)
    return 0


def _parser():
    parser = argparse.ArgumentParser(prog="sillage", description=__doc__)
    parser.add_argument("--version", action="version", version="Sillage " + _version())
    actions = parser.add_subparsers(dest="action", required=True, metavar="action")

    def add(name, handler, text, *names):
        action = actions.add_parser(name, help=text, description=text)
        action.set_defaults(handler=handler)
        for item in names:
            action.add_argument(item, help="run ID, the end of one, or 'last'")
        return action

    run = add("run", _run, "Run a command and record its connections.")
    run.add_argument("--name", help="compare with runs that share this name")
    run.add_argument("--quiet", "-q", action="store_true", help="print nothing after the command")
    run.add_argument("--fail-on-new", action="store_true",
                     help=f"exit with {NEW} if a destination is new since earlier runs")
    run.add_argument("command", nargs=argparse.REMAINDER, metavar="-- command")
    listing = add("list", _list, "List saved runs.")
    listing.add_argument("--limit", type=int, default=20)
    compare = add("compare", _show, "Compare a run with another one.", "run", "against")
    compare.add_argument("--fail-on-new", action="store_true", help=f"exit with {NEW} if a destination is new")
    for action in (listing, add("show", _show, "Compare a run with earlier runs of the same command.", "run"), compare):
        action.add_argument("--json", action="store_true", help="print the full report as JSON")
    add("export", _export, "Print a run as OpenTelemetry spans in OTLP JSON.", "run")
    add("remove", _remove, "Delete a saved run.", "run")
    add("mcp", _mcp, "Let an agent read saved runs over standard input and output.")
    return parser


def _restore_locale():
    """Undo the LC_CTYPE that Python sets when a locale is missing or plain C."""
    original = os.environ.pop("SILLAGE_LC_CTYPE", None)
    if original:
        os.environ["LC_CTYPE"] = original[1:]
    elif original is not None:
        os.environ.pop("LC_CTYPE", None)


def _leave(status):
    """End the way the command did, so that a shell loop stops on Ctrl-C."""
    if status > 0x7FFFFFFF:
        sys.exit(status - (1 << 32))  # Windows crash codes use all 32 bits.
    if status >= 0:
        sys.exit(status)
    import resource
    try:
        for stream in (sys.stdout, sys.stderr):
            stream.flush()
        # The command already left a core file if one was wanted.
        resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))
        if -status not in (signal.SIGKILL, signal.SIGSTOP):
            signal.signal(-status, signal.SIG_DFL)
        os.kill(os.getpid(), -status)
    except (OSError, ValueError):
        pass
    sys.exit(128 - status)


def main(arguments=None):
    _restore_locale()
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    options = _parser().parse_args(arguments)
    try:
        return options.handler(_store(), options)
    except ValueError as error:
        print(f"sillage: {error}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        # A reader such as head closed early. Avoid a second error at exit.
        _discard(sys.stdout)
        return 0


if __name__ == "__main__":
    _leave(main())
