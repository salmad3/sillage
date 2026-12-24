"""Run one command, unchanged, while recording its connections."""

import ntpath
import os
import shutil
import signal
import subprocess
import time

import run_batch
import run_trace
import runs

CHECKPOINT = 5
REFRESH = 25  # Seconds an unchanged record can wait. It must stay below runs.STALE.


class CannotRun(Exception):
    """The command did not start. The status follows shell conventions."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _resolve(argv, environment):
    """Return the path of the program."""
    path = shutil.which(argv[0], path=environment.get("PATH"))
    if path is None:
        if os.path.isfile(argv[0]):
            raise CannotRun(126, f"Not executable: {runs.label(argv[0])}")
        raise CannotRun(127, f"Command not found: {runs.label(argv[0])}")
    return path


def _command(path, argv):
    """Return what to pass to the system for this program."""
    if os.name != "nt":
        return argv
    # Windows needs the full name to start a script such as npm.cmd.
    if not run_batch.is_script(path):
        return [path, *argv[1:]]
    try:
        return run_batch.command_line(path, argv[1:])
    except ValueError as error:
        raise CannotRun(126, str(error)) from error


def _title(path):
    if os.name == "nt":
        return runs.label(ntpath.splitext(ntpath.basename(path))[0])
    return runs.label(os.path.basename(path))


def _keyboard():
    """Whether Ctrl-C in this terminal already reaches the command."""
    if os.name == "nt":
        return True
    try:
        terminal = os.open("/dev/tty", os.O_RDONLY | os.O_NOCTTY)
    except OSError:
        return False
    try:
        return os.tcgetpgrp(terminal) == os.getpgrp()
    except OSError:
        return False
    finally:
        os.close(terminal)


class _Signals:
    """Leave the terminal's signals to the command and pass on the rest."""

    def __init__(self):
        self.process, self.waiting, self.previous = None, [], {}

    def _forward(self, number, _):
        if self.process is None:
            self.waiting.append(number)
        elif self.process.poll() is None:
            self.process.send_signal(number)

    def _interrupt(self, number, frame):
        if self.process is None or not _keyboard():
            self._forward(number, frame)

    def attach(self, process):
        """Pass on signals from now on, including any that came too early."""
        self.process = process
        while self.waiting:
            self._forward(self.waiting.pop(0), None)

    def __enter__(self):
        wanted = {"SIGINT": self._interrupt, "SIGQUIT": self._interrupt, "SIGBREAK": self._interrupt,
                  **dict.fromkeys(("SIGTERM", "SIGHUP", "SIGUSR1", "SIGUSR2", "SIGALRM"), self._forward)}
        for name, handler in wanted.items():
            number = getattr(signal, name, None)
            # The command inherits an ignored signal, such as from nohup.
            if number is not None and signal.getsignal(number) != signal.SIG_IGN:
                self.previous[number] = signal.signal(number, handler)
        return self

    def __exit__(self, *_):
        for number, handler in self.previous.items():
            signal.signal(number, handler)


def _steady(rows):
    """Leave out the opening time, which two clocks place slightly differently each time."""
    return [{key: value for key, value in row.items() if key != "opened"} for row in rows]


class Recorder:
    """Merge readings into one record and save it as the command runs."""

    def __init__(self, store, watcher, summary):
        self.store, self.watcher, self.summary = store, watcher, summary
        self.closed, self.live = [], []
        self.beyond = runs.totals([])  # Closed connections past the limit on saved rows
        self.failed, self.saved = False, 0

    def read(self, last=False, **changes):
        closed, live, gaps = self.watcher.poll(last)
        room = max(0, runs.MAX_CONNECTIONS - len(self.closed))
        self.closed.extend(closed[:room])
        self.beyond = runs.add(self.beyond, runs.totals(closed[room:]))
        quiet = not closed and not changes and _steady(live) == _steady(self.live)
        self.live = live
        coverage = self.summary["coverage"]
        self.summary = dict(self.summary, coverage=dict(
            coverage, **dict(gaps, lost=coverage["lost"] or gaps["lost"])), **changes)
        if not quiet or time.monotonic() - self.saved >= REFRESH:
            self.save()

    def save(self):
        self.summary = dict(self.summary, updated=time.time())
        try:
            self.summary = self.store.save(self.summary, self.closed + self.live, self.beyond)
            self.failed, self.saved = False, time.monotonic()
        except OSError:
            self.failed = True  # Never stop the command because of its record.


def _wait(process, recorder):
    while True:
        try:
            return process.wait(CHECKPOINT)
        except subprocess.TimeoutExpired:
            recorder.read()


def _start(command, environment, title):
    try:
        # Keep inherited descriptors open. Shells use them for <(...).
        return subprocess.Popen(command, env=environment, close_fds=os.name == "nt")
    except OSError as error:
        raise CannotRun(126, f"Cannot run {title}: {error.strerror}") from error


def run(argv, store, watch, *, name="", environment=None):
    """Run a command and return its status with the saved summary.

    The status is negative if a signal ended the command, as in subprocess.
    """
    environment = dict(os.environ if environment is None else environment)
    path = _resolve(argv, environment)
    command, title = _command(path, argv), runs.label(name) or _title(path) or "command"
    # A chosen name joins runs whose arguments differ, such as a version number.
    key = store.signature(["name", title], "") if name else store.signature(argv, os.getcwd())
    try:
        watcher = watch()
    except RuntimeError as error:
        raise CannotRun(125, str(error)) from error
    try:
        started = time.time()
        recorder = Recorder(store, watcher, dict(
            id=runs.new_id(started), name=title, key=key, status="running", exit=None,
            started=started, updated=started, ended=None, trace=run_trace.parent(environment),
            coverage=runs.coverage(watcher.protocols),
        ))
        recorder.save()
        with _Signals() as signals:
            try:
                process = _start(command, environment, title)
            except CannotRun:
                store.remove(recorder.summary["id"])
                raise
            watcher.started(process.pid, _title(path))
            signals.attach(process)
            status = _wait(process, recorder)
            ended = time.time()
            time.sleep(watcher.settle)
            recorder.read(True, status="finished", exit=128 - status if status < 0 else status, ended=ended)
    finally:
        watcher.close()
    if recorder.failed:
        raise CannotRun(status, f"{title} finished, but Sillage could not save its record.")
    return status, recorder.summary
