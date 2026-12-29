"""A private, bounded journal independent of the busy history connection."""

import os
import sqlite3
import stat
import threading

import poll_codec


def _check_file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Expected a private regular journal file.")


class Unavailable(Exception):
    """Read failure in the journal, separate from a history commit failure."""


class Journal:
    """The desktop owns the history directory exclusively, including on restart."""

    def __init__(self, history):
        self.path = history.with_suffix(".pending.sqlite")
        self.lock = threading.Lock()
        self.db = None
        self.broken = False

    def _files(self):
        return [self.path.with_name(self.path.name + suffix)
                for suffix in ("", "-wal", "-shm", "-journal")]

    def _open(self):
        if self.db is not None:
            return self.db
        if self.broken:
            raise sqlite3.DatabaseError("Unreadable recovery journal.")
        for path in self._files():
            _check_file(path)
        # Windows inherits the private history directory's protected ACL.
        if os.name != "nt":
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        db = sqlite3.connect(self.path, check_same_thread=False)
        try:
            db.executescript("""
                PRAGMA secure_delete=ON;
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                PRAGMA wal_autocheckpoint=256;
                PRAGMA journal_size_limit=0;
                CREATE TABLE IF NOT EXISTS polls(
                    t INTEGER PRIMARY KEY, payload BLOB NOT NULL, gap INTEGER NOT NULL
                );
            """)
        except Exception:
            db.close()
            raise
        self.db = db
        return db

    def stage(self, records, acknowledged, cutoff, count, size):
        # Called under lock. Retire committed rows in the next append, so
        # the history writer never has to wait for a second disk flush.
        db = self._open()
        with db:
            db.executemany("DELETE FROM polls WHERE t=?", ((t,) for t in acknowledged))
            db.execute("DELETE FROM polls WHERE t<?", (cutoff,))
            db.executemany("INSERT OR IGNORE INTO polls VALUES(?,?,?)",
                           (r for r in records if r[0] >= cutoff))
            total = 0
            for i, (t, length) in enumerate(db.execute(
                    "SELECT t,length(payload) FROM polls ORDER BY t DESC")):
                total += length
                if i >= count or total > size:
                    db.execute("DELETE FROM polls WHERE t<=?", (t,))
                    db.execute("UPDATE polls SET gap=1 WHERE t=(SELECT MIN(t) FROM polls)")
                    break

    def recover(self, cutoff, now):
        if not self.path.exists() and not self.path.is_symlink():
            return
        try:
            db = self._open()
            rows = db.execute("""
                SELECT t,CASE WHEN length(payload)<=? THEN payload END,gap
                FROM polls WHERE t BETWEEN ? AND ? ORDER BY t
            """, (poll_codec.MAX_PACKED, cutoff, now))
            for t, blob, gap in rows:
                try:
                    sample = poll_codec.unpack(blob)
                    if int(sample["ts"]) != t:
                        raise ValueError("Mismatched sample time")
                except (ValueError, TypeError, KeyError, OverflowError):
                    yield None, True
                else:
                    yield sample, bool(gap)
        except (ValueError, sqlite3.Error, OSError) as exc:
            self.close()
            self.broken = True
            raise Unavailable() from exc

    def purge(self, cutoff=None):
        with self.lock:
            if self.broken:
                # Only an explicit discard can remove an unreadable journal.
                paths = self._files()
                for path in paths:
                    _check_file(path)
                for path in reversed(paths):
                    path.unlink(missing_ok=True)
                self.broken = False
                return
            if self.db is None and not self.path.exists():
                return
            db = self._open()
            with db:
                if cutoff is None:
                    db.execute("DELETE FROM polls")
                else:
                    db.execute("DELETE FROM polls WHERE t<?", (cutoff,))
            if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                raise sqlite3.OperationalError("Recovery journal is busy.")

    def close(self, acknowledged=()):
        with self.lock:
            if self.db is None:
                return
            try:
                with self.db:
                    self.db.executemany("DELETE FROM polls WHERE t=?", ((t,) for t in acknowledged))
            finally:
                self.db.close()
                self.db = None
