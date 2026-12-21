"""Bounded local-only, current-user named pipes for Chromium's native host."""

import ctypes as c
from functools import lru_cache
import secrets
import struct
import sys
import threading
import time

from . import storage

if sys.platform == "win32":
    import _winapi

MAX_INPUT = 65536
MAX_OUTPUT = 131072
MAX_CLIENTS = 16
_HEADER = struct.Struct("<I")
_PIPE_REJECT_REMOTE_CLIENTS = 8
_DWORD = c.c_uint32
_HANDLE = c.c_void_p


@lru_cache(maxsize=1)
def _api():
    kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    kernel.CreateNamedPipeW.argtypes = [
        c.c_wchar_p, _DWORD, _DWORD, _DWORD, _DWORD, _DWORD, _DWORD,
        c.POINTER(storage.Attributes),
    ]
    kernel.CreateNamedPipeW.restype = _HANDLE
    kernel.GetNamedPipeClientProcessId.argtypes = [_HANDLE, c.POINTER(_DWORD)]
    return kernel


def _open(name, first):
    api = _api()
    user = storage.user_sid()
    # A standard browser runs at medium integrity even when the monitor
    # is elevated. Keep the current-user DACL and deny low-integrity writes.
    sddl = f"O:{user}D:P(A;;GA;;;{user})S:(ML;;NW;;;ME)"
    flags = _winapi.PIPE_ACCESS_DUPLEX | _winapi.FILE_FLAG_OVERLAPPED
    if first:
        flags |= _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE
    with storage.attributes(sddl) as attrs:
        handle = api.CreateNamedPipeW(
            "\\\\.\\pipe\\" + name, flags, _PIPE_REJECT_REMOTE_CLIENTS, MAX_CLIENTS + 2,
            MAX_OUTPUT + 4, MAX_INPUT + 4, 250, c.byref(attrs),
        )
        if handle == _HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
        return handle


def _complete(operation, stop, deadline):
    # Never close the underlying handle while an overlapped operation owns
    # its buffer. This also cancels clients stalled partway through a frame.
    while True:
        if stop.is_set() or time.monotonic() > deadline:
            operation.cancel()
            operation.GetOverlappedResult(True)
            raise EOFError
        if _winapi.WaitForSingleObject(operation.event, 100) == _winapi.WAIT_OBJECT_0:
            count, err = operation.GetOverlappedResult(True)
            if err:
                raise OSError
            return count


class Channel:
    def __init__(self, handle, stop):
        self.handle = handle
        self.stop = stop
        pid = _DWORD()
        if not _api().GetNamedPipeClientProcessId(handle, c.byref(pid)) or not pid.value:
            raise OSError
        self.pid = pid.value

    def _read(self, size, timeout):
        deadline = time.monotonic() + timeout
        data = bytearray()
        while len(data) < size:
            op, _ = _winapi.ReadFile(self.handle, size - len(data), overlapped=True)
            if not _complete(op, self.stop, deadline):
                raise EOFError
            data.extend(op.getbuffer())
        return data

    def receive(self, timeout):
        size, = _HEADER.unpack(self._read(4, timeout))
        if not 0 < size <= MAX_INPUT:
            raise ValueError
        return self._read(size, 3)

    def send(self, data):
        if not 0 < len(data) <= MAX_OUTPUT or self.stop.is_set():
            raise EOFError
        payload = _HEADER.pack(len(data)) + data
        op, _ = _winapi.WriteFile(self.handle, payload, overlapped=True)
        if _complete(op, self.stop, time.monotonic() + 3) != len(payload):
            raise EOFError


class Receiver:
    def __init__(self, handler, interrupted):
        self.name = "sillage-" + secrets.token_hex(16)
        self.stop = threading.Event()
        self.handler = handler
        self.interrupted = interrupted
        self.clients = []
        first = _open(self.name, True)
        self.thread = threading.Thread(target=self._listen, args=(first,), daemon=True)
        try:
            self.thread.start()
        except RuntimeError:
            _winapi.CloseHandle(first)
            raise

    def close(self):
        self.stop.set()
        self.thread.join(1)
        deadline = time.monotonic() + 1
        for client in self.clients:
            client.join(max(0, deadline - time.monotonic()))

    def _serve(self, handle):
        try:
            self.handler(Channel(handle, self.stop))
        except (EOFError, OSError, ValueError, RecursionError, OverflowError):
            # Bad frames and disconnects are private to this client.
            pass
        finally:
            _winapi.CloseHandle(handle)

    def _listen(self, handle):
        try:
            while not self.stop.is_set():
                accepted = True
                try:
                    op = _winapi.ConnectNamedPipe(handle, overlapped=True)
                    _complete(op, self.stop, float("inf"))
                except OSError as exc:
                    if getattr(exc, "winerror", None) != _winapi.ERROR_NO_DATA:
                        raise
                    # The peer exited between opening the pipe and our accept.
                    accepted = False
                # Hold the current instance until its successor exists. This
                # keeps the pipe name reserved even under rapid disconnects.
                current, handle = handle, _open(self.name, False)
                self.clients = [worker for worker in self.clients if worker.is_alive()]
                if not accepted or len(self.clients) == MAX_CLIENTS:
                    _winapi.CloseHandle(current)
                    continue
                client = threading.Thread(target=self._serve, args=(current,), daemon=True)
                try:
                    client.start()
                except RuntimeError:
                    _winapi.CloseHandle(current)
                    raise
                self.clients.append(client)
        except (OSError, EOFError, RuntimeError):
            if not self.stop.is_set():
                self.stop.set()
                self.interrupted()
        finally:
            if handle is not None:
                _winapi.CloseHandle(handle)
