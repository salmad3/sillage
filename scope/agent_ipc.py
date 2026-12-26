"""One bounded JSON exchange between a local MCP adapter and the workbench.

The locator in the private application directory names a local endpoint only.
The workbench must authenticate and authorize each request independently.
"""

import ctypes as c
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import sys
import tempfile
import threading
import time

_REQUEST = 65536
_REPLY = 131072
_HEADER = struct.Struct("<I")
_NAME = re.compile(r"sillage-[0-9a-f]{32}")
_WINDOWS = sys.platform == "win32"


def _private(path, kind):
    info = path.lstat()
    if not kind(info.st_mode):
        raise ValueError
    if _WINDOWS:
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError
    elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError
    return info


def _locator(base):
    base = Path(base)
    if not base.is_absolute() or ".." in base.parts:
        raise ValueError
    if _WINDOWS:
        from platforms.windows import storage
        storage.private(base, create=False)
    else:
        _private(base, stat.S_ISDIR)
    return base / "agent.receiver"


def _read_name(path):
    info = _private(path, stat.S_ISREG)
    if info.st_nlink != 1 or info.st_size != 40:
        raise ValueError
    with path.open("rb") as stream:
        name = stream.read(41).decode("ascii")
    if not _NAME.fullmatch(name):
        raise ValueError
    return name


def _publish(path, name):
    try:
        _read_name(path)  # A prior workbench may have exited abruptly.
    except FileNotFoundError:
        pass
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(name.encode("ascii"))
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _encode(value, limit):
    if type(value) is not dict:
        raise ValueError
    data = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(data) > limit:
        raise ValueError
    return data


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _decode(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    # Reject scalars, invalid Unicode and nonfinite numbers before dispatch.
    _encode(value, _REPLY)
    return value


def _receive(read, limit):
    size, = _HEADER.unpack(read(_HEADER.size))
    if not 0 < size <= limit:
        raise ValueError
    return read(size)


def _peer(sock):
    if sys.platform == "darwin":
        uid, gid = c.c_uint32(), c.c_uint32()
        if c.CDLL(None).getpeereid(sock.fileno(), c.byref(uid), c.byref(gid)):
            raise OSError
        user = uid.value
    else:
        creds = struct.Struct("iII")
        _, user, _ = creds.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, creds.size))
    if user != os.geteuid():
        raise ValueError


def _socket_read(sock, limit, timeout):
    deadline = time.monotonic() + timeout

    def read(size):
        result = bytearray()
        while len(result) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(result))
            if not chunk:
                raise EOFError
            result.extend(chunk)
        return result

    return _receive(read, limit)


class _UnixReceiver:
    def __init__(self, handle):
        self.handle = handle
        self.name = "sillage-" + secrets.token_hex(16)
        # macOS sockaddr_un cannot hold many Application Support paths.
        self.directory = Path("/tmp") / self.name
        self.path = self.directory / "agent.sock"
        self.stop = threading.Event()
        self.clients = []
        self.thread = threading.Thread(target=self._listen, daemon=True)
        self.directory.mkdir(mode=0o700)
        try:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(0.15)
            self.sock.bind(str(self.path))
            self.path.chmod(0o600)
            self.sock.listen(16)
            self.thread.start()
        except BaseException:
            self.close()
            raise

    def _listen(self):
        try:
            while not self.stop.is_set():
                try:
                    sock, _ = self.sock.accept()
                except socket.timeout:
                    continue
                self.clients = [(w, s) for w, s in self.clients if w.is_alive()]
                if len(self.clients) >= 16 or self.stop.is_set():
                    sock.close()
                    continue
                worker = threading.Thread(target=self._serve, args=(sock,), daemon=True)
                try:
                    worker.start()
                except RuntimeError:
                    sock.close()
                    raise
                self.clients.append((worker, sock))
        except (OSError, RuntimeError):
            self.stop.set()

    def _serve(self, sock):
        with sock:
            try:
                _peer(sock)
                raw = _socket_read(sock, _REQUEST, 3)
                if self.stop.is_set():
                    return
                reply = self.handle(raw)
                if not self.stop.is_set():
                    sock.settimeout(3)
                    sock.sendall(_HEADER.pack(len(reply)) + reply)
            except (ValueError, EOFError, OSError):
                pass

    def close(self):
        self.stop.set()
        if hasattr(self, "sock"):
            self.sock.close()
        if self.thread.is_alive():
            self.thread.join(1)
        for _, sock in self.clients:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            self.path.unlink(missing_ok=True)
            self.directory.rmdir()
        except OSError:
            pass


def _unix_call(name, data):
    directory = Path("/tmp") / name
    path = directory / "agent.sock"
    _private(directory, stat.S_ISDIR)
    _private(path, stat.S_ISSOCK)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(str(path))
        _peer(sock)
        sock.sendall(_HEADER.pack(len(data)) + data)
        return _socket_read(sock, _REPLY, 6)


def _verify_pipe(handle):
    from platforms.windows import storage
    pointer = c.c_void_p
    api = c.WinDLL("advapi32.dll")
    owner, descriptor = pointer(), pointer()
    # GetSecurityInfo on the open handle avoids a second name lookup.
    file_object, owner_information = 1, 1
    status = api.GetSecurityInfo(
        pointer(handle), file_object, owner_information,
        c.byref(owner), None, None, None, c.byref(descriptor),
    )
    if status:
        raise OSError
    try:
        if storage._sid(owner) != storage.user_sid():
            raise ValueError
    finally:
        c.WinDLL("kernel32.dll").LocalFree(descriptor)


def _windows_call(name, data):
    import _winapi
    from platforms.windows import native

    path = "\\\\.\\pipe\\" + name
    deadline = time.monotonic() + 3
    # SECURITY_SQOS_PRESENT with SECURITY_ANONYMOUS prevents impersonation.
    flags = _winapi.FILE_FLAG_OVERLAPPED | 0x00100000
    access = _winapi.GENERIC_READ | _winapi.GENERIC_WRITE
    while True:
        try:
            _winapi.WaitNamedPipe(path, 250)
            handle = _winapi.CreateFile(path, access, 0, _winapi.NULL, _winapi.OPEN_EXISTING,
                                        flags, _winapi.NULL)
            break
        except OSError as exc:
            if (exc.winerror not in (_winapi.ERROR_PIPE_BUSY, _winapi.ERROR_SEM_TIMEOUT)
                    or time.monotonic() > deadline):
                raise
    try:
        _verify_pipe(handle)
        stop = threading.Event()
        frame = _HEADER.pack(len(data)) + data
        op, _ = _winapi.WriteFile(handle, frame, overlapped=True)
        if native._complete(op, stop, deadline) != len(frame):
            raise EOFError
        deadline = time.monotonic() + 6

        def read(size):
            result = bytearray()
            while len(result) < size:
                op, _ = _winapi.ReadFile(handle, size - len(result), overlapped=True)
                if not native._complete(op, stop, deadline):
                    raise EOFError
                result.extend(op.getbuffer())
            return result

        return _receive(read, _REPLY)
    finally:
        _winapi.CloseHandle(handle)


class Listener:
    """Owned solely by the running workbench while sharing is enabled."""

    def __init__(self, base, handler):
        self.path = _locator(base)
        self.handler = handler
        if _WINDOWS:
            from platforms.windows import native
            self.server = native.Receiver(self._serve, lambda: None)
        else:
            self.server = _UnixReceiver(self._handle)
        try:
            _publish(self.path, self.server.name)
        except BaseException:
            self.server.close()
            raise

    @property
    def listening(self):
        return self.server is not None and not self.server.stop.is_set()

    def _handle(self, raw):
        try:
            return _encode(self.handler(_decode(raw)), _REPLY)
        except Exception:
            # Never put an untrusted field or a handler traceback on stderr.
            raise ValueError from None

    def _serve(self, channel):
        raw = channel.receive(3)
        if not channel.stop.is_set():
            channel.send(self._handle(raw))

    def close(self):
        server, self.server = self.server, None
        if server is None:
            return
        try:
            if _read_name(self.path) == server.name:
                self.path.unlink()
        except (OSError, ValueError):
            pass
        server.close()


def call(base, request):
    """The adapter never starts a collector or opens a history database."""
    try:
        name = _read_name(_locator(base))
        data = _encode(request, _REQUEST)
        exchange = _windows_call if _WINDOWS else _unix_call
        return _decode(exchange(name, data))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, EOFError):
        raise OSError("Sillage sharing is unavailable.") from None
