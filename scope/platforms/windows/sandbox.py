"""One capability-free AppContainer per capture. Bound each process in a separate job."""

from contextlib import ExitStack, contextmanager
import ctypes as c
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from . import storage


MAX_REPLY = 4 * 1024**2
_TIMEOUT_MS = 35_000
_HANDLE_LIST = 0x20002
_SECURITY_CAPABILITIES = 0x20009
_JOB_LIST = 0x2000D
_START_FLAGS = 0x08000000 | 0x00080000 | 0x00000400  # no window, extended startup, Unicode
_D = c.c_uint32
_P = c.c_void_p
_Z = c.c_size_t
_W = c.c_wchar_p
_DLLS = ("python.exe", "python3.dll", "python314.dll", "python314.zip", "python314._pth",
         "vcruntime140.dll", "vcruntime140_1.dll")
_MODULES = ("worker.py", "packet.py", "protocols.py")


class _Capabilities(c.Structure):
    _fields_ = [("sid", _P), ("array", _P), ("count", _D), ("reserved", _D)]


class _Startup(c.Structure):
    # STARTUPINFOEXW. Unused position, size and fill fields are zero.
    _fields_ = [
        ("size", _D), ("reserved", _P), ("desktop", _P), ("title", _P),
        ("display", _D * 7), ("flags", _D), ("show", c.c_uint16),
        ("reserved2", c.c_uint16), ("data", _P), ("stdin", _P),
        ("stdout", _P), ("stderr", _P), ("attributes", _P),
    ]


class _Process(c.Structure):
    _fields_ = [("process", _P), ("thread", _P), ("pid", _D), ("tid", _D)]


class _Basic(c.Structure):
    _fields_ = [
        ("cpu", c.c_int64), ("job_cpu", c.c_int64), ("flags", _D),
        ("minimum", _Z), ("maximum", _Z), ("active", _D), ("affinity", _Z),
        ("priority", _D), ("scheduling", _D),
    ]


class _Limits(c.Structure):
    _fields_ = [
        ("basic", _Basic), ("io", c.c_uint64 * 6), ("memory", _Z),
        ("job_memory", _Z), ("peak", _Z), ("job_peak", _Z),
    ]


def _check(ok):
    if not ok:
        raise c.WinError(c.get_last_error())
    return ok


def _kernel():
    kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    kernel.CloseHandle.argtypes = [_P]
    kernel.CreateJobObjectW.argtypes = [_P, _W]
    kernel.CreateJobObjectW.restype = _P
    kernel.SetInformationJobObject.argtypes = [_P, _D, _P, _D]
    kernel.TerminateJobObject.argtypes = [_P, _D]
    kernel.InitializeProcThreadAttributeList.argtypes = [_P, _D, _D, c.POINTER(_Z)]
    kernel.UpdateProcThreadAttribute.argtypes = [_P, _D, _Z, _P, _Z, _P, _P]
    kernel.DeleteProcThreadAttributeList.argtypes = [_P]
    kernel.DeleteProcThreadAttributeList.restype = None
    kernel.CreateProcessW.argtypes = [_W, _W, _P, _P, c.c_int, _D, _P, _W, _P, _P]
    kernel.ResumeThread.argtypes = [_P]
    kernel.ResumeThread.restype = _D
    kernel.WaitForSingleObject.argtypes = [_P, _D]
    kernel.WaitForSingleObject.restype = _D
    kernel.GetExitCodeProcess.argtypes = [_P, c.POINTER(_D)]
    return kernel


@contextmanager
def _identity():
    # A fresh profile isolates each import and has no network capabilities.
    env = c.WinDLL("userenv.dll", use_last_error=True, winmode=0x800)
    env.CreateAppContainerProfile.argtypes = [_W, _W, _W, _P, _D, c.POINTER(_P)]
    env.DeleteAppContainerProfile.argtypes = [_W]
    free = c.WinDLL("advapi32.dll", winmode=0x800).FreeSid
    free.argtypes = [_P]
    free.restype = _P
    sid = _P()
    name = "Sillage." + secrets.token_hex(16)
    if env.CreateAppContainerProfile(name, name, name, None, 0, c.byref(sid)):
        raise OSError("Cannot create the packet reader identity.")
    try:
        yield sid
    finally:
        free(sid)
        for attempt in range(4):
            if not env.DeleteAppContainerProfile(name):
                break
            if attempt == 3:
                raise OSError("The temporary packet reader profile is still in use.")
            time.sleep(0.05)


def profile_root(sid):
    """Return the new AppContainer's local data folder, never the user's profile."""
    env = c.WinDLL("userenv.dll", use_last_error=True, winmode=0x800)
    env.GetAppContainerFolderPath.argtypes = [_W, c.POINTER(_W)]
    free = c.WinDLL("ole32.dll", winmode=0x800).CoTaskMemFree
    free.argtypes = [_P]
    free.restype = None
    address = _W()
    if env.GetAppContainerFolderPath(storage._sid(sid), c.byref(address)) or not address.value:
        raise OSError("Cannot locate the scanner profile.")
    try:
        return Path(address.value)
    finally:
        free(address)


@contextmanager
def workspace(sid, parent=None):
    # Installations often live in a private directory inaccessible to an
    # AppContainer. Never loosen that ACL or share the rest of the workbench.
    if parent is None:
        parent = Path(tempfile.gettempdir()).resolve()
    folder = parent / ("sillage-lab-" + secrets.token_hex(16))
    kernel, _ = storage._api()
    if len(folder.drive) != 2 or kernel.GetDriveTypeW(folder.anchor) != 3:
        raise OSError("Packet Lab requires local temporary storage.")
    user = storage.user_sid()
    reader = storage._sid(sid)
    acl = f"O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;GRGX;;;{reader})"
    with storage.attributes(acl) as attributes:
        _check(kernel.CreateDirectoryW(str(folder), c.byref(attributes)))
    try:
        # A fixed drive may not preserve ACLs. Verify the actual grants
        # before writing either the input or any executable files.
        storage._verify(folder, user, grants={reader: 0x1200A9})  # read and execute
        yield folder
    finally:
        for attempt in range(10):
            try:
                shutil.rmtree(folder)
                break
            except OSError as error:
                if error.winerror not in (5, 32, 145) or attempt == 9:
                    raise
                time.sleep(0.05)


def output_directory(folder, sid, *, scratch=False):
    """Only this empty directory accepts logs from a low-integrity process."""
    user = storage.user_sid()
    reader = storage._sid(sid)
    # A scanner also removes files it extracts. Grant FILE_DELETE_CHILD
    # only inside its empty scratch directory, never on the input or engine.
    mask = 0x1201BF | (0x40 if scratch else 0)
    acl = (f"O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;0x{mask:x};;;{reader})"
           "S:(ML;OICI;NW;;;LW)")
    with storage.attributes(acl) as attrs:
        _check(storage._api()[0].CreateDirectoryW(str(folder), c.byref(attrs)))
    storage._verify(folder, user, grants={reader: mask})


@contextmanager
def _stage(sid):
    with workspace(sid) as folder:
        for name in _DLLS:
            shutil.copyfile(Path(sys.executable).with_name(name), folder / name)
        for name in _MODULES:
            shutil.copyfile(Path(__file__).with_name(name), folder / name)
        yield folder


def _job(kernel, stack, memory, cpu):
    job = _check(kernel.CreateJobObjectW(None, None))
    stack.callback(kernel.CloseHandle, job)
    limits = _Limits()
    # Kill on close, one process, bounded private commit and CPU time.
    limits.basic.flags = 0x2000 | 0x0008 | 0x0100 | 0x0002
    limits.basic.active = 1
    limits.basic.cpu = cpu * 10_000_000
    limits.memory = memory * 1024**2
    _check(kernel.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)))
    return job


def _stop(kernel, job, process):
    # On cancellation, a failed token check or a rejected log, wait until
    # the image and files have been released before removing the workspace.
    if kernel.WaitForSingleObject(process, 0) != 0:
        kernel.TerminateJobObject(job, 1)
        if kernel.WaitForSingleObject(process, 2000) != 0:
            raise OSError("The packet reader did not exit.")


def _spawn(kernel, stack, folder, sid, job, reader, writer, argv, environment, diagnostics):
    import msvcrt

    # Never send diagnostics to the workbench. A scanner needs a merged
    # stream to reject warnings before projecting a bounded verdict.
    errors = stack.enter_context(os.fdopen(os.dup(writer), "wb") if diagnostics else open(os.devnull, "wb"))
    handles = (_P * 3)(msvcrt.get_osfhandle(reader), msvcrt.get_osfhandle(writer),
                       msvcrt.get_osfhandle(errors.fileno()))
    attrs = ((_HANDLE_LIST, handles), (_SECURITY_CAPABILITIES, _Capabilities(sid)),
             (_JOB_LIST, (_P * 1)(job)))
    size = _Z()
    kernel.InitializeProcThreadAttributeList(None, len(attrs), 0, c.byref(size))
    buffer = c.create_string_buffer(size.value)
    _check(kernel.InitializeProcThreadAttributeList(buffer, len(attrs), 0, c.byref(size)))
    try:
        for key, value in attrs:
            _check(kernel.UpdateProcThreadAttribute(
                buffer, 0, key, c.byref(value), c.sizeof(value), None, None,
            ))
        for handle in handles:
            os.set_handle_inheritable(handle, True)
        startup = _Startup(size=c.sizeof(_Startup), flags=0x100, stdin=handles[0],
                           stdout=handles[1], stderr=handles[2], attributes=c.addressof(buffer))
        info = _Process()
        # Windows resolves the temporary AppContainer profile from these
        # paths. Do not pass the parent environment or its credentials.
        keys = ("APPDATA", "LOCALAPPDATA", "SystemRoot", "TEMP", "TMP", "USERPROFILE", "windir")
        child_env = {k: os.environ[k] for k in keys}
        child_env.update(environment)
        env = c.create_unicode_buffer("".join(
            f"{k}={child_env[k]}\0" for k in sorted(child_env, key=str.upper)
        ))
        command = c.create_unicode_buffer(subprocess.list2cmdline(argv))
        _check(kernel.CreateProcessW(
            str(argv[0]), command, None, None, True, _START_FLAGS | 4,  # CREATE_SUSPENDED
            env, str(folder), c.byref(startup), c.byref(info),
        ))
        stack.callback(kernel.CloseHandle, info.process)
        stack.callback(kernel.CloseHandle, info.thread)
        stack.callback(_stop, kernel, job, info.process)
        # Even a parser using files instead of stdin cannot run before this check.
        _check_token(info.process)
        _check(kernel.ResumeThread(info.thread) != 0xFFFFFFFF)
        return info.process
    finally:
        kernel.DeleteProcThreadAttributeList(buffer)


def _check_token(process):
    # Check the actual child token before sending a single capture byte.
    kernel, security = storage._api()
    security.OpenProcessToken.argtypes = [_P, _D, c.POINTER(_P)]
    kernel.CloseHandle.argtypes = [_P]
    token = _P()
    _check(security.OpenProcessToken(process, 8, c.byref(token)))
    try:
        result = _D()
        _check(security.GetTokenInformation(token, 29, c.byref(result), 4, c.byref(_D())))
        groups = c.create_string_buffer(256)
        _check(security.GetTokenInformation(token, 30, groups, len(groups), c.byref(_D())))
        if result.value != 1 or _D.from_buffer(groups).value:
            raise OSError("Unexpected packet reader token.")
    finally:
        kernel.CloseHandle(token)


def _pipe(readers, writers):
    read, write = os.pipe()
    return (readers.enter_context(os.fdopen(read, "rb")), writers.enter_context(os.fdopen(write, "wb")))


def _wait(kernel, process, closing, deadline, monitor):
    while closing is None or not closing.is_set():
        if monitor:
            monitor()
        left = int(1000 * (deadline - time.monotonic()))
        if left <= 0:
            break
        status = kernel.WaitForSingleObject(process, min(left, 100))
        if status != 258:  # WAIT_TIMEOUT
            return status
    return 258


def execute(folder, sid, argv, environment, closing, deadline, *, data=b"", limit=0,
            memory=768, monitor=None, diagnostics=False, cpu=25):
    """Run a fixed local command with bounded pipes. Keep stderr private."""
    kernel = _kernel()
    reply = bytearray()
    with ExitStack() as pipes:
        with ExitStack() as stack:
            job = _job(kernel, stack, memory, cpu)
            with ExitStack() as child:
                reader, send = _pipe(child, pipes)
                receive, writer = _pipe(pipes, child)
                process = _spawn(kernel, stack, folder, sid, job, reader.fileno(), writer.fileno(),
                                 argv, environment, diagnostics)

            def exchange():
                try:
                    with send:
                        send.write(data)
                    with receive:
                        reply.extend(receive.read(limit + 1))
                except OSError:
                    pass  # The job or a full pipe terminated the exchange.

            thread = threading.Thread(target=exchange, daemon=True)
            thread.start()
            pipes.callback(thread.join)
            status = _wait(kernel, process, closing, deadline, monitor)
            code = _D()
            _check(kernel.GetExitCodeProcess(process, c.byref(code)))
    # The job stops before the exchange thread is joined, even on failure.
    if status != 0 or len(reply) > limit:
        raise OSError("Packet reader failed or exceeded its limits.")
    if diagnostics:
        # An antivirus detection has a distinct nonzero status. Its caller
        # also needs stderr to distinguish warnings from a complete scan.
        return code.value, bytes(reply)
    if code.value != 0:
        raise OSError("Packet reader failed or exceeded its limits.")
    return reply


def run(data, closing=None):
    with _identity() as sid, _stage(sid) as folder:
        argv = [folder / "python.exe", "-I", "-B", "-S", "-X", "utf8", "worker.py"]
        reply = execute(folder, sid, argv, {}, closing, time.monotonic() + _TIMEOUT_MS / 1000,
                        data=data, limit=MAX_REPLY, memory=384)
        if not reply:
            raise OSError("Empty packet reader reply.")
        return reply
