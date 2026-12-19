"""Trusted: confinement of the single untrusted process, via libseccomp (ctypes).

Lifetime invariant enforced here: an agent command is ONE process that can never
create another process or thread. Seccomp filters are inherited by children and kept
across execve, so denying process creation up front means that when the supervisor
has reaped that one process, no untrusted work of that command can still exist.

What the filter enforces (all layered on top of Docker's default profile, and only
ever more restrictive; NoNewPrivs is set before loading):
  * no fork/vfork/clone/clone3 (so no new process, no threads, no posix_spawn)
  * no socket creation / connect / bind / listen / accept (no network of any kind,
    including AF_UNIX; no handle passing)
  * no ptrace, process_vm_*, pidfd_*, io_uring, unshare/setns, rt_*sigqueueinfo
  * kill/tkill/tgkill only when the target is the process itself
What it does NOT enforce: which executable runs. execve stays allowed so the one
launcher->program transition works, which also means an allowed interpreter can replace
itself in place with ANY executable readable in the image (the supervisor's bare-name and
deny-list checks apply to the initial launch only). It adds no filesystem rules: authorized
code can change any workspace file. The guarantee is "one process, no network, cannot signal
or inspect trusted processes", not "only the allowlisted program ever runs".

Syscall numbers are never written by hand: libseccomp resolves names for the native
architecture. A required rule that cannot be installed is a hard error.
"""
import ctypes
import errno
import os

SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_CMP_NE = 1
PR_SET_NO_NEW_PRIVS = 38


class ConfineError(Exception):
    """Safeguards could not be installed: the command must not be dispatched."""


class _ArgCmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int), ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


def _act_errno(e: int) -> int:
    return 0x00050000 | (e & 0xFFFF)


# (name, required). Unknown-on-this-arch optional names are skipped, never guessed.
DENY_EPERM = [
    ("fork", False), ("vfork", False), ("clone", True),
    ("socket", True), ("socketpair", True), ("connect", True), ("bind", True), ("listen", True),
    ("accept", True), ("accept4", True),
    ("ptrace", True), ("process_vm_readv", True), ("process_vm_writev", True),
    ("pidfd_open", False), ("pidfd_getfd", False), ("pidfd_send_signal", False),
    ("rt_sigqueueinfo", False), ("rt_tgsigqueueinfo", False),
    ("io_uring_setup", False), ("io_uring_enter", False), ("io_uring_register", False),
    ("unshare", False), ("setns", False), ("kcmp", False),
]
DENY_ENOSYS = [("clone3", False)]  # ENOSYS lets libc fall back to clone(), which is denied above
SELF_ONLY = [("kill", (0,), True), ("tkill", (0,), False), ("tgkill", (0, 1), False)]


def _lib():
    try:
        lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    except OSError as exc:
        raise ConfineError("libseccomp is not available in the image") from exc
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add_array.restype = ctypes.c_int
    lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint,
                                           ctypes.POINTER(_ArgCmp)]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    return lib


def _resolve(lib, name: str, required: bool):
    nr = lib.seccomp_syscall_resolve_name(name.encode())
    if nr < 0:
        if required:
            raise ConfineError(f"cannot resolve required syscall {name}")
        return None
    return nr


def install(own_pid: int) -> list:
    """Install the inherited filter in the calling (single-threaded) process. Returns skipped optional names."""
    lib = _lib()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise ConfineError("cannot set no_new_privs")
    ctx = lib.seccomp_init(SCMP_ACT_ALLOW)
    if not ctx:
        raise ConfineError("seccomp_init failed")
    skipped = []
    try:
        for rules, action in ((DENY_EPERM, _act_errno(errno.EPERM)), (DENY_ENOSYS, _act_errno(errno.ENOSYS))):
            for name, required in rules:
                nr = _resolve(lib, name, required)
                if nr is None:
                    skipped.append(name)
                elif lib.seccomp_rule_add_array(ctx, action, nr, 0, None) != 0:
                    raise ConfineError(f"cannot add rule for {name}")
        for name, argidx, required in SELF_ONLY:
            nr = _resolve(lib, name, required)
            if nr is None:
                skipped.append(name)
                continue
            for idx in argidx:  # deny when the target is NOT ourselves (each rule is an OR)
                cmp_ = (_ArgCmp * 1)(_ArgCmp(idx, SCMP_CMP_NE, own_pid, 0))
                if lib.seccomp_rule_add_array(ctx, _act_errno(errno.EPERM), nr, 1, cmp_) != 0:
                    raise ConfineError(f"cannot add rule for {name}")
        rc = lib.seccomp_load(ctx)
        if rc != 0:
            raise ConfineError(f"seccomp_load failed ({rc})")
    finally:
        lib.seccomp_release(ctx)
    return skipped


def self_test() -> dict:
    """Behavioral proof, run in a throwaway child before agent data enters: install the filter,
    then actually attempt each forbidden operation and one permitted one. Returns {name: outcome}."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        results = {}
        try:
            install(os.getpid())
            import socket
            import threading

            def attempt(label, fn):
                try:
                    fn()
                    results[label] = "allowed"
                except PermissionError:
                    results[label] = "EPERM"
                except OSError as exc:
                    results[label] = errno.errorcode.get(exc.errno, "ERR")
                except RuntimeError:
                    results[label] = "refused"

            def child_fork():
                p = os.fork()
                if p == 0:
                    os._exit(0)
                os.waitpid(p, 0)
            attempt("fork", child_fork)
            attempt("thread", lambda: threading.Thread(target=lambda: None).start())
            attempt("socket", lambda: socket.socket())
            attempt("socketpair", lambda: socket.socketpair())
            attempt("kill_other_pid", lambda: os.kill(1, 0))
            attempt("kill_all", lambda: os.kill(-1, 0))
            libc = ctypes.CDLL(None, use_errno=True)

            def ptrace_attach():
                if libc.ptrace(16, 1, 0, 0) == -1:
                    raise OSError(ctypes.get_errno(), "ptrace")
            attempt("ptrace", ptrace_attach)
            attempt("kill_self_signal0", lambda: os.kill(os.getpid(), 0))
            attempt("getpid", lambda: os.getpid())
        except BaseException as exc:  # noqa: BLE001
            results = {"error": type(exc).__name__}
        os.write(w, repr(results).encode())
        os._exit(0)
    os.close(w)
    data = b""
    while True:
        chunk = os.read(r, 4096)
        if not chunk:
            break
        data += chunk
    os.close(r)
    os.waitpid(pid, 0)
    try:
        import ast
        out = ast.literal_eval(data.decode())
        return out if isinstance(out, dict) else {"error": "bad self-test result"}
    except (ValueError, SyntaxError):
        return {"error": "self-test failed"}
