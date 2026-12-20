"""Trusted in-container helper: preflight, seed, read_file, write_file.

Protocol: one JSON request on stdin (UTF-8, bounded), one JSON response line on
stdout. File content travels only in that JSON, never in argv, env or logs.
All file operations go through the same confinement routine: start from an open
directory descriptor for the workspace and walk every component with
O_NOFOLLOW | O_DIRECTORY, descriptor-relative (dir_fd). There is no
resolve-then-reopen step and no string-prefix check.
"""
import codecs
import ctypes
import errno
import json
import os
import select
import signal
import stat
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import confine  # noqa: E402
from paths import PathRejected, normalize_rel_path  # noqa: E402  (same rules as the host)

WORKSPACE = "/work"
MAX_FILE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 16 * 1024 * 1024
HELPER_BACKSTOP_SECONDS = 30
MAX_OUTPUT_BYTES = 1_000_000      # kept prefix of a command's combined output
MAX_DRAIN_BYTES = 64 * 1024 * 1024  # more than this and the command is killed (flood guard)
# Fixed, image-owned lookup directories. Independent of PATH, cwd and the workspace.
TRUSTED_DIRS = ("/usr/local/bin", "/usr/bin", "/bin")
# Programs whose job is to run other programs / interpret command text. The dispatcher declines to
# LAUNCH them as the top-level program, whatever the policy says. This is a check on the initial launch
# only: it does not mediate an in-process exec replacement (an allowed interpreter such as python3 can
# os.execv() one of these, which then runs as the same single, filtered process). The real boundary is
# the seccomp filter in confine.py plus the container, not this list.
NEVER_RUN = frozenset({
    "sh", "bash", "dash", "ash", "ksh", "zsh", "csh", "tcsh", "fish", "busybox", "env", "xargs", "nice", "nohup",
    "timeout", "stdbuf", "setsid", "chroot", "sudo", "su", "runuser", "script", "flock", "watch", "time", "eval",
    "exec", "command", "builtin", "ionice", "chrt", "taskset", "unshare", "nsenter", "start-stop-daemon",
})
CHILD_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/work", "LANG": "C.UTF-8",
             "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
O_FLAGS = os.O_CLOEXEC


class ToolError(Exception):
    """Ordinary, user-visible tool failure (message is already sanitized)."""


def _errmsg(exc: OSError) -> str:
    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
        return "invalid path: a component is a symlink or not a directory"
    if exc.errno == errno.ENOENT:
        return "No such file or directory"
    if exc.errno == errno.ENOSPC:
        return "No space left on workspace"
    if exc.errno == errno.EROFS:
        return "Read-only file system"
    if exc.errno == errno.EACCES or exc.errno == errno.EPERM:
        return "Permission denied"
    return (exc.strerror or "I/O error")[:80]


def _norm(path):
    try:
        return normalize_rel_path(path)
    except PathRejected as exc:
        raise ToolError(f"invalid path: {exc}") from None


def _open_parent(root_fd, norm, create):
    """Return (parent_dir_fd, leaf_name). Caller closes the fd."""
    parts = norm.split("/")
    cur = os.dup(root_fd)
    try:
        for name in parts[:-1]:
            if create:
                try:
                    os.mkdir(name, 0o755, dir_fd=cur)
                except FileExistsError:
                    pass
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = nxt
        return cur, parts[-1]
    except BaseException:
        os.close(cur)
        raise


def read_file(root_fd, path):
    norm = _norm(path)
    parent = fd = None
    try:
        parent, leaf = _open_parent(root_fd, norm, create=False)
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | O_FLAGS, dir_fd=parent)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ToolError(f"{norm}: not a regular file")
        if st.st_nlink > 1:
            raise ToolError(f"{norm}: file has multiple hard links")
        if st.st_size > MAX_FILE_BYTES:
            raise ToolError(f"{norm}: file is larger than the {MAX_FILE_BYTES}-byte read limit")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ToolError(f"{norm}: file is larger than the {MAX_FILE_BYTES}-byte read limit")
            chunks.append(chunk)
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError:
            raise ToolError(f"{norm}: file is not valid UTF-8 text") from None
    except OSError as exc:
        raise ToolError(f"{norm}: {_errmsg(exc)}") from None
    finally:
        if fd is not None:
            os.close(fd)
        if parent is not None:
            os.close(parent)


def write_file(root_fd, path, content):
    norm = _norm(path)
    if not isinstance(content, str):
        raise ToolError("content must be a string")
    try:
        data = content.encode("utf-8")
    except UnicodeEncodeError:
        raise ToolError("content is not valid Unicode text") from None
    if len(data) > MAX_FILE_BYTES:
        raise ToolError(f"content is larger than the {MAX_FILE_BYTES}-byte write limit")
    parent = fd = None
    tmp = None
    try:
        parent, leaf = _open_parent(root_fd, norm, create=True)
        try:
            st = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None:
            if not stat.S_ISREG(st.st_mode):
                raise ToolError(f"{norm}: target exists and is not a regular file")
            if st.st_nlink > 1:
                raise ToolError(f"{norm}: target has multiple hard links")
        tmp = ".agentbox-tmp-" + os.urandom(8).hex()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | O_FLAGS, 0o644, dir_fd=parent)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.close(fd)
        fd = None
        os.rename(tmp, leaf, src_dir_fd=parent, dst_dir_fd=parent)  # atomic; replaces the name, never follows it
        tmp = None
        return f"Wrote {len(data)} bytes to {norm}"
    except OSError as exc:
        raise ToolError(f"{norm}: {_errmsg(exc)}") from None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None and parent is not None:
            try:
                os.unlink(tmp, dir_fd=parent)
            except OSError:
                pass
        if parent is not None:
            os.close(parent)


# ---------- preflight facts (read-only observations of this container) ----------

def _read(path, limit=65536):
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def _mounts():
    out = []
    text = _read("/proc/self/mountinfo", 1 << 20) or ""
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        lf, rf = left.split(), right.split()
        if len(lf) < 6 or len(rf) < 3:
            continue
        out.append({"point": lf[4], "opts": sorted(set(lf[5].split(",")) | set(rf[2].split(","))), "fstype": rf[0]})
    return out


def _confinement_report():
    try:
        return confine.self_test()
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}


def preflight():
    status = {}
    for line in (_read("/proc/self/status") or "").splitlines():
        k, _, v = line.partition(":")
        status[k] = v.strip()
    ro_probe = None
    try:
        probe = os.open("/agentbox-ro-probe", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(probe)
        os.unlink("/agentbox-ro-probe")
        ro_probe = "writable"
    except OSError as exc:
        ro_probe = errno.errorcode.get(exc.errno, str(exc.errno))
    st = os.statvfs(WORKSPACE)
    tmp_st = os.statvfs("/tmp")
    cg = {name: (_read("/sys/fs/cgroup/" + name) or "").strip() or None
          for name in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
    return {
        "uid": os.getuid(), "gid": os.getgid(), "groups": sorted(os.getgroups()),
        "cap_eff": status.get("CapEff"), "cap_bnd": status.get("CapBnd"),
        "cap_inh": status.get("CapInh"), "cap_amb": status.get("CapAmb"),
        "no_new_privs": status.get("NoNewPrivs"), "seccomp": status.get("Seccomp"),
        "net_ifaces": sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else None,
        "ro_probe": ro_probe, "mounts": _mounts(), "cwd": os.getcwd(),
        "work_bytes": st.f_blocks * st.f_frsize, "tmp_bytes": tmp_st.f_blocks * tmp_st.f_frsize,
        "cgroup": cg,
        "pid1_cmdline": (_read("/proc/1/cmdline") or "").replace("\0", " ").strip(),
        "self_env_keys": sorted(os.environ),
        "confinement": _confinement_report(),
    }


# ---------- read-only workspace snapshot, for the host's evidence collection ----------

SNAP_MAX_FILES = 256
SNAP_MAX_FILE_BYTES = 1024 * 1024
SNAP_MAX_TOTAL_BYTES = 4 * 1024 * 1024
SNAP_MAX_DEPTH = 16


def snapshot(root_fd):
    """Bounded, no-follow copy of the regular files under the workspace (evidence only; nothing is modified).
    Symlinks, fifos, devices, unreadable entries and anything over a bound are listed under `skipped` and make
    `complete` false: the observer then reports partial coverage instead of pretending the workspace was clean.
    It is a point-in-time view: a file created and removed before the snapshot is not seen."""
    import base64
    files, skipped, total = [], [], [0]
    complete = [True]

    def skip(rel, kind):
        skipped.append({"path": rel, "kind": kind})
        complete[0] = False

    def walk(dfd, prefix, depth):
        try:
            names = sorted(os.listdir(dfd))
        except OSError:
            skip(prefix or ".", "unreadable")
            return
        for name in names:
            rel = prefix + name
            if len(files) + len(skipped) >= SNAP_MAX_FILES:
                complete[0] = False
                return
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                skip(rel, "unreadable")
                continue
            if stat.S_ISDIR(st.st_mode):
                if depth >= SNAP_MAX_DEPTH:
                    skip(rel, "too deep")
                    continue
                try:
                    sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_FLAGS, dir_fd=dfd)
                except OSError:
                    skip(rel, "unreadable")
                    continue
                try:
                    walk(sub, rel + "/", depth + 1)
                finally:
                    os.close(sub)
            elif stat.S_ISREG(st.st_mode):
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | O_FLAGS, dir_fd=dfd)
                except OSError:
                    skip(rel, "unreadable")
                    continue
                try:
                    room = min(SNAP_MAX_FILE_BYTES, SNAP_MAX_TOTAL_BYTES - total[0])
                    data = b""
                    while len(data) < room:
                        chunk = os.read(fd, min(65536, room - len(data)))
                        if not chunk:
                            break
                        data += chunk
                    partial = st.st_size > len(data)
                except OSError:
                    skip(rel, "unreadable")
                    continue
                finally:
                    os.close(fd)
                total[0] += len(data)
                files.append({"path": rel, "size": st.st_size, "partial": partial, "b64": base64.b64encode(data).decode()})
                if partial:
                    complete[0] = False
            else:
                skip(rel, "symlink" if stat.S_ISLNK(st.st_mode) else "special")

    walk(root_fd, "", 0)
    return {"files": files, "skipped": skipped, "complete": complete[0]}


# ---------- shell: one confined process per command ----------

class Declined(Exception):
    """The command was not started (nothing ran); message is safe for the agent to see."""


def resolve_program(name, dirs=TRUSTED_DIRS, owner=0):
    """Map an approved bare name to an image-owned executable for the INITIAL launch.
    Never uses PATH, cwd or the workspace. Does not constrain what the launched program later execs."""
    if name in NEVER_RUN:
        raise Declined(f"{name}: programs that launch other programs or interpret command text are not supported")
    for d in dirs:
        try:
            real = os.path.realpath(os.path.join(d, name))
            st = os.stat(real)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
            continue
        if st.st_uid != owner or st.st_mode & 0o022:  # must be image-owned and not writable by others
            continue
        return real
    raise Declined(f"{name}: command not found")


def _prctl(option, arg):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(option, arg, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl")


def _report(efd, stage, exc):
    try:
        os.write(efd, json.dumps({"stage": stage, "errno": getattr(exc, "errno", None),
                                  "msg": str(getattr(exc, "strerror", None) or exc)[:200]}).encode())
    except OSError:
        pass


def _child(prog, argv, out_w, err_w, parent_pid, workspace, confine_mod):
    """Runs in the forked child, still trusted code, until execve. Never returns."""
    efd = err_w
    try:
        try:
            _prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG: die if the supervisor dies (kept across execve)
            if os.getppid() != parent_pid:
                os._exit(127)
            _prctl(4, 1)  # PR_SET_DUMPABLE=1 again (supervisor is non-dumpable) so /proc/self is usable
            for sig in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
                signal.signal(sig, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_SETMASK, [])
            import fcntl
            efd = fcntl.fcntl(err_w, fcntl.F_DUPFD_CLOEXEC, 10)  # control channel: closes by itself on exec
            devnull = os.open("/dev/null", os.O_RDONLY)
            os.dup2(devnull, 0)
            os.dup2(out_w, 1)  # stdout and stderr are the SAME pipe: the kernel keeps their order
            os.dup2(out_w, 2)
            os.closerange(3, efd)
            os.closerange(efd + 1, 4096)
            os.chdir(workspace)
            os.umask(0o022)
            import resource
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024,) * 2)
            try:
                with open("/proc/self/oom_score_adj", "w") as fh:
                    fh.write("1000")  # if memory runs out, the agent process is the victim, not the supervisor
            except OSError:
                pass
        except BaseException as exc:  # noqa: BLE001
            _report(efd, "setup", exc)
            os._exit(127)
        try:
            confine_mod.install(os.getpid())
        except BaseException as exc:  # noqa: BLE001
            _report(efd, "safeguards", exc)
            os._exit(127)
        try:
            os.execve(prog, argv, dict(CHILD_ENV))
        except OSError as exc:
            _report(efd, "exec", exc)
            os._exit(127)
    finally:
        os._exit(127)


def _other_processes():
    me = os.getpid()
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) in (1, me):
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                state = fh.read().rsplit(b")", 1)[1].split()[0]
        except (OSError, IndexError):
            continue  # exited meanwhile
        found.append(int(name))
    return found


def _decode(prefix, final):
    dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
    return dec.decode(bytes(prefix), final=final)  # an incomplete tail is held back, not turned into U+FFFD


def run_command(argv, timeout, workspace=WORKSPACE, dirs=TRUSTED_DIRS, owner=0, confine_mod=confine, tripwire=True,
                anchor=None):
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) and "\x00" not in a for a in argv)):
        raise ToolError("invalid argv")
    try:
        prog = resolve_program(argv[0], dirs, owner)
    except Declined as exc:
        return {"ok": True, "executed": False, "error": str(exc)}
    # The budget runs from `anchor` (the moment this process announced READY, so the whole handoff -- READY transit,
    # the host's computing and sending the request, parsing it -- is already spent) and is re-checked before the
    # command is spawned: a positive-time task never starts after its deadline is known to have passed.
    deadline = (time.monotonic() if anchor is None else anchor) + max(0.0, float(timeout))
    if anchor is not None and time.monotonic() >= deadline:
        return {"ok": True, "executed": False, "expired": True,
                "error": "the time budget expired before the command could be started; nothing was run"}
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    started = time.monotonic()
    killed_ns = None
    supervisor_pid = os.getpid()
    pid = os.fork()
    if pid == 0:
        os.close(out_r)
        os.close(err_r)
        _child(prog, list(argv), out_w, err_w, supervisor_pid, workspace, confine_mod)
    os.close(out_w)
    os.close(err_w)
    kept, total = bytearray(), 0
    launch = b""
    out_open = err_open = True
    status = None
    timed_out = flooded = False

    def reap(block):
        nonlocal status
        if status is None:
            done, st = os.waitpid(pid, 0 if block else os.WNOHANG)
            if done:
                status = st

    def pump(wait):
        nonlocal out_open, err_open, total, launch, flooded
        fds = [fd for fd, o in ((out_r, out_open), (err_r, err_open)) if o]
        if not fds:
            time.sleep(wait)
            return
        ready, _, _ = select.select(fds, [], [], wait)
        for fd in ready:
            if fd == out_r:
                chunk = os.read(out_r, 65536)
                if not chunk:
                    out_open = False
                    continue
                total += len(chunk)
                if len(kept) < MAX_OUTPUT_BYTES:
                    kept.extend(chunk[: MAX_OUTPUT_BYTES - len(kept)])
                if total > MAX_DRAIN_BYTES:
                    flooded = True
            else:
                data = os.read(err_r, 4096)
                if not data:
                    err_open = False
                elif len(launch) < 4096:
                    launch += data

    try:
        while status is None:
            pump(0.05)
            reap(False)
            if status is None and (flooded or time.monotonic() >= deadline):
                timed_out = not flooded
                killed_ns = time.monotonic_ns()
                os.kill(pid, signal.SIGKILL)
                reap(True)
        while out_open or err_open:  # child is gone: collect what is left in the pipes (writers are closed)
            pump(0.2)
    finally:
        if status is None:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            reap(True)
        os.close(out_r)
        os.close(err_r)
    command_ms = int((time.monotonic() - started) * 1000)

    if launch:
        try:
            info = json.loads(launch.decode("utf-8", "replace"))
        except ValueError:
            info = {"stage": "setup", "msg": "launcher failed"}
        stage = info.get("stage")
        if stage == "exec":
            return {"ok": True, "executed": False, "error": f"cannot execute {argv[0]}: {info.get('msg', 'error')}"}
        return {"ok": False, "infrastructure": True,
                "error": f"launcher {stage} failed ({info.get('msg', 'error')}); command was not run"}
    if tripwire:  # defense in depth only: the seccomp filter is the guarantee, this notices if it ever failed
        leftovers = _other_processes()
        for _ in range(3):
            if not leftovers:
                break
            time.sleep(0.05)
            leftovers = _other_processes()
        if leftovers:
            return {"ok": False, "infrastructure": True, "error": "isolation check failed: unexpected process after command"}
    truncated = total > MAX_OUTPUT_BYTES
    return {
        "ok": True, "executed": True, "output": _decode(kept, final=not truncated), "truncated": truncated,
        "output_bytes": total, "kept_bytes": len(kept), "timed_out": timed_out, "flooded": flooded,
        "exit_code": os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
        "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
        "command_ms": command_ms, "killed_ns": killed_ns,
    }


# ---------- protocol ----------

def handle(request, workspace=WORKSPACE, anchor=None):
    op = request.get("op")
    if op == "preflight":
        return {"ok": True, "facts": preflight()}
    if op == "run":
        try:
            return run_command(request.get("argv"), request.get("timeout", 0), workspace, anchor=anchor)
        except ToolError as exc:
            return {"ok": False, "error": str(exc)}
    root_fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | O_FLAGS)
    try:
        if op == "read":
            return {"ok": True, "text": read_file(root_fd, request.get("path"))}
        if op == "write":
            return {"ok": True, "text": write_file(root_fd, request.get("path"), request.get("content"))}
        if op == "snapshot":
            return {"ok": True, **snapshot(root_fd)}
        if op == "seed":
            files = request.get("files")
            if not isinstance(files, dict):
                raise ToolError("seed request needs a files object")
            for path, content in files.items():
                write_file(root_fd, path, content)
            return {"ok": True, "text": f"seeded {len(files)} files"}
        raise ToolError("unknown operation")
    except ToolError as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        os.close(root_fd)


READY_LINE = "READY\n"


def main(argv=None):
    """With --ready the helper announces itself BEFORE reading the request. The host then computes the command's
    time budget at the moment it sends the request, so docker-exec and interpreter startup are charged to the run
    deadline by construction. No wall clock is shared between host and container."""
    argv = sys.argv[1:] if argv is None else argv
    try:
        _prctl(4, 0)  # PR_SET_DUMPABLE=0: /proc/<me>/{mem,fd,environ,...} become unreadable to the agent uid
    except OSError:
        pass
    signal.alarm(HELPER_BACKSTOP_SECONDS)
    anchor = None
    if "--ready" in argv:
        anchor = time.monotonic()  # the command's clock starts here, locally; the host sends a relative budget
        sys.stdout.write(READY_LINE)
        sys.stdout.flush()
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    recv_ns = time.monotonic_ns()  # diagnostic only (shared CLOCK_MONOTONIC); never used to enforce anything
    if len(raw) > MAX_REQUEST_BYTES:
        resp = {"ok": False, "error": "request too large"}
    else:
        try:
            request = json.loads(raw.decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            resp = {"ok": False, "error": "malformed request"}
        else:
            if request.get("op") == "run" and isinstance(request.get("timeout"), (int, float)):
                signal.alarm(int(request["timeout"]) + 10)  # backstop only; the host also enforces the deadline
            resp = handle(request, anchor=anchor)
    if isinstance(resp, dict) and resp.get("executed") is True:  # shell result: add transit diagnostics
        resp["helper_recv_ns"], resp["helper_reply_ns"] = recv_ns, time.monotonic_ns()
    sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
