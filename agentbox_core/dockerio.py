"""Bounded Docker client invocation. The only module that spawns processes.

shell=False, minimal environment, own process group, hard output caps, and a
hard deadline. Killing the client does not stop container work; callers rely on
`docker rm -f` of their own container for that.
"""
from __future__ import annotations

import os
import selectors
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass

from .errors import ExecutorTimeout, ExecutorUnavailable

# Only what the client needs to reach a local daemon. Proxy variables and every
# other host variable are deliberately not forwarded.
_ENV_ALLOW = ("PATH", "HOME", "USER", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR")


READY = b"READY\n"


class OutputLimit(Exception):
    pass


class HelperProtocolError(Exception):
    """The helper's first output was not the exact READY header: nothing was sent to it."""


@dataclass
class Handoff:
    """What happened at the READY handshake, filled in by DockerCli.run (a fake may fill it the same way).
    ready: the exact header arrived. prepared: the request callback ran and returned bytes (the request may now
    be on its way). written: every request byte was handed to the pipe."""
    ready: bool = False
    prepared: bool = False
    written: bool = False


@dataclass(frozen=True)
class DockerResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class Allowance:
    """One shared time allowance spent across several subprocesses."""

    def __init__(self, seconds: float, clock=time.monotonic):
        self._clock = clock
        self._deadline = clock() + max(0.0, seconds)

    def remaining(self) -> float:
        return max(0.0, self._deadline - self._clock())

    def require(self) -> float:
        left = self.remaining()
        if left <= 0:
            raise ExecutorTimeout("time allowance exhausted")
        return left


class DockerCli:
    def __init__(self, binary: str | None = None):
        self._binary = binary
        self._env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
        host = self._env.get("DOCKER_HOST", "")
        if host and not host.startswith("unix://"):
            raise ExecutorUnavailable("only a local Docker daemon (unix socket) is supported")

    def _bin(self) -> str:
        if self._binary:
            return self._binary
        found = shutil.which("docker", path=self._env.get("PATH"))
        if not found:
            raise ExecutorUnavailable("Docker CLI not found; install Docker and run ./setup.sh")
        return found

    def run(self, args, allowance: Allowance, stdin: bytes | None = None,
            max_stdout: int = 1 << 20, max_stderr: int = 1 << 16, late_stdin=None, handoff=None) -> DockerResult:
        """`late_stdin`, if given, is a callable: the request is built and sent only once the helper has printed
        READY (it is called at that moment, so the caller can compute a deadline-relative budget). It may return
        None to send nothing (stdin is closed; the helper answers 'malformed request'). The callback runs only after
        the exact READY header, and at most once. A different header raises HelperProtocolError; EOF or an early exit
        before READY just returns the result without ever calling it. `handoff` (optional) records how far it got."""
        handoff = handoff if handoff is not None else Handoff()
        if late_stdin is not None:
            stdin = b""
        timeout = allowance.require()
        deadline = time.monotonic() + timeout
        proc = subprocess.Popen(
            [self._bin(), *args], shell=False, env=self._env, close_fds=True, start_new_session=True,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        out, err = bytearray(), bytearray()
        sel = selectors.DefaultSelector()
        try:
            for stream, name in ((proc.stdout, "out"), (proc.stderr, "err")):
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, name)
            view, sent = memoryview(stdin or b""), 0
            waiting_ready = late_stdin is not None
            broken = False
            if stdin is not None:
                os.set_blocking(proc.stdin.fileno(), False)
                if view:
                    sel.register(proc.stdin, selectors.EVENT_WRITE, "in")
                elif not waiting_ready:
                    proc.stdin.close()
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise ExecutorTimeout("docker call exceeded its time allowance")
                for key, _ in sel.select(min(left, 0.25)):
                    if key.data == "in":
                        try:
                            sent += os.write(key.fileobj.fileno(), view[sent:sent + 65536])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:  # the reader is gone: the request was NOT fully delivered
                            sent, broken = len(view), True
                        if sent >= len(view):
                            handoff.written = handoff.prepared and not broken
                            sel.unregister(key.fileobj)
                            key.fileobj.close()
                        continue
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if key.data == "out":
                        out += chunk
                        if len(out) > max_stdout:
                            raise OutputLimit("docker stdout exceeded its limit")
                        if waiting_ready:
                            head = bytes(out[: len(READY)])
                            if not READY.startswith(head):  # wrong bytes: fail now, before building any request
                                raise HelperProtocolError("sandbox helper did not start with the READY header")
                            if len(head) == len(READY):  # complete (possibly arriving in fragments): now, exactly once
                                waiting_ready = False
                                handoff.ready = True
                                del out[: len(READY)]
                                payload = late_stdin()
                                if payload:
                                    handoff.prepared = True
                                    view, sent = memoryview(payload), 0
                                    sel.register(proc.stdin, selectors.EVENT_WRITE, "in")
                                else:
                                    proc.stdin.close()
                    elif len(err) < max_stderr:  # diagnostics: keep the head, drop the rest
                        err += chunk[: max_stderr - len(err)]
            proc.wait(timeout=max(0.05, deadline - time.monotonic()))
            return DockerResult(proc.returncode, bytes(out), bytes(err))
        except subprocess.TimeoutExpired:
            raise ExecutorTimeout("docker call exceeded its time allowance") from None
        finally:
            sel.close()
            pending = None
            while proc.poll() is None:  # a stop request must never leave a Docker client running
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                except BaseException as exc:  # noqa: BLE001 - retry the kill, re-raise afterwards
                    pending = pending or exc
                    continue
                try:
                    proc.wait()
                except BaseException as exc:  # noqa: BLE001
                    pending = pending or exc
            for s in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if s:
                        s.close()
                except OSError:
                    pass
