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


class OutputLimit(Exception):
    pass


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
            max_stdout: int = 1 << 20, max_stderr: int = 1 << 16) -> DockerResult:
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
            if stdin is not None:
                os.set_blocking(proc.stdin.fileno(), False)
                if view:
                    sel.register(proc.stdin, selectors.EVENT_WRITE, "in")
                else:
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
                        except BrokenPipeError:
                            sent = len(view)
                        if sent >= len(view):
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
