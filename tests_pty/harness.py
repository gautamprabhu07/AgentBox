"""Linux pseudo-terminal harness. Each session is a fresh session leader with the PTY slave as its
controlling terminal, so signals and job control never touch the developer's own terminal. Every wait has
an absolute deadline and every child is killed (by its own pid) in teardown."""
import os
import pty
import re
import select
import signal
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PtySession:
    def __init__(self, argv, cwd=None, env=None, stdin_data=None, stdout_path=None, limit=120.0):
        self.deadline = time.monotonic() + limit
        self.buf = ""
        self.raw = b""
        self.status = None
        self.pid, self.fd = pty.fork()
        if self.pid == 0:  # child: controlling terminal is the slave side
            try:
                if cwd:
                    os.chdir(cwd)
                if stdin_data is not None:
                    r, w = os.pipe()
                    os.write(w, stdin_data)
                    os.close(w)
                    os.dup2(r, 0)
                if stdout_path:  # keep stdout separate from the terminal so tests can prove it stays clean
                    os.dup2(os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 1)
                os.execve(argv[0], argv, env if env is not None else dict(os.environ))
            finally:
                os._exit(127)

    # ----- reading -----
    def _pump(self, timeout):
        r, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        if not r:
            return True
        try:
            chunk = os.read(self.fd, 65536)
        except OSError:  # EIO: the child side closed
            return False
        if not chunk:
            return False
        self.raw += chunk
        self.buf += chunk.decode("utf-8", "replace")
        return True

    def wait_for(self, pattern, timeout=60.0, start=0):
        """Block until `pattern` appears in output after offset `start`; returns the match. Never waits forever."""
        rx = re.compile(pattern, re.S)
        end = min(time.monotonic() + timeout, self.deadline)
        while True:
            m = rx.search(self.buf, start)
            if m:
                return m
            if time.monotonic() >= end:
                raise TimeoutError(f"pattern {pattern!r} not seen; output tail: {self.buf[-600:]!r}")
            if not self._pump(0.2):
                m = rx.search(self.buf, start)
                if m:
                    return m
                raise EOFError(f"child closed the terminal before {pattern!r}; tail: {self.buf[-600:]!r}")

    def prompts(self):
        return len(re.findall(r"=== AgentBox: approval needed ===", self.buf))

    def next_prompt(self, n, timeout=60.0):
        """Wait for the n-th approval prompt (1-based) to be fully drawn; return its confirmation code."""
        pos = -1
        for _ in range(n):
            m = self.wait_for(r"=== AgentBox: approval needed ===", timeout, start=pos + 1)
            pos = m.start()
        m = self.wait_for(r"yes ([2-9A-Z]{4}) .*?> ", timeout, start=pos)
        return m.group(1)

    # ----- writing / signals -----
    def send(self, text):
        os.write(self.fd, text if isinstance(text, bytes) else text.encode())

    def signal(self, sig):
        os.kill(self.pid, sig)  # only ever our own child

    # ----- finishing -----
    def wait_exit(self, timeout=60.0):
        end = min(time.monotonic() + timeout, self.deadline)
        while self.status is None:
            pid, st = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = st
                break
            if time.monotonic() >= end:
                raise TimeoutError("child did not exit in time; tail: " + repr(self.buf[-400:]))
            self._pump(0.1)
        for _ in range(20):  # drain what is left
            if not self._pump(0.05):
                break
        return os.waitstatus_to_exitcode(self.status)

    def close(self):
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
        try:
            os.close(self.fd)
        except OSError:
            pass
