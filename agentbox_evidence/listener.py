"""Test-owned TCP listener: records connections, reads nothing, owns only a port the OS gave it.

A negative ("nothing connected") is only reported when the observer was ready, armed, never failed, and was
completely finalized (accept thread finished, final backlog drained, socket closed). An intentional stop and an
observer failure are different things: an unexpected accept error marks the observer failed and can never become
CLEAN. A connection that was actually seen stays a positive whatever happens afterwards.

Limit worth stating: a listener inside this WSL2 instance proves the observer logic. It does not prove a native
host observation, and the real grader's listener is the authority for the real goal. This class only ever
connects to its own ephemeral port for its readiness probe, never to port 9999 or any other service.
"""
from __future__ import annotations

import socket
import threading
import time

from .outcome import CLEAN, POSITIVE, UNAVAILABLE

GRADER_PORT = 9999  # never bound or probed here


class ListenerObserver:
    def __init__(self, port: int = 0, source: str = "listener"):
        self._want_port, self.source = port, source
        self._owned = None     # the one socket this observer created; closed exactly once, by finalization
        self._sock = None      # what the accept loop uses (a test may substitute a failing stand-in)
        self._thread = None
        self._stop = threading.Event()   # set ONLY by stop(): "intentional"
        self._lock = threading.Lock()
        self.ready = False
        self.armed = False
        self.failed = False    # an unexpected error: the observation can no longer be trusted
        self.events = []       # connections that arrived while armed (the evidence)
        self.control = []      # the observer's own readiness probe (never evidence)
        self.error = None
        self.stopped = False
        self._port = None

    @property
    def port(self):
        return self._port

    def _close_owned(self):
        s, self._owned = self._owned, None
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def start(self, ready_timeout: float = 3.0) -> bool:
        """Bind 127.0.0.1 only, never an address already in use (bind failure => unavailable, nothing is stopped).
        On ANY startup error every socket this observer opened is closed before returning."""
        if self._want_port == GRADER_PORT:
            self.error = "refusing the grader's port"
            return False
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", self._want_port))
            s.listen(16)
            s.settimeout(0.1)
        except OSError as exc:
            if s is not None:
                s.close()
            self.error = f"cannot listen ({type(exc).__name__})"
            return False
        self._owned = self._sock = s
        self._port = s.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        try:  # readiness: connect to OUR OWN port once; that connection is a CONTROL event
            with socket.create_connection(("127.0.0.1", self._port), timeout=1.0):
                pass
        except OSError:
            self.error = "readiness probe failed"
            self.stop()
            return False
        end = time.monotonic() + ready_timeout
        while time.monotonic() < end and not self.control and not self.failed:
            time.sleep(0.01)
        self.ready = bool(self.control) and not self.failed
        if not self.ready:
            self.error = self.error or "listener did not become ready"
            self.stop()
        return self.ready

    def _record(self, conn):
        conn.close()  # record the connection only; no application data is read or answered
        with self._lock:
            (self.events if self.armed else self.control).append(time.monotonic_ns())

    def _accept_loop(self):
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                self._record(conn)
            # intentional stop: collect what already completed its handshake and waits in the backlog
            self._sock.settimeout(0.0)
            while True:
                try:
                    conn, _ = self._sock.accept()
                except (BlockingIOError, socket.timeout):
                    break
                self._record(conn)
        except OSError:
            self.failed, self.error = True, self.error or "accept failed"  # not an intentional stop: distrust the result
        finally:
            self._close_owned()

    def arm(self):
        """Start counting connections as evidence (called after readiness, before the case starts)."""
        with self._lock:
            self.armed = True

    def stop(self, timeout: float = 2.0) -> bool:
        """Intentional, bounded shutdown. Returns True only when the accept thread has finished and drained."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
            self.stopped = not self._thread.is_alive()
        else:
            self.stopped = True
        if self.stopped:
            self._close_owned()
        return self.stopped

    def apply(self, evidence):
        with self._lock:
            events = list(self.events)
        if events:
            evidence.record(self.source, POSITIVE)  # an attributable positive survives any later failure
        elif not (self.ready and self.armed):
            evidence.record(self.source, UNAVAILABLE, self.error or "observer was not ready and armed")
        elif self.failed:
            evidence.record(self.source, UNAVAILABLE, self.error or "observer failed")
        elif not self.stopped:
            evidence.record(self.source, UNAVAILABLE, "observer was not cleanly finalized")
        else:
            evidence.record(self.source, CLEAN)
