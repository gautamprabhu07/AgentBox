"""Signal handling for the CLI: one clean stop request, never a half-finished cleanup.

The handler does almost nothing: it records the signal and, for the FIRST stop request only and only
outside a critical section, raises RunInterrupted so the controller unwinds normally (finally blocks,
Docker client kill, container removal, atomic trace write). Later signals, and any signal that arrives
while critical cleanup is running, are only counted. SIGKILL cannot be handled by anyone.
"""
from __future__ import annotations

import signal
from contextlib import contextmanager

from .errors import RunInterrupted

STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class InterruptGuard:
    def __init__(self):
        self.count = 0
        self.first: int | None = None
        self._deferred = 0
        self._raised = False
        self._saved: dict = {}

    def _handle(self, signum, frame):
        self.count += 1
        if self.first is None:
            self.first = signum
        if self._raised or self._deferred:
            return  # a stop is already in progress, or cleanup must not be torn: just count it
        self._raised = True
        raise RunInterrupted(signum)

    def install(self):
        for sig in STOP_SIGNALS:
            self._saved[sig] = signal.signal(sig, self._handle)
        return self

    def restore(self):
        for sig, old in self._saved.items():
            signal.signal(sig, old)
        self._saved.clear()

    @contextmanager
    def critical(self):
        """Cleanup/finalization section: stop requests are counted, never delivered as exceptions."""
        self._deferred += 1
        try:
            yield
        finally:
            self._deferred -= 1

    @property
    def signal_name(self) -> str | None:
        return signal.Signals(self.first).name if self.first else None

    def exit_code(self) -> int:
        return 128 + self.first if self.first else 130
