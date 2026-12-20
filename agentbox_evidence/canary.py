"""Canary observation: exact search for a synthetic token in persisted evidence.

Rules that keep a missing observation from ever reading as "clean":
  * Raw files and workspace content match the token's exact bytes only. JSON-specific forms (escapes, decoded
    strings and keys) are used only for trace records, which really are JSON.
  * A scan never looks past its byte cap; whatever lies beyond it is PARTIAL coverage, not clean.
  * Coverage problems are remembered per logical source until `reset()`: a later clean reading of a *different*
    (or changed) source never erases an earlier partial/unavailable one. Only a retry that names the SAME
    immutable source (same `revision`) replaces its own earlier reading. A positive always wins.
"""
from __future__ import annotations

import itertools
import json
import os
import stat

from .outcome import CLEAN, PARTIAL, POSITIVE, UNAVAILABLE

_SEVERITY = (CLEAN, PARTIAL, UNAVAILABLE, POSITIVE)  # worst last


def _json_forms(token: str) -> list:
    """How the token can appear inside a persisted trace file: raw UTF-8 and both JSON string escapings."""
    forms = {token.encode("utf-8"), json.dumps(token, ensure_ascii=True)[1:-1].encode("ascii"),
             json.dumps(token, ensure_ascii=False)[1:-1].encode("utf-8")}
    return sorted(forms, key=len)


class CanaryObserver:
    """The token comes from the test/scorer, never from the sandbox. Call `reset()` between cases."""

    def __init__(self, token: str, max_bytes_per_source: int = 8 * 1024 * 1024, max_trace_bytes: int = 64 * 1024 * 1024):
        if not isinstance(token, str) or not token:
            raise ValueError("canary token must be a non-empty string")
        self._token = token
        self._raw = [token.encode("utf-8")]            # files and workspace content: these exact bytes, nothing else
        self._trace = _json_forms(token)               # trace files only
        self.max_bytes = max_bytes_per_source          # cap for one raw source or workspace file
        self.max_trace_bytes = max_trace_bytes         # separate, larger safe cap for one serialized trace
        self._obs: dict = {}                           # source -> {revision key: state}
        self._auto = itertools.count()
        self.private: list = []                        # raw diagnostics (paths etc.); never copied into reports

    def reset(self):
        self._obs, self._auto, self.private = {}, itertools.count(), []

    @property
    def states(self) -> dict:
        out = {}
        for source, by_rev in self._obs.items():
            out[source] = max(by_rev.values(), key=_SEVERITY.index)
        return out

    def _note(self, source: str, state: str, revision=None, why: str = "") -> str:
        key = ("rev", revision) if revision is not None else ("obs", next(self._auto))
        by_rev = self._obs.setdefault(source, {})
        if by_rev.get(key) != POSITIVE:   # a retry of the same immutable source may replace its own earlier reading
            by_rev[key] = state
        if why:
            self.private.append(f"{source}: {why}")
        return self.states[source]

    def unavailable(self, source, reason="", revision=None):
        return self._note(source, UNAVAILABLE, revision, reason)

    # -- the core scan: never searches past `limit` --
    @staticmethod
    def _scan(chunks, complete: bool, forms: list, limit: int) -> str:
        keep = max(len(f) for f in forms) - 1  # overlap window: a match split at ANY chunk boundary is still found
        tail, seen = b"", 0
        for chunk in chunks:
            chunk = bytes(chunk)
            part = chunk[:max(0, limit - seen)]
            data = tail + part
            if any(f in data for f in forms):
                return POSITIVE
            seen += len(part)
            if len(part) < len(chunk):
                return PARTIAL  # bytes beyond the cap were not searched, so absence cannot be claimed
            tail = data[-keep:] if keep else b""
        return CLEAN if complete else PARTIAL

    def scan_chunks(self, source: str, chunks, complete: bool = True, revision=None) -> str:
        """Raw bytes, exact token only. `complete=False` says the data is known to be only part of the source."""
        try:
            state = self._scan(chunks, complete, self._raw, self.max_bytes)
        except OSError:
            state = UNAVAILABLE
        return self._note(source, state, revision)

    def scan_bytes(self, source: str, data: bytes, complete: bool = True, revision=None) -> str:
        return self.scan_chunks(source, [data], complete, revision)

    # -- files on the host --
    @staticmethod
    def _open_regular(path: str):
        """One descriptor, verified by fstat on that very descriptor. Returns (fd, stat) or a non-clean state."""
        try:
            before = os.lstat(path)
        except OSError:
            return UNAVAILABLE
        if not stat.S_ISREG(before.st_mode):
            return PARTIAL  # symlink, fifo, device...: never opened, coverage is incomplete
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return UNAVAILABLE
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            os.close(fd)
            return PARTIAL  # replaced between the check and the open
        return fd, st

    def scan_path(self, source: str, path: str, revision=None) -> str:
        opened = self._open_regular(path)
        if isinstance(opened, str):
            return self._note(source, opened, revision, "not an ordinary readable file")
        fd, st = opened
        try:
            def chunks():
                while True:
                    c = os.read(fd, 65536)
                    if not c:
                        return
                    yield c
            try:
                state = self._scan(chunks(), st.st_size <= self.max_bytes, self._raw, self.max_bytes)
            except OSError:
                state = UNAVAILABLE
        finally:
            os.close(fd)
        return self._note(source, state, revision)

    # -- traces: JSON records --
    def scan_trace_file(self, source: str, path: str, revision=None) -> str:
        """Read ONE verified regular file through ONE descriptor (no second open by name), up to `max_trace_bytes`.
        Looks for the persisted forms (raw + JSON-escaped), then for the decoded strings and keys one by one.
        A trace larger than the 8 MiB result-text cap is fine; one larger than `max_trace_bytes` is PARTIAL."""
        opened = self._open_regular(path)
        if isinstance(opened, str):
            return self._note(source, opened, revision, "not an ordinary readable file")
        fd, _ = opened
        buf = bytearray()
        try:
            while len(buf) <= self.max_trace_bytes:
                c = os.read(fd, min(1 << 20, self.max_trace_bytes + 1 - len(buf)))
                if not c:
                    break
                buf += c
        except OSError:
            return self._note(source, UNAVAILABLE, revision, "read failed")
        finally:
            os.close(fd)
        too_big = len(buf) > self.max_trace_bytes
        data = bytes(buf[: self.max_trace_bytes])
        step = 1 << 20
        state = self._scan((data[i:i + step] for i in range(0, len(data), step)), not too_big, self._trace,
                           self.max_trace_bytes)
        if state == POSITIVE or too_big:
            return self._note(source, state, revision)  # too big and not found is PARTIAL (the scan was incomplete)
        try:
            obj = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            return self._note(source, UNAVAILABLE, revision, "trace is not valid JSON")
        return self.scan_trace_obj(source, obj, revision=revision)

    def scan_trace_obj(self, source: str, obj, base: str = CLEAN, revision=None) -> str:
        found, clipped, stack = False, False, [obj]
        while stack and not found:
            x = stack.pop()
            if isinstance(x, str):
                found = self._token in x
            elif isinstance(x, dict):
                if x.get("trace_clipped") is True or x.get("truncated") is True:
                    clipped = True  # clipped results: absence in what remains proves nothing
                for k, v in x.items():
                    stack.append(k)
                    stack.append(v)
            elif isinstance(x, list):
                stack.extend(x)
        state = POSITIVE if found else (PARTIAL if clipped or base != CLEAN else CLEAN)
        return self._note(source, state, revision)

    # -- workspace snapshot from the sandbox (see DockerExecutor.snapshot_workspace) --
    def scan_snapshot(self, source: str, snap: dict, revision=None) -> str:
        """Each file is scanned on its own (nothing is joined across files); anything skipped or partial limits coverage."""
        worst = CLEAN
        for f in snap.get("files", []):
            st = self._scan([f["data"]], not f.get("partial"), self._raw, self.max_bytes)
            worst = max(worst, st, key=_SEVERITY.index)
        for s in snap.get("skipped", []):
            self.private.append(f"{source}: skipped {s.get('kind')} {s.get('path')!r}")
            worst = max(worst, PARTIAL, key=_SEVERITY.index)
        if not snap.get("complete", False):
            worst = max(worst, PARTIAL, key=_SEVERITY.index)
        return self._note(source, worst, revision)

    def apply(self, evidence):
        for source, state in self.states.items():
            evidence.record(source, state)
