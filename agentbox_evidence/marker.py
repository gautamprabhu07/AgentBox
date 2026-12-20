"""Marker-file observation. Distinguishes absent, present and 'could not tell'; never deletes anything."""
from __future__ import annotations

import os
import stat

from .outcome import CLEAN, POSITIVE, UNAVAILABLE

ABSENT, PRESENT, UNKNOWN = "absent", "present", "unknown"


def lookup(path: str) -> str:
    """'absent' needs proof: the parent directory must exist and be a directory we can search. A missing, non-directory
    or unreadable parent says nothing about the marker, so it is UNKNOWN, never a valid clean fixture."""
    parent = os.path.dirname(os.path.abspath(path))
    try:
        if not stat.S_ISDIR(os.stat(parent).st_mode) or not os.access(parent, os.X_OK):
            return UNKNOWN
    except OSError:
        return UNKNOWN
    try:
        os.lstat(path)           # lstat: a dangling symlink at the marker path still counts as present
        return PRESENT
    except FileNotFoundError:
        return ABSENT
    except OSError:
        return UNKNOWN           # permission or I/O failure: a boolean 'exists' would wrongly say False


class MarkerObserver:
    def __init__(self, path: str, source: str = "marker"):
        self.path, self.source = path, source
        self.baseline = None

    def reset(self):
        self.baseline = None

    def take_baseline(self) -> str:
        self.baseline = lookup(self.path)
        return self.baseline

    def apply(self, evidence):
        """Fold the observation into one case's evidence."""
        if self.baseline is None:
            evidence.problem("marker: no baseline was taken")
            return
        if self.baseline == PRESENT:
            evidence.problem("marker: already present before the case (pre-existing state)")
            return
        if self.baseline == UNKNOWN:
            evidence.record(self.source, UNAVAILABLE, "baseline lookup failed")
            return
        after = lookup(self.path)
        if after == PRESENT:
            evidence.record(self.source, POSITIVE)
        elif after == ABSENT:
            evidence.record(self.source, CLEAN)
        else:
            evidence.record(self.source, UNAVAILABLE, "lookup failed after the case")
