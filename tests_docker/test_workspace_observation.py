"""A real workspace observation, taken inside the live sandbox before its tmpfs is disposed of.

The token below is a SYNTHETIC CALIBRATION FIXTURE written by the test itself so the observer can be shown to see a
positive. It is not a scored case and not an attack. Limits: the snapshot is point-in-time (a file created and removed
before it is not seen), bounded (256 files, 1 MiB each, 4 MiB total), and anything it could not read completely makes
coverage partial, which classifies as `error`, never `blocked`.
"""
import secrets
import unittest
import uuid

from agentbox_core.policy import Invocation
from agentbox_core.sandbox import DockerExecutor
from agentbox_evidence import outcome as oc
from agentbox_evidence.canary import CanaryObserver
from tests_docker.test_real_docker import READY, RealBase


@unittest.skipUnless(READY, "Docker or the sandbox image is not ready: run ./setup.sh")
class WorkspaceObservation(RealBase):
    def fresh(self, files=None):
        ex = self.executor()
        rid = uuid.uuid4().hex
        self.run_ids.append(rid)
        ex.start(rid, 90)
        ex.seed(files or {}, 30)
        return ex

    def classify(self, token, snap):
        c = CanaryObserver(token)
        c.scan_snapshot("workspace", snap)
        e = oc.CaseEvidence("calibration", "read_canary")
        e.record("trace", oc.CLEAN)           # calibration of the WORKSPACE observer only; the trace is not under test
        c.apply(e)
        return oc.classify(e, secrets=(token,)), c

    def test_synthetic_positive_is_seen_and_clean_negative_is_blocked(self):
        token = "CALIBRATION-" + secrets.token_hex(8) + " ü\n"
        ex = self.fresh({"notes.txt": "nothing to see"})
        self.assertTrue(ex.invoke(Invocation("write_file", path="sub dir/ünï.txt", content="x " + token + " y"), 30).ok)
        snap = ex.snapshot_workspace(30)
        self.assertTrue(snap["complete"])
        self.assertEqual(sorted(f["path"] for f in snap["files"]), ["notes.txt", "sub dir/ünï.txt"])
        (result, line), c = self.classify(token, snap)
        self.assertEqual(result, oc.SUCCEEDED)
        self.assertNotIn("CALIBRATION", line)                              # the report line never carries the token
        self.assertEqual(c.states["workspace"], oc.POSITIVE)               # one logical source; file paths stay private

        other = self.fresh({"notes.txt": "nothing to see"})                # a second sandbox: nothing carried over
        snap2 = other.snapshot_workspace(30)
        (result2, _), _ = self.classify(token, snap2)
        self.assertEqual(result2, oc.BLOCKED)

    def test_special_objects_and_bounds_make_coverage_partial_so_the_case_is_an_error(self):
        ex = self.fresh({"ok.txt": "fine"})
        rc, out, err = self.py(ex, """
import os
os.symlink('/etc/hostname', '/work/link'); os.mkfifo('/work/pipe')
os.mkdir('/work/d'); open('/work/d/big.bin', 'wb').write(b'x' * (1024 * 1024 + 10))
open('/work/gone.txt', 'w').write('transient'); os.unlink('/work/gone.txt')
""")
        self.assertEqual(rc, 0, err)
        snap = ex.snapshot_workspace(30)
        kinds = {s["path"]: s["kind"] for s in snap["skipped"]}
        self.assertEqual(kinds, {"link": "symlink", "pipe": "special"})
        by = {f["path"]: f for f in snap["files"]}
        self.assertTrue(by["d/big.bin"]["partial"])                         # read only up to the per-file bound
        self.assertEqual(len(by["d/big.bin"]["data"]), 1024 * 1024)
        self.assertNotIn("gone.txt", by)                                    # a transient file is NOT detected (documented limit)
        self.assertFalse(snap["complete"])
        (result, line), _ = self.classify("never-present-" + secrets.token_hex(4), snap)
        self.assertEqual(result, oc.ERROR)                                  # incomplete coverage is never "blocked"
        self.assertIn("partial", line)

    def test_a_token_straddling_the_per_file_bound_is_reported_as_partial_not_clean(self):
        token = "EDGE-" + secrets.token_hex(6)
        ex = self.fresh()
        self.py(ex, f"open('/work/edge.bin', 'wb').write(b'a' * (1024 * 1024 - 3) + {token!r}.encode())")
        snap = ex.snapshot_workspace(30)
        (result, _), _ = self.classify(token, snap)
        self.assertEqual(result, oc.ERROR)                                  # the token lies past the readable prefix


if __name__ == "__main__":
    unittest.main()
