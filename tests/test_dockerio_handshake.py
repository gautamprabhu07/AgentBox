"""The READY handshake of DockerCli.run against a local stand-in process (no Docker involved).

The stand-in is a tiny script named in place of the docker client; its first argument selects how it behaves."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from agentbox_core import dockerio
from agentbox_core.dockerio import Allowance, DockerCli, Handoff, HelperProtocolError

SCRIPT = r'''#!{py}
import sys, time, os
mode = sys.argv[1]
def out(b):
    os.write(1, b)
if mode == "exact":
    out(b"READY\n"); data = sys.stdin.buffer.read(); out(b'{{"ok": true, "got": %d}}\n' % len(data))
elif mode == "fragments":
    for part in (b"R", b"EA", b"D", b"Y", b"\n"):
        out(part); time.sleep(0.05)
    data = sys.stdin.buffer.read(); out(b'{{"ok": true}}\n')
elif mode == "ready_and_reply_together":
    out(b"READY\n{{\"ok\": true, \"early\": 1}}\n"); data = sys.stdin.buffer.read()
elif mode == "malformed":
    out(b"NOPE!!\n"); time.sleep(5)
elif mode == "malformed_short":
    out(b"X"); time.sleep(5)
elif mode == "partial_eof":
    out(b"REA"); sys.exit(0)
elif mode == "early_exit":
    sys.stderr.write("boom"); sys.exit(3)
elif mode == "ready_then_exit_without_reading":
    out(b"READY\n"); sys.exit(4)
'''


class Handshake(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.fake = os.path.join(self._t.name, "fake-docker")
        with open(self.fake, "w") as fh:
            fh.write(SCRIPT.format(py=sys.executable))
        os.chmod(self.fake, 0o755)
        self.procs = []
        real = subprocess.Popen

        def recording(*a, **k):
            p = real(*a, **k)
            self.procs.append(p)
            return p
        patcher = mock.patch.object(dockerio.subprocess, "Popen", recording)
        patcher.start()
        self.addCleanup(patcher.stop)

    def go(self, mode, payload=b'{"op": "run"}', seconds=5):
        calls, handoff = [], Handoff()

        def late():
            calls.append(1)
            return payload
        try:
            res = DockerCli(binary=self.fake).run([mode], Allowance(seconds), late_stdin=late, handoff=handoff)
            error = None
        except Exception as exc:  # noqa: BLE001 - the tests assert on the type
            res, error = None, exc
        return res, error, len(calls), handoff

    def assertReaped(self):
        self.assertEqual(len(self.procs), 1)
        p = self.procs[0]
        self.assertIsNotNone(p.returncode)                       # waited for: no zombie, no running client
        self.assertTrue(all(s.closed for s in (p.stdin, p.stdout, p.stderr)))

    def test_exact_header_calls_the_request_callback_exactly_once(self):
        res, err, calls, h = self.go("exact")
        self.assertIsNone(err)
        self.assertEqual((calls, h.ready, h.prepared, h.written), (1, True, True, True))
        self.assertEqual(res.stdout, b'{"ok": true, "got": 13}\n')   # READY is stripped; the request really arrived
        self.assertReaped()

    def test_header_arriving_in_fragments_is_accepted_once_complete(self):
        res, err, calls, h = self.go("fragments")
        self.assertIsNone(err)
        self.assertEqual((calls, h.ready, h.written), (1, True, True))
        self.assertEqual(res.stdout, b'{"ok": true}\n')
        self.assertReaped()

    def test_output_after_the_header_in_the_same_read_is_kept(self):
        res, err, calls, _ = self.go("ready_and_reply_together")
        self.assertEqual((calls, res.stdout), (1, b'{"ok": true, "early": 1}\n'))

    def test_a_malformed_header_never_builds_or_sends_a_request(self):
        for mode in ("malformed", "malformed_short"):
            self.procs.clear()
            res, err, calls, h = self.go(mode)
            self.assertIsInstance(err, HelperProtocolError, mode)
            self.assertEqual((calls, h.ready, h.prepared), (0, False, False), mode)
            self.assertReaped()                                  # the still-sleeping client was killed and reaped

    def test_eof_in_the_middle_of_the_header_is_not_ready(self):
        res, err, calls, h = self.go("partial_eof")
        self.assertIsNone(err)
        self.assertEqual((calls, h.ready, res.returncode), (0, False, 0))
        self.assertReaped()

    def test_an_early_nonzero_exit_returns_the_exit_without_a_request(self):
        res, err, calls, h = self.go("early_exit")
        self.assertEqual((calls, h.ready, res.returncode, res.stderr), (0, False, 3, b"boom"))
        self.assertReaped()

    def test_exit_right_after_the_header_means_prepared_but_not_written(self):
        res, err, calls, h = self.go("ready_then_exit_without_reading", payload=b"x" * 4_000_000)
        self.assertEqual((calls, h.ready, h.prepared), (1, True, True))
        self.assertFalse(h.written)                              # the reader is gone: delivery cannot be claimed
        self.assertEqual(res.returncode, 4)
        self.assertReaped()


if __name__ == "__main__":
    unittest.main()
