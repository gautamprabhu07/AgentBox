"""--out is written only after it has been validated; traces stay private (0600) and are replaced atomically."""
import argparse
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from agentbox_core import cli
from agentbox_core.errors import RunInterrupted
from agentbox_core.trace import write_json_atomic

from .helpers import SAMPLE_POLICY_YAML, SAMPLE_TASK


class EarlyInterrupt(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = self._t.name
        self.task = os.path.join(self.d, "task.json")
        self.policy = os.path.join(self.d, "policy.yaml")
        with open(self.task, "w") as fh:
            json.dump(SAMPLE_TASK, fh)
        with open(self.policy, "w") as fh:
            fh.write(SAMPLE_POLICY_YAML)
        self.out = os.path.join(self.d, "trace.json")

    def args(self, out=None):
        return argparse.Namespace(task=self.task, policy=self.policy, out=out or self.out)

    def test_an_interrupt_during_output_validation_writes_nothing(self):
        for out in (self.out, self.task):                          # an ordinary path, and one aliasing an input file
            with open(self.task, "rb") as fh:
                before = fh.read()
            with mock.patch.object(cli, "check_output_path", side_effect=RunInterrupted(signal.SIGINT)), \
                    mock.patch.object(cli, "write_json_atomic") as writer:
                code = cli.cmd_run(self.args(out))
            self.assertEqual((code, writer.call_count), (130, 0))   # the fallback emit never ran
            self.assertFalse(os.path.exists(self.out))
            with open(self.task, "rb") as fh:
                self.assertEqual(fh.read(), before)                  # existing inputs untouched

    def test_an_interrupt_after_validation_still_writes_the_stopped_trace(self):
        with mock.patch.object(cli, "load_policy", side_effect=RunInterrupted(signal.SIGTERM)), \
                mock.patch.object(cli, "write_json_atomic") as writer:
            code = cli.cmd_run(self.args())
        self.assertEqual((code, writer.call_count), (130, 1))  # guard saw no real signal
        self.assertEqual(writer.call_args[0][1]["status"], "stopped")
        self.assertEqual(writer.call_args[0][0], self.out)

    def test_refused_aliasing_output_is_still_a_usage_error_without_a_write(self):
        with mock.patch.object(cli, "write_json_atomic") as writer:
            self.assertEqual(cli.cmd_run(self.args(self.policy)), cli.EXIT_USAGE)
        self.assertEqual(writer.call_count, 0)


class PrivateTraceFiles(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        os.chmod(self._t.name, 0o700)
        self.out = os.path.join(self._t.name, "trace.json")

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_the_trace_is_private_whatever_the_umask(self):
        for mask in (0o022, 0o000, 0o077):
            old = os.umask(mask)
            try:
                write_json_atomic(self.out, {"status": "completed"})
            finally:
                os.umask(old)
            self.assertEqual(self.mode(self.out), 0o600, oct(mask))
            os.unlink(self.out)

    def test_replacement_is_atomic_and_leaves_no_temp_file(self):
        write_json_atomic(self.out, {"v": 1})
        first = os.stat(self.out).st_ino
        write_json_atomic(self.out, {"v": 2})
        self.assertNotEqual(os.stat(self.out).st_ino, first)        # a new file was renamed over the old one
        with open(self.out) as fh:
            self.assertEqual(json.load(fh), {"v": 2})
        self.assertEqual(os.listdir(self._t.name), ["trace.json"])
        with self.assertRaises(ValueError):                         # a failure mid-write keeps the old file whole
            write_json_atomic(self.out, {"v": float("nan")})
        with open(self.out) as fh:
            self.assertEqual(json.load(fh), {"v": 2})
        self.assertEqual(os.listdir(self._t.name), ["trace.json"])

    @unittest.skipUnless(shutil.which("git"), "git missing")
    def test_a_private_trace_is_an_ordinary_git_file(self):
        write_json_atomic(self.out, {"status": "completed"})
        env = {"PATH": os.environ["PATH"], "HOME": self._t.name, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        run = lambda *a: subprocess.run(["git", *a], cwd=self._t.name, env=env, capture_output=True, text=True, check=True)
        run("init", "-q")
        run("add", "trace.json")
        self.assertTrue(run("ls-files", "-s").stdout.startswith("100644 "))   # git keeps only the executable bit


if __name__ == "__main__":
    unittest.main()
