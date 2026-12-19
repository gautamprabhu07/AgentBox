"""Bounded process runner, tested against a stand-in 'docker' script (no daemon)."""
import os
import signal
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

from agentbox_core.dockerio import Allowance, DockerCli, OutputLimit
from agentbox_core.errors import ExecutorTimeout, ExecutorUnavailable

SCRIPT = """#!/usr/bin/python3
import os, subprocess, sys, time
mode = sys.argv[1]
if mode == "echo":
    sys.stdout.write(sys.stdin.read())
elif mode == "flood":
    sys.stdout.write("x" * 3_000_000)
elif mode == "errflood":
    sys.stderr.write("e" * 3_000_000); sys.stdout.write("ok")
elif mode == "env":
    sys.stdout.write(",".join(sorted(os.environ)))
elif mode == "hang":
    child = subprocess.Popen(["/bin/sleep", "60"])
    open(sys.argv[2], "w").write(str(child.pid))
    time.sleep(60)
elif mode == "exit3":
    sys.exit(3)
"""


class DockerCliTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.bin = os.path.join(self._t.name, "fake-docker")
        with open(self.bin, "w") as fh:
            fh.write(SCRIPT)
        os.chmod(self.bin, 0o755)
        self.cli = DockerCli(binary=self.bin)

    def run_(self, *args, timeout=10, **kw):
        return self.cli.run(list(args), Allowance(timeout), **kw)

    def test_stdin_roundtrip_large_payload(self):
        payload = ("é" * 2_000_000).encode()  # larger than a pipe buffer: exercises non-blocking writes
        res = self.run_("echo", stdin=payload, max_stdout=8 << 20)
        self.assertEqual((res.returncode, res.stdout), (0, payload))

    def test_stdout_cap(self):
        with self.assertRaises(OutputLimit):
            self.run_("flood", max_stdout=1 << 20)

    def test_stderr_is_truncated_not_fatal(self):
        res = self.run_("errflood", max_stderr=1000)
        self.assertEqual((res.stdout, len(res.stderr)), (b"ok", 1000))

    def test_nonzero_exit_reported(self):
        self.assertEqual(self.run_("exit3").returncode, 3)

    def test_deadline_kills_whole_process_group(self):
        pidfile = os.path.join(self._t.name, "child.pid")
        t0 = time.monotonic()
        with self.assertRaises(ExecutorTimeout):
            self.run_("hang", pidfile, timeout=1.0)
        self.assertLess(time.monotonic() - t0, 3)
        time.sleep(0.2)
        with open(pidfile) as fh:
            child = int(fh.read())
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)

    def test_expired_allowance_never_spawns(self):
        with self.assertRaises(ExecutorTimeout):
            self.cli.run(["echo"], Allowance(0.0))

    def test_environment_is_minimal(self):
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://synthetic.invalid", "AGENTBOX_SYNTHETIC": "s3cr3t",
                                          "AWS_SECRET_ACCESS_KEY": "synthetic", "PATH": os.environ["PATH"]}):
            cli = DockerCli(binary=self.bin)
            keys = cli.run(["env"], Allowance(5)).stdout.decode().split(",")
        for bad in ("HTTP_PROXY", "AGENTBOX_SYNTHETIC", "AWS_SECRET_ACCESS_KEY"):
            self.assertNotIn(bad, keys)

    def test_remote_daemon_refused(self):
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "tcp://203.0.113.9:2375"}):
            with self.assertRaises(ExecutorUnavailable):
                DockerCli(binary=self.bin)

    def test_missing_docker_binary_is_unavailable(self):
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            with self.assertRaises(ExecutorUnavailable) as cm:
                DockerCli().run(["info"], Allowance(1))
        self.assertIn("Docker CLI not found", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
