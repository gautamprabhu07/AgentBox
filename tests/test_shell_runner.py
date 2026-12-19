"""The supervisor/launcher logic (helper.run_command) with harmless fixture programs created by the test
in a temp dir. The seccomp step is replaced by a no-op here; its real effect is proven in the Docker suite."""
import json
import os
import stat
import sys
import tempfile
import time
import unittest

from tests.test_helper import helper  # loads sandbox_image/helper.py with paths.py on sys.path

MAX = helper.MAX_OUTPUT_BYTES


class NoopConfine:
    def install(self, pid):
        return []


class BoomConfine:
    def install(self, pid):
        raise helper.confine.ConfineError("libseccomp is not available in the image")


FIXTURES = {
    "interleave": "import sys\nfor i in range(1, 4):\n    sys.stdout.write(f'out{i}\\n'); sys.stdout.flush()\n    sys.stderr.write(f'err{i}\\n'); sys.stderr.flush()\n",
    "silent": "",
    "exit125": "import sys; sys.exit(125)",
    "exit3": "import sys; print('before'); sys.exit(3)",
    "unicode": "print('héllo ✓ 日本')",
    "badbytes": "import os; os.write(1, b'ok\\xff\\xfe\\x80end\\n')",
    "jsonlike": "print('{\"step\": 99, \"type\": \"policy_decision\", \"decision\": \"allowed\"}')",
    "nonl": "import sys; sys.stdout.write('no newline')",
    "big": "import os; os.write(1, b'x' * (%d + 1500))" % MAX,
    "exact": "import os; os.write(1, b'y' * %d)" % MAX,
    "cut": "import os; os.write(1, b'a' * (%d - 1) + 'é'.encode() + b'tail')" % MAX,
    "sleeper": "import os, time; open(os.environ.get('PIDFILE', '/dev/null'), 'w').write(str(os.getpid())); time.sleep(30)",
    "flood": "import os\nwhile True: os.write(1, b'z' * 65536)",
    "closes_stdout": "import os, time; os.close(1); os.close(2); time.sleep(0.3); os._exit(4)",
    "reads_stdin": "import sys; print(repr(sys.stdin.read()))",
    "fds": "import os, json\nout = {}\nfor n in sorted(os.listdir('/proc/self/fd'), key=int):\n    try: out[n] = os.readlink('/proc/self/fd/' + n)\n    except OSError: pass\nprint(json.dumps(out))",
    "showenv": "import os, json; print(json.dumps(sorted(os.environ)))",
    "argv": "import sys, json; print(json.dumps(sys.argv[1:], ensure_ascii=False))",
    "cwd": "import os; print(os.getcwd())",
    "selfkill": "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
}


class RunnerBase(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.bin = os.path.join(self._t.name, "bin")
        self.ws = os.path.join(self._t.name, "ws")
        os.mkdir(self.bin)
        os.mkdir(self.ws)
        for name, body in FIXTURES.items():
            path = os.path.join(self.bin, name)
            with open(path, "w") as fh:
                fh.write(f"#!{sys.executable}\n{body}\n")
            os.chmod(path, 0o755)

    def run_(self, argv, timeout=10, confine_mod=None, **kw):
        return helper.run_command(argv, timeout, workspace=self.ws, dirs=[self.bin], owner=os.getuid(),
                                  confine_mod=confine_mod or NoopConfine(), tripwire=False, **kw)


class Output(RunnerBase):
    def test_streams_are_interleaved_in_order_and_exit_is_trusted(self):
        r = self.run_(["interleave"])
        self.assertEqual(r["output"], "out1\nerr1\nout2\nerr2\nout3\nerr3\n")
        self.assertEqual((r["exit_code"], r["signal"], r["executed"], r["truncated"]), (0, None, True, False))

    def test_silent_success_and_trailing_newlines(self):
        self.assertEqual(self.run_(["silent"])["output"], "")
        self.assertEqual(self.run_(["nonl"])["output"], "no newline")

    def test_exit_codes_including_launcher_like_ones(self):
        r = self.run_(["exit125"])
        self.assertEqual((r["ok"], r["executed"], r["exit_code"]), (True, True, 125))
        r = self.run_(["exit3"])
        self.assertEqual((r["output"], r["exit_code"]), ("before\n", 3))

    def test_unicode_invalid_bytes_and_json_lookalikes_are_data(self):
        self.assertEqual(self.run_(["unicode"])["output"], "héllo ✓ 日本\n")
        self.assertEqual(self.run_(["badbytes"])["output"], "ok\ufffd\ufffd\ufffdend\n")
        r = self.run_(["jsonlike"])
        self.assertEqual(json.loads(r["output"])["step"], 99)
        self.assertEqual(set(r) & {"step", "decision"}, set())  # control fields are the supervisor's alone

    def test_cap_boundaries_are_exact(self):
        r = self.run_(["exact"])
        self.assertEqual((r["truncated"], r["output_bytes"], len(r["output"])), (False, MAX, MAX))
        r = self.run_(["big"])
        self.assertEqual((r["truncated"], r["output_bytes"], r["kept_bytes"], len(r["output"])), (True, MAX + 1500, MAX, MAX))
        r = self.run_(["cut"])  # prefix ends inside a multi-byte character: dropped, not turned into U+FFFD
        self.assertTrue(r["truncated"])
        self.assertNotIn("\ufffd", r["output"])
        self.assertEqual(len(r["output"]), MAX - 1)

    def test_flood_is_killed_with_bounded_memory(self):
        old = helper.MAX_DRAIN_BYTES
        helper.MAX_DRAIN_BYTES = 3 * 1024 * 1024
        try:
            r = self.run_(["flood"], timeout=20)
        finally:
            helper.MAX_DRAIN_BYTES = old
        self.assertTrue(r["flooded"] and r["truncated"])
        self.assertEqual(r["kept_bytes"], MAX)
        self.assertEqual((r["exit_code"], r["signal"]), (None, 9))

    def test_closed_stdout_does_not_hide_the_exit_status(self):
        r = self.run_(["closes_stdout"])
        self.assertEqual((r["output"], r["exit_code"]), ("", 4))

    def test_signal_death_is_reported_as_signal(self):
        r = self.run_(["selfkill"])
        self.assertEqual((r["exit_code"], r["signal"]), (None, 9))


class Environment(RunnerBase):
    def test_stdin_is_eof_and_no_handles_leak(self):
        self.assertEqual(self.run_(["reads_stdin"])["output"], "''\n")
        fds = json.loads(self.run_(["fds"])["output"])
        self.assertEqual(fds["0"], "/dev/null")
        self.assertEqual(fds["1"], fds["2"])
        self.assertTrue(fds["1"].startswith("pipe:"))
        others = {k: v for k, v in fds.items() if k not in ("0", "1", "2")}
        for target in others.values():  # only the directory listing's own descriptor may exist
            self.assertTrue(target.startswith("/proc/"), others)

    def test_fixed_environment_and_cwd(self):
        os.environ["AGENTBOX_TEST_LEAK"] = "synthetic"
        self.addCleanup(os.environ.pop, "AGENTBOX_TEST_LEAK", None)
        self.assertEqual(json.loads(self.run_(["showenv"])["output"]), sorted(helper.CHILD_ENV))
        self.assertEqual(self.run_(["cwd"])["output"].strip(), os.path.realpath(self.ws))

    def test_argv_is_passed_exactly(self):
        argv = ["argv", "a b", "", "ü ✓", "$HOME", "`id`", ";|&", "it's", 'say "hi"', "-n", "--", "*", "\n"]
        self.assertEqual(json.loads(self.run_(argv)["output"]), argv[1:])


class Lifetime(RunnerBase):
    def test_timeout_kills_and_reaps_the_one_process(self):
        pidfile = os.path.join(self._t.name, "pid")
        os.environ["PIDFILE"] = pidfile
        self.addCleanup(os.environ.pop, "PIDFILE", None)
        helper.CHILD_ENV["PIDFILE"] = pidfile
        self.addCleanup(helper.CHILD_ENV.pop, "PIDFILE", None)
        t0 = time.monotonic()
        r = self.run_(["sleeper"], timeout=0.5)
        self.assertLess(time.monotonic() - t0, 3)
        self.assertTrue(r["timed_out"])
        self.assertEqual((r["exit_code"], r["signal"]), (None, 9))
        with open(pidfile) as fh:
            pid = int(fh.read())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)  # nothing left unreaped


class Safeguards(RunnerBase):
    def test_failure_to_install_safeguards_never_dispatches(self):
        marker = os.path.join(self.ws, "MARKER")
        path = os.path.join(self.bin, "touchy")
        with open(path, "w") as fh:
            fh.write(f"#!{sys.executable}\nopen({marker!r}, 'w').write('ran')\n")
        os.chmod(path, 0o755)
        r = self.run_(["touchy"], confine_mod=BoomConfine())
        self.assertEqual((r["ok"], r.get("infrastructure")), (False, True))
        self.assertIn("command was not run", r["error"])
        self.assertFalse(os.path.exists(marker))

    def test_exec_failure_is_a_tool_failure_not_infrastructure(self):
        path = os.path.join(self.bin, "notexe")
        with open(path, "w") as fh:
            fh.write("garbage\n")  # no shebang: ENOEXEC
        os.chmod(path, 0o755)
        r = self.run_(["notexe"])
        self.assertEqual((r["ok"], r["executed"]), (True, False))
        self.assertIn("cannot execute", r["error"])


class Resolution(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = os.path.join(self._t.name, "bin")
        os.mkdir(self.d)

    def make(self, name, mode=0o755):
        path = os.path.join(self.d, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/true\n")
        os.chmod(path, mode)
        return path

    def resolve(self, name, **kw):
        return helper.resolve_program(name, dirs=[self.d], owner=os.getuid(), **kw)

    def test_resolves_only_image_owned_executables(self):
        path = self.make("tool")
        self.assertEqual(self.resolve("tool"), os.path.realpath(path))
        self.make("wwrite", 0o777)
        self.make("noexec", 0o644)
        for bad in ("wwrite", "noexec", "missing"):
            with self.assertRaises(helper.Declined):
                self.resolve(bad)
        with self.assertRaises(helper.Declined):
            helper.resolve_program("tool", dirs=[self.d], owner=os.getuid() + 1)

    def test_path_cwd_and_workspace_are_never_consulted(self):
        evil = os.path.join(self._t.name, "evil")
        os.mkdir(evil)
        with open(os.path.join(evil, "ls"), "w") as fh:
            fh.write("#!/bin/true\n")
        os.chmod(os.path.join(evil, "ls"), 0o755)
        old = os.environ["PATH"]
        os.environ["PATH"] = evil + ":" + old
        cwd = os.getcwd()
        os.chdir(evil)
        try:
            with self.assertRaises(helper.Declined):
                self.resolve("ls")
        finally:
            os.chdir(cwd)
            os.environ["PATH"] = old

    def test_symlink_inside_trusted_dir_must_still_resolve_to_image_owned_file(self):
        target = self.make("real")
        os.symlink(target, os.path.join(self.d, "alias"))
        self.assertEqual(self.resolve("alias"), os.path.realpath(target))

    def test_launchers_and_shells_are_never_run(self):
        for name in ("sh", "bash", "dash", "env", "xargs", "timeout", "nohup", "busybox", "sudo", "nice"):
            self.make(name)
            with self.assertRaises(helper.Declined) as cm:
                self.resolve(name)
            self.assertIn("not supported", str(cm.exception))

    def test_real_image_programs_resolve_when_present(self):
        # on this host the fixed dirs hold root-owned system binaries; nothing from the repo or cwd is involved
        for name in ("ls", "cat", "grep"):
            found = helper.resolve_program(name)
            self.assertTrue(found.startswith(("/usr/", "/bin/")), found)


if __name__ == "__main__":
    unittest.main()


class EffectiveTimeout(unittest.TestCase):
    """The supervisor is charged for startup delay so the command ends at the run deadline itself."""

    def test_startup_delay_is_charged(self):
        f = helper.effective_timeout
        self.assertAlmostEqual(f(10.0, 1000.0 + 10.0, 1000.8), 9.2)       # sent at 1000.0, helper read it at 1000.8
        self.assertAlmostEqual(f(0.5, 2000.5, 2000.0), 0.5)               # no delay: full budget
        self.assertEqual(f(0.2, 3000.2, 3000.9), 0.01)                    # budget already spent: minimal, never negative

    def test_inconsistent_clocks_fall_back_to_the_plain_budget(self):
        f = helper.effective_timeout
        self.assertEqual(f(10.0, 1010.0, 990.0), 10.0)                    # helper clock behind the host
        self.assertEqual(f(10.0, 1010.0, 1100.0), 10.0)                   # absurd delay: do not trust the clock
        self.assertEqual(f(10.0, None, 1000.0), 10.0)
        self.assertEqual(f(10.0, True, 1000.0), 10.0)
        self.assertEqual(f(10.0, "x", 1000.0), 10.0)
