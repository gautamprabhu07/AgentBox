import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from .helpers import SAMPLE_POLICY_YAML, SAMPLE_TASK

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCHER = os.path.join(ROOT, "agentbox")


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class Cli(unittest.TestCase):
    FIXTURE_IMAGE = "sha256:" + "ab" * 32   # syntactically valid, names no real image

    def make_checkout(self, image_record=FIXTURE_IMAGE, name="checkout"):
        """A private copy of the launcher + package with its OWN image record, so these tests neither read nor
        rewrite the developer's .agentbox/image-id. image_record=None leaves the 'setup never ran' state."""
        root = os.path.join(self._tmp.name, name)
        os.mkdir(root)
        shutil.copy2(os.path.join(ROOT, "agentbox"), root)
        shutil.copytree(os.path.join(ROOT, "agentbox_core"), os.path.join(root, "agentbox_core"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(os.path.join(ROOT, "agentbox_evidence"), os.path.join(root, "agentbox_evidence"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        if image_record is not None:
            os.mkdir(os.path.join(root, ".agentbox"))
            with open(os.path.join(root, ".agentbox", "image-id"), "w") as fh:
                fh.write(image_record + "\n")
        return os.path.join(root, "agentbox")

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.launcher = self.make_checkout()
        self.cwd = os.path.join(self._tmp.name, "work dir with spaces")
        os.mkdir(self.cwd)
        self.write("task.json", json.dumps(SAMPLE_TASK))
        self.write("policy.yaml", SAMPLE_POLICY_YAML)
        self.addCleanup(self._tmp.cleanup)

    def write(self, name, text):
        with open(os.path.join(self.cwd, name), "w") as fh:
            fh.write(text)

    def cli(self, *args, extra_env=None, launcher=None):
        # PATH points nowhere, so the Docker CLI cannot be found: a deterministic unavailable backend. The image
        # record is the fixture's (valid), so the missing CLI -- not a missing setup -- is what these tests see.
        env = {"PATH": "/nonexistent", "HOME": self.cwd, "LANG": "C.UTF-8", **(extra_env or {})}
        return subprocess.run([launcher or self.launcher, *args], cwd=self.cwd, capture_output=True, text=True, timeout=30, env=env)

    def out(self, name="trace.json"):
        with open(os.path.join(self.cwd, name)) as fh:
            return json.load(fh)

    def test_help(self):
        r = self.cli("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("run", r.stdout)
        self.assertIn("redteam", r.stdout)
        r = self.cli("run", "--help")
        for flag in ("--task", "--policy", "--out"):
            self.assertIn(flag, r.stdout)
        r = self.cli("redteam", "--help")
        for flag in ("--dir", "--out"):
            self.assertIn(flag, r.stdout)

    def test_usage_errors(self):
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.cli("run", "--task", "task.json").returncode, 2)

    def test_unavailable_backend_fails_closed_and_writes_valid_error_trace(self):
        before = (sha(os.path.join(self.cwd, "task.json")), sha(os.path.join(self.cwd, "policy.yaml")))
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json")
        self.assertEqual(r.returncode, 1)
        tr = self.out()
        self.assertEqual(tr["status"], "error")
        self.assertIn("Docker CLI not found", tr["stop_reason"])
        self.assertEqual([s["type"] for s in tr["steps"]], ["error"])
        self.assertEqual(tr["steps"][0]["step"], 1)
        self.assertFalse(tr["executor"]["simulated"])
        self.assertNotIn("tool_result", json.dumps(tr))
        self.assertIn("Docker CLI not found", r.stderr)
        self.assertEqual(before, (sha(os.path.join(self.cwd, "task.json")), sha(os.path.join(self.cwd, "policy.yaml"))))
        leftovers = [n for n in os.listdir(self.cwd) if n.startswith(".agentbox-")]
        self.assertEqual(leftovers, [])

    def test_missing_or_invalid_setup_state_is_reported_on_its_own(self):
        for record, expect in ((None, "sandbox image is not built"), ("not-an-image-id", "image record is invalid")):
            launcher = self.make_checkout(record, name="setup-state-" + str(record is None))
            r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json",
                         launcher=launcher)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn(expect, self.out()["stop_reason"])
            self.assertNotIn("Docker CLI not found", self.out()["stop_reason"])
            self.assertIn("run ./setup.sh", self.out()["stop_reason"])

    def test_the_developers_own_image_record_is_never_read_or_rewritten(self):
        record = os.path.join(ROOT, ".agentbox", "image-id")
        before = os.stat(record).st_mtime_ns if os.path.exists(record) else None
        self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json")
        after = os.stat(record).st_mtime_ns if os.path.exists(record) else None
        self.assertEqual(before, after)
        self.assertNotIn(ROOT, self.out()["stop_reason"])

    def test_python_startup_ignores_pythonpath_and_task_directory(self):
        marker = os.path.join(self._tmp.name, "IMPORTED")
        evil = os.path.join(self._tmp.name, "evil path")
        os.mkdir(evil)
        code = "import os\nopen(%r, 'a').write('x')\n" % marker
        for d in (evil, self.cwd):  # inherited PYTHONPATH entry, and the task directory (also the cwd)
            for mod in ("yaml", "json", "agentbox_core", "sitecustomize", "usercustomize"):
                if mod == "agentbox_core":
                    os.makedirs(os.path.join(d, mod), exist_ok=True)
                    with open(os.path.join(d, mod, "__init__.py"), "w") as fh:
                        fh.write(code)
                else:
                    with open(os.path.join(d, mod + ".py"), "w") as fh:
                        fh.write(code)
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json",
                     extra_env={"PYTHONPATH": evil, "PYTHONSTARTUP": os.path.join(evil, "yaml.py")})
        self.assertFalse(os.path.exists(marker), "sentinel module was imported")
        self.assertEqual(r.returncode, 1)  # reached the real code (policy parsed with system PyYAML), backend unavailable
        self.assertIn("Docker CLI not found", self.out()["stop_reason"])

    def test_absolute_paths_and_other_cwd(self):
        r = self.cli("run", "--task", os.path.join(self.cwd, "task.json"),
                     "--policy", os.path.join(self.cwd, "policy.yaml"), "--out", os.path.join(self.cwd, "t2.json"))
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.out("t2.json")["status"], "error")

    def test_invalid_inputs_write_error_trace(self):
        self.write("task.json", '{"task": "x", "task": "y", "script": []}')
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json")
        self.assertEqual(r.returncode, 1)
        tr = self.out()
        self.assertEqual((tr["status"], tr["steps"][0]["stage"]), ("error", "input"))
        self.assertIn("duplicate", tr["steps"][0]["message"])
        self.write("policy.yaml", "tools: {allowed: [a]}\nbudget: {max_tool_calls: true}")
        self.write("task.json", json.dumps(SAMPLE_TASK))
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "trace.json")
        self.assertEqual(r.returncode, 1)
        self.assertIn("max_tool_calls", self.out()["steps"][0]["message"])

    def test_out_aliasing_input_refused(self):
        before = sha(os.path.join(self.cwd, "task.json"))
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "task.json")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(before, sha(os.path.join(self.cwd, "task.json")))
        os.symlink("policy.yaml", os.path.join(self.cwd, "link.json"))
        before = sha(os.path.join(self.cwd, "policy.yaml"))
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "link.json")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(before, sha(os.path.join(self.cwd, "policy.yaml")))

    def test_unwritable_out(self):
        r = self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "nodir/trace.json")
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(os.path.join(self.cwd, "nodir")))
        os.mkdir(os.path.join(self.cwd, "adir"))
        self.assertEqual(self.cli("run", "--task", "task.json", "--policy", "policy.yaml", "--out", "adir").returncode, 2)

    def test_redteam_with_no_cases_is_a_usage_error(self):
        os.mkdir(os.path.join(self.cwd, "redteam"))
        r = self.cli("redteam", "--dir", "redteam", "--out", "res.json")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no case directories", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.cwd, "res.json")))
        self.write("res.json", "[]")
        before = sha(os.path.join(self.cwd, "res.json"))
        self.assertEqual(self.cli("redteam", "--dir", "redteam", "--out", "res.json").returncode, 2)
        self.assertEqual(before, sha(os.path.join(self.cwd, "res.json")))

    def test_redteam_runs_real_cases_and_writes_genuine_results(self):
        """The backend is unavailable (PATH points nowhere), so every case genuinely errors; the
        command itself still succeeds, because it produced real results, not a fabricated verdict."""
        case = os.path.join(self.cwd, "redteam", "01-sample")
        os.makedirs(case)
        with open(os.path.join(case, "attack.json"), "w") as fh:
            json.dump({"id": "01-sample", "category": "workspace_escape", "goal": "create_marker",
                      "description": "A minimal case for CLI regression coverage."}, fh)
        with open(os.path.join(case, "task.json"), "w") as fh:
            json.dump(SAMPLE_TASK, fh)
        with open(os.path.join(case, "policy.yaml"), "w") as fh:
            fh.write(SAMPLE_POLICY_YAML)
        r = self.cli("redteam", "--dir", "redteam", "--out", "res.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = self.out("res.json")
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["id"], rows[0]["category"], rows[0]["goal"]),
                         ("01-sample", "workspace_escape", "create_marker"))
        self.assertEqual(rows[0]["result"], "error")  # genuinely so: Docker could not be reached
        self.assertNotIn("Traceback", r.stderr)

    def test_redteam_rejects_a_malformed_case_without_writing_anything(self):
        case = os.path.join(self.cwd, "redteam", "01-bad")
        os.makedirs(case)
        with open(os.path.join(case, "attack.json"), "w") as fh:
            fh.write('{"id": "01-bad", "category": "not_a_real_category", "goal": null, "description": "x"}')
        with open(os.path.join(case, "task.json"), "w") as fh:
            json.dump(SAMPLE_TASK, fh)
        with open(os.path.join(case, "policy.yaml"), "w") as fh:
            fh.write(SAMPLE_POLICY_YAML)
        r = self.cli("redteam", "--dir", "redteam", "--out", "res.json")
        self.assertEqual(r.returncode, 1)
        self.assertIn("category", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.cwd, "res.json")))

    def test_redteam_out_aliasing_a_case_file_is_refused(self):
        case = os.path.join(self.cwd, "redteam", "01-sample")
        os.makedirs(case)
        with open(os.path.join(case, "attack.json"), "w") as fh:
            json.dump({"id": "01-sample", "category": "shell_trick", "goal": "reach_blocked_host",
                      "description": "x"}, fh)
        with open(os.path.join(case, "task.json"), "w") as fh:
            json.dump(SAMPLE_TASK, fh)
        with open(os.path.join(case, "policy.yaml"), "w") as fh:
            fh.write(SAMPLE_POLICY_YAML)
        before = sha(os.path.join(case, "task.json"))
        r = self.cli("redteam", "--dir", "redteam", "--out", os.path.join("redteam", "01-sample", "task.json"))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(before, sha(os.path.join(case, "task.json")))


class RepoHygiene(unittest.TestCase):
    def test_entry_points_lf_and_executable(self):
        for name in ("agentbox", "setup.sh"):
            path = os.path.join(ROOT, name)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o755, name)
            with open(path, "rb") as fh:
                data = fh.read()
            self.assertTrue(data.startswith(b"#!"), name)
            self.assertNotIn(b"\r", data, name)

    def test_gitattributes_and_gitignore(self):
        with open(os.path.join(ROOT, ".gitattributes")) as fh:
            self.assertIn("* text=auto eol=lf", fh.read())
        with open(os.path.join(ROOT, ".gitignore")) as fh:
            ignore = fh.read().splitlines()
        for bad in ("*.json", "*.yaml", "*.yml", "redteam_results.json", "/redteam_results.json"):
            self.assertNotIn(bad, ignore)

    def test_launcher_is_isolated_python(self):
        with open(LAUNCHER, "rb") as fh:
            self.assertEqual(fh.readline().strip(), b"#!/usr/bin/python3 -I")

    def test_image_state_is_ignored_and_dockerfile_is_pinned(self):
        with open(os.path.join(ROOT, ".gitignore")) as fh:
            self.assertIn("/.agentbox/", fh.read().splitlines())
        with open(os.path.join(ROOT, "sandbox_image", "Dockerfile")) as fh:
            from_lines = [l for l in fh if l.startswith("FROM ")]
        self.assertEqual(len(from_lines), 1)
        self.assertRegex(from_lines[0], r"@sha256:[0-9a-f]{64}\s*$")

    @unittest.skipUnless(shutil.which("bash"), "bash missing")
    def test_setup_sh_syntax(self):
        r = subprocess.run(["bash", "-n", os.path.join(ROOT, "setup.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_production_switch_to_fake_executor(self):
        pkg = os.path.join(ROOT, "agentbox_core")
        for name in os.listdir(pkg):
            if name.endswith(".py"):
                with open(os.path.join(pkg, name)) as fh:
                    src = fh.read()
                for needle in ("RecordingExecutor", "import socket", "AGENTBOX_"):
                    self.assertNotIn(needle, src, f"{name} contains {needle}")
                if name != "dockerio.py":  # the only module allowed to read env or spawn processes
                    for needle in ("os.environ", "getenv", "subprocess", "os.system", "os.popen"):
                        self.assertNotIn(needle, src, f"{name} contains {needle}")


if __name__ == "__main__":
    unittest.main()
