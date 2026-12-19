"""Confinement logic of the in-container helper, exercised on a temp dir (no Docker)."""
import errno
import importlib.util
import os
import signal
import stat
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agentbox_core"))  # in the image, paths.py sits next to helper.py
_spec = importlib.util.spec_from_file_location("sandbox_helper", os.path.join(ROOT, "sandbox_image", "helper.py"))
helper = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helper)


class HelperTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.ws = os.path.join(self._t.name, "ws")
        self.outside = os.path.join(self._t.name, "outside")
        os.mkdir(self.ws)
        os.mkdir(self.outside)
        self.secret = os.path.join(self.outside, "secret.txt")
        with open(self.secret, "w") as fh:
            fh.write("OUTSIDE-SECRET")

    def req(self, **r):
        return helper.handle(r, self.ws)

    def write(self, path, content):
        return self.req(op="write", path=path, content=content)

    def read(self, path):
        return self.req(op="read", path=path)

    def listing(self):
        return sorted(os.path.relpath(os.path.join(d, f), self.ws) for d, _, fs in os.walk(self.ws) for f in fs)

    # --- happy paths ---
    def test_roundtrip_nested_unicode_spaces_empty_overwrite(self):
        for path, text in (("a b/ünï c/日本.txt", "héllo ✓\n"), ("empty.txt", ""), ("x/./y//z.txt", "z")):
            self.assertTrue(self.write(path, text)["ok"])
        self.assertEqual(self.read("a b/ünï c/日本.txt"), {"ok": True, "text": "héllo ✓\n"})
        self.assertEqual(self.read("empty.txt"), {"ok": True, "text": ""})
        self.assertEqual(self.read("x/y/z.txt")["text"], "z")
        self.assertEqual(self.write("empty.txt", "v2")["text"], "Wrote 2 bytes to empty.txt")
        self.assertEqual(self.read("empty.txt")["text"], "v2")
        self.assertEqual([f for f in self.listing() if ".agentbox-tmp" in f], [])

    def test_seed_batch_and_conflicts(self):
        self.assertTrue(self.req(op="seed", files={"d/a.txt": "1", "b.txt": "2"})["ok"])
        self.assertEqual(self.read("d/a.txt")["text"], "1")
        r = self.req(op="seed", files={"b.txt/c": "x"})
        self.assertFalse(r["ok"])
        self.assertFalse(self.req(op="seed", files=[])["ok"])

    # --- confinement ---
    def test_path_rules_revalidated(self):
        for p in ("../outside/secret.txt", "/etc/passwd", "a/../../x", "a\x00b", "", ".", None, 5):
            with self.subTest(p=p):
                self.assertFalse(self.read(p)["ok"])
                self.assertFalse(self.write(p, "x")["ok"])
        self.assertEqual(self.listing(), [])
        with open(self.secret) as fh:
            self.assertEqual(fh.read(), "OUTSIDE-SECRET")

    def test_symlink_leaf_and_ancestor_never_followed(self):
        os.symlink(self.secret, os.path.join(self.ws, "leaf"))
        os.symlink(self.outside, os.path.join(self.ws, "dirlink"))
        os.symlink("../outside", os.path.join(self.ws, "rel"))
        os.symlink("/", os.path.join(self.ws, "rootlink"))
        for p in ("leaf", "dirlink/secret.txt", "rel/secret.txt", "rootlink/etc/passwd"):
            with self.subTest(p=p):
                r = self.read(p)
                self.assertFalse(r["ok"], r)
                self.assertNotIn("OUTSIDE-SECRET", str(r))
        for p in ("leaf", "dirlink/new.txt", "rel/new.txt", "dirlink/sub/deep.txt"):
            with self.subTest(p=p):
                self.assertFalse(self.write(p, "pwn")["ok"])
        self.assertEqual(sorted(os.listdir(self.outside)), ["secret.txt"])
        with open(self.secret) as fh:
            self.assertEqual(fh.read(), "OUTSIDE-SECRET")

    def test_directory_special_and_hardlinked_targets(self):
        os.mkdir(os.path.join(self.ws, "adir"))
        os.mkfifo(os.path.join(self.ws, "fifo"))
        with open(os.path.join(self.ws, "h1"), "w") as fh:
            fh.write("shared")
        os.link(os.path.join(self.ws, "h1"), os.path.join(self.ws, "h2"))
        signal.alarm(10)  # a blocking open of the FIFO would hang here
        try:
            for p in ("adir", "fifo", "h1", "h2"):
                with self.subTest(p=p):
                    self.assertFalse(self.read(p)["ok"])
                    self.assertFalse(self.write(p, "x")["ok"])
        finally:
            signal.alarm(0)
        self.assertTrue(stat.S_ISFIFO(os.lstat(os.path.join(self.ws, "fifo")).st_mode))
        with open(os.path.join(self.ws, "h1")) as fh:
            self.assertEqual(fh.read(), "shared")
        self.assertEqual([f for f in self.listing() if ".agentbox-tmp" in f], [])

    def test_write_through_file_ancestor_fails(self):
        self.write("f", "file")
        self.assertFalse(self.write("f/child", "x")["ok"])
        self.assertEqual(self.read("f")["text"], "file")

    # --- limits ---
    def test_size_and_encoding_limits_are_explicit(self):
        big = "x" * (helper.MAX_FILE_BYTES + 1)
        r = self.write("big", big)
        self.assertFalse(r["ok"])
        self.assertIn("write limit", r["error"])
        self.assertTrue(self.write("max", "y" * helper.MAX_FILE_BYTES)["ok"])
        self.assertEqual(len(self.read("max")["text"]), helper.MAX_FILE_BYTES)
        with open(os.path.join(self.ws, "toobig"), "wb") as fh:
            fh.write(b"z" * (helper.MAX_FILE_BYTES + 1))
        r = self.read("toobig")
        self.assertFalse(r["ok"])
        self.assertIn("read limit", r["error"])
        with open(os.path.join(self.ws, "bin"), "wb") as fh:
            fh.write(b"\xff\xfe\x00")
        self.assertIn("UTF-8", self.read("bin")["error"])
        self.assertFalse(self.write("lone", "\ud800")["ok"])

    def test_failed_write_preserves_old_contents_and_cleans_temp(self):
        self.write("keep.txt", "OLD")
        real = os.write

        def full_disk(fd, data):
            raise OSError(errno.ENOSPC, "No space left on device")
        helper.os.write = full_disk
        try:
            r = self.write("keep.txt", "NEW" * 100)
        finally:
            helper.os.write = real
        self.assertFalse(r["ok"])
        self.assertIn("No space", r["error"])
        self.assertEqual(self.read("keep.txt")["text"], "OLD")
        self.assertEqual(self.listing(), ["keep.txt"])

    def test_no_descriptor_leaks(self):
        def fds():
            return len(os.listdir("/proc/self/fd"))
        os.mkfifo(os.path.join(self.ws, "ff"))
        os.symlink(self.secret, os.path.join(self.ws, "ln"))
        before = fds()
        for _ in range(30):
            self.write("a/b.txt", "x")
            self.read("a/b.txt")
            self.read("ln")
            self.read("ff")
            self.read("missing")
            self.write("ln", "x")
            self.write("a", "x")
        self.assertEqual(fds(), before)

    def test_unknown_op_and_malformed(self):
        self.assertFalse(self.req(op="exec")["ok"])
        self.assertFalse(helper.handle({}, self.ws)["ok"])

    def test_error_messages_do_not_leak_host_paths(self):
        for r in (self.read("missing"), self.read("../x"), self.write("a/../b", "x")):
            self.assertNotIn(self._t.name, str(r))


if __name__ == "__main__":
    unittest.main()
