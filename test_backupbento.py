import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).with_name("backupbento.py")


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("age") and shutil.which("age-keygen"),
                     "Linux, age and age-keygen are required")
class BackupCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.root = self.dir / "configs"
        self.root.mkdir()
        self.archive = self.dir / "backup.tar.age"
        self.identity = self.dir / "identity.txt"
        subprocess.run(["age-keygen", "-o", str(self.identity)], check=True, capture_output=True)
        os.chmod(self.identity, 0o600)
        self.recipient = subprocess.check_output(["age-keygen", "-y", str(self.identity)], text=True).strip()
        (self.root / "service.conf").write_text("do-not-display-fixture\n")
        os.chmod(self.root / "service.conf", 0o600)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(CLI), *map(str, args)], timeout=10,
                              text=True, capture_output=True)

    def create(self, *files):
        return self.run_cli("create", "--root", self.root, "--recipient", self.recipient,
                            "--output", self.archive, *files)

    def preview(self, *extra):
        return self.run_cli("preview", "--archive", self.archive, "--identity", self.identity, *extra)

    def test_roundtrip_compare_and_no_overwrite(self):
        r = self.create("service.conf")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(stat.S_IMODE(self.archive.stat().st_mode), 0o600)
        encrypted = self.archive.read_bytes()
        self.assertTrue(encrypted.startswith(b"age-encryption.org/"))
        self.assertNotIn(b"do-not-display-fixture", encrypted)
        self.assertNotEqual(self.create("service.conf").returncode, 0)
        self.assertEqual(self.archive.read_bytes(), encrypted)
        for edit, expected in ((None, "same"), ("new", "different")):
            if edit:
                (self.root / "service.conf").write_text(edit)
            r = self.preview("--compare-root", self.root)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["files"][0]["comparison"], expected)
            self.assertNotIn("do-not-display-fixture", r.stdout)

    def test_symlink_traversal_duplicate_and_fifo_are_rejected(self):
        (self.root / "link").symlink_to(self.identity)
        (self.root / "linkdir").symlink_to(self.dir, target_is_directory=True)
        os.mkfifo(self.root / "fifo")
        for paths in (("link",), ("linkdir/identity.txt",), ("../identity.txt",),
                      ("fifo",), ("service.conf", "service.conf")):
            with self.subTest(paths=paths):
                self.assertNotEqual(self.create(*paths).returncode, 0)
                self.assertFalse(self.archive.exists())
                self.assertEqual(list(self.dir.glob(".backupbento-*")), [])

    def test_modified_cipher_fails_without_partial_output(self):
        self.assertEqual(self.create("service.conf").returncode, 0)
        data = self.archive.read_bytes()
        self.archive.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        r = self.preview()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_diff_reports_added_removed_bytes_mode_and_unchanged(self):
        for path in ("removed", "mode-only", "same"):
            (self.root / path).write_text("baseline")
        os.chmod(self.root / "mode-only", 0o644)
        self.assertEqual(self.create("service.conf", "removed", "mode-only", "same").returncode, 0)
        before = self.archive
        self.archive = self.dir / "after.tar.age"
        (self.root / "service.conf").write_text("only-new-secret")
        os.chmod(self.root / "mode-only", 0o600)
        (self.root / "added").write_text("created")
        self.assertEqual(self.create("added", "service.conf", "mode-only", "same").returncode, 0)
        snapshots = (before.read_bytes(), self.archive.read_bytes())
        r = self.run_cli("diff", "--before", before, "--after", self.archive, "--identity", self.identity)
        self.assertEqual(r.returncode, 0, r.stderr)
        result = json.loads(r.stdout)
        self.assertEqual(result["unchanged"], 1)
        self.assertEqual(result["changes"], [
            {"path": "added", "status": "added"},
            {"path": "mode-only", "status": "changed", "content_changed": False, "mode_changed": True},
            {"path": "removed", "status": "removed"},
            {"path": "service.conf", "status": "changed", "content_changed": True, "mode_changed": False},
        ])
        self.assertFalse(result["writes"])
        self.assertNotIn("only-new-secret", r.stdout)
        self.assertEqual((before.read_bytes(), self.archive.read_bytes()), snapshots)

    def test_diff_requires_both_archives_to_authenticate(self):
        self.assertEqual(self.create("service.conf").returncode, 0)
        second = self.dir / "damaged.tar.age"
        original = self.archive.read_bytes()
        second.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        for before, after in ((self.archive, second), (second, self.archive)):
            r = self.run_cli("diff", "--before", before, "--after", after, "--identity", self.identity)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(r.stdout, "")

    def test_diff_supports_a_second_native_identity(self):
        self.assertEqual(self.create("service.conf").returncode, 0)
        before = self.archive
        alternate = self.dir / "second.txt"
        subprocess.run(["age-keygen", "-o", str(alternate)], check=True, capture_output=True)
        os.chmod(alternate, 0o600)
        self.recipient = subprocess.check_output(["age-keygen", "-y", str(alternate)], text=True).strip()
        self.archive = self.dir / "after.tar.age"
        self.assertEqual(self.create("service.conf").returncode, 0)
        args = ("diff", "--before", before, "--after", self.archive, "--identity", self.identity)
        self.assertNotEqual(self.run_cli(*args).returncode, 0)
        r = self.run_cli(*args, "--after-identity", alternate)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["unchanged"], 1)

    def test_reject_identity_readable_by_others(self):
        self.assertEqual(self.create("service.conf").returncode, 0)
        os.chmod(self.identity, 0o644)
        self.assertNotEqual(self.preview().returncode, 0)


if __name__ == "__main__":
    unittest.main()
