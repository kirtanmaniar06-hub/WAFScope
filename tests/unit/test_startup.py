"""WAFScope | Startup | Directory ownership, validation and failure recovery."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import firewall


@unittest.skipUnless(os.name == "posix", "Linux runtime permissions and symlinks")
class StartupSafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        self.base = Path.cwd()
        self.runtime = self.base / "private"
        self.root = self.base / "root"
        rules = self.root / "usr/share/modsecurity-crs/rules"
        rules.mkdir(parents=True)
        (rules / "901-setup.conf").touch()
        settings = self.root / "etc/modsecurity/crs"
        settings.mkdir(parents=True)
        (settings / "crs-setup.conf").touch()
        (self.base / "audit.json").write_bytes(b"current")
        (self.base / "audit.previous").write_bytes(b"previous")
        self.execute = self.enterContext(patch.object(firewall.os, "execl"))
        self.listeners = self.enterContext(patch.object(firewall, "check_listeners"))
        self.validate = self.enterContext(patch("subprocess.run"))

    def start(self):
        firewall.start(self.root, 1, self.runtime)

    def preserved(self):
        self.assertEqual(Path.cwd(), self.base)
        self.assertEqual((self.base / "audit.json").read_bytes(), b"current")
        self.assertEqual((self.base / "audit.previous").read_bytes(), b"previous")

    def test_private_and_validated(self):
        self.start()
        self.assertEqual(self.runtime.stat().st_mode & 0o777, 0o700)
        args = self.validate.call_args.args[0]
        self.assertEqual(args[0], self.root / "usr/sbin/nginx")
        self.assertIn("-t", args)
        self.assertEqual(args[args.index("-c") + 1], str(self.runtime / "nginx.conf"))
        self.assertTrue(self.validate.call_args.kwargs["check"])
        self.execute.assert_called_once()

    def test_public_directory_untouched(self):
        self.runtime.mkdir()
        self.runtime.chmod(0o755)
        with self.assertRaises(PermissionError):
            self.start()
        self.assertEqual(self.runtime.stat().st_mode & 0o777, 0o755)
        self.preserved()

    def test_linked_directory(self):
        self.runtime.symlink_to(self.base)
        with self.assertRaises(PermissionError):
            self.start()
        self.preserved()

    def test_conflicting_file(self):
        self.runtime.mkdir(mode=0o700)
        (self.runtime / "settings").touch()
        with self.assertRaises(FileExistsError):
            self.start()
        self.preserved()

    def test_bad_runtime_path(self):
        self.runtime.touch()
        with self.assertRaises(OSError):
            self.start()
        self.preserved()

    def test_config_write_failure(self):
        with patch.object(Path, "write_text", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                self.start()
        self.execute.assert_not_called()
        self.preserved()

    def test_bad_config(self):
        self.validate.side_effect = subprocess.CalledProcessError(1, ["nginx", "-t"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.start()
        self.execute.assert_not_called()
        self.preserved()

    def test_exec_error(self):
        self.execute.side_effect = OSError("exec failed")
        with self.assertRaises(OSError):
            self.start()
        self.preserved()

    def test_existing_private_runtime_and_invalid_replacement(self):
        self.start()
        config = self.runtime / "lab.conf"
        original = config.read_bytes()
        self.validate.side_effect = subprocess.TimeoutExpired("nginx", 20)
        with self.assertRaises(subprocess.TimeoutExpired):
            firewall.start(self.root, 3, self.runtime)
        self.assertEqual(config.read_bytes(), original)
        self.assertEqual(self.execute.call_count, 1)

    def test_failure_after_rename(self):
        with patch.object(
            Path, "touch", autospec=True, side_effect=[OSError("no space"), None]
        ):
            with self.assertRaisesRegex(OSError, "no space"):
                self.start()
        self.execute.assert_not_called()
        self.preserved()

    def test_missing_setup(self):
        (self.root / "etc/modsecurity/crs/crs-setup.conf").unlink()
        with self.assertRaises(FileNotFoundError):
            self.start()
        self.validate.assert_not_called()
        self.preserved()

    def test_busy_listener_preserves_logs(self):
        self.listeners.side_effect = OSError("port occupied")
        with self.assertRaisesRegex(OSError, "port occupied"):
            self.start()
        self.execute.assert_not_called()
        self.preserved()
