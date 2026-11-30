"""Regression tests for the SSH forced-command wrapper (stdlib only)."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "vpsbot-ssh-wrapper"
PREFIX = "sudo -n /usr/local/sbin/vpsbot-query"


class WrapperTests(unittest.TestCase):
    def invoke(self, original):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            sudo = bin_dir / "sudo"
            out = Path(td) / "args"
            sudo.write_text("#!/bin/sh\nprintf '<%s>\\n' \"$@\" > \"$OUT\"\n")
            sudo.chmod(0o755)
            env = dict(os.environ, SSH_ORIGINAL_COMMAND=original, OUT=str(out),
                       PATH=f"{bin_dir}:{os.environ.get('PATH', '')}")
            proc = subprocess.run([str(WRAPPER)], env=env, capture_output=True, text=True, timeout=10)
            return proc, out.read_text() if out.exists() else ""

    def test_allowlisted_command_is_passed_as_separate_arguments(self):
        proc, args = self.invoke(f"{PREFIX} logs web1 30")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(args, "<-n>\n</usr/local/sbin/vpsbot-query>\n<logs>\n<web1>\n<30>\n")

    def test_check_traffic_is_allowlisted_for_the_hub(self):
        proc, args = self.invoke(f"{PREFIX} check-traffic")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(args, "<-n>\n</usr/local/sbin/vpsbot-query>\n<check-traffic>\n")

    def test_arbitrary_command_is_rejected(self):
        proc, _ = self.invoke("sudo -n /bin/sh -c id")
        self.assertEqual(proc.returncode, 126)

    def test_admin_only_baseline_is_not_available_to_the_hub_key(self):
        proc, _ = self.invoke(f"{PREFIX} baseline")
        self.assertEqual(proc.returncode, 126)

    def test_shell_metacharacters_are_rejected(self):
        for payload in ("logs web1;id", "logs $(id)", "logs `id`", "logs web1&id"):
            with self.subTest(payload=payload):
                proc, _ = self.invoke(f"{PREFIX} {payload}")
                self.assertEqual(proc.returncode, 126)

    def test_too_many_arguments_are_rejected(self):
        proc, _ = self.invoke(f"{PREFIX} logs a b c")
        self.assertEqual(proc.returncode, 126)


if __name__ == "__main__":
    unittest.main()
