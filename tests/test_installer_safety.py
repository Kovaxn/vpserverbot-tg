"""Regression tests for root installer path safety (stdlib only).

The installers run as root over directories owned by the unprivileged `vpsbot`
account, so a symlink placed there could redirect chown/chmod/key writes. The
guard itself is extracted from the shipped scripts so the test exercises the
real shell function instead of a copy.
"""
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START = "# --- symlink guard"
END = "# --- end symlink guard"
HUB_UNINSTALL_START = "# --- hub uninstall"
HUB_UNINSTALL_END = "# --- end hub uninstall"
AGENT_UNINSTALL_START = "# --- agent uninstall"
AGENT_UNINSTALL_END = "# --- end agent uninstall"


def guard_snippet(script):
    text = (ROOT / script).read_text(encoding="utf-8")
    start = text.index(START)
    end = text.index(END, start)
    body = text[start:end].splitlines()[1:]
    return ("die() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
            + "\n".join(body) + "\nrefuse_symlinks \"$@\"\n")


def marked_block(script, start_marker, end_marker, call, instance=""):
    suffix = f"-{instance}" if instance else ""
    text = (ROOT / script).read_text(encoding="utf-8")
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    body = "\n".join(text[start:end].splitlines()[1:])
    prelude = ("die() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
               "say() { :; }\n"
               "refuse_symlinks() { :; }\n"
               f"SUFFIX='{suffix}'\nUSER_NAME=vpsbot{suffix}\n"
               f"OPT_DIR=/opt/vpsbot{suffix}\nETC_DIR=/etc/vpsbot{suffix}\n"
               f"STATE_DIR=/var/lib/vpsbot{suffix}\n"
               f"QUERY_STATE=/var/lib/vpsbot-query{suffix}\n"
               f"UNIT_NAME=vpsbot{suffix}.service\n"
               f"UNIT_FILE=/etc/systemd/system/vpsbot{suffix}.service\n"
               f"SUDOERS_FILE=/etc/sudoers.d/vpsbot{suffix}\n"
               f"HELPER=/usr/local/sbin/vpsbot-query{suffix}\n"
               f"SETUP=/usr/local/sbin/vpsbot-setup{suffix}\n"
               f"CHECK=/usr/local/sbin/vpsbot-check-config{suffix}\n"
               f"AGENT_HOME=/var/lib/vpsbot-agent{suffix}\n"
               f"WRAPPER=/usr/local/sbin/vpsbot-ssh-wrapper{suffix}\n"
               f"AGENT_SUDOERS=/etc/sudoers.d/vpsbot-agent{suffix}\n"
               f'HUB_UNIT="${{HUB_UNIT:-/etc/systemd/system/vpsbot{suffix}.service}}"\n')
    return prelude + body + "\n" + call + "\n"


def stub_bin(td):
    bin_dir = Path(td) / "bin"
    bin_dir.mkdir()
    calls = Path(td) / "calls"
    for name in ("systemctl", "rm", "userdel", "id", "visudo"):
        shim = bin_dir / name
        shim.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALLS\"\n")
        shim.chmod(0o755)
    return bin_dir, calls


class SymlinkGuardTests(unittest.TestCase):
    def run_guard(self, script, paths):
        proc = subprocess.run(["bash", "-c", guard_snippet(script), "guard", *map(str, paths)],
                              capture_output=True, text=True, timeout=10)
        return proc

    def test_installer_guard_accepts_real_paths(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / "keys").mkdir()
            (base / "keys" / "id_ed25519").write_text("key")
            proc = self.run_guard("install.sh", [base, base / "keys", base / "keys" / "id_ed25519"])
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_installer_guard_accepts_real_paths_for_agent(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / ".ssh").mkdir()
            (base / ".ssh" / "authorized_keys").write_text("key")
            proc = self.run_guard("install-agent.sh", [base, base / ".ssh", base / ".ssh" / "authorized_keys"])
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_installer_guard_rejects_symlink_in_hub_state(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / "keys").mkdir()
            (base / "keys" / "id_ed25519").write_text("key")
            (base / "keys" / "id_ed25519.pub").symlink_to(base / "keys" / "id_ed25519")
            proc = self.run_guard("install.sh", [base / "keys", base / "keys" / "id_ed25519.pub"])
            self.assertEqual(proc.returncode, 1)
            self.assertIn("refuse symlink", proc.stderr)

    def test_installer_guard_rejects_symlinked_agent_ssh_dir(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            elsewhere = base / "elsewhere"
            elsewhere.mkdir()
            (base / ".ssh").symlink_to(elsewhere, target_is_directory=True)
            proc = self.run_guard("install-agent.sh", [base / ".ssh"])
            self.assertEqual(proc.returncode, 1)
            self.assertIn("refuse symlink", proc.stderr)

    def test_installers_actually_call_the_guard(self):
        for script in ("install.sh", "install-agent.sh"):
            with self.subTest(script=script):
                text = (ROOT / script).read_text(encoding="utf-8")
                self.assertIn(START, text)
                self.assertIn("refuse_symlinks", text)
                self.assertIn("/var/lib/vpsbot", text)


class UninstallTests(unittest.TestCase):
    def test_hub_uninstall_keeps_the_user_so_state_ownership_survives_reinstall(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir, calls = stub_bin(td)
            proc = subprocess.run(["bash", "-c", marked_block(
                "install.sh", HUB_UNINSTALL_START, HUB_UNINSTALL_END, "uninstall_hub")],
                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CALLS": str(calls)},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("userdel", calls.read_text() if calls.exists() else "")

    def test_agent_uninstall_refuses_when_the_hub_is_installed(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bin_dir, calls = stub_bin(td)
            hub_unit = base / "vpsbot.service"
            hub_unit.write_text("[Unit]\n")
            proc = subprocess.run(["bash", "-c", marked_block(
                "install-agent.sh", AGENT_UNINSTALL_START, AGENT_UNINSTALL_END, "uninstall_agent")],
                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CALLS": str(calls), "HUB_UNIT": str(hub_unit)},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("hub installed here", proc.stderr)
            self.assertFalse(calls.exists())

    def test_agent_uninstall_still_works_on_a_dedicated_agent_host(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bin_dir, calls = stub_bin(td)
            proc = subprocess.run(["bash", "-c", marked_block(
                "install-agent.sh", AGENT_UNINSTALL_START, AGENT_UNINSTALL_END, "uninstall_agent")],
                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CALLS": str(calls),
                     "HUB_UNIT": str(base / "missing.service")},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("-r vpsbot", calls.read_text())

    def test_instance_hub_uninstall_touches_only_that_instance(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir, calls = stub_bin(td)
            proc = subprocess.run(["bash", "-c", marked_block(
                "install.sh", HUB_UNINSTALL_START, HUB_UNINSTALL_END, "uninstall_hub", instance="test")],
                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CALLS": str(calls)},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = calls.read_text().splitlines()
            self.assertIn("disable --now vpsbot-test.service", lines)
            for path in ("/etc/systemd/system/vpsbot-test.service", "/etc/sudoers.d/vpsbot-test",
                         "/usr/local/sbin/vpsbot-query-test", "/opt/vpsbot-test",
                         "/var/lib/vpsbot-query-test"):
                self.assertTrue(any(path in line for line in lines), path)
            for line in lines:
                self.assertNotIn("/etc/systemd/system/vpsbot.service", line)
                self.assertNotIn("/opt/vpsbot ", line)
                self.assertNotIn("--now vpsbot.service", line)

    def test_instance_agent_uninstall_touches_only_that_instance(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bin_dir, calls = stub_bin(td)
            proc = subprocess.run(["bash", "-c", marked_block(
                "install-agent.sh", AGENT_UNINSTALL_START, AGENT_UNINSTALL_END, "uninstall_agent",
                instance="test")],
                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "CALLS": str(calls),
                     "HUB_UNIT": str(base / "vpsbot-test.service")},
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = calls.read_text().splitlines()
            self.assertIn("-r vpsbot-test", lines)
            for path in ("/etc/sudoers.d/vpsbot-agent-test", "/usr/local/sbin/vpsbot-query-test",
                         "/usr/local/sbin/vpsbot-ssh-wrapper-test", "/var/lib/vpsbot-query-test"):
                self.assertTrue(any(path in line for line in lines), path)
            for line in lines:
                self.assertNotIn("/etc/sudoers.d/vpsbot-agent ", line)
                self.assertNotIn("/var/lib/vpsbot-query ", line)

    def test_agent_install_verifies_checksums_before_installing_root_helpers(self):
        text = (ROOT / "install-agent.sh").read_text(encoding="utf-8")
        verify = text.find("sha256sum -c --status SHA256SUMS")
        install = text.find('install -o root -g root -m 755 "$SRC/vpsbot-query" "$HELPER"')
        self.assertGreater(verify, -1)
        self.assertGreater(install, -1)
        self.assertLess(verify, install)


if __name__ == "__main__":
    unittest.main()
