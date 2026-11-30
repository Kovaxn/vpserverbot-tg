"""Parallel-instance install: `--instance NAME` must isolate every path and unit.

The installers are shell scripts, so the tests source the real path-calculation
blocks instead of copying them. Default (no instance) behaviour must stay
byte-identical to the historical layout.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTANCE_START = "# --- instance paths"
INSTANCE_END = "# --- end instance paths"
UNIT_START = "# --- systemd unit"
UNIT_END = "# --- end systemd unit"

HUB_VARS = (
    "USER_NAME", "OPT_DIR", "ETC_DIR", "STATE_DIR", "QUERY_STATE",
    "UNIT_NAME", "UNIT_FILE", "SUDOERS_FILE", "HELPER", "SETUP", "CHECK", "BOT",
)
AGENT_VARS = (
    "USER_NAME", "AGENT_HOME", "ETC_DIR", "QUERY_STATE", "HELPER", "WRAPPER",
    "AGENT_SUDOERS", "HUB_UNIT", "HUB_STATE_DIR",
)


def shell_block(script, start=INSTANCE_START, end=INSTANCE_END):
    text = (ROOT / script).read_text(encoding="utf-8")
    return "\n".join(text[text.index(start):text.index(end, text.index(start))].splitlines()[1:])


def instance_script(script, names):
    prelude = "die() { printf '%s\\n' \"$*\" >&2; exit 1; }\nsay() { :; }\n"
    prints = "".join(f"printf '%s=%s\\n' {name} \"${name}\"\n" for name in names)
    return (prelude + shell_block(script)
            + '\nINSTANCE="$1"\nvalidate_instance "$INSTANCE"\ninstance_paths\n' + prints)


def run_paths(script, name, names, env=None):
    proc = subprocess.run(
        ["bash", "-c", instance_script(script, names), "instance", name],
        capture_output=True, text=True, timeout=10, env=env,
    )
    values = {}
    for line in proc.stdout.splitlines():
        key, _, value = line.partition("=")
        if key:
            values[key] = value
    return proc, values


class HubInstancePathTests(unittest.TestCase):
    def test_default_paths_are_unchanged(self):
        proc, v = run_paths("install.sh", "", HUB_VARS)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(v["USER_NAME"], "vpsbot")
        self.assertEqual(v["OPT_DIR"], "/opt/vpsbot")
        self.assertEqual(v["ETC_DIR"], "/etc/vpsbot")
        self.assertEqual(v["STATE_DIR"], "/var/lib/vpsbot")
        self.assertEqual(v["QUERY_STATE"], "/var/lib/vpsbot-query")
        self.assertEqual(v["UNIT_NAME"], "vpsbot.service")
        self.assertEqual(v["UNIT_FILE"], "/etc/systemd/system/vpsbot.service")
        self.assertEqual(v["SUDOERS_FILE"], "/etc/sudoers.d/vpsbot")
        self.assertEqual(v["HELPER"], "/usr/local/sbin/vpsbot-query")
        self.assertEqual(v["SETUP"], "/usr/local/sbin/vpsbot-setup")
        self.assertEqual(v["CHECK"], "/usr/local/sbin/vpsbot-check-config")
        self.assertEqual(v["BOT"], "/opt/vpsbot/bot.py")

    def test_named_instance_isolates_every_hub_path(self):
        proc, v = run_paths("install.sh", "test", HUB_VARS)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(v["USER_NAME"], "vpsbot-test")
        self.assertEqual(v["OPT_DIR"], "/opt/vpsbot-test")
        self.assertEqual(v["ETC_DIR"], "/etc/vpsbot-test")
        self.assertEqual(v["STATE_DIR"], "/var/lib/vpsbot-test")
        self.assertEqual(v["QUERY_STATE"], "/var/lib/vpsbot-query-test")
        self.assertEqual(v["UNIT_NAME"], "vpsbot-test.service")
        self.assertEqual(v["UNIT_FILE"], "/etc/systemd/system/vpsbot-test.service")
        self.assertEqual(v["SUDOERS_FILE"], "/etc/sudoers.d/vpsbot-test")
        self.assertEqual(v["HELPER"], "/usr/local/sbin/vpsbot-query-test")
        self.assertEqual(v["SETUP"], "/usr/local/sbin/vpsbot-setup-test")
        self.assertEqual(v["CHECK"], "/usr/local/sbin/vpsbot-check-config-test")
        self.assertEqual(v["BOT"], "/opt/vpsbot-test/bot.py")

    def test_invalid_and_reserved_instance_names_are_refused(self):
        for name in ("Agent", "-test", "a/b", "a b", "test_1", "agent", "a" * 17):
            with self.subTest(name=name):
                proc, _ = run_paths("install.sh", name, HUB_VARS)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("instance name", proc.stderr)

    def test_rendered_instance_unit_points_at_the_instance(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        unit = "\n".join(text[text.index(UNIT_START):text.index(UNIT_END)].splitlines()[1:])
        script = ("die() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
                  + shell_block("install.sh") + "\n" + unit
                  + '\nINSTANCE="test"\nvalidate_instance "$INSTANCE"\ninstance_paths\n'
                  + 'SRC="$1"\nrender_unit\n')
        proc = subprocess.run(["bash", "-c", script, "unit", str(ROOT)],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        for expected in (
            "User=vpsbot-test",
            "Group=vpsbot-test",
            "EnvironmentFile=-/etc/vpsbot-test/env",
            "EnvironmentFile=-/etc/vpsbot-test/config",
            "Environment=VPSBOT_CLUSTER=/etc/vpsbot-test/cluster.conf",
            "Environment=VPSBOT_ETC=/etc/vpsbot-test",
            "Environment=VPSBOT_HELPER=/usr/local/sbin/vpsbot-query-test",
            "Environment=VPSBOT_USER=vpsbot-test",
            "Environment=VPSBOT_SERVICE=vpsbot-test",
            "ExecStart=/usr/bin/python3 -I /opt/vpsbot-test/bot.py",
            "StateDirectory=vpsbot-test",
        ):
            self.assertIn(expected, out)
        self.assertNotIn("User=vpsbot\n", out)
        self.assertNotIn("/opt/vpsbot/bot.py", out)

    def test_rendered_default_unit_matches_the_shipped_unit(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        unit = "\n".join(text[text.index(UNIT_START):text.index(UNIT_END)].splitlines()[1:])
        script = ("die() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
                  + shell_block("install.sh") + "\n" + unit
                  + '\nINSTANCE=""\nvalidate_instance "$INSTANCE"\ninstance_paths\n'
                  + 'SRC="$1"\nrender_unit\n')
        proc = subprocess.run(["bash", "-c", script, "unit", str(ROOT)],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, (ROOT / "vpsbot.service").read_text(encoding="utf-8"))


class AgentInstancePathTests(unittest.TestCase):
    def test_default_agent_paths_are_unchanged(self):
        proc, v = run_paths("install-agent.sh", "", AGENT_VARS,
                            env={**os.environ, "HUB_UNIT": ""})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(v["USER_NAME"], "vpsbot")
        self.assertEqual(v["AGENT_HOME"], "/var/lib/vpsbot-agent")
        self.assertEqual(v["ETC_DIR"], "/etc/vpsbot")
        self.assertEqual(v["QUERY_STATE"], "/var/lib/vpsbot-query")
        self.assertEqual(v["HELPER"], "/usr/local/sbin/vpsbot-query")
        self.assertEqual(v["WRAPPER"], "/usr/local/sbin/vpsbot-ssh-wrapper")
        self.assertEqual(v["AGENT_SUDOERS"], "/etc/sudoers.d/vpsbot-agent")
        self.assertEqual(v["HUB_UNIT"], "/etc/systemd/system/vpsbot.service")
        self.assertEqual(v["HUB_STATE_DIR"], "/var/lib/vpsbot")

    def test_named_instance_isolates_every_agent_path(self):
        proc, v = run_paths("install-agent.sh", "test", AGENT_VARS,
                            env={**os.environ, "HUB_UNIT": ""})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(v["USER_NAME"], "vpsbot-test")
        self.assertEqual(v["AGENT_HOME"], "/var/lib/vpsbot-agent-test")
        self.assertEqual(v["ETC_DIR"], "/etc/vpsbot-test")
        self.assertEqual(v["QUERY_STATE"], "/var/lib/vpsbot-query-test")
        self.assertEqual(v["HELPER"], "/usr/local/sbin/vpsbot-query-test")
        self.assertEqual(v["WRAPPER"], "/usr/local/sbin/vpsbot-ssh-wrapper-test")
        self.assertEqual(v["AGENT_SUDOERS"], "/etc/sudoers.d/vpsbot-agent-test")
        self.assertEqual(v["HUB_UNIT"], "/etc/systemd/system/vpsbot-test.service")
        self.assertEqual(v["HUB_STATE_DIR"], "/var/lib/vpsbot-test")


class HelperPathTests(unittest.TestCase):
    def run_python_paths(self, script, argv0, keys):
        # exec() instead of runpy: runpy resets sys.argv[0] to the script path,
        # but these helpers intentionally derive the instance from their own name.
        code = (
            "import sys\n"
            "from pathlib import Path\n"
            f"src = Path({str(ROOT / script)!r}).read_text()\n"
            f"ns = {{'__name__': 'probe', '__file__': {str(ROOT / script)!r}}}\n"
            f"sys.argv = [{argv0!r}]\n"
            f"exec(compile(src, {str(ROOT / script)!r}, 'exec'), ns)\n"
            + "".join(f"print(ns[{key!r}])\n" for key in keys)
        )
        return subprocess.run([sys.executable, "-c", code],
                              capture_output=True, text=True, timeout=10, cwd=ROOT)

    def test_query_derives_instance_from_its_own_name(self):
        proc = self.run_python_paths("vpsbot-query", "/usr/local/sbin/vpsbot-query-test",
                                     ("CONFIG_FILE", "STATE_DIR", "BOT_USER"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),
                         ["/etc/vpsbot-test/config", "/var/lib/vpsbot-query-test", "vpsbot-test"])

    def test_query_defaults_to_the_standard_paths(self):
        proc = self.run_python_paths("vpsbot-query", "/usr/local/sbin/vpsbot-query",
                                     ("CONFIG_FILE", "STATE_DIR", "BOT_USER"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),
                         ["/etc/vpsbot/config", "/var/lib/vpsbot-query", "vpsbot"])

    def test_setup_derives_instance_from_its_own_name(self):
        proc = self.run_python_paths("vpsbot-setup", "/usr/local/sbin/vpsbot-setup-test",
                                     ("ENV", "SERVICE"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["/etc/vpsbot-test/env", "vpsbot-test"])

    def test_setup_defaults_to_the_standard_paths(self):
        proc = self.run_python_paths("vpsbot-setup", "/usr/local/sbin/vpsbot-setup",
                                     ("ENV", "SERVICE"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["/etc/vpsbot/env", "vpsbot"])


class BotConfigPathTests(unittest.TestCase):
    def test_check_config_reads_token_from_the_instance_env_file(self):
        with tempfile.TemporaryDirectory() as td:
            etc = Path(td)
            (etc / "env").write_text(
                "VPSBOT_TOKEN=123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", encoding="utf-8")
            (etc / "cluster.conf").write_text(
                "[bot]\nchat_id = 123456789\n\n[server:hub]\ntype = local\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "bot.py"), "--check-config", str(etc / "cluster.conf")],
                capture_output=True, text=True, timeout=10,
                env={**os.environ, "VPSBOT_ETC": str(etc)},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
