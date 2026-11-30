"""The installer verifies SHA256SUMS; stale sums make every install/update fail."""
import hashlib
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_FILES = {
    "bot.py", "vpsbot-query", "vpsbot-setup", "vpsbot.service", "config.example",
    "cluster.conf.example", "vpsbot-ssh-wrapper", "install-agent.sh",
}


class ChecksumTests(unittest.TestCase):
    def test_sha256sums_covers_every_installed_file_and_matches_it(self):
        entries = []
        for line in (ROOT / "SHA256SUMS").read_text().splitlines():
            cols = line.split(maxsplit=1)
            if len(cols) == 2 and not cols[0].startswith("#"):
                entries.append((cols[0].lower(), cols[1].strip()))
        names = [name for _, name in entries]
        self.assertEqual(len(names), len(set(names)), "duplicate entries in SHA256SUMS")
        self.assertEqual(set(names), EXPECTED_FILES)
        for digest, name in entries:
            path = ROOT / name
            self.assertTrue(path.is_file(), f"missing file: {name}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                             f"stale hash for {name} — regenerate SHA256SUMS after editing installed files")

    def test_installer_defaults_to_this_fork_and_downloads_the_manifest(self):
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('REPO="${VPSBOT_REPO:-Kovaxn/vpserverbot-tg}"', install)
        files = re.search(r"^FILES=\((.*?)\)", install, re.S | re.M).group(1).split()
        self.assertEqual(set(files), EXPECTED_FILES | {"SHA256SUMS"})


if __name__ == "__main__":
    unittest.main()
