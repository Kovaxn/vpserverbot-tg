"""Regression tests for the read-only root helper (vpsbot-query).

The helper is extensionless and has import-time configuration parsing, so it is
loaded from source with a stubbed config path. No real system commands or
network calls are made by these tests.
"""
import contextlib
import io
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "vpsbot-query"
CONFIG_PATH = "/etc/vpsbot/config"
REAL_SHA256 = __import__("hashlib").sha256


def load_helper(config=""):
    """Load a fresh copy of the helper with a controlled config file."""
    module = types.ModuleType("vpsbot_query_under_test")
    module.__file__ = str(SOURCE)
    real_open = open

    def fake_open(file, *args, **kwargs):
        if os.fspath(file) == CONFIG_PATH:
            return io.StringIO(config)
        return real_open(file, *args, **kwargs)

    with mock.patch("builtins.open", side_effect=fake_open):
        exec(compile(SOURCE.read_text(encoding="utf-8"), str(SOURCE), "exec"), module.__dict__)
    return module


class HelperTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.state = self.root / "state"
        self.m = load_helper()
        self.m.STATE_DIR = str(self.state)
        self.m.BASELINE = str(self.state / "baseline.json")
        self.m.SSH_CURSOR = str(self.state / "ssh.cursor")
        self.m.DOMAIN_CACHE = str(self.state / "domains.json")
        self.state.mkdir()

    def health_output(self, module, hostname):
        values = {
            "cpu_pct": 1.0,
            "meminfo": {"pct": 1.0, "used": 0, "total": 0},
            "disk": {"pct": 1.0, "used": 0, "total": 0},
            "uptime_s": 0.0,
            "pm2_apps": {},
            "containers": {},
            "units": {},
            "integrity": {"files": [], "ports": []},
            "blocked_out_packets": 0,
            "preload": "",
            "tmp_exec_files": [],
        }
        with contextlib.ExitStack() as stack:
            for name, value in values.items():
                stack.enter_context(mock.patch.object(module, name, return_value=value))
            stack.enter_context(mock.patch.object(module.os, "getloadavg", return_value=(0.0, 0.0, 0.0)))
            stack.enter_context(mock.patch.object(module.os, "cpu_count", return_value=1))
            stack.enter_context(mock.patch.object(module.socket, "gethostname", return_value=hostname))
            return module.cmd_health()


class ConfigTests(HelperTestCase):
    def test_safe_int_and_safe_float_defaults(self):
        for bad in ("abc", "", None, object()):
            self.assertEqual(self.m.safe_int(bad, 14), 14)
            self.assertEqual(self.m.safe_float(bad, 26.0), 26.0)
        self.assertEqual(self.m.safe_int("30", 14), 30)
        self.assertEqual(self.m.safe_float("5.5", 26.0), 5.5)

    def test_bad_config_values_are_tolerated(self):
        m = load_helper("CERT_DAYS=abc\nSITE_EXPECT=oops; good.example=hello world; =nokey; empty=\n")
        self.assertEqual(m.CERT_DAYS, 14)
        self.assertEqual(m.SITE_EXPECT, {"good.example": "hello world"})

    def test_default_and_configured_thresholds(self):
        self.assertEqual(self.m.BACKUP_MAX_AGE_H, 26)
        self.assertEqual(self.m.SITE_SLOW_MS, 2000)
        m = load_helper("BACKUP_MAX_AGE_H=5\nSITE_SLOW_MS=1234\n")
        self.assertEqual(m.BACKUP_MAX_AGE_H, 5)
        self.assertEqual(m.SITE_SLOW_MS, 1234)

    def test_site_slow_threshold_is_used(self):
        m = load_helper("SITE_SLOW_MS=1234\n")
        site = {"status": 200, "days": 10, "elsewhere": False, "ms": 1500}
        with mock.patch.object(m, "sites", return_value={"slow.example": site}):
            out = m.cmd_sites()
        self.assertIn("🐢", out)
        with mock.patch.object(m, "sites", return_value={"fast.example": dict(site, ms=1200)}):
            out = m.cmd_sites()
        self.assertNotIn("🐢", out)

    def test_backup_age_threshold_is_used(self):
        archive = self.root / "backup.tar"
        archive.write_bytes(b"x")
        old = time.time() - 10 * 3600
        os.utime(archive, (old, old))
        m = load_helper(f"BACKUP_GLOB={archive}\nBACKUP_MAX_AGE_H=2\n")
        with mock.patch.object(m, "backup_files", return_value=[str(archive)]):
            out = m.cmd_backup()
        self.assertIn("no backup in the last 2h", out)


class LogPathTests(HelperTestCase):
    def make_user(self, home):
        home.mkdir(parents=True, exist_ok=True)
        return types.SimpleNamespace(pw_name="alice", pw_uid=1000, pw_gid=1000, pw_dir=str(home))

    def test_safe_user_log_accepts_normal_in_home_file(self):
        user = self.make_user(self.root / "home")
        log = self.root / "home" / "app.log"
        log.write_text("line\n")
        self.assertEqual(self.m.safe_user_log(str(log), user), os.path.realpath(str(log)))

    def test_safe_user_log_rejects_symlink_escape(self):
        user = self.make_user(self.root / "home")
        outside = self.root / "outside"
        outside.mkdir()
        secret = outside / "secret.log"
        secret.write_text("root only\n")
        link = self.root / "home" / "linked.log"
        link.symlink_to(secret)
        self.assertIsNone(self.m.safe_user_log(str(link), user))
        dirlink = self.root / "home" / "outdir"
        dirlink.symlink_to(outside, target_is_directory=True)
        self.assertIsNone(self.m.safe_user_log(str(dirlink / "secret.log"), user))
        self.assertIsNone(self.m.safe_user_log("/etc/passwd", types.SimpleNamespace(pw_dir="/")))

    def test_safe_user_log_rejects_bad_paths(self):
        user = self.make_user(self.root / "home")
        self.assertIsNone(self.m.safe_user_log("relative.log", user))
        self.assertIsNone(self.m.safe_user_log(str(self.root / "home"), user))
        self.assertIsNone(self.m.safe_user_log(str(self.root / "home" / "missing"), user))
        self.assertIsNone(self.m.safe_user_log(None, user))

    def test_pm2_log_paths_are_sanitized_but_keys_are_kept(self):
        user = self.make_user(self.root / "home")
        good = self.root / "home" / "out.log"
        good.write_text("ok\n")
        escape = self.root / "outside" / "secret.log"
        escape.parent.mkdir()
        escape.write_text("root only\n")
        raw = json.dumps([{
            "name": "bot",
            "pm2_env": {"status": "online", "pm_uptime": int(time.time() * 1000), "restart_time": 2,
                        "pm_err_log_path": str(escape), "pm_out_log_path": str(good)},
            "monit": {"memory": 1, "cpu": 2},
        }])
        with mock.patch.object(self.m.shutil, "which", return_value="/usr/bin/pm2"), \
                mock.patch.object(self.m, "pm2_users", return_value=[user]), \
                mock.patch.object(self.m, "sh", return_value=raw) as sh_mock:
            apps = self.m.pm2_apps()
        argv = sh_mock.call_args.args[0]
        self.assertIn("--no-new-privs", argv)
        self.assertIn("--inh-caps=-all", argv)
        app = apps["alice/bot"]
        self.assertEqual(set(app), {"status", "restarts", "uptime", "mem", "cpu", "err_log", "out_log"})
        self.assertIsNone(app["err_log"])
        self.assertEqual(app["out_log"], os.path.realpath(str(good)))

    def test_log_sources_never_exposes_rejected_path(self):
        home = self.root / "home-alice"
        home.mkdir()
        good = home / "out.log"
        good.write_text("ok\n")
        user = types.SimpleNamespace(pw_name="alice", pw_dir=str(home), pw_uid=1000, pw_gid=1000)
        apps = {"alice/good": {"err_log": None, "out_log": str(good)},
                "alice/bad": {"err_log": "/root/secret.log", "out_log": None}}
        with mock.patch.object(self.m, "pm2_apps", return_value=apps), \
                mock.patch.object(self.m, "containers", return_value={}), \
                mock.patch.object(self.m.pwd, "getpwnam", return_value=user):
            src = self.m.log_sources()
        paths = [path for entries in src.values() for _, path, _user in entries]
        self.assertNotIn("/root/secret.log", paths)
        self.assertIn(os.path.realpath(str(good)), paths)
        self.assertTrue(all(len(entry) == 3 for entries in src.values() for entry in entries))
        self.assertIs(src["good"][0][2], user)   # PM2 logs must be read as their owner, not as root
        self.assertTrue(all(entry[2] is None for name, entries in src.items() if name != "good"
                            for entry in entries))

    def test_postgres_probe_drops_all_inherited_capabilities(self):
        with mock.patch.object(self.m, "containers", return_value={}), \
                mock.patch.object(self.m, "units", return_value={"postgresql": {"st": "active"}}), \
                mock.patch.object(self.m, "has", return_value=True):
            targets = self.m.db_targets()
        argv = [argv for _name, kind, argv in targets if kind == "postgres"][0]
        self.assertIn("--no-new-privs", argv)
        self.assertIn("--inh-caps=-all", argv)

    def test_cmd_logs_reads_pm2_file_as_its_owner(self):
        owner = types.SimpleNamespace(pw_uid=1000, pw_gid=1000)
        with mock.patch.object(self.m, "log_sources",
                               return_value={"bot": [("stderr", "/home/u/out.log", owner)]}), \
                mock.patch.object(self.m, "tail", return_value=["line"]) as tail_mock:
            out = self.m.cmd_logs("bot", "5")
        self.assertIn("line", out)
        tail_mock.assert_called_once_with("/home/u/out.log", 5, owner)

    def test_tail_as_user_drops_root_and_disallows_new_privileges(self):
        owner = types.SimpleNamespace(pw_uid=1000, pw_gid=1000)
        with mock.patch.object(self.m.subprocess, "run",
                               return_value=types.SimpleNamespace(returncode=0, stdout=b"secret\n")) as run_mock:
            lines = self.m.tail_as_user("/home/u/out.log", 1, owner)
        self.assertEqual(lines, ["secret"])
        argv = run_mock.call_args.args[0]
        self.assertEqual(argv[:4], ["setpriv", "--reuid=1000", "--regid=1000", "--no-new-privs"])
        self.assertIn("--inh-caps=-all", argv)
        self.assertIn("/home/u/out.log", argv)

    def test_tail_as_user_handles_timeout_on_fifo(self):
        owner = types.SimpleNamespace(pw_uid=1000, pw_gid=1000)
        with mock.patch.object(self.m.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(cmd="setpriv", timeout=1)):
            self.assertEqual(self.m.tail_as_user("/home/u/fifo", 1, owner), ["(no log file)"])


class ParserTests(HelperTestCase):
    def test_parse_pg_empty_output(self):
        for out in ("", "  \n", "error: relation does not exist"):
            res = self.m.parse_pg(out)
            self.assertFalse(res["ok"])
            self.assertIn("err", res)

    def test_parse_redis_non_numeric_fields(self):
        out = "# INFO\nconnected_clients: abc\nmaxclients: 100\nused_memory: 10\n"
        res = self.m.parse_redis(out)
        self.assertFalse(res["ok"])
        self.assertIn("err", res)

    def test_parse_mongo_malformed_json(self):
        for out in ('{"c": 1}', "[1, 2]", "not json"):
            res = self.m.parse_mongo(out)
            self.assertFalse(res["ok"])
            self.assertIn("err", res)

    def test_containers_skips_malformed_entries(self):
        lines = "\n".join([
            json.dumps({"Names": "good", "State": "running", "Status": "Up 1h", "Image": "nginx:1"}),
            json.dumps({"Names": "broken"}),
            json.dumps({"Names": "badstate", "State": None, "Status": "x", "Image": "y"}),
            "[1, 2, 3]",
            "null",
            "{not json",
        ])
        with mock.patch.object(self.m, "sh", return_value=lines):
            cons = self.m.containers()
        self.assertEqual(list(cons), ["good"])
        self.assertEqual(cons["good"]["state"], "running")

    def test_rdap_malformed_events_tolerated(self):
        good = {"events": [None, {}, {"eventAction": "expiration"},
                           {"eventAction": "expiration", "eventDate": "garbage"},
                           {"eventAction": "expiration", "eventDate": "2027-01-02T03:04:05Z"}]}
        with mock.patch.object(self.m.urllib.request, "urlopen",
                               return_value=io.BytesIO(json.dumps(good).encode())):
            res = self.m.rdap_expiry("example.com")
        self.assertEqual(res["expires"], "2027-01-02")
        for bad in ({"events": [None, "junk", {"eventAction": "expiration"}]},
                    {"events": "not-a-list"}, [], {"events": None}):
            with mock.patch.object(self.m.urllib.request, "urlopen",
                                   return_value=io.BytesIO(json.dumps(bad).encode())):
                self.assertIsNone(self.m.rdap_expiry("example.com"))

    def test_whois_fallback_after_bad_rdap(self):
        with mock.patch.object(self.m.urllib.request, "urlopen",
                               return_value=io.BytesIO(b'{"events": [null]}')), \
                mock.patch.object(self.m, "sh",
                                  return_value="Registrar Registration Expiration Date: 2027-05-06T00:00:00Z\n"):
            res = self.m.whois_expiry("example.com")
        self.assertEqual(res["expires"], "2027-05-06")


class BaselineTests(HelperTestCase):
    def test_load_baseline_rejects_invalid_shapes(self):
        bad = [[], "{}", {"files": ["a"], "ports": []},
               {"ts": 1, "files": {"a": 1}, "ports": []},
               {"ts": 1, "files": {}, "ports": "22"},
               {"ts": "bad", "files": {}, "ports": []},
               {"files": {}, "ports": []}]
        for value in bad:
            pathlib.Path(self.m.BASELINE).write_text(json.dumps(value))
            self.assertIsNone(self.m.load_baseline())
        pathlib.Path(self.m.BASELINE).write_text("{oops")
        self.assertIsNone(self.m.load_baseline())

    def test_load_baseline_accepts_valid_shape(self):
        good = {"ts": 1.0, "files": {"/etc/passwd": "abc"}, "ports": ["22"]}
        pathlib.Path(self.m.BASELINE).write_text(json.dumps(good))
        self.assertEqual(self.m.load_baseline(), good)

    def test_integrity_with_invalid_baseline(self):
        pathlib.Path(self.m.BASELINE).write_text(json.dumps({"ts": 1, "files": ["/etc/passwd"], "ports": []}))
        with mock.patch.object(self.m, "watched_files", return_value={"/etc/passwd": "hash"}), \
                mock.patch.object(self.m, "listening", return_value={"22"}):
            res = self.m.integrity()
        self.assertEqual(res, {"files": ["(no baseline - run: sudo vpsbot-query baseline)"], "ports": []})

    def test_security_with_invalid_baseline_timestamp(self):
        pathlib.Path(self.m.BASELINE).write_text(json.dumps({"ts": "bad", "files": {}, "ports": []}))
        with mock.patch.object(self.m, "integrity", return_value={"files": [], "ports": []}), \
                mock.patch.object(self.m, "sh", return_value=""), \
                mock.patch.object(self.m, "tmp_exec_files", return_value=[]), \
                mock.patch.object(self.m, "preload", return_value=""), \
                mock.patch.object(self.m, "blocked_out_packets", return_value=0):
            out = self.m.cmd_security()
        self.assertNotIn("Baseline from", out)

    def test_watched_files_opens_without_following_links_or_blocking(self):
        watch = self.root / "watch-safe"
        watch.mkdir()
        path = watch / "safe.txt"
        path.write_bytes(b"abc")
        self.m.WATCH_GLOBS = [str(watch / "*")]
        flags_seen = []
        real_open = os.open

        def recording_open(file, flags, *args, **kwargs):
            flags_seen.append(flags)
            return real_open(file, flags, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=recording_open):
            files = self.m.watched_files()
        self.assertTrue(flags_seen, "watched_files must use os.open with explicit flags")
        self.assertTrue(all(f & os.O_NOFOLLOW for f in flags_seen))
        self.assertTrue(all(f & os.O_NONBLOCK for f in flags_seen))
        self.assertEqual(files[str(path)], REAL_SHA256(b"abc").hexdigest())

    def test_watched_files_ignores_a_path_swapped_to_a_fifo(self):
        watch = self.root / "watch-fifo"
        watch.mkdir()
        path = watch / "swap.txt"
        os.mkfifo(path)
        regular = self.root / "stats.txt"
        regular.write_bytes(b"abc")
        self.m.WATCH_GLOBS = [str(path)]
        fake_stat = os.stat(regular)
        with mock.patch.object(os, "lstat", return_value=fake_stat):
            files = self.m.watched_files()
        self.assertEqual(files.get(str(path)), "unstable")   # flagged, never opened for hashing

    def test_watched_files_hashes_in_chunks_and_caps_large_files(self):
        watch = self.root / "watch"
        watch.mkdir()
        small, big = watch / "small.txt", watch / "big.txt"
        payload = b"hello world, hashed in several chunks"
        small.write_bytes(payload)
        big.write_bytes(b"x" * 4096)
        self.m.WATCH_GLOBS = [str(watch / "*")]
        self.m.HASH_MAX_BYTES = 1024
        self.m.HASH_CHUNK = 8

        class FakeHash:
            instances = []

            def __init__(self):
                self.chunks = []
                self.instances.append(self)

            def update(self, chunk):
                self.chunks.append(chunk)

            def hexdigest(self):
                return REAL_SHA256(b"".join(self.chunks)).hexdigest()

        with mock.patch.object(self.m.hashlib, "sha256", FakeHash):
            files = self.m.watched_files()
        self.assertEqual(files[str(small)], REAL_SHA256(payload).hexdigest())
        self.assertTrue(str(big) not in files or files[str(big)].startswith("big:"))
        self.assertTrue(any(len(h.chunks) > 1 for h in FakeHash.instances))


class StatAndWriteTests(HelperTestCase):
    def test_file_stat_handles_oserror(self):
        path = self.root / "file"
        path.write_bytes(b"x")
        size, mtime = self.m.file_stat(str(path))
        self.assertEqual(size, 1)
        self.assertAlmostEqual(mtime, os.path.getmtime(path), places=3)
        with mock.patch.object(self.m.os, "stat", side_effect=OSError("gone")):
            self.assertIsNone(self.m.file_stat(str(path)))

    def test_cmd_errors_caches_stat_per_path(self):
        path = self.root / "err.log"
        path.write_text("traceback\n")
        with mock.patch.object(self.m, "log_sources", return_value={"bot": [("stderr", str(path), None)]}), \
                mock.patch.object(self.m, "tail", return_value=["traceback"]), \
                mock.patch.object(self.m.os, "stat", wraps=os.stat) as stat_mock:
            out = self.m.cmd_errors()
        stat_calls = [c for c in stat_mock.call_args_list if c.args and c.args[0] == str(path)]
        self.assertEqual(len(stat_calls), 1)   # one stat shared by size/mtime/age
        self.assertIn("traceback", out)

    def test_cmd_errors_skips_files_that_vanish(self):
        with mock.patch.object(self.m, "log_sources", return_value={"bot": [("stderr", "/gone", None)]}), \
                mock.patch.object(self.m, "tail", return_value=["traceback"]), \
                mock.patch.object(self.m.os, "stat", side_effect=OSError("gone")):
            out = self.m.cmd_errors()
        self.assertNotIn("bot (stderr", out)

    def test_atomic_write_creates_private_file_without_leftovers(self):
        target = self.state / "nested" / "baseline.json"
        self.m.atomic_write(str(target), '{"ts": 1}')
        self.assertEqual(target.read_text(), '{"ts": 1}')
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_baseline_write_is_atomic(self):
        target = self.root / "baseline.json"
        self.m.BASELINE = str(target)
        with mock.patch.dict(os.environ, {"SUDO_USER": "admin"}), \
                mock.patch.object(self.m, "watched_files", return_value={}), \
                mock.patch.object(self.m, "listening", return_value=set()), \
                mock.patch.object(self.m, "atomic_write", wraps=self.m.atomic_write) as write_mock:
            out = self.m.cmd_baseline()
        self.assertEqual(write_mock.call_count, 1)
        self.assertEqual(write_mock.call_args.args[0], str(target))
        self.assertIn("Baseline saved", out)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)


class RedactionTests(HelperTestCase):
    def test_health_redacts_raw_hostname(self):
        out = self.health_output(self.m, "node-token=abcdefghij&tail")
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("tail", out)
        self.assertIn("<b>", out)

    def test_security_redacts_raw_preload_before_escaping(self):
        pathlib.Path(self.m.BASELINE).write_text("{bad")
        with mock.patch.object(self.m, "integrity", return_value={"files": [], "ports": []}), \
                mock.patch.object(self.m, "sh", return_value=""), \
                mock.patch.object(self.m, "tmp_exec_files", return_value=[]), \
                mock.patch.object(self.m, "preload", return_value="token=abcdefghij&tail"), \
                mock.patch.object(self.m, "blocked_out_packets", return_value=0):
            out = self.m.cmd_security()
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("tail", out)

    def test_tail_reads_bounded_bytes(self):
        path = self.root / "long.log"
        path.write_bytes(b"A" * 5000 + b"\n")

        class GrowingFile(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.read_sizes = []

            def read(self, size=-1):
                self.read_sizes.append(size)
                return super().read(size)

        fake = GrowingFile(path.read_bytes())
        real_open = open

        def fake_open(file, *args, **kwargs):
            if os.fspath(file) == str(path):
                return fake
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=fake_open):
            lines = self.m.tail(str(path), 1)
        self.assertEqual(len(lines), 1)
        self.assertTrue(fake.read_sizes)
        self.assertTrue(0 < fake.read_sizes[-1] <= 401)


class TrafficAndUnitsTests(HelperTestCase):
    def test_cmd_check_no_longer_parses_access_logs(self):
        def boom(*_a, **_k):
            raise AssertionError("cmd_check must not parse nginx logs")
        with mock.patch.object(self.m, "integrity", return_value={"files": [], "ports": []}), \
                mock.patch.object(self.m, "backup_files", return_value=[]), \
                mock.patch.object(self.m, "net_bytes", return_value=(0, 0)), \
                mock.patch.object(self.m, "disk", return_value={"used": 0, "total": 0, "pct": 0}), \
                mock.patch.object(self.m, "outbound_odd", return_value=[]), \
                mock.patch.object(self.m, "odd_processes", return_value=[]), \
                mock.patch.object(self.m, "cpu_pct", return_value=0), \
                mock.patch.object(self.m, "meminfo", return_value={"pct": 0}), \
                mock.patch.object(self.m.os, "getloadavg", return_value=(0.0, 0.0, 0.0)), \
                mock.patch.object(self.m, "uptime_s", return_value=0), \
                mock.patch.object(self.m, "pm2_apps", return_value={}), \
                mock.patch.object(self.m, "containers", return_value={}), \
                mock.patch.object(self.m, "units", return_value={}), \
                mock.patch.object(self.m, "blocked_out_packets", return_value=0), \
                mock.patch.object(self.m, "preload", return_value=""), \
                mock.patch.object(self.m, "tmp_exec_files", return_value=[]), \
                mock.patch.object(self.m, "ssh_new_logins", return_value=[]), \
                mock.patch.object(self.m, "cert_list", return_value=[]), \
                mock.patch.object(self.m, "traffic_summary", side_effect=boom):
            payload = json.loads(self.m.cmd_check())
        self.assertNotIn("traffic", payload)
        self.assertIn("integrity", payload)

    def test_cmd_check_traffic_is_empty_without_nginx(self):
        with mock.patch.object(self.m, "access_logs", return_value=[]):
            self.assertEqual(json.loads(self.m.cmd_check_traffic()), {})

    def test_cmd_check_traffic_returns_the_five_minute_summary(self):
        summary = {"req": 42, "err5": 1, "served": 40, "top_ip": "203.0.113.9", "top_ip_n": 9}
        with mock.patch.object(self.m, "access_logs", return_value=["/var/log/nginx/access.log"]), \
                mock.patch.object(self.m, "traffic_summary", return_value=summary):
            self.assertEqual(json.loads(self.m.cmd_check_traffic()), summary)

    def test_units_batches_systemctl_show(self):
        self.m.UNIT_CANDIDATES = ["nginx"]
        self.m.EXTRA_UNITS = ["missing"]
        show_calls = []

        def fake_sh(cmd, timeout=20):
            if cmd[:2] == ["systemctl", "list-unit-files"]:
                return "nginx.service enabled\npm2-app.service enabled\n"
            if cmd[:2] == ["systemctl", "show"]:
                show_calls.append(cmd)
                properties = {"-p", "Id", "ActiveState", "NRestarts", "--no-pager"}
                units = [a for a in cmd[2:] if a not in properties and a != "missing"]
                return "\n".join(f"Id={u if '.' in u else u + '.service'}\n"
                                 f"ActiveState=active\nNRestarts=4\n" for u in units)
            return ""

        with mock.patch.object(self.m, "sh", side_effect=fake_sh):
            out = self.m.units()
        self.assertEqual(out["nginx"], {"st": "active", "rs": 4})
        self.assertEqual(out["pm2-app"], {"st": "active", "rs": 4})
        self.assertEqual(out["missing"], {"st": "unknown", "rs": None})
        self.assertEqual(len(show_calls), 1)          # three units, one systemctl process


if __name__ == "__main__":
    unittest.main()
