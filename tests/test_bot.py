"""Regression tests for the fleet bot (stdlib only)."""
import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load_bot():
    os.environ["VPSBOT_CLUSTER"] = str(ROOT / "does-not-exist.conf")
    os.environ["VPSBOT_TOKEN"] = "123456789:TEST_TOKEN_VALUE"
    os.environ["VPSBOT_CHAT_ID"] = "1"
    spec = importlib.util.spec_from_file_location("vpsbot_bot_under_test", ROOT / "bot.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LockAwareDict(dict):
    """Fails loudly when read outside the owning monitor's lock."""

    def __init__(self, lock, **kwargs):
        super().__init__(**kwargs)
        self.lock = lock

    def values(self):
        if not self.lock.locked():
            raise AssertionError("active dict read without monitor lock")
        return super().values()

    def pop(self, *a, **kw):
        if not self.lock.locked():
            raise AssertionError("active dict mutated without monitor lock")
        return super().pop(*a, **kw)


class FakeHistory:
    def __init__(self, rows=()):
        self.rows = list(rows)

    def q(self, sql, *args):
        return list(self.rows)


def fake_node(alias):
    n = types.SimpleNamespace()
    n.alias = alias
    n.local, n.host, n.user = True, "", "vpsbot"
    n.port, n.key, n.helper, n.timeout = "22", "", "/usr/local/sbin/vpsbot-query", 30.0
    return n


class AuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def test_private_chat_owner_is_authorized(self):
        self.assertTrue(self.bot.authorized({"id": 1, "type": "private"}, {"id": 1}))

    def test_private_chat_stranger_is_rejected(self):
        self.assertFalse(self.bot.authorized({"id": 1, "type": "private"}, {"id": 2}))

    def test_group_member_is_not_authorized_by_chat_id_alone(self):
        self.assertFalse(self.bot.authorized({"id": 1, "type": "supergroup"}, {"id": 2}))

    def test_allowlisted_group_member_is_authorized(self):
        with mock.patch.object(self.bot, "ALLOWED_USERS", {2}):
            self.assertTrue(self.bot.authorized({"id": 1, "type": "supergroup"}, {"id": 2}))


class RolesAndAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.hist = self.bot.History(os.path.join(self.tmp.name, "history.db"))
        node = fake_node("web1")
        monitor = types.SimpleNamespace(node=node, hist=FakeHistory(), T={})
        self.patches = [
            mock.patch.object(self.bot, "_AUDIT_HISTORY", self.hist),
            mock.patch.object(self.bot, "tg"),
            mock.patch.object(self.bot, "CHAT_ID", 1),
            mock.patch.object(self.bot, "ADMINS", {1, 2}),
            mock.patch.object(self.bot, "VIEWERS", {3}),
            mock.patch.object(self.bot, "ALLOWED_USERS", {1, 2, 3}),
            mock.patch.object(self.bot, "ROLES_CONFIGURED", True),
            mock.patch.object(self.bot, "NODES", [node]),
            mock.patch.object(self.bot, "MONITORS", {"web1": monitor}),
            mock.patch.object(self.bot, "DEFAULT_ALIAS", "web1"),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_roles_owner_admin_viewer_and_unknown(self):
        self.assertEqual(self.bot.role_of(1), "admin")
        self.assertEqual(self.bot.role_of(2), "admin")
        self.assertEqual(self.bot.role_of(3), "viewer")
        self.assertIsNone(self.bot.role_of(99))

    def test_group_authorization_uses_role_sets(self):
        chat = {"id": 1, "type": "supergroup"}
        self.assertTrue(self.bot.authorized(chat, {"id": 3}))
        self.assertFalse(self.bot.authorized(chat, {"id": 99}))
        self.assertFalse(self.bot.authorized({"id": 1, "type": "private"}, {"id": 2}))

    def test_viewer_cannot_run_admin_command(self):
        with mock.patch.object(self.bot, "run") as run, mock.patch.object(self.bot, "deliver") as deliver:
            self.bot.handle("/ack web1 1", {"id": 3, "username": "viewer"})
        run.assert_not_called()
        self.assertIn("Admins only", deliver.call_args[0][0]["text"])
        rows = self.hist.q("SELECT action, detail, who FROM audit")
        self.assertEqual(rows[0][0], "denied")
        self.assertIn("@viewer", rows[0][2])

    def test_admin_command_is_audited_with_actor(self):
        with mock.patch.object(self.bot, "run", return_value={"text": "ok"}), \
             mock.patch.object(self.bot, "deliver"):
            self.bot.handle("/mute web1 5", {"id": 2, "username": "boss"})
        rows = self.hist.q("SELECT action, detail, user_id FROM audit")
        self.assertEqual(rows[0][0], "command")
        self.assertIn("/mute web1 5", rows[0][1])
        self.assertEqual(rows[0][2], 2)

    def test_viewer_read_command_is_allowed_and_audited(self):
        with mock.patch.object(self.bot, "run", return_value={"text": "ok"}), \
             mock.patch.object(self.bot, "deliver"):
            self.bot.handle("/health web1", {"id": 3})
        rows = self.hist.q("SELECT action FROM audit")
        self.assertEqual(rows[0][0], "command")

    def test_viewer_cannot_acknowledge_via_callback(self):
        with mock.patch.object(self.bot, "tg"), mock.patch.object(self.bot, "deliver") as deliver, \
             mock.patch.object(self.bot, "MONITORS", {}):
            self.bot.handle_callback({"id": "cb1", "data": "a:web1|1", "message": {"message_id": 7}},
                                     {"id": 3, "username": "viewer"})
        self.assertIn("Admins only", deliver.call_args[0][0]["text"])
        self.assertEqual(self.hist.q("SELECT action FROM audit")[0][0], "denied")

    def test_viewer_cannot_reach_admin_command_via_navigation_callback(self):
        for data in ("c:web1|ack", "c:web1|mute", "s:web1|1|30", "r:diag", "r:web1|diag", "r:web1|audit",
                     "c:web1|note hello"):
            with self.subTest(data=data), mock.patch.object(self.bot, "tg"), \
                 mock.patch.object(self.bot, "run") as run, \
                 mock.patch.object(self.bot, "deliver") as deliver:
                self.bot.handle_callback({"id": "cb", "data": data, "message": {"message_id": 7}}, {"id": 3})
            run.assert_not_called()
            self.assertIn("Admins only", deliver.call_args[0][0]["text"])

    def test_viewer_can_use_readonly_callback(self):
        with mock.patch.object(self.bot, "tg"), \
             mock.patch.object(self.bot, "run", return_value={"text": "ok", "pre": False}) as run, \
             mock.patch.object(self.bot, "deliver"):
            self.bot.handle_callback({"id": "cb2", "data": "r:apps", "message": {"message_id": 7}}, {"id": 3})
        run.assert_called_once_with("apps")

    def test_alerts_hide_admin_buttons_from_viewers(self):
        monitor = types.SimpleNamespace(
            node=fake_node("web1"), lock=threading.Lock(),
            active={1: {"msg": "down", "under": None, "acked": False, "snoozed_until": 0, "id": 1}})
        with mock.patch.object(self.bot, "MONITORS", {"web1": monitor}), \
             mock.patch.object(self.bot, "NODES", [monitor.node]), \
             mock.patch.object(self.bot, "tg"), mock.patch.object(self.bot, "deliver") as deliver:
            self.bot.handle("/alerts", {"id": 3})
            viewer_buttons = [b[1] for b in deliver.call_args[0][0].get("buttons", [])]
            self.bot.handle("/alerts", {"id": 2})
            admin_buttons = [b[1] for b in deliver.call_args[0][0].get("buttons", [])]
        self.assertFalse(viewer_buttons)
        self.assertTrue(any(b.startswith("a:") for b in admin_buttons))

    def test_audit_command_is_admin_only_even_when_run_directly(self):
        self.hist.add_audit(time.time(), 2, "@boss", "command", "/ack web1 1")
        previous = getattr(self.bot._actor_local, "id", None)
        try:
            self.bot._actor_local.id = 3
            denied = self.bot.run("audit 5")
            self.bot._actor_local.id = 2
            allowed = self.bot.run("audit 5")
        finally:
            if previous is None:
                del self.bot._actor_local.id
            else:
                self.bot._actor_local.id = previous
        self.assertIn("Admins only", denied["text"])
        self.assertIn("@boss", allowed["text"])
        self.assertIn("/ack web1 1", allowed["text"])

    def test_audit_view_escapes_html_and_redacts_secrets(self):
        token = "123456789:" + "C" * 35
        self.hist.add_audit(time.time(), 2, "<b>@boss</b>", "command", f"/health {token} <script>")
        self.bot._actor_local.id = 2
        try:
            text = self.bot.run("audit 5")["text"]
        finally:
            del self.bot._actor_local.id
        self.assertNotIn(token, text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("[REDACTED", text)

    def test_audit_actor_name_is_redacted_at_rest(self):
        token = "123456789:" + "D" * 35
        self.bot.audit("command", "/health", {"id": 2, "username": token})
        who = self.hist.q("SELECT who FROM audit")[0][0]
        self.assertNotIn(token, who)
        self.assertIn("[REDACTED", who)

    def test_prune_runs_independently_of_the_daily_report(self):
        hist = mock.Mock()
        last = time.time()
        self.assertEqual(self.bot.prune_due(hist, last), last)
        hist.prune.assert_not_called()
        self.assertGreaterEqual(self.bot.prune_due(hist, last - 7200), last)
        hist.prune.assert_called_once_with()

    def test_legacy_allowlist_keeps_full_access_without_explicit_roles(self):
        with mock.patch.dict(os.environ, {"VPSBOT_ALLOWED_USERS": "5, 6"}, clear=True), \
             mock.patch.object(self.bot, "_file_mapping", return_value={}):
            self.bot.apply_roles({}, 1)
        self.assertFalse(self.bot.ROLES_CONFIGURED)
        self.assertEqual(self.bot.ALLOWED_USERS, {5, 6})
        self.assertEqual(self.bot.role_of(5), "admin")

    def test_audit_detail_is_bounded(self):
        self.bot.audit("command", "x" * 5000, {"id": 2})
        self.assertLessEqual(len(self.hist.q("SELECT detail FROM audit")[0][0]), 300)

    def test_audit_rows_are_pruned_with_history(self):
        self.hist.add_audit(time.time() - 200 * 86400, 2, "@boss", "command", "old")
        self.hist.prune()
        self.assertEqual(self.hist.q("SELECT * FROM audit"), [])


class CallbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def test_refresh_after_error_does_not_raise_keyerror(self):
        sent = []
        with mock.patch.object(self.bot, "tg", side_effect=lambda method, *a, **k: sent.append(method)), \
             mock.patch.object(self.bot, "run", return_value={"text": "⚠️ unreachable", "pre": False}):
            cq = {"id": "cb1", "data": "r:apps",
                  "message": {"message_id": 7, "chat": {"id": 1, "type": "private"}}}
            self.bot.handle_callback(cq)
        self.assertIn("editMessageText", sent)

    def test_long_callback_data_is_wrapped_and_resolved_back(self):
        payload = "web1|graph site:" + "h" * 60
        long_data = "r:" + payload
        markup = self.bot.keyboard([("site", long_data)])
        data = markup["inline_keyboard"][0][0]["callback_data"]
        self.assertLessEqual(len(data.encode()), 64)
        with mock.patch.object(self.bot, "tg"), \
             mock.patch.object(self.bot, "run", return_value={"text": "ok", "pre": False}) as run:
            self.bot.handle_callback({"id": "cb2", "data": data, "message": {"message_id": 7}})
        run.assert_called_once_with(payload)

    def test_evicted_wrapped_callback_reports_expiry(self):
        sent = []
        with mock.patch.object(self.bot, "_CALLBACK_ALIASES", {}), \
             mock.patch.object(self.bot, "audit"), \
             mock.patch.object(self.bot, "tg", side_effect=lambda method, data=None, **kw: sent.append((method, data))):
            self.bot.handle_callback({"id": "cb-expired", "data": "g:" + "a" * 16,
                                      "message": {"message_id": 7}})
        texts = [str(d.get("text", "")) for m, d in sent if m == "sendMessage"]
        self.assertTrue(any("expired" in t.lower() for t in texts), texts)

    def test_edit_without_buttons_omits_reply_markup(self):
        calls = []
        with mock.patch.object(self.bot, "tg", side_effect=lambda m, d, **k: calls.append((m, d))), \
             mock.patch.object(self.bot, "run", return_value={"text": "ok", "pre": False}):
            self.bot.handle_callback({"id": "cb3", "data": "r:apps", "message": {"message_id": 7}})
        edit = [d for m, d in calls if m == "editMessageText"]
        self.assertEqual(len(edit), 1)
        self.assertNotIn("reply_markup", edit[0])

    def test_forced_node_wins_over_argument_that_looks_like_a_node(self):
        calls = []
        nodes = {a: types.SimpleNamespace(node=fake_node(a), hist=FakeHistory()) for a in ("web1", "web2")}
        with mock.patch.object(self.bot, "MONITORS", nodes), \
             mock.patch.object(self.bot, "query", side_effect=lambda node, *args, **kw: calls.append((node.alias, args)) or (0, "ok")):
            self.bot.run("logs web2", forced="web1")
        self.assertEqual(calls, [("web1", ("logs", "web2"))])

    def test_log_name_that_matches_an_alias_is_not_treated_as_node(self):
        calls = []
        nodes = {a: types.SimpleNamespace(node=fake_node(a), hist=FakeHistory()) for a in ("web1", "nginx")}
        with mock.patch.object(self.bot, "MONITORS", nodes), \
             mock.patch.object(self.bot, "NODES", [nodes["web1"].node]), \
             mock.patch.object(self.bot, "DEFAULT_ALIAS", "web1"), \
             mock.patch.object(self.bot, "query", side_effect=lambda node, *args, **kw: calls.append((node.alias, args)) or (0, "ok")):
            self.bot.run("logs nginx 50")
        self.assertEqual(calls, [("web1", ("logs", "nginx", "50"))])


class GraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def test_db_graph_skips_null_sizes(self):
        hist = FakeHistory([(1, None), (2, 100), (3, 110)])
        png, caption = self.bot.graph(hist, "db:redis", "24h", node=fake_node("web1"))
        self.assertTrue(png)
        self.assertIn("redis", caption)

    def test_fleet_graph_supports_more_than_eight_servers(self):
        nodes = [fake_node(f"n{i}") for i in range(9)]
        hist = FakeHistory([(1, 10), (2, 11)])
        with mock.patch.object(self.bot, "NODES", nodes):
            png, caption = self.bot.graph(hist, "cpu", "24h")
        self.assertTrue(png)
        self.assertIn("n8", caption)

    def test_graph_caption_reports_the_effective_clamped_range(self):
        hist = FakeHistory([(1, 10), (2, 11)])
        _png, caption = self.bot.graph(hist, "cpu", "99d")
        self.assertIn("last 8d", caption)
        self.assertNotIn("99d", caption)

    def test_keyboard_never_exceeds_telegram_button_limit(self):
        markup = self.bot.keyboard([(f"btn{i}", f"c:{i}") for i in range(150)])
        buttons = sum(len(row) for row in markup["inline_keyboard"])
        self.assertLessEqual(buttons, 100)

    def test_graph_menu_hints_when_options_are_truncated(self):
        hist = FakeHistory([(f"app{i}",) for i in range(40)])
        payload = self.bot.graph_menu_payload(hist, fake_node("web1"))
        self.assertLessEqual(len(payload["buttons"]), self.bot.TELEGRAM_BUTTON_LIMIT)
        self.assertIn("truncated", payload["text"].lower())


class ThreadSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def test_fleet_summary_reads_active_alerts_under_lock(self):
        import threading
        lock = threading.Lock()
        active = LockAwareDict(lock, cpu={"msg": "hot", "under": None})
        node = fake_node("web1")
        monitor = types.SimpleNamespace(
            node=node, fail=0, last_err="", active=active, lock=lock,
            prev={"cpu": 1.0, "mem": 2.0, "disk": 3.0, "uptime": 100, "apps": {}, "docker": {}},
            prev_ts=time.time() - 5)
        with mock.patch.object(self.bot, "NODES", [node]), \
             mock.patch.object(self.bot, "MONITORS", {"web1": monitor}):
            result = self.bot.fleet_summary()
        self.assertIn("web1", result["text"])


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def remote_node(self):
        n = fake_node("web1")
        n.local, n.host = False, "example.org"
        return n

    def ok_result(self):
        return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

    def test_background_queries_never_exceed_the_slot_limit(self):
        node = self.remote_node()
        active = peak = 0
        guard = threading.Lock()

        def fake_run(argv, **kwargs):
            nonlocal active, peak
            with guard:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with guard:
                active -= 1
            return self.ok_result()

        with mock.patch.object(self.bot, "_bg_slots", threading.BoundedSemaphore(2)), \
             mock.patch.object(self.bot.subprocess, "run", side_effect=fake_run):
            threads = [threading.Thread(target=lambda: self.bot.query(node, "health")) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertLessEqual(peak, 2)

    def test_interactive_query_bypasses_background_slots(self):
        node = self.remote_node()
        held = threading.BoundedSemaphore(1)
        held.acquire()
        with mock.patch.object(self.bot, "_bg_slots", held), \
             mock.patch.object(self.bot.subprocess, "run", return_value=self.ok_result()):
            self.assertEqual(self.bot.query(node, "health", interactive=True), (0, "ok"))

    def test_background_query_bypasses_interactive_slots(self):
        node = self.remote_node()
        held = threading.BoundedSemaphore(1)
        held.acquire()
        with mock.patch.object(self.bot, "_fg_slots", held), \
             mock.patch.object(self.bot.subprocess, "run", return_value=self.ok_result()):
            self.assertEqual(self.bot.query(node, "health"), (0, "ok"))

    def test_ssh_argv_reuses_a_short_owner_only_control_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            node = self.remote_node()
            with mock.patch.object(self.bot, "SSH_SOCKET_DIR", tmp):
                argv = self.bot.ssh_argv(node, ["health"])
        self.assertIn("ControlMaster=auto", argv)
        self.assertIn("ControlPersist=300", argv)
        paths = [x.split("=", 1)[1] for x in argv if x.startswith("ControlPath=")]
        self.assertEqual(len(paths), 1)
        self.assertTrue(paths[0].startswith(tmp + os.sep))
        self.assertLessEqual(len(paths[0]), 104)
        self.assertIn("--", argv)
        self.assertIn("sudo -n /usr/local/sbin/vpsbot-query health", argv[-1])

    def test_ssh_socket_is_unique_per_user_host_port_and_key(self):
        a, b = self.remote_node(), self.remote_node()
        b.port = "2222"
        with mock.patch.object(self.bot, "SSH_SOCKET_DIR", "/var/lib/vpsbot/ssh"):
            self.assertNotEqual(self.bot.ssh_socket(a), self.bot.ssh_socket(b))
            self.assertNotEqual(self.bot.ssh_socket(a), self.bot.ssh_socket(fake_node("other")))

    def test_long_socket_paths_disable_reuse_instead_of_failing(self):
        node = self.remote_node()
        with mock.patch.object(self.bot, "SSH_SOCKET_DIR", "/x" * 60):
            argv = self.bot.ssh_argv(node, [])
        self.assertFalse(any(x.startswith("ControlPath=") for x in argv))
        self.assertIn("ssh", argv)

    def test_ssh_dir_is_created_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "ssh")
            with mock.patch.object(self.bot, "SSH_SOCKET_DIR", target):
                self.bot.ensure_ssh_dir()
            self.assertEqual(oct(os.stat(target).st_mode & 0o777), "0o700")

    def test_jitter_helpers_are_bounded(self):
        with mock.patch.object(self.bot.random, "uniform", return_value=2.5):
            self.assertEqual(self.bot.start_delay(0), 2.5)
            self.assertEqual(self.bot.start_delay(self.bot.SSH_SLOTS), 7 + 2.5)
        with mock.patch.object(self.bot.random, "uniform", return_value=-5):
            self.assertEqual(self.bot.loop_delay(), self.bot.CHECK_EVERY - 5)
        with mock.patch.object(self.bot.random, "uniform", return_value=-100):
            self.assertEqual(self.bot.loop_delay(), 10)

    def test_slot_count_clamps_and_falls_back(self):
        with mock.patch.dict(os.environ, {"VPSBOT_SSH_SLOTS": "0"}):
            self.assertEqual(self.bot._slot_count("VPSBOT_SSH_SLOTS", 6, 1, 32), 1)
        with mock.patch.dict(os.environ, {"VPSBOT_SSH_SLOTS": "99"}):
            self.assertEqual(self.bot._slot_count("VPSBOT_SSH_SLOTS", 6, 1, 32), 32)
        with mock.patch.dict(os.environ, {"VPSBOT_SSH_SLOTS": "garbage"}):
            self.assertEqual(self.bot._slot_count("VPSBOT_SSH_SLOTS", 6, 1, 32), 6)

    def test_query_releases_slot_on_unexpected_exception(self):
        node = self.remote_node()
        slots = threading.BoundedSemaphore(1)
        with mock.patch.object(self.bot, "_bg_slots", slots), \
             mock.patch.object(self.bot.subprocess, "run", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.bot.query(node, "health")
        self.assertTrue(slots.acquire(blocking=False))

    def test_control_path_limit_is_measured_in_bytes(self):
        node = self.remote_node()
        long_dir = "/tmp/" + "я" * 40
        with mock.patch.object(self.bot, "SSH_SOCKET_DIR", long_dir):
            argv = self.bot.ssh_argv(node, [])
        self.assertFalse(any(x.startswith("ControlPath=") for x in argv))

    def test_rotating_the_key_file_changes_the_control_socket(self):
        node = self.remote_node()
        node.key = "/tmp/fake-key"
        with mock.patch.object(self.bot, "SSH_SOCKET_DIR", "/var/lib/vpsbot/ssh"), \
             mock.patch.object(self.bot.os, "stat", return_value=types.SimpleNamespace(st_size=100, st_mtime=1)):
            first = self.bot.ssh_socket(node)
        with mock.patch.object(self.bot, "SSH_SOCKET_DIR", "/var/lib/vpsbot/ssh"), \
             mock.patch.object(self.bot.os, "stat", return_value=types.SimpleNamespace(st_size=100, st_mtime=2)):
            second = self.bot.ssh_socket(node)
        self.assertNotEqual(first, second)

    def test_uncorrectable_ssh_dir_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(self.bot, "SSH_SOCKET_DIR", os.path.join(tmp, "ssh")), \
             mock.patch.object(self.bot.os, "chmod", side_effect=OSError("no permission")):
            with self.assertRaises(OSError):
                self.bot.ensure_ssh_dir()


class ConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def test_duplicate_server_aliases_are_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write("[bot]\ntoken = t\nchat_id = 1\n\n[server:web1]\ntype = local\n\n"
                    "[Server:web1]\ntype = local\n")
            path = f.name
        try:
            with self.assertRaises(SystemExit):
                self.bot._parse_cluster(path)
        finally:
            os.unlink(path)

    def write_conf(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_cadence_reads_env_and_clamps(self):
        cases = [("180", 180), ("1", 30), ("999999", 3600), ("garbage", 60)]
        for raw, expected in cases:
            with mock.patch.dict(os.environ, {"CHECK_EVERY": raw}):
                self.assertEqual(self.bot._cadence("CHECK_EVERY", 60, 30, 3600), expected)

    def test_cadence_falls_back_to_the_config_file(self):
        with mock.patch.dict(os.environ, {"SITES_EVERY": ""}), \
                mock.patch.object(self.bot, "_file_mapping", return_value={"sites_every": "900"}):
            self.assertEqual(self.bot._cadence("SITES_EVERY", 300, 60, 86400), 900)


        path = self.write_conf("[bot]\ntoken = t\nchat_id = 1\nallowed_users = 2, 3\n\n"
                               "[ssh]\nport = 22\n\n[server:hub]\ntype = local\n")
        self.assertEqual(self.bot.validate_cluster(path), [])

    def test_validation_collects_all_errors(self):
        path = self.write_conf("[bot]\nchat_id = nope\nallowed_users = abc\nheartbeat_url = ftp://bad\n"
                               "cpu_alert = warm\n\n[ssh]\nport = nope\n\n"
                               "[server:hub]\ntype = local\n\n[Server:hub]\ntype = local\n\n"
                               "[server:remote]\nhost = web1\n")
        errors = self.bot.validate_cluster(path)
        self.assertTrue(any("chat_id" in e for e in errors))
        self.assertTrue(any("allowed_users" in e for e in errors))
        self.assertTrue(any("heartbeat_url" in e for e in errors))
        self.assertTrue(any("cpu_alert" in e for e in errors))
        self.assertTrue(any("port" in e for e in errors))
        self.assertTrue(any("duplicate" in e.lower() for e in errors))
        self.assertTrue(any("SSH key" in e for e in errors))

    def test_validator_rejects_impossible_thresholds_and_chat_id(self):
        path = self.write_conf("[bot]\ntoken = t\nchat_id = 0\ndaily_hour = 99\ncpu_alert = nan\n\n"
                               "[server:hub]\ntype = local\n")
        errors = self.bot.validate_cluster(path)
        self.assertTrue(any("chat_id" in e for e in errors))
        self.assertTrue(any("daily_hour" in e for e in errors))
        self.assertTrue(any("cpu_alert" in e for e in errors))

    def test_load_config_refuses_invalid_thresholds(self):
        path = self.write_conf("[bot]\ntoken = t\nchat_id = 1\ncpu_alert = nan\n\n"
                                "[server:hub]\ntype = local\n")
        with mock.patch.object(self.bot, "CLUSTER_FILE", path):
            with self.assertRaises(SystemExit):
                self.bot.load_config()

    def test_check_config_cli_reports_huge_chat_id_without_traceback(self):
        path = self.write_conf("[bot]\ntoken = t\nchat_id = " + "9" * 400 + "\n\n"
                                "[server:hub]\ntype = local\n")
        proc = subprocess.run([sys.executable, str(ROOT / "bot.py"), "--check-config", path],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("chat_id", proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_validator_accepts_token_from_systemd_env_file(self):
        path = self.write_conf("[server:hub]\ntype = local\n")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(self.bot, "_file_mapping",
                               return_value={"vpsbot_token": "123:ABC", "vpsbot_chat_id": "42"}):
            errors = self.bot.validate_cluster(path)
            snap = self.bot._config_snapshot(path)
        self.assertEqual([e for e in errors if "token" in e or "chat_id" in e], [])
        self.assertEqual(snap["token"], "123:ABC")
        self.assertEqual(snap["chat"], 42)

    def test_validator_checks_role_ids(self):
        path = self.write_conf("[bot]\ntoken = t\nchat_id = 1\nadmins = 2, abc\nviewers = nope\n\n"
                               "[server:hub]\ntype = local\n")
        errors = self.bot.validate_cluster(path)
        self.assertTrue(any("admins" in e for e in errors))
        self.assertTrue(any("viewers" in e for e in errors))

    def test_check_config_cli_reports_role_errors_without_traceback(self):
        path = self.write_conf("[bot]\ntoken = t\nchat_id = 1\nviewers = abc\n\n[server:hub]\ntype = local\n")
        proc = subprocess.run([sys.executable, str(ROOT / "bot.py"), "--check-config", path],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("viewers", proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_snapshot_contains_roles(self):
        path = self.write_conf("[bot]\ntoken = t\nchat_id = 1\nallowed_users = 3\nadmins = 2\n"
                               "viewers = 4, 5\n\n[server:hub]\ntype = local\n")
        snap = self.bot._config_snapshot(path)
        self.assertEqual(snap["admins"], {2})
        self.assertEqual(snap["viewers"], {4, 5})
        self.assertEqual(snap["allowed"], {3})

    def test_parser_errors_do_not_leak_the_token(self):
        token = "123456789:" + "A" * 35
        path = self.write_conf(f"token = {token}\n[bot]\nchat_id = 1\n\n[server:hub]\ntype = local\n")
        errors = self.bot.validate_cluster(path)
        self.assertTrue(errors)
        self.assertNotIn(token, " ".join(errors))
        self.assertIn("[REDACTED]", " ".join(errors))


class DiagnosticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = os.path.join(self.tmp.name, "cluster.conf")
        with open(self.conf, "w") as f:
            f.write("[bot]\ntoken = 123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nchat_id = 1\n")
        self.db = os.path.join(self.tmp.name, "history.db")
        with open(self.db, "wb") as f:
            f.write(b"x" * 4096)
        self.bot_file = os.path.join(self.tmp.name, "bot.py")
        with open(self.bot_file, "wb") as f:
            f.write(b"fake bot source")
        with open(self.bot_file, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        self.sums = os.path.join(self.tmp.name, "SHA256SUMS")
        with open(self.sums, "w") as f:
            f.write(f"{digest}  bot.py\n")

    def monitor(self, alias="web1", **entries):
        lock = threading.Lock()
        monitor = types.SimpleNamespace(
            node=fake_node(alias), lock=lock, active=entries, fail=0, last_err="",
            prev={"cpu": 1}, prev_ts=time.time() - 10, muted_until=0,
            hist=types.SimpleNamespace())
        return monitor

    def diag(self):
        with mock.patch.multiple(self.bot, CLUSTER_FILE=self.conf, DB_FILE=self.db,
                                 SUMS_FILE=self.sums, BOT_FILE=self.bot_file,
                                 TOKEN="123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                 HEARTBEAT_URL="", NODES=[self.monitor().node],
                                 MONITORS={"web1": self.monitor()}, last_poll_ok=time.time() - 3):
            return self.bot.diagnostics()["text"]

    def test_diag_reports_integrity_config_freshness_and_alerts(self):
        entry = {"id": 7, "msg": "hot", "under": None, "acked": 1,
                 "snoozed_until": time.time() + 600}
        hidden = {"id": 8, "msg": "slow", "under": "cpu", "acked": 0, "snoozed_until": 0}
        m = self.monitor(cpu=entry, site=hidden)
        m.muted_until = time.time() + 300
        m.prev_ts = time.time() - 120
        m.fail = 2
        m.last_err = "token=supersecret <script> http://user:pw@host/x"
        with mock.patch.multiple(self.bot, CLUSTER_FILE=self.conf, DB_FILE=self.db,
                                 SUMS_FILE=self.sums, BOT_FILE=self.bot_file,
                                 TOKEN="123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                 HEARTBEAT_URL="https://hc.example/123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                 NODES=[m.node], MONITORS={"web1": m}, last_poll_ok=time.time() - 3,
                                 _heartbeat_status={"ok": time.time() - 20, "fail": 0, "err": ""}):
            text = self.bot.diagnostics()["text"]
        self.assertIn("code: OK", text)
        self.assertIn("sha256:", text)
        self.assertIn("getUpdates: 3s ago", text)
        self.assertIn("web1", text)
        self.assertIn("active=1", text)
        self.assertIn("grouped=1", text)
        self.assertIn("acked=1", text)
        self.assertIn("snoozed=1", text)
        self.assertIn("muted: web1", text)
        self.assertIn("4.0K", text)
        self.assertIn("heartbeat: on", text)
        m.last_check_at = time.time() - 12
        m.last_check_dur = 1.25
        with mock.patch.multiple(self.bot, CLUSTER_FILE=self.conf, DB_FILE=self.db,
                                 SUMS_FILE=self.sums, BOT_FILE=self.bot_file,
                                 TOKEN="tok", HEARTBEAT_URL="", NODES=[m.node],
                                 MONITORS={"web1": m}, last_poll_ok=time.time() - 3,
                                 _heartbeat_status={"ok": 0, "fail": 0, "err": ""}):
            text2 = self.bot.diagnostics()["text"]
        self.assertIn("poll 1.2s", text2)
        self.assertIn("last OK 12s ago", text2)
        self.assertNotIn("supersecret", text)
        self.assertNotIn("123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", text)
        self.assertNotIn("user:pw", text)
        self.assertIn("&lt;script&gt;", text)

    def test_diag_flags_checksum_mismatch(self):
        with open(self.sums, "w") as f:
            f.write("0" * 64 + "  bot.py\n")
        self.assertIn("MISMATCH", self.diag())

    def test_fleet_and_diag_read_monitor_fields_under_lock(self):
        lock = threading.Lock()

        class Guarded:
            watched = {"prev", "prev_ts", "fail", "last_err", "active", "muted_until",
                       "last_check_at", "last_check_dur", "last_queue_dur"}

            def __init__(self, node):
                object.__setattr__(self, "lock", lock)
                object.__setattr__(self, "node", node)
                object.__setattr__(self, "prev", {"cpu": 1, "mem": 2, "disk": 3, "uptime": 100})
                object.__setattr__(self, "prev_ts", time.time() - 5)
                object.__setattr__(self, "fail", 0)
                object.__setattr__(self, "last_err", "")
                object.__setattr__(self, "muted_until", 0)
                object.__setattr__(self, "active", {})

            def __getattribute__(self, name):
                if name in Guarded.watched and not object.__getattribute__(self, "lock").locked():
                    raise AssertionError(f"{name} read without monitor lock")
                return object.__getattribute__(self, name)

        node = fake_node("web1")
        m = Guarded(node)
        with mock.patch.multiple(self.bot, NODES=[node], MONITORS={"web1": m},
                                 CLUSTER_FILE=self.conf, DB_FILE=self.db, last_poll_ok=time.time() - 1), \
             mock.patch.object(self.bot, "install_integrity", return_value=("OK", "abcdef")), \
             mock.patch.object(self.bot, "file_digest", return_value="abcdef"):
            self.bot.fleet_summary()
            self.bot.diagnostics()

    def test_diag_command_is_available_and_refreshable(self):
        with mock.patch.object(self.bot, "diagnostics", return_value={"text": "#html\nok", "pre": False, "refresh": "diag"}), \
             mock.patch.object(self.bot, "MONITORS", {"web1": self.monitor()}), \
             mock.patch.object(self.bot, "NODES", [self.monitor().node]):
            res = self.bot.run("diag web1")
        self.assertEqual(res["text"], "#html\nok")
        self.assertEqual(res["refresh"], "diag")
        self.assertIn(("diag", mock.ANY), self.bot.COMMANDS)


class ReloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        node = fake_node("web1")
        lock = threading.Lock()
        self.m = types.SimpleNamespace(node=node, lock=lock, active={}, fail=0, last_err="",
                                       muted_until=time.time() + 60,
                                       hist=types.SimpleNamespace(muted_until=lambda alias: 0),
                                       T={"cpu_alert": 90.0})
        self.patches = [
            mock.patch.object(self.bot, "CLUSTER_MODE", True),
            mock.patch.object(self.bot, "CLUSTER_FILE", os.path.join(self.tmp.name, "cluster.conf")),
            mock.patch.object(self.bot, "NODES", [node]),
            mock.patch.object(self.bot, "MONITORS", {"web1": self.m}),
            mock.patch.object(self.bot, "TOKEN", "tok"),
            mock.patch.object(self.bot, "CHAT_ID", 1),
            mock.patch.object(self.bot, "T_GLOBAL", {"cpu_alert": 90.0}),
            mock.patch.object(self.bot, "T_OVERRIDE", {}),
            mock.patch.object(self.bot, "ALLOWED_USERS", {1}),
            mock.patch.object(self.bot, "ADMINS", {1}),
            mock.patch.object(self.bot, "VIEWERS", set()),
            mock.patch.object(self.bot, "HEARTBEAT_URL", ""),
            mock.patch.object(self.bot, "_reload_requested", False),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def write(self, text):
        with open(self.bot.CLUSTER_FILE, "w") as f:
            f.write(text)

    def test_reload_applies_safe_settings_without_replacing_nodes(self):
        self.write("[bot]\ntoken = tok\nchat_id = 1\nallowed_users = 2,3\n"
                   "heartbeat_url = https://hc.example/x\ncpu_alert = 75\n\n"
                   "[server:web1]\ntype = local\nmem_alert = 70\n")
        status = self.bot.reload_config()
        self.assertIn("Reloaded", status)
        self.assertEqual(self.bot.thresholds_for(self.m.node)["cpu_alert"], 75.0)
        self.assertEqual(self.bot.thresholds_for(self.m.node)["mem_alert"], 70.0)
        self.assertEqual(self.m.T["cpu_alert"], 75.0)
        self.assertEqual(self.bot.ALLOWED_USERS, {2, 3})
        self.assertEqual(self.bot.HEARTBEAT_URL, "https://hc.example/x")
        self.assertEqual(self.m.muted_until, 0)
        self.assertIs(self.bot.NODES[0], self.m.node)

    def test_reload_changes_monitor_state_under_its_lock(self):
        class LockedMonitor(types.SimpleNamespace):
            def __setattr__(self, name, value):
                if name in ("T", "muted_until") and not self.lock.locked():
                    raise AssertionError(f"{name} written without monitor lock")
                super().__setattr__(name, value)

        m = LockedMonitor(node=self.m.node, lock=self.m.lock, active={}, fail=0, last_err="",
                          muted_until=time.time() + 60,
                          hist=types.SimpleNamespace(muted_until=lambda alias: 0), T={"cpu_alert": 90.0})
        with mock.patch.object(self.bot, "MONITORS", {"web1": m}):
            self.write("[bot]\ntoken = tok\nchat_id = 1\n\n[server:web1]\ntype = local\ncpu_alert = 75\n")
            self.assertIn("Reloaded", self.bot.reload_config())
        self.assertEqual(m.T["cpu_alert"], 75.0)

    def test_reload_applies_role_changes(self):
        self.write("[bot]\ntoken = tok\nchat_id = 1\nadmins = 7\nviewers = 8\n\n"
                   "[server:web1]\ntype = local\n")
        status = self.bot.reload_config()
        self.assertIn("Reloaded", status)
        self.assertEqual(self.bot.ADMINS, {1, 7})
        self.assertEqual(self.bot.VIEWERS, {8})
        self.assertEqual(self.bot.ALLOWED_USERS, {1, 7, 8})
        self.assertEqual(self.bot.role_of(8), "viewer")
        self.assertEqual(self.bot.role_of(7), "admin")

    def test_reload_refuses_changed_server_list(self):
        self.write("[bot]\ntoken = tok\nchat_id = 1\n\n[server:other]\ntype = local\n")
        status = self.bot.reload_config()
        self.assertIn("server list changed", status)
        self.assertEqual(self.bot.ALLOWED_USERS, {1})
        self.assertEqual(self.bot.T_GLOBAL, {"cpu_alert": 90.0})
        self.assertIs(self.bot.NODES[0], self.m.node)

    def test_reload_refuses_invalid_config(self):
        self.write("[bot]\nchat_id = nope\n\n[server:web1]\ntype = local\n")
        status = self.bot.reload_config()
        self.assertIn("refused", status)
        self.assertIn("chat_id", status)
        self.assertEqual(self.bot.T_GLOBAL, {"cpu_alert": 90.0})

    def test_reload_refuses_connection_setting_change(self):
        self.write("[bot]\ntoken = tok\nchat_id = 1\nallowed_users = 7\n\n"
                   "[server:web1]\ntype = local\nhelper = /usr/local/sbin/other\n")
        status = self.bot.reload_config()
        self.assertIn("settings changed", status)
        self.assertIn("restart", status)
        self.assertEqual(self.bot.ALLOWED_USERS, {1})
        self.assertEqual(self.m.node.helper, "/usr/local/sbin/vpsbot-query")

    def test_reload_redacts_parser_errors(self):
        token = "123456789:" + "B" * 35
        with open(self.bot.CLUSTER_FILE, "w") as f:
            f.write(f"token = {token}\n[bot]\nchat_id = 1\n\n[server:web1]\ntype = local\n")
        status = self.bot.reload_config()
        self.assertIn("refused", status)
        self.assertNotIn(token, status)

    def test_reload_refuses_token_or_chat_change(self):
        self.write("[bot]\ntoken = other\nchat_id = 1\n\n[server:web1]\ntype = local\n")
        self.assertIn("restart", self.bot.reload_config())
        self.assertEqual(self.bot.ALLOWED_USERS, {1})

    def test_sighup_sets_flag_and_main_loop_applies_it(self):
        self.write("[bot]\ntoken = tok\nchat_id = 1\nallowed_users = 9\n\n[server:web1]\ntype = local\n")
        self.bot.request_reload()
        self.assertTrue(self.bot._reload_requested)
        with mock.patch.object(self.bot, "send") as send:
            status = self.bot.process_pending_reload()
        self.assertIn("Reloaded", status)
        self.assertFalse(self.bot._reload_requested)
        self.assertEqual(self.bot.ALLOWED_USERS, {9})
        send.assert_called_once()
        self.assertIsNone(self.bot.process_pending_reload())


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        node = fake_node("web1")
        self.hist = FakeHistory([(1000, "web1", 50.0, 60.0, 70.0, 1.0, 2.0, 3.0, 100, 1)])
        monitor = types.SimpleNamespace(node=node, hist=self.hist)
        self.patches = [
            mock.patch.object(self.bot, "MONITORS", {"web1": monitor}),
            mock.patch.object(self.bot, "NODES", [node]),
            mock.patch.object(self.bot, "DEFAULT_ALIAS", "web1"),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_export_returns_a_csv_document(self):
        res = self.bot.run("export web1 24h")
        self.assertEqual(res["doc_name"], "web1-sys-24h.csv")
        self.assertIn("ts,node,cpu,mem,disk,load,rx_rate,tx_rate,req,err5", res["doc_text"])
        self.assertIn("web1", res["doc_text"])
        self.assertRegex(res["doc_text"], r"\d{4}-\d\d-\d\dT")

    def test_export_rejects_unknown_range(self):
        res = self.bot.run("export web1 99d")
        self.assertIn("range", res["text"].lower())
        self.assertNotIn("doc_text", res)

    def test_export_caps_rows_and_window(self):
        class SpyHistory(FakeHistory):
            def q(self, sql, *args):
                self.sql, self.args = sql, args
                return super().q(sql, *args)

        spy = SpyHistory()
        self.bot.MONITORS["web1"].hist = spy
        self.bot.run("export web1 7d")
        self.assertIn("LIMIT", spy.sql)
        self.assertEqual(spy.args[-1], 10000)
        self.assertAlmostEqual(spy.args[1], time.time() - 7 * 86400, delta=5)

    def test_fleet_export_without_a_server_name(self):
        res = self.bot.run("export 1h")
        self.assertEqual(res["doc_name"], "fleet-sys-1h.csv")
        self.assertIn("fleet · 1 row(s) · 1h", res["caption"])

    def test_export_writes_oldest_rows_first(self):
        self.hist.rows = [(2000, "web1", *([1] * 8)), (1000, "web1", *([0] * 8))]
        res = self.bot.run("export web1 1h")
        lines = res["doc_text"].splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("1970-01-01T00:16:40Z", lines[1])
        self.assertIn("1970-01-01T00:33:20Z", lines[2])

    def test_export_neutralises_spreadsheet_formulas(self):
        for prefix in ("=", "+", "-", "@", "\t", "\r"):
            with self.subTest(prefix=prefix):
                self.hist.rows = [(1000, prefix + "cmd|calc", *([1] * 8))]
                res = self.bot.run("export web1 1h")
                self.assertIn("'" + prefix + "cmd|calc", res["doc_text"])

    def test_send_document_and_photo_hold_the_send_lock(self):
        for name, fn, args in (("send_document", self.bot.send_document, ("x", "a,b")),
                               ("send_photo", self.bot.send_photo, (b"png", "cap"))):
            with self.subTest(name=name), mock.patch.object(self.bot, "SEND_LOCK", threading.Lock()) as lock, \
                 mock.patch.object(self.bot, "tg_upload") as upload:
                held = threading.Event()
                got = []

                def fake_upload(*a, **kw):
                    got.append(lock.locked())
                    held.set()

                upload.side_effect = fake_upload
                fn(*args)
                self.assertTrue(got and got[0])

    def test_poll_duration_excludes_the_slot_queue_wait(self):
        node = fake_node("web1")
        slots = threading.BoundedSemaphore(1)
        slots.acquire()
        measured = []

        def fake_run(argv, **kwargs):
            time.sleep(0.05)
            return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

        def worker():
            with mock.patch.object(self.bot, "subprocess", run=fake_run):
                self.bot.query(node, "health")
                measured.append(getattr(self.bot._query_local, "duration", -1))

        with mock.patch.object(self.bot, "_bg_slots", slots):
            t = threading.Thread(target=worker)
            t.start()
            time.sleep(0.15)   # the worker is still queued, not executing
            slots.release()
            t.join()
        self.assertEqual(len(measured), 1)
        self.assertLess(measured[0], 0.1)

    def test_deliver_sends_document_payload(self):
        with mock.patch.object(self.bot, "send_document") as send_document:
            self.bot.deliver({"doc_name": "x.csv", "doc_text": "a,b\n1,2\n", "caption": "cap"})
        send_document.assert_called_once_with("x.csv", "a,b\n1,2\n", "cap")

    def test_long_html_document_caption_has_no_raw_tags(self):
        with mock.patch.object(self.bot, "tg_upload") as upload, mock.patch.object(self.bot, "tg"):
            self.bot.send("#html\n<b>Header &amp; start</b>\n" + "x" * 4000, pre=False)
        caption = upload.call_args.args[1]["caption"]
        self.assertNotIn("<b>", caption)
        self.assertIn("Header & start", caption)


class AlertLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hist = self.bot.History(os.path.join(self.tmp.name, "history.db"))
        self.m = self.bot.Monitor(fake_node("web1"), self.hist, {}, 0)

    def tearDown(self):
        self.tmp.cleanup()

    def sent(self, monitor):
        with mock.patch.object(self.bot, "send") as send:
            monitor.flush()
        return send

    def test_repeated_raise_notifies_once_and_persists_latest_text(self):
        self.m.raise_("cpu", "hot")
        self.m.raise_("cpu", "hotter")
        send = self.sent(self.m)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(self.hist.q("SELECT key, msg FROM alert_state WHERE node = ?", "web1"),
                         [("cpu", "hotter")])

    def test_restart_restores_state_without_replaying_old_alerts(self):
        self.m.raise_("cpu", "hot")
        restored = self.bot.Monitor(fake_node("web1"), self.hist, {}, 0)
        self.assertIn("cpu", restored.active)
        self.assertEqual(restored.restored, 1)
        self.sent(restored).assert_not_called()

    def test_unreachable_alert_is_sent_while_host_is_down(self):
        with mock.patch.object(self.bot, "query_json", return_value=(None, "timeout")), \
                mock.patch.object(self.bot, "send") as send:
            self.m.check()
            self.m.check()
        self.assertEqual(send.call_count, 1)
        self.assertIn("unreachable", send.call_args.args[0])

    def full_check_payload(self):
        return {"rx": 1, "tx": 1, "cpu": 1, "mem": 1, "disk": 1, "disk_used": 1, "disk_total": 1,
                "load1": 0.1, "uptime": 100, "apps": {}, "docker": {}, "units": {}, "integrity": [],
                "new_ports": [], "preload": "", "tmp_exec": [], "blocked_out": 0, "ssh_logins": [],
                "certs_low": [], "backup_age_h": None, "out_odd": [], "odd_procs": []}

    def test_traffic_polls_on_its_own_cadence_and_retries_failures(self):
        node = fake_node("web1")
        m = self.bot.Monitor(node, self.hist, self.bot.thresholds_for(node), 0)
        summary = {"req": 7, "err5": 1, "served": 7, "top_ip": None, "top_ip_n": 0}
        with mock.patch.object(self.bot, "query_json", return_value=(summary, None)) as q:
            self.assertEqual(m._refresh_traffic(1000), summary)
            q.assert_called_once_with(node, "check-traffic", timeout=node.timeout)
        m.last_traffic = 0
        with mock.patch.object(self.bot, "query_json", return_value=(None, "boom")):
            self.assertIsNone(m._refresh_traffic(1000))
        self.assertEqual(m.last_traffic, 0)      # a failed poll is retried on the next cycle

    def test_sys_rows_do_not_repeat_a_stale_traffic_count(self):
        node = fake_node("web1")
        m = self.bot.Monitor(node, self.hist, self.bot.thresholds_for(node), 0)
        m.T["daily_hour"] = -1                   # never fire the daily report from a unit test
        summary = {"req": 7, "err5": 0, "served": 7, "top_ip": None, "top_ip_n": 0}

        def fake(node_, *args, **kwargs):
            if args[0] == "check":
                return self.full_check_payload(), None
            if args[0] == "check-traffic":
                return summary, None
            return None, "unexpected"

        with mock.patch.object(self.bot, "query_json", side_effect=fake), \
                mock.patch.object(m, "check_sites"), mock.patch.object(m, "check_dbs"), \
                mock.patch.object(m, "check_disk_forecast"), mock.patch.object(m, "check_leaks"), \
                mock.patch.object(m, "check_domains"):
            self.assertTrue(m.check())
            self.assertTrue(m.check())
        req = [r[0] for r in self.hist.q("SELECT req FROM sys ORDER BY rowid")]
        self.assertEqual(req.count(7), 1)        # only the cycle that actually parsed logs
        self.assertGreaterEqual(req.count(None), 1)

    def test_ack_accepts_hash_prefixed_id_from_alerts_command(self):
        ident = self.m.raise_("cpu", "hot")
        self.assertIn("acknowledged", self.m.ack(f"#{ident}"))
        self.assertEqual(self.m.active["cpu"]["acked"], 1)

    def test_flush_drops_queued_messages_during_mute(self):
        self.m.outbox.append(("queued during maintenance", []))
        self.m.muted_until = time.time() + 60
        self.sent(self.m).assert_not_called()
        self.assertEqual(self.m.outbox, [])

    def test_ack_suppresses_repeats_but_recovery_is_still_reported(self):
        self.m.raise_("cpu", "hot")
        self.sent(self.m)
        self.m.ack("cpu")
        self.m.raise_("cpu", "hotter")
        self.sent(self.m).assert_not_called()
        self.m.clear("cpu", "cool")
        send = self.sent(self.m)
        self.assertEqual(send.call_count, 1)
        self.assertIn("cool", send.call_args.args[0])
        self.assertEqual(self.hist.q("SELECT COUNT(*) FROM alert_state"), [(0,)])

    def test_snooze_expires_and_reissues_once(self):
        ident = self.m.raise_("cpu", "hot")
        self.sent(self.m)
        self.m.snooze(ident, 1)
        self.assertGreater(self.m.active["cpu"]["snoozed_until"], time.time())
        with mock.patch.object(self.bot.time, "time", return_value=time.time() + 120):
            self.m.reissue_snoozed()
        self.assertEqual(self.m.active["cpu"]["snoozed_until"], 0)
        send = self.sent(self.m)
        self.assertEqual(send.call_count, 1)
        self.assertIn("still active", send.call_args.args[0])

    def test_ack_cancels_pending_snooze(self):
        ident = self.m.raise_("cpu", "hot")
        self.sent(self.m)
        self.m.snooze(ident, 1)
        self.m.ack(ident)
        with mock.patch.object(self.bot.time, "time", return_value=time.time() + 120):
            self.m.reissue_snoozed()
        self.assertEqual(self.m.active["cpu"]["snoozed_until"], 0)
        self.assertEqual(self.m.outbox, [])

    def test_malformed_check_payload_raises_connection_alert(self):
        with mock.patch.object(self.bot, "query_json", return_value=({}, None)), \
                mock.patch.object(self.bot, "send") as send:
            self.m.check()
            self.m.check()
        self.assertEqual(send.call_count, 1)
        self.assertIn("invalid collector response", send.call_args.args[0])

    def test_disk_forecast_ignores_rows_without_total(self):
        rows = [(i * 900, 1000 + i, None) for i in range(60)]
        with mock.patch.object(self.hist, "q", return_value=rows):
            self.m.check_disk_forecast()
        self.assertNotIn("diskfull", self.m.active)

    def test_mute_suppresses_pushes_and_unmute_digests_active_alerts(self):
        self.m.outbox.append(("queued before mute", []))
        self.m.mute(30)
        self.assertEqual(self.m.outbox, [])
        self.m.raise_("cpu", "hot")
        self.m.notify("🔑 SSH login")
        self.sent(self.m).assert_not_called()
        digest = self.m.unmute()
        self.assertIn("cpu", digest)
        self.assertIn("hot", digest)
        self.assertEqual(self.m.muted_until, 0)
        self.assertEqual(self.hist.q("SELECT key FROM alert_state WHERE node = ?", "web1"), [("cpu",)])

    def test_callback_ack_routes_to_the_right_monitor(self):
        ident = self.m.raise_("cpu", "hot")
        with mock.patch.object(self.bot, "MONITORS", {"web1": self.m}), \
                mock.patch.object(self.bot, "tg"), \
                mock.patch.object(self.bot, "deliver") as deliver:
            self.bot.handle_callback({"id": "cb1", "data": f"a:web1|{ident}", "message": {"message_id": 7}})
        self.assertEqual(self.m.active["cpu"]["acked"], 1)
        self.assertEqual(self.hist.q("SELECT acked FROM alert_state WHERE id = ?", ident), [(1,)])
        self.assertIn("acknowledged", deliver.call_args.args[0]["text"])

    def test_alerts_command_shows_ack_and_action_buttons(self):
        self.m.raise_("cpu", "hot")
        self.m.ack("cpu")
        with mock.patch.object(self.bot, "MONITORS", {"web1": self.m}), \
                mock.patch.object(self.bot, "NODES", [self.m.node]), \
                mock.patch.object(self.bot, "DEFAULT_ALIAS", "web1"):
            res = self.bot.run("alerts web1")
        self.assertIn("ack", res["text"])
        data = [d for _label, d in res["buttons"]]
        self.assertTrue(any(d.startswith("a:web1|") for d in data))
        self.assertTrue(any(d.startswith("s:web1|") for d in data))


class NotesAndHelpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.hist = self.bot.History(os.path.join(self.tmp.name, "history.db"))
        self.nodes = [fake_node(a) for a in ("web1", "web2")]
        self.monitors = {}
        for n in self.nodes:
            lock = threading.Lock()
            self.monitors[n.alias] = types.SimpleNamespace(
                node=n, hist=FakeHistory(), lock=lock, active={}, fail=0, last_err="",
                prev={"cpu": 1, "mem": 2, "disk": 3, "uptime": 100}, prev_ts=time.time() - 5,
                T={"daily_hour": 9, "weekly_day": 0})
        self.patches = [
            mock.patch.object(self.bot, "_AUDIT_HISTORY", self.hist),
            mock.patch.object(self.bot, "NODES", self.nodes),
            mock.patch.object(self.bot, "MONITORS", self.monitors),
            mock.patch.object(self.bot, "DEFAULT_ALIAS", "web1"),
            mock.patch.object(self.bot, "CHAT_ID", 1),
            mock.patch.object(self.bot, "ADMINS", {1}),
            mock.patch.object(self.bot, "VIEWERS", {3}),
            mock.patch.object(self.bot, "ALLOWED_USERS", {1, 3}),
            mock.patch.object(self.bot, "ROLES_CONFIGURED", True),
            mock.patch.object(self.bot, "query", return_value=(0, "collector ok")),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_note_text_keeps_its_first_word_on_a_single_server(self):
        with mock.patch.object(self.bot, "NODES", [self.nodes[0]]), \
             mock.patch.object(self.bot, "MONITORS", {"web1": self.monitors["web1"]}):
            res = self.bot.run("note hello there")
        self.assertEqual(self.hist.get_note("web1"), "hello there")

    def test_forced_note_target_wins_and_keeps_all_text(self):
        self.bot.run("note web2 on web1", forced="web1")
        self.assertEqual(self.hist.get_note("web1"), "web2 on web1")
        self.assertEqual(self.hist.get_note("web2"), "")

    def test_note_is_persistent_and_visible_in_fleet_and_health(self):
        res = self.bot.run("note web1 maintenance window on Sunday")
        self.assertIn("Note saved", res["text"])
        self.assertEqual(self.hist.get_note("web1"), "maintenance window on Sunday")
        fresh = self.bot.History(os.path.join(self.tmp.name, "history.db"))
        self.assertEqual(fresh.get_note("web1"), "maintenance window on Sunday")
        fleet = self.bot.fleet_summary()
        self.assertIn("maintenance window on Sunday", fleet["text"])
        self.assertIn(("📝 Notes", "r:notes"), fleet["buttons"])
        health = self.bot.run("health web1")
        self.assertIn("maintenance window on Sunday", health["text"])
        self.assertIn("collector ok", health["text"])
        self.assertIn(("📝 Notes", "c:web1|notes"), health["buttons"])

    def test_note_is_one_line_bounded_and_escaped_on_display(self):
        self.bot.run("note web1 <script>" + "x" * 500 + " line\ntwo")
        stored = self.hist.get_note("web1")
        self.assertLessEqual(len(stored), 240)
        self.assertNotIn("\n", stored)
        text = self.bot.run("notes web1")["text"]
        self.assertIn("&lt;script&gt;", text)
        self.assertNotIn("<script>", text)

    def test_notes_list_offers_one_button_per_server(self):
        self.hist.set_note("web1", "first")
        self.hist.set_note("web2", "second")
        res = self.bot.run("notes")
        self.assertIn("first", res["text"])
        self.assertIn("second", res["text"])
        self.assertIn(("📝 web1", "c:web1|notes"), res["buttons"])
        self.assertIn(("📝 web2", "c:web2|notes"), res["buttons"])
        self.assertIn(("🖥 Fleet", "r:fleet"), res["buttons"])

    def test_note_can_be_cleared(self):
        self.bot.run("note web1 temp")
        self.bot.run("note web1 --clear")
        self.assertEqual(self.hist.get_note("web1"), "")
        self.assertIn("No note", self.bot.run("notes web1")["text"])

    def test_viewer_cannot_save_a_note(self):
        with mock.patch.object(self.bot, "current_actor_id", return_value=3):
            res = self.bot.run("note web1 injected")
            help_text = self.bot.run("help")["text"]
        self.assertIn("Admins only", res["text"])
        self.assertEqual(self.hist.get_note("web1"), "")
        self.assertIn("/notes", help_text)
        self.assertNotIn("/audit", help_text)
        self.assertNotIn("/note ", help_text)

    def test_admin_help_is_grouped(self):
        text = self.bot.run("help")["text"]
        for section in ("Overview", "Inspection", "Alerts", "Memory"):
            self.assertIn(section, text)
        self.assertIn("/audit", text)
        self.assertIn("/note ", text)

    def test_alerts_explains_the_button_limit(self):
        lock = threading.Lock()
        active = self.bot.LockedDict(lock) if hasattr(self.bot, "LockedDict") else {}
        for i in range(10):
            active[f"cpu{i}"] = {"id": i + 1, "msg": f"hot {i}", "under": None, "acked": 0}
        self.monitors["web1"].active = active
        res = self.bot.run("alerts web1")
        self.assertLessEqual(len(res["buttons"]), 16)
        self.assertIn("first 8", res["text"])
        self.assertIn("/ack web1", res["text"])

    def test_fleet_alerts_do_not_leak_html_tags_into_plain_text(self):
        for alias, msg in (("web1", "hot"), ("web2", "slow")):
            self.monitors[alias].active = {"cpu": {"id": 1, "msg": msg, "under": None, "acked": 0}}
        res = self.bot.run("alerts")
        self.assertIn("[web1]", res["text"])
        self.assertIn("[web2]", res["text"])
        self.assertNotIn("<b>", res["text"])
        self.assertNotIn("&lt;b&gt;", res["text"])

    def test_help_uses_the_configured_default_server(self):
        with mock.patch.object(self.bot, "DEFAULT_ALIAS", "hub"):
            text = self.bot.help_payload(self.monitors["web1"])["text"]
        self.assertIn("/health hub", text)
        self.assertIn("/graph hub cpu 24h", text)

    def test_telegram_command_menu_omits_admin_commands(self):
        commands = [c for c, _ in self.bot.public_commands()]
        self.assertIn("health", commands)
        self.assertIn("notes", commands)
        for admin in ("ack", "snooze", "mute", "unmute", "audit", "diag", "note"):
            self.assertNotIn(admin, commands)


class UnauthorizedSilenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bot = load_bot()

    def setUp(self):
        self.patches = [
            mock.patch.object(self.bot, "CHAT_ID", 1),
            mock.patch.object(self.bot, "send"),
            mock.patch.object(self.bot, "tg"),
            mock.patch.object(self.bot, "log"),
            mock.patch.object(self.bot, "handle"),
            mock.patch.object(self.bot, "handle_callback"),
            mock.patch.object(self.bot, "audit"),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.notices = self.bot.NoticeLedger()

    def test_stranger_outside_the_work_chat_is_not_answered_but_is_reported_once(self):
        chat = {"id": 999, "type": "private"}
        sender = {"id": 999, "first_name": "<b>", "username": "supersecret"}
        for _ in range(2):
            self.bot.reject_unauthorized(chat, sender, self.notices)
        self.bot.send.assert_called_once()
        notice = self.bot.send.call_args.args[0]
        self.assertIn("999", notice)
        self.assertNotIn("supersecret", notice)
        self.assertNotIn("<b>", notice)
        self.assertEqual(len(self.notices.seen), 1)

    def test_stranger_inside_the_work_chat_gets_absolute_silence(self):
        chat = {"id": 1, "type": "supergroup"}
        sender = {"id": 42, "username": "intruder"}
        self.bot.reject_unauthorized(chat, sender, self.notices)
        self.bot.send.assert_not_called()
        self.bot.tg.assert_not_called()
        self.assertEqual(self.notices.seen, {})
        self.bot.log.assert_called_once()

    def test_notices_are_rate_limited_and_aggregated(self):
        chat = {"id": 999, "type": "private"}
        notices = self.bot.NoticeLedger()
        with mock.patch.object(self.bot.time, "time", return_value=1000):
            self.bot.reject_unauthorized(chat, {"id": 1}, notices)
            self.bot.reject_unauthorized(chat, {"id": 2}, notices)
        self.bot.send.assert_called_once()
        self.bot.send.reset_mock()
        with mock.patch.object(self.bot.time, "time", return_value=1061):
            self.bot.reject_unauthorized(chat, {"id": 3}, notices)
        self.bot.send.assert_called_once()
        self.assertIn("+1 more", self.bot.send.call_args.args[0])

    def test_notice_ledger_is_bounded(self):
        notices = self.bot.NoticeLedger(ttl=99999, max_ids=2, notice_every=0)
        with mock.patch.object(self.bot.time, "time", return_value=1000):
            for uid in (1, 2, 3, 4):
                notices.record(uid)
        self.assertLessEqual(len(notices.seen), 2)

    def test_pending_aggregation_drops_offenders_older_than_ttl(self):
        notices = self.bot.NoticeLedger(ttl=300, max_ids=256, notice_every=60)
        with mock.patch.object(self.bot.time, "time", return_value=1000):
            self.assertEqual(notices.record(1), 1)
        with mock.patch.object(self.bot.time, "time", return_value=1010):
            self.assertEqual(notices.record(2), 0)
        with mock.patch.object(self.bot.time, "time", return_value=5000):
            self.assertEqual(notices.record(3), 1)

    def test_unauthorized_callback_gets_no_answer_and_no_handler(self):
        update = {"update_id": 5, "callback_query": {
            "id": "cb", "data": "a:web1|1",
            "from": {"id": 42}, "message": {"message_id": 7, "chat": {"id": 1, "type": "supergroup"}}}}
        with mock.patch.object(self.bot, "authorized", return_value=False):
            self.bot.process_update(update, self.notices)
        self.bot.handle_callback.assert_not_called()
        self.bot.handle.assert_not_called()
        self.bot.tg.assert_not_called()
        self.bot.send.assert_not_called()
        self.bot.audit.assert_not_called()

    def test_off_chat_message_is_reported_only_in_the_work_chat(self):
        update = {"update_id": 7, "message": {
            "text": "/health", "from": {"id": 55},
            "chat": {"id": 55, "type": "private"}}}
        with mock.patch.object(self.bot, "authorized", return_value=False):
            self.bot.process_update(update, self.notices)
        self.bot.handle.assert_not_called()
        self.bot.send.assert_called_once()
        self.assertIn("55", self.bot.send.call_args.args[0])
        self.bot.audit.assert_not_called()

    def test_authorized_update_is_still_dispatched(self):
        update = {"update_id": 6, "message": {
            "text": "/health web1", "from": {"id": 1},
            "chat": {"id": 1, "type": "private"}}}
        with mock.patch.object(self.bot, "authorized", return_value=True):
            self.bot.process_update(update, self.notices)
        self.bot.handle.assert_called_once_with("/health web1", {"id": 1})


if __name__ == "__main__":
    unittest.main()
