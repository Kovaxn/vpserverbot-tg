#!/usr/bin/python3 -I
"""Telegram bot for a fleet of VPS: read-only status commands + push alerts (central edition).

Runs on ONE hub server as the unprivileged `vpsbot` user (systemd: vpsbot.service) and
watches every server listed in /etc/vpsbot/cluster.conf:

  * the hub itself    -> `sudo -n /usr/local/sbin/vpsbot-query <cmd>` (type = local)
  * every other host  -> `ssh <user>@<host> sudo -n /usr/local/sbin/vpsbot-query <cmd>`

The collector (vpsbot-query) is the same read-only, allowlist-validated helper as in
single-host vpsbot-tg; the hub's SSH key is locked to exactly that one command on each
target (vpsbot-ssh-wrapper in authorized_keys). Only users passing authorized()
(chat_id owner, or the group allowlist) are answered; outsiders get no reply or
callback answer at all. Each server has its own Monitor
thread, its own alert state and its own rows (node column) in the shared SQLite
history used by /graph, forecasts, leak detection and /week.
"""
import configparser
import contextlib
import csv
import hashlib
import io
import html
import json
import math
import os
import random
import re
import shlex
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import zlib
from datetime import datetime, timezone


def redact(text):
    """Strip values that may carry secrets before showing errors in /diag or logs."""
    text = str(text)
    text = re.sub(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", "[REDACTED-TG]", text)
    text = re.sub(r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization|cookie)\b\s*[:=]\s*\S+",
                  r"\1=[REDACTED]", text)
    text = re.sub(r"://[^/\s:@]+:[^@\s/]+@", "://***:***@", text)
    return re.sub(r"https?://\S+", "[URL]", text)


# ---------- configuration (one file: /etc/vpsbot/cluster.conf) ----------
# VPSBOT_ETC points at /etc/vpsbot for the default install and /etc/vpsbot-NAME for
# a parallel instance; the systemd unit sets it, and --check-config inherits it too.

ETC_DIR = (os.environ.get("VPSBOT_ETC") or "/etc/vpsbot").rstrip("/") or "/etc/vpsbot"
ENV_FILE = os.path.join(ETC_DIR, "env")
LEGACY_CONFIG = os.path.join(ETC_DIR, "config")
CLUSTER_FILE = os.environ.get("VPSBOT_CLUSTER") or os.path.join(ETC_DIR, "cluster.conf")
STATE_DIR = os.environ.get("STATE_DIRECTORY") or "/var/lib/vpsbot"
KNOWN_HOSTS = os.path.join(STATE_DIR, "known_hosts")
DB_FILE = os.path.join(STATE_DIR, "history.db")
SSH_SOCKET_DIR = os.path.join(STATE_DIR, "ssh")   # ControlMaster sockets, 0700, bot-owned
HELPER = os.environ.get("VPSBOT_HELPER") or "/usr/local/sbin/vpsbot-query"
BOT_USER = os.environ.get("VPSBOT_USER") or "vpsbot"
SERVICE_NAME = os.environ.get("VPSBOT_SERVICE") or "vpsbot"
SETUP_NAME = os.path.basename(HELPER).replace("vpsbot-query", "vpsbot-setup", 1)
BOT_FILE = os.path.abspath(__file__)
SUMS_FILE = os.path.join(os.path.dirname(BOT_FILE), "SHA256SUMS")
START_MONOTONIC = time.monotonic()
_reload_requested = False   # SIGHUP only flips this flag; the main loop does the actual work

# name, default, is_int — bot-side thresholds; [bot] sets them for all servers,
# a [server:x] section may override any of them for that one server.
THRESHOLDS = [
    ("daily_hour", 9, True), ("weekly_day", 0, True), ("cpu_alert", 90.0, False), ("mem_alert", 90.0, False),
    ("disk_alert", 85.0, False), ("disk_full_days", 7.0, False), ("backup_max_age_h", 26.0, False),
    ("site_slow_ms", 2000.0, False), ("domain_days", 30.0, False), ("leak_mb", 150.0, False),
    ("crash_loop", 3.0, False), ("traffic_5xx_min", 20.0, False), ("traffic_5xx_pct", 10.0, False),
    ("traffic_spike_x", 10.0, False), ("traffic_min_rpm", 100.0, False), ("ip_flood_rpm", 200.0, False),
    ("net_tx_mb", 50.0, False), ("net_spike_x", 10.0, False),
]
ALIAS_RX = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,15}")
ALLOWED_USERS = set()    # optional [bot] allowed_users: user ids allowed in group chats
ADMINS = set()           # [bot] admins + the chat owner: full access
VIEWERS = set()          # [bot] viewers: read-only access
ROLES_CONFIGURED = False  # false = legacy allowlist, every allowed user is an admin
ADMIN_COMMANDS = frozenset({"ack", "snooze", "mute", "unmute", "audit", "diag", "note"})
_actor_local = threading.local()   # who issued the current request (main loop is single-threaded)
_AUDIT_HISTORY = None              # shared history.db: audit trail + persistent operator notes
_CALLBACK_ALIASES = {}             # short tokens for callback_data longer than Telegram's 64 bytes
_CALLBACK_LOCK = threading.Lock()


def _id_set(raw):
    return {int(x) for x in re.split(r"[,\s]+", str(raw or "").strip()) if x.lstrip("-").isdigit()}


def _resolve_roles(allowed, admins, viewers, owner):
    """Explicit roles widen the allowlist; without them old allowlists keep full rights."""
    admins = set(admins)
    if owner:
        admins.add(int(owner))
    viewers = set(viewers) - admins
    configured = bool(admins - {int(owner) if owner else -1} or viewers)
    return (set(allowed) | admins | viewers if configured else set(allowed)), admins, viewers, configured


def current_actor_id():
    return getattr(_actor_local, "id", CHAT_ID)


def role_of(uid):
    if uid is None:
        return None
    try:
        uid = int(uid)
    except (TypeError, ValueError):
        return None
    if uid in ADMINS or uid == CHAT_ID:
        return "admin"
    if not ROLES_CONFIGURED and uid in ALLOWED_USERS:
        return "admin"       # backwards compatibility with old allowed_users-only deployments
    if uid in VIEWERS or uid in ALLOWED_USERS:
        return "viewer"
    return None


def is_admin(uid=None):
    return role_of(current_actor_id() if uid is None else uid) == "admin"


def apply_roles(b, owner):
    """Resolve [bot] roles from config, process env and $ETC_DIR/env."""
    global ALLOWED_USERS, ADMINS, VIEWERS, ROLES_CONFIGURED
    allowed, admins, viewers, configured = _resolve_roles(
        _id_set(_setting(b, "allowed_users")), _id_set(_setting(b, "admins")),
        _id_set(_setting(b, "viewers")), owner)
    ALLOWED_USERS, ADMINS, VIEWERS, ROLES_CONFIGURED = allowed, admins, viewers, configured


class Node:
    __slots__ = ("alias", "local", "host", "user", "port", "key", "helper", "timeout")


def _num(raw, default, is_int):
    try:
        return int(raw) if is_int else float(raw)
    except (TypeError, ValueError):
        return default


def _file_mapping(path):
    """Read KEY=value lines from a legacy config file (no [section] header)."""
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("#", ";", "[")) or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip().lower()] = v.strip().strip("\"'")
    except OSError:
        pass
    return out


def _thresholds_from_mapping(get):
    """Only the keys actually present - so [server:x] overrides [bot], which overrides the built-in defaults."""
    T = {}
    for name, default, is_int in THRESHOLDS:
        raw = get(name)
        if raw in (None, ""):
            continue
        T[name] = _num(raw, default, is_int)
    return T


# Broad but real limits: impossible values silently disable their checks (e.g. daily_hour=99 never fires).
THRESHOLD_BOUNDS = {
    "daily_hour": (0, 23), "weekly_day": (0, 6),
    "cpu_alert": (1, 100), "mem_alert": (1, 100), "disk_alert": (1, 100),
    "disk_full_days": (1, 365), "backup_max_age_h": (1, 8760),
    "site_slow_ms": (1, 3600000), "domain_days": (1, 3650), "leak_mb": (1, 1048576),
    "crash_loop": (1, 10000), "traffic_5xx_min": (1, 1000000), "traffic_5xx_pct": (0.01, 100),
    "traffic_spike_x": (1, 10000), "traffic_min_rpm": (1, 1000000), "ip_flood_rpm": (1, 1000000),
    "net_tx_mb": (1, 1048576), "net_spike_x": (1, 10000),
}


def _setting(b, name):
    """Config > process env > $ETC_DIR/env (systemd's EnvironmentFile, invisible to sudo CLI)."""
    envfile = _file_mapping(ENV_FILE)
    for source in (b.get(name), b.get("vpsbot_" + name), os.environ.get(name.upper()),
                   os.environ.get("VPSBOT_" + name.upper()), envfile.get(name.lower()),
                   envfile.get("vpsbot_" + name.lower())):
        if source and str(source).strip():
            return str(source).strip()
    return ""


def _effective_bot_values(b):
    return _setting(b, "token"), _setting(b, "chat_id"), _setting(b, "allowed_users")


T_GLOBAL = {}
T_OVERRIDE = {}      # alias -> {name: value}
NODES = []           # [Node] in config order; the first one is the default
MONITORS = {}        # alias -> Monitor (filled in main())
DEFAULT_ALIAS = None
CLUSTER_MODE = False


def _parse_cluster(path):
    cp = configparser.ConfigParser(interpolation=None)
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    sec = lambda s: dict(cp[s]) if cp.has_section(s) else {}

    global CLUSTER_MODE, ALLOWED_USERS
    CLUSTER_MODE = True

    bot = {}
    b = sec("bot")
    if (b.get("token") or "").strip():
        bot["token"] = b["token"].strip()
    if (b.get("chat_id") or "").strip():
        try:
            bot["chat_id"] = int(b["chat_id"].strip())
        except ValueError:
            sys.exit(f"{path}: [bot] chat_id must be a number")
    for item in re.split(r"[,\s]+", (b.get("allowed_users") or "").strip()):
        if item.lstrip("-").isdigit():
            ALLOWED_USERS.add(int(item))
    T_GLOBAL.update(_thresholds_from_mapping(b.get))

    d = sec("ssh")
    try:
        defaults = {"user": (d.get("user") or BOT_USER).strip(),
                    "port": str(int((d.get("port") or 22))),
                    "key": (d.get("key") or "").strip(),
                    "helper": (d.get("helper") or HELPER).strip(),
                    "timeout": _num(d.get("timeout"), 30.0, False)}
    except ValueError:
        sys.exit(f"{path}: [ssh] port must be a number")

    nodes = []
    seen = set()
    for sname in cp.sections():
        if not sname.lower().startswith("server:"):
            continue
        alias = sname.split(":", 1)[1].strip()
        if not ALIAS_RX.fullmatch(alias) or alias.lower() == "local":
            sys.exit(f"{path}: bad server alias '{alias}' (use [A-Za-z0-9_-], start with a letter, max 16 chars)")
        if alias.lower() in seen:
            sys.exit(f"{path}: duplicate server alias '{alias}'")
        seen.add(alias.lower())
        c = sec(sname)
        n = Node()
        n.alias = alias
        host = (c.get("host") or "").strip()
        n.local = (c.get("type") or "").strip().lower() == "local" or host.lower() == "local"
        n.host, n.user = host, (c.get("user") or defaults["user"]).strip()
        try:
            n.port = str(int((c.get("port") or defaults["port"])))
        except ValueError:
            sys.exit(f"{path}: [server:{alias}] port must be a number")
        n.key = (c.get("key") or defaults["key"]).strip()
        n.helper = (c.get("helper") or defaults["helper"]).strip()
        n.timeout = _num(c.get("timeout"), defaults["timeout"], False)
        if not n.local and not n.host:
            sys.exit(f"{path}: [server:{alias}] needs host = ... (or type = local)")
        if not n.local and not n.key:
            sys.exit(f"{path}: [server:{alias}] needs an SSH key (set key = in [ssh] or in this section)")
        T_OVERRIDE[alias] = _thresholds_from_mapping(c.get)
        nodes.append(n)
    if not nodes:
        sys.exit(f"{path}: no [server:*] sections found - add one per server")
    return bot, nodes


def validate_cluster(path):
    """Read-only config check: returns every problem it finds instead of failing on the first."""
    errors = []
    try:
        cp = configparser.ConfigParser(interpolation=None)
        with open(path, encoding="utf-8") as f:
            cp.read_file(f)
    except OSError as e:
        return [f"{path}: cannot read config: {e}"]
    except configparser.Error as e:
        # parser messages quote the offending line - which may contain the Telegram token
        return [f"{path}: {redact(str(e))}"]

    def number(label, raw, is_int, *, minimum=None, maximum=None):
        if raw in (None, ""):
            return None
        try:
            value = int(raw) if is_int else float(raw)
        except (TypeError, ValueError):
            errors.append(f"{label}: must be a number, got '{redact(str(raw))}'")
            return None
        try:
            finite = math.isfinite(value)
        except OverflowError:            # huge int: float() cannot represent it
            finite = False
        if not finite:
            errors.append(f"{label}: must be a finite number")
            return None
        if minimum is not None and value < minimum or maximum is not None and value > maximum:
            errors.append(f"{label}: {value} is outside {minimum}..{maximum}")
        return value

    def threshold(label, name, raw, is_int):
        lo, hi = THRESHOLD_BOUNDS.get(name, (None, None))
        number(label, raw, is_int, minimum=lo, maximum=hi)

    sec = lambda s: dict(cp[s]) if cp.has_section(s) else {}
    b = sec("bot")
    token, chat_raw, allowed_raw = _effective_bot_values(b)
    chat = number(f"{path}: [bot] chat_id", chat_raw, True)
    if chat is not None and (chat == 0 or abs(chat) >= 2 ** 63):
        errors.append(f"{path}: [bot] chat_id must be a non-zero Telegram id")
    if not token:
        errors.append(f"{path}: [bot] token is missing (token = / VPSBOT_TOKEN / {ENV_FILE})")
    for key, raw in (("allowed_users", allowed_raw), ("admins", _setting(b, "admins")),
                     ("viewers", _setting(b, "viewers"))):
        for item in re.split(r"[,\s]+", raw):
            if item and not item.lstrip("-").isdigit():
                errors.append(f"{path}: [bot] {key} has a non-numeric id '{redact(item)}'")
    hb = (b.get("heartbeat_url") or "").strip()
    if hb and not re.match(r"^https?://", hb):
        errors.append(f"{path}: [bot] heartbeat_url must start with http:// or https://")
    for name, _default, is_int in THRESHOLDS:
        threshold(f"{path}: [bot] {name}", name, b.get(name), is_int)

    d = sec("ssh")
    default_port = d.get("port") or "22"
    number(f"{path}: [ssh] port", default_port, True, minimum=1, maximum=65535)
    number(f"{path}: [ssh] timeout", d.get("timeout") or "30", False, minimum=1)
    default_key = (d.get("key") or "").strip()
    if default_key and not os.path.exists(default_key):
        errors.append(f"{path}: [ssh] key does not exist: {default_key}")

    seen, count = set(), 0
    for sname in cp.sections():
        if not sname.lower().startswith("server:"):
            continue
        count += 1
        alias = sname.split(":", 1)[1].strip()
        label = f"{path}: [{sname}]"
        if not ALIAS_RX.fullmatch(alias) or alias.lower() == "local":
            errors.append(f"{label}: bad alias '{alias}' (letters/digits/-/_, starts with a letter, max 16)")
        if alias.lower() in seen:
            errors.append(f"{label}: duplicate server alias '{alias}'")
        seen.add(alias.lower())
        c = sec(sname)
        local = (c.get("type") or "").strip().lower() == "local" or (c.get("host") or "").strip().lower() == "local"
        if not local and not (c.get("host") or "").strip():
            errors.append(f"{label}: needs host = ... (or type = local)")
        number(f"{label} port", c.get("port") or default_port, True, minimum=1, maximum=65535)
        number(f"{label} timeout", c.get("timeout") or d.get("timeout") or "30", False, minimum=1)
        key = (c.get("key") or default_key).strip()
        if not local:
            if not key:
                errors.append(f"{label}: needs an SSH key (set key = in [ssh] or in this section)")
            elif not os.path.exists(key):
                errors.append(f"{label}: SSH key does not exist: {key}")
        for name, _default, is_int in THRESHOLDS:
            threshold(f"{label} {name}", name, c.get(name), is_int)
    if not count:
        errors.append(f"{path}: no [server:*] sections found")
    return errors


def _check_config_cli():
    if "--check-config" not in sys.argv:
        return
    idx = sys.argv.index("--check-config")
    nxt = sys.argv[idx + 1] if len(sys.argv) > idx + 1 else ""
    path = nxt if nxt and not nxt.startswith("-") else CLUSTER_FILE
    errors = validate_cluster(path)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print(f"{path}: OK")
    sys.exit(0)


_check_config_cli()


def load_config():
    """Everything comes from cluster.conf; without it, fall back to legacy single-host env mode."""
    global DEFAULT_ALIAS, HEARTBEAT_URL, HAS_BACKUP, ALLOWED_USERS
    if os.path.exists(CLUSTER_FILE):
        errors = validate_cluster(CLUSTER_FILE)
        if errors:
            for err in errors:
                print(err, file=sys.stderr)
            sys.exit(f"{CLUSTER_FILE}: invalid configuration — fix the errors above")
        try:
            bot, nodes = _parse_cluster(CLUSTER_FILE)
        except configparser.Error as e:
            sys.exit(f"{CLUSTER_FILE}: {e}")
        # env stays as a fallback for token/chat (vpsbot-setup writes $ETC_DIR/env)
        if not bot.get("token"):
            bot["token"] = os.environ.get("VPSBOT_TOKEN", "")
        if not bot.get("chat_id"):
            env_chat = os.environ.get("VPSBOT_CHAT_ID", "")
            bot["chat_id"] = int(env_chat) if env_chat.strip().lstrip("-").isdigit() else 0
        # old single-host setups kept their thresholds in $ETC_DIR/config: use them as a fallback
        legacy = _file_mapping(LEGACY_CONFIG)
        for key, value in _thresholds_from_mapping(
                lambda k: legacy.get(k) or os.environ.get(k.upper())).items():
            T_GLOBAL.setdefault(key, value)
        apply_roles(bot, bot.get("chat_id", 0))
        return bot, nodes
    # legacy single-host mode: original environment variables, one local node
    if not os.environ.get("VPSBOT_TOKEN") or not os.environ.get("VPSBOT_CHAT_ID"):
        sys.exit(f"no configuration: create {CLUSTER_FILE} or set VPSBOT_TOKEN + VPSBOT_CHAT_ID")
    T_GLOBAL.update(_thresholds_from_mapping(lambda k: os.environ.get(k.upper())))
    apply_roles({}, int(os.environ["VPSBOT_CHAT_ID"]))
    n = Node()
    n.alias, n.local, n.host, n.user = "local", True, "", ""
    n.port, n.key, n.helper, n.timeout = "22", "", HELPER, 30.0
    return {"token": os.environ["VPSBOT_TOKEN"], "chat_id": int(os.environ["VPSBOT_CHAT_ID"])}, [n]


_cfg, NODES = load_config()
DEFAULT_ALIAS = NODES[0].alias
TOKEN = _cfg["token"]
CHAT_ID = int(_cfg["chat_id"])
if not TOKEN or not CHAT_ID:
    sys.exit(f"no token/chat_id: set [bot] token = and chat_id = in cluster.conf, or run {SETUP_NAME}")

# per-server threshold overrides read from the same file (kept by _parse_cluster in T_OVERRIDE)
HEARTBEAT_URL = ""
HAS_BACKUP = CLUSTER_MODE
if CLUSTER_MODE:
    _cp2 = configparser.ConfigParser(interpolation=None)
    try:
        with open(CLUSTER_FILE, encoding="utf-8") as f:
            _cp2.read_file(f)
        HEARTBEAT_URL = (_cp2.get("bot", "heartbeat_url", fallback="") or "").strip()
    except (OSError, configparser.Error):
        pass
else:
    HEARTBEAT_URL = os.environ.get("HEARTBEAT_URL", "").strip()
    HAS_BACKUP = bool(os.environ.get("BACKUP_LOG") or os.environ.get("BACKUP_GLOB"))

API = f"https://api.telegram.org/bot{TOKEN}/"


def _cadence(name, default, low, high):
    """Interval in seconds from the environment or /etc/vpsbot/config (systemd EnvironmentFile).

    Out-of-range or unparsable values fall back to the clamp/default so a typo can never
    disable monitoring or turn the poll loop into a busy loop.
    """
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        raw = _file_mapping(LEGACY_CONFIG).get(name.lower())
    try:
        return max(low, min(high, int(raw)))
    except (TypeError, ValueError):
        return default


CHECK_EVERY = _cadence("CHECK_EVERY", 60, 30, 3600)
SITES_EVERY = _cadence("SITES_EVERY", 300, 60, 86400)
DOMAINS_EVERY = _cadence("DOMAINS_EVERY", 6 * 3600, 600, 7 * 86400)
TRAFFIC_EVERY = _cadence("TRAFFIC_EVERY", 300, 60, 3600)
ANALYSIS_EVERY = _cadence("ANALYSIS_EVERY", 600, 60, 86400)
POLL_STALE = 300          # no successful getUpdates for this long -> exit, systemd restarts us
MB = 1024 ** 2
EXPORT_RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
EXPORT_MAX_ROWS = 10000
last_poll_ok = time.time()
SEND_LOCK = threading.Lock()      # keep multi-chunk reports from interleaving in chat


def _slot_count(name, default, low, high):
    try:
        return max(low, min(high, int(os.environ.get(name, default))))
    except (TypeError, ValueError):
        return default


SSH_SLOTS = _slot_count("VPSBOT_SSH_SLOTS", 6, 1, 32)
FG_SLOTS = 2                      # interactive commands never queue behind all monitor threads
_bg_slots = threading.BoundedSemaphore(SSH_SLOTS)
_fg_slots = threading.BoundedSemaphore(FG_SLOTS)


def start_delay(idx):
    """One 7s wave per SSH slot: no fixed cap, so large fleets stay spread out."""
    return (idx // SSH_SLOTS) * 7 + random.uniform(0, 5)


def loop_delay():
    return max(10, CHECK_EVERY + random.uniform(-5, 5))

# IPv6 to Telegram once left a connect stuck in SYN-SENT and the bot went deaf; IPv4 is reliable here.
_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda *a, **k: [r for r in _getaddrinfo(*a, **k) if r[0] == socket.AF_INET] or _getaddrinfo(*a, **k)

COMMANDS = [
    ("health", "Overall health: /health [server]; without a name = whole fleet"),
    ("fleet", "Every server at a glance (cached data, instant)"),
    ("apps", "PM2 apps: status, uptime, restarts, memory"),
    ("docker", "Docker containers and their usage"),
    ("sites", "HTTPS status, response time + cert days of every site"),
    ("traffic", "/traffic [server] [minutes] - nginx requests, top IPs, 404s, 5xx"),
    ("graph", "/graph [server] <metric> [1h|6h|24h|7d] - charts from history"),
    ("db", "Databases: connections, size, slow queries"),
    ("domains", "Domain registration expiry"),
    ("certs", "SSL certificate expiry"),
    ("logs", "/logs [server] <name> [lines] - app/nginx/docker logs (no name = list)"),
    ("errors", "Recent errors from all apps + nginx"),
    ("top", "Top processes by CPU and memory"),
    ("disk", "Disk, Docker and log usage"),
    ("net", "Listening ports and external connections"),
    ("security", "SSH logins, sudo, integrity, threat indicators"),
    ("backup", "Latest backup status"),
    ("week", "Weekly summary: uptime, restarts, peaks, growth"),
    ("alerts", "Currently active alerts (all servers)"),
    ("ack", "/ack [server] <id|key> - acknowledge an active alert"),
    ("snooze", "/snooze [server] <id|key> [minutes] - silence one alert (1-1440)"),
    ("mute", "/mute [server] [minutes] - silence pushes, keep checking"),
    ("unmute", "/unmute [server] - resume pushes and list active alerts"),
    ("diag", "Bot self-check: install hash, config, poll, heartbeat, alerts, history"),
    ("audit", "/audit [N] - recent user actions (admins only)"),
    ("export", "/export [server] [1h|24h|7d|30d] - CSV document of metric history"),
    ("note", "/note <server> <text> or /note <server> --clear (admins)"),
    ("notes", "/notes [server] - saved operator notes, visible in /fleet and /health"),
    ("help", "This list"),
]
if not HAS_BACKUP:
    COMMANDS = [c for c in COMMANDS if c[0] != "backup"]
REFRESHABLE = {"health", "apps", "docker", "sites", "traffic", "db", "domains", "certs", "errors", "top", "disk",
               "net", "security", "backup", "alerts", "week", "fleet", "diag", "notes"}
HELP_GROUPS = (
    ("Overview", ("health", "fleet", "alerts", "week", "diag", "help")),
    ("Inspection", ("apps", "docker", "sites", "traffic", "graph", "db", "domains", "certs", "logs", "errors",
                    "top", "disk", "net", "security", "backup", "export")),
    ("Alerts (admins)", ("ack", "snooze", "mute", "unmute", "audit")),
    ("Memory", ("note", "notes")),
)


def public_commands():
    """Telegram's '/' menu is global, so advertise only commands every allowed user may run."""
    return [(c, d) for c, d in COMMANDS if c not in ADMIN_COMMANDS]


def thresholds_for(node):
    T = {name: default for name, default, _ in THRESHOLDS}
    T.update(T_GLOBAL)
    T.update(T_OVERRIDE.get(node.alias, {}))
    return T


# ---------- SIGHUP: reload the settings that do not need new monitor threads ----------

def _config_snapshot(path):
    """Parse a config into plain values; unlike _parse_cluster this has no side effects."""
    cp = configparser.ConfigParser(interpolation=None)
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    b = dict(cp["bot"]) if cp.has_section("bot") else {}
    d = dict(cp["ssh"]) if cp.has_section("ssh") else {}

    def port(raw, fallback):
        try:
            return str(int(raw))
        except (TypeError, ValueError):
            return str(fallback)

    defaults = {
        "user": (d.get("user") or BOT_USER).strip(),
        "port": port(d.get("port") or 22, 22),
        "key": (d.get("key") or "").strip(),
        "helper": (d.get("helper") or HELPER).strip(),
        "timeout": _num(d.get("timeout"), 30.0, False),
    }
    aliases, overrides, nodes = [], {}, []
    for sname in cp.sections():
        if not sname.lower().startswith("server:"):
            continue
        alias = sname.split(":", 1)[1].strip()
        c = dict(cp[sname])
        host = (c.get("host") or "").strip()
        aliases.append(alias)
        overrides[alias] = _thresholds_from_mapping(c.get)
        nodes.append((alias,
                      (c.get("type") or "").strip().lower() == "local" or host.lower() == "local",
                      host,
                      (c.get("user") or defaults["user"]).strip(),
                      port(c.get("port") or defaults["port"], defaults["port"]),
                      (c.get("key") or defaults["key"]).strip(),
                      (c.get("helper") or defaults["helper"]).strip(),
                      _num(c.get("timeout"), defaults["timeout"], False)))
    token, chat_raw, allowed_raw = _effective_bot_values(b)
    return {
        "nodes": nodes,
        "aliases": aliases,
        "thresholds": _thresholds_from_mapping(b.get),
        "overrides": overrides,
        "allowed": _id_set(allowed_raw),
        "admins": _id_set(_setting(b, "admins")),
        "viewers": _id_set(_setting(b, "viewers")),
        "heartbeat": (b.get("heartbeat_url") or "").strip(),   # cluster mode: config only
        "token": token,
        "chat": int(chat_raw) if chat_raw.lstrip("-").isdigit() else 0,
    }


def _node_identity(n):
    return (n.alias, n.local, n.host, n.user, str(n.port), n.key, n.helper, float(n.timeout))


def reload_config(path=None):
    """Re-read safe settings; a changed server list, token or chat needs a real restart."""
    global ALLOWED_USERS, ADMINS, VIEWERS, ROLES_CONFIGURED, HEARTBEAT_URL
    path = path or CLUSTER_FILE
    if not CLUSTER_MODE:
        return "⚠️ Reload unavailable in legacy env mode — use cluster.conf and restart once"
    errors = validate_cluster(path)
    if errors:
        return "⚠️ Reload refused, config unchanged:\n" + "\n".join(errors[:8])
    try:
        snap = _config_snapshot(path)
    except (OSError, configparser.Error, ValueError) as e:
        return f"⚠️ Reload refused, config unchanged: {redact(str(e))}"
    current = [n.alias.lower() for n in NODES]
    if [a.lower() for a in snap["aliases"]] != current:
        return f"⚠️ Reload refused: server list changed — restart {SERVICE_NAME} to start/stop monitor threads"
    if snap["nodes"] != [_node_identity(n) for n in NODES]:
        return f"⚠️ Reload refused: server host/key/port/helper settings changed — restart {SERVICE_NAME} to rebuild connections"
    if snap["token"] != TOKEN or snap["chat"] != CHAT_ID:
        return f"⚠️ Reload refused: token/chat_id changed — restart {SERVICE_NAME} to rebuild the Telegram API client"

    T_GLOBAL.clear()
    T_GLOBAL.update(snap["thresholds"])
    legacy = _file_mapping(LEGACY_CONFIG)
    for key, value in _thresholds_from_mapping(lambda k: legacy.get(k) or os.environ.get(k.upper())).items():
        T_GLOBAL.setdefault(key, value)
    T_OVERRIDE.clear()
    T_OVERRIDE.update(snap["overrides"])
    ALLOWED_USERS, ADMINS, VIEWERS, ROLES_CONFIGURED = _resolve_roles(
        snap["allowed"], snap["admins"], snap["viewers"], CHAT_ID)
    HEARTBEAT_URL = snap["heartbeat"]
    for m in MONITORS.values():
        muted = getattr(m.hist, "muted_until", None)
        if callable(muted):
            muted_until = muted(m.node.alias) or 0
        else:
            muted_until = getattr(m, "muted_until", 0)
        with m.lock:                              # monitor threads read these under the same lock
            m.T = thresholds_for(m.node)         # checks pick up new limits on the next cycle
            m.muted_until = muted_until
    return (f"✅ Reloaded {path}: {len(NODES)} server(s) unchanged; "
            "thresholds, allowlist/roles, heartbeat, mute refreshed")


def request_reload(signum=None, frame=None):
    """Signal handlers must be tiny and lock-free: just remember that a reload was asked for."""
    global _reload_requested
    _reload_requested = True


def process_pending_reload():
    global _reload_requested
    if not _reload_requested:
        return None
    _reload_requested = False
    status = reload_config()
    log(status.splitlines()[0])
    send(status, pre=False)
    return status


def log(*a):
    print(datetime.now().strftime("%F %T"), *a, file=sys.stderr, flush=True)


def state_hist():
    """The one persistent store on the hub (audit trail + notes)."""
    return _AUDIT_HISTORY


def audit(action, detail="", actor=None):
    """Append a redacted, bounded entry to history.db; a missing DB simply disables the trail."""
    h = _AUDIT_HISTORY
    if h is None:
        return
    actor = actor or {}
    uid = actor.get("id", 0)
    who = actor.get("username")
    who = f"@{who}" if who else (actor.get("first_name") or str(uid))
    try:
        h.add_audit(time.time(), uid, redact(who)[:80], action, redact(str(detail))[:300])
    except Exception as e:
        log(f"audit write failed: {e}")


def file_digest(path, length=12):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:length] if length else h.hexdigest()
    except OSError:
        return "n/a"


def install_integrity():
    """Compare the running bot.py with the installed SHA256SUMS (never trust the file's own hash)."""
    try:
        expected = ""
        with open(SUMS_FILE, encoding="utf-8") as f:
            for line in f:
                cols = line.split()
                if len(cols) >= 2 and os.path.basename(cols[1]) == os.path.basename(BOT_FILE):
                    expected = cols[0].strip().lower()
                    break
        if not expected:
            return "unknown", "no hash in SHA256SUMS"
        digest = file_digest(BOT_FILE, 64)
        if digest == "n/a":
            return "unknown", digest
        return ("OK" if digest == expected else "MISMATCH", digest[:12])
    except OSError as e:
        return "unknown", type(e).__name__


def _api_result(payload, method):
    """Telegram can return HTTP 200 with ok=false; never treat that as success."""
    if not isinstance(payload, dict):
        return None
    if payload.get("ok") is False:
        log(f"telegram {method} error: {str(payload.get('description'))[:200]}")
        return None
    return payload.get("result")


def _retry_after(body):
    try:
        return min(30, max(1, int(json.loads(body).get("parameters", {}).get("retry_after", 1))))
    except Exception:
        return 1


def tg(method, data=None, timeout=70, _retry=True):
    req = urllib.request.Request(API + method, data=json.dumps(data or {}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return _api_result(json.load(r), method)
    except urllib.error.HTTPError as e:
        body = e.read()
        if e.code == 429 and _retry:
            time.sleep(_retry_after(body))
            return tg(method, data, timeout=timeout, _retry=False)
        if b"message is not modified" not in body[:200]:
            log(f"telegram {method} HTTP {e.code}: {body[:200]!r}")
    except Exception as e:
        log(f"telegram {method} failed: {e}")
    return None


def tg_upload(method, fields, field, name, content, ctype, _retry=True):
    boundary = uuid.uuid4().hex
    safe_name = re.sub(r"[^A-Za-z0-9_.:-]", "_", os.path.basename(name))[:100] or "output.txt"
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{safe_name}"\r\n'
                 f'Content-Type: {ctype}\r\n\r\n'.encode() + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    req = urllib.request.Request(API + method, data=b"".join(parts),
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return _api_result(json.load(r), method)
    except urllib.error.HTTPError as e:
        body = e.read()
        if e.code == 429 and _retry:
            time.sleep(_retry_after(body))
            return tg_upload(method, fields, field, name, content, ctype, _retry=False)
        log(f"{method} HTTP {e.code}: {body[:200]!r}")
    except Exception as e:
        log(f"{method} failed: {e}")
    return None


def wrap_callback(data):
    """Long graph/site callbacks get a short token; the original stays in a bounded in-memory map."""
    data = str(data)
    if len(data.encode()) <= 64:
        return data
    key = hashlib.sha1(data.encode()).hexdigest()[:16]
    with _CALLBACK_LOCK:
        _CALLBACK_ALIASES[key] = data
        if len(_CALLBACK_ALIASES) > 512:
            _CALLBACK_ALIASES.pop(next(iter(_CALLBACK_ALIASES)))
    return f"g:{key}"


def resolve_callback(data):
    if str(data).startswith("g:"):
        with _CALLBACK_LOCK:
            return _CALLBACK_ALIASES.get(str(data)[2:], "")
    return data


TELEGRAM_BUTTON_LIMIT = 100


def keyboard(buttons):
    """[(label, callback_data)] -> inline keyboard, 3 per row, within Telegram's 64-byte/100-button limits."""
    btns = [{"text": t, "callback_data": wrap_callback(d)} for t, d in buttons][:TELEGRAM_BUTTON_LIMIT]
    return {"inline_keyboard": [btns[i:i + 3] for i in range(0, len(btns), 3)]} if btns else None


def send_document(name, text, caption="", buttons=None):
    fields = {"chat_id": str(CHAT_ID), "caption": caption[:1000]}
    markup = keyboard(buttons or [])
    if markup:
        fields["reply_markup"] = json.dumps(markup)
    with SEND_LOCK:
        tg_upload("sendDocument", fields, "document", name, text.encode(), "text/plain")


def _split_text(text, limit=3800):
    """Split on lines, slicing over-long lines instead of dropping their tail."""
    chunks, chunk = [], ""
    for raw in text.splitlines() or [""]:
        line = raw
        while len(line) > limit:
            if chunk:
                chunks.append(chunk)
                chunk = ""
            chunks.append(line[:limit])
            line = line[limit:]
        if len(chunk) + len(line) + 1 > limit:
            chunks.append(chunk)
            chunk = ""
        chunk += line + "\n"
    if chunk.strip():
        chunks.append(chunk)
    return chunks or [""]


def send(text, pre=True, filename="output.txt", buttons=None, refresh=None):
    text = text.strip() or "(empty)"
    is_html = text.startswith("#html\n")   # helper already produced escaped Telegram HTML
    if is_html:
        text = text[len("#html\n"):]
    buttons = list(buttons or [])
    if refresh:
        buttons.append(("🔄 Refresh", f"r:{refresh}"))
    # Cutting helper-generated HTML can split a tag; long HTML goes out as a plain document.
    if len(text) > 3 * 3800 or (is_html and len(text) > 3800):
        plain = html.unescape(re.sub(r"<[^>]*>", "", text)) if is_html else text
        caption_source = plain if is_html else text
        send_document(filename, plain, caption=caption_source.splitlines()[0][:200], buttons=buttons)
        return
    chunks = _split_text(text)
    markup = keyboard(buttons)
    with SEND_LOCK:
        for i, c in enumerate(chunks):
            body = render(c, is_html, pre, stamp=bool(refresh and len(chunks) == 1))
            data = {"chat_id": CHAT_ID, "text": body, "parse_mode": "HTML", "disable_web_page_preview": True}
            if i == len(chunks) - 1 and markup:
                data["reply_markup"] = markup
            tg("sendMessage", data)


def render(text, is_html, pre, stamp=False):
    body = text if is_html else f"<pre>{html.escape(text)}</pre>" if pre else html.escape(text)
    return body + (f"\n<i>⟳ {datetime.now():%H:%M:%S}</i>" if stamp else "")


def send_photo(png, caption, buttons=None):
    fields = {"chat_id": str(CHAT_ID), "caption": caption[:1000], "parse_mode": "HTML"}
    markup = keyboard(buttons or [])
    if markup:
        fields["reply_markup"] = json.dumps(markup)
    with SEND_LOCK:
        tg_upload("sendPhoto", fields, "photo", "graph.png", png, "image/png")


# ---------- data transport: local sudo, or SSH to the target ----------

def ensure_ssh_dir():
    """The master sockets must not be reachable by other users on the hub; fail if that cannot be guaranteed."""
    os.makedirs(SSH_SOCKET_DIR, mode=0o700, exist_ok=True)
    os.chmod(SSH_SOCKET_DIR, 0o700)


def ssh_socket(node):
    """One socket per connection identity; empty when the path would exceed OpenSSH's 104-byte limit."""
    try:
        st = os.stat(node.key)
        fingerprint = f"{st.st_size}:{int(st.st_mtime)}"   # key rotation must invalidate the master
    except OSError:
        fingerprint = "missing"
    ident = f"{node.user}@{node.host}:{node.port}|{node.key}|{fingerprint}".encode()
    name = re.sub(r"[^A-Za-z0-9_-]", "_", f"{node.alias}_{hashlib.sha1(ident).hexdigest()[:16]}")[:60]
    path = os.path.join(SSH_SOCKET_DIR, name)
    return path if len(path.encode()) <= 104 else ""


def ssh_argv(node, args):
    """ssh ... user@host 'sudo -n <helper> <quoted args>' — nothing else can ever run there."""
    remote = f"sudo -n {shlex.quote(node.helper)}"
    if args:
        remote += " " + " ".join(shlex.quote(a) for a in args)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
           "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "IdentitiesOnly=yes",
           "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
           "-i", node.key, "-p", node.port, "--", f"{node.user}@{node.host}", remote]
    sock = ssh_socket(node)
    if sock:
        cmd[1:1] = ["-o", "ControlMaster=auto", "-o", f"ControlPath={sock}", "-o", "ControlPersist=300"]
    return cmd


_query_local = threading.local()   # execution time excludes semaphore queue wait


def query(node, *args, timeout=None, interactive=False):
    """-> (returncode, text). Background checks share a bounded pool; user commands have their own."""
    slots = _fg_slots if interactive else _bg_slots
    with slots:
        return _query_locked(node, args, timeout or 120)


def _query_locked(node, args, timeout):
    started = time.monotonic()
    try:
        return _run_query(node, args, timeout)
    finally:
        _query_local.duration = time.monotonic() - started


def _run_query(node, args, timeout):
    if node.local:
        try:
            r = subprocess.run(["sudo", "-n", node.helper, *args], capture_output=True, text=True, timeout=timeout)
            return (r.returncode, (r.stdout or r.stderr).strip())
        except subprocess.TimeoutExpired:
            return (124, f"timed out after {timeout}s")
    try:
        r = subprocess.run(ssh_argv(node, args), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return (124, f"timed out after {timeout}s")
    except FileNotFoundError:
        return (127, "ssh client not found on the hub")
    out = (r.stdout or "").strip()
    if r.returncode == 0 and out:
        return (0, out)
    err = ((r.stderr or "").strip() or out or f"ssh exit {r.returncode}")[-500:]
    return (r.returncode or 1, err)


def query_json(node, *args, timeout=None):
    """-> (obj|None, error|None) — error text is kept for the 'unreachable' alert."""
    rc, out = query(node, *args, timeout=timeout)
    if rc != 0:
        return None, out
    try:
        return json.loads(out), None
    except ValueError:
        log(f"{node.alias}: {args[0]} returned non-JSON")
        return None, "returned non-JSON"


_last_heartbeat = 0.0
_heartbeat_lock = threading.Lock()
_heartbeat_status = {"ok": 0.0, "fail": 0.0, "err": ""}


def heartbeat():
    """Dead-man's switch: ping at most once a minute, regardless of the number of monitors."""
    global _last_heartbeat
    if not HEARTBEAT_URL:
        return
    now = time.monotonic()
    with _heartbeat_lock:
        if now - _last_heartbeat < 55:
            return
        _last_heartbeat = now

    def ping():
        try:
            urllib.request.urlopen(urllib.request.Request(HEARTBEAT_URL, headers={"User-Agent": "vpsbot"}),
                                   timeout=15).read()
            with _heartbeat_lock:
                _heartbeat_status.update(ok=time.time(), err="")
        except urllib.error.HTTPError as e:
            log(f"heartbeat failed: HTTP {e.code}")   # never log the URL: it contains the check's secret
            with _heartbeat_lock:
                _heartbeat_status.update(fail=time.time(), err=f"HTTP {e.code}")
        except Exception as e:
            log(f"heartbeat failed: {type(e).__name__}")
            with _heartbeat_lock:
                _heartbeat_status.update(fail=time.time(), err=type(e).__name__)
    threading.Thread(target=ping, daemon=True).start()


# ---------- history ----------

HIST_COLS = {
    "sys": "ts,node,cpu,mem,disk,disk_used,disk_total,load,rx_rate,tx_rate,req,err5",
    "app": "ts,node,name,mem,restarts,online",
    "site": "ts,node,host,ms,ok",
    "dbs": "ts,node,name,size,conns",
    "alert": "ts,node,key,msg",
}


class History:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS sys(ts INTEGER, node TEXT NOT NULL DEFAULT '', cpu REAL, mem REAL, disk REAL,
                disk_used INTEGER, disk_total INTEGER, load REAL, rx_rate REAL, tx_rate REAL, req INTEGER, err5 INTEGER);
            CREATE TABLE IF NOT EXISTS app(ts INTEGER, node TEXT NOT NULL DEFAULT '', name TEXT, mem INTEGER,
                restarts INTEGER, online INTEGER);
            CREATE TABLE IF NOT EXISTS site(ts INTEGER, node TEXT NOT NULL DEFAULT '', host TEXT, ms INTEGER, ok INTEGER);
            CREATE TABLE IF NOT EXISTS dbs(ts INTEGER, node TEXT NOT NULL DEFAULT '', name TEXT, size INTEGER, conns INTEGER);
            CREATE TABLE IF NOT EXISTS alert(ts INTEGER, node TEXT NOT NULL DEFAULT '', key TEXT, msg TEXT);
            CREATE TABLE IF NOT EXISTS alert_state(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node TEXT NOT NULL,
                key TEXT NOT NULL,
                msg TEXT NOT NULL,
                since INTEGER NOT NULL,
                under TEXT,
                acked INTEGER NOT NULL DEFAULT 0,
                snoozed_until INTEGER NOT NULL DEFAULT 0,
                UNIQUE(node, key)
            );
            CREATE TABLE IF NOT EXISTS node_state(
                node TEXT PRIMARY KEY,
                muted_until INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS audit(
                ts INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                who TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
            CREATE TABLE IF NOT EXISTS notes(
                node TEXT PRIMARY KEY,
                text TEXT NOT NULL,
                ts INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sys_ts ON sys(ts);
            CREATE INDEX IF NOT EXISTS app_name_ts ON app(name, ts);
            CREATE INDEX IF NOT EXISTS site_host_ts ON site(host, ts);
            CREATE INDEX IF NOT EXISTS dbs_name_ts ON dbs(name, ts);
            CREATE INDEX IF NOT EXISTS alert_ts ON alert(ts);
            CREATE INDEX IF NOT EXISTS alert_state_node ON alert_state(node);
        """)
        # upgrade a pre-fleet (single-host vpsbot-tg) history.db: add the node column, then index per node
        for table in HIST_COLS:
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            if "node" not in have:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN node TEXT NOT NULL DEFAULT ''")
            self.db.execute(f"CREATE INDEX IF NOT EXISTS {table}_node_ts ON {table}(node, ts)")
        self.db.commit()

    def add(self, table, rows):
        if not rows:
            return
        cols = HIST_COLS[table]
        with self.lock:
            self.db.executemany(f"INSERT INTO {table} ({cols}) VALUES ({','.join('?' * len(rows[0]))})", rows)
            self.db.commit()

    def q(self, sql, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def add_audit(self, ts, user_id, who, action, detail):
        with self.lock:
            self.db.execute("INSERT INTO audit (ts, user_id, who, action, detail) VALUES (?, ?, ?, ?, ?)",
                            (int(ts), int(user_id or 0), str(who)[:80], str(action)[:40], str(detail)))
            self.db.commit()

    # --- durable alert lifecycle (the event log above is kept for weekly reports) ---
    def alert_states(self, node):
        return self.q("SELECT id, key, msg, since, under, acked, snoozed_until FROM alert_state WHERE node = ?", node)

    def set_alert_state(self, node, key, msg, since, under):
        with self.lock:
            row = self.db.execute("SELECT id FROM alert_state WHERE node = ? AND key = ?", (node, key)).fetchone()
            if row:
                ident = row[0]
                self.db.execute("UPDATE alert_state SET msg = ?, under = ? WHERE id = ?", (msg, under, ident))
            else:
                ident = self.db.execute("INSERT INTO alert_state(node, key, msg, since, under) VALUES (?, ?, ?, ?, ?)",
                                        (node, key, msg, int(since), under)).lastrowid
            self.db.commit()
        return ident

    def delete_alert_state(self, node, key):
        with self.lock:
            self.db.execute("DELETE FROM alert_state WHERE node = ? AND key = ?", (node, key))
            self.db.commit()

    def update_alert_ref(self, node, ref, **fields):
        """Update by numeric id (callbacks) or by alert key (typed commands)."""
        col = "id" if str(ref).isdigit() else "key"
        assignments = ", ".join(f"{name} = ?" for name in fields)
        with self.lock:
            cur = self.db.execute(f"UPDATE alert_state SET {assignments} WHERE node = ? AND {col} = ?",
                                  (*fields.values(), node, ref))
            self.db.commit()
        return cur.rowcount

    def muted_until(self, node):
        row = self.q("SELECT muted_until FROM node_state WHERE node = ?", node)
        return row[0][0] if row else 0

    def set_muted_until(self, node, until):
        with self.lock:
            self.db.execute("INSERT INTO node_state(node, muted_until) VALUES (?, ?) "
                            "ON CONFLICT(node) DO UPDATE SET muted_until = excluded.muted_until", (node, int(until)))
            self.db.commit()

    # --- operator notes: hub-local memory, never sent to the collector ---
    def set_note(self, node, text):
        text = " ".join(str(text or "").split())[:240]
        with self.lock:
            if text:
                self.db.execute("INSERT INTO notes(node, text, ts) VALUES (?, ?, ?) "
                                "ON CONFLICT(node) DO UPDATE SET text = excluded.text, ts = excluded.ts",
                                (node, text, int(time.time())))
            else:
                self.db.execute("DELETE FROM notes WHERE node = ?", (node,))
            self.db.commit()

    def get_note(self, node):
        row = self.q("SELECT text FROM notes WHERE node = ?", node)
        return row[0][0] if row else ""

    def all_notes(self):
        return dict(self.q("SELECT node, text FROM notes ORDER BY node"))

    def prune(self):
        now = time.time()
        with self.lock:
            for table, days in (("sys", 8), ("app", 8), ("site", 35), ("dbs", 35), ("alert", 35), ("audit", 90)):
                self.db.execute(f"DELETE FROM {table} WHERE ts < ?", (now - days * 86400,))
            self.db.commit()


PRUNE_EVERY = 3600


def prune_due(hist, last):
    """Housekeeping must not depend on the daily report or the first monitor being healthy."""
    now = time.time()
    if now - last < PRUNE_EVERY:
        return last
    try:
        hist.prune()
    except Exception as e:
        log(f"history prune failed: {e}")
    return now


def median(v):
    v = sorted(v)
    return v[len(v) // 2] if v else 0


def linfit(pts):
    """Least squares over [(x, y)] -> slope, intercept, r²."""
    n = len(pts)
    mx, my = sum(p[0] for p in pts) / n, sum(p[1] for p in pts) / n
    sxx = sum((p[0] - mx) ** 2 for p in pts)
    syy = sum((p[1] - my) ** 2 for p in pts)
    if not sxx:
        return 0, my, 0
    sxy = sum((p[0] - mx) * (p[1] - my) for p in pts)
    slope = sxy / sxx
    return slope, my - slope * mx, (sxy * sxy / (sxx * syy) if syy else 0)


def fmt_bytes(n):
    for unit, size in (("G", 1024 ** 3), ("M", MB), ("K", 1024)):
        if abs(n) >= size:
            return f"{n / size:.1f}{unit}" if abs(n) < 10 * size else f"{n / size:.0f}{unit}"
    return f"{n:.0f}"


def fmt_dur(sec):
    d, h = int(sec // 86400), int(sec % 86400 // 3600)
    return f"{d}d {h}h" if d else f"{h}h {int(sec % 3600 // 60)}m" if h else f"{int(sec // 60)}m"


# ---------- PNG charts (no dependencies) ----------

FONT = {  # 3x5 glyphs, rows top to bottom
    "0": "111101101101111", "1": "010110010010111", "2": "111001111100111", "3": "111001111001111",
    "4": "101101111001001", "5": "111100111001111", "6": "111100111101111", "7": "111001001001001",
    "8": "111101111101111", "9": "111101111001111", ".": "000000000000010", ":": "000010000010000",
    "%": "101001010100101", "-": "000000111000000", "/": "001001010100100", " ": "000000000000000",
    "K": "101101110101101", "M": "101111111101101", "G": "111100101101111", "B": "110101110101110",
    "s": "000011010001110", "m": "000000111111101", "h": "100100111101101", "d": "001001111101111",
}
BG, GRID, AXIS = (255, 255, 255), (231, 234, 239), (107, 114, 128)
# one color per server on fleet-wide charts; the emoji in the caption matches the series order
PALETTE = [(37, 99, 235), (234, 88, 12), (22, 163, 74), (220, 38, 38), (147, 51, 234),
           (217, 119, 6), (15, 118, 110), (71, 85, 105)]
PLOT_EMOJI = ["🔵", "🟠", "🟢", "🔴", "🟣", "🟤", "⚫", "⚪"]
FILL = (219, 231, 253)


class Canvas:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.px = bytearray(bytes(BG) * (w * h))

    def dot(self, x, y, c):
        if 0 <= x < self.w and 0 <= y < self.h:
            i = (y * self.w + x) * 3
            self.px[i:i + 3] = bytes(c)

    def rect(self, x0, y0, x1, y1, c):
        for y in range(max(0, y0), min(self.h, y1)):
            i = (y * self.w + max(0, x0)) * 3
            n = min(self.w, x1) - max(0, x0)
            if n > 0:
                self.px[i:i + 3 * n] = bytes(c) * n

    def line(self, x0, y0, x1, y1, c):
        dx, dy = abs(x1 - x0), -abs(y1 - y0)
        sx, sy = (1 if x0 < x1 else -1), (1 if y0 < y1 else -1)
        err = dx + dy
        while True:
            self.rect(x0 - 1, y0 - 1, x0 + 1, y0 + 2, c)
            if x0 == x1 and y0 == y1:
                return
            e2 = 2 * err
            if e2 >= dy:
                err, x0 = err + dy, x0 + sx
            if e2 <= dx:
                err, y0 = err + dx, y0 + sy

    def text(self, x, y, s, c, scale=2):
        for ch in s:
            g = FONT.get(ch, FONT[" "])
            for i, bit in enumerate(g):
                if bit == "1":
                    self.rect(x + i % 3 * scale, y + i // 3 * scale, x + i % 3 * scale + scale,
                              y + i // 3 * scale + scale, c)
            x += 4 * scale

    def png(self):
        raw = b"".join(b"\x00" + bytes(self.px[y * self.w * 3:(y + 1) * self.w * 3]) for y in range(self.h))
        chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def nice_top(v):
    """Smallest 4 × (1|2|2.5|5 × 10^k) above v, so the y-axis ticks are round numbers."""
    if v <= 0:
        return 1
    step = v / 4
    mag = 10 ** math.floor(math.log10(step))
    return 4 * mag * next(f for f in (1, 2, 2.5, 5, 10) if f * mag >= step)


def clean_series(series):
    """Drop NULL/non-numeric samples: SQLite stores missing gauge values as NULL."""
    return [[(ts, v) for ts, v in s if isinstance(v, (int, float)) and not isinstance(v, bool)]
            for s in series]


def plot_mark(i):
    return PLOT_EMOJI[i % len(PLOT_EMOJI)]


def chart(series, t0, t1, fmt, ymax=None):
    """series: [[(ts, value)], ...] -> PNG bytes. One filled series, or one colored line per server."""
    W, H, L, R, T, B = 900, 380, 78, 20, 18, 42
    pw, ph = W - L - R, H - T - B
    c = Canvas(W, H)
    series = clean_series(series)
    vals = [v for s in series for _, v in s]
    top = ymax or nice_top(max(vals) if vals else 0)
    for i in range(5):
        y = T + ph - round(ph * i / 4)
        c.rect(L, y, L + pw, y + 1, GRID)
        label = fmt(top * i / 4)
        c.text(L - 10 - len(label) * 8, y - 5, label, AXIS)
    span = t1 - t0
    for i in range(5):
        x = L + round(pw * i / 4)
        t = datetime.fromtimestamp(t0 + span * i / 4)
        label = t.strftime("%H:%M") if span <= 36 * 3600 else t.strftime("%m-%d")
        c.rect(x, T + ph, x + 1, T + ph + 5, AXIS)
        c.text(min(max(x - len(label) * 4, 0), W - len(label) * 8), T + ph + 14, label, AXIS)
    c.rect(L, T + ph, L + pw, T + ph + 1, AXIS)
    styles = ([(PALETTE[0], FILL)] if len(series) == 1
              else [(PALETTE[i % len(PALETTE)], None) for i in range(len(series))])
    for (color, fill), pts in zip(styles, series):
        cols = {}                                   # pixel column -> values (bucket average)
        for ts, v in pts:
            cols.setdefault(min(pw - 1, int((ts - t0) / span * pw)), []).append(v)
        gap = max(3, pw * 3 * 60 / span)            # > 3 missed samples: don't join the line
        ys = {x: T + ph - round(ph * min(sum(v) / len(v), top) / top) for x, v in cols.items()}
        prev = None
        for x in sorted(ys):
            if fill:
                c.rect(L + x, ys[x], L + x + 1, T + ph, fill)
                if prev is not None and x - prev[0] <= gap:
                    for xx in range(prev[0] + 1, x):    # fill between sparse samples
                        yy = round(prev[1] + (ys[x] - prev[1]) * (xx - prev[0]) / (x - prev[0]))
                        c.rect(L + xx, yy, L + xx + 1, T + ph, fill)
            prev = (x, ys[x])
        prev = None
        for x in sorted(ys):
            if prev is not None and x - prev[0] <= gap:
                c.line(L + prev[0], prev[1], L + x, ys[x], color)
            else:
                c.rect(L + x - 1, ys[x] - 1, L + x + 2, ys[x] + 2, color)
            prev = (x, ys[x])
    return c.png()


RANGE_RX = re.compile(r"(\d{1,3})([hd])")


def graph(hist, metric, rng="24h", node=None):
    """-> (png, caption) or (None, error text). node=None plots one series per server (simple metrics)."""
    m = RANGE_RX.fullmatch(rng or "24h")
    if not m:
        return None, "Range must look like 1h, 6h, 24h or 7d."
    requested = int(m.group(1)) * (3600 if m.group(2) == "h" else 86400)
    secs = max(3600, min(requested, 35 * 86400 if metric.startswith(("site:", "db:")) else 8 * 86400))
    if secs == requested:
        shown_range = rng
    elif secs >= 86400 and secs % 86400 == 0:
        shown_range = f"{secs // 86400}d"
    else:
        shown_range = f"{secs // 3600}h"
    t1 = time.time()
    t0 = t1 - secs
    pct = lambda v: f"{v:.0f}%"
    simple = {"cpu": ("CPU", "cpu", pct, 100), "mem": ("RAM", "mem", pct, 100), "disk": ("Disk", "disk", pct, 100),
              "load": ("Load", "load", lambda v: f"{v:.1f}", None)}
    series, legend = [], ""
    if metric in simple:
        title, col, fmt, ymax = simple[metric]
        if node:
            series = [hist.q(f"SELECT ts, {col} FROM sys WHERE node = ? AND ts >= ? AND {col} IS NOT NULL ORDER BY ts",
                             node.alias, t0)]
        else:
            title += " · all servers"
            pairs = [(n.alias, hist.q(f"SELECT ts, {col} FROM sys WHERE node = ? AND ts >= ? AND {col} IS NOT NULL "
                                      f"ORDER BY ts", n.alias, t0)) for n in NODES]
            pairs = [pr for pr in pairs if pr[1]]
            series = [s for _, s in pairs]
            legend = "  ".join(f"{plot_mark(i)} {a}" for i, (a, _) in enumerate(pairs))
    elif metric == "net":
        title, fmt, ymax = "Network", lambda v: fmt_bytes(v) + "/s", None
        if node:
            series = [hist.q(f"SELECT ts, {c} FROM sys WHERE node = ? AND ts >= ? AND {c} IS NOT NULL ORDER BY ts",
                             node.alias, t0) for c in ("rx_rate", "tx_rate")]
            legend = "🔵 in  🟠 out"
        else:
            title += " · all servers (in+out)"
            legs = []
            for n in NODES:
                rows = hist.q("SELECT ts, rx_rate, tx_rate FROM sys WHERE node = ? AND ts >= ? "
                              "AND rx_rate IS NOT NULL ORDER BY ts", n.alias, t0)
                if rows:
                    series.append([(r[0], (r[1] or 0) + (r[2] or 0)) for r in rows])
                    legs.append(f"{plot_mark(len(series) - 1)} {n.alias}")
            legend = "  ".join(legs)
    elif metric == "req":
        title, fmt, ymax = "Requests/min", lambda v: f"{v:.0f}", None
        if node:
            series = [hist.q(f"SELECT ts, {c} / 5.0 FROM sys WHERE node = ? AND ts >= ? AND {c} IS NOT NULL ORDER BY ts",
                             node.alias, t0) for c in ("req", "err5")]
            legend = "🔵 all  🟠 5xx"
        else:
            title += " · all servers"
            legs = []
            for n in NODES:
                rows = hist.q("SELECT ts, req FROM sys WHERE node = ? AND ts >= ? AND req IS NOT NULL ORDER BY ts",
                              n.alias, t0)
                if rows:
                    series.append([(r[0], r[1] / 5.0) for r in rows])
                    legs.append(f"{plot_mark(len(series) - 1)} {n.alias}")
            legend = "  ".join(legs)
    elif metric.startswith("app:") or metric.startswith("site:") or metric.startswith("db:"):
        if node is None:
            return None, f"Add a server name: /graph {DEFAULT_ALIAS} {metric} 24h. /graph shows the menu."
        if metric.startswith("app:"):
            name = metric[4:]
            title, fmt, ymax = f"{name} memory", fmt_bytes, None
            escaped = name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            series = [hist.q("SELECT ts, mem FROM app WHERE node = ? AND (name = ? OR name LIKE ? ESCAPE '\\') "
                             "AND ts >= ? ORDER BY ts", node.alias, name, f"%/{escaped}", t0)]
        elif metric.startswith("site:"):
            title, fmt, ymax = f"{metric[5:]} response", lambda v: f"{v:.0f}ms", None
            series = [hist.q("SELECT ts, ms FROM site WHERE node = ? AND host = ? AND ts >= ? AND ms IS NOT NULL "
                             "ORDER BY ts", node.alias, metric[5:], t0)]
        else:
            title, fmt, ymax = f"{metric[3:]} size", fmt_bytes, None
            series = [hist.q("SELECT ts, size FROM dbs WHERE node = ? AND name = ? AND ts >= ? AND size IS NOT NULL "
                             "ORDER BY ts", node.alias, metric[3:], t0)]
    else:
        return None, f"Unknown metric '{metric}'. /graph shows the list."
    series = clean_series(series)
    main = series[0] if series else []
    if len(main) < 2:
        return None, f"Not enough history for {metric} yet (metrics are collected periodically; sites/DBs less often)."
    if len(series) == 1:
        v = [x[1] for x in main]
        caption = (f"📈 <b>{html.escape(title)}</b> · last {shown_range}\n"
                   f"now {fmt(v[-1])} · avg {fmt(sum(v) / len(v))} · max {fmt(max(v))}" + (f"\n{legend}" if legend else ""))
    else:
        caption = f"📈 <b>{html.escape(title)}</b> · last {shown_range}" + (f"\n{legend}" if legend else "")
    return chart(series, t0, t1, fmt, ymax), caption


# ---------- alerts ----------

WEB_UNITS = ("unit:nginx", "unit:apache2", "unit:httpd", "unit:caddy")
CHECK_KEYS = ("rx", "tx", "cpu", "mem", "disk", "disk_used", "disk_total", "load1", "apps",
              "units", "docker", "integrity", "new_ports", "preload", "tmp_exec")


def alert_buttons(key, node, ident=None):
    """Inline buttons for an alert. Lifecycle actions use the short numeric alert id."""
    na = node.alias
    def b(label, cmd):
        return (label, f"c:{na}|{cmd}")
    kind, _, rest = key.partition(":")
    short = rest.split("/")[-1]
    buttons = {
        "app": [b("📜 Logs", f"logs {short}"), b("📦 Apps", "apps")],
        "crash": [b("📜 Logs", f"logs {short}"), b("📈 Memory", f"graph app:{short} 6h")],
        "leak": [b("📈 Memory", f"graph app:{short} 24h"), b("📦 Apps", "apps")],
        "site": [b("🌐 Sites", "sites"), b("🚦 Traffic", "traffic"), b("📜 nginx", "logs nginx")],
        "slow": [b("📈 Response", f"graph site:{rest} 24h"), b("🌐 Sites", "sites")],
        "content": [b("🌐 Sites", "sites"), b("📜 nginx", "logs nginx")],
        "unit": [b("🩺 Health", "health"), b("📜 System log", "logs system")],
        "scrash": [b("🩺 Health", "health"), b("📜 Journal", f"logs {rest}")],
        "docker": [b("📜 Logs", f"logs docker:{rest}"), b("🐳 Docker", "docker")],
        "cpu": [b("📊 Top", "top"), b("📈 CPU", "graph cpu 6h")],
        "mem": [b("📊 Top", "top"), b("📈 RAM", "graph mem 6h")],
        "disk": [b("💾 Disk", "disk"), b("📈 Disk", "graph disk 7d")],
        "diskfull": [b("💾 Disk", "disk"), b("📈 Disk", "graph disk 7d")],
        "traffic": [b("🚦 Traffic", "traffic 15"), b("📈 Requests", "graph req 6h"), b("📜 nginx", "logs nginx")],
        "net": [b("🌐 Net", "net"), b("📊 Top", "top"), b("📈 Network", "graph net 6h")],
        "out": [b("🌐 Net", "net"), b("📊 Top", "top"), b("🛡 Security", "security")],
        "proc": [b("📊 Top", "top"), b("🛡 Security", "security")],
        "db": [b("🗄 DB", "db")],
        "domain": [b("🌍 Domains", "domains")],
        "cert": [b("🔐 Certs", "certs")],
        "backup": [b("💾 Backup", "backup")],
        "conn": [b("🩺 Health", "health"), b("🖥 Fleet", "fleet")],
    }.get("traffic" if kind == "flood" else kind,
          [b("🛡 Security", "security")] if kind in ("integrity", "ports", "preload", "tmpexec") else [])
    if ident is not None:
        buttons += [("✅ Ack", f"a:{na}|{ident}"),
                    ("⏰ 30m", f"s:{na}|{ident}|30"),
                    ("⏰ 2h", f"s:{na}|{ident}|120")]
    return buttons


class Monitor:
    """One watched server: its own alert state, its own rows in history, its own thread."""

    def __init__(self, node, hist, T, idx):
        self.node, self.hist, self.T, self.idx = node, hist, T, idx
        # key -> {"msg", "under", "since", "id", "acked", "snoozed_until"}. Restored alerts are
        # never replayed on startup: the bot reports their count once instead of spamming.
        self.active = {}
        loader = getattr(hist, "alert_states", None)
        rows = loader(self.node.alias) if callable(loader) else []
        for ident, key, msg, since, under, acked, snoozed in rows:
            self.active[key] = {"id": ident, "msg": msg, "since": since, "under": under,
                                "acked": acked, "snoozed_until": snoozed}
        self.restored = len(self.active)
        muted = getattr(hist, "muted_until", None)
        self.muted_until = muted(self.node.alias) if muted else 0
        self.outbox = []          # (text, buttons) sent as one message per check cycle
        self.prev = None
        self.prev_ts = None
        self.cpu_high = 0
        self.site_fail = {}
        self.site_bad_content = {}
        self.db_fail = {}
        self.db_slow = {}
        self.db_rejected = {}
        self.site_count = 0
        self.last_sites = 0
        self.last_domains = 0
        self.last_analysis = 0
        self.last_traffic = 0      # set by _refresh_traffic; traffic is polled on its own cadence
        self.last_daily = None
        self.last_weekly = None
        self.fail = 0             # consecutive failed checks -> "unreachable" alert
        self.last_err = ""
        self.last_check_at = 0.0  # wall time of the last successful collector call
        self.last_check_dur = 0.0  # collector execution time (not the slot queue wait)
        self.last_queue_dur = 0.0
        self.unit_hist = []       # [(ts, {unit: NRestarts})] over the last hour, for crash-loop deltas
        self.lock = threading.RLock()   # reentrant: raise_/clear call parent_of while already holding it

    # --- grouping: a child alert stays silent while its root cause is already alerted ---
    def parent_of(self, key):
        kind, _, rest = key.partition(":")
        if kind in ("site", "slow", "content"):
            cands = list(WEB_UNITS) + ([f"site:{rest}"] if kind != "site" else [])
        elif kind == "docker":
            cands = ["unit:docker"]
        elif kind == "db":
            cands = [f"db:{rest.split(':', 1)[0]}"]   # DB on the host is not a Docker child
        elif kind in ("app", "leak", "crash"):
            user = rest.split("/")[0]
            cands = [f"unit:pm2-{user}", f"app:{user}/?"]
        else:
            return None
        for c in cands:
            if c != key and c in self.active and not self.active[c]["under"]:
                return c
        return None

    def children_hint(self, key):
        if key in WEB_UNITS and self.site_count:
            return f"\n→ {self.site_count} site(s) affected"
        if key == "unit:docker" and self.prev and self.prev.get("docker"):
            return f"\n→ {len(self.prev['docker'])} container(s) affected"
        if key.startswith("unit:pm2-") and self.prev:
            n = sum(a.startswith(key[9:] + "/") for a in self.prev["apps"])
            return f"\n→ {n} app(s) affected" if n else ""
        return ""

    def _db(self, name, *args, **kwargs):
        fn = getattr(self.hist, name, None)
        return fn(*args, **kwargs) if callable(fn) else None

    def _muted(self):
        return time.time() < self.muted_until

    def notify(self, msg, buttons=None, key="event"):
        if self._muted():
            return                      # one-off events are lost during maintenance by design
        self.outbox.append((msg, buttons or []))
        self.hist.add("alert", [(int(time.time()), self.node.alias, key, msg[:300])])

    def has_alert(self, key):
        with self.lock:
            return key in self.active

    def _find(self, ref):
        """Find an active alert by numeric id (callback) or key (typed command)."""
        ref = str(ref).strip().lstrip("#")   # /alerts prints "#12"; callbacks send bare ids
        return next(((k, e) for k, e in self.active.items()
                     if (ref.isdigit() and str(e.get("id")) == ref) or k == ref), None)

    def update_alert(self, key, msg):
        """Refresh the text of an existing alert without re-notifying or duplicating history."""
        with self.lock:
            ent = self.active.get(key)
            if ent is None:
                return self.raise_(key, msg)
            ent["msg"] = msg
            self._db("update_alert_ref", self.node.alias, key, msg=msg)
            return ent.get("id")

    def raise_(self, key, msg):
        now = time.time()
        with self.lock:
            ent = self.active.get(key)
            if ent is not None:
                ent["msg"] = msg
                self._db("update_alert_ref", self.node.alias, key, msg=msg)
                return ent.get("id")
            parent = self.parent_of(key)
            ent = {"id": None, "msg": msg, "since": now, "under": parent,
                   "acked": 0, "snoozed_until": 0}
            self.active[key] = ent
            ent["id"] = self._db("set_alert_state", self.node.alias, key, msg, now, parent)
        self.hist.add("alert", [(int(now), self.node.alias, key, msg[:300])])
        if not parent and not self._muted():
            self.outbox.append((msg + self.children_hint(key),
                                alert_buttons(key, self.node, ent["id"])))
        return ent["id"]

    def clear(self, key, msg):
        with self.lock:
            ent = self.active.pop(key, None)
            if ent is None:
                return
            # children are dropped; if they are still broken they re-alert on their own next cycle
            kids = [k for k, v in self.active.items() if v.get("under") == key]
            for k in kids:
                del self.active[k]
        self._db("delete_alert_state", self.node.alias, key)
        for k in kids:
            self._db("delete_alert_state", self.node.alias, k)
        if not ent.get("under") and not self._muted():
            self.outbox.append((msg + (f" ({len(kids)} grouped alert(s) re-checked)" if kids else ""), []))

    def ack(self, ref):
        with self.lock:
            found = self._find(ref)
            if not found:
                return f"⚠️ {self.node.alias}: unknown alert {ref}"
            key, ent = found
            ent["acked"] = 1
            ent["snoozed_until"] = 0
            ident = ent.get("id")
        self._db("update_alert_ref", self.node.alias, ident or key, acked=1, snoozed_until=0)
        return f"✅ {self.node.alias}: alert #{ident or key} ({key}) acknowledged"

    def snooze(self, ref, minutes):
        try:
            minutes = max(1, min(1440, int(minutes)))
        except (TypeError, ValueError):
            minutes = 30
        until = time.time() + minutes * 60
        with self.lock:
            found = self._find(ref)
            if not found:
                return f"⚠️ {self.node.alias}: unknown alert {ref}"
            key, ent = found
            ent["snoozed_until"] = until
            ent["acked"] = 0
            ident = ent.get("id")
        self._db("update_alert_ref", self.node.alias, ident or key, snoozed_until=int(until), acked=0)
        return f"⏰ {self.node.alias}: alert #{ident or key} ({key}) snoozed for {minutes} min"

    def reissue_snoozed(self):
        if self._muted():
            return
        now = time.time()
        with self.lock:
            due = [(k, e) for k, e in self.active.items()
                   if not e.get("under") and not e.get("acked")
                   and e.get("snoozed_until") and now >= e["snoozed_until"]]
            for _k, e in due:
                e["snoozed_until"] = 0
                self._db("update_alert_ref", self.node.alias, e.get("id") or _k, snoozed_until=0)
        for key, ent in due:
            self.hist.add("alert", [(int(now), self.node.alias, key, ent["msg"][:300])])
            self.outbox.append((ent["msg"] + " (still active)",
                                alert_buttons(key, self.node, ent.get("id"))))

    def mute(self, minutes):
        try:
            minutes = max(1, min(1440, int(minutes)))
        except (TypeError, ValueError):
            minutes = 30
        self.muted_until = time.time() + minutes * 60
        self._db("set_muted_until", self.node.alias, self.muted_until)
        with self.lock:
            self.outbox = []            # drop anything queued before the maintenance window
        return f"🔇 {self.node.alias}: pushes muted for {minutes} min — checks and history continue"

    def unmute(self):
        self.muted_until = 0
        self._db("set_muted_until", self.node.alias, 0)
        with self.lock:
            loud = [(k, e) for k, e in self.active.items() if not e.get("under")]
        digest = "\n".join(f"• #{e.get('id')} {k}: {e['msg']}" for k, e in loud) or "No active alerts"
        return f"🔔 {self.node.alias}: pushes resumed\n\n{digest}"

    def state(self, key, bad, bad_msg, ok_msg):
        if bad:
            self.raise_(key, bad_msg)
        else:
            self.clear(key, ok_msg)

    def sync(self, prefix, items, bad_fmt, ok_fmt):
        """One alert per item (keyed by a hash), cleared when the item disappears."""
        keys = {f"{prefix}:{hashlib.sha1(i.encode()).hexdigest()[:12]}": i for i in items}
        for k, i in keys.items():
            self.raise_(k, bad_fmt(i))
        with self.lock:
            stale = [(k, self.active[k]["msg"]) for k in list(self.active)
                     if k.startswith(prefix + ":") and k not in keys]
        for k, msg in stale:
            self.clear(k, ok_fmt(msg))

    def flush(self):
        with self.lock:
            if self._muted():
                self.outbox = []        # mute may have been set between queueing and sending
                return
            out, self.outbox = self.outbox, []
        if not out:
            return
        pfx = f"[{self.node.alias}] " if len(NODES) > 1 else ""
        if len(out) == 1:
            send(pfx + out[0][0], pre=False, buttons=out[0][1])
            return
        buttons = list(dict.fromkeys(b for _, bs in out for b in bs))[:6]
        head = f"⚠️ {len(out)} events\n\n" if len(out) >= 3 else ""
        send(head + "\n\n".join(pfx + m for m, _ in out), pre=False, buttons=buttons)

    # --- the checks ---
    def check(self):
        self.reissue_snoozed()
        started = time.monotonic()
        d, err = query_json(self.node, "check", timeout=self.node.timeout)
        waited = time.monotonic() - started
        dur = getattr(_query_local, "duration", waited)
        if d is not None and (not isinstance(d, dict) or any(k not in d for k in CHECK_KEYS)):
            log(f"{self.node.alias}: check returned an unexpected payload")
            d, err = None, "invalid collector response"
        with self.lock:
            self.last_check_dur = dur
            self.last_queue_dur = max(0.0, waited - dur)
            if d is not None:
                self.last_check_at = time.time()
        if d is None:
            with self.lock:
                self.fail += 1
                self.last_err = err or "check failed"
                fail, last_err = self.fail, self.last_err
            if fail == 2:
                self.raise_("conn", f"🔌 {self.node.alias}: unreachable — {last_err}")
            self.flush()   # don't hold the alert until the host comes back
            return False
        with self.lock:
            was_down = bool(self.fail)
            self.fail, self.last_err = 0, ""
            p, now = self.prev, time.time()
            dt_s = now - self.prev_ts if self.prev_ts else None
        if was_down:
            self.clear("conn", f"✅ {self.node.alias}: connection restored")

        rx_rate = tx_rate = None
        if p and dt_s and d["rx"] >= p["rx"] and d["tx"] >= p["tx"]:
            rx_rate, tx_rate = (d["rx"] - p["rx"]) / dt_s, (d["tx"] - p["tx"]) / dt_s
        # nginx log parsing is by far the most expensive part of a check, so it runs on its
        # own slower cadence; rows between polls carry NULL and never repeat a stale count.
        traffic = self._refresh_traffic(now)
        fresh_traffic = traffic is not None
        tr = traffic or {}
        self.hist.add("sys", [(int(now), self.node.alias, d["cpu"], d["mem"], d["disk"], d["disk_used"],
                               d["disk_total"], d["load1"], rx_rate, tx_rate,
                               tr.get("req") if fresh_traffic else None,
                               tr.get("err5") if fresh_traffic else None)])
        self.hist.add("app", [(int(now), self.node.alias, n, a.get("mem", 0), a.get("restarts", 0),
                               int(a["status"] == "online")) for n, a in d["apps"].items()])

        self.cpu_high = self.cpu_high + 1 if d["cpu"] >= self.T["cpu_alert"] else 0
        self.state("cpu", self.cpu_high >= 5, f"🔥 CPU at {d['cpu']}% for 5+ min (load {d['load1']:.1f}).",
                   f"✅ CPU back to normal ({d['cpu']}%)")
        self.state("mem", d["mem"] >= self.T["mem_alert"], f"🔥 RAM at {d['mem']}%.", f"✅ RAM back to {d['mem']}%")
        self.state("disk", d["disk"] >= self.T["disk_alert"], f"💾 Disk at {d['disk']}%.", f"✅ Disk at {d['disk']}%")
        if d.get("backup_age_h") is not None:
            self.state("backup", d["backup_age_h"] > self.T["backup_max_age_h"],
                       f"💾 No new backup for {d['backup_age_h']:.0f}h.", "✅ Fresh backup found")

        # units first so grouped children (sites/containers/apps) see their parent
        units = {}
        for u, v in d["units"].items():
            units[u] = (v.get("st", "unknown"), v.get("rs")) if isinstance(v, dict) else (v, None)
        for u, (st, _rs) in units.items():
            self.state(f"unit:{u}", st != "active", f"🔴 Service {u} is {st}", f"✅ Service {u} is active again")
        for name, a in d["apps"].items():
            self.state(f"app:{name}", a["status"] != "online", f"🔴 App {name} is {a['status']}",
                       f"✅ App {name} is online again")
        self.check_restarts(d, p)
        self.check_unit_restarts(units, now)
        for name, s in d["docker"].items():
            self.state(f"docker:{name}", s != "running", f"🔴 Container {name} is {s}",
                       f"✅ Container {name} is running again")

        if d["integrity"]:
            key = "integrity:" + hashlib.sha1("\n".join(d["integrity"]).encode()).hexdigest()
            with self.lock:
                stale = [k for k in self.active if k.startswith("integrity:") and k != key]
            for k in stale:
                self.clear(k, "✅ Watched files changed again")
            self.raise_(key, "🚨 Watched system files changed (cron/systemd/ssh/sudoers/profile…):\n"
                        + "\n".join(d["integrity"][:25])
                        + f"\n\nIf this was you: sudo {os.path.basename(HELPER)} baseline")
        else:
            with self.lock:
                stale = [k for k in self.active if k.startswith("integrity:")]
            for k in stale:
                self.clear(k, "✅ Watched files match the baseline again")
        self.state("ports", bool(d["new_ports"]), "🚨 New listening port(s):\n" + "\n".join(d["new_ports"]),
                   "✅ No unknown listening ports")
        self.state("preload", bool(d["preload"]), f"🚨 /etc/ld.so.preload is NOT empty: {d['preload']}",
                   "✅ /etc/ld.so.preload is empty again")
        self.state("tmpexec", bool(d["tmp_exec"]), "🚨 Executable/hidden files in tmp dirs:\n" + "\n".join(d["tmp_exec"][:15]),
                   "✅ tmp dirs clean again")
        self.sync("out", d.get("out_odd", []), lambda i: f"🚨 Outbound connection on an unusual port: {i}",
                  lambda m: "✅ Gone: " + m.split(": ", 1)[-1])
        self.sync("proc", d.get("odd_procs", []),
                  lambda i: f"🚨 Process running from a deleted or tmp binary: {i}\n"
                            "(a deleted binary can also just mean a service wasn't restarted after an upgrade)",
                  lambda m: "✅ Process gone: " + m.split(": ", 1)[-1].split("\n")[0])
        if fresh_traffic:
            self.check_traffic(tr)
        self.check_net(tx_rate)

        if p and d["blocked_out"] > p["blocked_out"]:
            self.notify(f"🚨 Something on the server tried to reach a blocked IP from BLOCKED_NETS "
                        f"({d['blocked_out'] - p['blocked_out']} packets dropped).",
                        alert_buttons("out:x", self.node), "blocked")
        for login in d["ssh_logins"]:
            self.notify(f"🔑 SSH login: {login}", [("🛡 Security", f"c:{self.node.alias}|security")], "ssh")
        for c in d["certs_low"]:
            self.raise_(f"cert:{c.split()[0]}", f"🔐 Certificate expiring soon: {c}.")
        if p and d["uptime"] < p["uptime"]:
            self.notify(f"♻️ Server rebooted ({int(d['uptime'] // 60)} min ago).",
                        [("🩺 Health", f"c:{self.node.alias}|health")], "reboot")
        with self.lock:
            self.prev, self.prev_ts = d, now

        if now - self.last_sites >= SITES_EVERY:
            self.last_sites = now
            self.check_sites()
            self.check_dbs()
        if now - self.last_analysis >= ANALYSIS_EVERY:
            self.last_analysis = now
            self.check_disk_forecast()
            self.check_leaks(d)
        if now - self.last_domains >= DOMAINS_EVERY:
            self.last_domains = now
            self.check_domains()
        self.flush()

        today = datetime.now()
        if today.hour == self.T["daily_hour"] and self.last_daily != today.date():
            self.last_daily = today.date()
            if self.idx == 0:
                self.hist.prune()
            rc, health = query(self.node, "health")
            if rc == 0:
                body = health.replace("#html\n", f"#html\n☀️ <b>Daily report · {self.node.alias}</b>\n\n", 1) \
                    if health.startswith("#html\n") else f"[{self.node.alias}] {health}"
                send(body, refresh=f"{self.node.alias}|health")
            if self.idx == 0 and today.weekday() == self.T["weekly_day"] and self.last_weekly != today.date():
                self.last_weekly = today.date()
                send(week_report(self.hist), refresh="week")
        return True

    def check_restarts(self, d, p):
        hour_ago = time.time() - 3600
        for name, a in d["apps"].items():
            first = self.hist.q("SELECT restarts FROM app WHERE node = ? AND name = ? AND ts >= ? ORDER BY ts LIMIT 1",
                                self.node.alias, name, hour_ago)
            n = a["restarts"] - first[0][0] if first and a["restarts"] >= first[0][0] else 0
            self.state(f"crash:{name}", n >= self.T["crash_loop"], f"🔁 Crash loop: {name} restarted {n}× in the last hour.",
                       f"✅ {name} stopped restarting")
            if (p and name in p["apps"] and a["restarts"] > p["apps"][name]["restarts"]
                    and not self.has_alert(f"crash:{name}")):
                self.notify(f"🔁 App {name} restarted (↺{a['restarts']}).", alert_buttons(f"app:{name}", self.node),
                            f"restart:{name}")

    def check_unit_restarts(self, units, now):
        """systemd crash-loop detection: NRestarts grows when Restart= keeps restarting a failing service."""
        hist = [(ts, snap) for ts, snap in self.unit_hist if now - ts <= 3600]
        snap = {u: rs for u, (_st, rs) in units.items() if rs is not None}
        base = hist[0][1] if hist else {}
        prev = self.unit_hist[-1][1] if self.unit_hist else {}
        self.unit_hist = hist + [(now, snap)]
        for u, rs in snap.items():
            delta = max(0, rs - base.get(u, rs))
            self.state(f"scrash:{u}", delta >= self.T["crash_loop"],
                       f"🔁 Crash loop: service {u} restarted {delta}× in the last hour.",
                       f"✅ Service {u} stopped restarting")
            if rs > prev.get(u, rs) and not self.has_alert(f"scrash:{u}"):
                self.notify(f"🔁 Service {u} restarted (↺{rs} automatic restarts).",
                            alert_buttons(f"scrash:{u}", self.node), f"restart:{u}")

    def _refresh_traffic(self, now):
        """Poll nginx traffic on its own cadence. None = not due or the collector failed."""
        if now - self.last_traffic < TRAFFIC_EVERY:
            return None
        tr, err = query_json(self.node, "check-traffic", timeout=self.node.timeout)
        if not isinstance(tr, dict):
            log(f"{self.node.alias}: traffic check failed ({err or 'bad payload'})")
            return None                     # retry on the next cycle instead of caching a partial answer
        self.last_traffic = now
        return tr

    def check_traffic(self, tr):
        if not tr:
            return
        req, err5 = tr["req"], tr["err5"]
        self.state("traffic:5xx", err5 >= self.T["traffic_5xx_min"] and err5 >= req * self.T["traffic_5xx_pct"] / 100,
                   f"🚨 5xx spike: {err5} server errors in 5 min ({100 * err5 / max(req, 1):.0f}% of requests).",
                   "✅ 5xx errors back to normal")
        rows = self.hist.q("SELECT req FROM sys WHERE node = ? AND ts >= ? AND req IS NOT NULL",
                           self.node.alias, time.time() - 86400)
        # Aim for roughly one hour of samples whatever the traffic cadence is.
        mine = max(3, min(60, 3600 // max(TRAFFIC_EVERY, 1)))
        normal = median([r[0] for r in rows]) / 5 if len(rows) >= mine else None
        rpm = req / 5
        # Only count requests that were actually served (<400): scanner floods of 404s are noise,
        # and fail2ban (nginx-scanner jail) bans them; a single-IP flood still alerts below.
        served = tr.get("served", req) / 5
        self.state("traffic:spike", normal is not None and served >= self.T["traffic_min_rpm"]
                   and served >= self.T["traffic_spike_x"] * max(normal, 1),
                   f"📈 Traffic spike: {served:.0f} served req/min ({rpm:.0f} total, normal ~{normal or 0:.0f}). "
                   f"Top IP {tr.get('top_ip')} ({tr.get('top_ip_n')} in 5 min).",
                   f"✅ Traffic back to normal ({served:.0f} served req/min)")
        flood = [tr["top_ip"]] if tr.get("top_ip") and tr["top_ip_n"] / 5 >= self.T["ip_flood_rpm"] else []
        self.sync("flood", flood, lambda ip: f"🚨 Single IP hammering the server: {ip} → {tr['top_ip_n'] / 5:.0f} req/min.",
                  lambda m: "✅ Flood stopped: " + m.split(": ", 1)[-1].split(" →")[0])

    def check_net(self, tx_rate):
        if tx_rate is None:
            return
        rows = self.hist.q("SELECT tx_rate FROM sys WHERE node = ? AND ts >= ? AND tx_rate IS NOT NULL ORDER BY ts",
                           self.node.alias, time.time() - 86400)
        # About two hours of samples, whatever CHECK_EVERY is.
        if len(rows) < max(5, 7200 // max(CHECK_EVERY, 1)):
            return
        recent = [r[0] for r in rows[-5:]]
        span_min = max(1, round(5 * CHECK_EVERY / 60))
        per_min = sum(recent) / len(recent) * 60
        normal = median([r[0] for r in rows]) * 60
        self.state("net:tx", min(recent) * 60 >= self.T["net_tx_mb"] * MB and per_min >= self.T["net_spike_x"] * max(normal, 1),
                   f"📤 Unusual outbound traffic: {fmt_bytes(per_min)}B/min for {span_min}+ min (normal ~{fmt_bytes(normal)}B/min). "
                   "Backup upload, or data leaving the server?",
                   f"✅ Outbound traffic back to normal ({fmt_bytes(per_min)}B/min)")

    def check_sites(self):
        sites, _err = query_json(self.node, "check-sites", timeout=self.node.timeout)
        if sites is None:
            return
        self.site_count = len(sites)
        now = int(time.time())
        self.hist.add("site", [(now, self.node.alias, h, s.get("ms"), int(isinstance(s["status"], int) and s["status"] < 500))
                               for h, s in sites.items()])
        for host, s in sites.items():
            ok = isinstance(s["status"], int) and s["status"] < 500
            self.site_fail[host] = 0 if ok else self.site_fail.get(host, 0) + 1
            self.state(f"site:{host}", self.site_fail[host] >= 2, f"🌐 {host} is DOWN ({s['status']})",
                       f"✅ {host} is back up ({s['status']})")
            last = [r[0] for r in self.hist.q("SELECT ms FROM site WHERE node = ? AND host = ? AND ok = 1 "
                                              "ORDER BY ts DESC LIMIT 3", self.node.alias, host)]
            slow = ok and len(last) == 3 and min(x or 0 for x in last) >= self.T["site_slow_ms"]
            self.state(f"slow:{host}", slow, f"🐢 {host} is slow: {sum(last) / 3000:.1f}s average over the last 3 checks.",
                       f"✅ {host} responds normally again ({s.get('ms')}ms)")
            if s.get("content_ok") is not None:
                self.site_bad_content[host] = 0 if s["content_ok"] else self.site_bad_content.get(host, 0) + 1
                self.state(f"content:{host}", self.site_bad_content[host] >= 2,
                           f"⚠️ {host}: expected text (SITE_EXPECT) is missing from the page — broken deploy or defacement?",
                           f"✅ {host} content check passes again")

    def check_dbs(self):
        res, _err = query_json(self.node, "check-db", timeout=self.node.timeout)
        if res is None:
            return
        self.hist.add("dbs", [(int(time.time()), self.node.alias, n, r.get("size"), r.get("conns"))
                              for n, r in res.items() if r.get("ok")])
        for name, r in res.items():
            self.db_fail[name] = 0 if r["ok"] else self.db_fail.get(name, 0) + 1
            self.state(f"db:{name}", self.db_fail[name] >= 2, f"🔴 Database {name} is unreachable: {r.get('err', '?')}",
                       f"✅ Database {name} answers again")
            if not r["ok"]:
                continue
            full = r.get("max") and r.get("conns", 0) >= 0.8 * r["max"]
            self.state(f"db:{name}:conns", bool(full), f"🗄 {name}: {r.get('conns')}/{r.get('max')} connections in use.",
                       f"✅ {name} connections back to {r.get('conns')}/{r.get('max')}")
            self.db_slow[name] = self.db_slow.get(name, 0) + 1 if r.get("slow") else 0
            self.state(f"db:{name}:slow", self.db_slow[name] >= 2,
                       f"🐢 {name}: {r.get('slow')} queries running longer than 30s.", f"✅ {name}: no long-running queries")
            if r.get("maxmem"):
                self.state(f"db:{name}:mem", r["size"] >= 0.9 * r["maxmem"],
                           f"🗄 {name} memory at {fmt_bytes(r['size'])}B of {fmt_bytes(r['maxmem'])}B maxmemory.",
                           f"✅ {name} memory back under 90%")
            if name in self.db_rejected and r.get("rejected", 0) > self.db_rejected[name]:
                self.notify(f"🗄 {name} rejected {r['rejected'] - self.db_rejected[name]} connection(s) (maxclients reached?).",
                            alert_buttons("db:x", self.node), f"db:{name}:rejected")
            self.db_rejected[name] = r.get("rejected", 0)

    def check_domains(self):
        res, _err = query_json(self.node, "check-domains", timeout=self.node.timeout)
        for dom, r in (res or {}).items():
            days = r.get("days")
            self.state(f"domain:{dom}", days is not None and days < self.T["domain_days"],
                       f"🌍 Domain {dom} " + ("EXPIRED on " + r.get("expires", "?") if (days or 0) < 0
                                              else f"expires in {days} days ({r.get('expires')})") + " — renew it.",
                       f"✅ Domain {dom} renewed (expires {r.get('expires')})")

    def check_disk_forecast(self):
        rows = self.hist.q("SELECT ts, disk_used, disk_total FROM sys WHERE node = ? AND ts >= ? "
                           "AND disk_used IS NOT NULL AND disk_total IS NOT NULL ORDER BY ts",
                           self.node.alias, time.time() - 72 * 3600)
        rows = [r for r in rows if r[1] is not None and r[2] is not None]
        if len(rows) < 60 or rows[-1][0] - rows[0][0] < 12 * 3600:
            return
        slope = linfit([(r[0], r[1]) for r in rows])[0]           # bytes per second
        free = rows[-1][2] - rows[-1][1]
        days = free / slope / 86400 if slope > 0 else None
        grows = slope * (rows[-1][0] - rows[0][0]) > 0.005 * rows[-1][2]
        if days is not None and days < self.T["disk_full_days"] and grows:
            self.update_alert("diskfull", f"💾 Disk will be full in ~{days:.1f} days at the current growth "
                                          f"(+{fmt_bytes(slope * 86400)}B/day, {fmt_bytes(free)}B free).")
        else:
            self.clear("diskfull", "✅ Disk growth slowed down — no longer on track to fill up")

    def check_leaks(self, d):
        since = time.time() - 6 * 3600
        for name, a in d["apps"].items():
            if a["status"] != "online":
                continue
            rows = self.hist.q("SELECT ts, mem, restarts FROM app WHERE node = ? AND name = ? AND ts >= ? ORDER BY ts",
                               self.node.alias, name, since)
            rows = [r for r in rows if r[2] == a["restarts"]]          # only since the last restart
            if len(rows) < 60 or rows[-1][0] - rows[0][0] < 3 * 3600:
                self.clear(f"leak:{name}", f"✅ {name} memory stable again (restarted)")
                continue
            slope, icpt, r2 = linfit([(r[0], r[1]) for r in rows])
            start, end = icpt + slope * rows[0][0], icpt + slope * rows[-1][0]
            hours = (rows[-1][0] - rows[0][0]) / 3600
            growth = end - start
            if growth >= self.T["leak_mb"] * MB and growth >= 0.5 * max(start, 1) and r2 >= 0.8:
                self.update_alert(f"leak:{name}",
                                  f"📈 Possible memory leak in {name}: {fmt_bytes(start)}B → {fmt_bytes(end)}B "
                                  f"over {hours:.0f}h (+{fmt_bytes(growth / hours)}B/h, steady climb).")
            else:
                self.clear(f"leak:{name}", f"✅ {name} memory stable again")

    def run(self):
        time.sleep(start_delay(self.idx))       # spread the hosts' SSH load a bit
        while True:
            ok = False
            try:
                ok = self.check()
            except Exception as e:
                log(f"monitor error ({self.node.alias}): {e!r}")
                self.outbox = []
            if ok and time.time() - last_poll_ok <= POLL_STALE:
                heartbeat()
            if time.time() - last_poll_ok > POLL_STALE:
                log(f"no successful getUpdates for {POLL_STALE}s - exiting so systemd restarts the bot")
                os._exit(1)
            time.sleep(loop_delay())


# ---------- data export ----------

def export_csv(hist, alias=None, rng="24h"):
    """-> (name, csv_text, caption) or (None, error). Numeric-only history; capped in rows and time."""
    rng = str(rng).lower()
    seconds = EXPORT_RANGES.get(rng)
    if not seconds:
        return None, f"Unknown range '{rng}' — use 1h, 24h, 7d or 30d"
    t0 = time.time() - seconds
    cols = "ts,node,cpu,mem,disk,load,rx_rate,tx_rate,req,err5"
    if alias:
        rows = hist.q(f"SELECT {cols} FROM sys WHERE node = ? AND ts >= ? ORDER BY ts DESC LIMIT ?",
                      alias, t0, EXPORT_MAX_ROWS)
        name = f"{alias}-sys-{rng}.csv"
    else:
        rows = hist.q(f"SELECT {cols} FROM sys WHERE ts >= ? ORDER BY ts DESC LIMIT ?", t0, EXPORT_MAX_ROWS)
        name = f"fleet-sys-{rng}.csv"
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(cols.split(","))
    for ts, node, *values in reversed(rows):
        safe_node = str(node or "")
        if safe_node[:1] in ("=", "+", "-", "@") or safe_node[:1].isspace():   # spreadsheet formula injection
            safe_node = "'" + safe_node
        writer.writerow([datetime.fromtimestamp(float(ts or 0), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         safe_node, *values])
    return name, buf.getvalue(), f"{alias or 'fleet'} · {len(rows)} row(s) · {rng}"


# ---------- weekly summary ----------

def week_report(hist, node=None):
    """Weekly summary for one server (node = alias); node=None -> one section per server."""
    if node is None:
        parts = [week_report(hist, n.alias) for n in NODES]
        return parts[0] + "".join("\n\n" + p[len("#html\n"):] if p.startswith("#html\n") else p
                                  for p in parts[1:])
    t0 = time.time() - 7 * 86400
    e = html.escape
    lines = [f"📅 <b>Weekly · {node}</b>  ·  {datetime.fromtimestamp(t0):%b %d} – {datetime.now():%b %d}"]
    s = hist.q("SELECT MAX(cpu), AVG(cpu), MAX(mem), AVG(mem), SUM(req), SUM(err5), COUNT(*) FROM sys "
               "WHERE node = ? AND ts >= ?", node, t0)[0]
    if s[6]:
        disk = hist.q("SELECT disk_used FROM sys WHERE node = ? AND ts >= ? AND disk_used IS NOT NULL ORDER BY ts", node, t0)
        net = hist.q("SELECT SUM(rx_rate) * 60, SUM(tx_rate) * 60 FROM sys WHERE node = ? AND ts >= ?", node, t0)[0]
        lines += ["", "<b>Resources</b>",
                  f"CPU avg {s[1]:.0f}% · peak {s[0]:.0f}%", f"RAM avg {s[3]:.0f}% · peak {s[2]:.0f}%"]
        if disk:
            lines.append(f"Disk {'+' if disk[-1][0] >= disk[0][0] else ''}{fmt_bytes(disk[-1][0] - disk[0][0])}B this week")
        if net[0] is not None:
            lines.append(f"Network ↓ {fmt_bytes(net[0])}B · ↑ {fmt_bytes(net[1])}B")
        if s[4] is not None:      # one traffic poll covers 5 min of logs
            # <300 s: the 5-minute windows overlap, so each request is counted several times;
            # >300 s: only a share of the week is sampled and the rest is extrapolated.
            scale = TRAFFIC_EVERY / 300
            lines.append(f"Requests ~{s[4] * scale:,.0f} · 5xx ~{(s[5] or 0) * scale:,.0f}")
        monitored = s[6] * CHECK_EVERY / 60      # each sys row is one check
        lines.append(f"<i>{100 * monitored / (7 * 1440):.0f}% of the week monitored</i>")
    sites = hist.q("SELECT host, AVG(ok), AVG(ms), COUNT(*) FROM site WHERE node = ? AND ts >= ? "
                   "GROUP BY host ORDER BY AVG(ok), host", node, t0)
    if sites:
        lines += ["", "<b>Site uptime</b>  <i>(avg response)</i>"]
        for host, ok, ms, _ in sites:
            lines.append(f"{'🟢' if ok >= 0.999 else '🟡' if ok >= 0.99 else '🔴'} <code>{100 * ok:6.2f}%</code> "
                         f"{e(host)} <i>{ms or 0:.0f}ms</i>")
    apps = hist.q("SELECT name, MIN(restarts), MAX(restarts), MAX(mem) FROM app WHERE node = ? AND ts >= ? "
                  "GROUP BY name", node, t0)
    if apps:
        lines += ["", "<b>Apps</b>  <i>(restarts · peak memory)</i>"]
        for name, lo, hi, mem in sorted(apps, key=lambda a: -(a[2] - a[1])):
            lines.append(f"{'⚠️' if hi - lo else '▫️'} {e(name)} · ↺{hi - lo} · {fmt_bytes(mem or 0)}B")
    dbs = hist.q("SELECT name, MIN(ts), MAX(ts) FROM dbs WHERE node = ? AND ts >= ? AND size IS NOT NULL "
                 "GROUP BY name", node, t0)
    if dbs:
        lines += ["", "<b>Database growth</b>"]
        for name, a, b in dbs:
            first = hist.q("SELECT size FROM dbs WHERE node = ? AND name = ? AND ts = ?", node, name, a)[0][0] or 0
            last = hist.q("SELECT size FROM dbs WHERE node = ? AND name = ? AND ts = ?", node, name, b)[0][0] or 0
            lines.append(f"{e(name)} {fmt_bytes(last)}B ({'+' if last >= first else ''}{fmt_bytes(last - first)}B)")
    alerts = hist.q("SELECT key FROM alert WHERE node = ? AND ts >= ?", node, t0)
    if alerts:
        kinds = {}
        for (k,) in alerts:
            kinds[k.split(":")[0]] = kinds.get(k.split(":")[0], 0) + 1
        lines += ["", f"<b>Alerts</b>  ·  {len(alerts)}",
                  " · ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda x: -x[1]))]
    return "#html\n" + "\n".join(lines)


# ---------- commands ----------

def fleet_summary():
    """Cached, SSH-free overview of every server (what /health shows when no server is given)."""
    now = time.time()
    lines = [f"🖥 <b>Fleet</b>  ·  {len(NODES)} server(s)", ""]
    notes = state_hist().all_notes() if state_hist() is not None else {}
    buttons = []
    for n in NODES:
        m = MONITORS.get(n.alias)
        if m is None:
            lines.append(f"⚪ <b>{n.alias}</b> — starting…")
            continue
        with m.lock:
            fail, last_err = m.fail, m.last_err
            p = dict(m.prev) if m.prev else None
            prev_ts = m.prev_ts
            alerts = sum(1 for v in m.active.values() if not v["under"])
        if fail >= 2:
            lines.append(f"🔴 <b>{n.alias}</b> — unreachable ({html.escape(last_err[:90])})")
        elif not p or not prev_ts:
            lines.append(f"⚪ <b>{n.alias}</b> — no data yet")
        else:
            age = int((now - prev_ts) / 60)
            bits = [f"cpu {p['cpu']:.0f}%", f"ram {p['mem']:.0f}%", f"disk {p['disk']:.0f}%", f"up {fmt_dur(p['uptime'])}"]
            if p.get("apps"):
                bits.append(f"apps {sum(1 for a in p['apps'].values() if a['status'] == 'online')}/{len(p['apps'])}")
            if p.get("docker"):
                bits.append(f"docker {sum(1 for s in p['docker'].values() if s == 'running')}/{len(p['docker'])}")
            tail = f"  ·  ⚠️ {alerts} alert(s)" if alerts else ""
            tail += f"  ⚠️ data {age}m old" if age >= 5 else ""
            lines.append(f"{'🔴' if alerts else '🟢'} <b>{n.alias}</b> · " + " · ".join(bits) + tail)
        note = notes.get(n.alias)
        if note:
            lines[-1] += f"  📝 {html.escape(note[:60])}"
        buttons.append((f"🩺 {n.alias}", f"c:{n.alias}|health"))
    buttons.append(("📝 Notes", "r:notes"))
    return {"text": "#html\n" + "\n".join(lines), "buttons": buttons, "refresh": "fleet"}


def diagnostics():
    """Telegram self-check. Everything dynamic is redacted/escaped; no secrets or raw config are sent."""
    now = time.time()
    e = html.escape
    status, digest = install_integrity()
    poll_age = max(0, now - last_poll_ok)
    with _heartbeat_lock:
        hb = dict(_heartbeat_status)
    if HEARTBEAT_URL:
        hb_text = "heartbeat: on · last OK " + (f"{int(now - hb['ok'])}s ago" if hb["ok"] else "never")
        if hb["fail"] > hb["ok"]:
            hb_text += f" · last failure {int(now - hb['fail'])}s ago ({e(redact(hb['err'])) or 'unknown'})"
    else:
        hb_text = "heartbeat: off"

    nodes = []
    for n in NODES:
        m = MONITORS.get(n.alias)
        if m is None:
            nodes.append(f"  · {e(n.alias)}: starting…")
            continue
        with m.lock:
            prev_ts, fail, last_err = m.prev_ts, m.fail, m.last_err
            check_at = getattr(m, "last_check_at", 0.0)
            check_dur = getattr(m, "last_check_dur", 0.0)
            queue_dur = getattr(m, "last_queue_dur", 0.0)
        bits = []
        if prev_ts:
            bits.append(f"data {max(0, int(now - prev_ts))}s ago")
        if check_dur > 0:
            bits.append(f"poll {check_dur:.1f}s")
            if queue_dur > 1:
                bits.append(f"wait {queue_dur:.1f}s")
            if check_at:
                bits.append(f"last OK {max(0, int(now - check_at))}s ago")
        if fail:
            bits.append(f"fails={fail}")
        if last_err:
            bits.append("error: " + e(redact(last_err)[:120]))
        nodes.append("  · " + e(n.alias) + ": " + (" · ".join(bits) or "no data"))

    active = grouped = snoozed = acked = 0
    muted = []
    for alias, m in MONITORS.items():
        with m.lock:
            entries = list(m.active.values())
            muted_until = getattr(m, "muted_until", 0)
        active += sum(1 for x in entries if not x.get("under"))
        grouped += sum(1 for x in entries if x.get("under"))
        snoozed += sum(1 for x in entries if x.get("snoozed_until", 0) > now)
        acked += sum(1 for x in entries if x.get("acked"))
        if muted_until > now:
            muted.append(e(alias))
    db_size = sum(os.path.getsize(p) for p in (DB_FILE, DB_FILE + "-wal", DB_FILE + "-shm")
                  if os.path.exists(p))
    up = time.monotonic() - START_MONOTONIC
    uptime = f"{int(up)}s" if up < 60 else fmt_dur(up)
    lines = [
        "🩺 <b>Diagnostics</b>", "",
        f"· code: {status} (bot.py sha256:{digest})",
        f"· config: {e(os.path.basename(CLUSTER_FILE))} sha256:{file_digest(CLUSTER_FILE)}"
        f" ({'cluster' if CLUSTER_MODE else 'legacy env'})",
        f"· uptime: {uptime} · getUpdates: {int(poll_age)}s ago"
        + ("  ⚠️ STALE" if poll_age > POLL_STALE else ""),
        "· " + hb_text,
        f"· roles: admins={len(ADMINS)} viewers={len(VIEWERS)} "
        f"({'strict' if ROLES_CONFIGURED else 'legacy allowlist'})",
        "", f"<b>Nodes</b> ({len(NODES)})", *nodes,
        "", "<b>Alerts</b>  ·  " + f"active={active} grouped={grouped} acked={acked} snoozed={snoozed}"
        + (f" · muted: {', '.join(muted)}" if muted else ""),
        f"· history: {fmt_bytes(db_size)}B",
    ]
    return {"text": "#html\n" + "\n".join(lines), "pre": False, "refresh": "diag"}


def graph_menu_payload(hist, node):
    t0 = time.time() - 86400
    if node:
        a = node.alias
        opts = [("CPU", f"{a}|graph cpu"), ("RAM", f"{a}|graph mem"), ("Disk", f"{a}|graph disk"),
                ("Load", f"{a}|graph load"), ("Network", f"{a}|graph net"), ("Requests", f"{a}|graph req")]
        opts += [(f"📦 {n.split('/')[-1]}", f"{a}|graph app:{n.split('/')[-1]}")
                 for (n,) in hist.q("SELECT DISTINCT name FROM app WHERE node = ? AND ts >= ? ORDER BY name", a, t0)
                 if not n.endswith("/?")]
        opts += [(f"🌐 {h}", f"{a}|graph site:{h}")
                 for (h,) in hist.q("SELECT DISTINCT host FROM site WHERE node = ? AND ts >= ? ORDER BY host", a, t0)]
        opts += [(f"🗄 {n}", f"{a}|graph db:{n}")
                 for (n,) in hist.q("SELECT DISTINCT name FROM dbs WHERE node = ? AND ts >= ? ORDER BY name", a, t0)]
        text = ("#html\n📈 <b>Graphs · " + html.escape(a) + "</b>\nPick a metric, or type <code>/graph " + a
                + " cpu 7d</code>.\nMetrics: cpu, mem, disk, load, net, req, app:&lt;name&gt;, site:&lt;host&gt;, "
                "db:&lt;name&gt;\nRanges: 1h–8d (sites/DBs up to 35d)")
    else:
        opts = [("CPU", "graph cpu"), ("RAM", "graph mem"), ("Disk", "graph disk"), ("Load", "graph load"),
                ("Network", "graph net"), ("Requests", "graph req")]
        for n in NODES:
            a = n.alias
            opts += [(f"{a}·📦 {n2.split('/')[-1]}", f"{a}|graph app:{n2}")
                     for (n2,) in hist.q("SELECT DISTINCT name FROM app WHERE node = ? AND ts >= ? ORDER BY name", a, t0)
                     if not n2.endswith("/?")]
            opts += [(f"{a}·🌐 {h}", f"{a}|graph site:{h}")
                     for (h,) in hist.q("SELECT DISTINCT host FROM site WHERE node = ? AND ts >= ? ORDER BY host", a, t0)]
            opts += [(f"{a}·🗄 {n2}", f"{a}|graph db:{n2}")
                     for (n2,) in hist.q("SELECT DISTINCT name FROM dbs WHERE node = ? AND ts >= ? ORDER BY name", a, t0)]
        text = ("#html\n📈 <b>Graphs</b>\nPick a metric, or type <code>/graph cpu 7d</code>.\n"
                "Fleet metrics (cpu/mem/…) draw every server; add a server name for one: <code>/graph "
                + html.escape(DEFAULT_ALIAS) + " cpu 7d</code>.\nRanges: 1h–8d (sites/DBs up to 35d)")
    buttons = [(label[:30], d) for label, d in opts]
    if len(buttons) > TELEGRAM_BUTTON_LIMIT:
        text += ("\n⚠️ Menu truncated to the first 100 options — request a metric directly, "
                 "e.g. <code>/graph " + html.escape(node.alias if node else DEFAULT_ALIAS)
                 + " app:&lt;name&gt; 7d</code>.")
        buttons = buttons[:TELEGRAM_BUTTON_LIMIT]
    return {"text": text, "buttons": buttons}


def range_buttons(metric, node):
    pre = f"{node.alias}|" if node else ""
    return [(r, f"r:{pre}graph {metric} {r}") for r in ("1h", "6h", "24h", "7d")]


METRIC_NAMES = {"cpu", "mem", "disk", "load", "net", "req"}


def is_metric(token):
    return token in METRIC_NAMES or token.startswith(("app:", "site:", "db:"))


def alias_from_args(cmd, rest, explicit):
    """Bare server names are ambiguous with command arguments; @name is always a server."""
    if explicit:
        return True
    if cmd == "logs":
        return len(rest) != 2            # /logs <log> [lines] vs /logs <node> <log> [lines]
    if cmd == "graph" and len(rest) > 1:
        return is_metric(rest[1].lower())  # /graph <metric> [range] vs /graph <node> <metric> ...
    return True


def help_payload(monitor):
    """Grouped, role-aware help; viewers do not see commands they cannot execute."""
    e = html.escape
    descriptions = dict(COMMANDS)
    start = html.escape(DEFAULT_ALIAS)
    lines = ["🤖 <b>VPS fleet bot</b> · read-only", "",
             f"<i>Start here: /fleet → /health {start} → /graph {start} cpu 24h</i>"]
    for title, names in HELP_GROUPS:
        visible = [n for n in names if n in descriptions and (n not in ADMIN_COMMANDS or is_admin())]
        if not visible:
            continue
        lines += ["", f"<b>{title}</b>"]
        lines += [f"/{n} — {e(descriptions[n])}" for n in visible]
    if len(NODES) > 1:
        lines += ["", "<b>Servers</b>: " + "  ·  ".join(f"<code>{e(n.alias)}</code>" for n in NODES)
                  + f" — add the name to any command: <code>/health {e(DEFAULT_ALIAS)}</code>."
                    " Use <code>@name</code> if a name collides with a command argument."]
    lines += ["", "<b>🔔 Pushed automatically</b>",
              "services · apps · containers · sites · 5xx/traffic · databases · CPU/RAM/disk · integrity · "
              "SSH · outbound traffic · certs · domains · threats",
              "", f"<i>Daily report at {monitor.T['daily_hour']:02d}:00 · weekly summary on "
                  f"{['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'][monitor.T['weekly_day'] % 7]}s · heartbeat "
                  f"{'on' if HEARTBEAT_URL else 'off (set heartbeat_url)'}</i>"]
    return {"text": "#html\n" + "\n".join(lines), "pre": False}


def notes_payload(cmdline, cmd, forced=None):
    """Hub-local operator memory. /note writes (admins only), /notes reads."""
    hist = state_hist()
    if hist is None:
        return {"text": "Notes are unavailable until history.db is open.", "pre": False}
    tail = cmdline.split(None, 1)[1].strip() if len(cmdline.split(None, 1)) > 1 else ""
    if forced in MONITORS:                        # callbacks carry the target explicitly
        alias, remainder = forced, tail
    else:
        first, _, remainder = tail.partition(" ")
        candidate = first.lstrip("@")
        if candidate in MONITORS:
            alias = candidate
        elif len(NODES) == 1:                     # no ambiguity: the whole tail is the note
            alias, remainder = NODES[0].alias, tail
        else:
            alias = ""
    if cmd == "note":
        if not is_admin():
            return {"text": "⛔ Admins only.", "pre": False}
        if len(NODES) > 1 and not alias:
            return {"text": f"#html\nAdd a server: <code>/note {html.escape(DEFAULT_ALIAS)} &lt;text&gt;</code>.\nServers: "
                    + "  ·  ".join(html.escape(n.alias) for n in NODES),
                    "buttons": [(n.alias, f"c:{n.alias}|note ") for n in NODES], "pre": False}
        if not remainder.strip():
            return {"text": f"Usage: /note {alias or '<server>'} <text> | /note {alias or '<server>'} --clear",
                    "pre": False}
        text = "" if remainder.strip() == "--clear" else remainder.strip()
        hist.set_note(alias, text)
        return {"text": ("🗑 Note cleared for " if not text else "📝 Note saved for ") + alias,
                "pre": False, "buttons": [("📝 View", f"c:{alias}|notes")]}
    if alias:
        note = hist.get_note(alias)
        text = (f"📝 <b>Notes · {html.escape(alias)}</b>\n\n" + html.escape(note)) if note else \
               f"📝 <b>Notes · {html.escape(alias)}</b>\n\nNo note saved. Admins: <code>/note {html.escape(alias)} &lt;text&gt;</code>."
        return {"text": "#html\n" + text, "pre": False, "refresh": f"{alias}|notes"}
    notes = hist.all_notes()
    if not notes:
        return {"text": "No notes saved. Admins: /note <server> <text>", "pre": False}
    lines = ["#html\n📝 <b>Operator notes</b>", ""]
    for node, note in notes.items():
        lines.append(f"· <b>{html.escape(node)}</b>: {html.escape(note)}")
    buttons = [(f"📝 {n}", f"c:{n}|notes") for n in notes]
    buttons.append(("🖥 Fleet", "r:fleet"))
    return {"text": "\n".join(lines), "buttons": buttons, "pre": False, "refresh": "notes"}


def run(cmdline, forced=None):
    """-> dict(text=..., buttons=[...], refresh=cmdline|None) or dict(photo=..., caption=..., buttons=[...]).
    The first argument may be a server name: /health web1, /logs web1 nginx 50. Callbacks carry it
    explicitly (c:<alias>|<cmd>); without a name and several servers -> fleet view or a hint.
    Use @name when a server alias collides with a command argument (e.g. /logs @nginx nginx)."""
    parts = cmdline.split()
    if not parts:
        return {"text": "Empty command. /help", "pre": False}
    cmd = parts[0].lower()
    rest = parts[1:4]
    if cmd in ("note", "notes"):
        return notes_payload(cmdline, cmd, forced)
    alias = forced if forced in MONITORS else None
    if not alias and rest:
        token = rest[0]
        explicit = token.startswith("@")
        name = token[1:] if explicit else token
        if name in MONITORS and alias_from_args(cmd, rest, explicit):
            alias = name
            rest = rest[1:]
    args = rest[:2]
    monitor = MONITORS[alias or DEFAULT_ALIAS]
    node = monitor.node
    multi = len(NODES) > 1
    if cmd in ("start", "help"):
        return help_payload(monitor)
    if cmd not in {c for c, _ in COMMANDS}:
        return {"text": "Unknown command. /help", "pre": False}
    if cmd == "fleet" or (cmd == "health" and not alias and multi):
        return fleet_summary()
    if cmd == "alerts":
        scope = [monitor] if alias else [MONITORS[n.alias] for n in NODES]
        loud, quiet_n, buttons, now = [], 0, [], time.time()
        for m in scope:
            with m.lock:
                entries = [e for e in m.active.values() if not e.get("under")]
                quiet_n += sum(1 for e in m.active.values() if e.get("under"))
            pfx = f"[{m.node.alias}]\n" if len(scope) > 1 else ""
            for e in entries:
                tags = []
                if e.get("acked"):
                    tags.append("ack")
                left = e.get("snoozed_until", 0) - now
                if left > 0:
                    tags.append(f"snoozed {int(left // 60)}m")
                ident = e.get("id")
                loud.append(pfx + (f"#{ident} " if ident else "") + e["msg"]
                            + (f" ({', '.join(tags)})" if tags else ""))
                if ident is not None and len(buttons) < 16 and is_admin():
                    buttons += [(f"✅ {m.node.alias}#{ident}", f"a:{m.node.alias}|{ident}"),
                                (f"⏰ {m.node.alias}#{ident}", f"s:{m.node.alias}|{ident}|30")]
        text = "No active alerts ✅" if not loud else "Active alerts:\n\n" + "\n\n".join(loud)
        if quiet_n:
            text += f"\n\n(+{quiet_n} grouped under the alerts above)"
        if buttons and len(loud) > len(buttons) // 2:
            text += (f"\n\nButtons shown for the first {len(buttons) // 2} alert(s) only — "
                     f"use /ack {alias or '<server>'} <id> for the rest.")
        return {"text": text, "buttons": buttons, "pre": False,
                "refresh": f"{alias}|alerts" if alias else "alerts"}
    if cmd == "diag":
        if not is_admin():
            return {"text": "⛔ Admins only.", "pre": False}
        return diagnostics()
    if cmd == "audit":
        if not is_admin():
            return {"text": "⛔ Admins only.", "pre": False}
        try:
            count = max(1, min(100, int(args[0]) if args else 20))
        except ValueError:
            count = 20
        rows = _AUDIT_HISTORY.q("SELECT ts, user_id, who, action, detail FROM audit "
                                "ORDER BY ts DESC, rowid DESC LIMIT ?", count) if _AUDIT_HISTORY else []
        lines = [f"<b>Audit log</b> · last {len(rows)} action(s)", ""]
        for ts, uid, who, action, detail in reversed(rows):
            stamp = datetime.fromtimestamp(float(ts or 0), timezone.utc).strftime("%F %T")
            lines.append(f"{stamp}Z · {html.escape(redact(str(who)))} ({uid}) · "
                         f"{html.escape(redact(str(action)))}: {html.escape(redact(str(detail)))}")
        return {"text": "#html\n" + "\n".join(lines), "pre": False}
    if cmd == "export":
        rng = args[0] if args else "24h"
        result = export_csv(monitor.hist, node.alias if alias else None, rng)
        if result[0] is None:
            return {"text": result[1], "pre": False}
        name, payload, caption = result
        return {"doc_name": name, "doc_text": payload, "caption": caption}
    lifecycle = cmd in ("ack", "snooze", "mute", "unmute")
    if lifecycle and not is_admin():
        return {"text": "⛔ Admins only.", "pre": False}
    if lifecycle and multi and not alias:
        return {"text": f"#html\nAdd a server: <code>/{cmd} {DEFAULT_ALIAS} ...</code>.\nServers: "
                + "  ·  ".join(html.escape(n.alias) for n in NODES),
                "buttons": [(n.alias, f"c:{n.alias}|{cmd}") for n in NODES], "pre": False}
    if cmd == "ack":
        return {"text": monitor.ack(args[0]) if args else f"Usage: /ack {node.alias} <id|key>",
                "pre": False, "refresh": f"{alias}|alerts" if alias else "alerts"}
    if cmd == "snooze":
        return {"text": monitor.snooze(args[0], args[1] if len(args) > 1 else 30) if args
                else f"Usage: /snooze {node.alias} <id|key> [minutes]",
                "pre": False, "refresh": f"{alias}|alerts" if alias else "alerts"}
    if cmd == "mute":
        return {"text": monitor.mute(args[0] if args else 30), "pre": False}
    if cmd == "unmute":
        return {"text": monitor.unmute(), "pre": False}
    if cmd == "week":
        return {"text": week_report(monitor.hist, node.alias if alias else None),
                "refresh": f"{alias}|week" if alias else "week"}
    if cmd == "graph":
        if not args:
            return graph_menu_payload(monitor.hist, node if alias else None)
        rng = args[1] if len(args) > 1 else "24h"
        png, caption = graph(monitor.hist, args[0], rng, node if alias else None)
        if png is None:
            return {"text": caption, "pre": False}
        return {"photo": png, "caption": caption, "buttons": range_buttons(args[0], node if alias else None)}
    if not alias and multi:
        # helper-backed detail commands need a server name when there are several
        return {"text": f"#html\nSeveral servers — add one: <code>/{cmd} {DEFAULT_ALIAS}</code>.\nServers: "
                + "  ·  ".join(f"<code>{n.alias}</code>" for n in NODES),
                "buttons": [(n.alias, f"c:{n.alias}|{cmd}") for n in NODES], "pre": False}
    nb = lambda label, c: (label, f"c:{node.alias}|{c}")
    extra = {"health": [nb("📦 Apps", "apps"), nb("🌐 Sites", "sites"), nb("📈 CPU", "graph cpu"),
                        nb("📝 Notes", "notes")],
             "sites": [nb("🚦 Traffic", "traffic"), nb("🌍 Domains", "domains")],
             "apps": [nb("❗ Errors", "errors")], "top": [nb("📈 CPU", "graph cpu 6h"), nb("📈 RAM", "graph mem 6h")],
             "disk": [nb("📈 Disk 7d", "graph disk 7d")], "net": [nb("📈 Network", "graph net 6h")],
             "traffic": [nb("📈 Requests", "graph req 24h"), nb("15 min", "traffic 15"), nb("24 h", "traffic 1440")],
             "db": [nb("🗄 Graph " + n[:20], f"graph db:{n}") for (n,) in
                    monitor.hist.q("SELECT DISTINCT name FROM dbs WHERE node = ? AND ts >= ?",
                                   node.alias, time.time() - 3600)][:6]}
    out_rc, out = (query(node, cmd, *args, interactive=True) if cmd in ("logs", "traffic")
                   else query(node, cmd, interactive=True))
    if out_rc != 0:
        return {"text": f"⚠️ {node.alias}: {out}", "pre": False}
    if cmd == "health" and state_hist() is not None:
        note = state_hist().get_note(node.alias)
        if note:
            out += f"\n\n📝 Note: {note}"
    name = f"{args[0] if args else cmd}.txt"
    refresh = " ".join([cmd] + args) if cmd in REFRESHABLE else None
    return {"text": out, "filename": name, "buttons": extra.get(cmd, []),
            "refresh": f"{node.alias}|{refresh}" if refresh else None}


def deliver(res):
    if "doc_text" in res:
        send_document(res["doc_name"], res["doc_text"], res.get("caption", ""))
        return
    if "photo" in res:
        send_photo(res["photo"], res["caption"], res.get("buttons"))
    else:
        send(res["text"], pre=res.get("pre", True), filename=res.get("filename", "output.txt"),
             buttons=res.get("buttons"), refresh=res.get("refresh"))


@contextlib.contextmanager
def actor_scope(actor):
    """Expose the requesting user to run() while handling one update."""
    previous = getattr(_actor_local, "id", None)
    _actor_local.id = (actor or {}).get("id", CHAT_ID)
    try:
        yield
    finally:
        if previous is None:
            del _actor_local.id
        else:
            _actor_local.id = previous


def _denied(detail, actor):
    audit("denied", detail, actor)
    deliver({"text": "⛔ Admins only.", "pre": False})


def handle(text, actor=None):
    actor = actor or {"id": CHAT_ID}
    parts = text[1:].split()
    if not parts:
        return
    parts[0] = parts[0].split("@")[0]
    cmd = parts[0].lower()
    if cmd in ADMIN_COMMANDS and not is_admin(actor.get("id")):
        _denied(text[:200], actor)
        return
    audit("command", text[:200], actor)
    if cmd not in ("start", "help", "alerts", "week", "graph", "fleet", "diag"):
        tg("sendChatAction", {"chat_id": CHAT_ID, "action": "typing"}, timeout=10)
    with actor_scope(actor):
        deliver(run(" ".join(parts)))


def _callback_cmd(kind, payload):
    """Resolve the effective command of a callback, including node-prefixed navigation."""
    if kind in ("a", "s"):
        return "ack" if kind == "a" else "snooze"
    head, sep, rest = payload.partition("|")
    return (rest if sep and head in MONITORS else payload).split()[0].lower()


def handle_callback(cq, actor=None):
    actor = actor or {"id": CHAT_ID}
    raw = str(cq.get("data", ""))
    data = resolve_callback(raw)
    msg = cq.get("message") or {}
    tg("answerCallbackQuery", {"callback_query_id": cq["id"]}, timeout=10)
    if raw.startswith("g:") and not data:
        send("Button expired — repeat the command.", pre=False)
        return
    kind, _, payload = data.partition(":")
    if not payload:
        return
    if _callback_cmd(kind, payload) in ADMIN_COMMANDS and not is_admin(actor.get("id")):
        _denied(data[:200], actor)
        return
    audit("callback", data[:200], actor)
    with actor_scope(actor):
        _dispatch_callback(kind, payload, msg)


def _dispatch_callback(kind, payload, msg):
    if kind in ("a", "s") and "|" in payload:
        alias, _, rest = payload.partition("|")
        monitor = MONITORS.get(alias)
        if not monitor:
            return
        if kind == "a":
            text = monitor.ack(rest)
        else:
            ident, _, minutes = rest.partition("|")
            text = monitor.snooze(ident, minutes or 30)
        deliver({"text": text, "pre": False})
        return
    if "|" in payload and payload.split("|", 1)[0] in MONITORS:
        alias, cmdline = payload.split("|", 1)
        res = run(cmdline, forced=alias)
    else:
        res = run(payload)
    if kind != "r" or not msg.get("message_id"):
        deliver(res)
        return
    target = {"chat_id": CHAT_ID, "message_id": msg["message_id"]}
    if "photo" in res:
        fields = {**{k: str(v) for k, v in target.items()},
                  "media": json.dumps({"type": "photo", "media": "attach://graph", "caption": res["caption"],
                                       "parse_mode": "HTML"})}
        markup = keyboard(res.get("buttons") or [])
        if markup:
            fields["reply_markup"] = json.dumps(markup)
        if not tg_upload("editMessageMedia", fields, "graph", "graph.png", res["photo"], "image/png"):
            deliver(res)
        return
    text = res["text"].strip() or "(empty)"
    is_html = text.startswith("#html\n")
    text = text[6:] if is_html else text
    if len(text) > 3800:
        deliver(res)
        return
    buttons = list(res.get("buttons") or [])
    if res.get("refresh"):
        buttons.append(("🔄 Refresh", f"r:{res['refresh']}"))
    params = {**target, "text": render(text, is_html, res.get("pre", True), stamp=True),
              "parse_mode": "HTML", "disable_web_page_preview": True}
    markup = keyboard(buttons)
    if markup:
        params["reply_markup"] = markup
    tg("editMessageText", params)


def authorized(chat, sender):
    """Private chats are owner-only. Group chats additionally require an explicit user allowlist."""
    if chat.get("id") != CHAT_ID:
        return False
    if chat.get("type") == "private":
        return sender.get("id") == CHAT_ID
    return sender.get("id") in ALLOWED_USERS


class NoticeLedger:
    """Bounded, TTL'd record of outsider ids; notices are aggregated during a short cooldown."""

    def __init__(self, ttl=300, max_ids=256, notice_every=60):
        self.ttl, self.max_ids, self.notice_every = ttl, max_ids, notice_every
        self.seen = {}
        self.pending = 0
        self.pending_since = 0.0
        self.last_notice = 0.0

    def record(self, uid, now=None):
        """-> how many new offenders to announce; 0 when deduplicated or inside the cooldown."""
        now = time.time() if now is None else now
        for old_uid, ts in list(self.seen.items()):
            if now - ts >= self.ttl:
                del self.seen[old_uid]
        if uid in self.seen:
            return 0
        self.seen[uid] = now
        if self.max_ids > 0 and len(self.seen) > self.max_ids:
            self.seen.pop(next(iter(self.seen)))
        if now - self.last_notice < self.notice_every:
            if not self.pending:
                self.pending_since = now
            self.pending += 1
            return 0
        if self.pending and now - self.pending_since >= self.ttl:
            self.pending = 0
        count = 1 + self.pending
        self.pending = 0
        self.last_notice = now
        return count


def reject_unauthorized(chat, sender, notices):
    """No reaction where the outsider can see it: internal log, plus one notice in the work chat only
    for contacts that came from another chat."""
    uid = sender.get("id") or 0
    off_chat = chat.get("id") != CHAT_ID
    log(f"ignored update from user_id={uid} chat_id={chat.get('id')} "
        f"({'external chat' if off_chat else 'work chat'})")
    if not off_chat:
        return
    count = notices.record(uid)
    if count:
        extra = f" (+{count - 1} more)" if count > 1 else ""
        send(f"⚠️ Unauthorized bot use attempt: user_id={uid}{extra}", pre=False)


def process_update(update, notices):
    """Handle one Telegram update. Unauthorized users get no reply and no callback answer."""
    cq = update.get("callback_query")
    msg = update.get("message") or (cq or {}).get("message") or {}
    chat, sender = msg.get("chat", {}), (cq or msg).get("from", {})
    if not authorized(chat, sender):
        reject_unauthorized(chat, sender, notices)
        return
    try:
        if cq:
            handle_callback(cq, sender)
        elif msg.get("text", "").startswith("/"):
            handle(msg["text"], sender)
    except Exception as e:
        log(f"command error: {e!r}")
        send(f"Error: {e}", pre=False)


def main():
    global last_poll_ok
    me = tg("getMe")
    if not me:
        sys.exit("cannot reach Telegram / bad token")
    log(f"started as @{me['username']} watching: {', '.join(n.alias for n in NODES)}")
    if HEARTBEAT_URL and CHECK_EVERY > 240:
        log(f"HEARTBEAT_URL is set but CHECK_EVERY={CHECK_EVERY}s: the hub pings at most once per check; "
            f"raise the healthchecks.io grace period above {CHECK_EVERY // 60 + 1} min or lower CHECK_EVERY")
    tg("setMyCommands", {"commands": [{"command": c, "description": d[:256]} for c, d in public_commands()]})

    signal.signal(signal.SIGHUP, request_reload)   # systemctl reload vpsbot — safe settings only
    ensure_ssh_dir()
    hist = History(DB_FILE)
    global _AUDIT_HISTORY
    _AUDIT_HISTORY = hist
    audit("start", f"{len(NODES)} server(s)", {"id": CHAT_ID})
    for i, n in enumerate(NODES):
        m = Monitor(n, hist, thresholds_for(n), i)
        MONITORS[n.alias] = m
        threading.Thread(target=m.run, daemon=True).start()
    up = float(open("/proc/uptime").read().split()[0])
    restored = sum(getattr(m, "restored", 0) for m in MONITORS.values())
    send(f"🟢 Fleet bot online · {len(NODES)} server(s): {', '.join(n.alias for n in NODES)}."
         + (f" ⚠️ Hub booted {int(up // 60)} min ago." if up < 900 else "")
         + (f" Restored {restored} active alert(s) silently — /alerts." if restored else "")
         + " /help", pre=False)

    # skip messages that arrived while the bot was down
    pending = tg("getUpdates", {"offset": -1, "timeout": 0}) or []
    offset = pending[-1]["update_id"] + 1 if pending else None
    notices = NoticeLedger()
    last_prune = 0
    while True:
        process_pending_reload()
        last_prune = prune_due(hist, last_prune)
        updates = tg("getUpdates", {"offset": offset, "timeout": 50, "allowed_updates": ["message", "callback_query"]})
        if updates is None:
            time.sleep(5)
            continue
        last_poll_ok = time.time()
        for u in updates:
            offset = u["update_id"] + 1
            process_update(u, notices)


if __name__ == "__main__":
    main()
