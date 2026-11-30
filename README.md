# vpserverbot-tg

A **read-only Telegram bot that watches your VPS**. Ask it for status (`/health`, `/logs`, `/sites`…)
and it pushes alerts when something breaks — or when something looks like an intrusion.

One command to install, one token to paste. No dependencies beyond Python 3.8+.

## Install

Recommended — install from a local checkout (the installer verifies `SHA256SUMS`):

```bash
git clone https://github.com/Kovaxn/vpserverbot-tg && sudo ./vpserverbot-tg/install.sh
```

For a remote install, pin an **immutable** commit/tag; mutable branches such as `main` are refused.
The examples below point at this fork; if you publish your own fork, replace the URL and pass
`VPSBOT_REPO=<user>/<repo>` to the installer:

```bash
REF=<full-40-char-commit-sha-or-vX.Y.Z-tag>   # e.g. v1.0.0
curl -fsSL "https://raw.githubusercontent.com/Kovaxn/vpserverbot-tg/$REF/install.sh" \
  | sudo VPSBOT_REF="$REF" bash
```

Run it as your admin user (any account with sudo, or root) — not as an app/deploy user. Install once:
it's a system-wide service that watches every user's apps. If the sudo password prompt gets mixed up
with the installer's prompts, run `sudo -v` first.

The installer sets everything up, then walks you through:

1. **Create a bot** — in Telegram message [@BotFather](https://t.me/BotFather), send `/newbot`, copy the token.
2. **Paste the token** — the prompt is hidden; the token never appears on screen or in shell history.
3. **Message your bot once** — send it a *new* message while the installer waits (older messages are
   ignored on purpose). It detects your chat ID and asks you to confirm; only that account can use the bot.

That's it — the bot says hello in Telegram. Send `/health`. (The installer already records the
integrity baseline; you don't need to run `baseline` after installing.)

**Update:** re-run the same pinned command (or `sudo ./install.sh` from the checkout) — your token and
settings are kept. Then re-run `install-agent.sh` on the monitored servers as well: this release adds the
`check-traffic` collector command, and an old agent wrapper will reject it (traffic alerts stay silent
instead of breaking other checks).
**Uninstall:** from a checkout `sudo ./install.sh --uninstall`; for a remote install, reuse the same
`REF`: `curl -fsSL "https://raw.githubusercontent.com/Kovaxn/vpserverbot-tg/$REF/install.sh" | sudo VPSBOT_REF="$REF" bash -s -- --uninstall`
**Change token / chat:** `sudo vpsbot-setup`

### Parallel test install (`--instance`)

To run this fork next to another `vpsbot` install on the same host, give the second copy an
instance name. Every path, user and unit gets the suffix, so the two installations never share
state:

```bash
sudo ./install.sh --instance test                 # /opt/vpsbot-test, /etc/vpsbot-test, vpsbot-test.service
sudo vpsbot-setup-test                            # token goes to /etc/vpsbot-test/env
sudo vpsbot-check-config-test && sudo systemctl status vpsbot-test
```

On monitored servers install the matching agent side:

```bash
sudo bash install-agent.sh --instance test --key-file /var/lib/vpsbot-test/keys/id_ed25519.pub --hub-ip <hub IP>
```

The instance user is `vpsbot-test`, so agent hints print `user = vpsbot-test` for `cluster.conf`.
`--uninstall --instance test` removes only that instance; the default/upstream installation stays
untouched. Instance names must match `[a-z][a-z0-9-]{0,15}`.

Requirements: Linux with systemd, `sudo`, Python ≥ 3.8 (installed automatically via apt/dnf if missing).
Built for Debian/Ubuntu (Python 3.8+ compatible); fresh install, setup, update and uninstall tested on Ubuntu 24.04.

## Commands

| Command | Shows |
|---|---|
| `/health` | CPU / RAM / disk bars, services, apps, containers, file integrity, threat indicators |
| `/apps` | PM2 apps per user: status, uptime, memory, CPU, restarts |
| `/docker` | Containers with status, memory, CPU |
| `/sites` | HTTPS status, response time + certificate days for every nginx `server_name` |
| `/traffic [minutes]` | nginx requests/min, status codes, top IPs, top paths, top 404s, 5xx, bots & scanner probes |
| `/graph <metric> [1h\|6h\|24h\|7d]` | PNG chart: `cpu` `mem` `disk` `load` `net` `req` `app:<name>` `site:<host>` `db:<name>` (`/graph` alone = menu) |
| `/db` | PostgreSQL / Redis / MongoDB (host or Docker): connections, size/memory, queries running > 30 s |
| `/domains` | Domain registration expiry (RDAP, whois fallback) |
| `/certs` | Let's Encrypt certificates grouped by expiry |
| `/logs <name> [lines]` | PM2 app logs, `nginx`, `access`, `ssh`, `system`, `docker:<name>`, `backup` — secrets redacted |
| `/errors` | Recent stderr of every app, nginx errors, system journal errors |
| `/top` `/disk` `/net` | Processes, disk/Docker/log usage, ports and external connections |
| `/security` | SSH logins & failures, fail2ban bans, sudo usage, integrity, threat indicators |
| `/backup` | Latest backup (if configured) |
| `/week` | Weekly summary: site uptime %, app restarts & peak memory, CPU/RAM peaks, disk/DB growth, alert counts |
| `/alerts [server]` | Active alerts with ids, ack/snooze state and action buttons |
| `/ack [server] <id\|key>` | Acknowledge an alert (no repeat push; recovery still reported) |
| `/snooze [server] <id\|key> [minutes]` | Silence one alert for 1–1440 min, then re-notify if still active |
| `/mute [server] [minutes]` | Silence all pushes for 1–1440 min; checks and history continue |
| `/unmute [server]` | Resume pushes and list everything still active |
| `/diag` | Self-check: install hash, config hash, polling age, heartbeat, roles, node/alert state, history size, uptime (admins) |
| `/audit [N]` | Last N (max 100) user actions with actor and redacted details, stored in `history.db` (admins) |
| `/note <server> <text>` | Save a short hub-local note; `--clear` removes it (admins) |
| `/notes [server]` | Show saved notes, with buttons to jump to a server |
| `/export [server] [1h\|24h\|7d\|30d]` | CSV document of metric history (last 10 000 rows, oldest first) |

**Roles.** Private chats remain owner-only. In a group, `allowed_users` is the allowlist; add `admins` and
`viewers` in `[bot]` to split access. The owner (`chat_id`) is always an admin. Admins may ack/snooze/mute,
write notes, run `/audit` and `/diag`; viewers get read-only reports and no action buttons in `/alerts`. Push
alerts in a group are one message for everyone, so their buttons stay visible — a viewer's click is rejected
and audited. If no roles are configured, every user in the old `allowed_users` list keeps full access. All
authorized commands and callbacks are written to the `audit` table (90-day retention); secret-like values
in details and user-supplied names are redacted there. Complete outsiders get no reaction whatsoever: a
single anonymized notice goes to the work chat only when they contact the bot from another chat.

**Operator notes.** `/note web1 "maintenance Sunday"` is stored in `history.db` on the hub (one line, max 240
characters, never sent to the server). It appears in `/fleet`, `/health web1` and `/notes`, survives restarts,
and is HTML-escaped on output. Only admins can write or clear notes; do not put secrets in them.

`/help` is grouped (Overview, Inspection, Alerts, Memory) and hides admin commands from viewers; Telegram's
global `/` menu likewise lists only commands that every allowed user may run.

Replies have buttons: **🔄 Refresh** updates the message in place, graphs switch range in place, notes open
from the fleet summary and `/health`, and every alert carries shortcuts to the matching logs / graph / status.
When some active alerts have no buttons (the 16-button cap), `/alerts` says how many are covered.

Sections for things you don't run (Docker, PM2, nginx, fail2ban…) simply don't appear.

## Alerts

Checked every minute by default (sites and databases every 5). Each alert fires **once**, then a ✅ when it clears.
Alerts from one check arrive as **one message**, and symptoms are grouped under their cause: when nginx is down
you get "nginx is failed → 12 sites affected", not 13 messages (same for Docker → containers, PM2 → apps).

Active alerts are stored in `history.db`: a bot restart restores them silently (`/alerts` still shows them) instead
of replaying old notifications. Every alert carries **✅ Ack**, **⏰ 30m**, **⏰ 2h** buttons; the same actions work
as commands with a numeric `#id` or the alert key. Snoozed alerts re-notify once when the timer expires if they
are still active. `/mute <server> <minutes>` is a maintenance window: checks and history continue, pushes stop,
and `/unmute` returns a digest of what is still broken.

- **Down:** systemd services, PM2 apps (plus every restart), Docker containers, HTTPS sites (2 failed checks)
- **Apps:** crash loops (≥ 3 restarts/hour) and memory leaks (steady climb ≥ 150 MB over hours, since the last restart)
- **Sites:** slow (3 checks over 2 s), page no longer contains expected text (`SITE_EXPECT`, defacement / broken deploy)
- **Traffic:** 5xx spike, request spike vs the 24 h median, a single IP flooding
- **Databases:** unreachable, connections ≥ 80 % of max, queries running > 30 s, Redis memory ≥ 90 % / rejected connections
- **Resources:** CPU ≥ 90 % for 5 min, RAM ≥ 90 %, disk ≥ 85 %, and **disk full within 7 days** at the 72 h trend — configurable
- **Domains** whose registration expires within 30 days (or already has)
- **Certificates** expiring within 14 days · **backups** older than 26 h (if configured) · **reboots**
- **Every SSH login**, with user, source IP and key fingerprint
- **Intrusion indicators:** changes to cron, systemd units, sshd/PAM config, sudoers, shell profiles,
  `authorized_keys`, `passwd`/`shadow`, `/usr/local/{bin,sbin}`; new listening ports; anything in
  `/etc/ld.so.preload`; executable or hidden files in `/tmp`, `/var/tmp`, `/dev/shm`; traffic to IPs you've blocked;
  processes running from a deleted or tmp binary; outgoing connections to unusual ports (⛏ mining-pool ports
  flagged); sustained upload far above normal
- A daily `/health` report at 09:00 and a `/week` summary on Mondays

### Dead-man's switch

If the whole server (or the bot) dies, it can't tell you. Set `HEARTBEAT_URL` to a free
[healthchecks.io](https://healthchecks.io) check (period 1 min, grace 5 min): the bot pings it every minute while
its checks run, and healthchecks.io emails / Telegrams you when the pings stop.

The integrity check compares against a baseline taken at install. After you change those files on
purpose (new cron job, new service, new SSH key…) accept the new state:

```bash
sudo vpsbot-query baseline
```

The bot itself can never reset the baseline — an attacker who hijacked your Telegram couldn't silence it.

## Settings

**Config check and reload (fleet setup).** `sudo vpsbot-check-config` validates `/etc/vpsbot/cluster.conf`
read-only and reports every problem with a non-zero exit code, without starting Telegram polling.
After edits, `sudo systemctl reload vpsbot` applies thresholds, `allowed_users`, `admins`/`viewers`,
`heartbeat_url` and the mute state without restarting monitor threads. Changing the server list, token or `chat_id` requires
`sudo systemctl restart vpsbot` — reload deliberately refuses those. `/diag` shows the effective state
and whether the installed `bot.py` matches `SHA256SUMS`.

**Fleet scaling.** Background checks share a bounded SSH pool (`VPSBOT_SSH_SLOTS`, default 6, range 1–32);
interactive commands use a separate 2-slot pool, so a busy fleet never starves `/health`. Checks are
staggered with jitter. SSH ControlMaster sockets live in `/var/lib/vpsbot/ssh` (0700, bot-owned), which
also drops connection overhead on each poll.

**Polling cadence.** The hub checks every server once a minute by default. On a weak host (1 vCPU) raise the
intervals in `/etc/vpsbot/config` — `CHECK_EVERY`, `TRAFFIC_EVERY` (nginx log parsing, the heaviest part),
`SITES_EVERY`, `DOMAINS_EVERY`, `ANALYSIS_EVERY`; see the low-power profile in `config.example`. Invalid or
out-of-range values are clamped, never used as a busy loop. If `CHECK_EVERY` goes above 240 s, raise the
healthchecks.io grace period to match, because the dead-man's switch pings once per check.

Everything is auto-detected: PM2 users (only those with a running PM2 daemon — the bot never starts one),
enabled services (nginx, Docker, SSH, cron, fail2ban, databases, `certbot.timer`, `pm2-*`), Docker,
nginx sites and Let's Encrypt certs. Optional extras go in `/etc/vpsbot/config`
(see [`config.example`](config.example)), then `sudo systemctl restart vpsbot`:

`/etc/vpsbot/config` is also loaded as a systemd `EnvironmentFile`, so use exactly
one `KEY=value` per line and put comments on their own lines (no inline comments):

```ini
# additional systemd units to watch
EXTRA_UNITS="myapp worker"
# limit PM2 users
PM2_USERS="deploy"
# alert on outbound packets to these (iptables OUTPUT DROP)
BLOCKED_NETS="203.0.113.7 198.51.100.0/24"
BACKUP_NAME="Postgres backup"
BACKUP_LOG=/var/log/backup.log
# alert if newest backup is older than BACKUP_MAX_AGE_H (26 hours)
BACKUP_GLOB=/var/backups/db/*.dump
# also check sites whose DNS points at a CDN
SITES_BEHIND_PROXY=1
# dead-man's switch
HEARTBEAT_URL=https://hc-ping.com/<uuid>
# content check
SITE_EXPECT="example.com=Welcome"
# more domains to watch for expiry
DOMAINS="example.org"
```

All thresholds for the newer alerts (traffic, leaks, outbound, forecast…) are listed in `config.example`.

## Security model

```
Telegram ⇄ bot.py  (user "vpsbot": no login shell, no home, not in docker group, can't read app files)
              │  sudo -n /usr/local/sbin/vpsbot-query <command>     ← its only sudo right
              ▼
        vpsbot-query  (root, read-only: fixed commands, args limited to [A-Za-z0-9_.:-],
                       log names must match a known source, secrets redacted from output)
```

- **Read-only.** There is no command that restarts, stops or executes anything. Database checks run fixed
  read-only queries (`pg_stat_activity`, `INFO`, `serverStatus`) and never read passwords — password-protected
  Redis/Mongo are only checked for reachability.
- **Only your chat.** Outsiders get no reaction at all: no answer, no callback acknowledgement. If they contact
  the bot from another chat, one compact notice with their user id goes to the work chat; attempts from inside
  the work chat itself are logged internally and stay silent there.
- **No open ports.** Long-polling, outbound HTTPS only; no webhook.
- **Code is root-owned** (`/opt/vpsbot`, `/usr/local/sbin`), so the bot user can't modify what it runs.
- **Token** lives only in `/etc/vpsbot/env` (`root:vpsbot 640`). Never commit or paste it anywhere;
  if it leaks, `/revoke` it in @BotFather and run `sudo vpsbot-setup`.
- **Resilient.** Telegram is reached over IPv4; a watchdog restarts the bot if polling stalls for 5 minutes.
- Log output is redacted for common secrets (passwords, tokens, API keys, JWTs, DB URLs), but treat
  `/logs` like any chat message — Telegram bot chats are not end-to-end encrypted.

## Operating

```bash
systemctl status vpsbot        # running?
journalctl -u vpsbot -f        # bot log
sudo vpsbot-query health       # any report in the terminal (strip the '#html' line)
sudo vpsbot-query baseline     # accept intended system changes
sudo vpsbot-setup              # new token or chat
```

| Path | What |
|---|---|
| `/opt/vpsbot/bot.py` | Telegram side (runs as `vpsbot`) |
| `/usr/local/sbin/vpsbot-query` | root helper |
| `/usr/local/sbin/vpsbot-setup` | token / chat setup |
| `/etc/vpsbot/env` · `/etc/vpsbot/config` | secrets · settings |
| `/var/lib/vpsbot-query/` | integrity baseline, SSH journal cursor, domain-expiry cache |
| `/var/lib/vpsbot/history.db` | metrics history (8 days; sites/DBs 35) for graphs, forecasts and `/week` |
| `/etc/sudoers.d/vpsbot` · `/etc/systemd/system/vpsbot.service` | sudo rule · service |

