# vpserverbot-tg

> AI context file. Keep it factual, specific, and under 150 lines.
> Update after significant changes; commit it with the code it describes.

---

## Project

**What it does:** one Telegram bot monitors a fleet of VPS nodes (health, logs, sites, DBs, security,
certificates, backups) and pushes alerts; all data collection is read-only.
**Who uses it:** the VPS owner/operator in a private Telegram chat, optional admins/viewers in group chats.
**Version:** no release tags yet; installed code integrity is checked via `SHA256SUMS` and `/diag`.
**Status:** maintenance after a full security/UX audit; all reported findings fixed (2026-11-30).

---

## Stack

| Layer | Choice | Why |
|---|---|---|
| Bot | `bot.py`, raw Telegram Bot API, long polling | no third-party bot framework; Python 3.8+ stdlib only |
| Database | SQLite `/var/lib/vpsbot/history.db` | single hub-local store for metrics, alerts, audit, notes |
| Config | `/etc/vpsbot/cluster.conf` (sections `[bot]`, `[server:*]`) | env vars are only a fallback for token/chat and legacy thresholds |
| Runtime | systemd unit `vpsbot.service`, user `vpsbot`, `StateDirectory=vpsbot` | bot never runs as root |
| Root helper | `/usr/local/sbin/vpsbot-query` via restricted sudo + forced SSH command | bot cannot read app files directly |
| Tests | `unittest` (`tests/`), stdlib only | runnable without installing dependencies |

Upstream is `naffiziqbal/vpsbot-tg`; this working fork's `origin` is `Kovaxn/vpserverbot-tg`.
`install.sh` defaults `VPSBOT_REPO` to `Kovaxn/vpserverbot-tg`, so remote installs need only a pinned
`VPSBOT_REF`; `README-CENTRAL.md` notes that upstream lacks the new files.

---

## Architecture Decisions

- Read-only collector behind `sudo` and an SSH forced-command wrapper: a compromised bot user cannot
  run arbitrary root commands; arguments are allowlisted and secrets redacted.
- `VPSBOT_REF` must be a full 40-char SHA or strict `vX.Y.Z`; mutable branches (`main`) are refused
  for remote installs because root executes the downloaded code.
- `SHA256SUMS` covers exactly 8 installable files (not itself); installers verify it before copying.
- Persistent `alert_state`/`node_state` with numeric `#id`, ack/snooze/mute, and recovery reporting;
  restarts restore active alerts once without replaying pushes.
- Roles: private chats are owner-only; groups require `allowed_users`; without explicit roles the
  legacy allowlist stays admin; `ADMIN_COMMANDS` covers ack/snooze/mute/unmute/audit/diag/note.
- SIGHUP reload applies only thresholds, allowlist/roles, heartbeat and mute; server list, connection
  fields, token and `chat_id` require a real restart.
- SSH checks share a bounded pool (`VPSBOT_SSH_SLOTS`, default 6, range 1–32; interactive commands
  get 2 slots); ControlMaster sockets live in `/var/lib/vpsbot/ssh` (0700).
- Poll cadence is configurable in `/etc/vpsbot/config` (`CHECK_EVERY`, `SITES_EVERY`, `DOMAINS_EVERY`,
  `TRAFFIC_EVERY`, `ANALYSIS_EVERY`); out-of-range values are clamped. nginx access-log parsing runs on
  its own `check-traffic` collector call every `TRAFFIC_EVERY` (default 300 s), not on every check, so
  the heaviest part is not repeated each minute; `sys.req`/`err5` stay NULL between traffic polls.
- Outsider silence: unauthorized updates produce no visible reaction and no callback answer; one
  anonymized notice goes only to the work chat, aggregated by bounded `NoticeLedger`.
- No HTTP metrics endpoint and no mutable remote install references.
- `--instance NAME` installs a fully isolated parallel copy for testing next to another `vpsbot`:
  `vpsbot-NAME` user, `/opt|etc|var/lib/vpsbot-NAME`, `/var/lib/vpsbot-query-NAME`,
  `/var/lib/vpsbot-agent-NAME`, `vpsbot-NAME.service`, `vpsbot-query-NAME` / `vpsbot-setup-NAME` /
  `vpsbot-check-config-NAME`, and `sudoers.d/vpsbot-NAME` + `vpsbot-agent-NAME`.
- Instance names are validated as `^[a-z][a-z0-9-]{0,15}$`; `agent` is reserved because it names the
  default agent sudoers file. Empty instance must reproduce the historical default layout exactly.
- Helpers derive the instance from their own executable name (`vpsbot-query-test`), not from sudo
  environment, because sudo strips `VPSBOT_*`; `bot.py` gets `VPSBOT_ETC` / `VPSBOT_HELPER` /
  `VPSBOT_USER` from the rendered unit.

---

## Module Map

```
bot.py                  — entry point, config validation, Telegram loop, monitors, commands, callbacks
vpsbot-query            — root-owned read-only collector: health, logs, pm2, docker, sites, integrity
vpsbot-setup            — interactive token/chat_id writer (/etc/vpsbot/env)
vpsbot-ssh-wrapper      — forced-command allowlist for the agent SSH user
install.sh              — hub install/update/uninstall, key generation, sudoers, systemd, checksums
install-agent.sh        — agent install/uninstall, restricted authorized_keys, checksum verification
vpsbot.service          — systemd unit; EnvironmentFile=-/etc/vpsbot/{env,config}
SHA256SUMS              — integrity manifest for the 8 installable files
config.example          — collector tuning (/etc/vpsbot/config)
cluster.conf.example    — hub fleet config reference
tests/test_bot.py       — bot config, roles, alerts, reload, export, diag, UX regressions
tests/test_vpsbot_query.py — collector regressions (path safety, redaction, setpriv)
tests/test_installer_safety.py — symlink guards and uninstall behavior
tests/test_instance_install.py — default vs `--instance` paths, unit rendering, helper name derivation
tests/test_ssh_wrapper.py — forced-command allowlist regressions
tests/test_sha256sums.py — guard against stale checksum manifest
README.md / README-CENTRAL.md — operator docs (English / Russian)
```

---

## Database

- No ORM and no migrations: tables are created with `CREATE TABLE IF NOT EXISTS`.
- Tables: `sys`, `app`, `site`, `dbs`, `alert`, `alert_state`, `node_state`, `audit`, `notes`.
- Retention prune runs hourly: `sys`/`app` 8 days; `site`/`dbs`/`alert` 35 days; `audit` 90 days.
- Audit and operator notes are hub-local only; notes are one line, max 240 chars, HTML-escaped on output.

---

## Known Gotchas

- Regenerate `SHA256SUMS` after editing any of the 8 covered files; `/diag` reports `code: MISMATCH`
  and installers refuse stale sums.
- Both installers call `refuse_symlinks` before root `install`/`chown`/`chmod`/`mv` on user-owned state
  directories; never remove that guard.
- Hub uninstall deliberately keeps the `vpsbot` user and `/var/lib/vpsbot`: deleting the user leaves
  `history.db`, `known_hosts` and SSH keys owned by a stale UID after reinstall.
- Agent install must run from the full release folder (including `SHA256SUMS`); `/opt/vpsbot` on the
  hub is kept complete for copying to agents.
- `install-agent.sh --uninstall` refuses to run when a hub unit exists, otherwise it would remove the
  shared helper/user and break `vpsbot.service`; with `--instance NAME` the guard checks
  `vpsbot-NAME.service` and removes only the instance agent.
- Keep the `# --- instance paths` / `# --- systemd unit` blocks in `install.sh` and
  `install-agent.sh`: `tests/test_instance_install.py` sources them to verify default and named paths.
- Startup now calls `validate_cluster()`; bad thresholds or a huge `chat_id` must fail with a readable
  error, not a traceback.
- The dead-man's heartbeat is sent once per monitor cycle; if `CHECK_EVERY` is raised above 240 s,
  the healthchecks.io grace period must be raised too or it will page on healthy hosts.
- Callback aliases are capped at 512; an expired `g:` alias reports “Button expired”. Keyboards are
  capped at 100 buttons (`TELEGRAM_BUTTON_LIMIT`) and the graph menu says when it truncates.
- `/export` writes oldest rows first, max 10 000 rows, and neutralizes CSV formula prefixes.
- Log reads use `setpriv` as the log owner (no root read of user logs); the collector opens watched
  files with `O_NOFOLLOW|O_NONBLOCK` and compares `fstat` with `lstat`.

---

## Active Work

- [ ] No release tag/changelog yet; revert/version work is intentionally deferred.
- [ ] Remote-install docs still need a real published fork URL with an immutable ref for production use.

**Recently completed:** full audit remediation — installer symlink/ownership safety, startup config
validation, alert lifecycle fixes, collector TOCTOU/setpriv hardening, tests and docs (2026-11-30);
`--instance NAME` parallel install support for hub + agent (2026-12-01); configurable polling cadence
with nginx traffic parsing on its own `check-traffic` cycle and batched `systemctl show` (2026-12-01).

---

## Commands

```bash
# Full regression suite (185 tests at last run)
python3 -m unittest discover -s tests -q

# Config check (also run automatically at bot startup)
sudo vpsbot-check-config /etc/vpsbot/cluster.conf

# Installer / helper / manifest syntax and integrity
bash -n install.sh install-agent.sh
sh -n vpsbot-ssh-wrapper
sha256sum -c --status SHA256SUMS
git diff --check
```

---

## Notes for AI Agent

- Tests use synthetic Telegram tokens (`123456789:AAAA...`) and `hc.example` URLs; no real secrets.
- Keep user-facing report text and code comments in English; speak Russian with the operator.
- Never commit, push, tag or release without an explicit request; the last requested push went only
  to `origin`, never to `upstream`.
- Add a RED test before changing behavior; after edits to covered files, refresh `SHA256SUMS` and
  rerun the whole verification block above.
