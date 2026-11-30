#!/usr/bin/env bash
# vpserverbot-tg — install, update or remove the HUB (the one bot that watches all servers).
#
#   curl -fsSL <raw-url>/install.sh | sudo bash
#   sudo bash install.sh --uninstall
#
# Re-running updates the code and keeps your token, cluster.conf and keys.
# Monitored servers get the agent part instead:  sudo bash install-agent.sh --key-file ...
set -euo pipefail
REPO="${VPSBOT_REPO:-Kovaxn/vpserverbot-tg}"
REF="${VPSBOT_REF:-}"
FILES=(bot.py vpsbot-query vpsbot-setup vpsbot.service config.example cluster.conf.example
       vpsbot-ssh-wrapper install-agent.sh SHA256SUMS)

say() { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# --- symlink guard
# Root must never follow links placed by the unprivileged vpsbot user: chown/chmod
# and ssh-keygen would otherwise target arbitrary files on a repeated install.
refuse_symlinks() {
  local p
  for p in "$@"; do
    if [ -L "$p" ]; then
      die "refuse symlink: $p"
    fi
  done
}
# --- end symlink guard ---

[ "$(id -u)" = 0 ] || die "run as root (… | sudo bash)"
[ -d /run/systemd/system ] || die "systemd is required"

# --- hub uninstall
# The user is intentionally kept: deleting it leaves /var/lib/vpsbot owned by a
# stale UID, so a reinstall could not read its history.db, SSH key or known_hosts.
uninstall_hub() {
  systemctl disable --now vpsbot >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/vpsbot.service /etc/sudoers.d/vpsbot \
        /usr/local/sbin/vpsbot-query /usr/local/sbin/vpsbot-setup /usr/local/sbin/vpsbot-check-config
  rm -rf /opt/vpsbot /var/lib/vpsbot-query
  say "hub bot removed; KEPT: /etc/vpsbot (token, cluster.conf), /var/lib/vpsbot (history, hub SSH key)"
  say "KEPT user vpsbot so the state files keep their owner; remove it manually if you also delete that state"
  say "remove sudoers.d/vpsbot-agent / the key line on each monitored server separately"
  systemctl daemon-reload
}
# --- end hub uninstall

if [ "${1:-}" = "--uninstall" ]; then
  uninstall_hub
  exit 0
fi

# --- requirements ---
if ! [ -x /usr/bin/python3 ]; then
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq python3 >/dev/null
  elif command -v dnf >/dev/null; then dnf install -y -q python3
  elif command -v yum >/dev/null; then yum install -y -q python3
  else die "/usr/bin/python3 is required"; fi
fi
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || die "python3 >= 3.8 is required"
command -v sudo >/dev/null || die "sudo is required"
command -v setpriv >/dev/null || die "setpriv (util-linux) is required"
if ! command -v ssh-keygen >/dev/null; then
  apt-get update -qq && apt-get install -y -qq openssh-client >/dev/null 2>&1 \
    || dnf install -y -q openssh-clients >/dev/null 2>&1 \
    || yum install -y -q openssh-clients >/dev/null 2>&1 \
    || die "openssh-client (ssh-keygen) is required"
fi

# --- get the files: local checkout or download ---
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "$(dirname "${BASH_SOURCE[0]}")/bot.py" ]; then
  SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  [ -f "$SRC/SHA256SUMS" ] || die "SHA256SUMS is missing — refusing to install unverified code"
  (cd "$SRC" && sha256sum -c --status SHA256SUMS) || die "local files do not match SHA256SUMS — refusing to install"
  say "installing from $SRC"
else
  command -v curl >/dev/null || die "curl is required"
  # A mutable branch would let anyone replace the root-run code between download and install.
  [ -n "$REF" ] || die "remote install requires VPSBOT_REF=<full commit SHA|vX.Y.Z tag>; use a local checkout instead"
  if ! [[ "$REF" =~ ^[0-9a-f]{40}$ || "$REF" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    die "VPSBOT_REF must be a full 40-char commit SHA or a strict vX.Y.Z tag (branches such as main are not allowed)"
  fi
  SRC="$(mktemp -d)"; trap 'rm -rf "$SRC"' EXIT
  for f in "${FILES[@]}"; do
    curl -fsSL "https://raw.githubusercontent.com/$REPO/$REF/$f" -o "$SRC/$f" || die "download failed: $f"
  done
  (cd "$SRC" && sha256sum -c --status SHA256SUMS) || die "checksum verification failed — do not install these files"
  say "downloaded and verified $REPO@$REF"
fi
/usr/bin/python3 -I -c 'import ast, sys; [ast.parse(open(p).read()) for p in sys.argv[1:]]' \
  "$SRC/bot.py" "$SRC/vpsbot-query" "$SRC/vpsbot-setup" || die "source files are corrupt"

# --- user + files (code is root-owned so the bot user can't modify what it or root runs) ---
if id vpsbot >/dev/null 2>&1; then
  usermod -p '!' vpsbot          # never allow password login on an existing account
else
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell "$(command -v nologin || echo /bin/false)" vpsbot
fi
install -o root -g root -m 755 "$SRC/vpsbot-query" /usr/local/sbin/vpsbot-query
install -o root -g root -m 755 "$SRC/vpsbot-setup" /usr/local/sbin/vpsbot-setup
install -d -o root -g root -m 755 /opt/vpsbot
# keep a full, checksum-verified copy in /opt/vpsbot so it can be copied to agents
install -o root -g root -m 755 "$SRC/vpsbot-query" /opt/vpsbot/vpsbot-query
install -o root -g root -m 644 "$SRC/bot.py" /opt/vpsbot/bot.py
install -o root -g root -m 644 "$SRC/config.example" /opt/vpsbot/config.example
install -o root -g root -m 644 "$SRC/cluster.conf.example" /opt/vpsbot/cluster.conf.example
install -o root -g root -m 644 "$SRC/vpsbot-ssh-wrapper" /opt/vpsbot/vpsbot-ssh-wrapper
install -o root -g root -m 644 "$SRC/install-agent.sh" /opt/vpsbot/install-agent.sh
install -o root -g root -m 444 "$SRC/SHA256SUMS" /opt/vpsbot/SHA256SUMS
install -d -o root -g vpsbot -m 750 /etc/vpsbot
install -d -o root -g root -m 700 /var/lib/vpsbot-query
for f in config cluster.conf; do
  if [ ! -f "/etc/vpsbot/$f" ] && [ -f "$SRC/$f.example" ]; then
    install -o root -g vpsbot -m 640 "$SRC/$f.example" "/etc/vpsbot/$f"
  fi
done
say "user vpsbot + files installed (hub collector also usable via [server:hub] type = local)"

# read-only config validator; a thin launcher avoids a second copy of the bot's parser
cat > /usr/local/sbin/vpsbot-check-config <<'EOF'
#!/bin/sh
# Usage: vpsbot-check-config [path/to/cluster.conf]  (default /etc/vpsbot/cluster.conf)
exec /usr/bin/python3 -I /opt/vpsbot/bot.py --check-config "${1:-/etc/vpsbot/cluster.conf}"
EOF
chmod 755 /usr/local/sbin/vpsbot-check-config
say "vpsbot-check-config"

# --- sudo: the bot may run ONLY the read-only helper (for monitoring the hub itself) ---
tmp="$(mktemp)"
{ echo "# vpsbot may run ONLY the read-only query helper (it validates every argument itself)"
  echo "Defaults:vpsbot !pam_session, !lecture"
  echo "vpsbot ALL=(root) NOPASSWD: /usr/local/sbin/vpsbot-query"; } > "$tmp"
visudo -cf "$tmp" >/dev/null || die "sudoers rule failed validation"
install -o root -g root -m 440 "$tmp" /etc/sudoers.d/vpsbot; rm -f "$tmp"
say "sudoers rule"

# --- hub SSH key: its pub-part goes to every monitored server (install-agent.sh) ---
refuse_symlinks "/var/lib/vpsbot" "/var/lib/vpsbot/keys" "/var/lib/vpsbot/ssh" \
  "/var/lib/vpsbot/keys/id_ed25519" "/var/lib/vpsbot/keys/id_ed25519.pub"
install -d -o vpsbot -g vpsbot -m 700 /var/lib/vpsbot
install -d -o vpsbot -g vpsbot -m 700 /var/lib/vpsbot/keys
install -d -o vpsbot -g vpsbot -m 700 /var/lib/vpsbot/ssh   # SSH ControlMaster sockets
if [ ! -f /var/lib/vpsbot/keys/id_ed25519 ]; then
  ssh-keygen -q -t ed25519 -N '' -C vpsbot-hub -f /var/lib/vpsbot/keys/id_ed25519
  say "generated hub SSH key: /var/lib/vpsbot/keys/id_ed25519 (no passphrase)"
else
  say "kept existing hub SSH key"
fi
chown vpsbot:vpsbot /var/lib/vpsbot/keys/id_ed25519 /var/lib/vpsbot/keys/id_ed25519.pub 2>/dev/null || true
chmod 600 /var/lib/vpsbot/keys/id_ed25519

install -o root -g root -m 644 "$SRC/vpsbot.service" /etc/systemd/system/vpsbot.service
systemctl daemon-reload
systemctl enable vpsbot >/dev/null 2>&1
say "systemd service"

# the helper refuses to rebaseline when called by the bot - check that, then record known-good state
sudo -u vpsbot sudo -n /usr/local/sbin/vpsbot-query baseline | grep -q Refused || die "privilege check failed"
say "$(/usr/local/sbin/vpsbot-query baseline)"

# --- token: keep existing, else run setup interactively ---
if [ -f /etc/vpsbot/env ] || grep -Eq '^\s*token\s*=' /etc/vpsbot/cluster.conf 2>/dev/null; then
  systemctl restart vpsbot
  sleep 3
  systemctl is-active --quiet vpsbot && say "updated and restarted — your token and configs were kept" \
    || { journalctl -u vpsbot -n 15 --no-pager; die "vpsbot failed to start"; }
elif { : </dev/tty; } 2>/dev/null; then
  echo
  /usr/local/sbin/vpsbot-setup </dev/tty
else
  echo; echo "Installed. Now run:  sudo vpsbot-setup   (or put token = into /etc/vpsbot/cluster.conf)"
fi

cat <<EOF

════════════════════════════════════════════════════════════════════
vpserverbot-tg hub installed. Three steps left:

 1. Edit /etc/vpsbot/cluster.conf — add one [server:имя] section per server.
    The hub itself is already there: [server:hub] type = local.

 2. On EVERY monitored server run (copy the release folder there, or scp it):
      sudo bash install-agent.sh --key-file /var/lib/vpsbot/keys/id_ed25519.pub \\
            --hub-ip $(hostname -I 2>/dev/null | awk '{print $1}')
    (a copy also lives at /opt/vpsbot/install-agent.sh)

  3. sudo vpsbot-check-config && sudo systemctl restart vpsbot   →  then /fleet in Telegram.
     Later edits: sudo vpsbot-check-config && sudo systemctl reload vpsbot (no monitor restart).

Hub public key for the agents:
$(cat /var/lib/vpsbot/keys/id_ed25519.pub)
════════════════════════════════════════════════════════════════════
EOF
