#!/usr/bin/env bash
# vpserverbot-tg — install, update or remove the HUB (the one bot that watches all servers).
#
#   curl -fsSL <raw-url>/install.sh | sudo bash
#   sudo bash install.sh [--instance NAME] [--uninstall]
#
# Re-running updates the code and keeps your token, cluster.conf and keys.
# --instance NAME installs a fully isolated parallel copy (paths, user, unit) so this
# fork can run next to another vpsbot install for testing.
# Monitored servers get the agent part instead:  sudo bash install-agent.sh --key-file ...
set -euo pipefail
REPO="${VPSBOT_REPO:-Kovaxn/vpserverbot-tg}"
REF="${VPSBOT_REF:-}"
FILES=(bot.py vpsbot-query vpsbot-setup vpsbot.service config.example cluster.conf.example
       vpsbot-ssh-wrapper install-agent.sh SHA256SUMS)

say() { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# --- instance paths
usage() {
  cat <<'EOF'
Usage: install.sh [--instance NAME] [--uninstall]

  --instance NAME   install a parallel copy as vpsbot-NAME (separate paths, user, unit)
  --uninstall       remove the hub; /etc/vpsbot* and /var/lib/vpsbot* are kept
EOF
}

validate_instance() {
  local name="${1:-}"
  [ -z "$name" ] && return 0
  [[ "$name" =~ ^[a-z][a-z0-9-]{0,15}$ ]] \
    || die "instance name must match [a-z][a-z0-9-]{0,15} (got '$name')"
  [ "$name" != "agent" ] \
    || die "instance name 'agent' is reserved (it names the default agent sudoers file)"
}

instance_paths() {
  if [ -n "$INSTANCE" ]; then SUFFIX="-$INSTANCE"; else SUFFIX=""; fi
  USER_NAME="vpsbot$SUFFIX"
  OPT_DIR="/opt/vpsbot$SUFFIX"
  ETC_DIR="/etc/vpsbot$SUFFIX"
  STATE_DIR="/var/lib/vpsbot$SUFFIX"
  QUERY_STATE="/var/lib/vpsbot-query$SUFFIX"
  UNIT_NAME="vpsbot$SUFFIX.service"
  UNIT_FILE="/etc/systemd/system/$UNIT_NAME"
  SUDOERS_FILE="/etc/sudoers.d/vpsbot$SUFFIX"
  HELPER="/usr/local/sbin/vpsbot-query$SUFFIX"
  SETUP="/usr/local/sbin/vpsbot-setup$SUFFIX"
  CHECK="/usr/local/sbin/vpsbot-check-config$SUFFIX"
  BOT="$OPT_DIR/bot.py"
}
# --- end instance paths

INSTANCE=""
UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --instance) [ $# -ge 2 ] || die "--instance needs a name"; INSTANCE="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (supported: --instance NAME --uninstall)" ;;
  esac
done
validate_instance "$INSTANCE"
instance_paths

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
# The user is intentionally kept: deleting it leaves /var/lib/vpsbot* owned by a
# stale UID, so a reinstall could not read its history.db, SSH key or known_hosts.
uninstall_hub() {
  systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
  rm -f "$UNIT_FILE" "$SUDOERS_FILE" "$HELPER" "$SETUP" "$CHECK"
  rm -rf "$OPT_DIR" "$QUERY_STATE"
  say "hub bot removed; KEPT: $ETC_DIR (token, cluster.conf), $STATE_DIR (history, hub SSH key)"
  say "KEPT user $USER_NAME so the state files keep their owner; remove it manually if you also delete that state"
  say "remove sudoers.d/vpsbot-agent$SUFFIX / the key line on each monitored server separately"
  systemctl daemon-reload
}
# --- end hub uninstall

if [ "$UNINSTALL" = 1 ]; then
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
if id "$USER_NAME" >/dev/null 2>&1; then
  usermod -p '!' "$USER_NAME"    # never allow password login on an existing account
else
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell "$(command -v nologin || echo /bin/false)" "$USER_NAME"
fi
install -o root -g root -m 755 "$SRC/vpsbot-query" "$HELPER"
install -o root -g root -m 755 "$SRC/vpsbot-setup" "$SETUP"
install -d -o root -g root -m 755 "$OPT_DIR"
# keep a full, checksum-verified copy in $OPT_DIR so it can be copied to agents
install -o root -g root -m 755 "$SRC/vpsbot-query" "$OPT_DIR/vpsbot-query"
install -o root -g root -m 644 "$SRC/bot.py" "$OPT_DIR/bot.py"
install -o root -g root -m 644 "$SRC/config.example" "$OPT_DIR/config.example"
install -o root -g root -m 644 "$SRC/cluster.conf.example" "$OPT_DIR/cluster.conf.example"
install -o root -g root -m 644 "$SRC/vpsbot-ssh-wrapper" "$OPT_DIR/vpsbot-ssh-wrapper"
install -o root -g root -m 644 "$SRC/install-agent.sh" "$OPT_DIR/install-agent.sh"
install -o root -g root -m 444 "$SRC/SHA256SUMS" "$OPT_DIR/SHA256SUMS"
install -d -o root -g "$USER_NAME" -m 750 "$ETC_DIR"
install -d -o root -g root -m 700 "$QUERY_STATE"
for f in config cluster.conf; do
  if [ ! -f "$ETC_DIR/$f" ] && [ -f "$SRC/$f.example" ]; then
    install -o root -g "$USER_NAME" -m 640 "$SRC/$f.example" "$ETC_DIR/$f"
  fi
done
say "user $USER_NAME + files installed (hub collector also usable via [server:hub] type = local)"

# read-only config validator; a thin launcher avoids a second copy of the bot's parser
cat > "$CHECK" <<EOF
#!/bin/sh
# Usage: $(basename "$CHECK") [path/to/cluster.conf]  (default $ETC_DIR/cluster.conf)
VPSBOT_ETC="$ETC_DIR" VPSBOT_HELPER="$HELPER" VPSBOT_USER="$USER_NAME" \
  exec /usr/bin/python3 -I "$BOT" --check-config "\${1:-$ETC_DIR/cluster.conf}"
EOF
chmod 755 "$CHECK"
say "$(basename "$CHECK")"

# --- sudo: the bot may run ONLY the read-only helper (for monitoring the hub itself) ---
tmp="$(mktemp)"
{ echo "# $USER_NAME may run ONLY the read-only query helper (it validates every argument itself)"
  echo "Defaults:$USER_NAME !pam_session, !lecture"
  echo "$USER_NAME ALL=(root) NOPASSWD: $HELPER"; } > "$tmp"
visudo -cf "$tmp" >/dev/null || die "sudoers rule failed validation"
install -o root -g root -m 440 "$tmp" "$SUDOERS_FILE"; rm -f "$tmp"
say "sudoers rule"

# --- hub SSH key: its pub-part goes to every monitored server (install-agent.sh) ---
refuse_symlinks "$STATE_DIR" "$STATE_DIR/keys" "$STATE_DIR/ssh" \
  "$STATE_DIR/keys/id_ed25519" "$STATE_DIR/keys/id_ed25519.pub"
install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 "$STATE_DIR"
install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 "$STATE_DIR/keys"
install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 "$STATE_DIR/ssh"   # SSH ControlMaster sockets
if [ ! -f "$STATE_DIR/keys/id_ed25519" ]; then
  ssh-keygen -q -t ed25519 -N '' -C "vpsbot$SUFFIX-hub" -f "$STATE_DIR/keys/id_ed25519"
  say "generated hub SSH key: $STATE_DIR/keys/id_ed25519 (no passphrase)"
else
  say "kept existing hub SSH key"
fi
chown "$USER_NAME:$USER_NAME" "$STATE_DIR/keys/id_ed25519" "$STATE_DIR/keys/id_ed25519.pub" 2>/dev/null || true
chmod 600 "$STATE_DIR/keys/id_ed25519"

# --- systemd unit
# The shipped unit is the default instance; for --instance every name/path is substituted.
render_unit() {
  sed -e "s|^User=vpsbot$|User=$USER_NAME|" \
      -e "s|^Group=vpsbot$|Group=$USER_NAME|" \
      -e "s|/etc/vpsbot|$ETC_DIR|g" \
      -e "s|/opt/vpsbot|$OPT_DIR|g" \
      -e "s|/usr/local/sbin/vpsbot-query|$HELPER|g" \
      -e "s|^Environment=VPSBOT_USER=vpsbot$|Environment=VPSBOT_USER=vpsbot$SUFFIX|" \
      -e "s|^Environment=VPSBOT_SERVICE=vpsbot$|Environment=VPSBOT_SERVICE=vpsbot$SUFFIX|" \
      -e "s|^StateDirectory=vpsbot$|StateDirectory=vpsbot$SUFFIX|" \
      "$SRC/vpsbot.service"
}
# --- end systemd unit
tmp="$(mktemp)"
render_unit > "$tmp"
install -o root -g root -m 644 "$tmp" "$UNIT_FILE"; rm -f "$tmp"
systemctl daemon-reload
systemctl enable "$UNIT_NAME" >/dev/null 2>&1
say "systemd service $UNIT_NAME"

# the helper refuses to rebaseline when called by the bot - check that, then record known-good state
sudo -u "$USER_NAME" sudo -n "$HELPER" baseline | grep -q Refused || die "privilege check failed"
say "$("$HELPER" baseline)"

# --- token: keep existing, else run setup interactively ---
if [ -f "$ETC_DIR/env" ] || grep -Eq '^\s*token\s*=' "$ETC_DIR/cluster.conf" 2>/dev/null; then
  systemctl restart "$UNIT_NAME"
  sleep 3
  systemctl is-active --quiet "$UNIT_NAME" && say "updated and restarted — your token and configs were kept" \
    || { journalctl -u "$UNIT_NAME" -n 15 --no-pager; die "$UNIT_NAME failed to start"; }
elif { : </dev/tty; } 2>/dev/null; then
  echo
  "$SETUP" </dev/tty
else
  echo; echo "Installed. Now run:  sudo $(basename "$SETUP")   (or put token = into $ETC_DIR/cluster.conf)"
fi

AGENT_INSTANCE=""
[ -n "$INSTANCE" ] && AGENT_INSTANCE=" --instance $INSTANCE"
cat <<EOF

════════════════════════════════════════════════════════════════════
vpserverbot-tg hub installed${INSTANCE:+ (instance $INSTANCE)}. Three steps left:

 1. Edit $ETC_DIR/cluster.conf — add one [server:имя] section per server.
    The hub itself is already there: [server:hub] type = local.

 2. On EVERY monitored server run (copy the release folder there, or scp it):
      sudo bash install-agent.sh$AGENT_INSTANCE --key-file $STATE_DIR/keys/id_ed25519.pub \\
            --hub-ip $(hostname -I 2>/dev/null | awk '{print $1}')
    (a copy also lives at $OPT_DIR/install-agent.sh)

  3. sudo $(basename "$CHECK") && sudo systemctl restart $UNIT_NAME   →  then /fleet in Telegram.
     Later edits: sudo $(basename "$CHECK") && sudo systemctl reload $UNIT_NAME (no monitor restart).

Hub public key for the agents:
$(cat "$STATE_DIR/keys/id_ed25519.pub")
════════════════════════════════════════════════════════════════════
EOF
