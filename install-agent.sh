#!/usr/bin/env bash
# vpserverbot-tg — agent install on a MONITORED server (not the hub). Run as root:
#
#   sudo bash install-agent.sh --key-file hub_ed25519.pub [--hub-ip 203.0.113.10]
#                              [--instance NAME] [--uninstall]
#
# The public key is on the HUB: /var/lib/vpsbot/keys/id_ed25519.pub
# (--hub-ip is optional: it locks the key line to the hub's source IP with from=...)
# --instance NAME installs the agent side of a parallel hub (separate user, helper,
# sudoers, home and baseline) so two vpsbot hubs can monitor the same host.
#
# What this does on the target machine:
#   * installs the read-only collector /usr/local/sbin/vpsbot-query and the SSH
#     forced-command wrapper /usr/local/sbin/vpsbot-ssh-wrapper (both root-owned)
#   * creates the locked system user `vpsbot` (login shell = the wrapper, no password)
#   * allows that user sudo ONLY for vpsbot-query (NOPASSWD, quiet)
#   * installs the hub's public key with command=/from=/no-pty restrictions
#   * writes /etc/vpsbot/config (per-host tuning: EXTRA_UNITS = your bot services,
#     backups, SITE_EXPECT, ...) and records the integrity baseline
# The hub then connects as vpsbot@this-host and can run exactly one read-only command.
set -euo pipefail

say() { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# --- instance paths
usage() {
  cat <<'EOF'
Usage: install-agent.sh --key-file FILE [--hub-ip IP] [--instance NAME] [--uninstall]

  --instance NAME   install the agent side of a parallel hub as vpsbot-NAME
  --uninstall       remove this agent; /etc/vpsbot* is kept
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
  AGENT_HOME="/var/lib/vpsbot-agent$SUFFIX"
  ETC_DIR="/etc/vpsbot$SUFFIX"
  QUERY_STATE="/var/lib/vpsbot-query$SUFFIX"
  HELPER="/usr/local/sbin/vpsbot-query$SUFFIX"
  WRAPPER="/usr/local/sbin/vpsbot-ssh-wrapper$SUFFIX"
  AGENT_SUDOERS="/etc/sudoers.d/vpsbot-agent$SUFFIX"
  HUB_UNIT="${HUB_UNIT:-/etc/systemd/system/vpsbot$SUFFIX.service}"   # overridable for tests
  HUB_STATE_DIR="/var/lib/vpsbot$SUFFIX"
}
# --- end instance paths

HUB_IP="" KEY_FILE="" INSTANCE="" UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --hub-ip) [ $# -ge 2 ] || die "--hub-ip needs an IP"; HUB_IP="$2"; shift 2 ;;
    --key-file) [ $# -ge 2 ] || die "--key-file needs a file"; KEY_FILE="$2"; shift 2 ;;
    --instance) [ $# -ge 2 ] || die "--instance needs a name"; INSTANCE="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (supported: --key-file FILE --hub-ip IP --instance NAME --uninstall)" ;;
  esac
done
validate_instance "$INSTANCE"
instance_paths

# --- symlink guard
# The agent home is owned by vpsbot; root must refuse links before creating or
# chowning it, otherwise a repeated install can redirect writes anywhere.
refuse_symlinks() {
  local p
  for p in "$@"; do
    if [ -L "$p" ]; then
      die "refuse symlink: $p"
    fi
  done
}
# --- end symlink guard ---

[ "$(id -u)" = 0 ] || die "run as root"

# --- agent uninstall
# On a combined hub+agent host the user and vpsbot-query belong to the hub too;
# removing them here would leave the hub unit pointing at a missing helper.
uninstall_agent() {
  [ ! -f "$HUB_UNIT" ] || die "hub installed here; use install.sh --uninstall"
  refuse_symlinks "$AGENT_HOME" "$AGENT_HOME/.ssh" \
    "$AGENT_HOME/.ssh/authorized_keys"
  rm -f "$AGENT_SUDOERS" "$HELPER" "$WRAPPER"
  userdel -r "$USER_NAME" 2>/dev/null || true
  rm -rf "$QUERY_STATE"
  say "agent removed (the hub key line left with the user; $ETC_DIR/config kept)"
}
# --- end agent uninstall

if [ "$UNINSTALL" = 1 ]; then
  uninstall_agent
  exit 0
fi

command -v python3 >/dev/null || die "python3 is required"
command -v sudo >/dev/null || die "sudo is required"
command -v setpriv >/dev/null || die "setpriv (util-linux) is required"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$SRC/vpsbot-query" ] && [ -f "$SRC/vpsbot-ssh-wrapper" ] \
  || die "run this from the unpacked release folder (next to vpsbot-query)"
[ -f "$SRC/SHA256SUMS" ] || die "SHA256SUMS is missing — refusing to install unverified code"
(cd "$SRC" && sha256sum -c --status SHA256SUMS) \
  || die "checksum verification failed — do not install these root-owned helpers"
refuse_symlinks "$AGENT_HOME" "$AGENT_HOME/.ssh" \
  "$AGENT_HOME/.ssh/authorized_keys" \
  "$HELPER" "$WRAPPER"

install -o root -g root -m 755 "$SRC/vpsbot-query" "$HELPER"
install -o root -g root -m 755 "$SRC/vpsbot-ssh-wrapper" "$WRAPPER"
say "collector + SSH wrapper installed (root-owned)"

if id "$USER_NAME" >/dev/null 2>&1; then
  # A hub installed as a single server has this user with home=/nonexistent; sshd would
  # never find authorized_keys below. Point it at the dedicated agent home unconditionally.
  usermod -d "$AGENT_HOME" -s "$WRAPPER" "$USER_NAME"
  usermod -p '!' "$USER_NAME"        # never allow password login on an existing account
else
  useradd --system --user-group --create-home --home-dir "$AGENT_HOME" \
          --shell "$WRAPPER" "$USER_NAME"
fi
install -d -o "$USER_NAME" -g "$(id -gn "$USER_NAME")" -m 700 "$AGENT_HOME"
say "system user $USER_NAME (login shell = forced-command wrapper, no password)"

tmp="$(mktemp)"
{ echo "# vpsbot-agent$SUFFIX: the hub may run ONLY the read-only query helper"
  echo "Defaults:$USER_NAME !pam_session, !lecture"
  echo "$USER_NAME ALL=(root) NOPASSWD: $HELPER"; } > "$tmp"
visudo -cf "$tmp" >/dev/null || die "sudoers rule failed validation"
install -o root -g root -m 440 "$tmp" "$AGENT_SUDOERS"; rm -f "$tmp"
say "sudoers: $USER_NAME -> $(basename "$HELPER") only"

[ -n "$KEY_FILE" ] || die "pass the hub key: --key-file $HUB_STATE_DIR/keys/id_ed25519.pub (it is on the hub)"
mapfile -t PUB_LINES < "$KEY_FILE" || die "cannot read $KEY_FILE"
[ "${#PUB_LINES[@]}" -eq 1 ] || die "$KEY_FILE must contain exactly one public key line"
PUB="${PUB_LINES[0]}"
# No quotes/newlines/metacharacters: they could inject extra authorized_keys options or keys.
printf '%s' "$PUB" | grep -Eq '^ssh-(ed25519|rsa) [A-Za-z0-9+/=]+( [A-Za-z0-9_.@+:/=-]+)*$' \
  || die "$KEY_FILE does not look like a single valid public key"
if [ -n "$HUB_IP" ]; then
  python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$HUB_IP" \
    || die "--hub-ip must be an IP address or CIDR, not arbitrary authorized_keys text"
fi
install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 "$AGENT_HOME/.ssh"
AK="$AGENT_HOME/.ssh/authorized_keys"
OPTS="command=\"$WRAPPER\",no-port-forwarding,no-x11-forwarding,no-agent-forwarding,no-pty"
[ -n "$HUB_IP" ] && OPTS="from=\"$HUB_IP\",$OPTS"
# This account is dedicated to the hub: replace the whole file so old unrestricted keys cannot survive.
tmp_ak="$(mktemp)"
printf '%s\n' "$OPTS $PUB vpsbot$SUFFIX-hub" > "$tmp_ak"
chown "$USER_NAME:$(id -gn "$USER_NAME")" "$tmp_ak"; chmod 600 "$tmp_ak"
mv -f "$tmp_ak" "$AK"
say "hub key installed (restricted authorized_keys line):"
printf '    %s\n' "$OPTS $PUB vpsbot$SUFFIX-hub"

# per-host tuning for the collector: EXTRA_UNITS (your systemd bots!), backups, SITE_EXPECT, ...
if [ ! -f "$ETC_DIR/config" ]; then
  install -d -o root -g "$USER_NAME" -m 750 "$ETC_DIR"
  install -o root -g "$USER_NAME" -m 640 "$SRC/config.example" "$ETC_DIR/config"
  say "created $ETC_DIR/config — EDIT IT: put your bot services into EXTRA_UNITS"
else
  say "kept existing $ETC_DIR/config"
fi

mkdir -p "$QUERY_STATE" && chmod 700 "$QUERY_STATE"
"$HELPER" baseline | sed 's/^/  /'
say "integrity baseline recorded"

HUB_IP_LOCAL="$(hostname -I 2>/dev/null | awk '{print $1}')"
cat <<EOF

Next steps — on the HUB:
  1. add to $ETC_DIR/cluster.conf:
       [server:NAME]
       host = ${HUB_IP_LOCAL:-<this server IP>}
       user = $USER_NAME
  2. restart the bot there:  sudo systemctl restart vpsbot$SUFFIX
  3. test the path end-to-end (on the hub):
       sudo -u $USER_NAME ssh -i $HUB_STATE_DIR/keys/id_ed25519 \\
          -o StrictHostKeyChecking=accept-new \\
          -o UserKnownHostsFile=$HUB_STATE_DIR/known_hosts \\
          $USER_NAME@${HUB_IP_LOCAL:-<IP>} \\
          sudo -n $HELPER health
EOF
