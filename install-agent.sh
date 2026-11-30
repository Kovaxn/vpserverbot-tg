#!/usr/bin/env bash
# vpsbot-central — agent install on a MONITORED server (not the hub). Run as root:
#
#   sudo bash install-agent.sh --key-file hub_ed25519.pub [--hub-ip 203.0.113.10] [--uninstall]
#
# The public key is on the HUB: /var/lib/vpsbot/keys/id_ed25519.pub
# (--hub-ip is optional: it locks the key line to the hub's source IP with from=...)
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

HUB_IP="" KEY_FILE=""
HUB_UNIT="${HUB_UNIT:-/etc/systemd/system/vpsbot.service}"   # overridable for tests
say() { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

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

while [ $# -gt 0 ]; do
  case "$1" in
    --hub-ip) HUB_IP="${2:-}"; shift 2 ;;
    --key-file) KEY_FILE="${2:-}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) die "unknown argument: $1 (supported: --key-file FILE --hub-ip IP --uninstall)" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run as root"

# --- agent uninstall
# On a combined hub+agent host the user and vpsbot-query belong to the hub too;
# removing them here would leave vpsbot.service pointing at a missing helper.
uninstall_agent() {
  [ ! -f "$HUB_UNIT" ] || die "hub installed here; use install.sh --uninstall"
  refuse_symlinks "/var/lib/vpsbot-agent" "/var/lib/vpsbot-agent/.ssh" \
    "/var/lib/vpsbot-agent/.ssh/authorized_keys"
  rm -f /etc/sudoers.d/vpsbot-agent /usr/local/sbin/vpsbot-query /usr/local/sbin/vpsbot-ssh-wrapper
  userdel -r vpsbot 2>/dev/null || true
  rm -rf /var/lib/vpsbot-query
  say "agent removed (the hub key line left with the user; /etc/vpsbot/config kept)"
}
# --- end agent uninstall

if [ "${UNINSTALL:-0}" = 1 ]; then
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
refuse_symlinks "/var/lib/vpsbot-agent" "/var/lib/vpsbot-agent/.ssh" \
  "/var/lib/vpsbot-agent/.ssh/authorized_keys" \
  "/usr/local/sbin/vpsbot-query" "/usr/local/sbin/vpsbot-ssh-wrapper"

install -o root -g root -m 755 "$SRC/vpsbot-query" /usr/local/sbin/vpsbot-query
install -o root -g root -m 755 "$SRC/vpsbot-ssh-wrapper" /usr/local/sbin/vpsbot-ssh-wrapper
say "collector + SSH wrapper installed (root-owned)"

if id vpsbot >/dev/null 2>&1; then
  # A hub installed as a single server has this user with home=/nonexistent; sshd would
  # never find authorized_keys below. Point it at the dedicated agent home unconditionally.
  usermod -d /var/lib/vpsbot-agent -s /usr/local/sbin/vpsbot-ssh-wrapper vpsbot
  usermod -p '!' vpsbot        # never allow password login on an existing account
else
  useradd --system --user-group --create-home --home-dir /var/lib/vpsbot-agent \
          --shell /usr/local/sbin/vpsbot-ssh-wrapper vpsbot
fi
install -d -o vpsbot -g "$(id -gn vpsbot)" -m 700 /var/lib/vpsbot-agent
say "system user vpsbot (login shell = forced-command wrapper, no password)"

tmp="$(mktemp)"
{ echo "# vpsbot-agent: the hub may run ONLY the read-only query helper"
  echo "Defaults:vpsbot !pam_session, !lecture"
  echo "vpsbot ALL=(root) NOPASSWD: /usr/local/sbin/vpsbot-query"; } > "$tmp"
visudo -cf "$tmp" >/dev/null || die "sudoers rule failed validation"
install -o root -g root -m 440 "$tmp" /etc/sudoers.d/vpsbot-agent; rm -f "$tmp"
say "sudoers: vpsbot -> vpsbot-query only"

[ -n "$KEY_FILE" ] || die "pass the hub key: --key-file /var/lib/vpsbot/keys/id_ed25519.pub (it is on the hub)"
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
install -d -o vpsbot -g vpsbot -m 700 /var/lib/vpsbot-agent/.ssh
AK=/var/lib/vpsbot-agent/.ssh/authorized_keys
OPTS='command="/usr/local/sbin/vpsbot-ssh-wrapper",no-port-forwarding,no-x11-forwarding,no-agent-forwarding,no-pty'
[ -n "$HUB_IP" ] && OPTS="from=\"$HUB_IP\",$OPTS"
# This account is dedicated to the hub: replace the whole file so old unrestricted keys cannot survive.
tmp_ak="$(mktemp)"
printf '%s\n' "$OPTS $PUB vpsbot-hub" > "$tmp_ak"
chown "vpsbot:$(id -gn vpsbot)" "$tmp_ak"; chmod 600 "$tmp_ak"
mv -f "$tmp_ak" "$AK"
say "hub key installed (restricted authorized_keys line):"
printf '    %s\n' "$OPTS $PUB vpsbot-hub"

# per-host tuning for the collector: EXTRA_UNITS (your systemd bots!), backups, SITE_EXPECT, ...
if [ ! -f /etc/vpsbot/config ]; then
  install -d -o root -g vpsbot -m 750 /etc/vpsbot
  install -o root -g vpsbot -m 640 "$SRC/config.example" /etc/vpsbot/config
  say "created /etc/vpsbot/config — EDIT IT: put your bot services into EXTRA_UNITS"
else
  say "kept existing /etc/vpsbot/config"
fi

mkdir -p /var/lib/vpsbot-query && chmod 700 /var/lib/vpsbot-query
/usr/local/sbin/vpsbot-query baseline | sed 's/^/  /'
say "integrity baseline recorded"

HUB_IP_LOCAL="$(hostname -I 2>/dev/null | awk '{print $1}')"
cat <<EOF

Next steps — on the HUB:
  1. add to /etc/vpsbot/cluster.conf:
       [server:NAME]
       host = ${HUB_IP_LOCAL:-<this server IP>}
  2. restart the bot there:  sudo systemctl restart vpsbot
  3. test the path end-to-end (on the hub):
       sudo -u vpsbot ssh -i /var/lib/vpsbot/keys/id_ed25519 \\
          -o StrictHostKeyChecking=accept-new \\
          -o UserKnownHostsFile=/var/lib/vpsbot/known_hosts \\
          vpsbot@${HUB_IP_LOCAL:-<IP>} \\
          sudo -n /usr/local/sbin/vpsbot-query health
EOF
