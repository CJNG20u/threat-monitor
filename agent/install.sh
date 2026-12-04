#!/usr/bin/env bash
# xLab Threat Monitor agent installer (Debian / Ubuntu).
# Read-only: this script never modifies Caddy, SSH or firewall configuration.
set -euo pipefail

SERVICE_USER="xlab-agent"
INSTALL_DIR="/opt/xlab-agent"
CONFIG_DIR="/etc/xlab-agent"
STATE_DIR="/var/lib/xlab-agent"
SERVICE_FILE="/etc/systemd/system/xlab-agent.service"

SERVER_URL=""
ENROLLMENT_TOKEN="${XLAB_ENROLLMENT_TOKEN:-}"
ENABLE_CADDY=0
ENABLE_FIREWALL=0
ENABLE_SSH=0
ALLOW_INSECURE_HTTP=0

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh --server https://monitor.example.com [options]

Options:
  --server URL        Central dashboard URL (required for a fresh config)
  XLAB_ENROLLMENT_TOKEN  One-time token supplied through the environment
  --enable-caddy      Grant the agent read access to the caddy group when present
  --enable-firewall   Grant read access to adm/systemd-journal groups
  --enable-ssh        Grant read access to adm/systemd-journal groups
  --allow-insecure-http  Explicit opt-in for private/loopback HTTP (never TLS verification off)
  --help              Show this help

The enrollment token must be supplied through XLAB_ENROLLMENT_TOKEN so it does
not appear in process arguments.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER_URL="${2:-}"; shift 2 ;;
    --enable-caddy) ENABLE_CADDY=1; shift ;;
    --enable-firewall) ENABLE_FIREWALL=1; shift ;;
    --enable-ssh) ENABLE_SSH=1; shift ;;
    --allow-insecure-http) ALLOW_INSECURE_HTTP=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "This installer must run as root." >&2
  exit 1
fi

if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  case "${ID:-}" in
    debian|ubuntu) ;;
    *) echo "Supported distributions: Debian and Ubuntu (found ${ID:-unknown})." >&2; exit 1 ;;
  esac
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -d "$SCRIPT_DIR/xlab_agent" ]]; then
  echo "Run install.sh from the agent/ directory of the repository." >&2
  exit 1
fi

missing_packages=()
command -v python3 >/dev/null 2>&1 || missing_packages+=(python3)
python3 -c 'import venv' >/dev/null 2>&1 || missing_packages+=(python3-venv)
python3 -c 'import yaml' >/dev/null 2>&1 || missing_packages+=(python3-yaml)
if [[ ${#missing_packages[@]} -gt 0 ]]; then
  echo "Installing required packages: ${missing_packages[*]}"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing_packages[@]}"
fi

if ! getent group "$SERVICE_USER" >/dev/null; then
  groupadd --system "$SERVICE_USER"
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SERVICE_USER" --home-dir "$STATE_DIR" \
    --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -m 0755 "$INSTALL_DIR"
install -d -m 0750 -o root -g "$SERVICE_USER" "$CONFIG_DIR"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_DIR"

rm -rf "$INSTALL_DIR/app"
install -d -m 0755 "$INSTALL_DIR/app"
cp -a "$SCRIPT_DIR/xlab_agent" "$INSTALL_DIR/app/"
cp -a "$SCRIPT_DIR/requirements.txt" "$INSTALL_DIR/app/"
python3 -m venv --system-site-packages "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --no-input -r "$INSTALL_DIR/app/requirements.txt"

if [[ ! -f "$CONFIG_DIR/config.yaml" ]]; then
  if [[ -z "$SERVER_URL" ]]; then
    echo "--server is required when creating a new configuration." >&2
    exit 1
  fi
  install -m 0640 -o root -g "$SERVICE_USER" "$SCRIPT_DIR/config.example.yaml" "$CONFIG_DIR/config.yaml"
  sed -i "s|^server_url:.*|server_url: \"${SERVER_URL}\"|" "$CONFIG_DIR/config.yaml"
  if [[ "$ALLOW_INSECURE_HTTP" -eq 1 ]]; then
    sed -i 's/^allow_insecure_http:.*/allow_insecure_http: true/' "$CONFIG_DIR/config.yaml"
  fi
else
  echo "Existing configuration preserved: $CONFIG_DIR/config.yaml"
  if [[ -n "$SERVER_URL" ]]; then
    sed -i "s|^server_url:.*|server_url: \"${SERVER_URL}\"|" "$CONFIG_DIR/config.yaml"
  fi
  if [[ "$ALLOW_INSECURE_HTTP" -eq 1 ]]; then
    sed -i 's/^allow_insecure_http:.*/allow_insecure_http: true/' "$CONFIG_DIR/config.yaml"
  fi
fi

# The service account only needs read access to the logs it monitors.
if getent group systemd-journal >/dev/null; then
  usermod -aG systemd-journal "$SERVICE_USER"
fi
if getent group adm >/dev/null; then
  usermod -aG adm "$SERVICE_USER"
fi
if [[ "$ENABLE_CADDY" -eq 1 ]] && getent group caddy >/dev/null; then
  usermod -aG caddy "$SERVICE_USER"
fi
if [[ "$ENABLE_FIREWALL" -eq 1 ]] || [[ "$ENABLE_SSH" -eq 1 ]]; then
  # adm membership above covers /var/log/auth.log and /var/log/ufw.log.
  :
fi

install -m 0644 "$SCRIPT_DIR/xlab-agent.service" "$SERVICE_FILE"
systemctl daemon-reload

# Enrollment uses the service account so the credential file is owned by the
# service; the token is passed through the environment, never a URL.
if [[ -n "$ENROLLMENT_TOKEN" ]]; then
  install -m 0600 -o "$SERVICE_USER" -g "$SERVICE_USER" /dev/null "$CONFIG_DIR/agent.token"
  runuser -u "$SERVICE_USER" -- env XLAB_ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" \
    "$INSTALL_DIR/venv/bin/python" -m xlab_agent enroll --config "$CONFIG_DIR/config.yaml"
  systemctl enable xlab-agent.service
  systemctl restart xlab-agent.service
  echo "xLab agent installed, enrolled and started."
else
  systemctl enable xlab-agent.service
  if systemctl is-active --quiet xlab-agent.service; then
    systemctl restart xlab-agent.service
    echo "Existing xLab agent service restarted with the updated binaries."
  fi
  echo "xLab agent installed. Enroll it before starting:"
  echo "  sudo -u $SERVICE_USER env XLAB_ENROLLMENT_TOKEN='<token>' \\"
  echo "    $INSTALL_DIR/venv/bin/python -m xlab_agent enroll --config $CONFIG_DIR/config.yaml"
  echo "  sudo systemctl start xlab-agent"
fi

echo "Installed agent version: $("$INSTALL_DIR/venv/bin/python" -m xlab_agent --version)"
echo "Configuration: $CONFIG_DIR/config.yaml"
echo "Check status: systemctl status xlab-agent"
echo "Queue status: sudo -u $SERVICE_USER $INSTALL_DIR/venv/bin/python -m xlab_agent status --config $CONFIG_DIR/config.yaml"
