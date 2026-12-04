#!/usr/bin/env bash
# Uninstall the xLab Threat Monitor agent. Does not touch Caddy, SSH, firewall
# rules, or the central dashboard/database.
set -euo pipefail

SERVICE_USER="xlab-agent"
INSTALL_DIR="/opt/xlab-agent"
CONFIG_DIR="/etc/xlab-agent"
STATE_DIR="/var/lib/xlab-agent"
SERVICE_FILE="/etc/systemd/system/xlab-agent.service"
PURGE=0

if [[ "${1:-}" == "--purge" ]]; then
  PURGE=1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "This uninstaller must run as root." >&2
  exit 1
fi

systemctl disable --now xlab-agent.service 2>/dev/null || true
rm -f "$SERVICE_FILE"
systemctl daemon-reload

rm -rf "$INSTALL_DIR"
if [[ "$PURGE" -eq 1 ]]; then
  rm -rf "$CONFIG_DIR" "$STATE_DIR"
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    userdel "$SERVICE_USER" 2>/dev/null || true
  fi
  if getent group "$SERVICE_USER" >/dev/null; then
    groupdel "$SERVICE_USER" 2>/dev/null || true
  fi
  echo "Agent, configuration and queued telemetry removed."
else
  echo "Agent binaries and service removed. Configuration/queue preserved in:"
  echo "  $CONFIG_DIR"
  echo "  $STATE_DIR"
  echo "Use --purge to remove them and the service account."
fi
