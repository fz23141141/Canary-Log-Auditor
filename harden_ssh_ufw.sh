#!/usr/bin/env bash
set -euo pipefail

echo "[1/3] Backing up SSH config..."
cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.bak || true

echo "[2/3] Enforcing baseline SSH settings (disable root login)..."
if grep -qE "^#?PermitRootLogin" /etc/ssh/sshd_config; then
  sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
else
  echo "PermitRootLogin no" >> /etc/ssh/sshd_config
fi
systemctl reload ssh || systemctl reload sshd || true

echo "[3/3] Applying UFW default deny & SSH allow..."
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw --force enable
ufw status verbose
