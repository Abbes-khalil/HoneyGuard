#!/usr/bin/env bash
# LAB ONLY: repeated SSH login attempts against the Cowrie honeypot. Needs: sudo apt install sshpass
# usage: ./gen_ssh.sh <cowrie-ip> [attempts] [port]
set -euo pipefail
TARGET="${1:?usage: $0 <cowrie-ip> [attempts] [port]}"
COUNT="${2:-5}"
PORT="${3:-22}"
[[ "$TARGET" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] || { echo "refusing non-private target"; exit 1; }
for ((i=1; i<=COUNT; i++)); do
  sshpass -p "password${i}" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=5 -p "$PORT" "root@${TARGET}" exit 2>/dev/null || true
done
echo "done: ${COUNT} attempt(s) against ${TARGET}:${PORT}"
