#!/usr/bin/env bash
# LAB ONLY: controlled HTTP traffic against the OpenCanary honeypot.
# usage: ./gen_http.sh <opencanary-ip> [rounds]    rounds=1 -> low activity, 100 -> high activity
set -euo pipefail
TARGET="${1:?usage: $0 <opencanary-ip> [rounds]}"
ROUNDS="${2:-1}"
[[ "$TARGET" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] || { echo "refusing non-private target"; exit 1; }
PATHS=(/ /admin /login /.env /wp-login.php /phpmyadmin /backup.zip)
for ((r=1; r<=ROUNDS; r++)); do
  for p in "${PATHS[@]}"; do
    curl -s -o /dev/null -A "Mozilla/5.0 (HoneyGuard test)" "http://${TARGET}${p}" || true
  done
  # login attempt: adjust the path to the form action of the skin (view-source of the page)
  curl -s -o /dev/null -d "username=admin&password=pass${r}" "http://${TARGET}/index.html" || true
done
echo "done: ${ROUNDS} round(s) against ${TARGET}"
