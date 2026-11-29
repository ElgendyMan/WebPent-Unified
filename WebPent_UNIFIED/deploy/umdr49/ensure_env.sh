#!/usr/bin/env bash
# UM-DR-53 A1 — the per-environment lab database credentials.
#
# Law 9 (no secret in any record or artifact): the compose file carries
# no password. This script generates the two database passwords ONCE per
# environment into the git-ignored deploy/umdr49/.env, which compose
# reads from its project directory; it never prints them. Re-running it
# keeps an existing file (the running database was initialised with it).
set -euo pipefail
cd "$(dirname "$0")"
if [[ -f .env ]]; then
  echo "deploy/umdr49/.env: present (kept)"
  exit 0
fi
umask 077
printf 'DVWA_DB_ROOT_PASSWORD=%s\nDVWA_DB_PASSWORD=%s\n' \
  "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > .env
echo "deploy/umdr49/.env: generated (git-ignored, never printed)"
