#!/usr/bin/env bash
set -euo pipefail

cd /mnt/share/Jarm/Work/Dev/immota

# 1. Commit, tag & push immota-gate submodule first
git -C immota-gate add -A
git -C immota-gate commit -m "fix(windows): dynamic adapter DNS, IPv6 leak, WSAECONNRESET, 32x32 shield tray icon, and v0.5.2 bump"
git -C immota-gate tag -f v0.5.2
git -C immota-gate push
git -C immota-gate push --tags -f

# 2. Commit, tag & push parent immota repo
git add -A
git commit -m "feat(cross-platform): Windows support, local UI timezone, domain exceptions UI, uninstall scripts, and v0.3.1 bump"
git tag -f v0.3.1
git push
git push --tags -f

# Remove helper script after pushing
rm -f push.sh
echo "[SYS] Pushed immota-gate v0.5.2 and immota v0.3.1!"