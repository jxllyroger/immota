#!/usr/bin/env bash
set -euo pipefail
REPO="jxllyroger/immota"
TAG=$(gh release view -R "$REPO" --json tagName -q .tagName)
DEST="$HOME/.local/bin"
mkdir -p "$DEST"

for b in immota immota-gate immota-tray immota-wall immota-guard immota-audit immota-fim; do
  gh release download "$TAG" -R "$REPO" -p "${b}-linux-x86_64" -O "$DEST/$b" --clobber
  chmod +x "$DEST/$b"
done

sudo setcap 'cap_net_bind_service=+ep' "$DEST/immota-gate" || true
"$DEST/immota" setup
echo "[SYS] Installed and configured Immota $TAG"
