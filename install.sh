#!/usr/bin/env bash
set -euo pipefail

OS=$(uname -s)
case "$OS" in
  Linux) OS_TAG="linux" ;;
  Darwin) OS_TAG="darwin" ;;
  *) echo "[ERR] Unsupported OS: $OS" >&2; exit 1 ;;
esac

ARCH=$(uname -m)
case "$ARCH" in
  x86_64) ARCH_TAG="x86_64" ;;
  aarch64|arm64) ARCH_TAG="aarch64" ;;
  *) echo "[ERR] Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

BASE="https://github.com/jxllyroger/immota"
TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/releases/latest" | sed 's#.*/tag/##')
DEST="$HOME/.local/bin"
mkdir -p "$DEST"

# Download beside the target, then rename: this works even while the old binary is running.
TMP=$(mktemp "$DEST/.immota.XXXXXX")
trap 'rm -f "$TMP"' EXIT
curl -fsSL "$BASE/releases/download/$TAG/immota-$OS_TAG-$ARCH_TAG" -o "$TMP"
chmod 755 "$TMP"
mv -f "$TMP" "$DEST/immota"
pkill -f 'immota tray' || true

if [ "$OS_TAG" = "linux" ]; then
  sudo setcap 'cap_net_bind_service=+ep' "$DEST/immota" || true
fi

"$DEST/immota" setup

# Restart so an already running service picks up the new binary.
if [ "$OS_TAG" = "linux" ]; then
  systemctl --user restart immota.service
else
  launchctl kickstart -k "gui/$(id -u)/com.immotatech.immota" || true
fi
echo "[SYS] Installed Immota $TAG ($OS_TAG-$ARCH_TAG)"
