#!/usr/bin/env bash
set -euo pipefail
DEST="$HOME/.local/bin"
pkill -f 'immota tray' || true
if [ -x "$DEST/immota" ]; then "$DEST/immota" uninstall || true; fi
if [ "$(uname -s)" = "Linux" ] && [ -f "$DEST/immota" ]; then
  sudo setcap -r "$DEST/immota" 2>/dev/null || true
  sudo rm -f /etc/sudoers.d/immota-guard 2>/dev/null || true
fi
rm -f "$DEST/immota"
rm -rf "$HOME/.local/state/immota" "$HOME/Library/Application Support/immota"
echo "[SYS] Immota completely uninstalled."
