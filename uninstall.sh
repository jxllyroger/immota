#!/usr/bin/env bash
set -euo pipefail

DEST="$HOME/.local/bin"
UNIT_DIR="$HOME/.config/systemd/user"
BINARIES=(immota immota-gate immota-tray immota-wall immota-guard immota-audit immota-fim)
UNITS=(
  immota-dns.service immota-wall.service immota-ui.service
  immota-fim.service immota-fim.timer immota-update.service immota-update.timer immota-gate.service
)

systemctl --user disable --now "${UNITS[@]}" 2>/dev/null || true

if command -v nmcli >/dev/null 2>&1; then
  ACTIVE_CON=$(nmcli -t -f NAME connection show --active | head -n1 || true)
  if [ -n "$ACTIVE_CON" ]; then
    CUR_DNS=$(nmcli -g ipv4.dns con show "$ACTIVE_CON" 2>/dev/null || true)
    if [[ "$CUR_DNS" == *"127.0.0.1"* ]]; then
      nmcli con mod "$ACTIVE_CON" ipv4.dns "" 2>/dev/null || true
      nmcli con mod "$ACTIVE_CON" ipv4.ignore-auto-dns no 2>/dev/null || true
      nmcli con up "$ACTIVE_CON" 2>/dev/null || true
    fi
  fi
fi
if command -v gsettings >/dev/null 2>&1; then
  gsettings set org.gnome.system.proxy mode 'none' 2>/dev/null || true
fi

for b in "${BINARIES[@]}"; do pkill -x "$b" 2>/dev/null || true; done

if [ -x "$DEST/immota-guard" ]; then
  "$DEST/immota-guard" flush 2>/dev/null || true
fi

for u in "${UNITS[@]}"; do rm -f "$UNIT_DIR/$u"; done
rm -f "$HOME/.config/autostart/immota-tray.desktop"
systemctl --user daemon-reload 2>/dev/null || true

if [ -f "$DEST/immota-gate" ]; then
  sudo setcap -r "$DEST/immota-gate" 2>/dev/null || true
fi
sudo rm -f /etc/sudoers.d/immota-guard 2>/dev/null || true

for b in "${BINARIES[@]}"; do rm -f "$DEST/$b"; done
rm -rf "$HOME/.config/immota-gate" "$HOME/.config/immota" \
       "$HOME/.local/state/immota-gate" "$HOME/.local/state/immota" "$HOME/.local/share/immota"

echo "[SYS] Immota completely uninstalled."
