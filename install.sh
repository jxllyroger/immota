#!/usr/bin/env bash
set -euo pipefail

REPO="jxllyroger/immota"
HOST="https://github.com"
BASE_URL="${HOST}/${REPO}"

ARCH=$(uname -m)
case "$ARCH" in
  x86_64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "[ERR] Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${BASE_URL}/releases/latest" | sed 's#.*/tag/##')
if [[ -z "$TAG" || "$TAG" == *"releases"* ]]; then
  echo "[ERR] Could not resolve latest release tag for ${REPO}." >&2
  exit 1
fi

DEST="$HOME/.local/bin"
mkdir -p "$DEST"

for b in immota immota-gate immota-tray immota-wall immota-guard immota-audit immota-fim; do
  echo "[DL ] ${b} (${TAG})..."
  curl -fsSL "${BASE_URL}/releases/download/${TAG}/${b}-linux-${ARCH}" -o "${DEST}/${b}"
  chmod +x "${DEST}/${b}"
done

sudo setcap 'cap_net_bind_service=+ep' "${DEST}/immota-gate" || true
"${DEST}/immota" setup
echo "[SYS] Installed and configured Immota ${TAG}"
if [[ ":$PATH:" != *":${DEST}:"* ]]; then
  echo "[WARN] Add 'export PATH=\"\$HOME/.local/bin:\$PATH\"' to your shell profile."
fi
