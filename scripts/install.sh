#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
"$ROOT_DIR/scripts/build-app.sh"

INSTALL_APP="/Applications/MacMemGuard.app"
LOCAL_BIN="$HOME/.local/bin"

echo "==> Installing MacMemGuard.app to $INSTALL_APP..."
# Stop running instance if present
pkill -x MacMemGuard 2>/dev/null || true
rm -rf "$INSTALL_APP"
cp -R "$ROOT_DIR/dist/MacMemGuard.app" "$INSTALL_APP"

mkdir -p "$LOCAL_BIN"
ln -sf "$INSTALL_APP/Contents/Helpers/memguardd" "$LOCAL_BIN/memguardd"

echo "==> Installing and starting memguardd LaunchAgent..."
"$INSTALL_APP/Contents/Helpers/memguardd" install-agent

echo "==> Launching MacMemGuard menu bar app..."
open "$INSTALL_APP"

echo ""
echo "Installed MacMemGuard!"
echo "  App:    $INSTALL_APP"
echo "  CLI:    $LOCAL_BIN/memguardd (try: memguardd status)"
echo "  Agent:  ~/Library/LaunchAgents/com.jackskellet.macmemguard.daemon.plist"
