#!/usr/bin/env bash
set -euo pipefail

INSTALL_APP="/Applications/MacMemGuard.app"
LOCAL_BIN="$HOME/.local/bin/memguardd"
PLIST="$HOME/Library/LaunchAgents/com.jackskellet.macmemguard.daemon.plist"

echo "==> Stopping MacMemGuard and memguardd..."
pkill -x MacMemGuard 2>/dev/null || true
if [[ -x "$INSTALL_APP/Contents/Helpers/memguardd" ]]; then
  "$INSTALL_APP/Contents/Helpers/memguardd" uninstall-agent || true
else
  launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
  rm -f "$PLIST"
fi

rm -rf "$INSTALL_APP"
rm -f "$LOCAL_BIN"

echo "Uninstalled MacMemGuard. Config/logs remain in ~/Library/Application Support/MacMemGuard (delete manually if desired)."
