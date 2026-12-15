#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
APP_DIR="$DIST_DIR/MacMemGuard.app"

echo "==> Building release binaries via SwiftPM..."
cd "$ROOT_DIR"
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
APP_BIN="$BIN_DIR/MacMemGuard"
DAEMON_BIN="$BIN_DIR/memguardd"

if [[ ! -x "$APP_BIN" || ! -x "$DAEMON_BIN" ]]; then
  echo "Error: Built binaries not found in $BIN_DIR" >&2
  exit 1
fi

echo "==> Assembling $APP_DIR..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Helpers" "$APP_DIR/Contents/Resources"

cp "$APP_BIN" "$APP_DIR/Contents/MacOS/MacMemGuard"
cp "$DAEMON_BIN" "$APP_DIR/Contents/Helpers/memguardd"
chmod +x "$APP_DIR/Contents/MacOS/MacMemGuard" "$APP_DIR/Contents/Helpers/memguardd"

cat > "$APP_DIR/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>MacMemGuard</string>
    <key>CFBundleExecutable</key>
    <string>MacMemGuard</string>
    <key>CFBundleIdentifier</key>
    <string>com.jackskellet.macmemguard</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>MacMemGuard</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

echo "==> Ad-hoc code signing bundle..."
codesign --force --deep --sign - "$APP_DIR"

echo "==> Built: $APP_DIR"
echo "    App binary:    $APP_DIR/Contents/MacOS/MacMemGuard"
echo "    Daemon binary: $APP_DIR/Contents/Helpers/memguardd"
