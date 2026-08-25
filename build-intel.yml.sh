#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

APP_NAME="TMetric Lite Stock"
EXECUTABLE="TMetricLite"
TARGET="TMetricLite"
ARTIFACT="TMetric-Lite-Stock-v1.2-Universal2.zip"
DIST="$ROOT/dist"
APP="$DIST/$APP_NAME.app"
MACOS="$APP/Contents/MacOS"

rm -rf "$DIST"
mkdir -p "$MACOS"

echo "==> x86_64"
swift build -c release --arch x86_64 -Xlinker -dead_strip
X86="$ROOT/.build/x86_64-apple-macosx/release/$TARGET"

echo "==> arm64"
swift build -c release --arch arm64 -Xlinker -dead_strip
ARM="$ROOT/.build/arm64-apple-macosx/release/$TARGET"

test -f "$X86"
test -f "$ARM"

lipo -create "$X86" "$ARM" -output "$MACOS/$EXECUTABLE"
chmod +x "$MACOS/$EXECUTABLE"
strip -x "$MACOS/$EXECUTABLE"

cp "$ROOT/Resources/Info.plist" "$APP/Contents/Info.plist"

ARCHS="$(lipo -archs "$MACOS/$EXECUTABLE")"
echo "==> $ARCHS"
echo "$ARCHS" | grep -q x86_64
echo "$ARCHS" | grep -q arm64

# Intentionally UNSANDBOXED:
# foreground-window Accessibility + Apple Events are core functionality.
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

cd "$DIST"
ditto -c -k --sequesterRsrc --keepParent "$APP_NAME.app" "$ARTIFACT"
shasum -a 256 "$ARTIFACT" > "$ARTIFACT.sha256"
echo "==> Built $DIST/$ARTIFACT"
