#!/bin/bash
# Fabrique Voile.app (Apple Silicon + Intel) et Voile.dmg dans app/dist.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
DIST=dist
rm -rf "$DIST"; mkdir -p "$DIST"

# Retire les chemins personnels (nom d'utilisateur) du programme publié.
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build"

cargo build --release --target aarch64-apple-darwin
ARCHS=(target/aarch64-apple-darwin/release/voile)
if cargo build --release --target x86_64-apple-darwin; then
  ARCHS+=(target/x86_64-apple-darwin/release/voile)
fi

APP="$DIST/Voile.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create "${ARCHS[@]}" -output "$APP/Contents/MacOS/Voile"
strip -x "$APP/Contents/MacOS/Voile" || true

# Icône
ICONSET="$DIST/Voile.iconset"; mkdir -p "$ICONSET"
python3 packaging/icon.py "$DIST/icon-1024.png"
for s in 16 32 128 256 512; do
  sips -z $s $s "$DIST/icon-1024.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s*2)); sips -z $d $d "$DIST/icon-1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/Voile.icns"
rm -rf "$ICONSET" "$DIST/icon-1024.png"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Voile</string>
  <key>CFBundleDisplayName</key><string>Voile</string>
  <key>CFBundleIdentifier</key><string>app.voile.messagerie</string>
  <key>CFBundleExecutable</key><string>Voile</string>
  <key>CFBundleIconFile</key><string>Voile</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>Voile utilise le micro pour les appels vocaux chiffrés.</string>
  <key>NSCameraUsageDescription</key><string>Voile utilise la caméra pour les appels vidéo chiffrés.</string>
  <key>NSLocalNetworkUsageDescription</key><string>Voile se connecte directement à vos contacts sur le réseau.</string>
</dict></plist>
PLIST

# Signature locale (sans compte développeur Apple)
codesign --force --deep --sign - "$APP"

# Image disque avec un raccourci vers Applications
STAGE="$DIST/dmg"; mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "Voile" -srcfolder "$STAGE" -ov -format UDZO "$DIST/Voile.dmg" >/dev/null
rm -rf "$STAGE"
du -sh "$APP" "$DIST/Voile.dmg"
