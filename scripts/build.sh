#!/bin/bash
# Usage: bash scripts/build.sh <output-directory> [--universal]
# A previous Sillage build in this directory is replaced only after the new
# bundle passes code-signature verification.
set -euo pipefail
if [ "$#" -lt 1 ] || [ -z "$1" ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --universal ]; }; then
    printf 'Usage: %s <output-directory> [--universal]\n' "$0" >&2
    exit 2
fi
work="$(cd "$(dirname "$0")/.." && pwd -P)"
source_dir="$work/scope"
mkdir -p "$1" "$work/native-test/modules" "$work/native-test/tmp"
destination="$(cd "$1" && pwd -P)/Sillage.app"
if [ -L "$destination" ] || { [ -e "$destination" ] && [ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$destination/Contents/Info.plist" 2>/dev/null || true)" != "local.macscope.desktop" ]; }; then
    printf 'Refusing to overwrite an unrelated app or symlink at %s\n' "$destination" >&2
    exit 1
fi
export TMPDIR="$work/native-test/tmp"
export CLANG_MODULE_CACHE_PATH="$work/native-test/modules"
# Stage the signature outside any cloud-synced folder. Finder metadata
# can reappear on a bundle while codesign traverses its resources.
stage="$(mktemp -d "$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)Sillage.build.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/Sillage.app"
mkdir -p "$app/Contents/MacOS"
title="$(/usr/bin/python3 -IB "$work/scripts/bundle.py" macos-resources "$app/Contents/Resources")"
release="$(cat "$app/Contents/Resources/VERSION")"
# Import only from the staged app. Leave the sampler and history unopened.
HOME="$stage" /usr/bin/python3 -IB - "$app/Contents/Resources/engine.py" <<'PY'
import runpy
import sys

runpy.run_path(sys.argv[1])["platforms"].native()
PY
icon=""
if [ -s "$work/Sillage.icns" ]; then
    cp -X "$work/Sillage.icns" "$app/Contents/Resources/"
    icon='<key>CFBundleIconFile</key><string>Sillage.icns</string>'
fi
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>local.macscope.desktop</string>
    <key>CFBundleName</key><string>Sillage</string>
    <key>CFBundleDisplayName</key><string>Sillage</string>
    <key>CFBundleExecutable</key><string>Sillage</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleVersion</key><string>26</string>
    <key>CFBundleShortVersionString</key><string>${release%%-*}</string>
    <key>SillageReleaseVersion</key><string>$release</string>
    <key>SillageWindowTitle</key><string>$title</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSPrincipalClass</key><string>NSApplication</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSSupportsAutomaticTermination</key><false/>
    <key>NSQuitAlwaysKeepsWindows</key><false/>
    $icon
</dict>
</plist>
PLIST
/usr/bin/plutil -lint "$app/Contents/Info.plist" >/dev/null
compile_desktop() {
    /usr/bin/xcrun swiftc -target "$1-apple-macos13.0" -swift-version 5 -O \
      -module-name Sillage -file-prefix-map "$work"=. \
      -module-cache-path "$CLANG_MODULE_CACHE_PATH" \
      -framework AppKit -framework WebKit -framework UniformTypeIdentifiers \
      "$source_dir"/{main,Sillage,MenuBar,Preferences,GraphProbe}.swift -o "$2"
}
# A separate process, so a change in the private framework cannot stop the app.
compile_events() {
    /usr/bin/xcrun clang -target "$1-apple-macos13.0" -fobjc-arc -O2 -Wall -Wextra \
      -ffile-prefix-map="$work"=. -framework Foundation "$source_dir/SillageEvents.m" -o "$2"
}
binary="$app/Contents/MacOS/Sillage"
events="$app/Contents/MacOS/SillageEvents"
if [ "$#" -eq 2 ]; then
    for arch in arm64 x86_64; do
        compile_desktop "$arch" "$stage/$arch"
        compile_events "$arch" "$stage/events-$arch"
    done
    /usr/bin/lipo -create "$stage/arm64" "$stage/x86_64" -output "$binary"
    /usr/bin/lipo -create "$stage/events-arm64" "$stage/events-x86_64" -output "$events"
else
    compile_desktop "$(uname -m)" "$binary"
    compile_events "$(uname -m)" "$events"
fi
# Finder can attach custom metadata to a freshly built app in iCloud Drive.
# Remove Finder-only metadata from this new staging bundle before signing.
/usr/bin/xattr -dr com.apple.FinderInfo "$app" 2>/dev/null || true
/usr/bin/xattr -dr com.apple.ResourceFork "$app" 2>/dev/null || true
# Sign nested code before the app that seals it.
/usr/bin/codesign --force --sign - --timestamp=none --identifier local.macscope.events "$events"
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --all-architectures --deep --strict "$app"
if [ -d "$destination" ]; then mv "$destination" "$stage/previous.app"; fi
if ! mv "$app" "$destination"; then
    if [ -d "$stage/previous.app" ]; then mv "$stage/previous.app" "$destination"; fi
    exit 1
fi
printf '%s\n' "$destination"
