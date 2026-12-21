#!/bin/bash
# Usage: bash scripts/build.sh <output-directory>
# A previous Sillage build in this directory is replaced only after the new
# bundle passes code-signature verification.
set -euo pipefail
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    printf 'Usage: %s <output-directory>\n' "$0" >&2
    exit 2
fi
work="$(cd "$(dirname "$0")/.." && pwd -P)"
source_dir="$work/scope"
assets="${MACSCOPE_RESOURCES:-$source_dir}"
resources=("$work/LICENSE" "$assets/components.py" "$assets/index.html" "$assets/engine.py" "$assets/collector.py"
           "$assets/insights.py" "$assets/triage.py" "$assets/identity.py"
           "$assets/routing.py" "$assets/routes.bin" "$assets/evidence.py" "$assets/casefile.py"
           "$assets/browsers.py" "$assets/popup_site.py" "$assets/traffic.py" "$assets/tabtraffic.py" "$assets/transport.py" "$assets/browserlink.py" "$assets/brave_host" "$assets/trace.py" "$assets/Network-demo.pcapng")
runtime=("$assets/platforms/__init__.py" "$assets/platforms/macos.py" "$assets/platforms/macos_browser.py")
for f in "$source_dir/Sillage.swift" "${resources[@]}" "${runtime[@]}"; do
    [ -s "$f" ] || { printf 'Missing %s\n' "$f" >&2; exit 1; }
done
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
mkdir -p "$app/Contents/"{Resources,MacOS}
cp -X "${resources[@]}" "$app/Contents/Resources/"
mkdir -p "$app/Contents/Resources/platforms" "$app/Contents/Resources/BraveSource"
cp -X "${runtime[@]}" "$app/Contents/Resources/platforms/"
for file in manifest.json worker.js status.html status.js status.css icon16.png icon32.png icon64.png icon128.png regular.ttf sans.ttf OFL.txt; do
    cp -X "$assets/BraveSource/$file" "$app/Contents/Resources/BraveSource/"
done
chmod 755 "$app/Contents/Resources/brave_host"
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
    <key>CFBundleVersion</key><string>19</string>
    <key>CFBundleShortVersionString</key><string>2.13.2</string>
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
/usr/bin/xcrun swiftc -target "$(uname -m)-apple-macos13.0" -swift-version 5 -O \
  -module-cache-path "$CLANG_MODULE_CACHE_PATH" \
  -framework AppKit -framework WebKit -framework UniformTypeIdentifiers \
  "$source_dir/Sillage.swift" -o "$app/Contents/MacOS/Sillage"
# Finder can attach custom metadata to a freshly built app in iCloud Drive.
# Remove Finder-only metadata from this new staging bundle before signing.
/usr/bin/xattr -dr com.apple.FinderInfo "$app" 2>/dev/null || true
/usr/bin/xattr -dr com.apple.ResourceFork "$app" 2>/dev/null || true
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --deep --strict "$app"
if [ -d "$destination" ]; then mv "$destination" "$stage/previous.app"; fi
if ! mv "$app" "$destination"; then
    if [ -d "$stage/previous.app" ]; then mv "$stage/previous.app" "$destination"; fi
    exit 1
fi
printf '%s\n' "$destination"
