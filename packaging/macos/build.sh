#!/bin/bash
# Build unlist.app and a disk image for the Mac this runs on.
#
#   packaging/macos/build.sh
#
# With no signing identity the app is ad-hoc signed: it runs on this Mac, and on another
# Mac only after the owner approves it in System Settings > Privacy & Security. To build
# something that opens normally anywhere, set both of these:
#
#   UNLIST_SIGN_IDENTITY   "Developer ID Application: Sovereign Edge Inc. (TEAMID)"
#   UNLIST_NOTARY_PROFILE  a keychain profile made once with
#                          xcrun notarytool store-credentials
#
# Output: dist/unlist.app and dist/unlist-<version>-<arch>.dmg
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "This builds the Mac app and runs on macOS only." >&2
  exit 1
fi

echo "==> Installing what the build needs"
uv sync --extra app --extra browser --extra desktop --extra extract --group build --quiet

VERSION="$(uv run python -c 'import unlist; print(unlist.__version__)')"
ARCH="$(uname -m)"
WORK="$ROOT/build/macos"
DIST="$ROOT/dist"
APP="$DIST/unlist.app"
DMG="$DIST/unlist-$VERSION-$ARCH.dmg"
rm -rf "$WORK" "$APP" "$DIST/unlist" "$DMG"
mkdir -p "$WORK" "$DIST"

echo "==> Drawing the icon"
ICONSET="$WORK/unlist.iconset"
mkdir -p "$ICONSET"
uv run python "$HERE/make_icon.py" "$WORK/icon-1024.png" >/dev/null
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$WORK/icon-1024.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" "$WORK/icon-1024.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$WORK/unlist.icns"

echo "==> Building unlist.app $VERSION ($ARCH)"
UNLIST_VERSION="$VERSION" UNLIST_ICON="$WORK/unlist.icns" \
  uv run pyinstaller "$HERE/unlist.spec" --noconfirm --log-level WARN \
  --distpath "$DIST" --workpath "$WORK/pyinstaller"
rm -rf "$DIST/unlist"   # the unbundled copy PyInstaller leaves beside the .app

IDENTITY="${UNLIST_SIGN_IDENTITY:-}"
if [[ -n "$IDENTITY" ]]; then
  echo "==> Signing as: $IDENTITY"
  # inside out: every Mach-O file first, then the bundle
  while IFS= read -r -d '' f; do
    if file -b "$f" | grep -q "Mach-O"; then
      codesign --force --timestamp --options runtime \
        --entitlements "$HERE/entitlements.plist" --sign "$IDENTITY" "$f"
    fi
  done < <(find "$APP/Contents" -type f -print0)
  codesign --force --timestamp --options runtime \
    --entitlements "$HERE/entitlements.plist" --sign "$IDENTITY" "$APP"
else
  echo "==> No UNLIST_SIGN_IDENTITY: ad-hoc signing (this Mac only)"
  codesign --force --deep --sign - "$APP"
fi
codesign --verify --deep --strict "$APP"

echo "==> Checking the built app answers"
"$APP/Contents/MacOS/unlist" --version

echo "==> Making the disk image"
STAGE="$WORK/dmg"
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "unlist $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null

if [[ -n "$IDENTITY" ]]; then
  codesign --force --timestamp --sign "$IDENTITY" "$DMG"
  if [[ -n "${UNLIST_NOTARY_PROFILE:-}" ]]; then
    echo "==> Notarising (this waits for Apple)"
    xcrun notarytool submit "$DMG" --keychain-profile "$UNLIST_NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG"
    spctl --assess --type open --context context:primary-signature -v "$DMG"
  else
    echo "    Signed but not notarised: set UNLIST_NOTARY_PROFILE to notarise."
  fi
fi

shasum -a 256 "$DMG" | tee "$DMG.sha256"
echo "==> Done: $DMG"
