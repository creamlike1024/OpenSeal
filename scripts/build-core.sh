#!/bin/sh
# Builds the Go core into android/app/libs/seal.aar with gomobile.
# Needs Go (the version in core/go.mod) and the Android SDK with the NDK
# pinned in android/app/build.gradle.kts (ndkVersion).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)

if [ -z "${ANDROID_HOME:-}" ]; then
	for d in "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
		[ -d "$d" ] && ANDROID_HOME=$d && break
	done
fi
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
NDK_VERSION=$(sed -n 's/^ *ndkVersion = "\(.*\)"/\1/p' "$ROOT/android/app/build.gradle.kts")
: "${ANDROID_NDK_HOME:=$ANDROID_HOME/ndk/$NDK_VERSION}"
if [ ! -d "$ANDROID_NDK_HOME" ]; then
	echo "NDK $NDK_VERSION not found at $ANDROID_NDK_HOME (sdkmanager \"ndk;$NDK_VERSION\")" >&2
	exit 1
fi
# An ANDROID_NDK_HOME set beforehand (CI images set one) must be the pinned
# NDK: another linker lays the library out differently.
NDK_FOUND=$(sed -n 's/^Pkg.Revision *= *//p' "$ANDROID_NDK_HOME/source.properties" | tr -d '\r ')
if [ "$NDK_FOUND" != "$NDK_VERSION" ]; then
	echo "ANDROID_NDK_HOME is NDK $NDK_FOUND, not the pinned $NDK_VERSION: unset it or point it at ndk/$NDK_VERSION" >&2
	exit 1
fi
export ANDROID_HOME ANDROID_NDK_HOME

# gomobile records the core's directory in the library: build from a fixed
# path (a link to this checkout) so the result is the same wherever the
# checkout is. BUILD_LINK changes it; reproducing a build needs the same.
BUILD_LINK=${BUILD_LINK:-/tmp/openseal-build}
ln -sfn "$ROOT" "$BUILD_LINK"
cd "$BUILD_LINK/core"

# Release builds use the module versions in go.mod, not a local go.work:
# a workspace puts this checkout's absolute paths into the library.
export GOWORK=off
# gomobile and gobind at the golang.org/x/mobile version in go.mod.
BIN="$ROOT/core/.bin"
GOBIN="$BIN" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
export PATH="$BIN:$PATH"

TARGETS=${TARGETS:-android/arm64,android/amd64}
mkdir -p "$ROOT/android/app/libs"
# max-page-size: Android 15+ devices with 16 KB pages (required by Google Play).
gomobile bind -target="$TARGETS" -androidapi 26 -javapkg org.openseal.core \
	-trimpath -ldflags="-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384" \
	-o "$ROOT/android/app/libs/seal.aar" ./seal

# The linker writes its own build path into .comment, and the NDK's linker
# for macOS and for Linux are built in different places: drop the section,
# so the library is the same whichever host builds it. Then repack the AAR
# in a fixed order with fixed times.
NDK_BIN=$(ls -d "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin | head -1)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
python3 -I - "$ROOT/android/app/libs/seal.aar" "$TMP" "$NDK_BIN/llvm-objcopy" <<'PY'
import subprocess, sys, zipfile
aar, tmp, objcopy = sys.argv[1:]
with zipfile.ZipFile(aar) as z:
    entries = [(i.filename, z.read(i)) for i in z.infolist() if not i.is_dir()]
out = []
for name, data in entries:
    if name.endswith(".so"):
        path = f"{tmp}/lib.so"
        open(path, "wb").write(data)
        subprocess.run([objcopy, "--remove-section", ".comment", path], check=True)
        data = open(path, "rb").read()
    out.append((name, data))
with zipfile.ZipFile(aar, "w", zipfile.ZIP_DEFLATED) as z:
    for name, data in sorted(out):
        info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        z.writestr(info, data)
PY
echo "built android/app/libs/seal.aar"
