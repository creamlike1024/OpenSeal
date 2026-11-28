#!/bin/sh
# Builds the Go core into android/app/libs/seal.aar with gomobile.
set -eu
cd "$(dirname "$0")/../core"
: "${ANDROID_HOME:=$HOME/Library/Android/sdk}"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
	ANDROID_NDK_HOME=$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)
fi
export ANDROID_HOME ANDROID_NDK_HOME PATH="$PATH:$(go env GOPATH)/bin"
TARGETS=${TARGETS:-android/arm64,android/amd64}
mkdir -p ../android/app/libs
# max-page-size: Android 15+ devices with 16 KB pages (required by Google Play).
gomobile bind -target="$TARGETS" -androidapi 26 -javapkg org.openseal.core \
	-trimpath -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" \
	-o ../android/app/libs/seal.aar ./seal
echo "built android/app/libs/seal.aar"
