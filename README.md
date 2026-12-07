# OpenSeal

[中文说明](README.zh-CN.md)

OpenSeal is an OpenPGP app for Android: encrypt, decrypt, sign and verify files and text, manage your keys and your contacts' keys, use OpenPGP smart cards over USB or NFC, and let other apps use OpenPGP through the OpenPGP API.

The interface is in English and Chinese; translations are welcome (see [Translating](#translating)).

<p>
<img src="fastlane/metadata/android/en-US/images/phoneScreenshots/1.png" width="180" alt="Tools">
<img src="fastlane/metadata/android/en-US/images/phoneScreenshots/2.png" width="180" alt="Key details">
<img src="fastlane/metadata/android/en-US/images/phoneScreenshots/3.png" width="180" alt="Encrypt">
<img src="fastlane/metadata/android/en-US/images/phoneScreenshots/4.png" width="180" alt="Verify">
</p>

## Features

- **Encrypt and decrypt** files and text, to one or more recipients and/or with a password. Signed messages are verified on decryption.
- **Sign and verify**: cleartext, detached and inline signatures. A bad signature says why (tampering, revoked or expired key, weak algorithm).
- **Open File** recognises what a file is (encrypted message, signature, key) and opens the right screen. Files and text shared from other apps work too.
- **Keys**: create Curve25519, RSA or OpenPGP v6 (RFC 9580) keys; change the expiry and passphrase; add, make primary and revoke user IDs; make revocation certificates and revoke keys; import, export and back up.
- **Find keys online** by email (Web Key Directory, keys.openpgp.org) or fingerprint, and update stored keys. Nothing is imported without your confirmation.
- **Smart cards**: OpenPGP cards (such as a YubiKey) over USB or NFC, to sign and decrypt, and to move keys onto a card.
- **OpenPGP API** (`org.openintents.openpgp`, as OpenKeychain provides it): apps that support it, such as mail clients and password managers, can encrypt, decrypt and sign through OpenSeal. Each app is asked about before its first use and can be revoked.
- Works with GnuPG and other OpenPGP software. The app only goes online when you look up or update a public key.

Requires Android 8.0 or later, on arm64 or x86_64.

## Install

Signed APKs are on the [releases page](https://github.com/creamlike1024/OpenSeal/releases). An F-Droid release is on its way.

The release signing certificate's SHA-256 fingerprint is:

```
b9c6de2ce3d4aee9151e4a278dd40c1714f694622481e6795c415d1d924ceb67
```

Each release has an APK per architecture, `OpenSeal-X.Y.Z-arm64-v8a.apk` (almost all phones) and `OpenSeal-X.Y.Z-x86_64.apk`, and a universal `OpenSeal-X.Y.Z.apk` with both; `SHA256SUMS` lists their checksums. You can check a downloaded APK with `apksigner verify --print-certs OpenSeal-X.Y.Z-arm64-v8a.apk` (from the Android SDK build-tools).

## Building

You need:

- Go, the version in [`core/go.mod`](core/go.mod)
- JDK 21
- The Android SDK with the NDK, build-tools and platform pinned in [`android/app/build.gradle.kts`](android/app/build.gradle.kts) (`ndkVersion`, `buildToolsVersion`, `compileSdk`)
- Python 3 (to repack the core library)

```sh
git clone https://github.com/creamlike1024/OpenSeal.git
cd OpenSeal
./scripts/build-core.sh          # the Go core -> android/app/libs/seal.aar
cd android
./gradlew :app:assembleDebug     # or :app:installDebug with a device connected
```

`build-core.sh` installs gomobile at the version in `go.mod` and builds with the pinned NDK; set `ANDROID_HOME` if your SDK is not in the default place.

Run the core's tests with `cd core && go test ./...`.

For a signed release build, create `android/keystore.properties` (it is ignored by git) with `storeFile`, `storePassword`, `keyAlias` and `keyPassword`, then run `./gradlew :app:assembleRelease`.

### Reproducible builds

Release builds are reproducible: the same commit gives the same APK, byte for byte, apart from the signature, on macOS and Linux and in any directory. This lets F-Droid publish the developer-signed APK after building it from source. To keep it so, the build pins Go, gomobile, the NDK and the build-tools, builds the core from a fixed path (`/tmp/openseal-build`), and strips host-specific data from the native library.

To check a release yourself, build the same tag unsigned and compare it with the published APK using [apksigcopier](https://github.com/obfusk/apksigcopier):

```sh
./scripts/build-core.sh
(cd android && ./gradlew :app:assembleRelease -Pabi=arm64-v8a)
apksigcopier compare OpenSeal-X.Y.Z-arm64-v8a.apk --unsigned android/app/build/outputs/apk/release/app-arm64-v8a-release-unsigned.apk
```

### Releases

Pushing a tag `vX.Y.Z` that matches `versionName` makes GitHub Actions build the APKs, sign them with the release key and publish them, with the changelog from `fastlane/metadata/android/en-US/changelogs/`.

Each APK's version code is 10 × `versionCode` (in `build.gradle.kts`) plus a digit for its ABI: 0 universal, 2 arm64-v8a, 4 x86_64. A release needs `changelogs/<code>.txt` for the arm64-v8a and x86_64 codes (for 0.1.1, `22.txt` and `24.txt`).

## Project layout

| Path | What it is |
|---|---|
| `core/engine` | OpenPGP operations and the key store (Go, on [GopenPGP](https://github.com/ProtonMail/gopenpgp) and [go-crypto](https://github.com/creamlike1024/go-crypto)) |
| `core/card` | OpenPGP smart card commands |
| `core/seal` | The interface the app calls, bound with gomobile; USB card readers through [go-ccid](https://github.com/creamlike1024/go-ccid) |
| `android/app` | The app (Kotlin, Compose Multiplatform): screens in `commonMain`, Android integration and the OpenPGP API service in `androidMain` |
| `android/apitest` | A small client of the OpenPGP API, driven with adb, for testing |
| `tools/cardtool` | A desktop tool to try `core/card` against a card through PC/SC |
| `fastlane/metadata` | Store descriptions and screenshots |

To work on the go-ccid or go-crypto forks alongside the app, check out the `third_party` submodules and make a Go workspace at the top (ignored by git, and by release builds):

```sh
git submodule update --init
go work init ./core ./third_party/go-ccid ./third_party/go-crypto
```

## Translating

The interface text is in [`android/app/src/commonMain/composeResources/values/strings.xml`](android/app/src/commonMain/composeResources/values/strings.xml) (English, the default) and `values-zh/strings.xml` (Chinese). To add a language, copy the English file to `values-<language>/strings.xml` (for example `values-de`) and translate the values, keeping placeholders such as `%1$s`. Store descriptions and screenshots for a language go in `fastlane/metadata/android/<locale>/`.

## License

OpenSeal is free software under the [GNU General Public License, version 3 or later](LICENSE). The third-party components it includes and their licenses are listed in the app under About.
