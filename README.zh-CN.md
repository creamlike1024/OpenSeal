# OpenSeal

[English](README.md)

OpenSeal 是一个 Android 上的 OpenPGP 应用（界面支持中文和英文）：加密、解密、签名和验证文件与文本，管理自己和联系人的密钥，通过 USB 或 NFC 使用 OpenPGP 智能卡，并通过 OpenPGP API 为其他应用提供加解密服务。

<p>
<img src="fastlane/metadata/android/zh-CN/images/phoneScreenshots/1.png" width="180" alt="工具">
<img src="fastlane/metadata/android/zh-CN/images/phoneScreenshots/2.png" width="180" alt="密钥详情">
<img src="fastlane/metadata/android/zh-CN/images/phoneScreenshots/3.png" width="180" alt="加密">
<img src="fastlane/metadata/android/zh-CN/images/phoneScreenshots/4.png" width="180" alt="验证">
</p>

## 功能

- **加密与解密**：文件或文本，可以给一个或多个收件人加密，也可以用密码加密。解密时同时验证其中的签名。
- **签名与验证**：明文签名、单独的签名文件、签名并打包。签名无效时说明具体原因（内容被篡改、密钥已吊销或过期、算法不安全）。
- **打开文件**：自动识别文件是加密消息、签名还是密钥，并打开对应的页面。也可以从其他应用分享文件或文本过来。
- **密钥管理**：创建 Curve25519、RSA 或 OpenPGP v6（RFC 9580）密钥；修改有效期和密码；添加、设为主要或吊销用户 ID；生成吊销证书、吊销密钥；导入、导出和备份。
- **在线查找公钥**：按邮箱（Web Key Directory、keys.openpgp.org）或指纹查找，也可以更新已有的公钥。导入前都会让你确认。
- **智能卡**：通过 USB 或 NFC 使用 OpenPGP 智能卡（如 YubiKey）签名和解密，也可以把密钥移到卡上。
- **OpenPGP API**（`org.openintents.openpgp`，与 OpenKeychain 相同）：支持它的应用（如邮件客户端、密码管理器）可以通过 OpenSeal 加密、解密和签名。每个应用第一次使用前都会询问你，也可以随时撤销。
- 与 GnuPG 等 OpenPGP 软件互通。只在查找或更新公钥时联网。

需要 Android 8.0 或更高版本，支持 arm64 和 x86_64。

## 安装

签名的 APK 在 [Releases 页面](https://github.com/creamlike1024/OpenSeal/releases)。F-Droid 版本正在准备中。

发布签名证书的 SHA-256 指纹：

```
b9c6de2ce3d4aee9151e4a278dd40c1714f694622481e6795c415d1d924ceb67
```

每个版本按架构提供安装包：`OpenSeal-X.Y.Z-arm64-v8a.apk`（几乎所有手机都用这个）和 `OpenSeal-X.Y.Z-x86_64.apk`，另有同时包含两者的通用版 `OpenSeal-X.Y.Z.apk`；`SHA256SUMS` 列出了它们的校验值。可以用 Android SDK build-tools 里的 `apksigner verify --print-certs OpenSeal-X.Y.Z-arm64-v8a.apk` 核对下载的 APK。

## 编译

需要：

- Go，版本见 [`core/go.mod`](core/go.mod)
- JDK 21
- Android SDK，以及 [`android/app/build.gradle.kts`](android/app/build.gradle.kts) 里固定的 NDK、build-tools 和 platform 版本（`ndkVersion`、`buildToolsVersion`、`compileSdk`）
- Python 3（用于重新打包 Go 核心库）

```sh
git clone https://github.com/creamlike1024/OpenSeal.git
cd OpenSeal
./scripts/build-core.sh          # 编译 Go 核心，生成 android/app/libs/seal.aar
cd android
./gradlew :app:assembleDebug     # 连着手机时也可以用 :app:installDebug
```

`build-core.sh` 会按 `go.mod` 里的版本安装 gomobile，并使用固定版本的 NDK。SDK 不在默认位置时，请设置 `ANDROID_HOME`。

运行 Go 核心的测试：`cd core && go test ./...`。

要编译签名的 release 版，在 `android/keystore.properties`（已被 git 忽略）里写上 `storeFile`、`storePassword`、`keyAlias` 和 `keyPassword`，然后运行 `./gradlew :app:assembleRelease`。

### 可复现构建

release 版可以复现：同一个提交，无论在 macOS 还是 Linux、放在哪个目录编译，除签名以外的内容都逐字节相同。因此 F-Droid 从源码编译后，可以直接发布开发者签名的 APK。为此，构建固定了 Go、gomobile、NDK 和 build-tools 的版本，从固定路径（`/tmp/openseal-build`）编译 Go 核心，并去掉了原生库里和编译机器有关的信息。

你可以自己验证：从同一个标签编译未签名的 APK，再用 [apksigcopier](https://github.com/obfusk/apksigcopier) 和发布的 APK 对比：

```sh
./scripts/build-core.sh
(cd android && ./gradlew :app:assembleRelease -Pabi=arm64-v8a)
apksigcopier compare OpenSeal-X.Y.Z-arm64-v8a.apk --unsigned android/app/build/outputs/apk/release/app-arm64-v8a-release-unsigned.apk
```

### 发布

推送和 `versionName` 一致的标签 `vX.Y.Z` 后，GitHub Actions 会编译各个 APK、用发布密钥签名并发布，更新说明取自 `fastlane/metadata/android/en-US/changelogs/`。

每个 APK 的版本号是 `build.gradle.kts` 里的 `versionCode` × 10，再加上代表架构的一位数字：通用版 0、arm64-v8a 2、x86_64 4。发布时需要准备 arm64-v8a 和 x86_64 两个版本号对应的 `changelogs/<版本号>.txt`（0.1.1 是 `22.txt` 和 `24.txt`）。

## 目录结构

| 路径 | 内容 |
|---|---|
| `core/engine` | OpenPGP 操作和密钥库（Go，基于 [GopenPGP](https://github.com/ProtonMail/gopenpgp) 和 [go-crypto](https://github.com/creamlike1024/go-crypto)） |
| `core/card` | OpenPGP 智能卡指令 |
| `core/seal` | 供应用调用的接口，用 gomobile 绑定；USB 读卡器通过 [go-ccid](https://github.com/creamlike1024/go-ccid) |
| `android/app` | 应用本身（Kotlin、Compose Multiplatform）：界面在 `commonMain`，Android 集成和 OpenPGP API 服务在 `androidMain` |
| `android/apitest` | 用 adb 驱动的 OpenPGP API 测试客户端 |
| `tools/cardtool` | 在电脑上通过 PC/SC 测试 `core/card` 的小工具 |
| `fastlane/metadata` | 应用商店的介绍和截图 |

如果要同时修改 go-ccid 或 go-crypto，先检出 `third_party` 子模块，再在仓库根目录建一个 Go 工作区（git 和 release 构建都会忽略它）：

```sh
git submodule update --init
go work init ./core ./third_party/go-ccid ./third_party/go-crypto
```

## 翻译

界面文字在 [`android/app/src/commonMain/composeResources/values/strings.xml`](android/app/src/commonMain/composeResources/values/strings.xml)（英文，默认语言）和 `values-zh/strings.xml`（中文）。要添加新语言，把英文文件复制到 `values-<语言>/strings.xml`（例如 `values-de`），翻译各条内容，保留 `%1$s` 这样的占位符。该语言的商店介绍和截图放在 `fastlane/metadata/android/<语言代码>/`。

## 许可证

OpenSeal 是自由软件，以 [GNU 通用公共许可证第 3 版或更新版本](LICENSE) 发布。应用内「关于」页面列出了所包含的第三方组件及其许可证。
