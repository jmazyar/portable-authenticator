# Release Portable Authenticator

The [Build release workflow](../.github/workflows/release.yml) runs formatting, static analysis, and tests before packaging. A run started from a branch in the **Actions** tab produces downloadable workflow artifacts. A version tag also assembles those artifacts and a SHA-256 manifest into a [draft GitHub release](https://github.com/jmazyar/portable-authenticator/releases).

## Cut a release

1. Set the version in `pubspec.yaml`, such as `1.0.0+1`. Increment the number after `+` for subsequent releases so Android and iOS can recognize upgrades.
2. Commit and push the source and workflow. Tag the release commit using the version before the `+`.

   ```sh
   git tag -a v1.0.0 -m "Portable Authenticator v1.0.0"
   git push origin v1.0.0
   ```

3. Open the draft under **Releases**, verify the platform assets, and publish it. A rerun refreshes a draft. Published releases keep their existing files.

## Platform downloads

| Target | GitHub release files |
| --- | --- |
| Windows x64 | Standard ZIP and a portable ZIP. Both include the runtime DLLs. The portable ZIP keeps the vault beside the executable. |
| Linux x64 and ARM64 | One `.tar.gz` bundle per architecture. GTK 3 is required at runtime. |
| macOS Intel and Apple silicon | Universal `.app` in a ZIP. Developer ID signing and notarization are separate from this workflow. |
| Android and APK-compatible Huawei devices | Signed universal APK for direct installation and AAB for store submission. A debug-signed APK with a separate application ID is built when production signing is unconfigured. |
| iOS Simulator | ZIP containing the simulator app |
| iPhone and iPad | Signed IPA when Apple signing is configured. The provisioning profile and export method determine where it can be installed. |

Huawei devices that accept APKs can use the Android build. Native HarmonyOS NEXT requires a signed HarmonyOS package, an OpenHarmony-enabled Flutter SDK, DevEco tooling, and HarmonyOS-compatible plugins. This workflow currently packages Huawei devices through the Android build. A maintainer can attach a separately built and signed HarmonyOS `.hap` or `.app` to the draft when a native port is available. If adding a file manually, update its checksum in `SHA256SUMS.txt` as part of the same draft. [Huawei APK support](https://consumer.huawei.com/ph/support/content/en-us00448892/), [Flutter for OpenHarmony](https://gitcode.com/CPF-Flutter/flutter_flutter)

## Android signing

Add these [repository Actions secrets](https://docs.github.com/actions/security-guides/using-secrets-in-github-actions) before building the production APK and Android App Bundle.

| Secret | Value |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Base64 of the release keystore file |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_ALIAS` | Release key alias |
| `ANDROID_KEY_PASSWORD` | Release key password |

Use the same signing key across releases intended to upgrade direct APK installations. When signing is unconfigured, each hosted runner generates a debug key for that build, so preview upgrades across runs may require uninstalling the previous preview. Export the vault before uninstalling.

## iOS signing

The workflow creates the simulator package even without signing credentials. For an IPA, configure these [repository Actions secrets](https://docs.github.com/actions/security-guides/using-secrets-in-github-actions) and use a provisioning profile for `com.portableauth.portableAuthenticator`.

| Secret | Value |
| --- | --- |
| `IOS_CERTIFICATE_BASE64` | Base64 of a signing certificate and private key exported as a PKCS#12 file |
| `IOS_CERTIFICATE_PASSWORD` | PKCS#12 password |
| `IOS_PROVISIONING_PROFILE_BASE64` | Base64 of the matching `.mobileprovision` file |

Set the Actions repository variable `IOS_EXPORT_METHOD` for the provisioning profile you use. The default `app-store-connect` IPA is for App Store Connect and TestFlight. The `release-testing` export method requires a matching Ad Hoc profile with registered devices. Uploading to a store or distributing via TestFlight is a separate step.
