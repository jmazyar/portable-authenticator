#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${IOS_CERTIFICATE_BASE64:-}${IOS_CERTIFICATE_PASSWORD:-}${IOS_PROVISIONING_PROFILE_BASE64:-}" ]]; then
  echo 'Apple signing is unconfigured. This run includes the simulator package.'
  exit 0
fi
: "${IOS_CERTIFICATE_BASE64:?Missing Apple signing certificate}"
: "${IOS_CERTIFICATE_PASSWORD?Missing Apple certificate password}"
: "${IOS_PROVISIONING_PROFILE_BASE64:?Missing Apple provisioning profile}"
: "${IOS_EXPORT_METHOD:=app-store-connect}"

umask 077
work=$(mktemp -d "$RUNNER_TEMP/ios-signing.XXXXXX")
keychain="$work/signing.keychain-db"
profile_path=
original_keychains=()
while IFS= read -r line; do
  keychain_path=${line#*\"}
  keychain_path=${keychain_path%\"*}
  original_keychains+=("$keychain_path")
done < <(security list-keychains -d user)

cleanup() {
  security list-keychains -d user -s "${original_keychains[@]}" || true
  security delete-keychain "$keychain" || true
  if [[ -n "$profile_path" ]]; then rm -f -- "$profile_path"; fi
  rm -rf -- "$work"
}
trap cleanup EXIT

printf '%s' "$IOS_CERTIFICATE_BASE64" | base64 -D > "$work/certificate.p12"
printf '%s' "$IOS_PROVISIONING_PROFILE_BASE64" | base64 -D > "$work/profile.mobileprovision"
security cms -D -i "$work/profile.mobileprovision" > "$work/profile.plist"
team=$(/usr/libexec/PlistBuddy -c 'Print :TeamIdentifier:0' "$work/profile.plist")
profile=$(/usr/libexec/PlistBuddy -c 'Print :UUID' "$work/profile.plist")
bundle=$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:application-identifier' "$work/profile.plist")
bundle=${bundle#*.}
if [[ "$bundle" != com.portableauth.portableAuthenticator ]]; then
  echo 'The provisioning profile must match com.portableauth.portableAuthenticator.'
  exit 1
fi

keychain_password=$(openssl rand -hex 24)
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/certificate.p12" -P "$IOS_CERTIFICATE_PASSWORD" -t cert -f pkcs12 -k "$keychain" -T /usr/bin/codesign -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain"
security list-keychains -d user -s "$keychain" "${original_keychains[@]}"
identity=$(security find-identity -v -p codesigning "$keychain" | awk 'NR == 1 {print $2}')
if [[ ! "$identity" =~ ^[[:xdigit:]]{40}$ ]]; then
  echo 'No usable code signing identity in the supplied certificate.'
  exit 1
fi

profiles="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
mkdir -p "$profiles"
profile_path="$profiles/$profile.mobileprovision"
cp "$work/profile.mobileprovision" "$profile_path"

# Set manual signing on Runner's Release configuration without changing plugin targets.
gem install --user-install xcodeproj --version 1.27.0 --no-document
ruby -rxcodeproj - "$team" "$profile" "$identity" <<'RUBY'
project = Xcodeproj::Project.open('ios/Runner.xcodeproj')
runner = project.targets.find { |target| target.name == 'Runner' }
release = runner.build_configurations.find { |configuration| configuration.name == 'Release' }
team, profile, identity = ARGV
release.build_settings.merge!(
  'CODE_SIGN_STYLE' => 'Manual',
  'DEVELOPMENT_TEAM' => team,
  'PROVISIONING_PROFILE_SPECIFIER' => profile,
  'CODE_SIGN_IDENTITY' => identity
)
project.save
RUBY

python3 - "$work/ExportOptions.plist" "$IOS_EXPORT_METHOD" "$team" "$bundle" "$profile" "$identity" <<'PY'
import plistlib
import sys

path, method, team, bundle, profile, identity = sys.argv[1:]
with open(path, 'wb') as output:
    plistlib.dump({
        'method': method,
        'teamID': team,
        'signingStyle': 'manual',
        'signingCertificate': identity,
        'provisioningProfiles': {bundle: profile},
    }, output)
PY

flutter build ipa --release --no-pub --export-options-plist="$work/ExportOptions.plist"
ipas=(build/ios/ipa/*.ipa)
if [[ ${#ipas[@]} -ne 1 || ! -f "${ipas[0]}" ]]; then
  echo 'Expected one exported IPA.'
  exit 1
fi
cp "${ipas[0]}" dist/portable-authenticator-ios.ipa
