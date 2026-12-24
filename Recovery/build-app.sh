#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
MODE="${1:?preview or recovery}"
OUT="${2:-build}"
[[ "$MODE" == "preview" || "$MODE" == "recovery" ]] || exit 2
export OMARCHY_RECOVERY_BUILD="$MODE"

# Validate $OUT, its ancestors, $APP, and pre-existing build outputs BEFORE any write, mkdir, or codesign.
script_dir_x="$(pwd -P && printf x)" || exit 1
script_dir=${script_dir_x%$'\nx'}
if [[ -z "$OUT" || "$OUT" == *$'\n'* ]]; then
  echo 'Recovery output path is invalid' >&2
  exit 1
fi
if [[ "$OUT" == /* ]]; then
  logical_out="$OUT"
else
  logical_out="$script_dir/$OUT"
fi

check_no_non_system_symlinks() {
  local target="$1"
  local cur=""
  local part=""
  local -a parts=()
  IFS='/' read -r -a parts <<< "${target#/}"
  for part in "${parts[@]}"; do
    if [[ -z "$part" || "$part" == "." ]]; then
      continue
    fi
    if [[ "$part" == ".." ]]; then
      echo "Recovery output path must not contain .. segments: $target" >&2
      exit 1
    fi
    cur="$cur/$part"
    if [[ -L "$cur" ]]; then
      case "$cur" in
        /tmp | /var | /etc)
          ;;
        *)
          echo "Recovery build path must not traverse a symbolic link: $cur" >&2
          exit 1
          ;;
      esac
    elif [[ -e "$cur" && ! -d "$cur" ]]; then
      echo "Recovery build directory component is not a directory: $cur" >&2
      exit 1
    fi
  done
}

check_directory_slot() {
  local path="$1"
  if [[ -L "$path" ]]; then
    echo "Recovery build directory must not be a symbolic link: $path" >&2
    exit 1
  fi
  if [[ -e "$path" && ! -d "$path" ]]; then
    echo "Recovery build directory path is not a directory: $path" >&2
    exit 1
  fi
}

check_regular_file_slot() {
  local path="$1"
  if [[ -L "$path" ]]; then
    echo "Recovery build output file must not be a symbolic link: $path" >&2
    exit 1
  fi
  if [[ -e "$path" && ! -f "$path" ]]; then
    echo "Recovery build output path is not a regular file: $path" >&2
    exit 1
  fi
}

check_no_non_system_symlinks "$logical_out"
check_directory_slot "$OUT"
APP="$OUT/Omarchy Installer.app"
logical_app="$logical_out/Omarchy Installer.app"
for dir_slot in \
  "$logical_out" \
  "$logical_app" \
  "$logical_app/Contents" \
  "$logical_app/Contents/MacOS" \
  "$logical_app/Contents/Resources" \
  "$logical_app/Contents/Resources/en.lproj" \
  "$logical_out/checks"; do
  check_directory_slot "$dir_slot"
done
for file_slot in \
  "$logical_app/Contents/Info.plist" \
  "$logical_app/Contents/MacOS/OmarchyRecovery" \
  "$logical_app/Contents/Resources/en.lproj/InfoPlist.strings" \
  "$logical_out/bundle-lookup-check" \
  "$logical_out/omarchy-recovery-app.json"; do
  check_regular_file_slot "$file_slot"
done

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
mkdir -p "$APP/Contents/Resources/en.lproj"
cp Resources/en.lproj/InfoPlist.strings "$APP/Contents/Resources/en.lproj/InfoPlist.strings"
# Build the standalone Recovery target with XcodeBuildMCP before packaging.
if command -v "${XCODEBUILDMCP:-xcodebuildmcp}" >/dev/null 2>&1; then
  "${XCODEBUILDMCP:-xcodebuildmcp}" swift-package build --package-path "$PWD" --configuration release
else
  # Release builders need only Xcode's bundled Swift tools.
  xcrun swift build --package-path "$PWD" --configuration release
fi
./test-all.sh "$OUT/checks"
cp .build/release/OmarchyRecovery "$APP/Contents/MacOS/OmarchyRecovery"
[[ "$("$APP/Contents/MacOS/OmarchyRecovery" --build-mode)" == "$MODE" ]]
# The small Recovery OS may omit frameworks present in a full macOS install.
# Recovery stubs can omit UI and hashing frameworks present in full macOS.
dependencies=$(xcrun otool -L "$APP/Contents/MacOS/OmarchyRecovery")
if [[ $dependencies == *'/SwiftUI.framework/'* ||
      $dependencies == *'/Combine.framework/'* ||
      $dependencies == *'/CryptoKit.framework/'* ||
      $dependencies == *'/CryptoTokenKit.framework/'* ]]; then
  echo 'Recovery executable links a framework unavailable in older Recovery OS' >&2
  exit 1
fi
# The macOS 13.5 stub loads only these Swift libraries. It has no AppKit
# overlay, so calls such as NSSound.beep() stop Recovery from launching.
while read -r lib; do
  case $lib in
    libswiftCore.dylib | libswiftDarwin.dylib | libswiftDispatch.dylib | libswiftObjectiveC.dylib | libswift_Concurrency.dylib) ;;
    *)
      echo "Recovery executable requires $lib, which older Recovery OS lacks" >&2
      exit 1
      ;;
  esac
done < <(printf '%s\n' "$dependencies" | grep '/usr/lib/swift/' | grep -v ', weak)' | sed -E 's#.*/usr/lib/swift/([^ ]+).*#\1#')
if grep -REn '^[[:space:]]*import[[:space:]]+(SwiftUI|Combine|CryptoKit|CryptoTokenKit)' Sources; then
  echo 'Recovery sources import a framework unavailable in older Recovery OS' >&2
  exit 1
fi
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>OmarchyRecovery</string>
<key>CFBundleIdentifier</key><string>org.aurorasilicon.omarchy.recovery.$MODE</string>
<key>OmarchyRecoveryBuildMode</key><string>$MODE</string>
<key>OmarchyRecoveryDataLayout</key><string>external-install-data-v1</string>
<key>OmarchyRecoveryBootModes</key><array><string>raw</string><string>macho-standard</string><string>macho</string></array>
<key>CFBundleName</key><string>Omarchy Installer</string>
<key>CFBundleDisplayName</key><string>Omarchy Installer</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"
xcrun clang -fobjc-arc -Wall -Wextra -Werror -framework Foundation Tests/BundleLookupCheck.m -o "$OUT/bundle-lookup-check"
"$OUT/bundle-lookup-check" "$(cd "$APP" && pwd)"
if [[ "$MODE" == "recovery" ]]; then
  if [[ -L "$OUT" || ! -d "$OUT" || -L "$APP" || ! -d "$APP" ]]; then
    echo 'Recovery app bundle or output directory is missing or a symbolic link' >&2
    exit 1
  fi
  abs_out_dir_x="$(cd -- "$OUT" && pwd -P && printf x)" || exit 1
  abs_out_dir=${abs_out_dir_x%$'\nx'}
  abs_app="$abs_out_dir/Omarchy Installer.app"
  abs_out="$abs_out_dir/omarchy-recovery-app.json"
  if [[ -L "$abs_app" || ! -d "$abs_app" ]]; then
    echo 'Recovery app bundle must not be a symbolic link' >&2
    exit 1
  fi
  check_regular_file_slot "$abs_out"
  if [[ -e "$abs_out" ]]; then
    rm -f -- "$abs_out"
  fi
  build_jobs="${OMARCHY_BUILD_JOBS:-10}"
  xcrun swift run --package-path .. --jobs "$build_jobs" RecoveryAccountQualification \
    --app-inventory "$abs_app" "$abs_out"
  if [[ -L "$abs_out" || ! -f "$abs_out" || ! -s "$abs_out" ]]; then
    echo 'Recovery app inventory output is missing or empty' >&2
    exit 1
  fi
fi
printf 'Built %s\n' "$APP"
