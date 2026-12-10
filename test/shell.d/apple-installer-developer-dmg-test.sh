#!/bin/bash

set -euo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/base-test.sh"
source "$ROOT/Packaging/identity.conf"

script=$ROOT/Packaging/build-developer-dmg.sh
test_tmp=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$test_tmp"' EXIT
export TMPDIR=$test_tmp/tmp
mkdir "$TMPDIR"
team=QA0TEST000
openssl=$(cd "$ROOT/scripts" && python3 -B -c 'import catalog_release; print(catalog_release.find_openssl())') ||
  fail "OpenSSL 3 is available for the catalog signature fixture"

release_snapshot() {
  (cd "$ROOT/Packaging/release" && find . -type f -not -path '*/__pycache__/*' -print0 | LC_ALL=C sort -z |
    xargs -0 shasum -a 256)
}
release_before=$(release_snapshot)
! grep -rqE 'developer_dmg|build-developer-dmg' "$ROOT/Packaging/release" ||
  fail "the public release scripts do not call the developer image tool"
! grep -qE 'notarytool|stapler|altool|gh release|curl|rclone|wrangler|aws s3|"--sign"|"--force"|"-s"' \
  "$ROOT/Packaging/developer_dmg.py" "$ROOT/Packaging/build-developer-dmg.sh" ||
  fail "the developer image tool has no signing, notarizing or publishing step"
pass "the developer image tool is separate from the public release path and never signs or publishes"

if (( EUID == 0 )); then
  pass "running as root, which the developer image tool refuses; skipping its run checks"
  exit 0
fi

stubs=$test_tmp/stubs
mkdir "$stubs"
export TOOL_LOG=$test_tmp/tools.log
: >"$TOOL_LOG"

cat >"$stubs/codesign" <<'STUB'
#!/bin/bash
printf 'codesign %s\n' "$*" >>"$TOOL_LOG"
target=${!#}
signature=$target/Contents/_CodeSignature/stub-signature
# A signing call is refused first, whether or not the target is signed yet.
case " $* " in
  *" --sign "*|*" --force "*|*" --remove-signature "*)
    echo "stub codesign: the developer image must never sign" >&2
    exit 99 ;;
esac
if [[ ! -f $signature ]]; then
  echo "$target: code object is not signed at all" >&2
  exit 1
fi
source "$signature" || exit 1
case " $* " in
  *" --verify "*)
    if [[ ${invalid:-0} != 0 ]]; then
      echo "$target: invalid signature (code or signature have been modified)" >&2
      exit 1
    fi
    for argument in "$@"; do
      case $argument in
        -R=*)
          requirement=${argument#-R=}
          if [[ $kind == adhoc ]]; then
            expected="identifier \"$identifier\""
          else
            expected="anchor apple generic and identifier \"$identifier\" and certificate leaf[subject.OU] = \"$team\""
          fi
          if [[ $requirement != "$expected" ]]; then
            echo "$target: does not satisfy its designated Requirement" >&2
            exit 3
          fi ;;
      esac
    done
    exit 0 ;;
  *" --requirements "*)
    echo "Executable=$target/Contents/MacOS/app" >&2
    if [[ $kind == adhoc ]]; then
      echo "# designated => cdhash H\"$cdhash\""
    else
      echo "designated => anchor apple generic and identifier \"$identifier\" and certificate leaf[subject.OU] = \"$team\""
    fi ;;
  *" --display "*)
    {
      echo "Executable=$target/Contents/MacOS/app"
      echo "Identifier=$identifier"
      echo "Format=app bundle with Mach-O thin (arm64)"
      echo "CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+7 location=embedded"
      echo "CDHash=$cdhash"
      if [[ $kind == adhoc ]]; then
        echo "Signature=adhoc"
        echo "TeamIdentifier=not set"
      else
        echo "Signature size=9000"
        echo "Authority=Apple Development: Stub Developer (STUB000000)"
        echo "Authority=Apple Worldwide Developer Relations Certification Authority"
        echo "Authority=Apple Root CA"
        echo "TeamIdentifier=$team"
      fi
    } >&2 ;;
esac
STUB

cat >"$stubs/hdiutil" <<'STUB'
#!/bin/bash
printf 'hdiutil %s\n' "$*" >>"$TOOL_LOG"
verb=$1
shift
case $verb in
  create)
    source=""
    while (( $# > 1 )); do
      [[ $1 != -srcfolder ]] || source=$2
      shift
    done
    tar -C "$source" -cf "$1" . ;;
  verify)
    tar -tf "$1" >/dev/null ;;
  attach)
    mountpoint=""
    for flag in -readonly -nobrowse -noautoopen; do
      [[ " $* " == *" $flag "* ]] || { echo "stub hdiutil: attach without $flag" >&2; exit 2; }
    done
    while (( $# > 1 )); do
      [[ $1 != -mountpoint ]] || mountpoint=$2
      shift
    done
    tar -C "$mountpoint" -xf "$1" || exit 1
    if [[ -n ${STUB_HDIUTIL_TAMPER:-} ]]; then
      for signature in "$mountpoint"/*.app/Contents/_CodeSignature/stub-signature; do
        chmod u+w "$signature" || exit 1
        sed -i.bak "s/^cdhash=.*/cdhash=$STUB_HDIUTIL_TAMPER/" "$signature" || exit 1
        rm -f "$signature.bak"
      done
    fi ;;
  detach)
    # STUB_HDIUTIL_DETACH_FAIL: "busy" fails every detach but -force; "always"
    # fails them all. A failed detach leaves the volume's files in place.
    if [[ ${STUB_HDIUTIL_DETACH_FAIL:-} == always || ( ${STUB_HDIUTIL_DETACH_FAIL:-} == busy && $1 != -force ) ]]; then
      echo "hdiutil: couldn't unmount: Resource busy" >&2
      exit 16
    fi
    find "${!#}" -mindepth 1 -delete ;;
  *)
    exit 1 ;;
esac
STUB

cat >"$stubs/ditto" <<'STUB'
#!/bin/bash
printf 'ditto %s\n' "$*" >>"$TOOL_LOG"
cp -pPR "$1" "$2"
STUB
chmod +x "$stubs"/*
export OMARCHY_DEVELOPER_DMG_CODESIGN=$stubs/codesign
export OMARCHY_DEVELOPER_DMG_HDIUTIL=$stubs/hdiutil
export OMARCHY_DEVELOPER_DMG_DITTO=$stubs/ditto

keys=$test_tmp/keys
mkdir "$keys"
"$openssl" genpkey -algorithm ed25519 -out "$keys/catalog.pem" 2>/dev/null
"$openssl" pkey -in "$keys/catalog.pem" -pubout -outform DER | tail -c 32 >"$keys/trust-root.ed25519.pub"

engine_name=installer-v0.0.0-fixture.tar.gz
printf 'fixture engine\n' >"$test_tmp/$engine_name"
export OMARCHY_DEVELOPER_DMG_SOURCE_LOCK=$test_tmp/source-lock.json
python3 - "$test_tmp/$engine_name" "$OMARCHY_DEVELOPER_DMG_SOURCE_LOCK" <<'PY'
import hashlib, json, sys
from pathlib import Path
engine, lock = map(Path, sys.argv[1:])
json.dump({
    "downstream_overlay": {"version": "v0.0.0-fixture"},
    "upstream_installer": {"tag": "v0.0.0", "commit": "0" * 40},
    "validation_artifact": {"filename": engine.name, "sha256": hashlib.sha256(engine.read_bytes()).hexdigest(),
                            "size_bytes": engine.stat().st_size},
}, lock.open("w"))
PY

make_app() {
  local directory=$1 kind=$2 app descriptor_flags=()
  app=$directory/$INSTALLER_APP_NAME.app
  mkdir -p "$app/Contents/MacOS" "$app/Contents/_CodeSignature" \
    "$app/Contents/Resources/Release" "$app/Contents/Resources/Engine/artifacts"
  printf 'binary\n' >"$app/Contents/MacOS/app"
  python3 - "$app/Contents/Info.plist" "$INSTALLER_APP_IDENTIFIER" <<'PY'
import plistlib, sys
plistlib.dump({"CFBundleIdentifier": sys.argv[2], "CFBundleShortVersionString": "2.1.0",
               "CFBundleVersion": "2611231200", "OmarchyDeveloperBuild": True}, open(sys.argv[1], "wb"))
PY
  local release=$app/Contents/Resources/Release
  cp "$keys/trust-root.ed25519.pub" "$release/trust-root.ed25519.pub"
  [[ $kind != adhoc ]] || descriptor_flags=(--adhoc)
  OMARCHY_TEAM_ID=$team bash "$ROOT/scripts/make-release-descriptor" \
    --public-key "$release/trust-root.ed25519.pub" --output "$release/release.json" \
    ${descriptor_flags[@]+"${descriptor_flags[@]}"} >/dev/null
  printf '{"schemaVersion": 4, "models": []}\n' >"$release/catalog.json"
  "$openssl" pkeyutl -sign -inkey "$keys/catalog.pem" -rawin -in "$release/catalog.json" -out "$release/catalog.json.sig"
  cp "$test_tmp/$engine_name" "$app/Contents/Resources/Engine/artifacts/$engine_name"
  {
    echo "kind=$kind"
    echo "identifier=$INSTALLER_APP_IDENTIFIER"
    echo "cdhash=$(printf '%s' "$directory" | shasum -a 256 | cut -c1-40)"
    echo "team=$team"
  } >"$app/Contents/_CodeSignature/stub-signature"
  printf '%s\n' "$app"
}

plist_set() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, plistlib, sys
path, key, value = sys.argv[1:]
document = plistlib.load(open(path, "rb"))
if value == "<delete>":
    document.pop(key, None)
else:
    document[key] = json.loads(value)
plistlib.dump(document, open(path, "wb"))
PY
}

manifest_set() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
path, dotted, value = sys.argv[1:]
document = json.load(open(path))
*parents, key = dotted.split(".")
node = document
for parent in parents:
    node = node[parent]
node[key] = json.loads(value)
json.dump(document, open(path, "w"), indent=2, sort_keys=True)
PY
}

manifest_get() {
  python3 -c 'import json, sys
node = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    node = node[key]
print(json.dumps(node) if not isinstance(node, str) else node)' "$1" "$2"
}

refuse() {
  local description=$1 expected=$2 output
  shift 2
  if output=$("$@" 2>&1); then
    fail "$description" "$output"
  fi
  [[ $output == *"$expected"* ]] || fail "$description" "$output"
  pass "$description"
}

mount_balance() {
  local attaches detaches
  attaches=$(grep -c '^hdiutil attach ' "$TOOL_LOG" || true)
  detaches=$(grep -c '^hdiutil detach ' "$TOOL_LOG" || true)
  (( attaches > 0 && attaches == detaches )) || fail "$1" "attach $attaches, detach $detaches"
  ! ls -d "$TMPDIR"/omarchy-developer-dmg-mount.* >/dev/null 2>&1 || fail "$1" "a mount point was left behind"
}

dmg_stem="$INSTALLER_FILE_STEM-2.1.0-2611231200"

mkdir "$test_tmp/signed"
app=$(make_app "$test_tmp/signed" identity)
printf '{"payload_zip_sha256": "%s", "omarchy_desktop_commit": "fixture"}\n' "$(printf 'p' | shasum -a 256 | cut -c1-64)" \
  >"$test_tmp/provenance.json"
out=$test_tmp/out
"$script" build --app "$app" --output "$out" --provenance "$test_tmp/provenance.json" >"$test_tmp/build.log" 2>&1 ||
  fail "a signed developer app builds a developer image" "$(cat "$test_tmp/build.log")"
dmg=$out/$dmg_stem-Developer.dmg
manifest=$dmg.manifest.json
[[ -f $dmg && -f $manifest ]] || fail "the image and its manifest are named as a developer build" "$(ls "$out")"
[[ $(find "$out" -mindepth 1 | wc -l) -eq 3 ]] || fail "only the image, manifest and provenance copy are left" "$(ls -A "$out")"
grep -q "not for publication" "$test_tmp/build.log" || fail "the build says it is not for publication"
pass "a signed developer app builds $dmg_stem-Developer.dmg with a manifest"

! grep -Eq '^codesign .*(--sign|--force)' "$TOOL_LOG" || fail "nothing is signed or re-signed" "$(cat "$TOOL_LOG")"
grep -q "^ditto $app " "$TOOL_LOG" || fail "the app is copied with ditto" "$(cat "$TOOL_LOG")"
grep -q -- '-fs HFS+ -format UDZO' "$TOOL_LOG" || fail "the image is a UDZO HFS+ image" "$(cat "$TOOL_LOG")"
grep -q -- "-volname $INSTALLER_APP_NAME Developer " "$TOOL_LOG" || fail "the volume is named as a developer image"
grep -q '^hdiutil verify ' "$TOOL_LOG" || fail "the image is checked with hdiutil verify"
grep -q "^codesign --verify --deep --strict .*/omarchy-developer-dmg-mount\." "$TOOL_LOG" ||
  fail "the app inside the mounted image is verified" "$(cat "$TOOL_LOG")"
mount_balance "every read-only mount is detached and its mount point removed"
pass "the app is copied with ditto, never signed, and checked inside the read-only image"

python3 - "$manifest" "$dmg" "$test_tmp/provenance.json" "$INSTALLER_APP_IDENTIFIER" "$team" \
  "$app/Contents/Resources/Release" "$OMARCHY_DEVELOPER_DMG_SOURCE_LOCK" <<'PY' || fail "the manifest records the image, app, signature, catalog, engine and provenance"
import hashlib, json, sys
from pathlib import Path
manifest, dmg, provenance, identifier, team, release, lock = sys.argv[1:]
m = json.load(open(manifest))
sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
assert m["developer"] is True and m["publication"] == "not-for-publication", m
assert m["notarized"] is False and m["stapled"] is False and m["dmg"]["signed"] is False
assert m["dmg"]["sha256"] == sha(dmg) and m["dmg"]["size_bytes"] == Path(dmg).stat().st_size
assert m["dmg"]["file_name"] == Path(dmg).name
assert m["app"]["bundle_identifier"] == identifier and m["app"]["version"] == "2.1.0" and m["app"]["build"] == "2611231200"
assert m["app"]["developer_build"] is True
s = m["signature"]
assert s["kind"] == "identity" and s["team_identifier"] == team and len(s["cdhash"]) == 40
assert s["authorities"][0].startswith("Apple Development: ") and s["designated_requirement"].endswith(f'"{team}"')
r = m["release"]
assert r["catalog_sha256"] == sha(f"{release}/catalog.json") and r["catalog_signature_verified"] is True
assert r["trust_root_fingerprint"] == "sha256:" + sha(f"{release}/trust-root.ed25519.pub")
assert r["release_json_sha256"] == sha(f"{release}/release.json")
pin = json.load(open(lock))["validation_artifact"]
e = m["engine"]
assert e["validation_artifact"] == {"file_name": pin["filename"], "sha256": pin["sha256"], "size_bytes": pin["size_bytes"]}
assert e["source_lock_sha256"] == sha(lock) and e["bundled_artifacts"] == [e["validation_artifact"]]
p = m["provenance"]
assert p["sha256"] == sha(provenance) and p["size_bytes"] == Path(provenance).stat().st_size
assert Path(dmg + ".provenance.json").read_bytes() == Path(provenance).read_bytes()
assert len(m["tool"]["source_commit"] or "0" * 40) == 40
assert m["label"].startswith("Developer build for local testing") and "not for publication" in m["label"]
assert set(m["tool"]["tool_paths"]) == {"codesign", "hdiutil", "ditto"}
PY
pass "the manifest records the image, app, signature, catalog, engine and provenance verbatim"

"$script" verify --dmg "$dmg" >"$test_tmp/verify.log" 2>&1 ||
  fail "an untouched developer image verifies" "$(cat "$test_tmp/verify.log")"
grep -q "verified $dmg_stem-Developer.dmg" "$test_tmp/verify.log" || fail "verify names what it checked"
mount_balance "verify detaches its read-only mount"
pass "an untouched developer image verifies against its manifest"

refuse "an existing image is never overwritten" "refusing to overwrite" \
  "$script" build --app "$app" --output "$out" --provenance "$test_tmp/provenance.json"

refuse "a missing app is refused" "missing or not a real bundle" \
  "$script" build --app "$test_tmp/nowhere/$INSTALLER_APP_NAME.app" --output "$test_tmp/none"

mkdir "$test_tmp/public"
public=$(make_app "$test_tmp/public" identity)
plist_set "$public/Contents/Info.plist" OmarchyDeveloperBuild '<delete>'
refuse "a public app (no developer marker) is refused" "not an explicit developer build" \
  "$script" build --app "$public" --output "$test_tmp/none"
plist_set "$public/Contents/Info.plist" OmarchyDeveloperBuild '"true"'
refuse "a developer marker that is not a boolean is refused" "not an explicit developer build" \
  "$script" build --app "$public" --output "$test_tmp/none"

mkdir "$test_tmp/unsigned"
unsigned=$(make_app "$test_tmp/unsigned" identity)
rm "$unsigned/Contents/_CodeSignature/stub-signature"
refuse "an unsigned app is refused" "signature does not verify" \
  "$script" build --app "$unsigned" --output "$test_tmp/none"

mkdir "$test_tmp/invalid"
invalid=$(make_app "$test_tmp/invalid" identity)
echo "invalid=1" >>"$invalid/Contents/_CodeSignature/stub-signature"
refuse "an app with an invalid signature is refused" "signature does not verify" \
  "$script" build --app "$invalid" --output "$test_tmp/none"

mkdir "$test_tmp/adhoc"
adhoc=$(make_app "$test_tmp/adhoc" adhoc)
refuse "an ad hoc app is refused without --allow-adhoc" "pass --allow-adhoc" \
  "$script" build --app "$adhoc" --output "$test_tmp/none"

mkdir "$test_tmp/mixed"
mixed=$(make_app "$test_tmp/mixed" adhoc)
sed -i.bak 's/^kind=adhoc/kind=identity/' "$mixed/Contents/_CodeSignature/stub-signature"
refuse "a release descriptor for another signature is refused" "helper requirement does not match" \
  "$script" build --app "$mixed" --output "$test_tmp/none"

mkdir "$test_tmp/root"
root_mismatch=$(make_app "$test_tmp/root" identity)
"$openssl" genpkey -algorithm ed25519 -outform DER 2>/dev/null | tail -c 32 \
  >"$root_mismatch/Contents/Resources/Release/trust-root.ed25519.pub"
refuse "a trust root the release descriptor does not pin is refused" "fingerprint does not match" \
  "$script" build --app "$root_mismatch" --output "$test_tmp/none"

mkdir "$test_tmp/catalog"
catalog=$(make_app "$test_tmp/catalog" identity)
printf '{"schemaVersion": 4, "models": [1]}\n' >"$catalog/Contents/Resources/Release/catalog.json"
refuse "a catalog its signature does not cover is refused" "does not verify with the bundled trust root" \
  "$script" build --app "$catalog" --output "$test_tmp/none"
rm "$catalog/Contents/Resources/Release/catalog.json" "$catalog/Contents/Resources/Release/catalog.json.sig"
refuse "an app without its sealed developer catalog is refused" "sealed developer catalog is missing" \
  "$script" build --app "$catalog" --output "$test_tmp/none"

mkdir "$test_tmp/engine"
engine=$(make_app "$test_tmp/engine" identity)
printf 'other engine\n' >"$engine/Contents/Resources/Engine/artifacts/$engine_name"
refuse "an app without the engine the source lock pins is refused" "does not bundle the inspection engine" \
  "$script" build --app "$engine" --output "$test_tmp/none"

for flag in OmarchyPrivatePlainTest OmarchyPrivateLimineTest; do
  mkdir "$test_tmp/$flag"
  private=$(make_app "$test_tmp/$flag" identity)
  plist_set "$private/Contents/Info.plist" "$flag" false
  refuse "an app carrying the private test profile flag $flag is refused, whatever its value" \
    "carries the private test profile $flag" "$script" build --app "$private" --output "$test_tmp/none"
done

mkdir "$test_tmp/bundle-id"
bundle_id=$(make_app "$test_tmp/bundle-id" identity)
plist_set "$bundle_id/Contents/Info.plist" CFBundleIdentifier '"org.example.other"'
refuse "an app with another bundle identifier is refused" "unexpected app bundle identifier" \
  "$script" build --app "$bundle_id" --output "$test_tmp/none"

mkdir "$test_tmp/signing-id"
signing_id=$(make_app "$test_tmp/signing-id" identity)
sed -i.bak 's/^identifier=.*/identifier=org.example.other/' "$signing_id/Contents/_CodeSignature/stub-signature"
refuse "an app signed under another identifier is refused" "signed under another identifier" \
  "$script" build --app "$signing_id" --output "$test_tmp/none"

mkdir "$test_tmp/symlinked"
ln -s "$app" "$test_tmp/symlinked/$INSTALLER_APP_NAME.app"
refuse "a symbolic link to an app is refused" "missing or not a real bundle" \
  "$script" build --app "$test_tmp/symlinked/$INSTALLER_APP_NAME.app" --output "$test_tmp/none"

printf 'not json' >"$test_tmp/provenance.txt"
refuse "a provenance file that is not JSON is refused" "provenance file is not JSON" \
  "$script" build --app "$app" --output "$test_tmp/none" --provenance "$test_tmp/provenance.txt"
[[ ! -e $test_tmp/none ]] || fail "a refused build writes nothing" "$(ls -A "$test_tmp/none")"
pass "refused builds write nothing"

: >"$TOOL_LOG"
refuse "a build whose mounted app differs from the source fails" "differs from the source app: signature differs (cdhash)" \
  env STUB_HDIUTIL_TAMPER=ffffffffffffffffffffffffffffffffffffffff "$script" build --app "$app" --output "$test_tmp/tampered"
[[ -z $(find "$test_tmp/tampered" -mindepth 1 -not -name '.*' 2>/dev/null) ]] ||
  fail "a failed build leaves no image" "$(ls -A "$test_tmp/tampered")"
[[ -z $(find "$test_tmp/tampered" -mindepth 1 2>/dev/null) ]] || fail "a failed build removes its work directory"
mount_balance "a failed check still detaches the image"

"$script" build --app "$adhoc" --output "$test_tmp/adhoc-out" --allow-adhoc >"$test_tmp/adhoc.log" 2>&1 ||
  fail "an ad hoc developer app builds with --allow-adhoc" "$(cat "$test_tmp/adhoc.log")"
adhoc_dmg=$test_tmp/adhoc-out/$dmg_stem-Developer-AdHoc.dmg
[[ -f $adhoc_dmg ]] || fail "an ad hoc image says so in its name" "$(ls "$test_tmp/adhoc-out")"
grep -q "ad hoc signed developer app" "$test_tmp/adhoc.log" || fail "an ad hoc build is never called signed"
[[ $(manifest_get "$adhoc_dmg.manifest.json" signature.kind) == adhoc ]] || fail "the manifest records an ad hoc signature"
[[ $(manifest_get "$adhoc_dmg.manifest.json" signature.team_identifier) == null ]] || fail "an ad hoc manifest names no team"
[[ $(manifest_get "$adhoc_dmg.manifest.json" provenance) == null ]] || fail "no provenance is invented"
[[ $(manifest_get "$adhoc_dmg.manifest.json" label) == "Ad hoc signed developer build (no signing identity"* ]] ||
  fail "an ad hoc manifest's label says it is ad hoc"
[[ $(manifest_get "$adhoc_dmg.manifest.json" signature.authorities) == "[]" ]] || fail "an ad hoc manifest names no authority"
pass "an ad hoc developer app needs --allow-adhoc and is labelled ad hoc"
refuse "an ad hoc image does not verify without --allow-adhoc" "pass --allow-adhoc" \
  "$script" verify --dmg "$adhoc_dmg"
"$script" verify --dmg "$adhoc_dmg" --allow-adhoc >/dev/null 2>&1 || fail "an ad hoc image verifies with --allow-adhoc"
pass "an ad hoc image verifies only with --allow-adhoc"
refuse "a provenance file the manifest does not record is refused" "records no provenance" \
  "$script" verify --dmg "$adhoc_dmg" --allow-adhoc --provenance "$test_tmp/provenance.json"
mkdir "$test_tmp/adhoc-label"
cp "$adhoc_dmg" "$adhoc_dmg.manifest.json" "$test_tmp/adhoc-label/"
adhoc_copy=$test_tmp/adhoc-label/${adhoc_dmg##*/}
manifest_set "$adhoc_copy.manifest.json" label "\"$(manifest_get "$manifest" label)\""
refuse "an ad hoc manifest relabelled as identity signed fails" "not describe an unpublished developer image" \
  "$script" verify --dmg "$adhoc_copy" --allow-adhoc

copy_set() {
  local directory=$test_tmp/$1
  mkdir "$directory"
  cp "$dmg" "$manifest" "$dmg.provenance.json" "$directory/"
  printf '%s\n' "$directory/${dmg##*/}"
}

copy=$(copy_set manifest-version)
manifest_set "$copy.manifest.json" app.version '"2.1.1"'
refuse "a manifest whose app version was changed fails" "differs from the manifest: app differs (version)" \
  "$script" verify --dmg "$copy"

copy=$(copy_set manifest-cdhash)
manifest_set "$copy.manifest.json" signature.cdhash '"0000000000000000000000000000000000000000"'
refuse "a manifest whose cdhash was changed fails" "signature differs (cdhash)" \
  "$script" verify --dmg "$copy"

copy=$(copy_set manifest-catalog)
manifest_set "$copy.manifest.json" release.catalog_sha256 "\"$(printf 'x' | shasum -a 256 | cut -c1-64)\""
refuse "a manifest whose catalog digest was changed fails" "release differs (catalog_sha256)" \
  "$script" verify --dmg "$copy"

copy=$(copy_set manifest-public)
manifest_set "$copy.manifest.json" developer false
refuse "a manifest that no longer says developer fails" "not describe an unpublished developer image" \
  "$script" verify --dmg "$copy"

copy=$(copy_set manifest-extra)
manifest_set "$copy.manifest.json" published true
refuse "a manifest with extra fields fails" "schema's fields" "$script" verify --dmg "$copy"

copy=$(copy_set manifest-engine)
manifest_set "$copy.manifest.json" engine.bundled_artifacts '[]'
refuse "a manifest with other engine artifacts fails" "engine artifacts the manifest does not record" \
  "$script" verify --dmg "$copy"

copy=$(copy_set dmg-bytes)
printf 'x' >>"$copy"
refuse "an image whose bytes changed fails" "size differs" "$script" verify --dmg "$copy"
copy=$(copy_set dmg-same-size)
python3 -c 'import sys; p = sys.argv[1]; d = bytearray(open(p, "rb").read()); d[-1] ^= 1; open(p, "wb").write(d)' "$copy"
refuse "an image with the same size but other bytes fails" "SHA-256 differs" "$script" verify --dmg "$copy"

copy=$(copy_set provenance)
printf ' ' >>"$copy.provenance.json"
refuse "a changed provenance file fails" "provenance file differs" "$script" verify --dmg "$copy"
copy=$(copy_set provenance-missing)
rm "$copy.provenance.json"
refuse "a missing provenance file fails" "provenance file is missing" "$script" verify --dmg "$copy"

copy=$(copy_set inner-signature)
unpacked=$test_tmp/unpacked
mkdir "$unpacked"
tar -C "$unpacked" -xf "$copy"
signature_file="$unpacked/$INSTALLER_APP_NAME.app/Contents/_CodeSignature/stub-signature"
sed -i.bak 's/^cdhash=.*/cdhash=1111111111111111111111111111111111111111/' "$signature_file"
rm "$signature_file.bak"
tar -C "$unpacked" -cf "$copy" .
manifest_set "$copy.manifest.json" dmg.sha256 "\"$(shasum -a 256 "$copy" | cut -c1-64)\""
manifest_set "$copy.manifest.json" dmg.size_bytes "$(wc -c <"$copy" | tr -d ' ')"
refuse "an image whose app signature changed fails even with a matching image digest" "signature differs (cdhash)" \
  "$script" verify --dmg "$copy"

repack() {
  local copy=$1 unpacked
  shift
  unpacked=$(mktemp -d "$test_tmp/unpacked.XXXXXX")
  tar -C "$unpacked" -xf "$copy"
  (cd "$unpacked" && "$@")
  tar -C "$unpacked" -cf "$copy" .
  manifest_set "$copy.manifest.json" dmg.sha256 "\"$(shasum -a 256 "$copy" | cut -c1-64)\""
  manifest_set "$copy.manifest.json" dmg.size_bytes "$(wc -c <"$copy" | tr -d ' ')"
}

copy=$(copy_set volume-extra)
repack "$copy" touch extra
refuse "an image holding anything beside the app and the Applications link fails" "must hold exactly" \
  "$script" verify --dmg "$copy"

copy=$(copy_set volume-link)
repack "$copy" ln -sfn /tmp Applications
refuse "an image whose Applications link points elsewhere fails" "not a link to /Applications" \
  "$script" verify --dmg "$copy"

copy=$(copy_set volume-folder)
repack "$copy" sh -c 'rm Applications && mkdir Applications'
refuse "an image whose Applications entry is a folder fails" "not a link to /Applications" \
  "$script" verify --dmg "$copy"

copy=$(copy_set renamed)
mv "$copy" "${copy%.dmg}-copy.dmg"
refuse "an image under another name than its manifest records fails" "names another image" \
  "$script" verify --dmg "${copy%.dmg}-copy.dmg" --manifest "$copy.manifest.json"
mount_balance "every verify mount is detached, failures included"

: >"$TOOL_LOG"
STUB_HDIUTIL_DETACH_FAIL=busy "$script" verify --dmg "$dmg" >"$test_tmp/busy.log" 2>&1 ||
  fail "a volume that detaches only when forced still verifies" "$(cat "$test_tmp/busy.log")"
[[ $(grep -c '^hdiutil detach /' "$TOOL_LOG") -eq 3 && $(grep -c '^hdiutil detach -force /' "$TOOL_LOG") -eq 1 ]] ||
  fail "a busy volume is detached three times, then forced" "$(cat "$TOOL_LOG")"
! ls -d "$TMPDIR"/omarchy-developer-dmg-mount.* >/dev/null 2>&1 || fail "a forced detach removes its mount point"
pass "a busy volume is retried, then force-detached"
: >"$TOOL_LOG"
refuse "a volume that cannot be detached even by force is refused" "could not detach" \
  env STUB_HDIUTIL_DETACH_FAIL=always "$script" verify --dmg "$dmg"
grep -q '^hdiutil detach -force /' "$TOOL_LOG" || fail "the refusal comes after a forced detach" "$(cat "$TOOL_LOG")"
rm -rf "$TMPDIR"/omarchy-developer-dmg-mount.*

[[ $(release_snapshot) == "$release_before" ]] || fail "Packaging/release is unchanged by the developer image tool"
pass "Packaging/release is unchanged by the developer image tool"
