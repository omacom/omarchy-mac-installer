# M5 clean install test: developer build

**Test branch only. Don't merge it.** It is main (af8f68373) plus #356 (b932e3f42), #353 (f3cd06ad4) and #320 (6d3b7132b), for one clean install on an M5 Mac before #320 opens M5 and M6 on edge.

`./test/all` passes on Linux. Nobody has built this branch or run these steps on a Mac yet.

## How the conflicts were settled

The app source is the same as a plain merge of the three pull requests. Only these conflicted:

- `NativeStage1InstallExecutorTests.swift`: #356 and #353 both add tests at the same place. Both sets are kept.
- `Wave1APinned272StubPolicyTests.swift`: #353's checks for the pinned 27.2 builds now sit inside #356's check for models that should get 27.2.
- `image-builder/bin/build-mac-image`: a comment only. Main's version from #352 is kept, so an image built from this branch does not list 27.2.

That last point doesn't affect this test: it uses the edge image from 2026.12.26, which was built just before #352 and still lists 27.2. The Mac needs macOS 27.2 or later first.

## macOS Build Steps (Apple Silicon Mac, Xcode/CLT `swift >= 6.2`, `python3`)

1. Check out this branch on the build Mac, `cd` into it, and fetch the pinned validation engine (`Engine/source-lock.json`, SHA-256 `6169347b...`):
```bash
mkdir -p Engine/artifacts && curl -fsSL -o Engine/artifacts/installer-v0.9.2-omarchy.20261223.f682ec0434ee.tar.gz \
  https://mac.omarchy.org/v1/engine/v0.9.2-omarchy.20261223.f682ec0434ee/installer-v0.9.2-omarchy.20261223.f682ec0434ee.tar.gz
```
2. Create an ephemeral dev trust root, `release.json`, and a sealed channel-less `catalog.json` admitting all four M5 Max models (plus `apple,j815`) on the `2026.12.26` edge image:
```bash
REL=/tmp/m5max-dev-rel && rm -rf "$REL" "$REL.key" /tmp/m5max-dev-out /tmp/Omarchy-M5Max-Dev.pkg && mkdir -p "$REL"
swift scripts/catalog-signing.swift generate "$REL.key" "$REL/trust-root.ed25519.pub"
scripts/make-release-descriptor --public-key "$REL/trust-root.ed25519.pub" --output "$REL/release.json" --default-channel edge --adhoc
python3 - "$REL/catalog.json" <<'PY'
import base64, json, sys, urllib.request
raw = json.loads(urllib.request.urlopen("https://github.com/omacom/omarchy-mac-installer/releases/download/catalog-edge/catalog-edge.signed.json").read())
cat = json.loads(base64.b64decode(raw["catalog"]))
# A later edge image won't list 27.2 (#352), and then an M5 Max is refused.
assert "d08257c7b2c392c32f367c0d0ee7080736374cae7d14d49a4f1e6b1d2fdbd2e3" in json.dumps(cat), "edge has a newer image: ask before building"
cat.pop("channel", None)  # channel-less sealed catalog stays in "sealed" rollback store
cat["installer"]["minimumVersion"] = cat["installer"]["latestVersion"] = "2.4.3"
macs = json.load(open("scripts/supported-models.json"))["macs"]
base = {k: v for k, v in cat["models"][0].items() if k not in ("deviceIdentifier", "previewNote")}
have = {m["deviceIdentifier"] for m in cat["models"]}
for dev in ("apple,j714c", "apple,j716c", "apple,k114c", "apple,k116c", "apple,j815"):
    if dev not in have:
        cat["models"].append({"deviceIdentifier": dev, **base, "previewNote": macs[dev]["note"]})
open(sys.argv[1], "w").write(json.dumps(cat, indent=2) + "\n")
PY
swift scripts/catalog-signing.swift sign "$REL.key" "$REL/catalog.json" "$REL/catalog.json.sig"
```
3. Build the ad-hoc developer app (`OMARCHY_APP_VERSION=2.4.3`) and unsigned `.pkg` (fetches the 3.98 GB `2026.12.26` zip at install time; add `OMARCHY_OFFLINE_BUILD=1` + `$REL/offline-artifacts/` only for an offline `.pkg`):
```bash
OMARCHY_DEVELOPER_BUILD=1 OMARCHY_APP_VERSION=2.4.3 Packaging/build-app.sh "$REL" /tmp/m5max-dev-out
Packaging/build-developer-pkg.sh "/tmp/m5max-dev-out/Omarchy Installer.app" /tmp/Omarchy-M5Max-Dev.pkg
```
