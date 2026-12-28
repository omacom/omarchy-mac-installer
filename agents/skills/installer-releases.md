# Installer releases, pins, and catalogs

Consult this guide when touching `Packaging/identity.conf`, `Release/`, `Engine/source-lock.json`, `scripts/supported-models.json`, `.github/mac-release-pipeline.json`, or release/catalog workflows.

## Identity & trust-root parity

- `Packaging/identity.conf` is the single source of truth for bundle/helper/restore-image identifiers, Apple Developer Team ID, and catalog base URLs (`OmarchyInstallerIdentityPlugin` reads it at Swift build time).
- `Release/trust-root.ed25519.pub` holds the sole 32-byte Ed25519 public key trusted by the app. Rotating it requires [regenerating `Release/release.json`](../../Release/README.md) with `scripts/make-release-descriptor` (it refuses to overwrite an existing file) and coordinating updates to the pinned trust root in [omacom/homebrew-mac](https://github.com/omacom/homebrew-mac) (`TRUST_ROOT` in `.github/workflows/bump.yml`) and [omacom/omarchy-site](https://github.com/omacom/omarchy-site) (`scripts/lib/mac-stable.mjs`).
- `bash test/all` fails if `Release/release.json` drifts from `Packaging/identity.conf` or `Release/trust-root.ed25519.pub`.

## Board admission (`scripts/supported-models.json`)

- Each admitted board records the highest channel it has qualified for in `qualified` (`developer`, `edge`, `rc`, or `stable`). A refused board (such as `apple,j575d`) omits `qualified` and sets a separate `refused` key with a reason. Higher-stability public channels are subsets of lower ones (`stable` ⊆ `rc` ⊆ `edge`; `stable` and `rc` may list identical sets, while `developer`-only and refused boards never enter public catalogs).
- `scripts/make-unsigned-catalog.py`, `scripts/publish-channels`, and `scripts/catalog_release.py` enforce completeness and app-version floors; never bypass these checks or hardcode board admissions in Swift code.

## Pipeline pins & mirror ordering

- `.github/mac-release-pipeline.json` pins the engine (`engine.downstreamRevision`) and installer app (`installer.minimumVersion`, `installer.latestVersion`, `installer.downloadURL`). OS images are built separately by `.github/workflows/mac-release-pipeline.yml`.
- When a pin PR updates only `.github/mac-release-pipeline.json`, wait for `mac-mirror.yml` to copy the release artifacts to the R2 mirror (`https://mac.omarchy.org/v1/`) before merging (`.github/workflows/checks.yml` runs `scripts/catalog_release.py check-mirrored` on any pipeline-pin change, and runs `scripts/pipeline_pins.py --check-published` specifically when `installer.latestVersion` changes). When the same PR also updates `Engine/source-lock.json`, CI passes `--skip-engine` and defers mirroring the new engine until `mirror-dispatch.yml` runs on `main` after merge.
- Once a new `catalog-stable.signed.json` is signed and published, [omacom/homebrew-mac](https://github.com/omacom/homebrew-mac)'s `.github/workflows/bump.yml` (which polls hourly and also accepts workflow dispatches) and [omacom/omarchy-site](https://github.com/omacom/omarchy-site) pick up the new stable installer version.

## Authorization gates

Production signing, Apple notarization, Ed25519 catalog signing (`catalog-release` environment / `CATALOG_SIGNING_KEY`), and channel publication require explicit owner authorization and production credentials. Keep all local and PR CI work strictly on disposable/unsigned or ad-hoc verification paths unless explicitly authorized.

See [`docs/catalog-release.md`](../../docs/catalog-release.md) and [`docs/mac-release-pipeline.md`](../../docs/mac-release-pipeline.md) for full command details.
