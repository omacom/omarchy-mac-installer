# Contributing

Read [AGENTS.md](AGENTS.md) for engineering invariants and authorization boundaries, [docs/architecture.md](docs/architecture.md) for the module and trust architecture, and [docs/validation.md](docs/validation.md) for CI and macOS handoff details.

## Where changes belong

- **macOS Installer app, privileged helper, Recovery app, pinned Asahi engine overlay, `omarchy-restore-image`, signed catalog tooling, and Linux `image-builder/`**: here, against `main`.
- **Installed Mac packages (`omarchy-mac`, `omarchy-mac-boot`), Mac manual, and guidance on where to contribute**: [omacom/omarchy-mac-pkgs](https://github.com/omacom/omarchy-mac-pkgs/blob/main/CONTRIBUTING.md).
- **Package recipes & channel publication**: [omacom/omarchy-pkgs](https://github.com/omacom/omarchy-pkgs).
- **Homebrew Cask tap**: [omacom/homebrew-mac](https://github.com/omacom/homebrew-mac) (polls `catalog-stable.signed.json` hourly and accepts workflow dispatches).

## Build & test from source

- **Portable suite** (Linux or macOS, in a Git checkout with Bash 5+, Python 3.12+, `shasum` and GNU `sha256sum`; unprivileged, uses fixtures and mocks):

```bash
bash test/all
```

  On Linux this includes `packages/omarchy-migration/test/all`. Run as an unprivileged user. For encryption tests, configure the [pinned age binary](packages/omarchy-migration/docs/PROBE.md).

  On macOS, invoke Homebrew Bash 5 (`/opt/homebrew/bin/bash test/all`) when `/bin/bash` is older.
- **Swift packages** (macOS 15+, Swift 6.2+):

```bash
xcrun swift-format lint --strict --recursive Package.swift Sources Plugins Tests
xcrun swift-format lint --strict --recursive Recovery/Package.swift Recovery/Sources Recovery/Tests Engine/RestoreImage
xcodebuildmcp swift-package test --package-path "$PWD" --configuration debug
xcodebuildmcp swift-package test --package-path "$PWD" --configuration release
```

  Use `swift test` if `xcodebuildmcp` is not installed locally; CI runs pinned `XcodeBuildMCP` 2.7.0 on Apple Silicon macOS (`.github/workflows/checks.yml`).
- **Recovery app**: run `bash Recovery/build-app.sh recovery <output>` (enrollment build) or `bash Recovery/build-preview.sh [output]` / `bash Recovery/build-app.sh preview <output>` (preview only, cannot enroll; or `OMARCHY_RECOVERY_BUILD=preview xcodebuildmcp swift-package build --package-path "$PWD/Recovery" --configuration release`). See [`Recovery/README.md`](Recovery/README.md).
- **Image builder**: run `bash image-builder/test/all` (plus Arch pacman resolution checks via `IMAGE_BUILDER_REQUIRE_PACMAN=1` in CI).
- **UI simulation**: `Development/Run Simulation.command` launches the debug app with `--simulate`, using an in-memory install/disk/helper environment that never mutates partitions, helpers, or real credentials (while still using normal app local state such as caches, window state, and instance lock files; refused in release builds). See [`Development/Simulation.md`](Development/Simulation.md).

## Continuous integration & PRs

[Installer checks](.github/workflows/checks.yml) runs on every PR to `main` across five jobs including **Portable checks** (Ubuntu 24.04), **Native import claim** (a separate privileged Arch container with a loop disk), **macOS checks** (Apple Silicon macOS: Swift strict format, debug/release tests, `RestoreImage` reproducibility, engine reproduction, Recovery build, and app assembly inspection), **Image builder source checks** (including Arch container pacman resolution), and **Native Recovery image contract**.

- Keep PRs scoped to one coherent change and target `main`.
- Record exact validation commands, host/toolchain versions, and commit SHA (`git rev-parse HEAD`); do not present Linux checks or source builds as macOS or physical-device proof.
- Pin PRs that update only `.github/mac-release-pipeline.json` must wait for `mac-mirror.yml` to copy the release to the mirror before merge; combined PRs that also change `Engine/source-lock.json` defer the new engine's R2 probe until `mirror-dispatch.yml` runs on `main` after merge. See [`agents/skills/installer-releases.md`](agents/skills/installer-releases.md) and [`docs/mac-release-pipeline.md`](docs/mac-release-pipeline.md).
- Changes to `Engine/source-lock.json`, `Release/`, `Packaging/identity.conf`, or `scripts/supported-models.json` require dedicated review.
- Include no AI attribution in commits, PR titles/descriptions, issues, code, or docs.

## License

MIT — see [LICENSE](LICENSE). External engine and restore-image dependencies keep their own licenses (`Engine/source-lock.json`, `Engine/RestoreImage/LICENSE`).
