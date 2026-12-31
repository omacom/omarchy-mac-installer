# Apple installer development

This repository holds the macOS **Omarchy Installer** app and privileged helper, the macOS 13 native **Recovery** app, the pinned Asahi-based Python **Engine** and Swift `omarchy-restore-image` helper, signed channel catalog tooling, the Linux **`image-builder/`** producer, and **`packages/omarchy-migration/`** for [native import](docs/native-import.md). For the wider Apple Silicon repository map, see [omacom/omarchy-mac-pkgs CONTRIBUTING.md](https://github.com/omacom/omarchy-mac-pkgs/blob/main/CONTRIBUTING.md).

## Start here (disclosed references)

- [`docs/architecture.md`](docs/architecture.md) — SwiftPM module map, app ↔ privileged helper trust boundaries, native Swift Stage 1 executor and Python fallback, Check → Plan → Authorize → Install → Recovery → Remove flow, `Engine/` / `Recovery/` / `image-builder/` contracts, and index of active subsystem docs.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — local setup, test commands, CI workflow jobs, and PR conventions.
- [`agents/skills/installer-releases.md`](agents/skills/installer-releases.md) — `Packaging/identity.conf` and `Release/release.json` parity, Ed25519 trust root coupling with `omacom/homebrew-mac` and `omacom/omarchy-site`, `scripts/supported-models.json` channel admission, and `.github/mac-release-pipeline.json` pin PRs.
- [`docs/validation.md`](docs/validation.md) and [`docs/extraction.md`](docs/extraction.md) — portable vs macOS validation boundaries, simulation handoff, and extraction provenance.

## Goal autonomy & authorization boundary

During an active goal, choose and implement the best reversible local source, test, or documentation option without pausing for routine choices. Stop only when the next step needs owner authority, credentials, physical-device access, or would cross a safety boundary below.

Local source edits, pure tests, read-only inspection, and disposable artifacts are reversible. Obtain the owner's explicit authorization immediately before helper registration (`SMJobBless`), privileged execution, disk or boot-policy mutation, signing or notarization with production credentials, catalog signing, publication, deployment, or physical-device work.

Public builds keep unqualified boards fail-closed until official support and physical qualification both exist: the signed catalog (derived from `scripts/supported-models.json`) and the engine's chip/board tables decide, never a board name hardcoded in app code. Developer builds (`OmarchyDeveloperBuild`, sealed developer catalog only) may admit unqualified boards their engine supports.

Preserve the imported engine lock (`Engine/source-lock.json`), release trust configuration (`Release/`), and host restrictions; changes to those contracts require separate review and validation.

## Iteration ownership & lifecycle

- One agent session owns an installer iteration. Use bounded subagents for independent read-only analysis, but do not start a peer task that runs the same build, qualification, or physical workflow.
- Preview the change-impact plan before Docker, image restoration, compression, signing, or a full exact-upstream suite. Stop before expensive work if the observed invalidation frontier is broader than the declared change class.
- Run focused tests while editing, one component closure after the vertical slice is green, and one authoritative qualification for the immutable candidate. Do not restart a passed full suite for the same source and runner identities.
- Keep exactly one review app instance. Never use `open -n`, never launch the raw SwiftPM executable concurrently with the packaged app, and terminate only the exact automation-owned PID after an automated review.
- A concurrent request for an identical content-addressed run must attach to or resume its run journal rather than starting another build or app instance.

## Verification

- Portable suite (Git checkout, Bash 5+, Python 3.12+, `shasum`, GNU `sha256sum`): run `bash test/all` (on macOS, invoke Homebrew Bash 5 explicitly if system Bash is older). `./test/all` must remain unprivileged and must never run live disk, helper registration, signing, publication, or deployment operations.
- On Linux the portable suite includes `packages/omarchy-migration/test/all`. CI runs the privileged loop-disk claim test separately in a disposable container.
- Swift packages (macOS 15+, Swift 6.2+): run `xcrun swift-format lint --strict --recursive Package.swift Sources Plugins Tests` (and `Recovery/Package.swift Recovery/Sources Recovery/Tests Engine/RestoreImage` when touched), then run the [debug and release commands](CONTRIBUTING.md#build--test-from-source) used in CI. If XcodeBuildMCP is unavailable, run `swift test` and `swift test -c release`.
- Image builder: run `bash image-builder/test/all` when touching `image-builder/`.
- Verify focused Python tests, Swift debug and release tests, packaging structure, code-signing requirements, and unsupported-host rejection as applicable. Record validation against `git rev-parse HEAD` with toolchain and host details. Linux checks do not satisfy macOS requirements, and a source build is not physical installation proof.
- Every mechanism ships with its check in CI. A change that adds a build step, a pinned input, a protocol or a file format adds a CI check for it in the same pull request. CI covers everything that can be checked without a real Mac install or a booted VM, and the pull request says what it did not cover. `docs/validation.md` lists what CI runs.

## Language & style conventions

- Python: 4-space indentation; validate with `py_compile` and focused `unittest` suites.
- Swift: format with Xcode's bundled `swift-format` and pass `--strict` lint.
- Shell: `#!/bin/bash`, 2-space indentation, Bash 5 conditionals (`[[ ]]` and `(( ))`); quote right-hand variables in exact `[[ == ]]` or `[[ != ]]` string comparisons so Bash treats metacharacters as literal text. Build workers default to `OMARCHY_BUILD_JOBS` (default `10`).
- Markdown: write full unwrapped lines; break only at structural boundaries.
- Git & PRs: keep commits atomic and describe what changed. Omit Co-Authored-By trailers, "Generated with" banners, and model names from commits, PR titles/descriptions, issues, code, and docs.
