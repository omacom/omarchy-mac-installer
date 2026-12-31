# Architecture

Omarchy Mac Installer installs Omarchy Linux alongside macOS on Apple Silicon Macs, builds the signed Linux installation image (`image-builder/`), and manages Ed25519-signed channel catalogs. This document maps the components, privilege/trust boundaries, and state machine.

## End-to-end architecture

```text
macOS User Space                                 Privileged / Offline Boundaries
────────────────                                 ───────────────────────────────
OmarchyAppleInstallerApp (SwiftUI)
  ├── OmarchyInstallerUXCore (UI state, plain language, model names)
  ├── OmarchyAppleInstallerTrustCore (catalog Ed25519 verify, planning, digests)
  └── XPC (reciprocal code-sig verified) ──► OmarchyAppleInstallerHelper (root launchd, SMJobBless)
                                               ├── State & journals: /var/db/org.omarchy.installer
                                               ├── NativeStage1InstallExecutor (Swift + in-process RestoreImageCore: free/resize installs & Recovery retries)
                                               ├── PinnedAsahiEngineExecutor (Python Engine/ + signed omarchy-restore-image fallback: replace/repair)
                                               ├── Writes APFS resize, stub/EFI, omarchy/install.conf
                                               └── Optional Try export in Root free space and omarchy/migration.json on EFI
                                                         │
                                                         ▼
macOS 13 Recovery (1TR) ──► Recovery/ (native Step 2 enrollment app)
                                                         │
                                                         ▼
First Boot ──► Omarchy Linux (omarchy-mac-boot LUKS conversion & boot chain)
           └─► omarchy-migration-claim.service ──► Owner reviews the import at first login

Release Pipeline (CI / scripts)
───────────────────────────────
omacom/omarchy-pkgs ──► image-builder/ ──► signed catalog-<channel>.signed.json ──► omacom/homebrew-mac & omacom/omarchy-site (stable)
```

## SwiftPM module map (`Package.swift`)

| Target | Kind | Responsibility |
| --- | --- | --- |
| `OmarchyAppleInstallerTrustCore` | Library | Core trust, Ed25519 signed catalog verification, disk inspection/planning, layout-digest binding, native Swift Stage 1 installation (`NativeStage1InstallExecutor`), payload prefetch, execution journaling, and removal state verification. Driven by build plugins `OmarchyInstallerIdentityPlugin` (reads `Packaging/identity.conf`), `OmarchyEnginePinPlugin` (reads `Engine/source-lock.json`), and `OmarchyFirmwareRecipePlugin`. |
| `OmarchyInstallerUXCore` | Library | Screen state models, user-facing plain-language copy (`PlainLanguage.swift`), and Apple Silicon model names (`MacModelNames.swift`). |
| `OmarchyInstallerSystem` | C/ObjC target | Low-level macOS system interop headers under `Sources/OmarchyInstallerSystem/`. |
| `RecoveryAuthorization` / `RecoveryAccountCore` | C + Swift libs | Native authorization and recovery-account primitives shared between the main installer and `Recovery/`. |
| `RestoreImageCore` | Library | Swift Apple restore-image range extractor and AEA/FCS verifier (`Engine/RestoreImage/`), also compiled into the standalone `Contents/Helpers/omarchy-restore-image` binary. |
| `OmarchyAppleInstallerApp` | Executable | Main macOS 15+ SwiftUI app (`org.omarchy.installer`). |
| `OmarchyAppleInstallerHelper` | Executable | Privileged `SMJobBless` launchd daemon (`org.omarchy.installer.helper`). |
| `OmarchyCanaryCandidateTool` / `OmarchyCanaryPhysicalTool` | Executables | Canary candidate and physical qualification helpers. |
| `Development/` executables | Executables | `RecoveryAccountQualification` and `InstallerReadinessCheck`. |
| `Tests/` (4 test targets) | Tests | `OmarchyAppleInstallerTrustCoreTests` (with recorded journal `Fixtures`), `OmarchyInstallerLifecycleTests`, `OmarchyAppleInstallerAppTests`, `OmarchyInstallerUXCoreTests`. |

## Non-Swift subsystems

| Directory | Responsibility |
| --- | --- |
| `Engine/` | Pinned Asahi Python installer source lock (`Engine/source-lock.json`), Omarchy Python overlay (`Engine/overlay/`), `prepare-engine.py`, Mach-O signature checker (`verify-engine-macho.py`), and `Engine/RestoreImage/`. Used as the `replace`/`repair-installed-system` fallback executor alongside `NativeStage1InstallExecutor`. |
| `Recovery/` | Standalone macOS 13 Step 2 enrollment GUI (`Recovery/Package.swift`, `Recovery/build-app.sh`) bundled into images and fallback templates (`docs/native-recovery-input.md`). |
| `Packaging/` | Single source of truth for app/helper/team/catalog identifiers (`Packaging/identity.conf`), app/pkg assembly (`build-app.sh`, `validate-app-assembly.sh`), and release script tests (`Packaging/release/tests/`). |
| `Release/` | Packaged channel descriptor resource (`Release/release.json`, generated from `Packaging/identity.conf` by `scripts/make-release-descriptor`, and regenerated by production CI with stopgap URLs and bundled into the app by `Packaging/build-app.sh`) and the sole 32-byte Ed25519 trust root (`Release/trust-root.ed25519.pub`). |
| `scripts/` | Board admission source of truth (`scripts/supported-models.json`), catalog builder/signer/publisher (`make-unsigned-catalog.py`, `catalog_release.py`, `publish-channels`), pipeline pin checker (`pipeline_pins.py`), and `scripts/tests/`. |
| `image-builder/` | Produces the single Apple Silicon Aurora Linux installation image from authenticated signed packages and verifies boot/pacman/Stage 2 contracts (`image-builder/test/all`). |
| `packages/omarchy-migration/` | Exports the Try home and imports it on native images that advertise `native_import` in `installer_data.json`. Linux runs the package tests through `test/all`. |
| `test/`, `evidence/` | Aggregate unprivileged portable runner (`test/all`), extracted shell suites (`test/shell.d/`), and recorded journal fixtures required by Swift tests. |

## State machine & trust/safety invariants

1. **Installation flow**: **Check** (read-only Mac, macOS, FileVault, power, and free-space inspection; stops unsupported boards before asking for credentials) → **Plan** (verify Ed25519 catalog, download and SHA-256-verify payloads, compute disk allocation, require backup checkbox) → **Authorize** (macOS admin credentials, `SMJobBless` helper install) → **Install** (helper executes live `free`/`resize` installs and Recovery retries natively in Swift via `NativeStage1InstallExecutor` using `RestoreImageCore` in-process — falling back to `PinnedAsahiEngineExecutor` with the signed standalone `omarchy-restore-image` binary for `replace`/`repair-installed-system` — and writes `omarchy/install.conf` to EFI) → **Finish setup (Recovery)** (native Step 2 enrollment in 1TR) → **First boot** (`omarchy-mac-boot` LUKS encryption).
2. **Reciprocal code-signature verification**: app and `SMJobBless` helper verify each other's code signatures over XPC; the helper authenticates every XPC client and, on the Python fallback path, passes only a root-owned `omarchy-restore-image` matching the app team's signing requirement.
3. **Layout-digest binding & fail-closed journals**: destructive disk steps bind to a digest of the inspected disk layout so a plan never executes against a changed disk. Unfinished install or removal records under `/var/db/org.omarchy.installer` block further mutations until resolved.
4. **Fail-closed board & channel gating**: `scripts/supported-models.json` determines public channel eligibility (`edge`, `rc`, `stable`; `developer`-only and refused boards never reach public catalogs). Production launches default to `stable` (debug `--simulate` defaults to `edge`), and release builds reject `--simulate`. The channel choice lasts for one session. Switching channels at plan review restarts inspection and planning. The menu is disabled during preparation and execution.
5. **Removal guardrails**: requires macOS administrator credentials and the ticket confirmation phrase (`delete omarchy installation and data` for full Omarchy removal, or `return free space to macos` for free-space recovery), and refuses unrecognized or ambiguous partition layouts (`Development/Removal.md`).

The private M3 test build still uses `OMARCHY_PRIVATE_PLAIN_TEST=1` in `Packaging/build-app.sh`. Its `OmarchyPrivatePlainTest` flag selects a separate workspace in `InstallerBuildProfile`, disables encryption and hides the release channel menu. It shares the standard helper identity.

## Native import

For a chosen, verified Try export, the helper writes ciphertext into the unused tail of the new Root partition and reads it back before committing the EFI marker. At first boot, `omarchy-migration-claim.service` runs as root, checks the partition and region, and copies the bundle from the raw device. At login, sudo allows members of `wheel` to run `/usr/lib/omarchy-migration/handoff` without a password or arguments. The handoff drops privileges before writing into the owner’s home. The owner reviews the plan before applying it.

## Active subsystem docs

- [Try in a VM](try.md) and [native import](native-import.md)

- **Catalogs & releases**: [`docs/catalog-release.md`](catalog-release.md), [`docs/mac-release-pipeline.md`](mac-release-pipeline.md), [`docs/mac-upload.md`](mac-upload.md), [`agents/skills/installer-releases.md`](../agents/skills/installer-releases.md).
- **Engine, firmware & Recovery**: [`docs/engine-versions.md`](engine-versions.md), [`docs/efi-encryption-handoff.md`](efi-encryption-handoff.md), [`docs/native-recovery-input.md`](native-recovery-input.md), [`docs/sensor-root-key.md`](sensor-root-key.md), [`Recovery/README.md`](../Recovery/README.md).
- **Image builder & acceptance**: [`docs/image-builder.md`](image-builder.md), [`docs/image-producer.md`](image-producer.md), [`docs/mac-acceptance-evidence.md`](mac-acceptance-evidence.md), [`docs/mac-acceptance-runner.md`](mac-acceptance-runner.md), [`docs/docker-hygiene.md`](docker-hygiene.md).
- **Validation, simulation & UI**: [`docs/validation.md`](validation.md), [`docs/extraction.md`](extraction.md), [`Development/Simulation.md`](../Development/Simulation.md), [`Design/ux-redesign.md`](../Design/ux-redesign.md).
