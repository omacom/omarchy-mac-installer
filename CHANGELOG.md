# Release Notes

All notable changes to Omarchy Mac Installer are documented in this file.
Future `vX.Y.Z` app releases automatically pull their matching section from here
into the GitHub Release notes (`Packaging/release/publish-app`).

## 2.5.0

### New Features & Hardware Support

- **Native Swift Stage 1 installer & peripheral firmware extractors:** Cut over Stage 1 free/resize installs and recovery retry to the native Swift privileged helper ([omacom/omarchy-mac-installer#334](https://github.com/omacom/omarchy-mac-installer/pull/334)), added sealed IPSW Wi-Fi recipes and MacBook Neo `26B123` radio inputs ([omacom/omarchy-mac-installer#341](https://github.com/omacom/omarchy-mac-installer/pull/341)), added SpeakerGuard speaker tuning extraction ([omacom/omarchy-mac-installer#349](https://github.com/omacom/omarchy-mac-installer/pull/349)), and added remaining peripheral firmware extractors for multitouch, ISP/ANE, display calibration, and Centauri ([omacom/omarchy-mac-installer#350](https://github.com/omacom/omarchy-mac-installer/pull/350)).
- **macOS 27.2 firmware policy & M5 / M6 support:** Added pinned macOS `27.2` stub selection gated on `supported_fw`, SFR/current version, and staging space ([omacom/omarchy-mac-installer#340](https://github.com/omacom/omarchy-mac-installer/pull/340)), unpadded Mach-O Stage 1 (`macho-standard`) with typed shortfall UX ([omacom/omarchy-mac-installer#342](https://github.com/omacom/omarchy-mac-installer/pull/342)), `26B7124`/`26B8125` IPSW pins, K-series multitouch extraction, M5/M6 model names, and N1 Wi-Fi skip ([omacom/omarchy-mac-installer#353](https://github.com/omacom/omarchy-mac-installer/pull/353)), per-model `27.2` default gating (`j815ap` and `27.2`-only boards) plus M3 `14.8.3` OTA preflight and manifest fixes ([omacom/omarchy-mac-installer#356](https://github.com/omacom/omarchy-mac-installer/pull/356)), and M5 macOS `27.2` stub and `Update`-volume installation fixes ([omacom/omarchy-mac-installer#359](https://github.com/omacom/omarchy-mac-installer/pull/359)).

### Bug Fixes, Removal & Reliability

- **Remove Omarchy recognition & `#345` recovery:** Reconciled uncommitted `apfs_preparation_started` journals on untouched disks ([omacom/omarchy-mac-installer#316](https://github.com/omacom/omarchy-mac-installer/pull/316)), fixed free-space `KeyError('disk0')` after stub creation and bare-stub cleanup ([omacom/omarchy-mac-installer#317](https://github.com/omacom/omarchy-mac-installer/pull/317)), recognized execute-window `boot-ctxr.bin` and `InstallData` Stage 1 installations ([omacom/omarchy-mac-installer#330](https://github.com/omacom/omarchy-mac-installer/pull/330)), restored `New partition:` records in `asahi/installer.log` ([omacom/omarchy-mac-installer#357](https://github.com/omacom/omarchy-mac-installer/pull/357)), and recovered affected `#345` installs using verified root-owned completed helper journals ([omacom/omarchy-mac-installer#362](https://github.com/omacom/omarchy-mac-installer/pull/362)).
- **Stage 1/Stage 2 handoff, ESP unmount & UI reliability:** Fixed indeterminate `ProgressTrack` freezing when expanding View activity ([omacom/omarchy-mac-installer#332](https://github.com/omarchy-mac-installer/pull/332)), guided `mBoot >= 20457` hosts to Options Terminal with helper hygiene cleanup ([omacom/omarchy-mac-installer#333](https://github.com/omacom/omarchy-mac-installer/pull/333)), fixed paired-1TR `VolBootable` handoff and Stage 1 APFS/firmware issues while restoring direct Omarchy launch ([omacom/omarchy-mac-installer#335](https://github.com/omacom/omarchy-mac-installer/pull/335)), and retried Spotlight-held EFI partition unmounts safely when saving encryption config ([omacom/omarchy-mac-installer#162](https://github.com/omacom/omarchy-mac-installer/pull/162)).

### Pipeline, Packaging & Security

- **Helper identity release guard & automated release pipeline:** Guarded the privileged helper code-signing identities required by DMG installs in `release-guard` ([omacom/omarchy-mac-installer#107](https://github.com/omacom/omarchy-mac-installer/pull/107)), matched mkinitcpio's space-squeezed UKI command line ([omacom/omarchy-mac-installer#331](https://github.com/omacom/omarchy-mac-installer/pull/331)), hardened release upload/fetch retries and automated artifact mirroring ([omacom/omarchy-mac-installer#346](https://github.com/omacom/omarchy-mac-installer/pull/346)), pre-built and cached attested native Recovery apps by input key ([omacom/omarchy-mac-installer#347](https://github.com/omacom/omarchy-mac-installer/pull/347)), hardened unattended catalog signing and added the release reconciler ([omacom/omarchy-mac-installer#348](https://github.com/omacom/omarchy-mac-installer/pull/348), [omacom/omarchy-mac-installer#351](https://github.com/omacom/omarchy-mac-installer/pull/351)), added per-channel installer floor overrides ([omacom/omarchy-mac-installer#355](https://github.com/omacom/omarchy-mac-installer/pull/355)), and pinned engine `v0.9.2-omarchy.20261226.84c12fd0118d` ([omacom/omarchy-mac-installer#360](https://github.com/omacom/omarchy-mac-installer/pull/360)).

## 2.4.2

### Bug Fixes & UX

- **Fix Recovery password-rejection hang & resumed log persistence:** Fixed the PTY teardown deadlock in Stage 2 Recovery when `bputil` rejects a password so Recovery returns immediately to the password prompt instead of hanging, persisted resumed setup logs by safely appending to existing log files, and separated password-rejection text onto a clean line ([omacom/omarchy-mac-installer#309](https://github.com/omacom/omarchy-mac-installer/pull/309)).
- **Recovery Show Details on pairing/repair alerts, simpler Options prompt & cleaner installed card:** Enabled **Utilities → Show Details** while pairing/startup-disk repair sheets are open (returning to the repair sheet on **Done** and showing Copy Log errors inline without dropping the alert), simplified the **Open Omarchy’s paired Recovery via Options** prompt to lead with `/Volumes/Omarchy/setup` and `diskutil mount Omarchy` while keeping `systemUUID` mount commands in **Show Details** and automatic UUID verification for colliding/ambiguous mount paths, and removed the unstarted `"Optional:"` recovery-password paragraph from the `"Omarchy is already installed"` card while keeping `Installation → Set Up Recovery Password…` in the menu bar ([omacom/omarchy-mac-installer#311](https://github.com/omacom/omarchy-mac-installer/pull/311)).

### Pipeline & CI

- **Per-stage release pipeline concurrency:** Scoped `Mac release pipeline` concurrency per stage (`image`, `acceptance`, `catalog`) instead of locking the entire channel run across pending catalog approval gates, so waiting approvals no longer block fresh builds ([omacom/omarchy-mac-installer#310](https://github.com/omacom/omarchy-mac-installer/pull/310)).

## 2.4.1

### Bug Fixes & UX

- **Single-sheet Remove Omarchy flow:** Collapsed missing/outdated privileged helper setup and confirmation into one single Remove Omarchy sheet containing the confirmation phrase (`delete omarchy installation and data`) and macOS administrator credentials, executing directly for verified Omarchy installations without caution notes while pausing non-standard targets for review without re-prompting for credentials ([omacom/omarchy-mac-installer#305](https://github.com/omacom/omarchy-mac-installer/pull/305)).
- **Break paired-1TR Recovery loop (`#287`):** Added a 20-second full-shutdown wait instruction in Stage 1, detected unpaired or ordinary `recoveryOS` when Omarchy is already the default startup disk to guide users via **Startup Options → Options → Continue → Utilities → Terminal** with UUID-first mount verification, staged a verified `/Volumes/Omarchy/setup` Terminal launcher with safe bundle-executable fallback, and fixed deferred-account repair transitions ([omacom/omarchy-mac-installer#304](https://github.com/omacom/omarchy-mac-installer/pull/304)).

## 2.4.0

### New Features & UI

- **Native macOS UI overhaul (Stage 1 & Stage 2 Recovery):** Adopted proportional SF Pro typography, pinned masthead/footer window chrome, native controls, combined background payload prefetch during disk review, an indeterminate APFS shrink progress bar with paused countdown and live MB/s throughput, and a redesigned Remove Omarchy confirmation sheet ([omacom/omarchy-mac-installer#298](https://github.com/omacom/omarchy-mac-installer/pull/298)).
- **Stage 2 Recovery polish:** Increased main action button sizing to `184 × 44 pt` (`Install`, `Restart`, `Create Account`, `Restore`; up from `92 × 28 pt` / `~22 pt` rendered Aqua push bezel), placed `"Enter password for <user>."` directly above the password field separated by a blank line, and sized the password input box to `240 × 30 pt` ([omacom/omarchy-mac-installer#299](https://github.com/omacom/omarchy-mac-installer/pull/299)).
- **MacBook Neo (`apple,j700`) Mach-O Stage 1 enrollment:** Boots MacBook Neo through `aura`'s Mach-O Stage 1 (`esp/aurora/stage1.macho`) and confined Stage 2 (`boot-ctxr.bin`) by chip, falling back to the raw pair when a payload lacks `esp/aurora/stage1.macho`, and requires `aura` b18+ ([omacom/omarchy-mac-installer#273](https://github.com/omacom/omarchy-mac-installer/pull/273)).
- **Aurora bootloader on stable & booted-ESP mounts:** Moved the `stable` image lane to `aura` ([omacom/omarchy-mac-installer#275](https://github.com/omacom/omarchy-mac-installer/pull/275)) and mounted `/boot/efi` and `/boot` from the ESP the Mac actually booted ([omacom/omarchy-mac-installer#229](https://github.com/omacom/omarchy-mac-installer/pull/229)).
- **Hardware recognition:** Added model name support for MacBook Pro 14-inch (M5, 2025) (`apple,j704`) on the unsupported-Mac screen ([omacom/omarchy-mac-installer#272](https://github.com/omacom/omarchy-mac-installer/pull/272)).
- **Repository release notes:** Added `CHANGELOG.md` and wired `Packaging/release/publish-app` to populate GitHub Release notes from the matching version section automatically ([omacom/omarchy-mac-installer#299](https://github.com/omacom/omarchy-mac-installer/pull/299)).

### Bug Fixes & Reliability

- **Mitigate `storagekitd` `idle-exit (9)` kills during APFS resize:** Added `StorageKitIdleExitGuard` in the privileged helper to elevate idle band-0 `/usr/libexec/storagekitd` processes to band 40 during install and removal disk operations, and scoped removal guard lifetime strictly after authentication and before helper self-uninstall ([omacom/omarchy-mac-installer#296](https://github.com/omacom/omarchy-mac-installer/pull/296)).
- **APFS resize hang detection & trapped-space recovery:** Added active-resize relaunch protection, keep-awake assertions, trapped-space (`CapacityCeiling < P`) detection and automated two-step recovery, and pinned Remove Omarchy XPC peer verification to the bundled helper cdhash ([omacom/omarchy-mac-installer#291](https://github.com/omacom/omarchy-mac-installer/pull/291)).
- **Engine preflight & double-shrink guard:** Preflights `prepare_target` before journaling `apfs_preparation_started` and prevents double-shrink retries on interrupted installs ([omacom/omarchy-mac-installer#292](https://github.com/omacom/omarchy-mac-installer/pull/292)).
- **Bounded memory during payload staging:** Drained `autoreleasepool` across streaming artifact copies without `F_NOCACHE`, eliminating multi-gigabyte RSS spikes during staging ([omacom/omarchy-mac-installer#290](https://github.com/omacom/omarchy-mac-installer/pull/290)).
- **MacBook Neo ambient light sensor fix:** Read MacBook Neo LSCI gain steps as unsigned values in the installer engine overlay ([omacom/omarchy-mac-installer#237](https://github.com/omacom/omarchy-mac-installer/pull/237)).
- **Helper background item attribution:** Associated the privileged helper's `launchd` plists with the installer app bundle identifier ([omacom/omarchy-mac-installer#284](https://github.com/omacom/omarchy-mac-installer/pull/284)).

### Engine, Pipeline & Documentation

- Pinned combined engine `v0.9.2-omarchy.20261210.011d17428953` in the release pipeline ([omacom/omarchy-mac-installer#295](https://github.com/omacom/omarchy-mac-installer/pull/295); earlier engine and app pins [omacom/omarchy-mac-installer#268](https://github.com/omacom/omarchy-mac-installer/pull/268), [omacom/omarchy-mac-installer#270](https://github.com/omacom/omarchy-mac-installer/pull/270), [omacom/omarchy-mac-installer#271](https://github.com/omacom/omarchy-mac-installer/pull/271)).
- Updated README download links to `2.3.18` and Omarchy 4.6 ([omacom/omarchy-mac-installer#276](https://github.com/omacom/omarchy-mac-installer/pull/276)).

## 2.3.18

- Payload prefetch downloads over any available internet connection (including cellular hotspots and metered/constrained networks) instead of pausing on network-path restrictions, with hardened retry policy, progress ordering, URLSession cancellation handling, and keep-awake refcounting ([omacom/omarchy-mac-installer#267](https://github.com/omacom/omarchy-mac-installer/pull/267)).
- Engine pinned to `v0.9.2-omarchy.20261201.99373f506da9`: skips the Broadcom Wi-Fi board requirement on MacBook Neo (`j700ap`, MediaTek radio) while preserving Recovery dangling-alias handling and Broadcom PCI checks on Broadcom Macs ([omacom/omarchy-mac-installer#252](https://github.com/omacom/omarchy-mac-installer/pull/252), [omacom/omarchy-mac-installer#266](https://github.com/omacom/omarchy-mac-installer/pull/266)).
- Catalog and pipeline hardening: channel-bound catalog validation ([omacom/omarchy-mac-installer#250](https://github.com/omacom/omarchy-mac-installer/pull/250)), manual downloads pointed at the stable catalog's installer ([omacom/omarchy-mac-installer#258](https://github.com/omacom/omarchy-mac-installer/pull/258)), RC lane moved to `aura` ([omacom/omarchy-mac-installer#260](https://github.com/omacom/omarchy-mac-installer/pull/260)), and release auto-dispatch ([omacom/omarchy-mac-installer#261](https://github.com/omacom/omarchy-mac-installer/pull/261)).

## 2.3.17

- M4 and later Macs boot through `aura`'s Mach-O Stage 1, checked against Recovery's execute-window rules before any disk change; Recovery and Remove follow the install's boot mode. `apple,j616s` and `apple,j815` are offered in developer catalogs only ([omacom/omarchy-mac-installer#238](https://github.com/omacom/omarchy-mac-installer/pull/238)).
- M4-family Wi-Fi comes from the installed macOS; M1 to M3 keep Recovery's Wi-Fi ([omacom/omarchy-mac-installer#212](https://github.com/omacom/omarchy-mac-installer/pull/212)).
- M3 Macs and MacBook Neo marked as tested ([omacom/omarchy-mac-installer#235](https://github.com/omacom/omarchy-mac-installer/pull/235)).
- Removal stubs that include Software Update's Update volume are recognized ([omacom/omarchy-mac-installer#230](https://github.com/omacom/omarchy-mac-installer/pull/230)).
- Image builder: edge images use `aura` for Stage 2, and an edge build pairing a 7.3 kernel with `m1n1-aurora` is refused ([omacom/omarchy-mac-installer#236](https://github.com/omacom/omarchy-mac-installer/pull/236), [omacom/omarchy-mac-installer#238](https://github.com/omacom/omarchy-mac-installer/pull/238)); `[omarchy]` is searched first ([omacom/omarchy-mac-installer#224](https://github.com/omacom/omarchy-mac-installer/pull/224)).
- Release gates: an `rc` or `stable` catalog off the locked engine, and an app pin while a channel catalog serves an older engine, are refused ([omacom/omarchy-mac-installer#234](https://github.com/omacom/omarchy-mac-installer/pull/234), [omacom/omarchy-mac-installer#227](https://github.com/omacom/omarchy-mac-installer/pull/227)).
- Engine pinned to `v0.9.2-omarchy.20261122.42388cee2812` ([omacom/omarchy-mac-installer#212](https://github.com/omacom/omarchy-mac-installer/pull/212), [omacom/omarchy-mac-installer#238](https://github.com/omacom/omarchy-mac-installer/pull/238)).
