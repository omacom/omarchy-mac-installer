# macOS VM beta installer option

The installer offers an unchecked **macOS VM** option after it has an admitted installation plan. The signed catalog supplies `macOSVMSupport` for each model: `qualified`, `unverified`, or `unsupported`. A missing value is unsupported, and so is any model the catalog doesn't admit. The app takes the tier from the signed catalog as given and has no chip or board check of its own: the M1/M2 boundary is enforced where catalogs are made and checked (`scripts/supported_models.py`), so it holds only for catalogs that went through those checks. Developer build settings never lift `unsupported`.

The manifest currently qualifies no models. J314c is the first qualification target; it and the other eligible M1/M2 models remain **unverified** until the release's physical acceptance evidence exists. Public builds keep unqualified boards fail-closed: they treat `unverified` as `unsupported`, so a public installer shows no macOS VM option today. That matches the image side, where the macOS VM stack ships only in developer images and the release guard refuses a public image that carries it (`image-builder/README.md`). Developer builds (`OmarchyDeveloperBuild`) offer the `unverified` option, and their checkbox requires this disclaimer:

> macOS VM support has not been verified on this Mac model. The VM may fail to boot or some features may not work. This option does not include SEP integration or guarantee Apple Account or iMessage. Continue only if you want to try an experimental installation.

and a second explicit acknowledgment tick labelled "I understand and want to try an experimental macOS VM installation."

Catalog generation rejects attempts to enable the VM tier for unsupported or non-M1/M2 boards. The base installation catalog still controls whether an installation plan is available at all.

## Restore and handoff

The restorer defaults to `factory` (`factory-v2` is an alias), validates a version-2 hardware descriptor, and preserves the native serial. An explicitly selected `legacy` command remains available for compatibility work; it is not the default. Completed caches and VMXFER archives must match the requested hardware model. By default, the CLI preserves and refuses older transfers or caches with a different or unrecorded hardware model rather than silently reporting them as factory-v2; pass `--replace-incompatible` to replace them (an incompatible cached bundle in the work directory is deleted before the new download and restore; on VMXFER only known Omarchy transfer artifacts are removed, after a new restore succeeds, leaving unrelated files untouched). The installer app passes `--replace-incompatible` automatically when running the macOS VM step.

The installer writes `macos_vm=1` to `omarchy/install.conf` and the chosen local guest account to the separate short-lived `omarchy/macos-vm-credentials` file. It stages the restored bundle and boot ROM on VMXFER. The `vmxfer.sha256` file covers the archive, boot ROM, and `macos-vm-hardware-model.txt`; the archive's `.done` marker records the same restore model. Linux verifies the checksum list before ingesting the archive.

The VM step runs only when `install.conf` is confirmed with `macos_vm=1` (recorded, or recorded with only the guest account missing or unconfirmed). If the encryption and VM choice weren't saved, or the run ended at installation media, the step shows as skipped, the owner's authorization is dropped, and the Recovery page says the macOS VM wasn't set up. Stop the macOS VM step keeps shutdown and quit held ("Stopping…") until the step's own work has ended: a VMXFER request already sent to the privileged helper can't be cut short and runs to its bounded end.

When the Mac has no VMXFER partition, the privileged helper adds one (exFAT, 50 GB, or 40–50 GB when the largest suitable gap is smaller) once Omarchy is installed. It takes the largest free gap on the disk (the later one on a tie), never the gap right after the macOS container, which macOS could later grow into; it doesn't look for Omarchy's partition, so the gap is after Omarchy only when that is where the largest one is. The helper does not trust the app's word for which partition is macOS: the APFS physical store must be the one store of the container the running macOS boots from (`diskutil info /`) and an `Apple_APFS` entry of the live partition map, or the request is refused. It leaves 16 MiB of each gap unasked for alignment, then checks that the new partition is named VMXFER, is exFAT, is the requested size within 16 MiB and sits right after the partition it was added after. Only that freshly created partition may be force-unmounted; an existing VMXFER is unmounted normally, and only when root mounted it. One request, every `diskutil` call included, is bounded by `MacOSVMTransferPartitionPlanner.overallDeadline` (780 s).

### How the app runs the step

- **Plan review creates nothing.** Reading the facts for the checkbox doesn't create the Application Support work directory; the step makes it when it runs. An unmounted VMXFER is mounted read-only, without privileges, at a fresh private directory just long enough to read it. The app then unmounts it with a plain `diskutil unmount`, never `force`, and only while `diskutil info` still shows it at that directory; a mount the review didn't make is left alone. If that unmount fails, it's logged and VMXFER stays mounted read-only until the step remounts it. Force is used only by the helper, and only on a VMXFER it has just created.
- **A VMXFER the user can't write to is mounted again.** If the user's own mount is read-only (for example one plan review couldn't unmount), the app unmounts it and mounts it again read-write. A root-owned mount goes back to the privileged helper, which unmounts it.
- **Resume before Recovery.** Reopen the installer and choose **Resume macOS VM setup**. The helper saves only the installation journal identifier and disk in its protected resume record after it confirms the VM choice. The app checks the pending Recovery target again and asks for fresh authorization. A missing or mismatched record leaves the normal Recovery handoff available. Resume runs only the VM step.
- **Already on VMXFER.** The restorer holds the work lock while it recomputes the archive, boot ROM and model checksums and compares them to `vmxfer.sha256`. A mismatch stops setup and preserves local work.
- **Sleep.** The privileged helper holds a separate sleep assertion during VMXFER partition work. While the restorer runs, the app holds a no-idle-sleep power assertion. It releases the assertion whichever way the run ends. The 20-minute stall watchdog counts time on the suspending clock, which stops while the Mac sleeps (closing the lid still sleeps it). So waking from sleep is never taken for a stall.
- **Stopping.** Cancel and the stall watchdog send the helper SIGTERM. The restorer waits for its active curl or tar process to exit, escalating to SIGKILL after two seconds. If it hasn't exited 10 seconds later, it gets SIGKILL. After the helper exits, its output is read for up to 10 more seconds. If a leftover child still holds the pipes then, the app takes what is already buffered, closes the pipes, and reports the helper's own last `error:` line. Standard error is decoded as UTF-8 whole lines, so a character split between two reads stays intact.
- **Hardware model override.** Only developer builds (`OmarchyDeveloperBuild`) read the `MacOSVMHardwareModel` user default, for example `defaults write <app id> MacOSVMHardwareModel legacy`. Public builds ignore it and always use `factory`. A value the restorer doesn't recognise is logged and not used.

The VM helper is bundled as `Contents/Helpers/omarchy-macos-vm-restore` with the virtualization entitlement. The main app does not receive that entitlement. Neither the source tests nor building the helper performs a restore or modifies a physical disk.

## Source validation

Use Bash 5 and the Xcode toolchain. On macOS, set `TMPDIR=/private/tmp` for the portable suite so existing engine fixtures compare canonical paths consistently.

```sh
TMPDIR=/private/tmp bash test/all
xcrun swift-format lint --strict --recursive Package.swift Sources Plugins Tests
xcodebuildmcp swift-package test --package-path "$PWD" --configuration debug
xcodebuildmcp swift-package test --package-path "$PWD" --configuration release
```

Building the engine (`python3 Engine/prepare-engine.py --output Engine/artifacts`) downloads its pinned inputs over the network; it is a build step, not a source check.

The Swift gating tests cover signed-catalog tiers, fail-closed handling of an `unsupported` tier, the unchecked default, exact disclaimer and acknowledgment, account handoff, and factory-v2 cache provenance. Rejection of M3 and later or unknown boards is tested where it is enforced, in `scripts/tests/test_supported_models.py`. A complete native restore and clean J314c installation, including guest and host reboot acceptance, remain separate hardware gates. Passing source tests does not qualify a Mac model or authorize a public release.
