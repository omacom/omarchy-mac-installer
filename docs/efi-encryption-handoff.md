# EFI encryption handoff

The installer records the encryption checkbox and selected release lane in `omarchy/install.conf` on the Omarchy EFI partition after the engine finishes the macOS stage. Without that file, first boot defaults to encryption enabled. Failure to save the file produces “The encryption choice wasn’t saved, so Omarchy will encrypt its disk at first boot.”

## Failure observed on the M3 Pro

Installer 2.3.11, whose source is tagged at `c5979c1`, completed the macOS stage on an M3 Pro (`apple,j514s`) running macOS 27.0 (26A428) on 2026-11-01. The execution journal ended with `outcome=awaiting_recovery` at 05:50:04 local time. At 05:50:06, the subsequent EFI unmount failed with status `0x10` (`EBUSY`) and Disk Management dissenter code `49168`. The EFI volume remained mounted and its `omarchy` directory contained no `install.conf`. A later read-only `lsof` check found Spotlight's `mds` and `mds_stores` holding files on that volume. This identifies a busy-volume failure; the later process snapshot makes Spotlight the likely blocker, rather than proving which process held each vnode at the exact failure time.

The same code remains on `main` at `982094e`. `DiskutilInstallConfESPOperator.mount` first tries to unmount every already-mounted ESP so it can remount at a private path. That normal unmount throws before `InstallConfESPMountWriter` reaches the atomic write. The helper maps this pre-write failure to `.notRecorded`, which the app renders as the warning above. The existing test `testBusyExistingMountIsNeverForcedOrWrittenThrough` explicitly required this outcome.

![Installer 2.3.11 showing the encryption-choice warning on the M3 Pro](images/efi-encryption-warning-2026-11-01.png)

Commit `df9de0e` introduced the pre-write unmount to fix a different failure: macOS can report a successful mount command while leaving the volume at its existing mount path. Writing blindly to the requested private directory can then appear successful without reaching EFI. Removing device or mount verification would reintroduce that bug.

## Corrected behavior

The helper locates the EFI partition inside the completed installation plan's exact store and extent. If it is already mounted and writable, the helper opens that mount root and verifies the opened filesystem's source device, mount root and read-only flag, together with the named directory's device and inode. A newly mounted volume must still appear at the requested private path and pass the same checks.

Mount-root verification canonicalizes the path with `realpath(3)` before comparing it with the kernel's mount path. Foundation's URL normalization can remove `/private`, while the kernel reports `/private/var/...` for a mount requested under `/var/...`; comparing those different forms rejects a valid private mount. The FAT-image integration tests cover both an existing mount and repeated fresh private mounts with the production verifier, without replacing it with a test double. A third test runs the production writer on FAT32, replaces `encrypt=1` with `encrypt=0`, then detaches and reattaches the image before checking the exact document and absence of temporary files. Only the plan's partition metadata is stubbed for that writer test.

The helper keeps the verified root descriptor open while creating and opening the `omarchy` directory. Descriptor-relative operations reject symlinks and traversal onto another filesystem. A unique temporary file is written and synchronized before an atomic rename. After the rename, the helper attempts `fsync` and `F_FULLFSYNC` on the `omarchy` directory, and on its parent if it created `omarchy`, before a bounded regular-file readback checks the exact document. These directory syncs are best-effort because filesystem support varies; the saved-but-unconfirmed result still applies when the later unmount fails. Mount-path replacement cannot redirect these operations into another directory.

Every file and directory descriptor closes before the normal unmount attempt. If EFI is still busy, the helper reports the existing `.unconfirmed(encrypt:)` outcome after saving the document. The saved opt-out message therefore remains available for `encrypt=0`. Mount-directory cleanup uses only `rmdir`; it never recursively deletes a mounted filesystem's contents. No force unmount is used.

## Validation boundary

The busy-mount regression must fail on the unmodified source and pass with this fix. Focused Swift coverage also checks wrong mounts, read-only mounts, atomic replacement, post-write unmount failure for both encryption choices, temporary-file cleanup, symlink rejection, pinned-directory behavior after path replacement and descriptor closure before unmount.

These checks exercise temporary directories, disposable FAT32 disk images and mocked disk operations. They do not qualify a new installation, change an installed EFI partition, register a helper, sign an app or publish a release. A physical installation remains a separate check against a packaged candidate.

Local checks on 2026-11-01 used the M5 with macOS 26.6.2 (25G83), Xcode 27.2 (27B52), Swift 6.4.2 and checksum-pinned XcodeBuildMCP 2.7.0. The original busy-mount regression failed on unmodified `982094e`. Review then identified missing real-verifier coverage: two disposable FAT-image tests failed on the initial PR revision `eea78ae`, exposing the `/private` mismatch. The final FAT32 variants exercise the production verifier for existing mounts and repeated fresh private mounts without root privileges. A separate disposable FAT32 probe confirmed FSKit was in use and returned success from both `fsync` and `F_FULLFSYNC` on its directory descriptor.

The corrected source passed strict package-wide Swift formatting, all three real FAT32 integration tests, 811 complete debug tests and 797 release tests, with zero failures and one skip in each complete configuration. The tested `InstallConfESP.swift` SHA-256 is `1ae7561ec7d659906ef65bf871727243922ae8fc77f77b6f77218592f6cb2185`. The portable suite passed for the initial PR revision; these follow-ups change Swift code and its documentation. The earlier read-only probe on the M3 accepted its existing macOS 27 FSKit EFI mount and rejected another device and a subdirectory, without writing or unmounting anything. App assembly, signing and a new physical installation were not performed locally.

## The macOS VM account (model-gated option)

This section was added after the 2026-11-01 record above and is not covered by it. The macOS VM work changed `InstallConf.swift` (the `macos_vm=1` line, the credentials document and the helper's transport parser) and `InstallConfESP.swift` (the credentials write), so that record's SHA-256 is of the earlier `InstallConfESP.swift`, not the current one. Public builds show no macOS VM option today because `scripts/supported-models.json` qualifies no model (`macos_vm.qualified` is empty); the `unverified` path with its acknowledgement exists only in developer builds (`docs/macos-vm-beta.md`).

With "macOS VM" ticked on a Mac whose catalog tier offers it (in a developer build, after the explicit experimental acknowledgement an `unverified` tier requires), `install.conf` gets its fourth line, `macos_vm=1`, and the plan review asks for the VM's guest login under the checkbox. Both the username and the password are prefilled with `omarchy` (`MacOSVMAccount.defaultUsername` and `defaultPassword`); the password field has a show/hide button. The username takes lowercase letters, digits, `-` and `_`, starts with a letter, is at most 20 characters, and is not a name macOS already uses (`root`, `daemon`, `nobody`, `admin`, `guest`, `staff`, `wheel`, `everyone`, `operator`; names starting with `_` are macOS system accounts, hence the leading letter). The password is 1 to 64 printable ASCII characters without `'` (omvm types it on the guest's console inside single quotes). Either problem holds the Install button and is shown under its field.

The account is written to its own file, `omarchy/macos-vm-credentials`, after `install.conf` is confirmed, and read back. It is kept out of `install.conf` because that file is parsed in the initramfs and kept 0644 on the installed root. The ESP is FAT, so the file's permissions come from the mount, not the file: the 0600 the installer asks for is not a protection, and first boot deleting the file is what limits how long the plaintext password sits on the ESP. The app hands both documents to the helper in one XPC message (`InstallConf.transportData`); the helper splits them (`parseTransport`).

Each write first removes any `macos-vm-credentials` an earlier attempt left on the ESP, so a run without an account (or with "macOS VM" unticked) leaves no old plaintext password behind when that removal succeeds. With "macOS VM" ticked, a failed removal stops the write before `install.conf` changes; unticked, the removal is best effort, so an unrelated install never loses its encryption choice over that file, but a failed removal leaves the old file on the ESP. If the account cannot be written or read back, the installer removes whatever it wrote, keeps the confirmed `install.conf`, and reports a separate outcome: the person sees "Your guest VM login wasn’t saved, so the macOS VM will use Omarchy’s default login instead." rather than an encryption warning. If that removal fails too, the outcome says so instead (`macOSVMAccountUnconfirmed`): an unconfirmed copy may still be on the ESP until first boot removes it. First boot then finds no credentials file, and `omarchy-macos-vm` applies its own defaults, which are set in omarchy-mac-pkgs, not by this installer.

### Credentials file format (version 1)

The file is the contract with first boot (`omarchy-mac-first-boot` in omarchy-mac-pkgs' `omarchy-mac-boot`), pinned by `MacOSVMAccountTests`:

```
macos_vm_user=<username>
macos_vm_password=<password>
```

- Exactly these two lines, in this order, each ending in `\n`; anything else is rejected (`MacOSVMAccount.parse`).
- A value is everything after the first `=`, verbatim. There is no quoting and no escaping, so `$`, backtick, `;`, `"`, `\`, spaces and `=` reach the reader unchanged.
- This is injection-proof only because validation keeps each value on one line of printable ASCII (0x20 to 0x7E) without `'`: no newline, carriage return or NUL can appear, so a value can never add or split a line.
- The reader must treat the file as data: read it line by line, split at the first `=`, re-validate both values, and never `source` or `eval` it. It escapes `\` and `"` itself when it puts the values into the JSON marker `/etc/omarchy/macos-vm.enabled`.
- Values were not encoded (base64 or similar) because the existing reader already parses them safely and an encoding change would break it; any future change to the encoding must use new key names so an older reader ignores the file instead of misreading it.

What first boot does with the file (moving the account into the root-only marker, deleting the ESP copy, and `omarchy-macos-vm-credentials` handing it to the owner's `~/.config/omarchy/macos-vm-credentials` for `omarchy-macos-vm create --auto`) lives in omarchy-mac-pkgs and is not tested in this repository.
