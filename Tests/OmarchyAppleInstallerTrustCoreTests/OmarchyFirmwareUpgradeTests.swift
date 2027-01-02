#if os(macOS)
  import Foundation
  import RecoveryAccountCore
  import XCTest
  @testable import OmarchyAppleInstallerTrustCore

  final class OmarchyFirmwareUpgradeTests: XCTestCase {
    private enum F {
      static let isc = "11111111-1111-4111-8111-111111111111"
      static let mac = "22222222-2222-4222-8222-222222222222"
      static let macContainer = "33333333-3333-4333-8333-333333333333"
      static let macVGID = "34343434-3434-4343-8343-343434343434"
      static let macSys = "35353535-3535-4353-8353-353535353535"
      static let recovery = "44444444-4444-4444-8444-444444444444"
      static let gib: UInt64 = 1_073_741_824
      static let diskSize: UInt64 = 1_000_000_000_000
    }

    private struct FakeInstall {
      let stubPartUUID = "A1111111-1111-4111-8111-111111111111"
      let stubContainerUUID = "A2222222-2222-4222-8222-222222222222"
      let group = "A3333333-3333-4333-8333-333333333333"
      let sysVolUUID = "A4444444-4444-4444-8444-444444444444"
      let dataVolUUID = "A5555555-5555-4555-8555-555555555555"
      let espUUID = "A6666666-6666-4666-8666-666666666666"
      let bootUUID = "A7777777-7777-4777-8777-777777777777"
      let rootUUID = "A8888888-8888-4888-8888-888888888888"
    }

    // Minimal valid PE binary carrying a `.uname` section for PE parsing tests.
    private static func makeMinimalUKI(uname: String) -> Data {
      var bytes = [UInt8](repeating: 0, count: 0x300)
      bytes[0] = 0x4D  // 'M'
      bytes[1] = 0x5A  // 'Z'
      bytes[0x3C] = 0x80  // e_lfanew = 0x80
      bytes[0x80] = 0x50  // 'P'
      bytes[0x81] = 0x45  // 'E'
      bytes[0x86] = 1  // NumberOfSections = 1
      bytes[0x94] = 0  // SizeOfOptionalHeader = 0
      let secOff = 0x80 + 24
      let nameBytes = Array(".uname".utf8)
      for (i, b) in nameBytes.enumerated() { bytes[secOff + i] = b }
      let unameData = Array((uname + "\0").utf8)
      let vsz = unameData.count
      let rptr = 0x200
      bytes[secOff + 8] = UInt8(vsz & 0xFF)
      bytes[secOff + 9] = UInt8((vsz >> 8) & 0xFF)
      bytes[secOff + 16] = UInt8(vsz & 0xFF)
      bytes[secOff + 17] = UInt8((vsz >> 8) & 0xFF)
      bytes[secOff + 20] = UInt8(rptr & 0xFF)
      bytes[secOff + 21] = UInt8((rptr >> 8) & 0xFF)
      for (i, b) in unameData.enumerated() { bytes[rptr + i] = b }
      return Data(bytes)
    }

    private static func crc32(_ bytes: [UInt8]) -> UInt32 {
      var crc: UInt32 = 0xFFFF_FFFF
      for b in bytes {
        crc ^= UInt32(b)
        for _ in 0..<8 { crc = (crc >> 1) ^ ((crc & 1) == 0 ? 0 : 0xEDB8_8320) }
      }
      return ~crc
    }

    /// Minimal valid unfilled Aurora Mach-O Stage 1 fileset boot object (passes
    /// `MachOBootObject.check` and `Stage1BootObjectBuilder.fillMachOStage1`).
    private static func makeMinimalValidMachOStage1() -> Data {
      func le<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
        withUnsafeBytes(of: value.littleEndian, Array.init)
      }
      func name16(_ name: String) -> [UInt8] {
        Array(name.utf8) + [UInt8](repeating: 0, count: 16 - name.utf8.count)
      }
      let base: UInt64 = 0xFFFF_FE00_0700_4000
      let rawSize: UInt64 = 0x18000
      var raw = [UInt8](repeating: 0, count: Int(rawSize))
      let auraHeader =
        Array("AURALOAD".utf8) + le(UInt32(1)) + le(UInt32(1)) + le(rawSize) + le(UInt64(0))
      raw.replaceSubrange(0x808..<(0x808 + auraHeader.count), with: auraHeader)
      let magic = Array("AURORA-S1-CFG01\0".utf8)
      let body = le(UInt32(1)) + le(UInt32(0)) + [UInt8](repeating: 0, count: 40 + 192)
      let crc = crc32(body)
      let block = magic + body + le(crc)
      raw.replaceSubrange(0x9000..<(0x9000 + block.count), with: block)
      let tail = Array("STACKBOT".utf8)
      raw.replaceSubrange((raw.count - tail.count)..<raw.count, with: tail)

      func seg(_ name: String, _ offset: UInt64, _ size: UInt64) -> [UInt8] {
        le(UInt32(0x19)) + le(UInt32(72)) + name16(name)
          + le(base + offset) + le(size) + le(offset) + le(size)
          + le(UInt32(1)) + le(UInt32(1)) + le(UInt32(0)) + le(UInt32(0))
      }
      let info = 0x10000 + rawSize
      let linkedit = info + 0x4000
      var regs = [UInt64](repeating: 0, count: 34)
      regs[32] = base + 0x10800
      var thread = le(UInt32(5)) + le(UInt32(16 + 34 * 8)) + le(UInt32(6)) + le(UInt32(0x44))
      for r in regs { thread += le(r) }
      let cmds =
        seg("__TEXT", 0, 0x8000)
        + seg("__PRELINK_TEXT", 0x8000, 0x8000)
        + seg("__TEXT_EXEC", 0x10000, rawSize)
        + seg("__PRELINK_INFO", info, 0x4000)
        + seg("__LINKEDIT", linkedit, 0x4000)
        + thread
      let hdr =
        le(UInt32(0xFEED_FACF)) + le(UInt32(0x0100_000C)) + le(UInt32(0xC000_0002))
        + le(UInt32(12)) + le(UInt32(6)) + le(UInt32(cmds.count))
        + le(UInt32(0)) + le(UInt32(0))
      var data = [UInt8](repeating: 0, count: Int(linkedit + 0x4000))
      data.replaceSubrange(0..<(hdr.count + cmds.count), with: hdr + cmds)
      data.replaceSubrange(0x10000..<(0x10000 + raw.count), with: raw)
      return Data(data)
    }

    private static func makeReadinessFiles(
      chip: FirmwareUpgradeChip,
      kernel: String = "7.3.0-24-aurora",
      ukiKernel: String? = nil,
      uboot: String = "2026.07.aurora13-1",
      dwc3InUKI: Bool = true,
      deepSleepRegressed: Bool = false,
      touchIDOff: Bool? = true,
      includeCTXRMarker: Bool = true,
      overrideLimineHash: String? = nil,
      overrideStage1Bytes: Data? = nil,
      includeOptionalAsm2214: Bool = false
    ) -> FirmwareUpgradeReadinessFiles {
      let stage1 = overrideStage1Bytes ?? makeMinimalValidMachOStage1()
      let stage2 = Data(
        (includeCTXRMarker && chip.usesExecuteWindow
          ? "AURA-B23.3-STAGE2-aurora,ctxr-exec-window"
          : "AURA-B23.3-STAGE2-STANDARD").utf8)
      let uki = makeMinimalUKI(uname: ukiKernel ?? kernel)
      let hash = overrideLimineHash ?? BLAKE2b512.hexDigest(uki)
      let limine = Data(
        "timeout: 3\n/Omarchy\n  protocol: efi\n  path: boot():/EFI/Linux/omarchy_linux-aurora.efi#\(hash)\n"
          .utf8)
      let bootAA64 = Data("LIMINE-BOOTAA64-EFI".utf8)
      let vendorfwTar = Data("VENDORFW-TAR".utf8)
      let vendorfwCpio = Data("VENDORFW-CPIO".utf8)
      let vendorfwManifest = Data("MANIFEST-TXT\n".utf8)
      let asm2214: Data? = includeOptionalAsm2214 ? Data("ASM2214-BIN".utf8) : nil

      let readiness = FirmwareUpgradeReadiness(
        schema: 1,
        targetFirmware: "27.2",
        chip: chip.rawValue,
        generatedAt: "2027-01-01T12:00:00Z",
        kernelVersion: kernel,
        ubootVersion: uboot,
        dwc3InUKI: dwc3InUKI,
        deepSleepRegressed: deepSleepRegressed,
        touchIDOff: touchIDOff,
        stage1Path: "omarchy/upgrade-272/aura-boot.macho",
        stage1SHA256: SHA256Digest(hashing: stage1).hexadecimal,
        stage2Path: chip.expectedStage2Path,
        stage2SHA256: SHA256Digest(hashing: stage2).hexadecimal,
        ukiPath: "EFI/Linux/omarchy_linux-aurora.efi",
        ukiSHA256: SHA256Digest(hashing: uki).hexadecimal,
        limineConfPath: "limine.conf",
        limineConfSHA256: SHA256Digest(hashing: limine).hexadecimal,
        bootAA64Path: "EFI/BOOT/BOOTAA64.EFI",
        bootAA64SHA256: SHA256Digest(hashing: bootAA64).hexadecimal,
        vendorfwTarSHA256: SHA256Digest(hashing: vendorfwTar).hexadecimal,
        vendorfwCpioSHA256: SHA256Digest(hashing: vendorfwCpio).hexadecimal,
        vendorfwManifestSHA256: SHA256Digest(hashing: vendorfwManifest).hexadecimal,
        vendorfwOptionalAsm2214SHA256: asm2214.map { SHA256Digest(hashing: $0).hexadecimal }
      )
      let json = try! JSONEncoder().encode(readiness)
      return FirmwareUpgradeReadinessFiles(
        readinessJSON: json,
        stage1Bytes: stage1,
        stage2Bytes: stage2,
        ukiBytes: uki,
        limineConfBytes: limine,
        bootAA64Bytes: bootAA64,
        vendorfwTarBytes: vendorfwTar,
        vendorfwCpioBytes: vendorfwCpio,
        vendorfwManifestBytes: vendorfwManifest,
        vendorfwOptionalAsm2214Bytes: asm2214
      )
    }

    private final class FakeUpgradeDisk: FirmwareUpgradeOperating, @unchecked Sendable {
      var activeResize = false
      var chip: String
      var boardTarget: String
      var macOSVersion = "27.3.1"
      var ownerPlistsPresent = true
      var macOSCurrentBytes: UInt64 = 488_000_000_000
      var macOSMaximumBytes: UInt64 = 488_000_000_000
      var macOSMinimumNoGuardBytes: UInt64 = 200_000_000_000
      var macOSMinimumPreferredBytes: UInt64? = 220_000_000_000
      var macOSPartitionBytes: UInt64 = 488_000_000_000
      var oldFirmwareVersion: String? = "14.8.3 (stub)"
      var esp1ReadinessFiles: FirmwareUpgradeReadinessFiles?
      var preflightFailure: String?
      var preflightChecked = false
      var currentDefaultBootGroupUUID: String?
      var journal: FirmwareUpgradeJournal?
      var state: RemovalSnapshot
      let oldInstall = FakeInstall()

      var stub2PartUUID = "B1111111-1111-4111-8111-111111111111"
      var stub2ContainerUUID = "B2222222-2222-4222-8222-222222222222"
      var stub2VGID = "B3333333-3333-4333-8333-333333333333"
      var stub2SystemUUID = "B4444444-4444-4444-8444-444444444444"
      var stub2PrebootUUID = "B5555555-5555-4555-8555-555555555555"

      var stubStateOverride: UpgradeStubContainerState?
      var stubPopulated = false
      var recoveryArmed = false
      var postRecoveryApplied = false
      var failShrink = false
      var failShrinkLeavesGap = false
      var failShrinkTrapsContainer = false
      var failPopulate = false
      var failArm = false
      var failArmAfterStep3a = false
      var failRestoreDefault = false
      var failReadDefaultBoot = false
      var failGrowAfterUndo = false
      var retiredJournalReasons = [String]()
      var operations = [String]()

      init(
        chip: String = "t6034",
        boardTarget: String = "J514m",
        oldStubSize: UInt64 = 2_499_805_184
      ) {
        self.chip = chip
        self.boardTarget = boardTarget
        self.currentDefaultBootGroupUUID = oldInstall.group
        if let parsedChip = FirmwareUpgradeChip(rawValue: chip) {
          self.esp1ReadinessFiles = OmarchyFirmwareUpgradeTests.makeReadinessFiles(chip: parsedChip)
        }
        let macOffset: UInt64 = 524_288_000
        let macSize: UInt64 = 488_000_000_000
        let oldStubOff = macOffset + macSize
        let espOff = oldStubOff + oldStubSize
        let bootOff = espOff + 524_288_000
        let rootOff = bootOff + 1_073_741_824
        let recOff = F.diskSize - 5_368_709_120
        let rootSize = recOff - rootOff
        self.state = RemovalSnapshot(
          disk: "disk0",
          devicePath: "/dev/disk0",
          diskSize: F.diskSize,
          macOSStoreUUID: F.mac,
          macOSContainerUUID: F.macContainer,
          partitions: [
            RemovalPartition(
              identifier: "disk0s1", uuid: F.isc, type: "Apple_APFS_ISC",
              offset: 24_576, size: 524_263_424, name: "iSCPreboot"),
            RemovalPartition(
              identifier: "disk0s2", uuid: F.mac, type: "Apple_APFS",
              offset: macOffset, size: macSize, name: "Container"),
            RemovalPartition(
              identifier: "disk0s4", uuid: oldInstall.stubPartUUID, type: "Apple_APFS",
              offset: oldStubOff, size: oldStubSize, name: "Omarchy"),
            RemovalPartition(
              identifier: "disk0s5", uuid: oldInstall.espUUID, type: "EFI",
              offset: espOff, size: 524_288_000, name: "EFI - OMARC"),
            RemovalPartition(
              identifier: "disk0s6", uuid: oldInstall.bootUUID, type: "Linux Filesystem",
              offset: bootOff, size: 1_073_741_824, name: "Boot"),
            RemovalPartition(
              identifier: "disk0s7", uuid: oldInstall.rootUUID, type: "Linux Filesystem",
              offset: rootOff, size: rootSize, name: "Root"),
            RemovalPartition(
              identifier: "disk0s3", uuid: F.recovery, type: "Apple_APFS_Recovery",
              offset: recOff, size: 5_368_709_120, name: "Recovery"),
          ],
          containers: [
            RemovalContainer(
              uuid: F.macContainer, storeUUID: F.mac,
              volumes: [
                RemovalVolume(
                  uuid: F.macSys, name: "Macintosh HD",
                  roles: ["System"], group: F.macVGID, identifier: "disk3s1"),
                RemovalVolume(
                  uuid: F.macVGID, name: "Macintosh HD - Data",
                  roles: ["Data"], group: F.macVGID, identifier: "disk3s5"),
                RemovalVolume(
                  uuid: "36363636-3636-4363-8363-363636363636", name: "Preboot",
                  roles: ["Preboot"], group: nil, identifier: "disk3s2"),
                RemovalVolume(
                  uuid: "37373737-3737-4373-8373-373737373737", name: "Recovery",
                  roles: ["Recovery"], group: nil, identifier: "disk3s3"),
                RemovalVolume(
                  uuid: "38383838-3838-4383-8383-383838383838", name: "VM",
                  roles: ["VM"], group: nil, identifier: "disk3s6"),
              ]),
            RemovalContainer(
              uuid: oldInstall.stubContainerUUID,
              storeUUID: oldInstall.stubPartUUID,
              volumes: [
                RemovalVolume(
                  uuid: oldInstall.sysVolUUID, name: "Omarchy",
                  roles: ["System"], group: oldInstall.group, identifier: "disk4s1"),
                RemovalVolume(
                  uuid: oldInstall.dataVolUUID, name: "Omarchy - Data",
                  roles: ["Data"], group: oldInstall.group, identifier: "disk4s2"),
                RemovalVolume(
                  uuid: "A9111111-1111-4111-8111-111111111111", name: "Preboot",
                  roles: ["Preboot"], group: nil, identifier: "disk4s3"),
                RemovalVolume(
                  uuid: "A9222222-2222-4222-8222-222222222222", name: "Recovery",
                  roles: ["Recovery"], group: nil, identifier: "disk4s4"),
              ]),
          ],
          macOSContainerCeiling: macSize,
          macOSContainerFree: 0
        )
      }

      func hasActiveResizeProcess() -> Bool { activeResize }

      func hostFacts() throws -> FirmwareUpgradeHostFacts {
        FirmwareUpgradeHostFacts(
          chip: chip,
          boardTarget: boardTarget,
          macOSVersion: macOSVersion,
          macOSVGID: F.macVGID,
          ownerUsername: "jane",
          ownerPlistsPresent: ownerPlistsPresent,
          macOSCurrentBytes: macOSCurrentBytes,
          macOSMaximumBytes: macOSMaximumBytes,
          macOSMinimumNoGuardBytes: macOSMinimumNoGuardBytes,
          macOSMinimumPreferredBytes: macOSMinimumPreferredBytes,
          macOSPartitionBytes: macOSPartitionBytes
        )
      }

      func snapshot() throws -> RemovalSnapshot { state }

      func readDiskState(macOSPartUUID: String, disk: String) throws -> FirmwareUpgradeDiskState {
        FirmwareUpgradeDiskState(
          macOSCurrentBytes: macOSCurrentBytes,
          macOSMaximumBytes: macOSMaximumBytes,
          macOSPartitionBytes: macOSPartitionBytes,
          partitionUUIDs: state.partitions.map(\.uuid).sorted()
        )
      }

      func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
        let fixtureInstall = RemovalFixtures.Install(
          name: installation.name,
          stub: oldInstall.stubPartUUID,
          esp: oldInstall.espUUID,
          linux: [oldInstall.bootUUID, oldInstall.rootUUID],
          group: oldInstall.group
        )
        return RemovalEvidence(files: RemovalFixtures.files(for: fixtureInstall, in: state))
      }

      func readOldFirmwareVersion(for installation: RemovalInstallation, disk: String) throws
        -> String?
      {
        oldFirmwareVersion
      }

      func readESP1Readiness(
        for installation: RemovalInstallation, disk: String
      ) throws -> FirmwareUpgradeReadinessFiles? {
        esp1ReadinessFiles
      }

      func verifyPreflightAssets(
        bootMode: RecoveryBootMode,
        stagingRequiredBytes: UInt64
      ) throws {
        preflightChecked = true
        operations.append("preflight:\(bootMode.rawValue)")
        if let msg = preflightFailure {
          throw OmarchyFirmwareUpgradeFailure(message: msg)
        }
      }

      func readCurrentDefaultBootGroupUUID() throws -> String? {
        if failReadDefaultBoot {
          throw OmarchyFirmwareUpgradeFailure(message: "bless --getBoot --plist failed")
        }
        return currentDefaultBootGroupUUID
      }

      func loadJournal() throws -> FirmwareUpgradeJournal? { journal }

      func saveJournal(_ journal: FirmwareUpgradeJournal) throws {
        self.journal = journal
        operations.append("saveJournal:\(journal.phase.rawValue)")
      }

      func inspectUpgradeStub(
        stubPartUUID: String, containerUUID: String, stubName: String, disk: String
      ) throws -> UpgradeStubContainerState {
        if let override = stubStateOverride { return override }
        guard state.partitions.contains(where: { $0.uuid == stubPartUUID }),
          state.containers.contains(where: {
            $0.storeUUID == stubPartUUID && $0.uuid == containerUUID
          })
        else {
          throw OmarchyFirmwareUpgradeFailure(message: "Recorded stub missing")
        }
        if recoveryArmed {
          return .populatedArmed(
            vgid: stub2VGID, systemUUID: stub2SystemUUID, prebootUUID: stub2PrebootUUID)
        }
        if stubPopulated {
          return .populatedUnarmed(
            vgid: stub2VGID, systemUUID: stub2SystemUUID, prebootUUID: stub2PrebootUUID)
        }
        return .bare
      }

      func shrinkMacOS(macOSPartUUID: String, toBytes: UInt64, disk: String) throws {
        operations.append("shrink:\(toBytes)")
        if failShrink {
          if failShrinkTrapsContainer {
            macOSCurrentBytes = toBytes
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "diskutil failed: Error -69606: A problem occurred while resizing APFS Container structures"
            )
          }
          if failShrinkLeavesGap {
            applyMacOSResize(toBytes: toBytes, shrinkPartition: true)
            throw OmarchyFirmwareUpgradeFailure(message: "interrupted after shrink")
          }
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "diskutil failed: Error -69606: A problem occurred while resizing APFS Container structures"
          )
        }
        applyMacOSResize(toBytes: toBytes, shrinkPartition: true)
      }

      private func applyMacOSResize(toBytes: UInt64, shrinkPartition: Bool) {
        macOSCurrentBytes = toBytes
        if shrinkPartition {
          macOSPartitionBytes = toBytes
          let updatedParts = state.partitions.map { p in
            p.uuid == F.mac
              ? RemovalPartition(
                identifier: p.identifier, uuid: p.uuid, type: p.type,
                offset: p.offset, size: toBytes, name: p.name)
              : p
          }
          state = RemovalSnapshot(
            disk: state.disk, devicePath: state.devicePath, diskSize: state.diskSize,
            macOSStoreUUID: state.macOSStoreUUID, macOSContainerUUID: state.macOSContainerUUID,
            partitions: updatedParts, containers: state.containers,
            macOSContainerCeiling: toBytes,
            macOSContainerFree: state.macOSContainerFree
          )
        }
      }

      func addUpgradeAPFSStub(
        macOSPartUUID: String,
        stubName: String,
        beforePartitionUUIDs: Set<String>,
        beforeContainerUUIDs: Set<String>,
        disk: String
      ) throws -> CreatedUpgradeStub {
        operations.append("addStub:\(stubName)")
        let mac = state.partitions.first { $0.uuid == F.mac }!
        let newOff = mac.offset + mac.size
        let newSize = OmarchyFirmwareUpgradePlan.stubBytes
        let newPart = RemovalPartition(
          identifier: "disk0s8", uuid: stub2PartUUID, type: "Apple_APFS",
          offset: newOff, size: newSize, name: stubName)
        let newCont = RemovalContainer(
          uuid: stub2ContainerUUID, storeUUID: stub2PartUUID,
          volumes: [
            RemovalVolume(
              uuid: "B9999999-9999-4999-8999-999999999999",
              name: stubName, roles: [], group: nil, identifier: "disk5s1")
          ])
        macOSMaximumBytes = macOSCurrentBytes
        state = RemovalSnapshot(
          disk: state.disk, devicePath: state.devicePath, diskSize: state.diskSize,
          macOSStoreUUID: state.macOSStoreUUID, macOSContainerUUID: state.macOSContainerUUID,
          partitions: state.partitions + [newPart],
          containers: state.containers + [newCont],
          macOSContainerCeiling: state.macOSContainerCeiling,
          macOSContainerFree: state.macOSContainerFree
        )
        return CreatedUpgradeStub(
          sliceIdentifier: "disk0s8", partUUID: stub2PartUUID,
          containerReference: "disk5", containerUUID: stub2ContainerUUID,
          dataVolumeIdentifier: "disk5s1")
      }

      func populateStubAndRecovery(
        journal: FirmwareUpgradeJournal,
        readiness: FirmwareUpgradeReadiness,
        espFiles: FirmwareUpgradeReadinessFiles,
        authorization: MachineOwnerAuthorization?,
        disk: String
      ) async throws -> PopulatedUpgradeStub {
        operations.append("populateStubAndRecovery:\(readiness.stage2Path)")
        if failPopulate {
          throw OmarchyFirmwareUpgradeFailure(message: "AppleStubBuilder IPSW download failed")
        }
        stubPopulated = true
        return PopulatedUpgradeStub(
          stubVGID: stub2VGID,
          stubSystemUUID: stub2SystemUUID,
          stubPrebootUUID: stub2PrebootUUID
        )
      }

      func armUpgradeForRecovery(
        journal: FirmwareUpgradeJournal,
        authorization: MachineOwnerAuthorization?,
        disk: String
      ) throws {
        operations.append("armUpgradeForRecovery:\(journal.priorDefaultGroupUUID ?? "nil")")
        if failArmAfterStep3a {
          recoveryArmed = true
          currentDefaultBootGroupUUID = stub2VGID
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Simulated interruption after selecting “\(journal.upgradeStubName)” as startup disk."
          )
        }
        if failArm {
          throw OmarchyFirmwareUpgradeFailure(
            message: "Preparing “\(journal.upgradeStubName)” for Recovery failed.")
        }
        recoveryArmed = true
        // Fresh-install order: Omarchy 27.2 stays the default startup disk
        // until Recovery approves it (or Undo / Restore puts old default back).
        currentDefaultBootGroupUUID = stub2VGID
      }

      func restorePreviousDefaultBoot(
        journal: FirmwareUpgradeJournal,
        authorization: MachineOwnerAuthorization?,
        disk: String
      ) throws {
        operations.append("restorePreviousDefaultBoot:\(journal.priorDefaultGroupUUID ?? "nil")")
        if failRestoreDefault {
          throw OmarchyFirmwareUpgradeFailure(
            message: "Could not restore previous startup disk.")
        }
        currentDefaultBootGroupUUID = journal.priorDefaultGroupUUID
      }

      func applyPostRecoveryLogoAndBootable(journal: FirmwareUpgradeJournal, disk: String) throws {
        operations.append("postRecoveryLogoAndBootable")
        postRecoveryApplied = true
      }

      func deleteUpgradeStubContainer(
        stubPartUUID: String,
        stubContainerUUID: String,
        macOSStoreUUID: String,
        macOSContainerUUID: String,
        oldStubPartUUID: String,
        oldStubContainerUUID: String,
        stubName: String,
        disk: String
      ) throws {
        operations.append("deleteUpgradeStubContainer:\(stubPartUUID)")
        guard let removed = state.partitions.first(where: { $0.uuid == stubPartUUID }) else {
          throw OmarchyFirmwareUpgradeFailure(message: "stub not found")
        }
        state = RemovalSnapshot(
          disk: state.disk, devicePath: state.devicePath, diskSize: state.diskSize,
          macOSStoreUUID: state.macOSStoreUUID, macOSContainerUUID: state.macOSContainerUUID,
          partitions: state.partitions.filter { $0.uuid != stubPartUUID },
          containers: state.containers.filter { $0.uuid != stubContainerUUID },
          macOSContainerCeiling: state.macOSContainerCeiling,
          macOSContainerFree: state.macOSContainerFree
        )
        macOSMaximumBytes = macOSCurrentBytes + removed.size
        stubPopulated = false
        recoveryArmed = false
        stubStateOverride = nil
      }

      func growMacOSAfterUndo(
        macOSPartUUID: String,
        macOSContainerUUID: String,
        absentStubPartUUID: String?,
        disk: String
      ) throws {
        operations.append("growMacOSAfterUndo:\(macOSPartUUID)")
        if failGrowAfterUndo {
          throw OmarchyFirmwareUpgradeFailure(message: "Simulated transient grow failure")
        }
        if let absentStubPartUUID,
          state.partitions.contains(where: { $0.uuid == absentStubPartUUID })
        {
          throw OmarchyFirmwareUpgradeFailure(message: "stub still present")
        }
        let target = macOSMaximumBytes
        macOSCurrentBytes = target
        macOSPartitionBytes = target
        state = RemovalSnapshot(
          disk: state.disk, devicePath: state.devicePath, diskSize: state.diskSize,
          macOSStoreUUID: state.macOSStoreUUID, macOSContainerUUID: state.macOSContainerUUID,
          partitions: state.partitions.map { p in
            p.uuid == macOSPartUUID
              ? RemovalPartition(
                identifier: p.identifier, uuid: p.uuid, type: p.type, offset: p.offset,
                size: target, name: p.name) : p
          },
          containers: state.containers,
          macOSContainerCeiling: target,
          macOSContainerFree: state.macOSContainerFree
        )
      }

      func retireJournal(reason: String) throws {
        operations.append("retireJournal:\(reason)")
        retiredJournalReasons.append(reason)
        journal = nil
      }
    }

    // MARK: 1. Real `hw.targettype` & Chip Policy Tests

    func testRealHwTargetTypeBoardPolicyAcceptsM3M4WithoutAPAndRefusesM1M2NeoAndAPSuffix() throws {
      // Real macOS `hw.targettype` strings (NO "AP" suffix — matches MacHostInspection.swift:251)
      XCTAssertEqual(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t6034", boardTarget: "J514m"), .t6034)
      XCTAssertEqual(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t6040", boardTarget: "J616s"), .t6040)
      XCTAssertEqual(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t8122", boardTarget: "J613"), .t8122)
      XCTAssertEqual(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t8132", boardTarget: "J604"), .t8132)
      XCTAssertEqual(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t6034", boardTarget: "apple,j514m"), .t6034)

      // Old bogus "AP"-suffixed names must be rejected (matches scripts/supported-models.json)
      XCTAssertThrowsError(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t6034", boardTarget: "J514mAP"))
      XCTAssertThrowsError(
        try FirmwareUpgradeBoardPolicy.validate(chip: "t6040", boardTarget: "J616sAP"))

      // M1, M2, A18 Pro (Neo), M5/unknown, chip/board mismatch all refused
      for (chip, board) in [
        ("t8103", "J313"), ("t6000", "J314s"), ("t8112", "J413"),
        ("t6020", "J414s"), ("t8140", "J700"), ("t8152", "J999"),
        ("t6034", "J613"), ("t6034", "J999"),
      ] {
        XCTAssertThrowsError(
          try FirmwareUpgradeBoardPolicy.validate(chip: chip, boardTarget: board),
          "Expected refusal for \(chip)/\(board)")
      }
    }

    // MARK: 2. RFC 7693 BLAKE2b-512 & Single-ESP Stage 1 Path Proof

    func testBLAKE2b512MatchesRFC7693Vectors() {
      XCTAssertEqual(
        BLAKE2b512.hexDigest(Data()),
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
      )
      XCTAssertEqual(
        BLAKE2b512.hexDigest(Data("abc".utf8)),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
      )
    }

    func testStage1ConfigBlockAcceptsT6034UpgradeStage2PathOnSharedESP1() throws {
      let unfilled = Self.makeMinimalValidMachOStage1()
      try MachOBootObject.check(unfilled)
      let espUUID = "a6666666-6666-4666-8666-666666666666"
      let path = "omarchy/upgrade-272/boot.bin"
      let filled = try Stage1BootObjectBuilder.fillMachOStage1(
        image: unfilled, espUUID: espUUID, stage2Path: path)
      try MachOBootObject.check(filled)
      let parsed = try Stage1Configuration.read(filled)
      XCTAssertEqual(parsed.espUUID, espUUID)
      XCTAssertEqual(parsed.stage2Path, path)
    }

    // MARK: 3. Full Preflight Before Any Disk Write

    func testRefusesWrongLimineBLAKE2bHashMissingVendorfwBadStage1AndFailedPreflightBeforeAnyWrite()
    {
      // Wrong 128-hex Limine hash (must NOT pass just because "#" exists!)
      let badHash = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      badHash.esp1ReadinessFiles = Self.makeReadinessFiles(
        chip: .t6034, overrideLimineHash: String(repeating: "0", count: 128))
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: badHash))
      XCTAssertTrue(badHash.operations.isEmpty)

      // Missing/tampered vendorfw/firmware.tar (required by RecoveryBaseline.swift:9)
      let badTar = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      let valid = Self.makeReadinessFiles(chip: .t6034)
      badTar.esp1ReadinessFiles = FirmwareUpgradeReadinessFiles(
        readinessJSON: valid.readinessJSON,
        stage1Bytes: valid.stage1Bytes,
        stage2Bytes: valid.stage2Bytes,
        ukiBytes: valid.ukiBytes,
        limineConfBytes: valid.limineConfBytes,
        bootAA64Bytes: valid.bootAA64Bytes,
        vendorfwTarBytes: Data("TAMPERED-TAR".utf8),
        vendorfwCpioBytes: valid.vendorfwCpioBytes,
        vendorfwManifestBytes: valid.vendorfwManifestBytes)
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: badTar))

      // Invalid Stage 1 Mach-O on ESP1 (fails MachOBootObject.check before any shrink)
      let badStage1 = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      badStage1.esp1ReadinessFiles = Self.makeReadinessFiles(
        chip: .t6034, overrideStage1Bytes: Data("NOT-A-MACHO-STAGE1".utf8))
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: badStage1))

      // UKI PE .uname older than 7.3.0-24 (even if JSON lied)
      let staleUKI = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      staleUKI.esp1ReadinessFiles = Self.makeReadinessFiles(
        chip: .t6034, kernel: "7.3.0-24-aurora", ukiKernel: "7.3.0-1-aurora")
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: staleUKI))

      // M4 execute-window missing aurora,ctxr-exec-window
      let noCtxr = FakeUpgradeDisk(chip: "t8132", boardTarget: "J604")
      noCtxr.esp1ReadinessFiles = Self.makeReadinessFiles(chip: .t8132, includeCTXRMarker: false)
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: noCtxr))

      // Preflight fails (e.g. IPSW unreachable, bad Recovery template, low staging space) BEFORE shrink!
      let badPreflight = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      badPreflight.preflightFailure = "Could not reach Apple’s macOS 27.2 restore image"
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: badPreflight))
      XCTAssertTrue(badPreflight.preflightChecked)
      XCTAssertFalse(badPreflight.operations.contains { $0.hasPrefix("shrink:") })
    }

    func testRefusesReadinessMissingOrFalseTouchIDOffBeforeAnyWrite() async throws {
      // Missing "touchIDOff" key (readiness file from an older preparation).
      let missingField = FakeUpgradeDisk(chip: "t8122", boardTarget: "J613")
      missingField.esp1ReadinessFiles = Self.makeReadinessFiles(chip: .t8122, touchIDOff: nil)
      let missingJSON = String(
        decoding: missingField.esp1ReadinessFiles!.readinessJSON, as: UTF8.self)
      XCTAssertFalse(missingJSON.contains("touchIDOff"))
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: missingField)) { error in
        XCTAssertTrue(error.localizedDescription.contains("older preparation"))
        XCTAssertTrue(error.localizedDescription.contains("Touch ID is off"))
      }
      XCTAssertTrue(missingField.operations.isEmpty)

      // Explicit "touchIDOff": false gives a Touch ID unsupported message, not "Update Omarchy".
      let falseField = FakeUpgradeDisk(chip: "t8122", boardTarget: "J613")
      falseField.esp1ReadinessFiles = Self.makeReadinessFiles(chip: .t8122, touchIDOff: false)
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: falseField)) { error in
        XCTAssertTrue(error.localizedDescription.contains("Touch ID is set up"))
        XCTAssertFalse(error.localizedDescription.contains("Update Omarchy"))
      }
      XCTAssertTrue(falseField.operations.isEmpty)

      // Explicit "touchIDOff": true passes verification.
      let okDisk = FakeUpgradeDisk(chip: "t8122", boardTarget: "J613")
      okDisk.esp1ReadinessFiles = Self.makeReadinessFiles(chip: .t8122, touchIDOff: true)
      let plan = try OmarchyFirmwareUpgradePlan(disks: okDisk)
      XCTAssertEqual(plan.readiness?.touchIDOff, true)

      // Resuming at .recoveryArmed must ALSO re-verify readiness (and touchIDOff), offering Undo.
      let armedDisk = FakeUpgradeDisk(chip: "t8122", boardTarget: "J613")
      armedDisk.esp1ReadinessFiles = Self.makeReadinessFiles(chip: .t8122, touchIDOff: true)
      let initialPlan = try OmarchyFirmwareUpgradePlan(disks: armedDisk)
      _ = try await OmarchyFirmwareUpgradeExecutor(disks: armedDisk).execute(initialPlan)
      XCTAssertEqual(armedDisk.journal?.phase, .recoveryArmed)
      armedDisk.operations.removeAll()

      for badReadiness in [
        Self.makeReadinessFiles(chip: .t8122, touchIDOff: nil),
        Self.makeReadinessFiles(chip: .t8122, touchIDOff: false),
      ] {
        armedDisk.esp1ReadinessFiles = badReadiness
        XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: armedDisk, action: .prepare)) {
          error in
          let failure = error as? OmarchyFirmwareUpgradeFailure
          XCTAssertEqual(failure?.canUndo, true)
        }
        XCTAssertFalse(armedDisk.operations.contains { $0.hasPrefix("armUpgradeForRecovery") })
      }
      // Missing readiness file (e.g. removed after enabling Touch ID) also refuses .recoveryArmed resume.
      armedDisk.esp1ReadinessFiles = nil
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: armedDisk, action: .prepare)) {
        error in
        XCTAssertEqual((error as? OmarchyFirmwareUpgradeFailure)?.canUndo, true)
      }

      // Undo succeeds even when readiness has touchIDOff: nil, touchIDOff: false, or is missing.
      for undoReadiness: FirmwareUpgradeReadinessFiles? in [
        Self.makeReadinessFiles(chip: .t8122, touchIDOff: nil),
        Self.makeReadinessFiles(chip: .t8122, touchIDOff: false),
        nil,
      ] {
        armedDisk.esp1ReadinessFiles = undoReadiness
        let undoPlan = try OmarchyFirmwareUpgradePlan(disks: armedDisk, action: .undo)
        XCTAssertEqual(undoPlan.action, .undo)
      }
    }

    // MARK: 4. Unified Single-ESP `Installer → Recovery → Done!` Flow (T6034, M3, M4)

    func testT6034SingleESPFullFlowCarvesOnceUsesSidecarStage2AndRestoresPriorDefault() async throws
    {
      let disk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      let originalPartitions = disk.state.partitions
      let plan = try OmarchyFirmwareUpgradePlan(disks: disk)
      let ticket = plan.ticket(id: UUID())

      XCTAssertTrue(disk.preflightChecked)
      XCTAssertEqual(ticket.mode, .sharedESP)
      XCTAssertEqual(ticket.spaceRequiredBytes, 6_000_000_000)
      XCTAssertEqual(ticket.macOSBytesAfter, 488_000_000_000 - 6_000_000_000)
      XCTAssertEqual(ticket.plannedChanges.count, 3)
      XCTAssertTrue(ticket.handoffInstructions.contains { $0.contains("Omarchy 27.2") })
      XCTAssertFalse(
        ticket.handoffInstructions.contains { $0.contains("choose Options → Continue") })

      let reply = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(plan)
      XCTAssertTrue(reply.completed)
      XCTAssertEqual(disk.journal?.phase, .recoveryArmed)
      XCTAssertEqual(disk.journal?.priorDefaultGroupUUID, disk.oldInstall.group)
      // Fresh-install order: 27.2 stays the default from the end of Prepare.
      XCTAssertEqual(disk.currentDefaultBootGroupUUID, disk.stub2VGID)
      XCTAssertEqual(disk.journal?.needsDefaultRestore, true)
      XCTAssertTrue(
        disk.operations.contains("populateStubAndRecovery:omarchy/upgrade-272/boot.bin"))
      XCTAssertEqual(disk.operations.filter { $0.hasPrefix("shrink:") }.count, 1)
      XCTAssertTrue(disk.operations.contains("armUpgradeForRecovery:\(disk.oldInstall.group)"))
      for orig in originalPartitions where orig.uuid != F.mac {
        XCTAssertTrue(disk.state.partitions.contains(orig))
      }
      XCTAssertFalse(disk.operations.contains { $0.contains("delete") || $0.contains("erase") })
    }

    func testM3AndM4SingleESPFlowUsesExpectedStage2Paths() async throws {
      for (chip, board, expectedPath) in [
        ("t8122", "J613", "m1n1/boot.bin"),
        ("t6040", "J616s", "m1n1/boot-ctxr.bin"),
        ("t8132", "J604", "m1n1/boot-ctxr.bin"),
      ] {
        let disk = FakeUpgradeDisk(chip: chip, boardTarget: board)
        let plan = try OmarchyFirmwareUpgradePlan(disks: disk)
        let reply = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(plan)
        XCTAssertTrue(reply.completed)
        XCTAssertTrue(disk.operations.contains("populateStubAndRecovery:\(expectedPath)"))
      }
    }

    // MARK: 5. Resume Matrix From Every Point (Including Partly Built & Finished 27.2 Area)

    func testResumeFromEveryStageIncludingPartialAndFinished272Area() async throws {
      // A) Shrink interrupted leaving 6 GB gap -> resumes at addStub without double-shrinking
      let gapDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      gapDisk.failShrink = true
      gapDisk.failShrinkLeavesGap = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: gapDisk).execute(
          try OmarchyFirmwareUpgradePlan(disks: gapDisk))
        XCTFail("Expected shrink interruption")
      } catch {}
      XCTAssertEqual(gapDisk.journal?.phase, .macOSShrunkForStub)
      gapDisk.failShrink = false
      gapDisk.failShrinkLeavesGap = false
      gapDisk.operations = []
      let gapPlan2 = try OmarchyFirmwareUpgradePlan(disks: gapDisk)
      XCTAssertEqual(gapPlan2.spaceRequiredBytes, 0)
      let gapReply = try await OmarchyFirmwareUpgradeExecutor(disks: gapDisk).execute(gapPlan2)
      XCTAssertTrue(gapReply.completed)
      XCTAssertEqual(gapDisk.operations.filter { $0.hasPrefix("shrink:") }.count, 0)

      // B) Partly built 27.2 area (AppleStubBuilder failed mid-way after creating roles) -> refuses & offers Undo Upgrade (never Remove Omarchy for only 27.2)
      let partialDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      partialDisk.failPopulate = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: partialDisk).execute(
          try OmarchyFirmwareUpgradePlan(disks: partialDisk))
        XCTFail("Expected populate failure")
      } catch {}
      XCTAssertEqual(partialDisk.journal?.phase, .stubCreated)
      partialDisk.stubStateOverride = .partial(detail: "container disk5 has 2 volumes")
      do {
        _ = try OmarchyFirmwareUpgradePlan(disks: partialDisk)
        XCTFail("Expected refusal for partly built 27.2 area")
      } catch let failure as OmarchyFirmwareUpgradeFailure {
        XCTAssertTrue(failure.message.contains("partly built"))
        XCTAssertTrue(failure.message.contains("Undo Upgrade"))
        XCTAssertTrue(failure.canUndo)
        XCTAssertFalse(
          failure.message.contains("remove only “Omarchy 27.2”")
            && failure.message.contains("Open Installation → Remove Omarchy"))
      }

      // C) Populated but unarmed (e.g. arming failed) -> resumes directly at armUpgradeForRecovery without re-shrinking or re-populating
      let unarmedDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      unarmedDisk.failArm = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: unarmedDisk).execute(
          try OmarchyFirmwareUpgradePlan(disks: unarmedDisk))
        XCTFail("Expected arm failure")
      } catch {}
      XCTAssertEqual(unarmedDisk.journal?.phase, .stubPopulated)
      unarmedDisk.failArm = false
      unarmedDisk.operations = []
      let unarmedReply = try await OmarchyFirmwareUpgradeExecutor(disks: unarmedDisk).execute(
        try OmarchyFirmwareUpgradePlan(disks: unarmedDisk))
      XCTAssertTrue(unarmedReply.completed)
      XCTAssertEqual(unarmedDisk.operations.filter { $0.hasPrefix("shrink:") }.count, 0)
      XCTAssertFalse(unarmedDisk.operations.contains { $0.hasPrefix("populateStubAndRecovery:") })
      XCTAssertTrue(unarmedDisk.operations.contains { $0.hasPrefix("armUpgradeForRecovery:") })

      // D) Finished macOS prep (.recoveryArmed) -> second run succeeds cleanly without shrinking or rebuilding
      unarmedDisk.operations = []
      let armedPlan2 = try OmarchyFirmwareUpgradePlan(disks: unarmedDisk)
      let armedReply2 = try await OmarchyFirmwareUpgradeExecutor(disks: unarmedDisk).execute(
        armedPlan2)
      XCTAssertTrue(armedReply2.completed)
      XCTAssertFalse(armedReply2.diskChanged)
      XCTAssertTrue(armedReply2.message.contains("ready for Recovery"))

      // E) Already enrolled in Recovery (.enrolled) -> second run does not overwrite or re-arm
      unarmedDisk.stubStateOverride = .enrolled(
        vgid: unarmedDisk.stub2VGID,
        systemUUID: unarmedDisk.stub2SystemUUID,
        prebootUUID: unarmedDisk.stub2PrebootUUID)
      let enrolledPlan = try OmarchyFirmwareUpgradePlan(disks: unarmedDisk)
      let enrolledReply = try await OmarchyFirmwareUpgradeExecutor(disks: unarmedDisk).execute(
        enrolledPlan)
      XCTAssertTrue(enrolledReply.completed)
      XCTAssertFalse(enrolledReply.diskChanged)
      XCTAssertTrue(enrolledReply.message.contains("already enrolled"))
    }

    func testArmingRefusesIfPriorDefaultBootGroupCannotBeRead() async throws {
      let disk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      disk.currentDefaultBootGroupUUID = nil
      let plan = try OmarchyFirmwareUpgradePlan(disks: disk)
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(plan)
        XCTFail("Expected fail-closed refusal when prior default boot group is unknown")
      } catch let failure as OmarchyFirmwareUpgradeFailure {
        XCTAssertTrue(
          failure.message.contains("fallback default")
            || failure.message.contains("current startup disk"))
      }
      XCTAssertEqual(disk.journal?.phase, .stubPopulated)
      XCTAssertFalse(disk.recoveryArmed)
    }

    // MARK: 6. Upgrade Config Schema 1 Verification

    func testUpgradeConfigJSONMatchesSchema1Exactly() throws {
      let cfg = try FirmwareUpgradeRecoveryConfig(
        targetFirmware: "27.2",
        targetVolumeName: "Omarchy 27.2",
        targetSystemUUID: "b4444444-4444-4444-8444-444444444444",
        targetGroupUUID: "b3333333-3333-4333-8333-333333333333",
        targetPrebootUUID: "b5555555-5555-4555-8555-555555555555",
        targetContainerUUID: "b2222222-2222-4222-8222-222222222222",
        targetESPUUID: "a6666666-6666-4666-8666-666666666666",
        oldVolumeName: "Omarchy",
        oldSystemUUID: "a4444444-4444-4444-8444-444444444444",
        oldGroupUUID: "a3333333-3333-4333-8333-333333333333",
        oldContainerUUID: "a2222222-2222-4222-8222-222222222222",
        oldESPUUID: "a6666666-6666-4666-8666-666666666666",
        sharedESP: true
      )
      try cfg.validate(macOSSystemUUID: F.macSys, macOSGroupUUID: F.macVGID)
      let data = try cfg.encodedJSON()
      let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
      XCTAssertEqual(Set(obj.keys), FirmwareUpgradeRecoveryConfig.expectedKeys)
      XCTAssertNil(obj["preserveDefaultGroupUUID"])
      XCTAssertEqual(obj["schema"] as? Int, 1)
      XCTAssertEqual(obj["operation"] as? String, "upgrade")
      XCTAssertEqual(obj["sharedESP"] as? Bool, true)
      XCTAssertEqual(obj["targetESPUUID"] as? String, "A6666666-6666-4666-8666-666666666666")
      XCTAssertEqual(obj["oldESPUUID"] as? String, "A6666666-6666-4666-8666-666666666666")

      // sharedESP=false must be rejected under single-ESP schema 1.
      XCTAssertThrowsError(
        try FirmwareUpgradeRecoveryConfig(
          targetVolumeName: "Omarchy 27.2",
          targetSystemUUID: "B4444444-4444-4444-8444-444444444444",
          targetGroupUUID: "B3333333-3333-4333-8333-333333333333",
          targetPrebootUUID: "B5555555-5555-4555-8555-555555555555",
          targetContainerUUID: "B2222222-2222-4222-8222-222222222222",
          targetESPUUID: "C1111111-1111-4111-8111-111111111111",
          oldVolumeName: "Omarchy",
          oldSystemUUID: "A4444444-4444-4444-8444-444444444444",
          oldGroupUUID: "A3333333-3333-4333-8333-333333333333",
          oldContainerUUID: "A2222222-2222-4222-8222-222222222222",
          oldESPUUID: "A6666666-6666-4666-8666-666666666666",
          sharedESP: false
        ))
    }

    // MARK: 7. Real-Plist Live Operator Tests

    func testRealMacOS2731PlistsParseThroughLiveMacFirmwareUpgradeOperator() throws {
      let workDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "live-op-real-plists-\(UUID().uuidString)", isDirectory: true)
      let prebootDir = workDir.appendingPathComponent("preboot", isDirectory: true)
      let mountDir = workDir.appendingPathComponent("stub-mount", isDirectory: true)
      try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: mountDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: workDir) }

      let synthMacVGID = "10000000-1111-4111-8111-111111111111"
      let synthOldVGID = "20000000-2222-4222-8222-222222222222"
      let synthStub2PartUUID = "30000000-3333-4333-8333-333333333333"
      let synthStub2ContUUID = "40000000-4444-4444-8444-444444444444"
      let synthStub2VGID = "50000000-5555-4555-8555-555555555555"
      let synthStub2SysUUID = "60000000-6666-4666-8666-666666666666"
      let synthStub2PrebootUUID = "70000000-7777-4777-8777-777777777777"
      let synthStub2DataUUID = "80000000-8888-4888-8888-888888888888"
      let synthStub2RecUUID = "90000000-9999-4999-8999-999999999999"

      // Create synthetic Preboot owner plists under prebootDir/<synthMacVGID>/var/db.
      let dbDir = prebootDir.appendingPathComponent("\(synthMacVGID)/var/db", isDirectory: true)
      try FileManager.default.createDirectory(at: dbDir, withIntermediateDirectories: true)
      for name in ["AdminUserRecoveryInfo.plist", "AllUsersInfo.plist", "CryptoUserInfo.plist"] {
        try Data("plist".utf8).write(to: dbDir.appendingPathComponent(name))
      }

      // Sanitized real macOS 27.3.1 (M4 Pro J616s) command outputs (synthetic UUIDs only).
      let realSwVers = Data("27.3.1\n".utf8)
      let realIoregChosen = Data(
        "+-o chosen  <class IOService>\n      \"chip-id\" = <40600000>\n".utf8)
      let realBlessPlist = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
        \t<key>Boot Volume</key>
        \t<string>/dev/disk3s2</string>
        </dict>
        </plist>
        """.utf8)
      let realRootInfo = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>APFSContainerReference</key><string>disk4</string>
          <key>APFSPhysicalStores</key><array><dict><key>APFSPhysicalStore</key><string>disk0s2</string></dict></array>
          <key>APFSVolumeGroupID</key><string>\(synthMacVGID)</string>
          <key>DeviceIdentifier</key><string>disk4s3s1</string>
          <key>Internal</key><true/>
          <key>MountPoint</key><string>/</string>
        </dict></plist>
        """.utf8)
      let realDisk0s2Info = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>APFSContainerReference</key><string>disk4</string>
          <key>Content</key><string>Apple_APFS</string>
          <key>DeviceIdentifier</key><string>disk0s2</string>
          <key>DiskUUID</key><string>\(F.mac)</string>
          <key>ParentWholeDisk</key><string>disk0</string>
          <key>PartitionMapPartitionOffset</key><integer>524312576</integer>
          <key>Size</key><integer>356945842176</integer>
          <key>TotalSize</key><integer>356945842176</integer>
        </dict></plist>
        """.utf8)
      let realLimitsPlist = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>ContainerCurrentSize</key><integer>356945842176</integer>
          <key>CurrentSize</key><integer>356945842176</integer>
          <key>MaximumSize</key><integer>356945842176</integer>
          <key>MinimumSizeNoGuard</key><integer>314675141017</integer>
          <key>MinimumSizePreferred</key><integer>325412559257</integer>
          <key>Type</key><string>APFSPhysicalStore</string>
        </dict></plist>
        """.utf8)
      let realOldOmarchySysInfo = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>APFSContainerReference</key><string>disk3</string>
          <key>APFSVolumeGroupID</key><string>\(synthOldVGID)</string>
          <key>DeviceIdentifier</key><string>disk3s2</string>
          <key>MountPoint</key><string>/Volumes/Omarchy</string>
        </dict></plist>
        """.utf8)
      // Real `diskutil apfs list -plist` schema: APFSVolumeUUID (NEVER VolumeUUID!).
      let realStub2SliceInfo = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>APFSContainerReference</key><string>disk5</string>
          <key>Content</key><string>Apple_APFS</string>
          <key>DeviceIdentifier</key><string>disk0s8</string>
          <key>DiskUUID</key><string>\(synthStub2PartUUID)</string>
          <key>ParentWholeDisk</key><string>disk0</string>
          <key>PartitionMapPartitionOffset</key><integer>357470154752</integer>
          <key>Size</key><integer>6000000000</integer>
        </dict></plist>
        """.utf8)
      let realStub2APFSList = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>Containers</key><array><dict>
            <key>APFSContainerUUID</key><string>\(synthStub2ContUUID)</string>
            <key>ContainerReference</key><string>disk5</string>
            <key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2PartUUID)</string></dict></array>
            <key>Volumes</key><array>
              <dict><key>APFSVolumeUUID</key><string>\(synthStub2DataUUID)</string><key>DeviceIdentifier</key><string>disk5s1</string><key>Name</key><string>Omarchy 27.2 - Data</string><key>Roles</key><array><string>Data</string></array></dict>
              <dict><key>APFSVolumeUUID</key><string>\(synthStub2SysUUID)</string><key>DeviceIdentifier</key><string>disk5s2</string><key>Name</key><string>Omarchy 27.2</string><key>Roles</key><array><string>System</string></array></dict>
              <dict><key>APFSVolumeUUID</key><string>\(synthStub2PrebootUUID)</string><key>DeviceIdentifier</key><string>disk5s3</string><key>Name</key><string>Preboot</string><key>Roles</key><array><string>Preboot</string></array></dict>
              <dict><key>APFSVolumeUUID</key><string>\(synthStub2RecUUID)</string><key>DeviceIdentifier</key><string>disk5s4</string><key>Name</key><string>Recovery</string><key>Roles</key><array><string>Recovery</string></array></dict>
            </array>
          </dict></array>
        </dict></plist>
        """.utf8)
      let realAllAPFSList = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>Containers</key><array>
            <dict>
              <key>APFSContainerUUID</key><string>\(F.macContainer)</string>
              <key>CapacityCeiling</key><integer>356945842176</integer>
              <key>CapacityFree</key><integer>62584528896</integer>
              <key>ContainerReference</key><string>disk4</string>
              <key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string></dict></array>
              <key>Volumes</key><array>
                <dict><key>APFSVolumeUUID</key><string>\(F.macSys)</string><key>DeviceIdentifier</key><string>disk4s3</string><key>Name</key><string>Macintosh HD</string><key>Roles</key><array><string>System</string></array></dict>
              </array>
            </dict>
            <dict>
              <key>APFSContainerUUID</key><string>\(synthStub2ContUUID)</string>
              <key>ContainerReference</key><string>disk5</string>
              <key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2PartUUID)</string></dict></array>
              <key>Volumes</key><array>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2DataUUID)</string><key>DeviceIdentifier</key><string>disk5s1</string><key>Name</key><string>Omarchy 27.2 - Data</string><key>Roles</key><array><string>Data</string></array></dict>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2SysUUID)</string><key>DeviceIdentifier</key><string>disk5s2</string><key>Name</key><string>Omarchy 27.2</string><key>Roles</key><array><string>System</string></array></dict>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2PrebootUUID)</string><key>DeviceIdentifier</key><string>disk5s3</string><key>Name</key><string>Preboot</string><key>Roles</key><array><string>Preboot</string></array></dict>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2RecUUID)</string><key>DeviceIdentifier</key><string>disk5s4</string><key>Name</key><string>Recovery</string><key>Roles</key><array><string>Recovery</string></array></dict>
              </array>
            </dict>
          </array>
        </dict></plist>
        """.utf8)
      let realStub2SysInfo = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>APFSContainerReference</key><string>disk5</string>
          <key>APFSVolumeGroupID</key><string>\(synthStub2VGID)</string>
          <key>DeviceIdentifier</key><string>disk5s2</string>
          <key>MountPoint</key><string>\(mountDir.path)</string>
        </dict></plist>
        """.utf8)
      let realDiskutilList = Data(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
          <key>AllDisksAndPartitions</key><array><dict>
            <key>Content</key><string>GUID_partition_scheme</string>
            <key>DeviceIdentifier</key><string>disk0</string>
            <key>Size</key><integer>1000000000000</integer>
            <key>Partitions</key><array>
              <dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>Size</key><integer>524288000</integer></dict>
              <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>Size</key><integer>356945842176</integer></dict>
              <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2PartUUID)</string><key>Size</key><integer>6000000000</integer></dict>
              <dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>Size</key><integer>5368709120</integer></dict>
            </array>
          </dict></array>
        </dict></plist>
        """.utf8)

      var op = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      op.prebootRoot = prebootDir
      op.targetTypeReader = { "J616s" }
      op.commands = { exec, args, _ in
        if exec == "/usr/bin/sw_vers" { return realSwVers }
        if exec == "/usr/sbin/ioreg" { return realIoregChosen }
        if exec == "/usr/sbin/bless", args == ["--getBoot", "--plist"] { return realBlessPlist }
        if exec == "/usr/sbin/diskutil" {
          if args == ["info", "-plist", "/"] { return realRootInfo }
          if args == ["info", "-plist", "disk0s2"] { return realDisk0s2Info }
          if args == ["apfs", "resizeContainer", "disk0s2", "limits", "-plist"] {
            return realLimitsPlist
          }
          if args == ["info", "-plist", "/dev/disk3s2"] { return realOldOmarchySysInfo }
          if args == ["info", "-plist", "disk0s8"] { return realStub2SliceInfo }
          if args == ["apfs", "list", "-plist", "disk5"] { return realStub2APFSList }
          if args == ["info", "-plist", "disk5s2"] { return realStub2SysInfo }
          if args == ["list", "-plist", "internal"] { return realDiskutilList }
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected cmd: \(exec) \(args)")
      }
      // Wire removalDisks.snapshot() to return a real-shape snapshot containing disk0s8.
      op.removalDisks.commands = { args in
        if args == ["list", "-plist", "internal", "physical"] { return realDiskutilList }
        if args == ["apfs", "list", "-plist"] { return realAllAPFSList }
        if args == ["apfs", "listVolumeGroups", "-plist"] {
          return Data(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict><key>Containers</key><array>
              <dict><key>VolumeGroups</key><array>
                <dict><key>APFSVolumeGroupUUID</key><string>\(synthMacVGID)</string><key>Volumes</key><array>
                  <dict><key>DiskUUID</key><string>\(F.macSys)</string></dict>
                </array></dict>
              </array></dict>
              <dict><key>VolumeGroups</key><array>
                <dict><key>APFSVolumeGroupUUID</key><string>\(synthStub2VGID)</string><key>Volumes</key><array>
                  <dict><key>DiskUUID</key><string>\(synthStub2DataUUID)</string></dict>
                  <dict><key>DiskUUID</key><string>\(synthStub2SysUUID)</string></dict>
                </array></dict>
              </array></dict>
            </array></dict></plist>
            """.utf8)
        }
        if args == ["info", "-plist", "/"] { return realRootInfo }
        if args == ["info", "-plist", "disk0"] {
          return Data(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
              <key>Content</key><string>GUID_partition_scheme</string>
              <key>DeviceIdentifier</key><string>disk0</string>
              <key>DeviceTreePath</key><string>IODeviceTree:/arm-io/ans</string>
              <key>Internal</key><true/>
              <key>Size</key><integer>1000000000000</integer>
              <key>VirtualOrPhysical</key><string>Physical</string>
              <key>WholeDisk</key><true/>
            </dict></plist>
            """.utf8)
        }
        if args == ["info", "-plist", "disk0s1"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>24576</integer><key>Size</key><integer>524288000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s2"] { return realDisk0s2Info }
        if args == ["info", "-plist", "disk0s8"] { return realStub2SliceInfo }
        if args == ["info", "-plist", "disk0s3"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>994631290880</integer><key>Size</key><integer>5368709120</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk4s3"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>\(synthMacVGID)</string></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk5s1"] || args == ["info", "-plist", "disk5s2"] {
          return realStub2SysInfo
        }
        if args.first == "info" {
          return Data("<plist version=\"1.0\"><dict></dict></plist>".utf8)
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected removalDisks cmd: \(args)")
      }

      // 1. hostFacts() parses real sw_vers, ioreg chip-id <40600000>, J616s, limits.plist!
      let facts = try op.hostFacts()
      XCTAssertEqual(facts.chip, "t6040")
      XCTAssertEqual(facts.boardTarget, "J616s")
      XCTAssertEqual(facts.macOSVersion, "27.3.1")
      XCTAssertEqual(facts.macOSVGID, synthMacVGID)
      XCTAssertTrue(facts.ownerPlistsPresent)
      XCTAssertEqual(facts.macOSCurrentBytes, 356_945_842_176)
      XCTAssertEqual(facts.macOSMinimumNoGuardBytes, 314_675_141_017)
      XCTAssertEqual(facts.macOSMinimumPreferredBytes, 325_412_559_257)

      // 2. readCurrentDefaultBootGroupUUID() parses real `bless --getBoot --plist` ("Boot Volume")!
      XCTAssertEqual(try op.readCurrentDefaultBootGroupUUID(), synthOldVGID)

      // 3. inspectUpgradeStub() parses real APFSVolumeUUID & /Aurora/Recovery/State/installation.json.
      let fm = FileManager.default
      let installData = mountDir.appendingPathComponent(
        "Aurora/Recovery/InstallData", isDirectory: true)
      let stateDir = mountDir.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      let coreServices = mountDir.appendingPathComponent(
        "System/Library/CoreServices", isDirectory: true)
      try fm.createDirectory(at: installData, withIntermediateDirectories: true)
      try fm.createDirectory(at: stateDir, withIntermediateDirectories: true)
      try fm.createDirectory(at: coreServices, withIntermediateDirectories: true)
      try fm.createDirectory(
        at: mountDir.appendingPathComponent(InstallerProductIdentity.recoveryAppBundleName),
        withIntermediateDirectories: true)
      try Data("{}".utf8).write(to: installData.appendingPathComponent("upgrade-config.json"))
      try Data("{}".utf8).write(to: installData.appendingPathComponent("install-config.json"))

      // 3a. Populated unarmed (SystemVersion.plist visible, no State/installation.json)
      try Data("plist".utf8).write(to: coreServices.appendingPathComponent("SystemVersion.plist"))
      let unarmed = try op.inspectUpgradeStub(
        stubPartUUID: synthStub2PartUUID, containerUUID: synthStub2ContUUID,
        stubName: "Omarchy 27.2", disk: "disk0")
      XCTAssertEqual(
        unarmed,
        .populatedUnarmed(
          vgid: synthStub2VGID, systemUUID: synthStub2SysUUID, prebootUUID: synthStub2PrebootUUID))

      // 3b. Populated armed (SystemVersion-disabled.plist + .IAPhysicalMedia)
      try fm.removeItem(at: coreServices.appendingPathComponent("SystemVersion.plist"))
      try Data("plist".utf8).write(
        to: coreServices.appendingPathComponent("SystemVersion-disabled.plist"))
      try Data("iapm".utf8).write(to: mountDir.appendingPathComponent(".IAPhysicalMedia"))
      let armed = try op.inspectUpgradeStub(
        stubPartUUID: synthStub2PartUUID, containerUUID: synthStub2ContUUID,
        stubName: "Omarchy 27.2", disk: "disk0")
      XCTAssertEqual(
        armed,
        .populatedArmed(
          vgid: synthStub2VGID, systemUUID: synthStub2SysUUID, prebootUUID: synthStub2PrebootUUID))

      // 3c. Enrolled (Recovery wrote `/Aurora/Recovery/State/installation.json`, deleted `.IAPhysicalMedia`, revealed `SystemVersion.plist`)
      try fm.removeItem(at: mountDir.appendingPathComponent(".IAPhysicalMedia"))
      try fm.removeItem(at: coreServices.appendingPathComponent("SystemVersion-disabled.plist"))
      try Data("plist".utf8).write(to: coreServices.appendingPathComponent("SystemVersion.plist"))
      try Data("{\"ok\":true}".utf8).write(to: stateDir.appendingPathComponent("installation.json"))
      let enrolled = try op.inspectUpgradeStub(
        stubPartUUID: synthStub2PartUUID, containerUUID: synthStub2ContUUID,
        stubName: "Omarchy 27.2", disk: "disk0")
      XCTAssertEqual(
        enrolled,
        .enrolled(
          vgid: synthStub2VGID, systemUUID: synthStub2SysUUID, prebootUUID: synthStub2PrebootUUID))
    }

    func testPreflightRefusesStagingFreeSpaceBelow11GiBAndMissingRecoveryRequirement() throws {
      let workDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "preflight-11gib-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: workDir) }

      // 10 GiB available must fail because the 27.2 rule requires 11 GiB.
      XCTAssertEqual(
        OmarchyFirmwareUpgradePlan.stagingRequiredBytes,
        NativeStubStagingRequirement.conservative(forStubVersion: "27.2").requiredFreeBytes)
      XCTAssertGreaterThanOrEqual(OmarchyFirmwareUpgradePlan.stagingRequiredBytes, 11 * F.gib)

      var opLowSpace = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      opLowSpace.stagingFreeBytesProvider = { _ in 10 * F.gib }
      XCTAssertThrowsError(
        try opLowSpace.verifyPreflightAssets(
          bootMode: .standard,
          stagingRequiredBytes: OmarchyFirmwareUpgradePlan.stagingRequiredBytes)
      ) { error in
        XCTAssertTrue(error.localizedDescription.contains("Not enough free space"), "\(error)")
      }

      // Missing -R= signing requirement must fail closed (never bare codesign).
      let fakeTemplate = workDir.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      try FileManager.default.createDirectory(
        at: fakeTemplate.appendingPathComponent("Contents/MacOS", isDirectory: true),
        withIntermediateDirectories: true)
      try Data("#!/bin/sh\n".utf8).write(
        to: fakeTemplate.appendingPathComponent("Contents/MacOS/OmarchyRecovery"))
      var opNoReq = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      opNoReq.stagingFreeBytesProvider = { _ in 20 * F.gib }
      opNoReq.recoveryTemplateURL = fakeTemplate
      opNoReq.recoverySigningRequirementProvider = { nil }
      XCTAssertThrowsError(
        try opNoReq.verifyPreflightAssets(
          bootMode: .standard,
          stagingRequiredBytes: OmarchyFirmwareUpgradePlan.stagingRequiredBytes)
      ) { error in
        XCTAssertTrue(
          error.localizedDescription.contains("code-signing requirement")
            || error.localizedDescription.contains("Recovery"),
          "\(error)")
      }
    }

    func testNeedsDefaultRestoreIsSavedBeforeFirstBlessAndRestoredByChangedMyMindAction()
      async throws
    {
      let disk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      let plan1 = try OmarchyFirmwareUpgradePlan(disks: disk)
      let reply1 = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(plan1)
      XCTAssertTrue(reply1.completed)

      // Fresh-install order: 27.2 is default after Prepare, needsDefaultRestore == true,
      // and reopening via .prepare reports waitingForRecovery == true + canUndo == true.
      XCTAssertEqual(disk.journal?.needsDefaultRestore, true)
      XCTAssertEqual(disk.journal?.phase, .recoveryArmed)
      XCTAssertEqual(disk.currentDefaultBootGroupUUID, disk.stub2VGID)
      let reopenTicket = try OmarchyFirmwareUpgradePlan(disks: disk, action: .prepare).ticket(
        id: UUID())
      XCTAssertTrue(reopenTicket.waitingForRecovery)
      XCTAssertTrue(reopenTicket.canUndo)

      // "I changed my mind" (.restoreDefault): puts old default back first without deleting 27.2!
      disk.operations = []
      let restorePlan = try OmarchyFirmwareUpgradePlan(disks: disk, action: .restoreDefault)
      let restoreReply = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(restorePlan)
      XCTAssertTrue(restoreReply.completed)
      XCTAssertEqual(disk.journal?.needsDefaultRestore, false)
      XCTAssertEqual(disk.currentDefaultBootGroupUUID, disk.oldInstall.group)
      XCTAssertTrue(disk.operations.contains("restorePreviousDefaultBoot:\(disk.oldInstall.group)"))
      XCTAssertTrue(disk.state.partitions.contains { $0.uuid == disk.stub2PartUUID })
      // After restoring old default, reopen no longer claims waitingForRecovery until re-selected!
      let afterRestoreTicket = try OmarchyFirmwareUpgradePlan(disks: disk, action: .prepare).ticket(
        id: UUID())
      XCTAssertFalse(afterRestoreTicket.waitingForRecovery)
      XCTAssertTrue(afterRestoreTicket.canUndo)
    }

    func testRestorePreviousDefaultBootFallsBackToReadOnlyMountAndRedactsStderr() throws {
      let workDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "restore-ro-mount-\(UUID().uuidString)", isDirectory: true)
      let fakeOldMount = workDir.appendingPathComponent("old-omarchy-ro", isDirectory: true)
      try FileManager.default.createDirectory(at: fakeOldMount, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: workDir) }

      let oldGroup = "A3333333-3333-4333-8333-333333333333"
      let macGroup = F.macVGID
      final class StateBox: @unchecked Sendable {
        var blessCalls = [[String]]()
        var mountedReadOnly = false
        var unmounted = false
        var defaultGroup = "B3333333-3333-4333-8333-333333333333"
      }
      let box = StateBox()

      var op = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      op.blessRunner = { args, _ in
        box.blessCalls.append(args)
        if args.contains("--device") {
          throw OmarchyFirmwareUpgradeFailure(message: "bless --device rejected unmounted stub")
        }
        if args.contains("--mount") {
          box.defaultGroup = oldGroup
        }
      }
      op.commands = { exec, args, _ in
        if exec == "/usr/sbin/bless", args == ["--getBoot", "--plist"] {
          let dev = box.defaultGroup == oldGroup ? "/dev/disk4s1" : "/dev/disk5s2"
          return Data(
            "<plist version=\"1.0\"><dict><key>Boot Volume</key><string>\(dev)</string></dict></plist>"
              .utf8)
        }
        if exec == "/usr/sbin/diskutil" {
          if args == ["info", "-plist", "/dev/disk4s1"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>\(oldGroup)</string></dict></plist>"
                .utf8)
          }
          if args == ["info", "-plist", "/dev/disk5s2"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>B3333333-3333-4333-8333-333333333333</string></dict></plist>"
                .utf8)
          }
          if args == ["info", "-plist", "disk4s1"] {
            let mp = box.mountedReadOnly && !box.unmounted ? fakeOldMount.path : ""
            return Data(
              "<plist version=\"1.0\"><dict><key>MountPoint</key><string>\(mp)</string></dict></plist>"
                .utf8)
          }
          if args == ["mount", "readOnly", "disk4s1"] {
            box.mountedReadOnly = true
            return Data()
          }
          if args == ["unmount", "disk4s1"] {
            box.unmounted = true
            return Data()
          }
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected cmd \(exec) \(args)")
      }
      op.removalDisks.commands = { args in
        if args == ["list", "-plist", "internal", "physical"] {
          return Data(
            """
            <plist version="1.0"><dict><key>AllDisksAndPartitions</key><array><dict>
              <key>Content</key><string>GUID_partition_scheme</string>
              <key>DeviceIdentifier</key><string>disk0</string><key>Size</key><integer>1000000000000</integer>
              <key>Partitions</key><array>
                <dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>Size</key><integer>524288000</integer></dict>
                <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>Size</key><integer>488000000000</integer></dict>
                <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s4</string><key>DiskUUID</key><string>A1111111-1111-4111-8111-111111111111</string><key>Size</key><integer>2499805184</integer></dict>
                <dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>Size</key><integer>5368709120</integer></dict>
              </array>
            </dict></array></dict></plist>
            """.utf8)
        }
        if args == ["apfs", "list", "-plist"] {
          return Data(
            """
            <plist version="1.0"><dict><key>Containers</key><array>
              <dict><key>APFSContainerUUID</key><string>\(F.macContainer)</string><key>CapacityCeiling</key><integer>488000000000</integer><key>CapacityFree</key><integer>200000000000</integer><key>ContainerReference</key><string>disk3</string><key>DesignatedPhysicalStore</key><string>disk0s2</string>
                <key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string></dict></array>
                <key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>\(F.macSys)</string><key>DeviceIdentifier</key><string>disk3s1</string><key>Name</key><string>Macintosh HD</string><key>Roles</key><array><string>System</string></array></dict></array>
              </dict>
              <dict><key>APFSContainerUUID</key><string>A2222222-2222-4222-8222-222222222222</string><key>ContainerReference</key><string>disk4</string><key>DesignatedPhysicalStore</key><string>disk0s4</string>
                <key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s4</string><key>DiskUUID</key><string>A1111111-1111-4111-8111-111111111111</string></dict></array>
                <key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>A4444444-4444-4444-8444-444444444444</string><key>DeviceIdentifier</key><string>disk4s1</string><key>Name</key><string>Omarchy</string><key>Roles</key><array><string>System</string></array></dict></array>
              </dict>
            </array></dict></plist>
            """.utf8)
        }
        if args == ["apfs", "listVolumeGroups", "-plist"] {
          return Data(
            """
            <plist version="1.0"><dict><key>Containers</key><array>
              <dict><key>VolumeGroups</key><array>
                <dict><key>APFSVolumeGroupUUID</key><string>\(macGroup)</string><key>Volumes</key><array>
                  <dict><key>DiskUUID</key><string>\(F.macSys)</string></dict>
                </array></dict>
              </array></dict>
              <dict><key>VolumeGroups</key><array>
                <dict><key>APFSVolumeGroupUUID</key><string>\(oldGroup)</string><key>Volumes</key><array>
                  <dict><key>DiskUUID</key><string>A4444444-4444-4444-8444-444444444444</string></dict>
                </array></dict>
              </array></dict>
            </array></dict></plist>
            """.utf8)
        }
        if args == ["info", "-plist", "/"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Internal</key><true/><key>APFSPhysicalStores</key><array><dict><key>APFSPhysicalStore</key><string>disk0s2</string></dict></array><key>APFSContainerReference</key><string>disk3</string><key>APFSVolumeGroupID</key><string>\(macGroup)</string></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>GUID_partition_scheme</string><key>DeviceIdentifier</key><string>disk0</string><key>DeviceTreePath</key><string>IODeviceTree:/arm-io/ans</string><key>Internal</key><true/><key>Size</key><integer>1000000000000</integer><key>VirtualOrPhysical</key><string>Physical</string><key>WholeDisk</key><true/></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s1"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>24576</integer><key>Size</key><integer>524288000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s2"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>524312576</integer><key>Size</key><integer>488000000000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s4"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s4</string><key>DiskUUID</key><string>A1111111-1111-4111-8111-111111111111</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>488524312576</integer><key>Size</key><integer>2499805184</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s3"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>994631290880</integer><key>Size</key><integer>5368709120</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk3s1"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>\(macGroup)</string></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk4s1"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>\(oldGroup)</string></dict></plist>"
              .utf8)
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected removalDisks \(args)")
      }

      let journal = FirmwareUpgradeJournal(
        boardTarget: "J514m", chip: "t6034",
        macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer, macOSVGID: macGroup,
        macOSOriginalBytes: 488_000_000_000,
        oldStubName: "Omarchy", oldStubPartUUID: "A1111111-1111-4111-8111-111111111111",
        oldStubContainerUUID: "A2222222-2222-4222-8222-222222222222", oldStubVGID: oldGroup,
        oldESPUUID: "A6666666-6666-4666-8666-666666666666", linuxPartUUIDs: [],
        phase: .stubPopulated, priorDefaultGroupUUID: oldGroup, needsDefaultRestore: true)
      let auth = try MachineOwnerAuthorization(
        username: "jane", password: Data("super-secret-pw".utf8))
      try op.restorePreviousDefaultBoot(journal: journal, authorization: auth, disk: "disk0")
      XCTAssertEqual(box.blessCalls.count, 2)
      XCTAssertTrue(box.blessCalls[0].contains("--device"))
      XCTAssertTrue(box.blessCalls[1].contains("--mount"))
      XCTAssertTrue(box.mountedReadOnly)
      XCTAssertTrue(box.unmounted)

      // Verify password redaction helper strips secret completely from stderr!
      let redacted = EngineStandardErrorRedactor.redact(
        Data("bless error for super-secret-pw failed".utf8),
        truncated: false,
        secrets: [Data("super-secret-pw".utf8)])
      XCTAssertFalse(redacted.contains("super-secret-pw"))
      XCTAssertTrue(redacted.contains(EngineStandardErrorRedactor.redaction))
    }

    func testAppWrittenInstallConfigMatchesSchema2ForT6034Sidecar() throws {
      let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "real-recovery-decode-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tmpDir) }

      let targetSys = "B4444444-4444-4444-8444-444444444444"
      let targetGroup = "B3333333-3333-4333-8333-333333333333"
      let targetPreboot = "B5555555-5555-4555-8555-555555555555"
      let targetCont = "B2222222-2222-4222-8222-222222222222"
      let sharedESP = "A6666666-6666-4666-8666-666666666666"
      let oldSys = "A4444444-4444-4444-8444-444444444444"
      let oldGroup = "A3333333-3333-4333-8333-333333333333"
      let oldCont = "A2222222-2222-4222-8222-222222222222"

      let installData = try MacFirmwareUpgradeOperator.makeInstallConfigData(
        volumeName: "Omarchy 27.2",
        systemUUID: targetSys,
        groupUUID: targetGroup,
        prebootUUID: targetPreboot,
        espUUID: sharedESP,
        bootMode: RecoveryBootMode.standard.rawValue,
        stage2Path: FirmwareUpgradeChip.t6034.expectedStage2Path,
        sourceSystemUUID: F.macSys,
        sourceGroupUUID: F.macVGID,
        ownerUUIDs: ["C1111111-1111-4111-8111-111111111111"]
      )
      let upgradeCfg = try FirmwareUpgradeRecoveryConfig(
        targetFirmware: "27.2",
        targetVolumeName: "Omarchy 27.2",
        targetSystemUUID: targetSys,
        targetGroupUUID: targetGroup,
        targetPrebootUUID: targetPreboot,
        targetContainerUUID: targetCont,
        targetESPUUID: sharedESP,
        oldVolumeName: "Omarchy",
        oldSystemUUID: oldSys,
        oldGroupUUID: oldGroup,
        oldContainerUUID: oldCont,
        oldESPUUID: sharedESP,
        sharedESP: true
      )
      let upgradeData = try upgradeCfg.encodedJSON()

      let installURL = tmpDir.appendingPathComponent("install-config.json")
      let upgradeURL = tmpDir.appendingPathComponent("upgrade-config.json")
      try installData.write(to: installURL)
      try upgradeData.write(to: upgradeURL)

      // Compile & run the REAL Recovery decoder sources from this repo against the app's exact files!
      let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
      let recoveryDir = repoRoot.appendingPathComponent("Recovery/Sources", isDirectory: true)
      let driverURL = tmpDir.appendingPathComponent("main.swift")
      let driverCode = """
        import Foundation
        let installBytes = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let upgradeBytes = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2]))
        let install = try InstallConfiguration.decode(installBytes)
        precondition(install.operation == "upgrade")
        precondition(install.bootMode == "macho-standard")
        precondition(install.stage2Path == "omarchy/upgrade-272/boot.bin")
        let upgrade = try UpgradeConfiguration.decode(upgradeBytes, matching: install)
        precondition(upgrade.sharedESP == true)
        precondition(upgrade.targetVolumeName == "Omarchy 27.2")
        precondition(upgrade.oldVolumeName == "Omarchy")
        print("REAL_RECOVERY_DECODE_OK")
        """
      try Data(driverCode.utf8).write(to: driverURL)

      let sources =
        [
          "Account/RecoveryDigest.swift",
          "RecoveryBaseline.swift",
          "EnrollmentGate.swift",
          "RecoveryOwner.swift",
          "Account/AuraStage1.swift",
          "BootSelection.swift",
          "AuthorizationPrompt.swift",
          "InstallConfiguration.swift",
          "UpgradeConfiguration.swift",
        ].map { recoveryDir.appendingPathComponent($0).path } + [driverURL.path]

      let binURL = tmpDir.appendingPathComponent("check-real-recovery")
      let compileOut = try BoundedProcessRunner.run(
        executable: "/usr/bin/xcrun",
        arguments: ["swiftc"] + sources + ["-o", binURL.path],
        timeout: 120,
        environment: ProcessInfo.processInfo.environment)
      _ = compileOut
      let runOut = try BoundedProcessRunner.run(
        executable: binURL.path,
        arguments: [installURL.path, upgradeURL.path],
        timeout: 30)
      let text = String(decoding: runOut, as: UTF8.self)
      XCTAssertTrue(text.contains("REAL_RECOVERY_DECODE_OK"), "Unexpected output: \(text)")
    }

    // MARK: 6. Undo Upgrade (Every Stop Point, Refusals, Real Operator + Real Plists)

    func testUndoUpgradeWorksFromEveryStopPointAndResumesIfInterrupted() async throws {
      let initialMacBytes: UInt64 = 488_000_000_000

      // A) Stop point: .macOSShrunkForStub (6 GB gap, no stub partition yet)
      let gapDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      let gapPlanInit = try OmarchyFirmwareUpgradePlan(disks: gapDisk)
      try gapDisk.shrinkMacOS(
        macOSPartUUID: F.mac, toBytes: initialMacBytes - OmarchyFirmwareUpgradePlan.stubBytes,
        disk: "disk0")
      gapDisk.journal = FirmwareUpgradeJournal(
        boardTarget: "J514m", chip: "t6034",
        macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer, macOSVGID: F.macVGID,
        macOSOriginalBytes: initialMacBytes,
        oldStubName: "Omarchy", oldStubPartUUID: gapPlanInit.original.stub.uuid,
        oldStubContainerUUID: gapPlanInit.originalStubContainerUUID,
        oldStubVGID: gapPlanInit.original.system.group ?? "",
        oldESPUUID: gapPlanInit.original.esp.uuid,
        linuxPartUUIDs: gapPlanInit.original.linux.map(\.uuid),
        phase: .macOSShrunkForStub)
      gapDisk.operations = []
      let undoGapPlan = try OmarchyFirmwareUpgradePlan(disks: gapDisk, action: .undo)
      let undoGapTicket = undoGapPlan.ticket(id: UUID())
      XCTAssertEqual(undoGapTicket.action, .undo)
      XCTAssertTrue(undoGapTicket.summary.contains("Omarchy"))
      XCTAssertTrue(undoGapTicket.untouchedGuarantees.joined().contains("deletes all of Omarchy"))
      let undoGapReply = try await OmarchyFirmwareUpgradeExecutor(disks: gapDisk).execute(
        undoGapPlan)
      XCTAssertTrue(undoGapReply.completed)
      XCTAssertFalse(gapDisk.operations.contains { $0.hasPrefix("deleteUpgradeStubContainer:") })
      XCTAssertTrue(gapDisk.operations.contains("growMacOSAfterUndo:\(F.mac)"))
      XCTAssertEqual(gapDisk.retiredJournalReasons, ["undo"])
      XCTAssertEqual(gapDisk.macOSCurrentBytes, initialMacBytes)
      XCTAssertNil(gapDisk.journal)

      // B) Stop point: bare .stubCreated -> deletes ONLY stub2, grows macOS back, retires journal
      let bareDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      bareDisk.failPopulate = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: bareDisk).execute(
          try OmarchyFirmwareUpgradePlan(disks: bareDisk))
      } catch {}
      XCTAssertEqual(bareDisk.journal?.phase, .stubCreated)
      bareDisk.operations = []
      let undoBareReply = try await OmarchyFirmwareUpgradeExecutor(disks: bareDisk).execute(
        try OmarchyFirmwareUpgradePlan(disks: bareDisk, action: .undo))
      XCTAssertTrue(undoBareReply.completed)
      XCTAssertTrue(
        bareDisk.operations.contains("deleteUpgradeStubContainer:\(bareDisk.stub2PartUUID)"))
      XCTAssertTrue(bareDisk.operations.contains("growMacOSAfterUndo:\(F.mac)"))
      XCTAssertEqual(bareDisk.macOSCurrentBytes, initialMacBytes)
      XCTAssertNil(bareDisk.journal)
      // Old Omarchy + ESP1 + Linux untouched!
      XCTAssertTrue(
        bareDisk.state.partitions.contains { $0.uuid == bareDisk.oldInstall.stubPartUUID })
      XCTAssertTrue(bareDisk.state.partitions.contains { $0.uuid == bareDisk.oldInstall.espUUID })

      // C) Stop point: partly built .partial stub -> Undo removes only 27.2 even when prepare fails!
      let partialDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      partialDisk.failPopulate = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: partialDisk).execute(
          try OmarchyFirmwareUpgradePlan(disks: partialDisk))
      } catch {}
      partialDisk.stubStateOverride = .partial(detail: "2 of 4 volumes created")
      partialDisk.operations = []
      let undoPartialPlan = try OmarchyFirmwareUpgradePlan(disks: partialDisk, action: .undo)
      let undoPartialReply = try await OmarchyFirmwareUpgradeExecutor(disks: partialDisk).execute(
        undoPartialPlan)
      XCTAssertTrue(undoPartialReply.completed)
      XCTAssertEqual(partialDisk.macOSCurrentBytes, initialMacBytes)
      XCTAssertFalse(partialDisk.state.partitions.contains { $0.uuid == partialDisk.stub2PartUUID })
      XCTAssertTrue(
        partialDisk.state.partitions.contains { $0.uuid == partialDisk.oldInstall.stubPartUUID })
      XCTAssertNil(partialDisk.journal)

      // D) Stop point: 27.2 is the default startup disk (`needsDefaultRestore == true`)
      //    Reopen lands on waitingForRecovery == true with Undo available,
      //    AND Undo restores previous default FIRST before deleting stub2!
      let stuckDefaultDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      _ = try await OmarchyFirmwareUpgradeExecutor(disks: stuckDefaultDisk).execute(
        try OmarchyFirmwareUpgradePlan(disks: stuckDefaultDisk))
      XCTAssertEqual(stuckDefaultDisk.journal?.needsDefaultRestore, true)
      XCTAssertEqual(stuckDefaultDisk.currentDefaultBootGroupUUID, stuckDefaultDisk.stub2VGID)
      let waitingTicket = try OmarchyFirmwareUpgradePlan(disks: stuckDefaultDisk, action: .prepare)
        .ticket(id: UUID())
      XCTAssertTrue(waitingTicket.waitingForRecovery)
      XCTAssertTrue(waitingTicket.canUndo)

      stuckDefaultDisk.operations = []
      let undoStuckPlan = try OmarchyFirmwareUpgradePlan(disks: stuckDefaultDisk, action: .undo)
      XCTAssertTrue(undoStuckPlan.undoNeedsDefaultRestore)
      let undoStuckReply = try await OmarchyFirmwareUpgradeExecutor(disks: stuckDefaultDisk)
        .execute(undoStuckPlan)
      XCTAssertTrue(undoStuckReply.completed)
      XCTAssertEqual(
        stuckDefaultDisk.currentDefaultBootGroupUUID, stuckDefaultDisk.oldInstall.group)
      let restoreIdx = stuckDefaultDisk.operations.firstIndex {
        $0.hasPrefix("restorePreviousDefaultBoot:")
      }
      let deleteIdx = stuckDefaultDisk.operations.firstIndex {
        $0.hasPrefix("deleteUpgradeStubContainer:")
      }
      let growIdx = stuckDefaultDisk.operations.firstIndex { $0.hasPrefix("growMacOSAfterUndo:") }
      let retireIdx = stuckDefaultDisk.operations.firstIndex { $0.hasPrefix("retireJournal:") }
      XCTAssertNotNil(restoreIdx)
      XCTAssertNotNil(deleteIdx)
      XCTAssertNotNil(growIdx)
      XCTAssertNotNil(retireIdx)
      XCTAssertLessThan(restoreIdx!, deleteIdx!)
      XCTAssertLessThan(deleteIdx!, growIdx!)
      XCTAssertLessThan(growIdx!, retireIdx!)

      // E) Stop point: .recoveryArmed + interrupted Undo (delete succeeds, grow fails -> second Undo finishes!)
      let armedDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      _ = try await OmarchyFirmwareUpgradeExecutor(disks: armedDisk).execute(
        try OmarchyFirmwareUpgradePlan(disks: armedDisk))
      XCTAssertEqual(armedDisk.journal?.phase, .recoveryArmed)
      armedDisk.failGrowAfterUndo = true
      armedDisk.operations = []
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: armedDisk).execute(
          try OmarchyFirmwareUpgradePlan(disks: armedDisk, action: .undo))
        XCTFail("Expected simulated grow failure")
      } catch let failure as OmarchyFirmwareUpgradeFailure {
        XCTAssertTrue(failure.canUndo)
      }
      // Stub is gone, journal is STILL present so second Undo can resume!
      XCTAssertFalse(armedDisk.state.partitions.contains { $0.uuid == armedDisk.stub2PartUUID })
      XCTAssertNotNil(armedDisk.journal)
      armedDisk.failGrowAfterUndo = false
      armedDisk.operations = []
      let resumeUndoReply = try await OmarchyFirmwareUpgradeExecutor(disks: armedDisk).execute(
        try OmarchyFirmwareUpgradePlan(disks: armedDisk, action: .undo))
      XCTAssertTrue(resumeUndoReply.completed)
      XCTAssertFalse(armedDisk.operations.contains { $0.hasPrefix("deleteUpgradeStubContainer:") })
      XCTAssertTrue(armedDisk.operations.contains("growMacOSAfterUndo:\(F.mac)"))
      XCTAssertEqual(armedDisk.macOSCurrentBytes, initialMacBytes)
      XCTAssertNil(armedDisk.journal)
    }

    func testUndoUpgradeRefusesEnrolledRunningOnlyAreaAndMismatchedUUIDs() async throws {
      // 1. Missing journal -> refuse
      let freshDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: freshDisk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("No unfinished 27.2 upgrade record"))
      }

      // Build an armed 27.2 stub to test refusals against
      let disk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      _ = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(
        try OmarchyFirmwareUpgradePlan(disks: disk))

      // 2. Approved/enrolled by Recovery -> refuse!
      disk.stubStateOverride = .enrolled(
        vgid: disk.stub2VGID, systemUUID: disk.stub2SystemUUID, prebootUUID: disk.stub2PrebootUUID)
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("approved by Recovery"), "\(err)")
      }
      disk.stubStateOverride = nil

      // 3. Running system matches stub VGID -> refuse!
      let savedJournal = disk.journal!
      var runningJournal = savedJournal
      runningJournal.stubVGID = F.macVGID
      disk.journal = runningJournal
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("running system"), "\(err)")
      }
      disk.journal = savedJournal

      // 4. Live container UUID mismatch -> refuse!
      var wrongContJournal = savedJournal
      wrongContJournal.stubContainerUUID = "CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC"
      disk.journal = wrongContJournal
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("does not match"), "\(err)")
      }
      disk.journal = savedJournal

      // 5. 27.2 is the ONLY Omarchy area left (old "Omarchy" deleted) -> refuse!
      disk.state = RemovalSnapshot(
        disk: disk.state.disk, devicePath: disk.state.devicePath, diskSize: disk.state.diskSize,
        macOSStoreUUID: disk.state.macOSStoreUUID,
        macOSContainerUUID: disk.state.macOSContainerUUID,
        partitions: disk.state.partitions.filter { $0.uuid != disk.oldInstall.stubPartUUID },
        containers: disk.state.containers.filter { $0.storeUUID != disk.oldInstall.stubPartUUID },
        macOSContainerCeiling: disk.state.macOSContainerCeiling,
        macOSContainerFree: disk.state.macOSContainerFree
      )
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("only Omarchy startup area left"), "\(err)")
      }
    }

    func testRealMacFirmwareUpgradeOperatorUndoWithRealMacOS2731Plists() throws {
      let workDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "real-undo-op-\(UUID().uuidString)", isDirectory: true)
      let mountDir = workDir.appendingPathComponent("stub2-mount", isDirectory: true)
      try FileManager.default.createDirectory(
        at: mountDir.appendingPathComponent("Aurora/Recovery/InstallData", isDirectory: true),
        withIntermediateDirectories: true)
      try FileManager.default.createDirectory(
        at: mountDir.appendingPathComponent("Aurora/Recovery/State", isDirectory: true),
        withIntermediateDirectories: true)
      try FileManager.default.createDirectory(
        at: mountDir.appendingPathComponent("System/Library/CoreServices", isDirectory: true),
        withIntermediateDirectories: true)
      try FileManager.default.createDirectory(
        at: mountDir.appendingPathComponent(InstallerProductIdentity.recoveryAppBundleName),
        withIntermediateDirectories: true)
      try Data("{}".utf8).write(
        to: mountDir.appendingPathComponent("Aurora/Recovery/InstallData/upgrade-config.json"))
      try Data("{}".utf8).write(
        to: mountDir.appendingPathComponent("Aurora/Recovery/InstallData/install-config.json"))
      try Data("plist".utf8).write(
        to: mountDir.appendingPathComponent(
          "System/Library/CoreServices/SystemVersion-disabled.plist"))
      try Data("iapm".utf8).write(to: mountDir.appendingPathComponent(".IAPhysicalMedia"))
      defer { try? FileManager.default.removeItem(at: workDir) }

      // Synthetic UUIDs on real macOS 27.3.1 plist schemas (NEVER real M4 Pro UUIDs)
      let synthMacVGID = "10101010-1010-4010-8010-101010101010"
      let synthOldPart = "20202020-2020-4020-8020-202020202020"
      let synthOldCont = "21212121-2121-4121-8121-212121212121"
      let synthOldSys = "22222222-2222-4222-8222-222222222222"
      let synthOldVGID = "23232323-2323-4323-8323-232323232323"
      let synthStub2Part = "30303030-3030-4030-8030-303030303030"
      let synthStub2Cont = "31313131-3131-4131-8131-313131313131"
      let synthStub2Data = "32323232-3232-4232-8232-323232323232"
      let synthStub2Sys = "33333333-3333-4333-8333-333333333333"
      let synthStub2Pre = "34343434-3434-4434-8434-343434343434"
      let synthStub2Rec = "35353535-3535-4535-8535-353535353535"
      let synthStub2VGID = "36363636-3636-4636-8636-363636363636"

      final class LiveBox: @unchecked Sendable {
        var stubDeleted = false
        var stubMounted = true
        var oldPresent = true
        var macGrown = false
        var diskutilMutations = [[String]]()
        var unmountedDevs = [String]()
      }
      let box = LiveBox()

      let makeDiskList: @Sendable () -> Data = {
        var parts = """
            <dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>Size</key><integer>524288000</integer></dict>
            <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>Size</key><integer>350945842176</integer></dict>
          """
        if !box.stubDeleted {
          parts += """
              <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string><key>Size</key><integer>6000000000</integer></dict>
            """
        }
        if box.oldPresent {
          parts += """
              <dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s4</string><key>DiskUUID</key><string>\(synthOldPart)</string><key>Size</key><integer>2499805184</integer></dict>
            """
        }
        parts += """
            <dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>Size</key><integer>5368709120</integer></dict>
          """
        return Data(
          "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict><key>Content</key><string>GUID_partition_scheme</string><key>DeviceIdentifier</key><string>disk0</string><key>Size</key><integer>1000000000000</integer><key>Partitions</key><array>\(parts)</array></dict></array></dict></plist>"
            .utf8
        )
      }

      let makeAllAPFS: @Sendable () -> Data = {
        var conts = """
            <dict><key>APFSContainerUUID</key><string>\(F.macContainer)</string><key>CapacityCeiling</key><integer>350945842176</integer><key>CapacityFree</key><integer>62584528896</integer><key>ContainerReference</key><string>disk4</string><key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string></dict></array><key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>\(F.macSys)</string><key>DeviceIdentifier</key><string>disk4s3</string><key>Name</key><string>Macintosh HD</string><key>Roles</key><array><string>System</string></array></dict></array></dict>
          """
        if !box.stubDeleted {
          conts += """
              <dict><key>APFSContainerUUID</key><string>\(synthStub2Cont)</string><key>ContainerReference</key><string>disk5</string><key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string></dict></array><key>Volumes</key><array>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2Data)</string><key>DeviceIdentifier</key><string>disk5s1</string><key>Name</key><string>Omarchy 27.2 - Data</string><key>Roles</key><array><string>Data</string></array></dict>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2Sys)</string><key>DeviceIdentifier</key><string>disk5s2</string><key>Name</key><string>Omarchy 27.2</string><key>Roles</key><array><string>System</string></array></dict>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2Pre)</string><key>DeviceIdentifier</key><string>disk5s3</string><key>Name</key><string>Preboot</string><key>Roles</key><array><string>Preboot</string></array></dict>
                <dict><key>APFSVolumeUUID</key><string>\(synthStub2Rec)</string><key>DeviceIdentifier</key><string>disk5s4</string><key>Name</key><string>Recovery</string><key>Roles</key><array><string>Recovery</string></array></dict>
              </array></dict>
            """
        }
        if box.oldPresent {
          conts += """
              <dict><key>APFSContainerUUID</key><string>\(synthOldCont)</string><key>ContainerReference</key><string>disk3</string><key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s4</string><key>DiskUUID</key><string>\(synthOldPart)</string></dict></array><key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>\(synthOldSys)</string><key>DeviceIdentifier</key><string>disk3s2</string><key>Name</key><string>Omarchy</string><key>Roles</key><array><string>System</string></array></dict></array></dict>
            """
        }
        return Data(
          "<plist version=\"1.0\"><dict><key>Containers</key><array>\(conts)</array></dict></plist>"
            .utf8)
      }

      var op = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      op.removalDisks.safetyProbe = StubRemovalHostSafetyProbe()
      op.removalDisks.commands = { args in
        if args == ["list", "-plist", "internal", "physical"] { return makeDiskList() }
        if args == ["apfs", "list", "-plist"] { return makeAllAPFS() }
        if args == ["apfs", "listVolumeGroups", "-plist"] {
          return Data(
            """
            <plist version="1.0"><dict><key>Containers</key><array>
              <dict><key>VolumeGroups</key><array><dict><key>APFSVolumeGroupUUID</key><string>\(synthMacVGID)</string><key>Volumes</key><array><dict><key>DiskUUID</key><string>\(F.macSys)</string></dict></array></dict></array></dict>
              <dict><key>VolumeGroups</key><array><dict><key>APFSVolumeGroupUUID</key><string>\(synthOldVGID)</string><key>Volumes</key><array><dict><key>DiskUUID</key><string>\(synthOldSys)</string></dict></array></dict></array></dict>
              <dict><key>VolumeGroups</key><array><dict><key>APFSVolumeGroupUUID</key><string>\(synthStub2VGID)</string><key>Volumes</key><array><dict><key>DiskUUID</key><string>\(synthStub2Data)</string></dict><dict><key>DiskUUID</key><string>\(synthStub2Sys)</string></dict></array></dict></array></dict>
            </array></dict></plist>
            """.utf8)
        }
        if args == ["info", "-plist", "/"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Internal</key><true/><key>APFSPhysicalStores</key><array><dict><key>APFSPhysicalStore</key><string>disk0s2</string></dict></array><key>APFSContainerReference</key><string>disk4</string><key>APFSVolumeGroupID</key><string>\(synthMacVGID)</string></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>GUID_partition_scheme</string><key>DeviceIdentifier</key><string>disk0</string><key>DeviceTreePath</key><string>IODeviceTree:/arm-io/ans</string><key>Internal</key><true/><key>Size</key><integer>1000000000000</integer><key>VirtualOrPhysical</key><string>Physical</string><key>WholeDisk</key><true/></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s1"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>24576</integer><key>Size</key><integer>524288000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s2"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>524312576</integer><key>Size</key><integer>350945842176</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s8"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>APFSContainerReference</key><string>disk5</string><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>351470154752</integer><key>Size</key><integer>6000000000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s4"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>APFSContainerReference</key><string>disk3</string><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s4</string><key>DiskUUID</key><string>\(synthOldPart)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>357470154752</integer><key>Size</key><integer>2499805184</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s3"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>994631290880</integer><key>Size</key><integer>5368709120</integer></dict></plist>"
              .utf8)
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected removalDisks \(args)")
      }
      op.commands = { exec, args, _ in
        if exec == "/usr/sbin/diskutil" {
          if args == ["info", "-plist", "disk0s8"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>APFSContainerReference</key><string>disk5</string><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string><key>ParentWholeDisk</key><string>disk0</string></dict></plist>"
                .utf8)
          }
          if args == ["info", "-plist", "disk0s2"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>ParentWholeDisk</key><string>disk0</string></dict></plist>"
                .utf8)
          }
          if args == ["apfs", "list", "-plist"] { return makeAllAPFS() }
          if args == ["apfs", "list", "-plist", "disk5"] {
            return Data(
              """
              <plist version="1.0"><dict><key>Containers</key><array><dict>
                <key>APFSContainerUUID</key><string>\(synthStub2Cont)</string>
                <key>ContainerReference</key><string>disk5</string>
                <key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string></dict></array>
                <key>Volumes</key><array>
                  <dict><key>APFSVolumeUUID</key><string>\(synthStub2Data)</string><key>DeviceIdentifier</key><string>disk5s1</string><key>Name</key><string>Omarchy 27.2 - Data</string><key>Roles</key><array><string>Data</string></array></dict>
                  <dict><key>APFSVolumeUUID</key><string>\(synthStub2Sys)</string><key>DeviceIdentifier</key><string>disk5s2</string><key>Name</key><string>Omarchy 27.2</string><key>Roles</key><array><string>System</string></array></dict>
                  <dict><key>APFSVolumeUUID</key><string>\(synthStub2Pre)</string><key>DeviceIdentifier</key><string>disk5s3</string><key>Name</key><string>Preboot</string><key>Roles</key><array><string>Preboot</string></array></dict>
                  <dict><key>APFSVolumeUUID</key><string>\(synthStub2Rec)</string><key>DeviceIdentifier</key><string>disk5s4</string><key>Name</key><string>Recovery</string><key>Roles</key><array><string>Recovery</string></array></dict>
                </array>
              </dict></array></dict></plist>
              """.utf8)
          }
          if args == ["info", "-plist", "disk5s2"] {
            let mp = box.stubMounted ? mountDir.path : ""
            return Data(
              "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>\(synthStub2VGID)</string><key>MountPoint</key><string>\(mp)</string></dict></plist>"
                .utf8)
          }
          if args.first == "info", args.last?.hasPrefix("disk5s") == true {
            return Data(
              "<plist version=\"1.0\"><dict><key>MountPoint</key><string></string></dict></plist>"
                .utf8)
          }
          if args == ["mount", "readOnly", "disk5s2"] {
            box.stubMounted = true
            return Data()
          }
          if args.first == "unmount", let dev = args.last {
            box.unmountedDevs.append(dev)
            if dev == "disk5s2" { box.stubMounted = false }
            return Data()
          }
          if args == ["apfs", "deleteContainer", "disk0s8"] {
            box.diskutilMutations.append(args)
            box.stubDeleted = true
            return Data()
          }
          if args == ["apfs", "resizeContainer", "disk0s2", "limits", "-plist"] {
            let maxSize =
              box.macGrown ? 356_945_842_176 : (box.stubDeleted ? 356_945_842_176 : 350_945_842_176)
            let curSize = box.macGrown ? 356_945_842_176 : 350_945_842_176
            return Data(
              "<plist version=\"1.0\"><dict><key>CurrentSize</key><integer>\(curSize)</integer><key>MaximumSize</key><integer>\(maxSize)</integer></dict></plist>"
                .utf8)
          }
          if args == ["apfs", "resizeContainer", "disk0s2", "0"] {
            box.diskutilMutations.append(args)
            box.macGrown = true
            return Data()
          }
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected cmd \(exec) \(args)")
      }

      // 1. Refuse live deleteUpgradeStubContainer if Recovery enrolled it (`State/installation.json` present without `.IAPhysicalMedia`)!
      let iapmURL = mountDir.appendingPathComponent(".IAPhysicalMedia")
      let stateJSON = mountDir.appendingPathComponent("Aurora/Recovery/State/installation.json")
      try FileManager.default.removeItem(at: iapmURL)
      try Data("{\"ok\":true}".utf8).write(to: stateJSON)
      XCTAssertThrowsError(
        try op.deleteUpgradeStubContainer(
          stubPartUUID: synthStub2Part, stubContainerUUID: synthStub2Cont,
          macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer,
          oldStubPartUUID: synthOldPart, oldStubContainerUUID: synthOldCont,
          stubName: "Omarchy 27.2", disk: "disk0")
      ) { err in
        XCTAssertTrue(err.localizedDescription.contains("approved by Recovery"), "\(err)")
      }
      XCTAssertFalse(box.stubDeleted)
      try FileManager.default.removeItem(at: stateJSON)
      try Data("iapm".utf8).write(to: iapmURL)

      // 2. Refuse if old Omarchy disappears right before deletion!
      box.oldPresent = false
      XCTAssertThrowsError(
        try op.deleteUpgradeStubContainer(
          stubPartUUID: synthStub2Part, stubContainerUUID: synthStub2Cont,
          macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer,
          oldStubPartUUID: synthOldPart, oldStubContainerUUID: synthOldCont,
          stubName: "Omarchy 27.2", disk: "disk0")
      ) { err in
        XCTAssertTrue(err.localizedDescription.contains("original Omarchy"), "\(err)")
      }
      box.oldPresent = true

      // 3. Real unmountAllVolumesInContainer unmounts mounted stub volume cleanly.
      box.stubMounted = true
      op.unmountAllVolumesInContainer(synthStub2Cont)
      XCTAssertTrue(box.unmountedDevs.contains("disk5s2"))
      XCTAssertFalse(box.stubMounted)

      // 4. Real deleteUpgradeStubContainer + growMacOSAfterUndo + retireJournal!
      let sampleJournal = FirmwareUpgradeJournal(
        boardTarget: "J616s", chip: "t6040",
        macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer, macOSVGID: synthMacVGID,
        macOSOriginalBytes: 356_945_842_176,
        oldStubName: "Omarchy", oldStubPartUUID: synthOldPart,
        oldStubContainerUUID: synthOldCont, oldStubVGID: synthOldVGID,
        oldESPUUID: FakeInstall().espUUID, linuxPartUUIDs: [],
        phase: .recoveryArmed, stubPartUUID: synthStub2Part, stubContainerUUID: synthStub2Cont)
      try op.saveJournal(sampleJournal)

      // Refuse grow while stub2 is still present!
      XCTAssertThrowsError(
        try op.growMacOSAfterUndo(
          macOSPartUUID: F.mac, macOSContainerUUID: F.macContainer,
          absentStubPartUUID: synthStub2Part, disk: "disk0"))

      box.stubMounted = true
      try op.deleteUpgradeStubContainer(
        stubPartUUID: synthStub2Part, stubContainerUUID: synthStub2Cont,
        macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer,
        oldStubPartUUID: synthOldPart, oldStubContainerUUID: synthOldCont,
        stubName: "Omarchy 27.2", disk: "disk0")
      XCTAssertTrue(box.stubDeleted)
      XCTAssertEqual(box.diskutilMutations, [["apfs", "deleteContainer", "disk0s8"]])

      try op.growMacOSAfterUndo(
        macOSPartUUID: F.mac, macOSContainerUUID: F.macContainer,
        absentStubPartUUID: synthStub2Part, disk: "disk0")
      XCTAssertTrue(box.macGrown)
      XCTAssertEqual(
        box.diskutilMutations,
        [["apfs", "deleteContainer", "disk0s8"], ["apfs", "resizeContainer", "disk0s2", "0"]])

      try op.retireJournal(reason: "undo")
      XCTAssertNil(try op.loadJournal())
      let retiredDir = workDir.appendingPathComponent("retired-upgrade-journals", isDirectory: true)
      let retiredEntries = try FileManager.default.contentsOfDirectory(atPath: retiredDir.path)
      XCTAssertEqual(retiredEntries.count, 1)
      XCTAssertTrue(retiredEntries[0].hasPrefix("undo-"))

      // 5. rewriteIAPhysicalMedia throws on corrupt/missing plist and updates valid plist strictly.
      let badMarker = workDir.appendingPathComponent("bad-iapm.plist")
      try Data("not a plist".utf8).write(to: badMarker)
      XCTAssertThrowsError(
        try MacFirmwareUpgradeOperator.rewriteIAPhysicalMedia(
          at: badMarker, appName: InstallerProductIdentity.recoveryAppBundleName,
          stubName: "Omarchy 27.2"))
      let goodMarker = workDir.appendingPathComponent("good-iapm.plist")
      let initData = try PropertyListSerialization.data(
        fromPropertyList: ["AppName": "Old.app", "KeepKey": true], format: .xml, options: 0)
      try initData.write(to: goodMarker)
      try MacFirmwareUpgradeOperator.rewriteIAPhysicalMedia(
        at: goodMarker, appName: InstallerProductIdentity.recoveryAppBundleName,
        stubName: "Omarchy 27.2")
      let readBack =
        try PropertyListSerialization.propertyList(
          from: Data(contentsOf: goodMarker), format: nil) as? [String: Any]
      XCTAssertEqual(
        readBack?["AppName"] as? String, InstallerProductIdentity.recoveryAppBundleName)
      XCTAssertEqual(readBack?["KeepKey"] as? Bool, true)
    }

    // MARK: 8. Undo Edge-Case Tests (Starting from `.prepare` Scan)

    func testReopeningViaPrepareAfterHalfFinishedUndoLeadsToUndoNotDeadEnd() async throws {
      let disk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      _ = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(
        try OmarchyFirmwareUpgradePlan(disks: disk))
      // While waiting for Recovery, .prepare reports waitingForRecovery == true and canUndo == true
      let waitingTicket = try OmarchyFirmwareUpgradePlan(disks: disk, action: .prepare).ticket(
        id: UUID())
      XCTAssertTrue(waitingTicket.waitingForRecovery)
      XCTAssertTrue(waitingTicket.canUndo)

      // Half-finished Undo: deleteUpgradeStubContainer succeeds, growMacOSAfterUndo fails (-69606).
      disk.failGrowAfterUndo = true
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(
          try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo))
        XCTFail("Expected simulated grow failure")
      } catch {}
      XCTAssertFalse(disk.state.partitions.contains { $0.uuid == disk.stub2PartUUID })
      XCTAssertNotNil(disk.journal)

      // Reopen via the EXACT `.prepare` scan the window runs -> MUST lead to Undo (never dead end!).
      do {
        _ = try OmarchyFirmwareUpgradePlan(disks: disk, action: .prepare)
        XCTFail("Expected .prepare scan to redirect to Undo Upgrade")
      } catch let failure as OmarchyFirmwareUpgradeFailure {
        XCTAssertTrue(failure.canUndo, "canUndo must be true so Undo Upgrade button appears")
        XCTAssertTrue(failure.safeToRetry, "safeToRetry must be true")
        XCTAssertTrue(failure.message.contains("Undo Upgrade"), "\(failure.message)")
      }

      // Clicking Undo Upgrade finishes grow + retires journal cleanly!
      disk.failGrowAfterUndo = false
      disk.operations = []
      let undoReply = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(
        try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo))
      XCTAssertTrue(undoReply.completed)
      XCTAssertTrue(disk.operations.contains("growMacOSAfterUndo:\(F.mac)"))
      XCTAssertNil(disk.journal)
    }

    func testUnreadableDefaultStopsBeforeDeleteAndSavedDefaultCannotBeNewArea() async throws {
      // Part A: Starting from normal .prepare -> Undo with unreadable bless --getBoot MUST fail closed before delete!
      let disk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      _ = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(
        try OmarchyFirmwareUpgradePlan(disks: disk))
      let prepTicket = try OmarchyFirmwareUpgradePlan(disks: disk, action: .prepare).ticket(
        id: UUID())
      XCTAssertTrue(prepTicket.canUndo)

      // 1) bless throws during .undo plan -> refuses before delete!
      disk.currentDefaultBootGroupUUID = disk.stub2VGID
      disk.failReadDefaultBoot = true
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("default startup disk"), "\(err)")
      }
      // 2) bless returns nil during .undo plan -> refuses before delete!
      disk.failReadDefaultBoot = false
      disk.currentDefaultBootGroupUUID = nil
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("default startup disk"), "\(err)")
      }
      // 3) bless succeeds at plan time, then fails right before execute Step U0 -> stops BEFORE deleteUpgradeStubContainer!
      disk.currentDefaultBootGroupUUID = disk.oldInstall.group
      let validUndoPlan = try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)
      disk.failReadDefaultBoot = true
      disk.operations = []
      do {
        _ = try await OmarchyFirmwareUpgradeExecutor(disks: disk).execute(validUndoPlan)
        XCTFail("Expected Step U0 to stop before delete when default startup disk is unreadable")
      } catch {}
      XCTAssertFalse(disk.operations.contains { $0.hasPrefix("deleteUpgradeStubContainer:") })
      XCTAssertTrue(disk.state.partitions.contains { $0.uuid == disk.stub2PartUUID })

      // Part B: Damaged journal with priorDefaultGroupUUID == stub2VGID MUST be rejected by BOTH .prepare and .undo!
      disk.failReadDefaultBoot = false
      var badJournal = disk.journal!
      badJournal.priorDefaultGroupUUID = disk.stub2VGID
      badJournal.needsDefaultRestore = true
      disk.journal = badJournal
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .prepare)) { err in
        XCTAssertTrue(err.localizedDescription.contains("previous startup disk"), "\(err)")
      }
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: disk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("previous startup disk"), "\(err)")
      }

      // Direct check on real MacFirmwareUpgradeOperator.restorePreviousDefaultBoot:
      let workDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "blocker2-op-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: workDir) }
      var op = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      op.blessRunner = { _, _ in
        XCTFail("bless must NEVER be invoked when priorDefaultGroupUUID == stubVGID")
      }
      let auth = try MachineOwnerAuthorization(username: "jane", password: Data("pw".utf8))
      XCTAssertThrowsError(
        try op.restorePreviousDefaultBoot(journal: badJournal, authorization: auth, disk: "disk0")
      ) { err in
        XCTAssertTrue(err.localizedDescription.contains("neither original"), "\(err)")
      }
    }

    func testAnyInstallationJSONMeansEnrolledEvenWithIAPMOrMissingApp() throws {
      let workDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "enrolled-receipt-\(UUID().uuidString)", isDirectory: true)
      let mountDir = workDir.appendingPathComponent("stub2-mount", isDirectory: true)
      let fm = FileManager.default
      try fm.createDirectory(
        at: mountDir.appendingPathComponent("Aurora/Recovery/InstallData", isDirectory: true),
        withIntermediateDirectories: true)
      try fm.createDirectory(
        at: mountDir.appendingPathComponent("Aurora/Recovery/State", isDirectory: true),
        withIntermediateDirectories: true)
      try fm.createDirectory(
        at: mountDir.appendingPathComponent("System/Library/CoreServices", isDirectory: true),
        withIntermediateDirectories: true)
      try fm.createDirectory(
        at: mountDir.appendingPathComponent(InstallerProductIdentity.recoveryAppBundleName),
        withIntermediateDirectories: true)
      try Data("{}".utf8).write(
        to: mountDir.appendingPathComponent("Aurora/Recovery/InstallData/upgrade-config.json"))
      try Data("{}".utf8).write(
        to: mountDir.appendingPathComponent("Aurora/Recovery/InstallData/install-config.json"))
      try Data("iapm".utf8).write(to: mountDir.appendingPathComponent(".IAPhysicalMedia"))
      try Data("{\"ok\":true}".utf8).write(
        to: mountDir.appendingPathComponent("Aurora/Recovery/State/installation.json"))
      defer { try? fm.removeItem(at: workDir) }

      let synthStub2Part = "40404040-4040-4040-8040-404040404040"
      let synthStub2Cont = "41414141-4141-4141-8141-414141414141"
      let synthStub2Data = "42424242-4242-4242-8242-424242424242"
      let synthStub2Sys = "43434343-4343-4343-8343-434343434343"
      let synthStub2Pre = "44444444-4444-4444-8444-444444444444"
      let synthStub2Rec = "45454545-4545-4545-8545-454545454545"
      let synthStub2VGID = "46464646-4646-4646-8646-464646464646"

      var op = MacFirmwareUpgradeOperator(workingDirectory: workDir)
      op.removalDisks.safetyProbe = StubRemovalHostSafetyProbe()
      op.removalDisks.commands = { args in
        if args == ["list", "-plist", "internal", "physical"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict><key>Content</key><string>GUID_partition_scheme</string><key>DeviceIdentifier</key><string>disk0</string><key>Size</key><integer>1000000000000</integer><key>Partitions</key><array><dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>Size</key><integer>524288000</integer></dict><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>Size</key><integer>350945842176</integer></dict><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string><key>Size</key><integer>6000000000</integer></dict><dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>Size</key><integer>5368709120</integer></dict></array></dict></array></dict></plist>"
              .utf8)
        }
        if args == ["apfs", "list", "-plist"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Containers</key><array><dict><key>APFSContainerUUID</key><string>\(F.macContainer)</string><key>CapacityCeiling</key><integer>350945842176</integer><key>CapacityFree</key><integer>62584528896</integer><key>ContainerReference</key><string>disk4</string><key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string></dict></array><key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>\(F.macSys)</string><key>DeviceIdentifier</key><string>disk4s3</string><key>Name</key><string>Macintosh HD</string><key>Roles</key><array><string>System</string></array></dict></array></dict><dict><key>APFSContainerUUID</key><string>\(synthStub2Cont)</string><key>ContainerReference</key><string>disk5</string><key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string></dict></array><key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>\(synthStub2Data)</string><key>DeviceIdentifier</key><string>disk5s1</string><key>Name</key><string>Omarchy 27.2 - Data</string><key>Roles</key><array><string>Data</string></array></dict><dict><key>APFSVolumeUUID</key><string>\(synthStub2Sys)</string><key>DeviceIdentifier</key><string>disk5s2</string><key>Name</key><string>Omarchy 27.2</string><key>Roles</key><array><string>System</string></array></dict><dict><key>APFSVolumeUUID</key><string>\(synthStub2Pre)</string><key>DeviceIdentifier</key><string>disk5s3</string><key>Name</key><string>Preboot</string><key>Roles</key><array><string>Preboot</string></array></dict><dict><key>APFSVolumeUUID</key><string>\(synthStub2Rec)</string><key>DeviceIdentifier</key><string>disk5s4</string><key>Name</key><string>Recovery</string><key>Roles</key><array><string>Recovery</string></array></dict></array></dict></array></dict></plist>"
              .utf8)
        }
        if args == ["apfs", "listVolumeGroups", "-plist"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Containers</key><array><dict><key>VolumeGroups</key><array><dict><key>APFSVolumeGroupUUID</key><string>\(F.macVGID)</string><key>Volumes</key><array><dict><key>DiskUUID</key><string>\(F.macSys)</string></dict></array></dict></array></dict></array></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "/"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Internal</key><true/><key>APFSPhysicalStores</key><array><dict><key>APFSPhysicalStore</key><string>disk0s2</string></dict></array><key>APFSContainerReference</key><string>disk4</string><key>APFSVolumeGroupID</key><string>\(F.macVGID)</string></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>GUID_partition_scheme</string><key>DeviceIdentifier</key><string>disk0</string><key>DeviceTreePath</key><string>IODeviceTree:/arm-io/ans</string><key>Internal</key><true/><key>Size</key><integer>1000000000000</integer><key>VirtualOrPhysical</key><string>Physical</string><key>WholeDisk</key><true/></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s1"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_ISC</string><key>DeviceIdentifier</key><string>disk0s1</string><key>DiskUUID</key><string>\(F.isc)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>24576</integer><key>Size</key><integer>524288000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s2"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s2</string><key>DiskUUID</key><string>\(F.mac)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>524312576</integer><key>Size</key><integer>350945842176</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s8"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>APFSContainerReference</key><string>disk5</string><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>351470154752</integer><key>Size</key><integer>6000000000</integer></dict></plist>"
              .utf8)
        }
        if args == ["info", "-plist", "disk0s3"] {
          return Data(
            "<plist version=\"1.0\"><dict><key>Content</key><string>Apple_APFS_Recovery</string><key>DeviceIdentifier</key><string>disk0s3</string><key>DiskUUID</key><string>\(F.recovery)</string><key>ParentWholeDisk</key><string>disk0</string><key>PartitionMapPartitionOffset</key><integer>994631290880</integer><key>Size</key><integer>5368709120</integer></dict></plist>"
              .utf8)
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected removalDisks \(args)")
      }
      op.commands = { exec, args, _ in
        if exec == "/usr/sbin/diskutil" {
          if args == ["info", "-plist", "disk0s8"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>APFSContainerReference</key><string>disk5</string><key>Content</key><string>Apple_APFS</string><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string><key>ParentWholeDisk</key><string>disk0</string></dict></plist>"
                .utf8)
          }
          if args == ["apfs", "list", "-plist", "disk5"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>Containers</key><array><dict><key>APFSContainerUUID</key><string>\(synthStub2Cont)</string><key>ContainerReference</key><string>disk5</string><key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><string>disk0s8</string><key>DiskUUID</key><string>\(synthStub2Part)</string></dict></array><key>Volumes</key><array><dict><key>APFSVolumeUUID</key><string>\(synthStub2Data)</string><key>DeviceIdentifier</key><string>disk5s1</string><key>Name</key><string>Omarchy 27.2 - Data</string><key>Roles</key><array><string>Data</string></array></dict><dict><key>APFSVolumeUUID</key><string>\(synthStub2Sys)</string><key>DeviceIdentifier</key><string>disk5s2</string><key>Name</key><string>Omarchy 27.2</string><key>Roles</key><array><string>System</string></array></dict><dict><key>APFSVolumeUUID</key><string>\(synthStub2Pre)</string><key>DeviceIdentifier</key><string>disk5s3</string><key>Name</key><string>Preboot</string><key>Roles</key><array><string>Preboot</string></array></dict><dict><key>APFSVolumeUUID</key><string>\(synthStub2Rec)</string><key>DeviceIdentifier</key><string>disk5s4</string><key>Name</key><string>Recovery</string><key>Roles</key><array><string>Recovery</string></array></dict></array></dict></array></dict></plist>"
                .utf8)
          }
          if args == ["info", "-plist", "disk5s2"] {
            return Data(
              "<plist version=\"1.0\"><dict><key>APFSVolumeGroupID</key><string>\(synthStub2VGID)</string><key>MountPoint</key><string>\(mountDir.path)</string></dict></plist>"
                .utf8)
          }
        }
        throw OmarchyFirmwareUpgradeFailure(message: "unexpected cmd \(exec) \(args)")
      }

      // Case 3A: State/installation.json exists AND .IAPhysicalMedia is STILL present -> MUST be .enrolled!
      let state3A = try op.inspectUpgradeStub(
        stubPartUUID: synthStub2Part, containerUUID: synthStub2Cont,
        stubName: "Omarchy 27.2", disk: "disk0")
      XCTAssertEqual(
        state3A,
        .enrolled(vgid: synthStub2VGID, systemUUID: synthStub2Sys, prebootUUID: synthStub2Pre))

      // Case 3B: State/installation.json exists AND Recovery app + upgrade-config.json are deleted -> MUST STILL be .enrolled (never .partial)!
      try fm.removeItem(
        at: mountDir.appendingPathComponent(InstallerProductIdentity.recoveryAppBundleName))
      try fm.removeItem(
        at: mountDir.appendingPathComponent("Aurora/Recovery/InstallData/upgrade-config.json"))
      let state3B = try op.inspectUpgradeStub(
        stubPartUUID: synthStub2Part, containerUUID: synthStub2Cont,
        stubName: "Omarchy 27.2", disk: "disk0")
      XCTAssertEqual(
        state3B,
        .enrolled(vgid: synthStub2VGID, systemUUID: synthStub2Sys, prebootUUID: synthStub2Pre))

      // And feeding .enrolled into the `.prepare` scan proves normal page returns (`waitingForRecovery == false`, `canUndo == false`) and `.undo` refuses!
      let fakeDisk = FakeUpgradeDisk(chip: "t6034", boardTarget: "J514m")
      try fakeDisk.shrinkMacOS(
        macOSPartUUID: F.mac,
        toBytes: fakeDisk.macOSCurrentBytes - OmarchyFirmwareUpgradePlan.stubBytes,
        disk: "disk0")
      _ = try fakeDisk.addUpgradeAPFSStub(
        macOSPartUUID: F.mac, stubName: "Omarchy 27.2",
        beforePartitionUUIDs: [], beforeContainerUUIDs: [], disk: "disk0")
      fakeDisk.stubStateOverride = state3B
      fakeDisk.journal = FirmwareUpgradeJournal(
        boardTarget: "J514m", chip: "t6034",
        macOSStoreUUID: F.mac, macOSContainerUUID: F.macContainer, macOSVGID: F.macVGID,
        macOSOriginalBytes: 488_000_000_000,
        oldStubName: "Omarchy", oldStubPartUUID: fakeDisk.oldInstall.stubPartUUID,
        oldStubContainerUUID: fakeDisk.oldInstall.stubContainerUUID,
        oldStubVGID: fakeDisk.oldInstall.group,
        oldESPUUID: fakeDisk.oldInstall.espUUID, linuxPartUUIDs: [],
        phase: .recoveryArmed, stubPartUUID: fakeDisk.stub2PartUUID,
        stubContainerUUID: fakeDisk.stub2ContainerUUID, stubVGID: fakeDisk.stub2VGID)
      let prepTicket = try OmarchyFirmwareUpgradePlan(disks: fakeDisk, action: .prepare).ticket(
        id: UUID())
      XCTAssertFalse(prepTicket.waitingForRecovery)
      XCTAssertFalse(prepTicket.canUndo)
      XCTAssertThrowsError(try OmarchyFirmwareUpgradePlan(disks: fakeDisk, action: .undo)) { err in
        XCTAssertTrue(err.localizedDescription.contains("approved by Recovery"), "\(err)")
      }
    }
  }
#endif
