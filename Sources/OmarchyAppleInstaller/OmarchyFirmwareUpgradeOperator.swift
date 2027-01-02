#if os(macOS)
  import Darwin
  import Foundation
  import RecoveryAccountCore

  /// Live privileged macOS implementation of `FirmwareUpgradeOperating`.
  /// Reads shared `ESP1` read-only, runs full preflight before disk mutation,
  /// and restricts container deletion to explicit Undo of `"Omarchy 27.2"`.
  struct MacFirmwareUpgradeOperator: FirmwareUpgradeOperating {
    let workingDirectory: URL
    var removalDisks: MacRemovalDiskOperator
    var commands:
      @Sendable (_ executable: String, _ arguments: [String], _ timeout: TimeInterval?)
        throws -> Data = {
          try Self.runCommand($0, $1, timeout: $2)
        }
    var targetTypeReader: @Sendable () throws -> String = {
      try SysctlHardwarePropertyReader().string(named: "hw.targettype")
    }
    var mountController: any StubMountControlling = LiveStubMountController()
    var startupDiskBlesser: any StartupDiskBlessing = LiveStartupDiskBlesser()
    var firmwareReader: any HostFirmwareReading = IOKitHostFirmwareReader()
    var stubBuilderFactory:
      @Sendable (@escaping @Sendable (FirmwareUpgradeProgressSnapshot) -> Void) -> any StubBuilding =
        {
          onProgress in
          AppleStubBuilder(
            imageDecryptor: ProgressReportingImageDecryptor(
              base: InProcessRestoreImageDecryptor(),
              onProgress: onProgress),
            ipswFetcher: ProgressCountingStubIPSWFetcher(
              base: LiveStubIPSWFetcher(),
              onProgress: onProgress)
          )
        }
    var stagingFreeBytesProvider: @Sendable (URL) -> UInt64? =
      NativeStubStagingRequirement.availableFreeBytes(at:)
    var recoverySigningRequirementProvider: @Sendable () -> String? = {
      RecoveryTemplateIdentity.requirement(environment: ProcessInfo.processInfo.environment)
    }
    var blessRunner: @Sendable (_ arguments: [String], _ password: Data) throws -> Void = {
      try Self.runBlessWithStdinPassword(arguments: $0, password: $1)
    }
    var prebootRoot: URL = URL(fileURLWithPath: "/System/Volumes/Preboot", isDirectory: true)
    var bundledVolumeIconURL: URL?
    var recoveryTemplateURL: URL = URL(
      fileURLWithPath: InstallerProductIdentity.installedRecoveryTemplateDirectory + "/"
        + InstallerProductIdentity.recoveryAppBundleName,
      isDirectory: true)
    var ipsw272URL: URL = URL(
      string:
        "https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/UniversalMac_27.2_26B123_Restore.ipsw"
    )!
    var ipsw272Pin: FirmwarePin = FirmwarePin(
      build: "26B123",
      sourceBytes: 25_595_669_503,
      manifestSHA256: "sha256:0fbfae04175cde81ef36d273aa280d39ffe5a54eacba8494b45a59daca462510"
    )
    var ipswProbe: @Sendable (_ url: URL, _ expectedBytes: UInt64) throws -> Void = {
      try Self.probeRemoteIPSW($0, expectedBytes: $1)
    }
    var nativeStubPopulator:
      (
        @Sendable (
          _ journal: FirmwareUpgradeJournal,
          _ readiness: FirmwareUpgradeReadiness,
          _ espFiles: FirmwareUpgradeReadinessFiles,
          _ authorization: MachineOwnerAuthorization?,
          _ disk: String
        ) async throws -> PopulatedUpgradeStub
      )?

    init(workingDirectory: URL, bundledVolumeIconURL: URL? = nil) {
      self.workingDirectory = workingDirectory
      var disks = MacRemovalDiskOperator()
      disks.installJournals = workingDirectory.appendingPathComponent(
        "execution-journals", isDirectory: true)
      self.removalDisks = disks
      self.bundledVolumeIconURL = bundledVolumeIconURL
    }

    private var journalURL: URL {
      workingDirectory.appendingPathComponent("firmware-upgrade-272.json")
    }

    func hasActiveResizeProcess() -> Bool {
      removalDisks.hasActiveResizeProcess() || removalDisks.hasActiveAPFSPreparationProcess()
    }

    func snapshot() throws -> RemovalSnapshot {
      try removalDisks.snapshot()
    }

    func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
      try removalDisks.evidence(for: installation, disk: disk)
    }

    func hostFacts() throws -> FirmwareUpgradeHostFacts {
      let target = try targetTypeReader()
      let chip = try readChipIdentifier()
      let macOSVersion =
        String(
          decoding: try commands("/usr/bin/sw_vers", ["-productVersion"], 30), as: UTF8.self
        ).trimmingCharacters(in: .whitespacesAndNewlines)

      let rootInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", "/"], timeout: 60)
      guard let stores = rootInfo["APFSPhysicalStores"] as? [[String: Any]], stores.count == 1,
        let macSlice = stores[0]["APFSPhysicalStore"] as? String,
        let rawVGID = rootInfo["APFSVolumeGroupID"] as? String,
        let macVGID = UUID(uuidString: rawVGID)?.uuidString
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not read root macOS APFS physical store or volume group UUID.")
      }

      let limits = try plist(
        "/usr/sbin/diskutil", ["apfs", "resizeContainer", macSlice, "limits", "-plist"],
        timeout: 60)
      let sliceInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", macSlice], timeout: 60)

      let currentBytes = try uint64(limits, "CurrentSize")
      let maxBytes = try uint64(limits, "MaximumSize")
      let minNoGuard = try uint64(limits, "MinimumSizeNoGuard")
      let minPreferred = try? uint64(limits, "MinimumSizePreferred")
      let partBytes: UInt64
      if let total = try? uint64(sliceInfo, "TotalSize") {
        partBytes = total
      } else {
        partBytes = try uint64(sliceInfo, "Size")
      }

      let ownerPlists = [
        "AdminUserRecoveryInfo.plist",
        "AllUsersInfo.plist",
        "CryptoUserInfo.plist",
      ]
      let dbDir = prebootRoot.appendingPathComponent(macVGID).appendingPathComponent("var/db")
      let plistsPresent = ownerPlists.allSatisfy { name in
        let path = dbDir.appendingPathComponent(name).path
        var st = stat()
        return lstat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG && st.st_size > 0
      }

      let owner = detectConsoleOwner() ?? "unknown"
      return FirmwareUpgradeHostFacts(
        chip: chip,
        boardTarget: target,
        macOSVersion: macOSVersion,
        macOSVGID: macVGID,
        ownerUsername: owner,
        ownerPlistsPresent: plistsPresent,
        macOSCurrentBytes: currentBytes,
        macOSMaximumBytes: maxBytes,
        macOSMinimumNoGuardBytes: minNoGuard,
        macOSMinimumPreferredBytes: minPreferred,
        macOSPartitionBytes: partBytes
      )
    }

    func readDiskState(macOSPartUUID: String, disk: String) throws -> FirmwareUpgradeDiskState {
      let snap = try snapshot()
      guard let mac = snap.partitions.first(where: { $0.uuid == macOSPartUUID }) else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not locate macOS partition (\(macOSPartUUID)) on \(disk).")
      }
      let limits = try plist(
        "/usr/sbin/diskutil", ["apfs", "resizeContainer", mac.identifier, "limits", "-plist"],
        timeout: 60)
      let sliceInfo = try plist(
        "/usr/sbin/diskutil", ["info", "-plist", mac.identifier], timeout: 60)
      let cur = try uint64(limits, "CurrentSize")
      let max = try uint64(limits, "MaximumSize")
      let part: UInt64
      if let total = try? uint64(sliceInfo, "TotalSize") {
        part = total
      } else {
        part = try uint64(sliceInfo, "Size")
      }
      return FirmwareUpgradeDiskState(
        macOSCurrentBytes: cur,
        macOSMaximumBytes: max,
        macOSPartitionBytes: part,
        partitionUUIDs: snap.partitions.map(\.uuid).sorted()
      )
    }

    func readOldFirmwareVersion(for installation: RemovalInstallation, disk: String) throws
      -> String?
    {
      let reader = try openESPReadOnly(for: installation, disk: disk)
      guard let stubInfo = try reader.read(["asahi", "stub_info.json"], limit: 1 << 20) else {
        return nil
      }
      return FirmwareUpgradeDiagnostics.parseStubInfoFirmwareVersion(stubInfo)
    }

    func readESP1Readiness(
      for installation: RemovalInstallation,
      disk: String
    ) throws -> FirmwareUpgradeReadinessFiles? {
      let reader = try openESPReadOnly(for: installation, disk: disk)
      guard
        let readinessJSON = try reader.read(
          FirmwareUpgradeReadinessVerifier.readinessRelativePath, limit: 1 << 20)
      else {
        return nil
      }
      let parsed: FirmwareUpgradeReadiness
      do {
        parsed = try JSONDecoder().decode(FirmwareUpgradeReadiness.self, from: readinessJSON)
      } catch {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy’s 27.2 readiness record on the EFI partition is unreadable. Update Omarchy first, restart once, and then reopen Upgrade Firmware in macOS. Nothing was changed."
        )
      }
      let stage1Components = parsed.stage1Path.split(separator: "/").map(String.init)
      let stage2Components = parsed.stage2Path.split(separator: "/").map(String.init)
      let ukiComponents = parsed.ukiPath.split(separator: "/").map(String.init)
      let limineComponents = parsed.limineConfPath.split(separator: "/").map(String.init)
      let bootAA64Components = parsed.bootAA64Path.split(separator: "/").map(String.init)
      guard !stage1Components.isEmpty, !stage2Components.isEmpty, !ukiComponents.isEmpty,
        !limineComponents.isEmpty, !bootAA64Components.isEmpty
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Omarchy’s readiness record contains an empty file path.")
      }
      let stage1Bytes = try reader.read(stage1Components, limit: 32 << 20) ?? Data()
      let stage2Bytes = try reader.read(stage2Components, limit: 64 << 20) ?? Data()
      let ukiBytes = try reader.read(ukiComponents, limit: 256 << 20) ?? Data()
      let limineConfBytes = try reader.read(limineComponents, limit: 1 << 20) ?? Data()
      let bootAA64Bytes = try reader.read(bootAA64Components, limit: 32 << 20) ?? Data()
      let vendorfwTarBytes =
        try reader.read(["vendorfw", "firmware.tar"], limit: 256 << 20) ?? Data()
      let vendorfwCpioBytes =
        try reader.read(["vendorfw", "firmware.cpio"], limit: 256 << 20) ?? Data()
      let vendorfwManifestBytes =
        try reader.read(["vendorfw", "manifest.txt"], limit: 1 << 20) ?? Data()
      let optionalAsm2214Bytes: Data?
      if parsed.vendorfwOptionalAsm2214SHA256 != nil {
        optionalAsm2214Bytes =
          try reader.read(["vendorfw", "u-boot", "asmedia", "asm2214a-apple.bin"], limit: 16 << 20)
          ?? Data()
      } else {
        optionalAsm2214Bytes = nil
      }
      return FirmwareUpgradeReadinessFiles(
        readinessJSON: readinessJSON,
        stage1Bytes: stage1Bytes,
        stage2Bytes: stage2Bytes,
        ukiBytes: ukiBytes,
        limineConfBytes: limineConfBytes,
        bootAA64Bytes: bootAA64Bytes,
        vendorfwTarBytes: vendorfwTarBytes,
        vendorfwCpioBytes: vendorfwCpioBytes,
        vendorfwManifestBytes: vendorfwManifestBytes,
        vendorfwOptionalAsm2214Bytes: optionalAsm2214Bytes
      )
    }

    func verifyPreflightAssets(
      bootMode: RecoveryBootMode,
      stagingRequiredBytes: UInt64
    ) throws {
      // 1. Check staging disk space with the same conservative 11 GiB rule as fresh 27.2 installs.
      let requirement = NativeStubStagingRequirement.conservative(forStubVersion: "27.2")
      let requiredBytes = max(requirement.requiredFreeBytes, stagingRequiredBytes)
      guard let availBytes = stagingFreeBytesProvider(workingDirectory) else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not inspect available staging space on macOS. Nothing was changed.")
      }
      guard availBytes >= requiredBytes else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Not enough free space on macOS for temporary 27.2 staging (need \(RemovalText.size(requiredBytes)), available \(RemovalText.size(availBytes))). Free space and try again. Nothing was changed."
        )
      }

      // 2. Fail-closed verification of signed Recovery template (-R= required, never bare codesign).
      try verifyRecoveryBundle(at: recoveryTemplateURL, bootMode: bootMode)

      // 3. Verify pinned 27.2 (26B123) IPSW reachability & exact Content-Length BEFORE any disk write.
      guard ipsw272Pin.isValid(for: ipsw272URL) else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Pinned macOS 27.2 restore image metadata is invalid. Nothing was changed.")
      }
      try ipswProbe(ipsw272URL, ipsw272Pin.sourceBytes)
    }

    private func verifyRecoveryBundle(at bundleURL: URL, bootMode: RecoveryBootMode?) throws {
      guard FileManager.default.fileExists(atPath: bundleURL.path) else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Signed Recovery bundle is missing at \(bundleURL.path). Reinstall the installer helper and try again. Nothing was changed."
        )
      }
      _ = try RecoveryBundleInventory.computeAudit(for: bundleURL)
      guard let req = recoverySigningRequirementProvider(),
        HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(req)
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "The helper does not have a verified code-signing requirement for the Recovery template. Reinstall the installer helper and try again. Nothing was changed."
        )
      }
      _ = try commands(
        "/usr/bin/codesign",
        ["--verify", "--deep", "--strict", "-R=\(req)", bundleURL.path], 60)
      if let bootMode {
        let infoPlistURL = bundleURL.appendingPathComponent("Contents/Info.plist")
        guard let plistData = try? Data(contentsOf: infoPlistURL),
          let plistObj = try? PropertyListSerialization.propertyList(from: plistData, format: nil)
            as? [String: Any],
          let modes = plistObj["OmarchyRecoveryBootModes"] as? [String],
          modes.contains(bootMode.rawValue)
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Recovery bundle at \(bundleURL.path) does not declare support for boot mode “\(bootMode.rawValue)”. Update the installer app and try again. Nothing was changed."
          )
        }
      }
    }

    func readCurrentDefaultBootGroupUUID() throws -> String? {
      let data = try commands("/usr/sbin/bless", ["--getBoot", "--plist"], 30)
      guard
        let info = try PropertyListSerialization.propertyList(from: data, format: nil)
          as? [String: Any],
        let bootDev = info["Boot Volume"] as? String, !bootDev.isEmpty
      else { return nil }
      let volInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", bootDev], timeout: 30)
      guard let rawGroup = volInfo["APFSVolumeGroupID"] as? String else { return nil }
      return UUID(uuidString: rawGroup)?.uuidString
    }

    func loadJournal() throws -> FirmwareUpgradeJournal? {
      let fm = FileManager.default
      guard fm.fileExists(atPath: journalURL.path) else { return nil }
      var st = stat()
      guard lstat(journalURL.path, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_size > 0, st.st_size <= 1 << 20
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Saved firmware-upgrade journal is unreadable or unsafe.")
      }
      let data = try Data(contentsOf: journalURL)
      return try JSONDecoder().decode(FirmwareUpgradeJournal.self, from: data)
    }

    func saveJournal(_ journal: FirmwareUpgradeJournal) throws {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      let data = try encoder.encode(journal)
      let tmpURL = workingDirectory.appendingPathComponent(
        "firmware-upgrade-272.json.\(UUID().uuidString).tmp")
      try data.write(to: tmpURL, options: .atomic)
      _ = chmod(tmpURL.path, 0o600)
      guard rename(tmpURL.path, journalURL.path) == 0 else {
        try? FileManager.default.removeItem(at: tmpURL)
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not save durable firmware-upgrade journal (errno \(errno)).")
      }
    }

    func inspectUpgradeStub(
      stubPartUUID: String, containerUUID: String, stubName: String, disk: String
    ) throws -> UpgradeStubContainerState {
      let slice = try resolveSlice(uuid: stubPartUUID, expectedType: "Apple_APFS", disk: disk)
      let info = try plist("/usr/sbin/diskutil", ["info", "-plist", slice], timeout: 60)
      guard let contRef = info["APFSContainerReference"] as? String, !contRef.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Recorded startup partition \(slice) has no APFS container reference.")
      }
      let apfs = try plist("/usr/sbin/diskutil", ["apfs", "list", "-plist", contRef], timeout: 60)
      guard let containers = apfs["Containers"] as? [[String: Any]], containers.count == 1,
        let rawUUID = containers[0]["APFSContainerUUID"] as? String,
        UUID(uuidString: rawUUID)?.uuidString == containerUUID,
        let volumes = containers[0]["Volumes"] as? [[String: Any]]
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Recorded startup container \(contRef) UUID does not match \(containerUUID).")
      }

      // Bare 1-volume APFS container with no roles (ready for AppleStubBuilder.buildStub).
      let assignedRoles = volumes.flatMap { ($0["Roles"] as? [String]) ?? [] }.filter {
        !$0.isEmpty
      }
      if volumes.count == 1 && assignedRoles.isEmpty {
        return .bare
      }

      // Otherwise check whether all 4 APFS stub roles exist cleanly.
      let sysVols = volumes.filter { ($0["Roles"] as? [String]) == ["System"] }
      let dataVols = volumes.filter { ($0["Roles"] as? [String]) == ["Data"] }
      let prebootVols = volumes.filter { ($0["Roles"] as? [String]) == ["Preboot"] }
      let recoveryVols = volumes.filter { ($0["Roles"] as? [String]) == ["Recovery"] }
      guard sysVols.count == 1, dataVols.count == 1, prebootVols.count == 1,
        recoveryVols.count == 1,
        let sysDev = sysVols[0]["DeviceIdentifier"] as? String,
        let rawSysUUID = sysVols[0]["APFSVolumeUUID"] as? String,
        let sysUUID = UUID(uuidString: rawSysUUID)?.uuidString,
        let rawPrebootUUID = prebootVols[0]["APFSVolumeUUID"] as? String,
        let prebootUUID = UUID(uuidString: rawPrebootUUID)?.uuidString
      else {
        return .partial(
          detail: "container \(contRef) has \(volumes.count) volume(s) with incomplete roles")
      }
      let sysInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", sysDev], timeout: 60)
      guard let rawVGID = sysInfo["APFSVolumeGroupID"] as? String,
        let vgid = UUID(uuidString: rawVGID)?.uuidString
      else {
        return .partial(detail: "System volume \(sysDev) has no APFS volume group UUID")
      }

      // Inspect System volume contents whether currently mounted or unmounted (read-only!).
      let mount = try mountReadOnlyIfNeeded(device: sysDev)
      defer {
        if mount.mountedByUs {
          _ = try? commands("/usr/sbin/diskutil", ["unmount", sysDev], 60)
        }
      }
      guard mount.path != "/" else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Recorded startup volume resolved to booted macOS /.")
      }
      let fm = FileManager.default
      let root = mount.path
      let hasUpgradeCfg = fm.fileExists(
        atPath: root + "/Aurora/Recovery/InstallData/upgrade-config.json")
      let hasInstallCfg = fm.fileExists(
        atPath: root + "/Aurora/Recovery/InstallData/install-config.json")
      let hasInstallationJSON = fm.fileExists(
        atPath: root + "/Aurora/Recovery/State/installation.json")
      let hasRecoveryApp = fm.fileExists(
        atPath: root + "/" + InstallerProductIdentity.recoveryAppBundleName)
      let hasIAPM = fm.fileExists(atPath: root + "/.IAPhysicalMedia")
      let hasSysVerVisible = fm.fileExists(
        atPath: root + "/System/Library/CoreServices/SystemVersion.plist")
      let hasSysVerDisabled = fm.fileExists(
        atPath: root + "/System/Library/CoreServices/SystemVersion-disabled.plist")

      // Any `State/installation.json` receipt means Recovery already approved
      // 27.2; classify as `.enrolled` before inspecting staged files.
      if hasInstallationJSON {
        return .enrolled(vgid: vgid, systemUUID: sysUUID, prebootUUID: prebootUUID)
      }
      guard hasUpgradeCfg && hasInstallCfg && hasRecoveryApp else {
        return .partial(
          detail: "missing staged Recovery app or upgrade configuration on \(sysDev)")
      }
      if hasIAPM && hasSysVerDisabled && !hasSysVerVisible {
        return .populatedArmed(vgid: vgid, systemUUID: sysUUID, prebootUUID: prebootUUID)
      }
      if hasSysVerVisible || hasIAPM {
        return .populatedUnarmed(vgid: vgid, systemUUID: sysUUID, prebootUUID: prebootUUID)
      }
      return .partial(detail: "SystemVersion.plist state is unrecognized on \(sysDev)")
    }

    func shrinkMacOS(macOSPartUUID: String, toBytes: UInt64, disk: String) throws {
      let macSlice = try resolveSlice(uuid: macOSPartUUID, expectedType: "Apple_APFS", disk: disk)
      _ = try commands(
        "/usr/sbin/diskutil", ["apfs", "resizeContainer", macSlice, "\(toBytes)B"], nil)
    }

    func addUpgradeAPFSStub(
      macOSPartUUID: String,
      stubName: String,
      beforePartitionUUIDs: Set<String>,
      beforeContainerUUIDs: Set<String>,
      disk: String
    ) throws -> CreatedUpgradeStub {
      let macSlice = try resolveSlice(uuid: macOSPartUUID, expectedType: "Apple_APFS", disk: disk)
      _ = try commands(
        "/usr/sbin/diskutil", ["addPartition", macSlice, "APFS", stubName, "0"], nil)

      let afterSnap = try snapshot()
      let newParts = afterSnap.partitions.filter { !beforePartitionUUIDs.contains($0.uuid) }
      guard newParts.count == 1, let newPart = newParts.first, newPart.type == "Apple_APFS" else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Expected exactly 1 newly created Apple_APFS partition on \(disk) (found \(newParts.count))."
        )
      }
      let sliceInfo = try plist(
        "/usr/sbin/diskutil", ["info", "-plist", newPart.identifier], timeout: 60)
      guard let contRef = sliceInfo["APFSContainerReference"] as? String, !contRef.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not read APFS container reference for \(newPart.identifier).")
      }
      let apfs = try plist("/usr/sbin/diskutil", ["apfs", "list", "-plist", contRef], timeout: 60)
      guard let containers = apfs["Containers"] as? [[String: Any]], containers.count == 1,
        let rawUUID = containers[0]["APFSContainerUUID"] as? String,
        let contUUID = UUID(uuidString: rawUUID)?.uuidString,
        !beforeContainerUUIDs.contains(contUUID),
        let volumes = containers[0]["Volumes"] as? [[String: Any]],
        let firstVol = volumes.first?["DeviceIdentifier"] as? String
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Refusing pre-existing or unreadable APFS container \(contRef).")
      }
      return CreatedUpgradeStub(
        sliceIdentifier: newPart.identifier,
        partUUID: newPart.uuid,
        containerReference: contRef,
        containerUUID: contUUID,
        dataVolumeIdentifier: firstVol
      )
    }

    func populateStubAndRecovery(
      journal: FirmwareUpgradeJournal,
      readiness: FirmwareUpgradeReadiness,
      espFiles: FirmwareUpgradeReadinessFiles,
      authorization: MachineOwnerAuthorization?,
      disk: String
    ) async throws -> PopulatedUpgradeStub {
      try await populateStubAndRecovery(
        journal: journal,
        readiness: readiness,
        espFiles: espFiles,
        authorization: authorization,
        disk: disk,
        progress: { _ in }
      )
    }

    func populateStubAndRecovery(
      journal: FirmwareUpgradeJournal,
      readiness: FirmwareUpgradeReadiness,
      espFiles: FirmwareUpgradeReadinessFiles,
      authorization: MachineOwnerAuthorization?,
      disk: String,
      progress: @escaping @Sendable (FirmwareUpgradeProgressSnapshot) -> Void
    ) async throws -> PopulatedUpgradeStub {
      guard journal.stubPartUUID != nil, journal.stubContainerUUID != nil else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Upgrade journal is missing new stub identity before staging 27.2.")
      }
      if let nativeStubPopulator {
        return try await nativeStubPopulator(journal, readiness, espFiles, authorization, disk)
      }
      return try await buildAndStageNative272Stub(
        journal: journal,
        readiness: readiness,
        espFiles: espFiles,
        authorization: authorization,
        disk: disk,
        progress: progress
      )
    }

    /// Builds the 27.2 stub onto `Omarchy 27.2`, fills Stage 1 pointing at
    /// shared `ESP1` + `readiness.stage2Path`, and stages the Recovery app and
    /// payloads without writing to `ESP1` or old `"Omarchy"`.
    private func buildAndStageNative272Stub(
      journal: FirmwareUpgradeJournal,
      readiness: FirmwareUpgradeReadiness,
      espFiles: FirmwareUpgradeReadinessFiles,
      authorization: MachineOwnerAuthorization?,
      disk: String,
      progress: @escaping @Sendable (FirmwareUpgradeProgressSnapshot) -> Void
    ) async throws -> PopulatedUpgradeStub {
      guard let authorization else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "macOS owner authorization is required to stage macOS 27.2 onto “\(journal.upgradeStubName)”. Nothing was deleted."
        )
      }
      guard let stubPartUUID = journal.stubPartUUID,
        let stubContainerUUID = journal.stubContainerUUID,
        let chip = FirmwareUpgradeChip(rawValue: journal.chip)
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Upgrade journal is incomplete before staging 27.2.")
      }

      let targetESPUUID = journal.oldESPUUID

      // Fill Mach-O Stage 1 from verified ESP1 stage1Bytes (no env vars!).
      let filledStage1 = try Stage1BootObjectBuilder.fillMachOStage1(
        image: espFiles.stage1Bytes,
        espUUID: targetESPUUID.lowercased(),
        stage2Path: readiness.stage2Path
      )

      // Re-verify signed Recovery template right before copying (fail-closed -R=).
      let fm = FileManager.default
      try verifyRecoveryBundle(at: recoveryTemplateURL, bootMode: chip.expectedRecoveryBootMode)

      // Resolve live partition & host firmware profile for AppleStubBuilder.
      let snap = try snapshot()
      guard let stubPart = snap.partitions.first(where: { $0.uuid == stubPartUUID }) else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Recorded 27.2 partition \(stubPartUUID) not found on \(disk).")
      }
      guard
        let oldSystem = snap.containers.first(where: {
          $0.storeUUID == journal.oldStubPartUUID && $0.uuid == journal.oldStubContainerUUID
        })?.volumes.first(where: { $0.roles == ["System"] }),
        let macOSSystem = snap.containers.first(where: {
          $0.storeUUID == journal.macOSStoreUUID && $0.uuid == journal.macOSContainerUUID
        })?.volumes.first(where: { $0.roles == ["System"] && $0.group == journal.macOSVGID })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not resolve old Omarchy or macOS System volume UUIDs.")
      }

      let profile = try firmwareReader.read()
      guard let boardID = profile.boardID else {
        throw OmarchyFirmwareUpgradeFailure(message: "Could not read Apple Silicon board-id.")
      }
      let deviceIdentifier = try profile.normalizedDeviceIdentifier()
      let logoData = resolveStartupVolumeIcon(oldSystemIdentifier: oldSystem.identifier)

      let stubRequest = StubBuildRequest(
        targetPartition: stubPart.identifier,
        expectedPartitionUUID: stubPart.uuid,
        expectedDisk: disk,
        expectedOffsetBytes: stubPart.offset,
        expectedSizeBytes: stubPart.size,
        sourceOSVolumeGroupUUID: journal.macOSVGID,
        host: StubHostIdentity(
          deviceIdentifier: deviceIdentifier,
          deviceClass: profile.deviceClass,
          boardID: boardID,
          chipID: profile.chipID
        ),
        ipsw: .remoteHTTPS(version: "27.2", url: ipsw272URL),
        volumeLabel: journal.upgradeStubName,
        machineOwner: authorization.username,
        logoIconData: logoData,
        stagingParentDirectory: workingDirectory,
        expectedPin: ipsw272Pin
      )
      let stubResult: AppleStubBuildResult
      do {
        stubResult = try await stubBuilderFactory(progress).buildStub(stubRequest)
      } catch {
        // Unmount any stub volumes that AppleStubBuilder already mounted before throwing.
        unmountAllVolumesInContainer(stubContainerUUID)
        throw error
      }
      progress(
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "copying"))
      // Always unmount all 4 APFS stub volumes before returning (on both success and failure)
      // so no Omarchy 27.2 volumes remain mounted on the desktop.
      defer {
        for vol in [
          stubResult.systemVolumeIdentifier,
          stubResult.dataVolumeIdentifier,
          stubResult.prebootVolumeIdentifier,
          stubResult.recoveryVolumeIdentifier,
        ] {
          _ = try? commands("/usr/sbin/diskutil", ["unmount", vol], 60)
        }
      }

      // Stage signed Recovery app, /setup, Finish Installation step2.sh launcher,
      // install-config.json, upgrade-config.json, and AuraPayloads onto stubResult.systemMountURL.
      let sysRoot = stubResult.systemMountURL
      let dstApp = sysRoot.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      if fm.fileExists(atPath: dstApp.path) {
        try fm.removeItem(at: dstApp)
      }
      _ = try commands("/usr/bin/ditto", [recoveryTemplateURL.path, dstApp.path], 120)
      _ = try commands("/usr/sbin/chown", ["-R", "root:wheel", dstApp.path], 60)
      _ = try commands("/bin/chmod", ["-R", "go-w", dstApp.path], 60)
      // Re-verify the copied Recovery app's signature & manifest on target volume.
      try verifyRecoveryBundle(at: dstApp, bootMode: chip.expectedRecoveryBootMode)

      let setupScript =
        "#!/bin/sh\nset -eu\nroot=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n"
        + "exec \"$root/\(InstallerProductIdentity.recoveryAppBundleName)/Contents/MacOS/OmarchyRecovery\" \"$@\"\n"
      let setupURL = sysRoot.appendingPathComponent("setup")
      try Data(setupScript.utf8).write(to: setupURL, options: .atomic)
      _ = chmod(setupURL.path, 0o755)

      // Replace legacy Finish Installation.app step2.sh with a safe launcher to OmarchyRecovery.
      if fm.fileExists(atPath: stubResult.step2ScriptURL.deletingLastPathComponent().path) {
        let step2Launcher =
          "#!/bin/sh\nset -eu\nroot=$(CDPATH= cd -- \"$(dirname -- \"$0\")/../../..\" && pwd)\n"
          + "exec \"$root/\(InstallerProductIdentity.recoveryAppBundleName)/Contents/MacOS/OmarchyRecovery\" \"$@\"\n"
        try Data(step2Launcher.utf8).write(to: stubResult.step2ScriptURL, options: .atomic)
        _ = chmod(stubResult.step2ScriptURL.path, 0o755)
      }

      let installDataDir = sysRoot.appendingPathComponent(
        "Aurora/Recovery/InstallData", isDirectory: true)
      let payloadsDir = installDataDir.appendingPathComponent("AuraPayloads", isDirectory: true)
      try fm.createDirectory(
        at: payloadsDir.appendingPathComponent("macho", isDirectory: true),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      try fm.createDirectory(
        at: payloadsDir.appendingPathComponent("raw", isDirectory: true),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      try fm.createDirectory(
        at: payloadsDir.appendingPathComponent("vendorfw", isDirectory: true),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])

      let ownerUIDs: [String]
      if let matching = stubResult.adminUsers[authorization.username]?.uid,
        let parsed = UUID(uuidString: matching)
      {
        ownerUIDs = [parsed.uuidString]
      } else {
        ownerUIDs = stubResult.adminUsers.values.compactMap {
          UUID(uuidString: $0.uid)?.uuidString
        }.sorted()
      }
      guard !ownerUIDs.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "No verified macOS owner GeneratedUID found in Preboot AdminUserRecoveryInfo.plist."
        )
      }

      let bootMode = chip.expectedRecoveryBootMode.rawValue
      let installCfgData = try Self.makeInstallConfigData(
        volumeName: journal.upgradeStubName,
        systemUUID: stubResult.systemVolumeUUID,
        groupUUID: stubResult.volumeGroupUUID,
        prebootUUID: stubResult.prebootVolumeUUID,
        espUUID: targetESPUUID,
        bootMode: bootMode,
        stage2Path: readiness.stage2Path,
        sourceSystemUUID: macOSSystem.uuid,
        sourceGroupUUID: journal.macOSVGID,
        ownerUUIDs: ownerUIDs
      )
      let installCfgURL = installDataDir.appendingPathComponent("install-config.json")
      try installCfgData.write(to: installCfgURL, options: .atomic)
      _ = chmod(installCfgURL.path, 0o600)

      let upgradeCfg = try FirmwareUpgradeRecoveryConfig(
        targetFirmware: "27.2",
        targetVolumeName: journal.upgradeStubName,
        targetSystemUUID: stubResult.systemVolumeUUID,
        targetGroupUUID: stubResult.volumeGroupUUID,
        targetPrebootUUID: stubResult.prebootVolumeUUID,
        targetContainerUUID: stubContainerUUID,
        targetESPUUID: targetESPUUID,
        oldVolumeName: journal.oldStubName,
        oldSystemUUID: oldSystem.uuid,
        oldGroupUUID: journal.oldStubVGID,
        oldContainerUUID: journal.oldStubContainerUUID,
        oldESPUUID: journal.oldESPUUID,
        sharedESP: true
      )
      try upgradeCfg.validate(
        macOSSystemUUID: macOSSystem.uuid, macOSGroupUUID: journal.macOSVGID)
      let upgradeCfgURL = installDataDir.appendingPathComponent("upgrade-config.json")
      try upgradeCfg.encodedJSON().write(to: upgradeCfgURL, options: .atomic)
      _ = chmod(upgradeCfgURL.path, 0o600)

      // Stage Stage 1, Stage 2, and all required (plus optional) vendorfw files matching RecoveryBaseline.swift:9-10, 99-108.
      let stage1URL = payloadsDir.appendingPathComponent("macho/aura-boot.macho")
      try filledStage1.write(to: stage1URL, options: .atomic)
      _ = chmod(stage1URL.path, 0o600)
      let stage2URL = payloadsDir.appendingPathComponent("raw/boot.bin")
      try espFiles.stage2Bytes.write(to: stage2URL, options: .atomic)
      _ = chmod(stage2URL.path, 0o600)

      var vendorFirmwarePaths = [
        "vendorfw/firmware.tar",
        "vendorfw/firmware.cpio",
        "vendorfw/manifest.txt",
      ]
      var manifestFiles: [String: [String: Any]] = [
        "macho/aura-boot.macho": [
          "sha256": SHA256Digest(hashing: filledStage1).hexadecimal,
          "bytes": filledStage1.count,
        ],
        "raw/boot.bin": [
          "sha256": SHA256Digest(hashing: espFiles.stage2Bytes).hexadecimal,
          "bytes": espFiles.stage2Bytes.count,
        ],
      ]
      var vendorPayloads: [(String, Data)] = [
        ("vendorfw/firmware.tar", espFiles.vendorfwTarBytes),
        ("vendorfw/firmware.cpio", espFiles.vendorfwCpioBytes),
        ("vendorfw/manifest.txt", espFiles.vendorfwManifestBytes),
      ]
      if let asmBytes = espFiles.vendorfwOptionalAsm2214Bytes, !asmBytes.isEmpty {
        let optPath = FirmwareUpgradeReadinessVerifier.optionalAsm2214Path
        vendorFirmwarePaths.append(optPath)
        vendorPayloads.append((optPath, asmBytes))
      }
      for (relPath, data) in vendorPayloads {
        let dest = payloadsDir.appendingPathComponent(relPath)
        try fm.createDirectory(
          at: dest.deletingLastPathComponent(),
          withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700])
        try data.write(to: dest, options: .atomic)
        _ = chmod(dest.path, 0o600)
        manifestFiles[relPath] = [
          "sha256": SHA256Digest(hashing: data).hexadecimal,
          "bytes": data.count,
        ]
      }
      let stagedBytes = UInt64(
        filledStage1.count + espFiles.stage2Bytes.count
          + vendorPayloads.reduce(0) { $0 + $1.1.count })
      progress(
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "copying",
          bytesCompleted: stagedBytes, bytesTotal: stagedBytes))

      let manifestObj: [String: Any] = [
        "schema": 2,
        "defaultMode": bootMode,
        "nestedVirtualization": false,
        "modes": [bootMode: ["espPath": readiness.stage2Path]],
        "vendorFirmware": vendorFirmwarePaths,
        "files": manifestFiles,
      ]
      let manifestURL = payloadsDir.appendingPathComponent("manifest.json")
      let manifestData = try JSONSerialization.data(
        withJSONObject: manifestObj, options: [.prettyPrinted, .sortedKeys])
      try manifestData.write(to: manifestURL, options: .atomic)
      _ = chmod(manifestURL.path, 0o600)

      // Update .IAPhysicalMedia strictly so Recovery launches the bundled Recovery app.
      try Self.rewriteIAPhysicalMedia(
        at: stubResult.iaPhysicalMediaURL,
        appName: InstallerProductIdentity.recoveryAppBundleName,
        stubName: journal.upgradeStubName)

      return PopulatedUpgradeStub(
        stubVGID: stubResult.volumeGroupUUID.uppercased(),
        stubSystemUUID: stubResult.systemVolumeUUID.uppercased(),
        stubPrebootUUID: stubResult.prebootVolumeUUID.uppercased()
      )
    }

    func armUpgradeForRecovery(
      journal: FirmwareUpgradeJournal,
      authorization: MachineOwnerAuthorization?,
      disk: String
    ) throws {
      guard let authorization else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "macOS owner authorization is required to arm “\(journal.upgradeStubName)” for Recovery."
        )
      }
      guard let stubPartUUID = journal.stubPartUUID,
        let stubContainerUUID = journal.stubContainerUUID,
        let stubVGID = journal.stubVGID,
        let stubSystemUUID = journal.stubSystemUUID,
        let stubPrebootUUID = journal.stubPrebootUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Upgrade journal is missing populated stub UUIDs before arming Recovery.")
      }
      _ = try resolveSlice(uuid: stubPartUUID, expectedType: "Apple_APFS", disk: disk)
      let snap = try snapshot()
      guard
        let container = snap.containers.first(where: {
          $0.storeUUID == stubPartUUID && $0.uuid == stubContainerUUID
        }),
        let sysVol = container.volumes.first(where: {
          $0.uuid == stubSystemUUID && $0.roles == ["System"] && $0.group == stubVGID
        }),
        let dataVol = container.volumes.first(where: {
          $0.roles == ["Data"] && $0.group == stubVGID
        }),
        let prebootVol = container.volumes.first(where: {
          $0.uuid == stubPrebootUUID && $0.roles == ["Preboot"]
        })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not verify all APFS volumes of “\(journal.upgradeStubName)” by UUID before arming Recovery."
        )
      }
      let mount = try mountReadWriteIfNeeded(device: sysVol.identifier)
      defer {
        if mount.mountedByUs {
          _ = try? commands("/usr/sbin/diskutil", ["unmount", sysVol.identifier], 60)
        }
      }
      guard mount.path != "/" else {
        throw OmarchyFirmwareUpgradeFailure(message: "Refusing to arm booted macOS root /.")
      }
      guard let priorDefaultGroup = journal.priorDefaultGroupUUID, !priorDefaultGroup.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not verify the current startup disk before arming “\(journal.upgradeStubName)”. Nothing was changed in startup selection."
        )
      }
      guard priorDefaultGroup != stubVGID else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Recorded prior startup disk matches “\(journal.upgradeStubName)” before Recovery approval; refusing to arm without a valid fallback startup disk."
        )
      }
      let target = RecoveryAccountTarget(
        volumeName: journal.upgradeStubName,
        systemUUID: sysVol.uuid,
        dataUUID: dataVol.uuid,
        groupUUID: stubVGID,
        prebootUUID: prebootVol.uuid
      )
      // Select `Omarchy 27.2` as default startup disk and prepare Recovery.
      // `priorDefaultGroupUUID` is saved in the journal for Undo or Restore.
      try startupDiskBlesser.blessAndPrepareForStep2(
        systemVolumeIdentifier: sysVol.identifier,
        systemMountURL: URL(fileURLWithPath: mount.path, isDirectory: true),
        recoveryTarget: target,
        authorization: authorization
      )

      // Read back persistent default startup disk to confirm 27.2 is selected.
      let verifiedDefault = try readCurrentDefaultBootGroupUUID()
      guard verifiedDefault == stubVGID else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Prepared “\(journal.upgradeStubName)”, but could not verify it as the startup disk for Recovery (current: \(verifiedDefault ?? "unknown"))."
        )
      }
    }

    func restorePreviousDefaultBoot(
      journal: FirmwareUpgradeJournal,
      authorization: MachineOwnerAuthorization?,
      disk: String
    ) throws {
      guard let authorization else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "macOS owner authorization is required to restore your previous startup disk."
        )
      }
      guard let priorDefaultGroup = journal.priorDefaultGroupUUID, !priorDefaultGroup.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "No previous startup disk was recorded to restore. Open System Settings → Startup Disk and pick “\(journal.oldStubName)” or macOS."
        )
      }
      guard
        priorDefaultGroup == journal.oldStubVGID || priorDefaultGroup == journal.macOSVGID,
        priorDefaultGroup != journal.stubVGID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Refusing to restore startup disk: saved group (\(priorDefaultGroup)) is neither original “\(journal.oldStubName)” nor macOS."
        )
      }
      let snap = try snapshot()
      try restorePreviousDefaultBoot(
        priorDefaultGroupUUID: priorDefaultGroup,
        journal: journal,
        snapshot: snap,
        authorization: authorization
      )
    }

    private func restorePreviousDefaultBoot(
      priorDefaultGroupUUID: String,
      journal: FirmwareUpgradeJournal,
      snapshot snap: RemovalSnapshot,
      authorization: MachineOwnerAuthorization
    ) throws {
      guard
        priorDefaultGroupUUID == journal.oldStubVGID
          || priorDefaultGroupUUID == journal.macOSVGID,
        priorDefaultGroupUUID != journal.stubVGID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Refusing to restore startup disk: target group (\(priorDefaultGroupUUID)) is neither original “\(journal.oldStubName)” nor macOS."
        )
      }
      let priorName =
        priorDefaultGroupUUID == journal.macOSVGID
        ? (snap.containers.first { $0.uuid == journal.macOSContainerUUID }?.volumes.first {
          $0.roles == ["System"]
        }?.name ?? "Macintosh HD")
        : journal.oldStubName

      if priorDefaultGroupUUID == journal.macOSVGID {
        let blessArgs = [
          "--mount", "/",
          "--setBoot",
          "--user", authorization.username,
          "--stdinpass",
        ]
        try blessRunner(blessArgs, authorization.password)
      } else {
        guard
          let priorSys = snap.containers.flatMap(\.volumes).first(where: {
            $0.group == priorDefaultGroupUUID && $0.roles == ["System"]
          })
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Created Recovery policy for “\(journal.upgradeStubName)”, but could not locate your previous startup disk “\(priorName)” (\(priorDefaultGroupUUID)) to restore it. Open System Settings → Startup Disk (or Startup Options) and pick “\(priorName)”."
          )
        }
        // Try unmounted `--device` first; if macOS bless rejects it or readback doesn't match,
        // mount old Omarchy READ-ONLY (never writing to it) and retry with `--mount`.
        let deviceArgs = [
          "--setBoot",
          "--device", "/dev/\(priorSys.identifier)",
          "--user", authorization.username,
          "--stdinpass",
        ]
        let deviceWorked: Bool
        do {
          try blessRunner(deviceArgs, authorization.password)
          deviceWorked = (try? readCurrentDefaultBootGroupUUID()) == priorDefaultGroupUUID
        } catch {
          deviceWorked = false
        }
        if !deviceWorked {
          let roMount = try mountReadOnlyIfNeeded(device: priorSys.identifier)
          defer {
            if roMount.mountedByUs {
              _ = try? commands("/usr/sbin/diskutil", ["unmount", priorSys.identifier], 60)
            }
          }
          guard roMount.path != "/" else {
            throw OmarchyFirmwareUpgradeFailure(
              message: "Previous startup volume unexpectedly resolved to booted macOS /.")
          }
          let mountArgs = [
            "--setBoot",
            "--mount", roMount.path,
            "--user", authorization.username,
            "--stdinpass",
          ]
          try blessRunner(mountArgs, authorization.password)
        }
      }

      let currentAfter = try readCurrentDefaultBootGroupUUID()
      guard currentAfter == priorDefaultGroupUUID else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Created Recovery policy for “\(journal.upgradeStubName)”, but restoring “\(priorName)” as your startup disk did not verify (current: \(currentAfter ?? "unknown")). Open System Settings → Startup Disk (or Startup Options) and pick “\(priorName)”."
        )
      }
    }

    static func runBlessWithStdinPassword(arguments: [String], password: Data) throws {
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/sbin/bless")
      process.arguments = arguments
      process.environment = BoundedProcessRunner.defaultEnvironment

      let stdinPipe = Pipe()
      let stdoutPipe = Pipe()
      let stderrPipe = Pipe()
      process.standardInput = stdinPipe
      process.standardOutput = stdoutPipe
      process.standardError = stderrPipe

      let outCollector = BoundedStandardErrorCollector(limit: 65_536)
      let errCollector = BoundedStandardErrorCollector(limit: 65_536)
      try outCollector.start(reading: stdoutPipe.fileHandleForReading)
      try errCollector.start(reading: stderrPipe.fileHandleForReading)
      defer {
        outCollector.cancel()
        errCollector.cancel()
      }

      let exited = DispatchSemaphore(value: 0)
      process.terminationHandler = { _ in exited.signal() }
      try process.run()
      try? stdoutPipe.fileHandleForWriting.close()
      try? stderrPipe.fileHandleForWriting.close()
      // Prevent SIGPIPE from terminating the privileged helper if bless exits before reading stdin.
      _ = fcntl(stdinPipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)

      var passwordBytes = [UInt8](password)
      passwordBytes.append(0x0A)
      defer {
        passwordBytes.withUnsafeMutableBytes { raw in
          if let base = raw.baseAddress, raw.count > 0 {
            _ = memset_s(base, raw.count, 0, raw.count)
          }
        }
      }
      do {
        try stdinPipe.fileHandleForWriting.write(contentsOf: passwordBytes)
        try stdinPipe.fileHandleForWriting.close()
      } catch {
        try? stdinPipe.fileHandleForWriting.close()
      }

      let waitNanos = Int(LiveStartupDiskBlesser.blessTimeout * 1_000_000_000)
      if exited.wait(timeout: .now() + .nanoseconds(waitNanos)) == .timedOut {
        let pid = process.processIdentifier
        process.terminate()
        if exited.wait(timeout: .now() + .milliseconds(500)) == .timedOut, pid > 0 {
          _ = Darwin.kill(pid, SIGKILL)
          _ = exited.wait(timeout: .now() + .seconds(2))
        }
        throw OmarchyFirmwareUpgradeFailure(
          message: "Timed out restoring the previous startup disk with bless.")
      }
      process.waitUntilExit()
      _ = outCollector.finish()
      let errResult = errCollector.finish()
      guard process.terminationReason == .exit, process.terminationStatus == 0 else {
        let detail = EngineStandardErrorRedactor.redact(
          errResult.data, truncated: errResult.truncated, secrets: [password]
        ).trimmingCharacters(in: .whitespacesAndNewlines)
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "bless exited \(process.terminationStatus) while restoring the previous startup disk\(detail.isEmpty ? "" : ": \(detail)")."
        )
      }
    }

    private func resolveStartupVolumeIcon(oldSystemIdentifier: String) -> Data? {
      if let iconURL = bundledVolumeIconURL,
        let data = try? Data(contentsOf: iconURL), !data.isEmpty
      {
        return data
      }
      // Read-only copy of the existing Omarchy Startup Options volume icon (never writes to old Omarchy).
      if let roMount = try? mountReadOnlyIfNeeded(device: oldSystemIdentifier) {
        defer {
          if roMount.mountedByUs {
            _ = try? commands("/usr/sbin/diskutil", ["unmount", oldSystemIdentifier], 60)
          }
        }
        if roMount.path != "/" {
          let iconPath = roMount.path + "/.VolumeIcon.icns"
          if let data = try? Data(contentsOf: URL(fileURLWithPath: iconPath)), !data.isEmpty {
            return data
          }
        }
      }
      for name in ["OmarchyInstaller.icns", "AppIcon.icns"] {
        let candidate = recoveryTemplateURL.appendingPathComponent("Contents/Resources/\(name)")
        if let data = try? Data(contentsOf: candidate), !data.isEmpty {
          return data
        }
      }
      return nil
    }

    func applyPostRecoveryLogoAndBootable(
      journal: FirmwareUpgradeJournal,
      disk: String
    ) throws {
      guard let stubPartUUID = journal.stubPartUUID,
        let stubContainerUUID = journal.stubContainerUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Upgrade journal is missing the 27.2 startup container UUID.")
      }
      _ = try resolveSlice(uuid: stubPartUUID, expectedType: "Apple_APFS", disk: disk)
      let snap = try snapshot()
      guard
        let sysVol = snap.containers.first(where: {
          $0.storeUUID == stubPartUUID && $0.uuid == stubContainerUUID
        })?.volumes.first(where: { $0.roles == ["System"] })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Could not locate “\(journal.upgradeStubName)” System volume.")
      }
      let mount = try mountReadWriteIfNeeded(device: sysVol.identifier)
      defer {
        if mount.mountedByUs {
          _ = try? commands("/usr/sbin/diskutil", ["unmount", sysVol.identifier], 60)
        }
      }
      guard mount.path != "/" else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Refusing to modify booted macOS root /.")
      }
      let mountURL = URL(fileURLWithPath: mount.path, isDirectory: true)
      if let iconURL = bundledVolumeIconURL,
        FileManager.default.fileExists(atPath: iconURL.path)
      {
        let dest = mountURL.appendingPathComponent(".VolumeIcon.icns")
        let iconData = try Data(contentsOf: iconURL)
        try iconData.write(to: dest, options: .atomic)
        _ = chmod(dest.path, 0o644)
        try LiveStubMountController.finderCustomIconInfo.withUnsafeBytes { raw in
          guard
            setxattr(
              mountURL.path, "com.apple.FinderInfo", raw.baseAddress, raw.count, 0, 0) == 0
          else {
            throw OmarchyFirmwareUpgradeFailure(
              message: "Could not set com.apple.FinderInfo custom-icon flag (errno \(errno)).")
          }
        }
      }
      try mountController.setAPFSVolumeBootable(mountPath: mountURL, bootable: true)
      guard try mountController.isAPFSVolumeBootable(mountPath: mountURL) else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "VolBootable readback verification failed on “\(journal.upgradeStubName)”.")
      }
    }

    static func makeInstallConfigData(
      volumeName: String,
      systemUUID: String,
      groupUUID: String,
      prebootUUID: String,
      espUUID: String,
      bootMode: String,
      stage2Path: String,
      sourceSystemUUID: String,
      sourceGroupUUID: String,
      ownerUUIDs: [String]
    ) throws -> Data {
      let installCfgObj: [String: Any] = [
        "schema": 2,
        "operation": "upgrade",
        "volumeName": volumeName,
        "systemUUID": systemUUID.uppercased(),
        "groupUUID": groupUUID.uppercased(),
        "prebootUUID": prebootUUID.uppercased(),
        "espUUID": espUUID.uppercased(),
        "bootMode": bootMode,
        "stage2Path": stage2Path,
        "bootstrap": [
          "mode": "source-volume-owner",
          "sourceSystemUUID": sourceSystemUUID.uppercased(),
          "sourceGroupUUID": sourceGroupUUID.uppercased(),
          "ownerUUIDs": ownerUUIDs.map { $0.uppercased() },
        ],
      ]
      return try JSONSerialization.data(
        withJSONObject: installCfgObj, options: [.prettyPrinted, .sortedKeys])
    }

    // MARK: Private Helpers

    private func openESPReadOnly(for installation: RemovalInstallation, disk: String) throws
      -> any RemovalFileReading
    {
      let info = try plist(
        "/usr/sbin/diskutil", ["info", "-plist", installation.esp.identifier], timeout: 60)
      guard info["ParentWholeDisk"] as? String == disk,
        info["Content"] as? String == "EFI",
        let rawUUID = info["DiskUUID"] as? String,
        UUID(uuidString: rawUUID)?.uuidString == installation.esp.uuid
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Existing EFI partition identity could not be verified.")
      }
      if let mounted = info["MountPoint"] as? String, !mounted.isEmpty {
        return try RemovalFileTree(mountPoint: mounted, device: installation.esp.identifier)
      }
      let blockSize = Int(try uint64(info, "DeviceBlockSize"))
      let size = try uint64(info, "Size")
      return try RemovalFATVolume.rawDevice(
        installation.esp.identifier, blockSize: blockSize, size: size)
    }

    private static func probeRemoteIPSW(_ url: URL, expectedBytes: UInt64) throws {
      var request = URLRequest(url: url)
      request.httpMethod = "HEAD"
      request.timeoutInterval = 15
      let config = URLSessionConfiguration.ephemeral
      config.timeoutIntervalForRequest = 15
      config.timeoutIntervalForResource = 20
      let session = URLSession(configuration: config)
      defer { session.invalidateAndCancel() }

      final class ProbeBox: @unchecked Sendable {
        var response: HTTPURLResponse?
        var error: Error?
      }
      let box = ProbeBox()
      let done = DispatchSemaphore(value: 0)
      let task = session.dataTask(with: request) { _, response, error in
        box.response = response as? HTTPURLResponse
        box.error = error
        done.signal()
      }
      task.resume()
      if done.wait(timeout: .now() + .seconds(20)) == .timedOut {
        task.cancel()
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Timed out checking Apple’s macOS 27.2 restore image before making disk changes. Check your internet connection and try again. Nothing was changed.",
          safeToRetry: true
        )
      }
      if let error = box.error {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not reach Apple’s macOS 27.2 restore image before making disk changes (\(error.localizedDescription)). Check your internet connection and try again. Nothing was changed.",
          safeToRetry: true
        )
      }
      guard let http = box.response, http.statusCode == 200 else {
        let code = box.response?.statusCode ?? -1
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Apple’s macOS 27.2 restore image returned HTTP \(code) before making disk changes. Nothing was changed.",
          safeToRetry: true
        )
      }
      let len = http.expectedContentLength
      guard len > 0, UInt64(len) == expectedBytes else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Apple’s macOS 27.2 restore image size (\(len)) did not match the pinned 26B123 size (\(expectedBytes)). Nothing was changed."
        )
      }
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
      guard !hasActiveResizeProcess() else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Another macOS disk resize is running. Wait for it to finish and try again.",
          safeToRetry: true
        )
      }
      guard stubPartUUID != macOSStoreUUID,
        stubContainerUUID != macOSContainerUUID,
        stubPartUUID != oldStubPartUUID,
        stubContainerUUID != oldStubContainerUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Refusing to delete “\(stubName)”: target UUID matches macOS or original Omarchy."
        )
      }

      // Re-snapshot live disk and re-verify EVERY UUID immediately before deletion.
      let snap = try snapshot()
      let sorted = snap.partitions.sorted { $0.offset < $1.offset }
      guard snap.disk == disk,
        snap.macOSStoreUUID == macOSStoreUUID,
        snap.macOSContainerUUID == macOSContainerUUID,
        sorted.count >= 4,
        sorted[1].uuid == macOSStoreUUID,
        sorted[2].uuid == stubPartUUID,
        sorted[2].type == "Apple_APFS",
        sorted[2].size <= OmarchyFirmwareUpgradePlan.maxUndoableStubBytes
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Disk layout changed before removing “\(stubName)” (\(stubPartUUID)). Nothing was deleted."
        )
      }
      let stubPart = sorted[2]

      // Confirm original Omarchy startup area is STILL present so 27.2 is never the only one left.
      guard
        snap.partitions.contains(where: {
          $0.uuid == oldStubPartUUID && $0.type == "Apple_APFS"
        }),
        snap.containers.contains(where: {
          $0.storeUUID == oldStubPartUUID && $0.uuid == oldStubContainerUUID
        })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Refusing to delete “\(stubName)”: original Omarchy startup area (\(oldStubPartUUID)) is no longer present on \(disk). Nothing was deleted."
        )
      }

      guard
        snap.containers.contains(where: {
          $0.storeUUID == stubPartUUID && $0.uuid == stubContainerUUID
        })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Live APFS container for “\(stubName)” does not match recorded UUID \(stubContainerUUID). Nothing was deleted."
        )
      }

      // Re-verify live container is NOT enrolled by Recovery before unmounting/deleting.
      let liveState = try inspectUpgradeStub(
        stubPartUUID: stubPartUUID,
        containerUUID: stubContainerUUID,
        stubName: stubName,
        disk: disk
      )
      if case .enrolled = liveState {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Refusing to delete “\(stubName)”: it has already been approved by Recovery. Nothing was deleted."
        )
      }

      // Re-check slice identity and single physical store right before unmounting & deleting.
      let sliceInfo = try plist(
        "/usr/sbin/diskutil", ["info", "-plist", stubPart.identifier], timeout: 60)
      guard sliceInfo["ParentWholeDisk"] as? String == disk,
        sliceInfo["Content"] as? String == "Apple_APFS",
        let rawSliceUUID = sliceInfo["DiskUUID"] as? String,
        UUID(uuidString: rawSliceUUID)?.uuidString == stubPartUUID,
        let contRef = sliceInfo["APFSContainerReference"] as? String, !contRef.isEmpty
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Partition \(stubPart.identifier) no longer matches recorded “\(stubName)” (\(stubPartUUID)). Nothing was deleted."
        )
      }

      let apfs = try plist("/usr/sbin/diskutil", ["apfs", "list", "-plist", contRef], timeout: 60)
      guard let containers = apfs["Containers"] as? [[String: Any]], containers.count == 1,
        let rawContUUID = containers[0]["APFSContainerUUID"] as? String,
        UUID(uuidString: rawContUUID)?.uuidString == stubContainerUUID,
        let stores = containers[0]["PhysicalStores"] as? [[String: Any]], stores.count == 1,
        stores[0]["DeviceIdentifier"] as? String == stubPart.identifier,
        let volumes = containers[0]["Volumes"] as? [[String: Any]]
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "APFS container \(contRef) no longer matches recorded “\(stubName)” (\(stubContainerUUID)). Nothing was deleted."
        )
      }

      // Unmount every volume in this container (non-force) and refuse if any volume is `/` or busy.
      for vol in volumes {
        guard let dev = vol["DeviceIdentifier"] as? String, !dev.isEmpty else { continue }
        let vInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", dev], timeout: 60)
        if let mp = vInfo["MountPoint"] as? String, !mp.isEmpty {
          guard mp != "/" else {
            throw OmarchyFirmwareUpgradeFailure(
              message: "Refusing to delete “\(stubName)”: volume \(dev) is mounted at /.")
          }
          _ = try commands("/usr/sbin/diskutil", ["unmount", dev], 60)
          let afterInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", dev], timeout: 60)
          if let stillMounted = afterInfo["MountPoint"] as? String, !stillMounted.isEmpty {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Volume \(dev) on “\(stubName)” stayed mounted at \(stillMounted). Close anything using it and try Undo Upgrade again.",
              safeToRetry: true
            )
          }
        }
      }

      guard !hasActiveResizeProcess() else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Another macOS disk resize started before removing “\(stubName)”. Nothing was deleted.",
          safeToRetry: true
        )
      }
      _ = try commands("/usr/sbin/diskutil", ["apfs", "deleteContainer", stubPart.identifier], nil)
    }

    func growMacOSAfterUndo(
      macOSPartUUID: String,
      macOSContainerUUID: String,
      absentStubPartUUID: String?,
      disk: String
    ) throws {
      guard !hasActiveResizeProcess() else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Another macOS disk resize is running. Wait for it to finish and try Undo Upgrade again.",
          safeToRetry: true
        )
      }
      let snap = try snapshot()
      guard snap.disk == disk,
        snap.macOSStoreUUID == macOSPartUUID,
        snap.macOSContainerUUID == macOSContainerUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "macOS partition identity changed before growing macOS back.")
      }
      if let absentStubPartUUID {
        guard !snap.partitions.contains(where: { $0.uuid == absentStubPartUUID }) else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "27.2 partition (\(absentStubPartUUID)) is still present on \(disk); refusing to grow macOS before it is removed."
          )
        }
      }
      let macSlice = try resolveSlice(uuid: macOSPartUUID, expectedType: "Apple_APFS", disk: disk)
      let macInfo = try plist("/usr/sbin/diskutil", ["info", "-plist", macSlice], timeout: 60)
      guard macInfo["ParentWholeDisk"] as? String == disk,
        let rawUUID = macInfo["DiskUUID"] as? String,
        UUID(uuidString: rawUUID)?.uuidString == macOSPartUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "macOS partition \(macSlice) UUID check failed before growing macOS back.")
      }
      let limits = try plist(
        "/usr/sbin/diskutil", ["apfs", "resizeContainer", macSlice, "limits", "-plist"],
        timeout: 60)
      let current = try uint64(limits, "CurrentSize")
      let maximum = try uint64(limits, "MaximumSize")
      if maximum > current, maximum - current > 1_048_576 {
        _ = try commands("/usr/sbin/diskutil", ["apfs", "resizeContainer", macSlice, "0"], nil)
        // Re-read limits after growing to confirm freed space was actually reclaimed before retiring journal.
        let afterLimits = try plist(
          "/usr/sbin/diskutil", ["apfs", "resizeContainer", macSlice, "limits", "-plist"],
          timeout: 60)
        let afterCurrent = try uint64(afterLimits, "CurrentSize")
        let afterMaximum = try uint64(afterLimits, "MaximumSize")
        guard afterMaximum <= afterCurrent + OmarchyFirmwareUpgradePlan.alignmentToleranceBytes
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "macOS did not finish reclaiming the freed space (\(RemovalText.size(afterMaximum - afterCurrent)) still unallocated). Try Undo Upgrade again.",
            diskChanged: true,
            safeToRetry: true,
            canUndo: true
          )
        }
      }
    }

    func retireJournal(reason: String) throws {
      let fm = FileManager.default
      guard fm.fileExists(atPath: journalURL.path) else { return }
      let safeReason =
        reason.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
      let tag = safeReason.isEmpty ? "undo" : safeReason
      let retiredDir =
        workingDirectory
        .appendingPathComponent("retired-upgrade-journals", isDirectory: true)
        .appendingPathComponent("\(tag)-\(UUID().uuidString)", isDirectory: true)
      try fm.createDirectory(
        at: retiredDir, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      let destination = retiredDir.appendingPathComponent(journalURL.lastPathComponent)
      try fm.moveItem(at: journalURL, to: destination)
      let srcDirFD = open(workingDirectory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
      if srcDirFD >= 0 {
        _ = fsync(srcDirFD)
        close(srcDirFD)
      }
      let dstDirFD = open(retiredDir.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
      if dstDirFD >= 0 {
        _ = fsync(dstDirFD)
        close(dstDirFD)
      }
    }

    /// Best-effort unmount of every volume inside `containerUUID` (never `/`),
    /// used when `AppleStubBuilder.buildStub` throws after mounting volumes.
    func unmountAllVolumesInContainer(_ containerUUID: String) {
      guard let apfs = try? plist("/usr/sbin/diskutil", ["apfs", "list", "-plist"], timeout: 60),
        let containers = apfs["Containers"] as? [[String: Any]]
      else { return }
      for raw in containers {
        guard let rawUUID = raw["APFSContainerUUID"] as? String,
          UUID(uuidString: rawUUID)?.uuidString == containerUUID,
          let volumes = raw["Volumes"] as? [[String: Any]]
        else { continue }
        for vol in volumes {
          guard let dev = vol["DeviceIdentifier"] as? String, !dev.isEmpty else { continue }
          if let info = try? plist("/usr/sbin/diskutil", ["info", "-plist", dev], timeout: 30),
            let mp = info["MountPoint"] as? String, !mp.isEmpty, mp != "/"
          {
            _ = try? commands("/usr/sbin/diskutil", ["unmount", dev], 60)
          }
        }
      }
    }

    /// Strictly reads, updates, and writes `.IAPhysicalMedia` (throws on missing or corrupt plist).
    static func rewriteIAPhysicalMedia(at markerURL: URL, appName: String, stubName: String) throws
    {
      let markerData: Data
      do {
        markerData = try Data(contentsOf: markerURL)
      } catch {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not read .IAPhysicalMedia on “\(stubName)” (\(error.localizedDescription))."
        )
      }
      let plistObj: Any
      do {
        plistObj = try PropertyListSerialization.propertyList(from: markerData, format: nil)
      } catch {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            ".IAPhysicalMedia on “\(stubName)” is corrupted (\(error.localizedDescription))."
        )
      }
      guard var marker = plistObj as? [String: Any] else {
        throw OmarchyFirmwareUpgradeFailure(
          message: ".IAPhysicalMedia on “\(stubName)” is not a valid property list dictionary."
        )
      }
      marker["AppName"] = appName
      let updatedMarker = try PropertyListSerialization.data(
        fromPropertyList: marker, format: .xml, options: 0)
      try updatedMarker.write(to: markerURL, options: .atomic)
      _ = chmod(markerURL.path, 0o644)
    }

    private func resolveSlice(uuid targetUUID: String, expectedType: String, disk: String) throws
      -> String
    {
      let snap = try snapshot()
      let matches = snap.partitions.filter { $0.uuid == targetUUID && $0.type == expectedType }
      guard matches.count == 1, let match = matches.first else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Expected exactly 1 \(expectedType) partition with UUID \(targetUUID) on \(disk) (found \(matches.count))."
        )
      }
      return match.identifier
    }

    private func readChipIdentifier() throws -> String {
      let chosen = String(
        decoding: try commands(
          "/usr/sbin/ioreg", ["-rd1", "-p", "IODeviceTree", "-n", "chosen"], 30),
        as: UTF8.self)
      if let match = try? NSRegularExpression(pattern: #""chip-id"\s*=\s*<([0-9a-fA-F]+)>"#)
        .firstMatch(in: chosen, range: NSRange(chosen.startIndex..., in: chosen)),
        let r = Range(match.range(at: 1), in: chosen)
      {
        let hex = String(chosen[r])
        if hex.count >= 4 {
          let b0 = hex.prefix(2)
          let b1 = hex.dropFirst(2).prefix(2)
          let rev = "\(b1)\(b0)".lowercased()
          if rev.hasPrefix("6") || rev.hasPrefix("8") {
            return "t\(rev)"
          }
        }
      }
      let root = String(
        decoding: try commands("/usr/sbin/ioreg", ["-rd1", "-p", "IODeviceTree", "-n", "/"], 30),
        as: UTF8.self)
      if let match = try? NSRegularExpression(pattern: #"apple,(t[0-9]{4})"#)
        .firstMatch(in: root, range: NSRange(root.startIndex..., in: root)),
        let r = Range(match.range(at: 1), in: root)
      {
        return String(root[r]).lowercased()
      }
      throw OmarchyFirmwareUpgradeFailure(message: "Could not identify Apple Silicon chip.")
    }

    private func detectConsoleOwner() -> String? {
      var st = stat()
      guard stat("/dev/console", &st) == 0,
        let pw = getpwuid(st.st_uid),
        let namePtr = pw.pointee.pw_name
      else { return nil }
      let name = String(cString: namePtr)
      return name.isEmpty || name == "root" ? nil : name
    }

    private func mountReadWriteIfNeeded(device: String) throws -> (path: String, mountedByUs: Bool)
    {
      let before = try plist("/usr/sbin/diskutil", ["info", "-plist", device], timeout: 60)
      if let mp = before["MountPoint"] as? String, !mp.isEmpty {
        return (mp, false)
      }
      _ = try commands("/usr/sbin/diskutil", ["mount", device], 60)
      let after = try plist("/usr/sbin/diskutil", ["info", "-plist", device], timeout: 60)
      guard let mp = after["MountPoint"] as? String, !mp.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(message: "Could not mount \(device).")
      }
      return (mp, true)
    }

    private func mountReadOnlyIfNeeded(device: String) throws -> (path: String, mountedByUs: Bool) {
      let before = try plist("/usr/sbin/diskutil", ["info", "-plist", device], timeout: 60)
      if let mp = before["MountPoint"] as? String, !mp.isEmpty {
        return (mp, false)
      }
      _ = try commands("/usr/sbin/diskutil", ["mount", "readOnly", device], 60)
      let after = try plist("/usr/sbin/diskutil", ["info", "-plist", device], timeout: 60)
      guard let mp = after["MountPoint"] as? String, !mp.isEmpty else {
        throw OmarchyFirmwareUpgradeFailure(message: "Could not mount \(device) read-only.")
      }
      return (mp, true)
    }

    private func plist(_ executable: String, _ arguments: [String], timeout: TimeInterval) throws
      -> [String: Any]
    {
      let data = try commands(executable, arguments, timeout)
      guard
        let obj = try PropertyListSerialization.propertyList(from: data, format: nil)
          as? [String: Any]
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Unexpected plist response from \(executable) \(arguments.joined(separator: " "))."
        )
      }
      return obj
    }

    private func uint64(_ dict: [String: Any], _ key: String) throws -> UInt64 {
      guard let num = dict[key] as? NSNumber,
        CFGetTypeID(num) != CFBooleanGetTypeID(),
        num.int64Value >= 0
      else {
        throw OmarchyFirmwareUpgradeFailure(message: "Missing numeric disk property “\(key)”.")
      }
      return UInt64(num.int64Value)
    }

    private static func runCommand(
      _ executable: String, _ arguments: [String], timeout: TimeInterval?
    ) throws -> Data {
      do {
        return try BoundedProcessRunner.run(
          executable: executable, arguments: arguments, timeout: timeout)
      } catch let error as BoundedProcessError {
        switch error {
        case .nonZeroExit(let status, let stderrLastLine):
          let detail =
            (stderrLastLine?.isEmpty == false) ? stderrLastLine! : "exit \(status)"
          throw OmarchyFirmwareUpgradeFailure(
            message: "\(URL(fileURLWithPath: executable).lastPathComponent) failed: \(detail)")
        case .timedOut:
          throw OmarchyFirmwareUpgradeFailure(
            message: "\(URL(fileURLWithPath: executable).lastPathComponent) timed out.")
        default:
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "\(URL(fileURLWithPath: executable).lastPathComponent) failed: \(error.localizedDescription)"
          )
        }
      }
    }
  }

  /// Read-only wrapper over `StubIPSWFetching` that counts real bytes streamed
  /// from Apple's CDN for large archive members (>= 10 MB) without altering any
  /// download, verification, or disk step.
  private struct ProgressCountingStubIPSWFetcher: StubIPSWFetching {
    let base: any StubIPSWFetching
    let onProgress: @Sendable (FirmwareUpgradeProgressSnapshot) -> Void

    func openArchive(source: StubIPSWSource, stagingDirectory: URL) throws -> any StubIPSWArchive {
      let inner = try base.openArchive(source: source, stagingDirectory: stagingDirectory)
      return ProgressCountingStubIPSWArchive(base: inner, onProgress: onProgress)
    }

    func openArchive(
      source: StubIPSWSource,
      stagingDirectory: URL,
      expectedPin: FirmwarePin?
    ) throws -> any StubIPSWArchive {
      let inner = try base.openArchive(
        source: source, stagingDirectory: stagingDirectory, expectedPin: expectedPin)
      return ProgressCountingStubIPSWArchive(base: inner, onProgress: onProgress)
    }
  }

  private struct ProgressCountingStubIPSWArchive: StubIPSWArchive {
    private static let minimumReportedMemberBytes: UInt64 = 10_000_000
    let base: any StubIPSWArchive
    let onProgress: @Sendable (FirmwareUpgradeProgressSnapshot) -> Void

    var isOTA: Bool { base.isOTA }
    var archiveSizeBytes: UInt64? { base.archiveSizeBytes }
    func listEntryPaths() throws -> [String] { try base.listEntryPaths() }
    func entryInfo(at path: String) throws -> StubIPSWEntryInfo? { try base.entryInfo(at: path) }
    func readEntry(at path: String) throws -> Data { try base.readEntry(at: path) }

    func streamEntry(
      at path: String,
      chunkSize: Int,
      consumer: (Data) throws -> Void
    ) throws {
      let total = (try? base.entryInfo(at: path))?.uncompressedSize ?? 0
      let reportBytes = total >= Self.minimumReportedMemberBytes
      var completed: UInt64 = 0
      var lastReported: UInt64 = 0
      if reportBytes {
        onProgress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
            bytesCompleted: 0, bytesTotal: total))
      }
      try base.streamEntry(at: path, chunkSize: chunkSize) { chunk in
        try consumer(chunk)
        guard reportBytes else { return }
        completed &+= UInt64(chunk.count)
        if completed >= total || completed &- lastReported >= 1_048_576 {
          lastReported = completed
          onProgress(
            FirmwareUpgradeProgressSnapshot(
              isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
              bytesCompleted: min(completed, total), bytesTotal: total))
        }
      }
    }
  }

  /// Read-only wrapper over `StubImageDecrypting` that reports the unmeasurable
  /// decryption phase so the progress bar stays steady and shows elapsed time.
  private struct ProgressReportingImageDecryptor: StubImageDecrypting {
    let base: any StubImageDecrypting
    let onProgress: @Sendable (FirmwareUpgradeProgressSnapshot) -> Void

    func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {
      onProgress(
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "decrypting"))
      try await base.decryptAEAImage(input: input, expectedSHA256: expectedSHA256, output: output)
    }

    func extractFirmwareRanges(
      recipePath: URL, expectedSHA256: String, outputDirectory: URL
    ) async throws {
      try await base.extractFirmwareRanges(
        recipePath: recipePath, expectedSHA256: expectedSHA256, outputDirectory: outputDirectory)
    }

    func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {
      try base.verifyStage1(
        input: input, expectedSHA256: expectedSHA256, expectedSizeBytes: expectedSizeBytes)
    }
  }
#endif
