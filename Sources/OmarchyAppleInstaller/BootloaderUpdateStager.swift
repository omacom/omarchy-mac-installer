#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import RecoveryAccountCore

  public enum BootloaderUpdateAction: String, Codable, Equatable, Sendable {
    case inspect
    case stageUpgrade
    case stageRollback
    case cancelPending
    case rearmRecovery
  }

  public enum BootloaderUpdateStateKind: String, Codable, Equatable, Sendable {
    case readyToUpgrade
    case needsLinuxUpdate
    case stagedPendingRecovery
    case inProgressInRecovery
    case upToDate
    case notApplicable
  }

  public struct BootloaderUpdateReply: Codable, Equatable, Sendable {
    public let ticket: String?
    public let state: BootloaderUpdateStateKind
    public let volumeName: String?
    public let currentMode: String?
    public let targetMode: String?
    public let auraVersion: String?
    public let dtbCount: Int?
    public let canRollback: Bool
    public let needsRecoveryRearm: Bool
    public let actionError: String?
    public let message: String

    public init(
      ticket: String? = nil,
      state: BootloaderUpdateStateKind,
      volumeName: String? = nil,
      currentMode: String? = nil,
      targetMode: String? = nil,
      auraVersion: String? = nil,
      dtbCount: Int? = nil,
      canRollback: Bool = false,
      needsRecoveryRearm: Bool = false,
      actionError: String? = nil,
      message: String
    ) {
      self.ticket = ticket
      self.state = state
      self.volumeName = volumeName
      self.currentMode = currentMode
      self.targetMode = targetMode
      self.auraVersion = auraVersion
      self.dtbCount = dtbCount
      self.canRollback = canRollback
      self.needsRecoveryRearm = needsRecoveryRearm
      self.actionError = actionError
      self.message = message
    }
  }

  public struct BootloaderUpdateFailure: Error, LocalizedError, Equatable, Sendable {
    public let message: String
    public var errorDescription: String? { message }
    public init(_ message: String) { self.message = message }
  }

  struct LoadedBootloaderUpdateBundle: Equatable, Sendable {
    let auraVersion: String
    let stage1Data: Data
    let stage1SHA256: String
    let requiredStage2Version: AuraStage2Version
  }

  /// Loads and verifies the notarization-safe LZFSE-wrapped `aura-boot.macho`
  /// bundled inside `Contents/Resources/BootloaderUpdate/` of the signed app,
  /// pinning both compressed and decompressed hashes against the helper's
  /// build-time `BundledBootloaderUpdatePin` so an attacker with write access
  /// to the installed app bundle cannot substitute Stage 1.
  enum BootloaderUpdateBundleLoader {
    static let directoryName = "BootloaderUpdate"
    static let manifestName = "manifest.json"
    static let payloadName = "aura-boot.macho.lzfse"
    static let maxPayloadBytes = 16 << 20

    static func bundleDirectory(in clientBundle: URL) -> URL {
      clientBundle.appendingPathComponent("Contents/Resources/" + directoryName, isDirectory: true)
    }

    static func load(
      from directory: URL,
      expectedPin: BundledBootloaderUpdatePin = .current
    ) throws -> LoadedBootloaderUpdateBundle {
      let manifestURL = directory.appendingPathComponent(manifestName)
      let manifestBytes = try readRegularFile(manifestURL, maxBytes: 16_384)
      guard
        let manifest = try JSONSerialization.jsonObject(with: manifestBytes) as? [String: Any],
        manifest["schema"] as? Int == 1,
        manifest["compression"] as? String == "lzfse",
        manifest["fileName"] as? String == payloadName,
        let auraVersion = manifest["auraVersion"] as? String, !auraVersion.isEmpty,
        let compressedBytes = manifest["compressedBytes"] as? Int,
        compressedBytes > 0, compressedBytes <= maxPayloadBytes,
        let decompressedBytes = manifest["decompressedBytes"] as? Int,
        decompressedBytes > 0, decompressedBytes <= maxPayloadBytes,
        let compressedSHA = manifest["compressedSHA256"] as? String, isSHA256Hex(compressedSHA),
        let decompressedSHA = manifest["decompressedSHA256"] as? String,
        isSHA256Hex(decompressedSHA)
      else {
        throw BootloaderUpdateFailure(
          "The bundled bootloader update manifest is invalid. Download the installer again.")
      }
      // Enforce helper build-time cryptographic pin before decompressing.
      guard auraVersion == expectedPin.auraVersion,
        compressedBytes == expectedPin.compressedBytes,
        compressedSHA == expectedPin.compressedSHA256,
        decompressedBytes == expectedPin.decompressedBytes,
        decompressedSHA == expectedPin.decompressedSHA256
      else {
        throw BootloaderUpdateFailure(
          "The bundled bootloader update does not match this helper’s verified Stage 1 pin. Reinstall the installer or helper from the same release."
        )
      }

      let payloadURL = directory.appendingPathComponent(payloadName)
      let compressed = try readRegularFile(payloadURL, maxBytes: maxPayloadBytes)
      guard compressed.count == expectedPin.compressedBytes,
        sha256Hex(compressed) == expectedPin.compressedSHA256
      else {
        throw BootloaderUpdateFailure(
          "The bundled bootloader update payload failed verification. Download the installer again."
        )
      }
      // Guard against accidentally bundling an unwrapped Mach-O binary.
      guard
        compressed.count < 4
          || !(compressed[0] == 0xCF && compressed[1] == 0xFA && compressed[2] == 0xED
            && compressed[3] == 0xFE)
      else {
        throw BootloaderUpdateFailure("The bundled bootloader payload is not LZFSE-wrapped.")
      }

      let decompressed = try decompressLZFSE(
        compressed, expectedBytes: expectedPin.decompressedBytes)
      guard sha256Hex(decompressed) == expectedPin.decompressedSHA256 else {
        throw BootloaderUpdateFailure(
          "The decompressed bootloader Stage 1 failed checksum verification.")
      }
      try MachOBootObject.check(decompressed)
      let requiredVersion = try LiveStage2Validator.requiredStage2Version(
        forMachOStage1: decompressed)
      return LoadedBootloaderUpdateBundle(
        auraVersion: auraVersion,
        stage1Data: decompressed,
        stage1SHA256: expectedPin.decompressedSHA256,
        requiredStage2Version: requiredVersion)
    }

    private static func decompressLZFSE(_ compressed: Data, expectedBytes: Int) throws -> Data {
      let capacity = expectedBytes + 1
      let dst = UnsafeMutablePointer<UInt8>.allocate(capacity: capacity)
      defer { dst.deallocate() }
      let decoded = compressed.withUnsafeBytes { rawBuffer -> Int in
        guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return 0 }
        return compression_decode_buffer(
          dst, capacity, base, compressed.count, nil, COMPRESSION_LZFSE)
      }
      guard decoded == expectedBytes else {
        throw BootloaderUpdateFailure(
          "The bundled bootloader Stage 1 could not be decompressed cleanly.")
      }
      return Data(bytes: dst, count: decoded)
    }

    private static func readRegularFile(_ url: URL, maxBytes: Int) throws -> Data {
      let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw BootloaderUpdateFailure("The bundled bootloader update file is missing.")
      }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
      var info = stat()
      guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
        info.st_size > 0, info.st_size <= maxBytes,
        let bytes = try handle.read(upToCount: maxBytes + 1),
        bytes.count == Int(info.st_size)
      else {
        throw BootloaderUpdateFailure("The bundled bootloader update file is unsuitable.")
      }
      return bytes
    }

    private static func isSHA256Hex(_ value: String) -> Bool {
      value.count == 64 && value.allSatisfy { "0123456789abcdef".contains($0) }
    }

    static func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
  }

  /// Pure filesystem-level stager for non-destructive `raw <-> macho` Stage 1
  /// updates on an existing Omarchy stub System volume. Separated from diskutil
  /// and XPC so every state transition, atomic `RENAME_SWAP`, symlink guard,
  /// rollback, stranded-journal re-arm, and cancel guard is directly unit-tested.
  enum BootloaderUpdateStager {
    struct StageRecord: Codable, Equatable {
      let schema: Int
      let targetMode: String
      let previousInstallData: String
      let backupAppName: String?
    }

    struct CancelRecord: Codable, Equatable {
      let schema: Int
      let targetMode: String?
      let previousInstallData: String
      let backupAppName: String?

      var resolvedTargetMode: String {
        targetMode ?? (previousInstallData == prevInstallDataName ? "macho" : "raw")
      }
    }

    static let stateRelativePath = "Aurora/Recovery/State"
    static let stageRecordFileName = "bootloader-update-stage.json"
    static let cancelRecordFileName = "bootloader-update-cancel.json"
    static let prevInstallDataName = "InstallData.prev"
    static let prevOldInstallDataName = "InstallData.prev-old"
    static let machoPrevInstallDataName = "InstallData.macho-prev"
    static let machoPrevOldInstallDataName = "InstallData.macho-prev-old"
    static let requiredVendorFirmware = [
      "vendorfw/firmware.tar", "vendorfw/firmware.cpio", "vendorfw/manifest.txt",
    ]
    static let optionalVendorFirmware = "vendorfw/u-boot/asmedia/asm2214a-apple.bin"

    /// Execute-window Macs that can have raw-Stage-1 installations needing
    /// migration to padded Mach-O Stage 1.
    static func isNeoHardwareTarget(_ hardwareTarget: String) -> Bool {
      let lower = hardwareTarget.lowercased()
      return lower == "j700" || lower == "j700ap" || lower == "apple,j700"
        || lower.hasPrefix("j700")
    }

    static func inspectStub(
      system: URL,
      espBootBin: Data?,
      hardwareTarget: String,
      bundle: LoadedBootloaderUpdateBundle,
      volumeName: String? = nil,
      requireRootOwnership: Bool = false
    ) -> BootloaderUpdateReply {
      let stateDir = system.appendingPathComponent(stateRelativePath, isDirectory: true)
      let pendingJournal = stateDir.appendingPathComponent("installation.pending.json")
      if pathExistsOrSymlink(pendingJournal) {
        let markerArmed = pathExistsOrSymlink(system.appendingPathComponent(".IAPhysicalMedia"))
        if markerArmed {
          return BootloaderUpdateReply(
            state: .inProgressInRecovery,
            volumeName: volumeName,
            needsRecoveryRearm: false,
            message:
              "A Recovery bootloader operation is already in progress. Shut down, hold the power button until Startup Options appears, and select Omarchy to finish it."
          )
        }
        return BootloaderUpdateReply(
          state: .inProgressInRecovery,
          volumeName: volumeName,
          needsRecoveryRearm: true,
          message:
            "A Recovery bootloader update was interrupted after disarming Recovery auto-launch. Choose Prepare Recovery Resume, then shut down and hold the power button until Startup Options appears."
        )
      }

      let cancelRecordURL = stateDir.appendingPathComponent(cancelRecordFileName)
      if pathExistsOrSymlink(cancelRecordURL) {
        return BootloaderUpdateReply(
          state: .stagedPendingRecovery,
          volumeName: volumeName,
          message:
            "A previous bootloader update cancellation was interrupted before finishing. Choose Cancel Pending Update to finish restoring your previous Recovery configuration."
        )
      }

      let receiptURL = stateDir.appendingPathComponent("installation.json")
      guard
        let receiptBytes = try? readRegular(receiptURL, limit: 65536),
        let receipt = try? JSONSerialization.jsonObject(with: receiptBytes) as? [String: Any],
        receipt["status"] as? String == "installed"
      else {
        return BootloaderUpdateReply(
          state: .notApplicable,
          volumeName: volumeName,
          message: "Complete Omarchy installation in Recovery before updating the bootloader.")
      }

      let installData = system.appendingPathComponent(
        RecoveryInstallData.relativePath, isDirectory: true)
      let requestURL = installData.appendingPathComponent(RecoveryUpdateRequest.fileName)
      if pathExistsOrSymlink(requestURL) {
        if let bytes = try? readRegular(requestURL, limit: 16_384),
          let request = try? RecoveryUpdateRequest.decode(bytes)
        {
          let direction =
            request.toMode == "macho" ? "Mach-O (deep sleep)" : "raw (rollback)"
          let markerArmed = pathExistsOrSymlink(system.appendingPathComponent(".IAPhysicalMedia"))
          return BootloaderUpdateReply(
            state: .stagedPendingRecovery,
            volumeName: volumeName,
            currentMode: receipt["mode"] as? String,
            targetMode: request.toMode,
            needsRecoveryRearm: !markerArmed,
            message:
              markerArmed
              ? "A \(direction) bootloader update is staged and waiting for Recovery. Shut down, hold the power button until Startup Options appears, and select Omarchy — or cancel the pending update here."
              : "A \(direction) bootloader update was staged, but Recovery auto-launch was not armed before interruption. Choose Prepare Recovery Resume to finish arming it, or Cancel Pending Update to restore your previous configuration."
          )
        }
        return BootloaderUpdateReply(
          state: .notApplicable,
          volumeName: volumeName,
          message: "The staged bootloader update request on this stub is invalid.")
      }

      let currentMode = (receipt["mode"] as? String) ?? "raw"
      if currentMode == "macho" {
        let canRollback = hasValidRawBackup(
          system: system, requireRootOwnership: requireRootOwnership)
        return BootloaderUpdateReply(
          state: .upToDate,
          volumeName: volumeName,
          currentMode: "macho",
          canRollback: canRollback,
          message:
            canRollback
            ? "This Mac already boots Aura’s Mach-O Stage 1 (deep sleep enabled). You can roll back to raw Stage 1 if needed."
            : "This Mac already boots Aura’s Mach-O Stage 1 (deep sleep enabled).")
      }

      guard isNeoHardwareTarget(hardwareTarget) else {
        return BootloaderUpdateReply(
          state: .notApplicable,
          volumeName: volumeName,
          currentMode: currentMode,
          message: "This Mac does not require an in-place Mach-O Stage 1 upgrade.")
      }

      guard let espBootBin else {
        return BootloaderUpdateReply(
          state: .needsLinuxUpdate,
          volumeName: volumeName,
          currentMode: currentMode,
          message:
            "Couldn’t read m1n1/boot.bin from the EFI partition. Boot Omarchy, run a system update, and retry."
        )
      }

      do {
        let inspected = try LiveStage2Validator.validateForConfinedMode(
          espBootBin, minimumVersion: bundle.requiredStage2Version)
        return BootloaderUpdateReply(
          state: .readyToUpgrade,
          volumeName: volumeName,
          currentMode: "raw",
          targetMode: "macho",
          auraVersion: inspected.auraVersionRaw,
          dtbCount: inspected.dtbCount,
          message:
            "Ready to upgrade Stage 1 to Aura \(bundle.auraVersion) Mach-O (enables native deep sleep). Verified live Stage 2 (\(inspected.auraVersionRaw), \(inspected.dtbCount) device trees)."
        )
      } catch {
        return BootloaderUpdateReply(
          state: .needsLinuxUpdate,
          volumeName: volumeName,
          currentMode: currentMode,
          message: error.localizedDescription)
      }
    }

    static func stageUpgrade(
      system: URL,
      espBootBin: Data,
      hardwareTarget: String,
      bundle: LoadedBootloaderUpdateBundle,
      updateRecoveryApp: (() throws -> String?)? = nil,
      readProtected: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead,
      requireRootOwnership: Bool = true
    ) throws {
      guard isNeoHardwareTarget(hardwareTarget) else {
        throw BootloaderUpdateFailure(
          "This Mac does not require an in-place Mach-O Stage 1 upgrade.")
      }
      let fm = FileManager.default
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "State"],
        requireRoot: requireRootOwnership)
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "InstallData"],
        requireRoot: requireRootOwnership)

      let stateDir = system.appendingPathComponent(stateRelativePath, isDirectory: true)
      guard !pathExistsOrSymlink(stateDir.appendingPathComponent("installation.pending.json"))
      else {
        throw BootloaderUpdateFailure(
          "A Recovery operation is already in progress. Finish it in Omarchy Recovery first.")
      }
      guard !pathExistsOrSymlink(stateDir.appendingPathComponent(cancelRecordFileName)) else {
        throw BootloaderUpdateFailure(
          "A previous bootloader update cancellation did not finish. Finish cancelling it first.")
      }
      let installData = try RecoveryInstallData.directory(system: system)
      guard !pathExistsOrSymlink(installData.appendingPathComponent(RecoveryUpdateRequest.fileName))
      else {
        throw BootloaderUpdateFailure(
          "A bootloader update is already staged. Complete it in Recovery or cancel it first.")
      }

      let receiptBytes = try readRegular(
        stateDir.appendingPathComponent("installation.json"), limit: 65536)
      guard
        let receipt = try JSONSerialization.jsonObject(with: receiptBytes) as? [String: Any],
        receipt["status"] as? String == "installed"
      else {
        throw BootloaderUpdateFailure("Complete Omarchy installation before updating.")
      }
      let receiptMode = (receipt["mode"] as? String) ?? "raw"
      guard receiptMode != "macho" else {
        throw BootloaderUpdateFailure("This installation already uses Mach-O Stage 1.")
      }

      _ = try LiveStage2Validator.validateForConfinedMode(
        espBootBin, minimumVersion: bundle.requiredStage2Version)

      let oldConfigBytes = try readRegular(
        installData.appendingPathComponent("install-config.json"), limit: 65536)
      guard
        var newConfig = try JSONSerialization.jsonObject(with: oldConfigBytes) as? [String: Any],
        newConfig["schema"] as? Int == 2,
        let espUUID = newConfig["espUUID"] as? String,
        let systemUUID = newConfig["systemUUID"] as? String,
        let groupUUID = newConfig["groupUUID"] as? String,
        let prebootUUID = newConfig["prebootUUID"] as? String,
        UUID(uuidString: espUUID) != nil, UUID(uuidString: systemUUID) != nil,
        UUID(uuidString: groupUUID) != nil, UUID(uuidString: prebootUUID) != nil
      else {
        throw BootloaderUpdateFailure("The existing installation configuration is invalid.")
      }
      // Refuse to overwrite InstallData.prev if InstallData disagrees with the active receipt.
      let existingMode = (newConfig["bootMode"] as? String) ?? "raw"
      guard existingMode == receiptMode else {
        throw BootloaderUpdateFailure(
          "The stub’s InstallData mode (\(existingMode)) does not match its installed receipt (\(receiptMode))."
        )
      }

      // Fill Mach-O Stage 1 with canonical lowercase ESP UUID and confined Stage 2 path.
      let filledStage1 = try Stage1Configuration.fill(
        bundle.stage1Data, espUUID: espUUID, stage2Path: AuraStage1Format.confinedStage2Path)
      let verifiedConfig = try Stage1Configuration.read(filledStage1)
      guard verifiedConfig.espUUID.uppercased() == espUUID.uppercased(),
        verifiedConfig.stage2Path == AuraStage1Format.confinedStage2Path
      else {
        throw BootloaderUpdateFailure("Filled Mach-O Stage 1 configuration did not verify.")
      }
      let filledStage1SHA = BootloaderUpdateBundleLoader.sha256Hex(filledStage1)

      // Copy & verify existing vendorfw baseline from InstallData.
      let oldPayloads = installData.appendingPathComponent("AuraPayloads", isDirectory: true)
      try requireTrustedDirectory(oldPayloads, requireRoot: requireRootOwnership)
      let oldManifestBytes = try readRegular(
        oldPayloads.appendingPathComponent("manifest.json"), limit: 1 << 20)
      guard
        let oldManifest = try JSONSerialization.jsonObject(with: oldManifestBytes)
          as? [String: Any],
        oldManifest["schema"] as? Int == 2,
        let oldFiles = oldManifest["files"] as? [String: [String: Any]],
        let vendorList = oldManifest["vendorFirmware"] as? [String],
        Set(requiredVendorFirmware).isSubset(of: Set(vendorList)),
        Set(vendorList).isSubset(of: Set(requiredVendorFirmware + [optionalVendorFirmware]))
      else {
        throw BootloaderUpdateFailure("The existing Recovery firmware baseline is incomplete.")
      }
      var vendorData = [String: Data]()
      for name in vendorList {
        guard let entry = oldFiles[name],
          let expectedSHA = entry["sha256"] as? String,
          let expectedBytes = entry["bytes"] as? Int
        else {
          throw BootloaderUpdateFailure("Missing firmware checksum for \(name).")
        }
        let maxBytes = name.hasSuffix(".txt") ? (1 << 20) : (256 << 20)
        try requireTrustedAncestors(
          system: oldPayloads,
          relativeComponents: name.split(separator: "/").dropLast().map(String.init),
          requireRoot: requireRootOwnership)
        let data = try readRegular(oldPayloads.appendingPathComponent(name), limit: maxBytes)
        guard data.count == expectedBytes,
          BootloaderUpdateBundleLoader.sha256Hex(data) == expectedSHA
        else {
          throw BootloaderUpdateFailure("Existing firmware file failed checksum: \(name).")
        }
        vendorData[name] = data
      }

      // Build new InstallData in a private sibling staging directory.
      newConfig["bootMode"] = "macho"
      newConfig["stage2Path"] = AuraStage1Format.confinedStage2Path
      newConfig["allowCustomBootArguments"] = true

      let parent = installData.deletingLastPathComponent()
      let prevURL = parent.appendingPathComponent(prevInstallDataName, isDirectory: true)
      let prevOldURL = parent.appendingPathComponent(prevOldInstallDataName, isDirectory: true)
      try requireAbsentOrTrustedDirectory(prevURL, requireRoot: requireRootOwnership)
      try requireAbsentOrTrustedDirectory(prevOldURL, requireRoot: requireRootOwnership)

      let staging = parent.appendingPathComponent(
        ".install-data-building-\(UUID().uuidString)", isDirectory: true)
      try fm.createDirectory(
        at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
      defer {
        if pathExistsOrSymlink(staging) { try? fm.removeItem(at: staging) }
      }

      try writeJSON(newConfig, to: staging.appendingPathComponent("install-config.json"))
      let stagePayloads = staging.appendingPathComponent("AuraPayloads", isDirectory: true)
      var allFiles: [String: Data] = [
        "macho/aura-boot.macho": filledStage1,
        "raw/boot.bin": espBootBin,
      ]
      for (name, data) in vendorData { allFiles[name] = data }
      var manifestFiles = [String: [String: Any]]()
      for (name, data) in allFiles {
        let dst = stagePayloads.appendingPathComponent(name)
        try fm.createDirectory(
          at: dst.deletingLastPathComponent(), withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700])
        try RecoveryFileTransaction.write(data, to: dst)
        manifestFiles[name] = [
          "sha256": BootloaderUpdateBundleLoader.sha256Hex(data), "bytes": data.count,
        ]
      }
      var newManifest: [String: Any] = [
        "schema": 2,
        "modes": ["macho": ["espPath": AuraStage1Format.confinedStage2Path]],
        "vendorFirmware": vendorList.sorted(),
        "files": manifestFiles,
      ]
      if oldManifest["defaultMode"] != nil {
        newManifest["defaultMode"] = "macho"
      }
      try writeJSON(newManifest, to: stagePayloads.appendingPathComponent("manifest.json"))

      let request = RecoveryUpdateRequest(toMode: "macho", stage1SHA256: filledStage1SHA)
      let requestEncoder = JSONEncoder()
      requestEncoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      try RecoveryFileTransaction.write(
        try requestEncoder.encode(request),
        to: staging.appendingPathComponent(RecoveryUpdateRequest.fileName))

      // Update Recovery app first so the stub runs the Recovery binary that
      // understands update-request.json and kind == .update. Everything after
      // this point is covered by rollback so a failure never leaves the launcher
      // armed or the updated Recovery app orphaned.
      let backupAppName = try updateRecoveryApp?()
      let stageRecord = StageRecord(
        schema: 1, targetMode: "macho", previousInstallData: prevInstallDataName,
        backupAppName: backupAppName)
      var movedToPrev = false
      var swapped = false
      var parkedPrevOld = false
      do {
        // Store the stage record inside staging BEFORE moving to prevURL and
        // swapping so InstallData and its rollback metadata publish atomically.
        try writeStageRecord(stageRecord, in: staging)
        try RecoveryFileTransaction.flushTree(staging)

        // Recover any abandoned pre-swap staging directory left at prevURL, or
        // park an existing valid InstallData.prev at the fixed sibling name
        // InstallData.prev-old before placing the new tree at InstallData.prev.
        if pathExistsOrSymlink(prevURL) {
          if pathExistsOrSymlink(prevURL.appendingPathComponent(RecoveryUpdateRequest.fileName)) {
            try fm.removeItem(at: prevURL)
          } else {
            if pathExistsOrSymlink(prevOldURL) { try fm.removeItem(at: prevOldURL) }
            try fm.moveItem(at: prevURL, to: prevOldURL)
            parkedPrevOld = true
          }
          try RecoveryFileTransaction.flushDirectory(parent)
        }
        try fm.moveItem(at: staging, to: prevURL)
        movedToPrev = true
        try RecoveryFileTransaction.flushDirectory(parent)

        // Single atomic RENAME_SWAP(prevURL, installData): in one kernel syscall
        // InstallData becomes the new staged Mach-O tree and InstallData.prev
        // becomes the original raw backup, leaving zero window without .prev.
        try atomicSwap(prevURL, installData)
        swapped = true
        try RecoveryFileTransaction.flushDirectory(parent)
        try armRecoveryAutoLaunch(system: system, readProtected: readProtected)
        if pathExistsOrSymlink(prevOldURL) {
          try? fm.removeItem(at: prevOldURL)
          try? RecoveryFileTransaction.flushDirectory(parent)
        }
      } catch {
        if swapped {
          _ = try? atomicSwap(prevURL, installData)
        }
        // Only remove prevURL if it holds the staged tree (identifiable by
        // update-request.json); if swap-back failed, prevURL still holds the
        // original raw backup and must be preserved.
        if swapped || movedToPrev,
          pathExistsOrSymlink(prevURL.appendingPathComponent(RecoveryUpdateRequest.fileName))
        {
          try? fm.removeItem(at: prevURL)
        }
        if parkedPrevOld, pathExistsOrSymlink(prevOldURL), !pathExistsOrSymlink(prevURL) {
          try? fm.moveItem(at: prevOldURL, to: prevURL)
        }
        try? disarmRecoveryAutoLaunch(system: system, readProtected: readProtected)
        if let backupAppName {
          try? restoreBackupApp(
            backupName: backupAppName, system: system, requireRoot: requireRootOwnership)
        }
        try? RecoveryFileTransaction.flushDirectory(parent)
        throw error
      }
    }

    static func stageRollback(
      system: URL,
      hardwareTarget: String,
      updateRecoveryApp: (() throws -> String?)? = nil,
      readProtected: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead,
      requireRootOwnership: Bool = true
    ) throws {
      let fm = FileManager.default
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "State"],
        requireRoot: requireRootOwnership)
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "InstallData"],
        requireRoot: requireRootOwnership)

      let stateDir = system.appendingPathComponent(stateRelativePath, isDirectory: true)
      guard !pathExistsOrSymlink(stateDir.appendingPathComponent("installation.pending.json"))
      else {
        throw BootloaderUpdateFailure(
          "A Recovery operation is already in progress. Finish it in Omarchy Recovery first.")
      }
      guard !pathExistsOrSymlink(stateDir.appendingPathComponent(cancelRecordFileName)) else {
        throw BootloaderUpdateFailure(
          "A previous bootloader update cancellation did not finish. Finish cancelling it first.")
      }
      let installData = try RecoveryInstallData.directory(system: system)
      guard !pathExistsOrSymlink(installData.appendingPathComponent(RecoveryUpdateRequest.fileName))
      else {
        throw BootloaderUpdateFailure(
          "A bootloader update is already staged. Complete or cancel it before rolling back.")
      }

      let receiptBytes = try readRegular(
        stateDir.appendingPathComponent("installation.json"), limit: 65536)
      guard
        let receipt = try JSONSerialization.jsonObject(with: receiptBytes) as? [String: Any],
        receipt["status"] as? String == "installed",
        receipt["mode"] as? String == "macho"
      else {
        throw BootloaderUpdateFailure("Rollback is only available after a Mach-O Stage 1 update.")
      }

      let parent = installData.deletingLastPathComponent()
      let prevURL = parent.appendingPathComponent(prevInstallDataName, isDirectory: true)
      let machoPrev = parent.appendingPathComponent(machoPrevInstallDataName, isDirectory: true)
      let machoPrevOld = parent.appendingPathComponent(
        machoPrevOldInstallDataName, isDirectory: true)
      try requireTrustedDirectory(prevURL, requireRoot: requireRootOwnership)
      try requireAbsentOrTrustedDirectory(machoPrev, requireRoot: requireRootOwnership)
      try requireAbsentOrTrustedDirectory(machoPrevOld, requireRoot: requireRootOwnership)
      guard hasValidRawBackup(system: system, requireRootOwnership: requireRootOwnership) else {
        throw BootloaderUpdateFailure(
          "No valid previous raw bootloader backup (InstallData.prev) was found on this stub.")
      }

      let prevConfigBytes = try readRegular(
        prevURL.appendingPathComponent("install-config.json"), limit: 65536)
      guard
        var rollbackConfig = try JSONSerialization.jsonObject(with: prevConfigBytes)
          as? [String: Any],
        rollbackConfig["schema"] as? Int == 2,
        let systemUUID = rollbackConfig["systemUUID"] as? String,
        UUID(uuidString: systemUUID) != nil,
        let groupUUID = rollbackConfig["groupUUID"] as? String, UUID(uuidString: groupUUID) != nil,
        let prebootUUID = rollbackConfig["prebootUUID"] as? String,
        UUID(uuidString: prebootUUID) != nil,
        let espUUID = rollbackConfig["espUUID"] as? String, UUID(uuidString: espUUID) != nil
      else {
        throw BootloaderUpdateFailure("The saved raw configuration is invalid.")
      }
      // Ensure Neo rollback never fails its own -nca guard even if the
      // pre-upgrade raw install-config.json predated allowCustomBootArguments.
      rollbackConfig["bootMode"] = "raw"
      rollbackConfig["stage2Path"] = AuraStage1Format.standardStage2Path
      if isNeoHardwareTarget(hardwareTarget) {
        rollbackConfig["allowCustomBootArguments"] = true
      }

      let prevPayloads = prevURL.appendingPathComponent("AuraPayloads", isDirectory: true)
      try requireTrustedDirectory(prevPayloads, requireRoot: requireRootOwnership)
      let rawStage1 = try readRegular(
        prevPayloads.appendingPathComponent("raw/aura-raw.bin"), limit: 32 << 20)
      let rawStage1SHA = BootloaderUpdateBundleLoader.sha256Hex(rawStage1)

      let staging = parent.appendingPathComponent(
        ".install-data-building-rollback-\(UUID().uuidString)", isDirectory: true)
      try copyTrustedTree(from: prevURL, to: staging, requireRoot: requireRootOwnership)
      defer {
        if pathExistsOrSymlink(staging) { try? fm.removeItem(at: staging) }
      }
      try writeJSON(rollbackConfig, to: staging.appendingPathComponent("install-config.json"))
      let request = RecoveryUpdateRequest(toMode: "raw", stage1SHA256: rawStage1SHA)
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      try RecoveryFileTransaction.write(
        try encoder.encode(request),
        to: staging.appendingPathComponent(RecoveryUpdateRequest.fileName))
      let backupAppName = try updateRecoveryApp?()
      var movedToMachoPrev = false
      var swapped = false
      var parkedMachoPrevOld = false
      do {
        try writeStageRecord(
          StageRecord(
            schema: 1, targetMode: "raw", previousInstallData: machoPrevInstallDataName,
            backupAppName: backupAppName),
          in: staging)
        try RecoveryFileTransaction.flushTree(staging)
        if pathExistsOrSymlink(machoPrev) {
          if pathExistsOrSymlink(machoPrev.appendingPathComponent(RecoveryUpdateRequest.fileName)) {
            try fm.removeItem(at: machoPrev)
          } else {
            if pathExistsOrSymlink(machoPrevOld) { try fm.removeItem(at: machoPrevOld) }
            try fm.moveItem(at: machoPrev, to: machoPrevOld)
            parkedMachoPrevOld = true
          }
          try RecoveryFileTransaction.flushDirectory(parent)
        }
        try fm.moveItem(at: staging, to: machoPrev)
        movedToMachoPrev = true
        try RecoveryFileTransaction.flushDirectory(parent)

        // Single atomic RENAME_SWAP(machoPrev, installData): InstallData becomes
        // the rollback tree and InstallData.macho-prev becomes the Mach-O backup.
        try atomicSwap(machoPrev, installData)
        swapped = true
        try RecoveryFileTransaction.flushDirectory(parent)
        try armRecoveryAutoLaunch(system: system, readProtected: readProtected)
        if pathExistsOrSymlink(machoPrevOld) {
          try? fm.removeItem(at: machoPrevOld)
          try? RecoveryFileTransaction.flushDirectory(parent)
        }
      } catch {
        if swapped {
          _ = try? atomicSwap(machoPrev, installData)
        }
        // Only remove machoPrev if it holds the staged rollback tree; preserve
        // it if swap-back failed and it still holds the active Mach-O backup.
        if swapped || movedToMachoPrev,
          pathExistsOrSymlink(machoPrev.appendingPathComponent(RecoveryUpdateRequest.fileName))
        {
          try? fm.removeItem(at: machoPrev)
        }
        if parkedMachoPrevOld, pathExistsOrSymlink(machoPrevOld), !pathExistsOrSymlink(machoPrev) {
          try? fm.moveItem(at: machoPrevOld, to: machoPrev)
        }
        try? disarmRecoveryAutoLaunch(system: system, readProtected: readProtected)
        if let backupAppName {
          try? restoreBackupApp(
            backupName: backupAppName, system: system, requireRoot: requireRootOwnership)
        }
        try? RecoveryFileTransaction.flushDirectory(parent)
        throw error
      }
    }

    static func cancelPending(
      system: URL,
      readProtected: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead,
      requireRootOwnership: Bool = true
    ) throws {
      let fm = FileManager.default
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "State"],
        requireRoot: requireRootOwnership)
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "InstallData"],
        requireRoot: requireRootOwnership)

      let stateDir = system.appendingPathComponent(stateRelativePath, isDirectory: true)
      // Never cancel or downgrade the Recovery app once Recovery has
      // started the update and written installation.pending.json.
      guard !pathExistsOrSymlink(stateDir.appendingPathComponent("installation.pending.json"))
      else {
        throw BootloaderUpdateFailure(
          "The bootloader update has already started in Recovery and cannot be cancelled from macOS. Boot into Omarchy Recovery to finish it."
        )
      }

      let installData = try RecoveryInstallData.directory(system: system)
      let requestURL = installData.appendingPathComponent(RecoveryUpdateRequest.fileName)
      let cancelRecordURL = stateDir.appendingPathComponent(cancelRecordFileName)
      let legacyStateRecord = stateDir.appendingPathComponent(stageRecordFileName)
      let parent = installData.deletingLastPathComponent()

      let cancelRecord: CancelRecord
      if pathExistsOrSymlink(cancelRecordURL) {
        let bytes = try readRegular(cancelRecordURL, limit: 16_384)
        cancelRecord = try JSONDecoder().decode(CancelRecord.self, from: bytes)
        guard
          [prevInstallDataName, machoPrevInstallDataName].contains(
            cancelRecord.previousInstallData)
        else {
          throw BootloaderUpdateFailure("The interrupted cancellation record is invalid.")
        }
      } else {
        guard pathExistsOrSymlink(requestURL) else {
          throw BootloaderUpdateFailure("There is no pending bootloader update to cancel.")
        }
        let requestBytes = try readRegular(requestURL, limit: 16_384)
        let request = try RecoveryUpdateRequest.decode(requestBytes)

        // Read atomic stage record inside InstallData first, falling back to State/
        // or deriving previous backup directory from request.toMode.
        let inInstallDataRecord = installData.appendingPathComponent(stageRecordFileName)
        let record: StageRecord? = {
          for candidate in [inInstallDataRecord, legacyStateRecord] {
            if let bytes = try? readRegular(candidate, limit: 16_384),
              let decoded = try? JSONDecoder().decode(StageRecord.self, from: bytes)
            {
              return decoded
            }
          }
          return nil
        }()
        let fallbackPrevious =
          request.toMode == "raw" ? machoPrevInstallDataName : prevInstallDataName
        let previousName = record?.previousInstallData ?? fallbackPrevious
        guard [prevInstallDataName, machoPrevInstallDataName].contains(previousName) else {
          throw BootloaderUpdateFailure("The staged bootloader backup record is invalid.")
        }
        let previousURL = parent.appendingPathComponent(previousName, isDirectory: true)
        try requireTrustedDirectory(previousURL, requireRoot: requireRootOwnership)
        guard configsMatchInstallation(first: installData, second: previousURL) else {
          throw BootloaderUpdateFailure(
            "The previous bootloader configuration backup is missing or does not match this installation."
          )
        }
        // Persist a durable cancellation record BEFORE modifying Recovery
        // launcher metadata, the app bundle, or InstallData so any interruption
        // is resumable on the next inspection.
        let newRecord = CancelRecord(
          schema: 1, targetMode: request.toMode, previousInstallData: previousName,
          backupAppName: record?.backupAppName)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try RecoveryFileTransaction.write(try encoder.encode(newRecord), to: cancelRecordURL)
        cancelRecord = newRecord
      }

      // If cancellation crashed before disarming and the user booted into
      // Recovery, which already applied the staged update (request is gone and
      // installation.json matches the staged targetMode), drop the stale
      // cancel record without downgrading the Recovery app.
      let alreadyAppliedInRecovery: Bool = {
        guard !pathExistsOrSymlink(requestURL),
          let receiptBytes = try? readRegular(
            stateDir.appendingPathComponent("installation.json"), limit: 65536),
          let receipt = try? JSONSerialization.jsonObject(with: receiptBytes) as? [String: Any],
          receipt["status"] as? String == "installed",
          let installedMode = receipt["mode"] as? String
        else { return false }
        return installedMode == cancelRecord.resolvedTargetMode
      }()

      if alreadyAppliedInRecovery {
        try disarmRecoveryAutoLaunch(system: system, readProtected: readProtected)
        if pathExistsOrSymlink(legacyStateRecord) {
          try fm.removeItem(at: legacyStateRecord)
        }
        if pathExistsOrSymlink(cancelRecordURL) {
          try fm.removeItem(at: cancelRecordURL)
        }
        try RecoveryFileTransaction.flushDirectory(stateDir)
        return
      }

      // 1. Disarm Recovery auto-launch and restore SystemVersion.plist first (idempotent).
      try disarmRecoveryAutoLaunch(system: system, readProtected: readProtected)

      // 2. Restore backed-up Recovery app if still present in AppBackups (idempotent).
      if let backupName = cancelRecord.backupAppName {
        try restoreBackupApp(
          backupName: backupName, system: system, requireRoot: requireRootOwnership)
      }

      // 3. Swap previous InstallData back and remove the cancelled staged tree (idempotent).
      let previousURL = parent.appendingPathComponent(
        cancelRecord.previousInstallData, isDirectory: true)
      if pathExistsOrSymlink(requestURL) {
        try requireTrustedDirectory(previousURL, requireRoot: requireRootOwnership)
        guard configsMatchInstallation(first: installData, second: previousURL) else {
          throw BootloaderUpdateFailure(
            "The previous bootloader configuration backup is missing or does not match this installation."
          )
        }
        try atomicSwap(previousURL, installData)
        try RecoveryFileTransaction.flushDirectory(parent)
      }
      if pathExistsOrSymlink(previousURL),
        pathExistsOrSymlink(previousURL.appendingPathComponent(RecoveryUpdateRequest.fileName))
      {
        try requireTrustedDirectory(previousURL, requireRoot: requireRootOwnership)
        try fm.removeItem(at: previousURL)
        try RecoveryFileTransaction.flushDirectory(parent)
      }

      if pathExistsOrSymlink(legacyStateRecord) {
        try fm.removeItem(at: legacyStateRecord)
        try RecoveryFileTransaction.flushDirectory(stateDir)
      }
      if pathExistsOrSymlink(cancelRecordURL) {
        try fm.removeItem(at: cancelRecordURL)
        try RecoveryFileTransaction.flushDirectory(stateDir)
      }
    }

    /// Re-arms `.IAPhysicalMedia` and hides `SystemVersion.plist` when a
    /// Recovery update crashed after disarming the auto-launcher (leaving
    /// `installation.pending.json`) or staging crashed after `RENAME_SWAP`
    /// before arming the launcher (leaving `update-request.json`).
    static func rearmPendingRecovery(
      system: URL,
      readProtected: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead,
      requireRootOwnership: Bool = true
    ) throws {
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "State"],
        requireRoot: requireRootOwnership)
      let stateDir = system.appendingPathComponent(stateRelativePath, isDirectory: true)
      let pendingURL = stateDir.appendingPathComponent("installation.pending.json")
      let installData = try RecoveryInstallData.directory(system: system)
      let requestURL = installData.appendingPathComponent(RecoveryUpdateRequest.fileName)
      if pathExistsOrSymlink(pendingURL) {
        _ = try readRegular(pendingURL, limit: 65536)
      } else if pathExistsOrSymlink(requestURL) {
        _ = try RecoveryUpdateRequest.decode(try readRegular(requestURL, limit: 16_384))
      } else {
        throw BootloaderUpdateFailure(
          "There is no pending Recovery operation to re-arm on this stub.")
      }
      try armRecoveryAutoLaunch(system: system, readProtected: readProtected)
    }

    static func hasValidRawBackup(system: URL, requireRootOwnership: Bool = false) -> Bool {
      guard let installData = try? RecoveryInstallData.directory(system: system) else {
        return false
      }
      let prevURL = installData.deletingLastPathComponent()
        .appendingPathComponent(prevInstallDataName, isDirectory: true)
      guard (try? requireTrustedDirectory(prevURL, requireRoot: requireRootOwnership)) != nil,
        !pathExistsOrSymlink(prevURL.appendingPathComponent(RecoveryUpdateRequest.fileName))
      else {
        return false
      }
      guard configsMatchInstallation(first: installData, second: prevURL) else { return false }
      let prevConfigURL = prevURL.appendingPathComponent("install-config.json")
      guard let bytes = try? readRegular(prevConfigURL, limit: 65536),
        let config = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
        (config["bootMode"] as? String ?? "raw") == "raw"
      else { return false }
      let rawStage1URL = prevURL.appendingPathComponent("AuraPayloads/raw/aura-raw.bin")
      let manifestURL = prevURL.appendingPathComponent("AuraPayloads/manifest.json")
      guard let stage1 = try? readRegular(rawStage1URL, limit: 32 << 20),
        let manifestBytes = try? readRegular(manifestURL, limit: 1 << 20),
        let manifest = try? JSONSerialization.jsonObject(with: manifestBytes) as? [String: Any],
        let files = manifest["files"] as? [String: [String: Any]],
        let entry = files["raw/aura-raw.bin"],
        entry["bytes"] as? Int == stage1.count,
        entry["sha256"] as? String == BootloaderUpdateBundleLoader.sha256Hex(stage1)
      else { return false }
      return true
    }

    private static func restoreBackupApp(
      backupName: String, system: URL, requireRoot: Bool
    ) throws {
      guard backupName.hasSuffix(".app"),
        UUID(uuidString: String(backupName.dropLast(4))) != nil
      else { return }
      let fm = FileManager.default
      try requireTrustedAncestors(
        system: system, relativeComponents: ["Aurora", "Recovery", "AppBackups"],
        requireRoot: requireRoot)
      let backupApp = system.appendingPathComponent(
        "Aurora/Recovery/AppBackups/" + backupName, isDirectory: true)
      guard pathExistsOrSymlink(backupApp) else { return }
      // Aurora/Recovery/AppBackups is verified root-owned 0700 above; the app
      // bundle itself may preserve non-root owner (e.g. uid 501) from ditto.
      try requireTrustedDirectory(backupApp, requireRoot: false)
      let activeApp = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      if pathExistsOrSymlink(activeApp) {
        try requireTrustedDirectory(activeApp, requireRoot: false)
        try atomicSwap(backupApp, activeApp)
        try RecoveryFileTransaction.flushDirectory(system)
        try? fm.removeItem(at: backupApp)
      } else {
        try fm.moveItem(at: backupApp, to: activeApp)
        try RecoveryFileTransaction.flushDirectory(system)
      }
      hardenRecoveryAppTree(activeApp)
      try? fm.removeItem(at: backupApp.appendingPathExtension("json"))
    }

    /// Recursively normalizes a staged or restored Recovery app bundle to root:wheel
    /// (when running as root) and strips group/world write bits without following symlinks.
    /// Code signatures do not cover POSIX ownership, so this preserves bundle verification
    /// while preventing a non-root admin user from modifying the 1TR root-executed app.
    static func hardenRecoveryAppTree(_ root: URL) {
      let runningAsRoot = geteuid() == 0
      func hardenOne(_ path: String) -> mode_t? {
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        if runningAsRoot && (info.st_uid != 0 || info.st_gid != 0) {
          _ = lchown(path, 0, 0)
        }
        let kind = info.st_mode & S_IFMT
        if kind != S_IFLNK && (info.st_mode & 0o022) != 0 {
          _ = chmod(path, (info.st_mode & 0o7777) & ~mode_t(0o022))
        }
        return kind
      }
      guard hardenOne(root.path) == S_IFDIR else { return }
      var stack = [root]
      let fm = FileManager.default
      while let dir = stack.popLast() {
        guard let names = try? fm.contentsOfDirectory(atPath: dir.path) else { continue }
        for name in names {
          let child = dir.appendingPathComponent(name)
          if hardenOne(child.path) == S_IFDIR {
            stack.append(child)
          }
        }
      }
    }

    private static func atomicSwap(_ first: URL, _ second: URL) throws {
      guard renamex_np(first.path, second.path, UInt32(RENAME_SWAP)) == 0 else {
        let code = errno
        throw BootloaderUpdateFailure(
          "Could not atomically swap Recovery staging directory (errno \(code)).")
      }
    }

    private static func copyTrustedTree(
      from source: URL, to destination: URL, requireRoot: Bool
    ) throws {
      try requireTrustedDirectory(source, requireRoot: requireRoot)
      let fm = FileManager.default
      try fm.createDirectory(
        at: destination, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
      let entries = try fm.contentsOfDirectory(atPath: source.path)
      for name in entries {
        let srcChild = source.appendingPathComponent(name)
        let dstChild = destination.appendingPathComponent(name)
        var info = stat()
        guard lstat(srcChild.path, &info) == 0 else {
          throw BootloaderUpdateFailure("Could not inspect backup entry \(name).")
        }
        switch info.st_mode & S_IFMT {
        case S_IFDIR:
          try copyTrustedTree(from: srcChild, to: dstChild, requireRoot: requireRoot)
        case S_IFREG:
          guard !requireRoot || info.st_uid == 0, (info.st_mode & 0o022) == 0 else {
            throw BootloaderUpdateFailure("Backup entry \(name) has unsafe ownership or mode.")
          }
          let bytes = try readRegular(srcChild, limit: 256 << 20)
          try RecoveryFileTransaction.write(bytes, to: dstChild)
        default:
          throw BootloaderUpdateFailure("Backup contains unsupported entry \(name).")
        }
      }
    }

    private static func requireTrustedAncestors(
      system: URL, relativeComponents: [String], requireRoot: Bool
    ) throws {
      var current = system
      for component in relativeComponents {
        current = current.appendingPathComponent(component, isDirectory: true)
        try requireTrustedDirectory(current, requireRoot: requireRoot)
      }
    }

    private static func requireTrustedDirectory(_ url: URL, requireRoot: Bool) throws {
      var info = stat()
      guard lstat(url.path, &info) == 0,
        (info.st_mode & S_IFMT) == S_IFDIR,
        !requireRoot || info.st_uid == 0,
        (info.st_mode & 0o022) == 0
      else {
        throw BootloaderUpdateFailure(
          "Recovery directory \(url.lastPathComponent) is missing, a symlink, or has unsafe permissions."
        )
      }
    }

    private static func requireAbsentOrTrustedDirectory(_ url: URL, requireRoot: Bool) throws {
      var info = stat()
      if lstat(url.path, &info) != 0 {
        guard errno == ENOENT else {
          throw BootloaderUpdateFailure("Could not inspect \(url.lastPathComponent).")
        }
        return
      }
      try requireTrustedDirectory(url, requireRoot: requireRoot)
    }

    private static func configsMatchInstallation(first: URL, second: URL) -> Bool {
      guard
        let aBytes = try? readRegular(
          first.appendingPathComponent("install-config.json"), limit: 65536),
        let bBytes = try? readRegular(
          second.appendingPathComponent("install-config.json"), limit: 65536),
        let a = try? JSONSerialization.jsonObject(with: aBytes) as? [String: Any],
        let b = try? JSONSerialization.jsonObject(with: bBytes) as? [String: Any]
      else { return false }
      for key in ["systemUUID", "groupUUID", "prebootUUID", "espUUID"] {
        guard let av = a[key] as? String, let bv = b[key] as? String,
          av.uppercased() == bv.uppercased(), UUID(uuidString: av) != nil
        else { return false }
      }
      return true
    }

    private static func armRecoveryAutoLaunch(
      system: URL, readProtected: (URL, Int) throws -> Data
    ) throws {
      let marker = system.appendingPathComponent(".IAPhysicalMedia")
      let disabled = system.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      if !pathExistsOrSymlink(marker) {
        let saved = try readProtected(disabled, 65536)
        guard
          let launch = try PropertyListSerialization.propertyList(from: saved, format: nil)
            as? [String: Any],
          launch["AppName"] as? String == InstallerProductIdentity.recoveryAppBundleName
        else {
          throw BootloaderUpdateFailure("The saved Recovery launcher marker is unavailable.")
        }
        try RecoveryFileTransaction.write(saved, to: marker)
      }
      try setVersionMetadataVisible(false, system: system, readProtected: readProtected)
      try RecoveryFileTransaction.flushDirectory(system)
    }

    private static func disarmRecoveryAutoLaunch(
      system: URL, readProtected: (URL, Int) throws -> Data
    ) throws {
      let fm = FileManager.default
      let marker = system.appendingPathComponent(".IAPhysicalMedia")
      let disabled = system.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      if pathExistsOrSymlink(marker) {
        if !pathExistsOrSymlink(disabled) {
          let bytes = try readProtected(marker, 65536)
          try RecoveryFileTransaction.write(bytes, to: disabled)
        }
        try fm.removeItem(at: marker)
        try RecoveryFileTransaction.flushDirectory(system)
      }
      try setVersionMetadataVisible(true, system: system, readProtected: readProtected)
      try RecoveryFileTransaction.flushDirectory(
        system.appendingPathComponent("System/Library/CoreServices", isDirectory: true))
    }

    private static func setVersionMetadataVisible(
      _ visible: Bool, system: URL, readProtected: (URL, Int) throws -> Data
    ) throws {
      let core = system.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
      let enabled = core.appendingPathComponent("SystemVersion.plist")
      let disabled = core.appendingPathComponent("SystemVersion-disabled.plist")
      let target = visible ? enabled : disabled
      let source = visible ? disabled : enabled
      let fm = FileManager.default
      if pathExistsOrSymlink(target) {
        try RecoveryVersionMetadata.validate(try readProtected(target, 65536))
        guard !pathExistsOrSymlink(source) else {
          throw BootloaderUpdateFailure(
            "The stub has conflicting macOS version metadata. Both files were preserved.")
        }
        return
      }
      let bytes = try readProtected(source, 65536)
      try RecoveryVersionMetadata.validate(bytes)
      try fm.moveItem(at: source, to: target)
      guard try readProtected(target, 65536) == bytes else {
        throw BootloaderUpdateFailure("The stub version metadata did not verify.")
      }
    }

    private static func writeStageRecord(_ record: StageRecord, in dir: URL) throws {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      try RecoveryFileTransaction.write(
        try encoder.encode(record),
        to: dir.appendingPathComponent(stageRecordFileName))
    }

    private static func writeJSON(_ object: [String: Any], to url: URL) throws {
      var data = try JSONSerialization.data(
        withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
      data.append(0x0A)
      try RecoveryFileTransaction.write(data, to: url)
    }

    private static func pathExistsOrSymlink(_ url: URL) -> Bool {
      var info = stat()
      return lstat(url.path, &info) == 0
    }

    static func readRegular(_ url: URL, limit: Int) throws -> Data {
      let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw BootloaderUpdateFailure("Cannot open \(url.lastPathComponent).")
      }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
      var info = stat()
      guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
        info.st_size >= 0, info.st_size <= limit,
        let bytes = try handle.read(upToCount: limit + 1),
        bytes.count == Int(info.st_size)
      else {
        throw BootloaderUpdateFailure("File \(url.lastPathComponent) is unsuitable.")
      }
      return bytes
    }
  }

  /// Live macOS helper coordinator bridging `MacRemovalDiskOperator`
  /// (`RemovalLayout` + unmounted `RemovalFATVolume`), `RecoveryAccountHandoff`
  /// (signed Recovery template update), and `BootloaderUpdateStager`.
  enum BootloaderUpdateCoordinator {
    struct DiscoveredStub: Equatable, Sendable {
      let volumeName: String
      let target: RecoveryAccountTarget
      let espUUID: String
      let espIdentifier: String
      let espBlockSize: Int
      let espSize: UInt64
      let hardwareTarget: String
    }

    struct MountedStub {
      let url: URL
      let uuid: String
      let didMount: Bool
      let restoreReadOnly: Bool
    }

    static func readHardwareTarget() throws -> String {
      let reader = SysctlHardwarePropertyReader()
      if let target = try? reader.string(named: "hw.target"), !target.isEmpty {
        return target
      }
      return try reader.string(named: "hw.targettype")
    }

    static func discover(
      disks: any RemovalDiskOperating,
      targetType: () throws -> String = readHardwareTarget
    ) throws -> DiscoveredStub? {
      let snapshot = try disks.snapshot()
      let layout: RemovalLayout
      do {
        layout = try RemovalLayout.recognize(snapshot)
      } catch {
        return nil
      }
      guard case .installation(let installed, _, _) = layout,
        let group = installed.system.group,
        let stubContainer = snapshot.containers.first(where: { $0.storeUUID == installed.stub.uuid }
        ),
        let dataVol = stubContainer.volumes.first(where: {
          $0.roles == ["Data"] && $0.group == group
        }),
        let prebootVol = stubContainer.volumes.first(where: { $0.roles == ["Preboot"] })
      else {
        return nil
      }
      let target = RecoveryAccountTarget(
        volumeName: installed.name,
        systemUUID: installed.system.uuid.uppercased(),
        dataUUID: dataVol.uuid.uppercased(),
        groupUUID: group.uppercased(),
        prebootUUID: prebootVol.uuid.uppercased())
      try target.validate()
      let hwTarget = try targetType()
      let espInfo = try AccountNativeCommand.disk(installed.esp.identifier)
      let blockSize = (espInfo["DeviceBlockSize"] as? Int) ?? 4096
      return DiscoveredStub(
        volumeName: installed.name,
        target: target,
        espUUID: installed.esp.uuid.uppercased(),
        espIdentifier: installed.esp.identifier,
        espBlockSize: blockSize,
        espSize: installed.esp.size,
        hardwareTarget: hwTarget)
    }

    static func verifyClientBundle(_ clientBundle: URL, requirement: String?) throws {
      guard let requirement else { return }
      let check = try AccountNativeCommand.run(
        "/usr/bin/codesign",
        ["--verify", "--strict", "-R=" + requirement, clientBundle.path])
      guard check.status == 0 else {
        throw BootloaderUpdateFailure(
          "The calling installer bundle failed signature verification. Download the installer again."
        )
      }
    }

    static func readESPBootBin(
      for stub: DiscoveredStub,
      openFAT: (String, Int, UInt64) throws -> any RemovalFileReading = {
        try RemovalFATVolume.rawDevice($0, blockSize: $1, size: $2)
      }
    ) -> Data? {
      guard let fat = try? openFAT(stub.espIdentifier, stub.espBlockSize, stub.espSize) else {
        return nil
      }
      return try? fat.read(["m1n1", "boot.bin"], limit: 64 << 20)
    }

    static func mountStubSystem(
      uuid: String, writable: Bool
    ) throws -> MountedStub {
      var info = try AccountNativeCommand.disk(uuid)
      var didMount = false
      let wasAlreadyMounted = !(info["MountPoint"] as? String ?? "").isEmpty
      let wasReadOnly = wasAlreadyMounted && (info["WritableVolume"] as? Bool) == false
      if !wasAlreadyMounted {
        let args =
          writable ? ["mount", "nobrowse", uuid] : ["mount", "readOnly", "nobrowse", uuid]
        _ = try AccountNativeCommand.checked("/usr/sbin/diskutil", args)
        didMount = true
        info = try AccountNativeCommand.disk(uuid)
      }
      guard (info["VolumeUUID"] as? String)?.uppercased() == uuid.uppercased(),
        let mount = info["MountPoint"] as? String, mount.hasPrefix("/Volumes/")
      else {
        if didMount { _ = try? AccountNativeCommand.run("/usr/sbin/diskutil", ["unmount", uuid]) }
        throw BootloaderUpdateFailure("Could not mount the Omarchy startup volume.")
      }
      if writable {
        do {
          _ = try AccountNativeCommand.checked(
            "/sbin/mount", ["-u", "-w", "-o", "nobrowse", mount])
        } catch {
          if didMount {
            _ = try? AccountNativeCommand.run("/usr/sbin/diskutil", ["unmount", uuid])
          }
          throw error
        }
      }
      return MountedStub(
        url: URL(fileURLWithPath: mount, isDirectory: true), uuid: uuid, didMount: didMount,
        restoreReadOnly: wasReadOnly && writable)
    }

    static func unmountIfMounted(_ mounted: MountedStub) {
      if mounted.didMount {
        _ = try? AccountNativeCommand.run("/usr/sbin/diskutil", ["unmount", mounted.uuid])
      } else if mounted.restoreReadOnly {
        // APFS rejects `mount -u -r`; unmount and re-mount readOnly cleanly.
        let unmount = try? AccountNativeCommand.run("/usr/sbin/diskutil", ["unmount", mounted.uuid])
        if unmount?.status == 0 {
          let remount = try? AccountNativeCommand.run(
            "/usr/sbin/diskutil", ["mount", "readOnly", mounted.uuid])
          if remount?.status != 0 {
            fputs(
              "OmarchyInstallerHelper: warning: could not remount \(mounted.uuid) read-only (status \(remount?.status ?? -1)).\n",
              stderr)
          }
        } else {
          fputs(
            "OmarchyInstallerHelper: warning: could not unmount \(mounted.uuid) to restore read-only state (status \(unmount?.status ?? -1)).\n",
            stderr)
        }
      }
    }

    static func inspect(
      disks: any RemovalDiskOperating,
      clientBundle: URL?,
      clientRequirement: String? = nil
    ) throws -> (stub: DiscoveredStub?, reply: BootloaderUpdateReply) {
      guard let stub = try discover(disks: disks) else {
        return (
          nil,
          BootloaderUpdateReply(
            state: .notApplicable,
            message: "No Omarchy installation was found on this Mac’s internal disk.")
        )
      }
      guard let clientBundle else {
        throw BootloaderUpdateFailure(
          "Couldn’t verify the calling installer bundle. Quit and reopen the installer.")
      }
      try verifyClientBundle(clientBundle, requirement: clientRequirement)
      let bundle = try BootloaderUpdateBundleLoader.load(
        from: BootloaderUpdateBundleLoader.bundleDirectory(in: clientBundle))
      let mounted = try mountStubSystem(uuid: stub.target.systemUUID, writable: false)
      defer { unmountIfMounted(mounted) }
      let espBootBin = readESPBootBin(for: stub)
      let reply = BootloaderUpdateStager.inspectStub(
        system: mounted.url,
        espBootBin: espBootBin,
        hardwareTarget: stub.hardwareTarget,
        bundle: bundle,
        volumeName: stub.volumeName,
        requireRootOwnership: true)
      return (stub, reply)
    }

    static func stageUpgrade(
      stub: DiscoveredStub,
      clientBundle: URL?,
      clientRequirement: String? = nil
    ) throws -> BootloaderUpdateReply {
      guard let clientBundle else {
        throw BootloaderUpdateFailure(
          "Couldn’t verify the calling installer bundle. Quit and reopen the installer.")
      }
      try verifyClientBundle(clientBundle, requirement: clientRequirement)
      let bundle = try BootloaderUpdateBundleLoader.load(
        from: BootloaderUpdateBundleLoader.bundleDirectory(in: clientBundle))
      guard let espBootBin = readESPBootBin(for: stub) else {
        throw BootloaderUpdateFailure(
          "Couldn’t read m1n1/boot.bin from the EFI partition. Boot Omarchy, run a system update, and retry."
        )
      }
      let mounted = try mountStubSystem(uuid: stub.target.systemUUID, writable: true)
      defer { unmountIfMounted(mounted) }
      // Migrate legacy embedded InstallData before staging if needed.
      try RecoveryInstallData.migrateLegacy(
        system: mounted.url, appName: InstallerProductIdentity.recoveryAppBundleName,
        target: stub.target)
      try BootloaderUpdateStager.stageUpgrade(
        system: mounted.url,
        espBootBin: espBootBin,
        hardwareTarget: stub.hardwareTarget,
        bundle: bundle,
        updateRecoveryApp: {
          let backupsDir = mounted.url.appendingPathComponent(
            "Aurora/Recovery/AppBackups", isDirectory: true)
          let before = Set(
            (try? FileManager.default.contentsOfDirectory(atPath: backupsDir.path)) ?? [])
          try RecoveryAccountHandoff.updateRecoveryApp(for: stub.target, clientBundle: clientBundle)
          let after = Set(
            (try? FileManager.default.contentsOfDirectory(atPath: backupsDir.path)) ?? [])
          return after.subtracting(before).first(where: { $0.hasSuffix(".app") })
        })
      return BootloaderUpdateReply(
        state: .stagedPendingRecovery,
        volumeName: stub.volumeName,
        currentMode: "raw",
        targetMode: "macho",
        auraVersion: bundle.auraVersion,
        message:
          "Bootloader update staged for “\(stub.volumeName)”. Shut down your Mac, then hold the power button continuously until Startup Options appears and select “\(stub.volumeName)” to finish updating."
      )
    }

    static func stageRollback(
      stub: DiscoveredStub,
      clientBundle: URL? = nil,
      clientRequirement: String? = nil
    ) throws -> BootloaderUpdateReply {
      if let clientBundle {
        try verifyClientBundle(clientBundle, requirement: clientRequirement)
      }
      let mounted = try mountStubSystem(uuid: stub.target.systemUUID, writable: true)
      defer { unmountIfMounted(mounted) }
      try BootloaderUpdateStager.stageRollback(
        system: mounted.url,
        hardwareTarget: stub.hardwareTarget,
        updateRecoveryApp: clientBundle.map { bundle in
          {
            let backupsDir = mounted.url.appendingPathComponent(
              "Aurora/Recovery/AppBackups", isDirectory: true)
            let before = Set(
              (try? FileManager.default.contentsOfDirectory(atPath: backupsDir.path)) ?? [])
            try RecoveryAccountHandoff.updateRecoveryApp(for: stub.target, clientBundle: bundle)
            let after = Set(
              (try? FileManager.default.contentsOfDirectory(atPath: backupsDir.path)) ?? [])
            return after.subtracting(before).first(where: { $0.hasSuffix(".app") })
          }
        })
      return BootloaderUpdateReply(
        state: .stagedPendingRecovery,
        volumeName: stub.volumeName,
        currentMode: "macho",
        targetMode: "raw",
        message:
          "Rollback to raw Stage 1 staged for “\(stub.volumeName)”. Shut down your Mac, then hold the power button continuously until Startup Options appears and select “\(stub.volumeName)”."
      )
    }

    static func cancelPending(
      stub: DiscoveredStub
    ) throws -> BootloaderUpdateReply {
      let mounted = try mountStubSystem(uuid: stub.target.systemUUID, writable: true)
      defer { unmountIfMounted(mounted) }
      try BootloaderUpdateStager.cancelPending(system: mounted.url)
      return BootloaderUpdateReply(
        state: .notApplicable,
        volumeName: stub.volumeName,
        message:
          "Cancelled the pending bootloader update for “\(stub.volumeName)” and restored its previous Recovery configuration."
      )
    }

    static func rearmRecovery(
      stub: DiscoveredStub
    ) throws -> BootloaderUpdateReply {
      let mounted = try mountStubSystem(uuid: stub.target.systemUUID, writable: true)
      defer { unmountIfMounted(mounted) }
      try BootloaderUpdateStager.rearmPendingRecovery(system: mounted.url)
      return BootloaderUpdateReply(
        state: .inProgressInRecovery,
        volumeName: stub.volumeName,
        needsRecoveryRearm: false,
        message:
          "Recovery auto-launch re-armed for “\(stub.volumeName)”. Shut down your Mac, hold the power button until Startup Options appears, and select “\(stub.volumeName)” to finish the interrupted update."
      )
    }
  }
#endif
