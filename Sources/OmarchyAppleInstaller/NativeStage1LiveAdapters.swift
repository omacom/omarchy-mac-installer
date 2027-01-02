#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import RecoveryAccountCore

  public enum NativeStage1LiveAdapterError: Error, Equatable, Sendable {
    case diskUnavailable(String)
    case partitionNotFound(String)
    case invalidResizeLimits(String)
    case commandFailed(command: String, detail: String)
    case blessFailed(status: Int32)
    case startupSelectionUnverified(String)
    case neoRangeRecipeInvalid(String)
    case espVerificationFailed(String)
    case reconstructionFailed(String)
    case mountFailed(String)
  }

  // MARK: - Live Target Partitioning & Partition Identity Adapters

  /// Production `TargetPartitionCommandRunning` backed by `StorageTopologyProbe`
  /// and explicit command-specific `BoundedProcessRunner` timeouts/output limits.
  public struct LiveTargetPartitionCommandRunner: TargetPartitionCommandRunning, Sendable {
    public static let diskutilLimitsTimeout: TimeInterval = 30
    /// APFS container resizes on large or fragmented SSDs legitimately take
    /// 10–60+ minutes while keep-awake guards hold the machine active, so
    /// resize execution intentionally imposes no short wall-clock deadline.
    public static let diskutilResizeTimeout: TimeInterval? = nil
    public static let diskutilAddPartitionTimeout: TimeInterval = 120
    public static let newfsMSDOSTimeout: TimeInterval = 60
    public static let diskutilOutputLimit = 4 * 1_024 * 1_024
    public static let newfsOutputLimit = 1 * 1_024 * 1_024
    public static let topologyRetryAttempts = 6
    public static let topologyRetryDelaySeconds: TimeInterval = 0.5

    typealias ProcessRunner =
      @Sendable (
        _ executable: String,
        _ arguments: [String],
        _ timeout: TimeInterval?,
        _ outputLimit: Int,
        _ errorLimit: Int
      ) throws -> BoundedProcessResult

    public let resizeTimeout: TimeInterval?
    private let probeFactory: @Sendable () -> StorageTopologyProbe
    private let runProcess: ProcessRunner

    public init(
      resizeTimeout: TimeInterval? = Self.diskutilResizeTimeout,
      probeFactory: @escaping @Sendable () -> StorageTopologyProbe = { StorageTopologyProbe() }
    ) {
      self.init(
        resizeTimeout: resizeTimeout,
        probeFactory: probeFactory,
        runProcess: { executable, arguments, timeout, outputLimit, errorLimit in
          try BoundedProcessRunner.runCapturingResult(
            executable: executable,
            arguments: arguments,
            timeout: timeout,
            outputLimit: outputLimit,
            errorLimit: errorLimit,
            drainStderrOnSuccess: false
          )
        }
      )
    }

    init(
      resizeTimeout: TimeInterval? = Self.diskutilResizeTimeout,
      probeFactory: @escaping @Sendable () -> StorageTopologyProbe = { StorageTopologyProbe() },
      runProcess: @escaping ProcessRunner
    ) {
      self.resizeTimeout = resizeTimeout
      self.probeFactory = probeFactory
      self.runProcess = runProcess
    }

    public func readLiveDiskState(storeIdentifier: String) throws -> LiveTargetDiskState {
      var lastError: Error?
      for attempt in 0..<Self.topologyRetryAttempts {
        do {
          let topology = try probeFactory().probe()
          if topology.diskIdentifier == storeIdentifier {
            return LiveTargetDiskState(
              storeIdentifier: topology.diskIdentifier,
              diskSizeBytes: topology.diskSizeBytes,
              partitions: topology.partitions,
              containers: topology.containers
            )
          }
          lastError = NativeStage1LiveAdapterError.diskUnavailable(
            "storage probe returned \(topology.diskIdentifier) instead of \(storeIdentifier)"
          )
        } catch {
          lastError = error
        }
        if attempt + 1 < Self.topologyRetryAttempts {
          Thread.sleep(forTimeInterval: Self.topologyRetryDelaySeconds)
        }
      }
      throw lastError ?? NativeStage1LiveAdapterError.diskUnavailable(storeIdentifier)
    }

    public func readResizeLimits(partitionIdentifier: String) throws -> APFSResizeLimits {
      let data = try BoundedProcessRunner.run(
        executable: "/usr/sbin/diskutil",
        arguments: ["apfs", "resizeContainer", partitionIdentifier, "limits", "-plist"],
        timeout: Self.diskutilLimitsTimeout,
        outputLimit: Self.diskutilOutputLimit
      )
      return try Self.parseResizeLimitsPlist(data)
    }

    public func resizeAPFSContainer(partitionIdentifier: String, newSizeBytes: UInt64) throws {
      let args = try TargetPartitionCommandBuilder.resizeContainerArguments(
        partitionIdentifier: partitionIdentifier,
        newSizeBytes: newSizeBytes
      )
      let result = try runProcess(
        "/usr/sbin/diskutil",
        args,
        resizeTimeout,
        Self.diskutilOutputLimit,
        16_384
      )
      guard result.exitedNormally, result.terminationStatus == 0 else {
        if let matchedLine = EngineFailureReason.apfsResizeBlockedDiagnosticLine(
          stderr: result.stderrText,
          stdout: result.stdoutText
        ) {
          throw NativeStage1LiveAdapterError.commandFailed(
            command: "diskutil apfs resizeContainer",
            detail: matchedLine
          )
        }
        throw BoundedProcessError.nonZeroExit(
          status: result.terminationStatus,
          stderrLastLine: result.stderrLastLine
        )
      }
      guard !result.outputTruncated else {
        throw BoundedProcessError.outputTruncated
      }
    }

    public func addPartition(
      afterIdentifier: String,
      filesystem: String,
      label: String,
      sizeBytes: UInt64
    ) throws {
      let args = try TargetPartitionCommandBuilder.addPartitionArguments(
        afterIdentifier: afterIdentifier,
        filesystem: filesystem,
        label: label,
        sizeBytes: sizeBytes
      )
      _ = try BoundedProcessRunner.run(
        executable: "/usr/sbin/diskutil",
        arguments: args,
        timeout: Self.diskutilAddPartitionTimeout,
        outputLimit: Self.diskutilOutputLimit
      )
    }

    public func formatFAT32(
      partitionIdentifier: String,
      volumeLabel: String,
      volumeID: String?
    ) throws {
      let args = try TargetPartitionCommandBuilder.formatFAT32Arguments(
        partitionIdentifier: partitionIdentifier,
        volumeLabel: volumeLabel,
        volumeID: volumeID
      )
      _ = try BoundedProcessRunner.run(
        executable: "/sbin/newfs_msdos",
        arguments: args,
        timeout: Self.newfsMSDOSTimeout,
        outputLimit: Self.newfsOutputLimit
      )
    }

    /// Parses all five `diskutil apfs resizeContainer <id> limits -plist`
    /// metrics matching `StorageTopology.swift:1503-1541`.
    public static func parseResizeLimitsPlist(_ data: Data) throws -> APFSResizeLimits {
      guard
        let plist = try? PropertyListSerialization.propertyList(
          from: data,
          options: [],
          format: nil
        ) as? [String: Any]
      else {
        throw NativeStage1LiveAdapterError.invalidResizeLimits("malformed limits plist")
      }
      guard let preferred = try strictOptionalUInt64("MinimumSizePreferred", in: plist) else {
        throw NativeStage1LiveAdapterError.invalidResizeLimits("missing MinimumSizePreferred")
      }
      let noGuard = try strictOptionalUInt64("MinimumSizeNoGuard", in: plist)
      let current = try strictOptionalUInt64("CurrentSize", in: plist)
      let containerCurrent = try strictOptionalUInt64("ContainerCurrentSize", in: plist)
      let maximum = try strictOptionalUInt64("MaximumSize", in: plist)
      return APFSResizeLimits(
        minimumPreferredSizeBytes: preferred,
        minimumNoGuardSizeBytes: noGuard,
        currentSizeBytes: current,
        containerCurrentSizeBytes: containerCurrent,
        maximumSizeBytes: maximum
      )
    }

    private static func strictOptionalUInt64(_ key: String, in plist: [String: Any]) throws
      -> UInt64?
    {
      guard let raw = plist[key] else { return nil }
      if raw is Bool {
        throw NativeStage1LiveAdapterError.invalidResizeLimits("\(key) is boolean")
      }
      if let num = raw as? NSNumber {
        guard CFGetTypeID(num) != CFBooleanGetTypeID(), num.int64Value >= 0 else {
          throw NativeStage1LiveAdapterError.invalidResizeLimits("\(key) is negative or boolean")
        }
        return num.uint64Value
      }
      throw NativeStage1LiveAdapterError.invalidResizeLimits("\(key) is not numeric")
    }
  }

  /// Production `LivePartitionIdentityVerifying` probing fresh `StorageTopology`
  /// right before `NativeRawPartitionWriter` opens `/dev/rdisk*` writable.
  public struct LiveDiskutilPartitionIdentityVerifier: LivePartitionIdentityVerifying, Sendable {
    private let probeFactory: @Sendable () -> StorageTopologyProbe

    public init(
      probeFactory: @escaping @Sendable () -> StorageTopologyProbe = { StorageTopologyProbe() }
    ) {
      self.probeFactory = probeFactory
    }

    public func verifyLivePartition(partitionIdentifier: String) throws -> StoragePartition {
      let topology = try probeFactory().probe()
      guard let match = topology.partitions.first(where: { $0.identifier == partitionIdentifier })
      else {
        throw NativeStage1LiveAdapterError.partitionNotFound(partitionIdentifier)
      }
      return match
    }
  }

  // MARK: - Live Firmware Acquisition Reader + Async Neo 25G83 Range Prep

  public struct PreparedNeo25G83RadioResult: Equatable, Sendable {
    public let files: [LiveCapturedFileSource]
    public let warnings: [String]
  }

  /// Production `LiveFirmwareInputReading` reading live ISC, FactoryData cache,
  /// `ioreg` snapshots, attached Recovery ramdisk inputs, FUD + kernelcache
  /// inputs, pre-extracted Neo 25G83 radio files, and read-only installed Wi-Fi.
  public struct LiveHostFirmwareInputReader: LiveFirmwareInputReading, Sendable {
    /// Exact FactoryData cache path matching `omarchy_mesa.py:29-31` and
    /// `omarchy_mt7932.py:31-33`.
    public static let defaultFactoryDataCachePath =
      "/System/Volumes/Hardware/FactoryData/System/Library/Caches/com.apple.factorydata"
    public static let defaultInstalledSystemWiFiPath = "/usr/share/firmware/wifi"
    public static let ioregTimeout: TimeInterval = 30
    public static let ioregOutputLimit = 16 * 1_024 * 1_024
    public static let expectedNeo25G83RecipeSizeBytes = 40_549

    private let storeIdentifier: String
    private let recoveryBaseSystemURL: URL
    private let fudFirmwareDirectory: URL?
    private let kernelcacheURL: URL?
    private let preExtractedNeoRadioFiles: [LiveCapturedFileSource]
    private let preExtractedStubWiFiFiles: [LiveCapturedFileSource]
    private let preExtractedAudioTuningFiles: [LiveCapturedFileSource]
    private let preExtractedDisplayCalibrationFiles: [LiveCapturedFileSource]
    private let preExtractedISPANEFile: LiveCapturedFileSource?
    private let restoreBundleURL: URL?
    private let selectedIdentity: StubBuildIdentity?
    private let onWarning: (@Sendable (String) -> Void)?
    private let skipInstalledSystemWiFiRead: Bool
    private let scratchParentDirectory: URL
    private let factoryDataCachePath: String
    private let installedSystemWiFiPath: String
    private let mountController: any StubMountControlling
    private let probeFactory: @Sendable () -> StorageTopologyProbe

    public init(
      storeIdentifier: String,
      recoveryBaseSystemURL: URL,
      fudFirmwareDirectory: URL?,
      kernelcacheURL: URL?,
      preExtractedNeoRadioFiles: [LiveCapturedFileSource] = [],
      preExtractedStubWiFiFiles: [LiveCapturedFileSource] = [],
      preExtractedAudioTuningFiles: [LiveCapturedFileSource] = [],
      preExtractedDisplayCalibrationFiles: [LiveCapturedFileSource] = [],
      preExtractedISPANEFile: LiveCapturedFileSource? = nil,
      restoreBundleURL: URL? = nil,
      selectedIdentity: StubBuildIdentity? = nil,
      onWarning: (@Sendable (String) -> Void)? = nil,
      skipInstalledSystemWiFiRead: Bool = false,
      scratchParentDirectory: URL,
      factoryDataCachePath: String = LiveHostFirmwareInputReader.defaultFactoryDataCachePath,
      installedSystemWiFiPath: String = LiveHostFirmwareInputReader.defaultInstalledSystemWiFiPath,
      mountController: any StubMountControlling = LiveStubMountController(),
      probeFactory: @escaping @Sendable () -> StorageTopologyProbe = { StorageTopologyProbe() }
    ) {
      self.storeIdentifier = storeIdentifier
      self.recoveryBaseSystemURL = recoveryBaseSystemURL
      self.fudFirmwareDirectory = fudFirmwareDirectory
      self.kernelcacheURL = kernelcacheURL
      self.preExtractedNeoRadioFiles = preExtractedNeoRadioFiles
      self.preExtractedStubWiFiFiles = preExtractedStubWiFiFiles
      self.preExtractedAudioTuningFiles = preExtractedAudioTuningFiles
      self.preExtractedDisplayCalibrationFiles = preExtractedDisplayCalibrationFiles
      self.preExtractedISPANEFile = preExtractedISPANEFile
      self.restoreBundleURL = restoreBundleURL
      self.selectedIdentity = selectedIdentity
      self.onWarning = onWarning
      self.skipInstalledSystemWiFiRead = skipInstalledSystemWiFiRead
      self.scratchParentDirectory = scratchParentDirectory
      self.factoryDataCachePath = factoryDataCachePath
      self.installedSystemWiFiPath = installedSystemWiFiPath
      self.mountController = mountController
      self.probeFactory = probeFactory
    }

    /// Asynchronously Base64-decodes the build-verified J700 25G83 range recipe,
    /// extracts ranges via `InProcessRestoreImageDecryptor` into a non-existent
    /// output subdirectory, and returns ONLY the 12 pinned `sunrise/` and
    /// `bluetooth/` files (explicitly excluding `camera/appleh16camerad`,
    /// matching `omarchy_apple_aea.py:678-685`).
    public static func prepareNeo25G83RadioInputs(
      scratchParent: URL,
      radioRequired: Bool,
      recipeBase64: String? = nil,
      expectedRecipeSHA256: String? = nil,
      decryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor()
    ) async throws -> PreparedNeo25G83RadioResult {
      let resolvedRecipeBase64 =
        recipeBase64 ?? InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeBase64
      let resolvedExpectedSHA256 =
        expectedRecipeSHA256 ?? InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256
      let workDir = scratchParent.appendingPathComponent(
        "neo-25g83-ranges-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      guard Darwin.mkdir(workDir.path, 0o700) == 0 else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "unable to create range staging dir (errno=\(errno))")
      }
      defer { try? FileManager.default.removeItem(at: workDir) }

      guard let recipeData = Data(base64Encoded: resolvedRecipeBase64),
        recipeData.count == expectedNeo25G83RecipeSizeBytes
      else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "embedded J700 25G83 range recipe failed Base64 decode or length check")
      }
      let actualSHA = SHA256.hash(data: recipeData).map { String(format: "%02x", $0) }.joined()
      guard actualSHA == resolvedExpectedSHA256 else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "embedded J700 25G83 range recipe digest mismatch")
      }

      let recipeFileURL = workDir.appendingPathComponent(
        "j700-25G83-ranges.json", isDirectory: false)
      let fd = Darwin.open(
        recipeFileURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "unable to write range recipe (errno=\(errno))")
      }
      do {
        _ = fchmod(fd, 0o600)
        try PayloadZIPArchive.writeAll(fd: fd, data: recipeData)
        _ = fsync(fd)
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }

      // `extractFirmwareRanges` requires the destination directory NOT to exist yet.
      let fetchedDir = workDir.appendingPathComponent("fetched", isDirectory: true)
      do {
        try await decryptor.extractFirmwareRanges(
          recipePath: recipeFileURL,
          expectedSHA256: resolvedExpectedSHA256,
          outputDirectory: fetchedDir
        )
      } catch {
        if !radioRequired {
          return PreparedNeo25G83RadioResult(
            files: [],
            warnings: ["Optional MacBook Neo 25G83 radio range extraction unavailable: \(error)"]
          )
        }
        throw error
      }

      // Collect ONLY `sunrise/` and `bluetooth/` regular files (12 pinned radio
      // inputs), explicitly skipping `camera/appleh16camerad`.
      var files = [LiveCapturedFileSource]()
      for subdir in ["sunrise", "bluetooth"] {
        let dirURL = fetchedDir.appendingPathComponent(subdir, isDirectory: true)
        var st = stat()
        guard lstat(dirURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
          if !radioRequired {
            return PreparedNeo25G83RadioResult(
              files: [],
              warnings: ["Optional MacBook Neo 25G83 range extraction missed \(subdir)/"]
            )
          }
          throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
            "the J700 range recipe produced no \(subdir) files")
        }
        let collected = try Self.collectRegularFiles(
          under: dirURL,
          relativePrefix: subdir,
          maxTotalBytes: FirmwareCaptureLimits.default.maxIPSWInputsBytes
        )
        files.append(contentsOf: collected)
      }
      files.sort { $0.relativePath < $1.relativePath }
      let expectedPins = Set(FirmwareAcquisitionManifest.authoritative25G83RadioPins.keys)
      let collectedPaths = Set(files.map(\.relativePath))
      let missingPins = expectedPins.subtracting(collectedPaths).sorted()
      let unexpectedPins = collectedPaths.subtracting(expectedPins).sorted()
      if !missingPins.isEmpty || !unexpectedPins.isEmpty {
        if !radioRequired {
          return PreparedNeo25G83RadioResult(
            files: [],
            warnings: [
              "Optional MacBook Neo 25G83 range extraction radio inventory mismatch (missing=\(missingPins.count), extra=\(unexpectedPins.count))"
            ]
          )
        }
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "the J700 range recipe radio inventory mismatch (missing: \(missingPins.joined(separator: ", ")), extra: \(unexpectedPins.joined(separator: ", ")))"
        )
      }
      return PreparedNeo25G83RadioResult(files: files, warnings: [])
    }

    /// Extracts ONLY the 13 pinned `sunrise/` and `bluetooth/` files from the
    /// embedded J700 `26B123` (macOS 27.2) sealed range recipe (excluding
    /// `camera/appleh16camerad`).
    public static func prepareNeo26B123RadioInputs(
      scratchParent: URL,
      radioRequired: Bool,
      decryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor()
    ) async throws -> PreparedNeo25G83RadioResult {
      let recipeData = EmbeddedNeo26B123Recipe.bytes
      let expectedSHA = EmbeddedNeo26B123Recipe.sha256
      guard recipeData.count == EmbeddedNeo26B123Recipe.sizeBytes else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "embedded J700 26B123 range recipe failed size check")
      }
      let actualSHA = SHA256.hash(data: recipeData).map { String(format: "%02x", $0) }.joined()
      guard actualSHA == expectedSHA else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "embedded J700 26B123 range recipe digest mismatch")
      }
      let workDir = scratchParent.appendingPathComponent(
        "neo-26b123-ranges-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      guard Darwin.mkdir(workDir.path, 0o700) == 0 else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "unable to create range staging dir (errno=\(errno))")
      }
      defer { try? FileManager.default.removeItem(at: workDir) }

      let recipeFileURL = workDir.appendingPathComponent(
        "j700-26B123-ranges.json", isDirectory: false)
      let fd = Darwin.open(
        recipeFileURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "unable to write 26B123 range recipe (errno=\(errno))")
      }
      do {
        _ = fchmod(fd, 0o600)
        try PayloadZIPArchive.writeAll(fd: fd, data: recipeData)
        _ = fsync(fd)
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }

      let fetchedDir = workDir.appendingPathComponent("fetched", isDirectory: true)
      do {
        try await decryptor.extractFirmwareRanges(
          recipePath: recipeFileURL,
          expectedSHA256: expectedSHA,
          outputDirectory: fetchedDir
        )
      } catch is CancellationError {
        try Task.checkCancellation()
        if !radioRequired {
          return PreparedNeo25G83RadioResult(
            files: [],
            warnings: [
              "Optional MacBook Neo 26B123 radio range extraction unavailable: timed out"
            ]
          )
        }
        throw AppleStubBuilderError.aeaDecryptionFailed(
          "MacBook Neo 26B123 radio range extraction timed out"
        )
      } catch {
        try Task.checkCancellation()
        if !radioRequired {
          return PreparedNeo25G83RadioResult(
            files: [],
            warnings: ["Optional MacBook Neo 26B123 radio range extraction unavailable: \(error)"]
          )
        }
        throw error
      }

      var files = [LiveCapturedFileSource]()
      for subdir in ["sunrise", "bluetooth"] {
        let dirURL = fetchedDir.appendingPathComponent(subdir, isDirectory: true)
        var st = stat()
        guard lstat(dirURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
          if !radioRequired {
            return PreparedNeo25G83RadioResult(
              files: [],
              warnings: ["Optional MacBook Neo 26B123 range extraction missed \(subdir)/"]
            )
          }
          throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
            "the J700 26B123 range recipe produced no \(subdir) files")
        }
        let collected = try Self.collectRegularFiles(
          under: dirURL,
          relativePrefix: subdir,
          maxTotalBytes: FirmwareCaptureLimits.default.maxIPSWInputsBytes
        )
        files.append(contentsOf: collected)
      }
      files.sort { $0.relativePath < $1.relativePath }
      let expectedPins = Set(FirmwareAcquisitionManifest.authoritative26B123RadioPins.keys)
      let collectedPaths = Set(files.map(\.relativePath))
      let missingPins = expectedPins.subtracting(collectedPaths).sorted()
      let unexpectedPins = collectedPaths.subtracting(expectedPins).sorted()
      if !missingPins.isEmpty || !unexpectedPins.isEmpty {
        if !radioRequired {
          return PreparedNeo25G83RadioResult(
            files: [],
            warnings: [
              "Optional MacBook Neo 26B123 range extraction radio inventory mismatch "
                + "(missing=\(missingPins.count), extra=\(unexpectedPins.count))"
            ]
          )
        }
        throw NativeStage1LiveAdapterError.neoRangeRecipeInvalid(
          "the J700 26B123 range recipe radio inventory mismatch "
            + "(missing: \(missingPins.joined(separator: ", ")), "
            + "extra: \(unexpectedPins.joined(separator: ", ")))"
        )
      }
      return PreparedNeo25G83RadioResult(files: files, warnings: [])
    }

    public func readISCPartitionImage(maxBytes: UInt64) throws -> Data? {
      let topology = try probeFactory().probe()
      guard topology.diskIdentifier == storeIdentifier else {
        throw NativeStage1LiveAdapterError.diskUnavailable(
          "system store changed from \(storeIdentifier) to \(topology.diskIdentifier)")
      }
      guard
        let iscPart = topology.partitions.first(where: { $0.contentType == "Apple_APFS_ISC" })
      else {
        return nil
      }
      let rawPath = "/dev/r\(iscPart.identifier)"
      let fd = Darwin.open(rawPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
      defer { Darwin.close(fd) }

      let targetBytes = min(iscPart.sizeBytes, maxBytes)
      var data = Data()
      data.reserveCapacity(Int(min(targetBytes, 64 * 1_024 * 1_024)))
      let chunkBytes = 1_048_576
      var buffer = [UInt8](repeating: 0, count: chunkBytes)
      var remaining = targetBytes
      while remaining > 0 {
        let toRead = Int(min(UInt64(chunkBytes), remaining))
        let n = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return -1 }
          return Darwin.read(fd, base, toRead)
        }
        if n < 0 {
          if errno == EINTR { continue }
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        if n == 0 { break }
        data.append(contentsOf: buffer[0..<n])
        remaining -= UInt64(n)
      }
      return data
    }

    public func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] {
      let dirFD = Darwin.open(
        factoryDataCachePath,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
      }
      guard let dir = fdopendir(dirFD) else {
        let err = errno
        Darwin.close(dirFD)
        throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
      }
      defer { closedir(dir) }

      var entries = [LiveFactoryEntryDescriptor]()
      while let rawEntry = readdir(dir) {
        let name = withUnsafePointer(to: &rawEntry.pointee.d_name) { ptr in
          ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN)) { cstr in
            String(cString: cstr)
          }
        }
        if name == "." || name == ".." { continue }
        var st = stat()
        guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
        let fileType = st.st_mode & S_IFMT
        entries.append(
          LiveFactoryEntryDescriptor(
            name: name,
            isRegularFile: fileType == S_IFREG,
            isSymlink: fileType == S_IFLNK,
            sizeBytes: st.st_size >= 0 ? UInt64(st.st_size) : 0
          )
        )
      }
      return entries.sorted { $0.name < $1.name }
    }

    public func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
      guard PrivilegedFirmwareAcquisition.isAllowlistedFactoryRecordName(name) else {
        throw PrivilegedFirmwareAcquisitionError.disallowedFactoryRecord(name)
      }
      let dirFD = Darwin.open(
        factoryDataCachePath,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
      }
      defer { Darwin.close(dirFD) }

      let fd = Darwin.openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
      }
      defer { Darwin.close(fd) }
      return try Self.readBoundedRegularFD(fd: fd, maxBytes: maxBytes)
    }

    public func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? {
      let args: [String]
      switch kind {
      case .chosen:
        args = ["-a", "-r", "-p", "IODeviceTree", "-n", "chosen", "-d", "1"]
      case .exbrightLSCI:
        args = ["-r", "-a", "-n", "exbright", "-l"]
      case .als:
        args = ["-r", "-a", "-n", "als", "-l"]
      case .wlan:
        args = ["-a", "-r", "-p", "IODeviceTree", "-n", "wlan", "-d", "1"]
      case .armIOSPI2:
        args = ["-a", "-r", "-p", "IODeviceTree", "-n", "arm-io", "-d", "2"]
      }
      let limit = Int(min(maxBytes, UInt64(Self.ioregOutputLimit)))
      let data = try BoundedProcessRunner.run(
        executable: "/usr/sbin/ioreg",
        arguments: args,
        timeout: Self.ioregTimeout,
        outputLimit: limit
      )
      return data.isEmpty ? nil : data
    }

    public func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
      let mountPoint = scratchParentDirectory.appendingPathComponent(
        "recovery-ramdisk-mnt-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      guard Darwin.mkdir(mountPoint.path, 0o700) == 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unable to create ramdisk mount point (errno=\(errno))")
      }
      defer { try? FileManager.default.removeItem(at: mountPoint) }

      return try StubRecoveryRamdiskSession.withAttachedImage(
        imageURL: recoveryBaseSystemURL,
        mountPoint: mountPoint,
        mountController: mountController
      ) { mountedRoot in
        var budget = maxBytes

        // 1. Wi-Fi: skip Recovery Wi-Fi collection when sealed IPSW Wi-Fi is
        //    authoritative (covered Broadcom IPSWs or Neo), so Recovery Wi-Fi
        //    never competes with the sealed System-volume board set.
        let wifiFiles: [LiveCapturedFileSource]
        let wifiAliases: [String: String]
        if !preExtractedStubWiFiFiles.isEmpty || skipInstalledSystemWiFiRead {
          wifiFiles = []
          wifiAliases = [:]
        } else {
          let wifiRoot = mountedRoot.appendingPathComponent(
            "usr/share/firmware/wifi", isDirectory: true)
          (wifiFiles, wifiAliases) = try Self.collectWiFiFilesAndAliases(
            under: wifiRoot,
            maxTotalBytes: budget,
            maxAliasCount: FirmwareCaptureLimits.default.maxWiFiAliasCount,
            optionalIfMissing: true
          )
          budget = budget.saturatingSubtract(Self.sumBytes(wifiFiles))
        }

        // 2. Bluetooth (usr/share/firmware/bluetooth)
        let btRoot = mountedRoot.appendingPathComponent(
          "usr/share/firmware/bluetooth", isDirectory: true)
        let bluetoothFiles = try Self.collectRegularFiles(
          under: btRoot,
          relativePrefix: nil,
          maxTotalBytes: budget,
          optionalIfMissing: true
        )
        budget = budget.saturatingSubtract(Self.sumBytes(bluetoothFiles))

        // 3. Camera daemons (both appleh13camerad and appleh16camerad across usr/sbin & usr/libexec)
        let cameraPaths = [
          "usr/sbin/appleh13camerad",
          "usr/sbin/appleh16camerad",
          "usr/libexec/appleh13camerad",
          "usr/libexec/appleh16camerad",
        ]
        var cameraDaemons = [LiveCapturedFileSource]()
        for rel in cameraPaths {
          if let captured = try Self.readOptionalRegularFile(
            at: mountedRoot.appendingPathComponent(rel, isDirectory: false),
            relativePath: rel,
            maxBytes: budget
          ) {
            cameraDaemons.append(captured)
            budget = budget.saturatingSubtract(UInt64(captured.data.count))
          }
        }

        // 4. Optional multitouch tree (usr/share/firmware/multitouch)
        let mtRoot = mountedRoot.appendingPathComponent(
          "usr/share/firmware/multitouch", isDirectory: true)
        let multitouchFiles = try Self.collectRegularFiles(
          under: mtRoot,
          relativePrefix: nil,
          maxTotalBytes: budget,
          optionalIfMissing: true
        )
        budget = budget.saturatingSubtract(Self.sumBytes(multitouchFiles))

        // 5. Optional fallback Recovery kernel files (kernelcache.* at root or System/Library/Kernels)
        var kernelFiles = [LiveCapturedFileSource]()
        for searchDir in [
          mountedRoot,
          mountedRoot.appendingPathComponent("System/Library/Kernels", isDirectory: true),
        ] {
          let found = try Self.collectShallowRegularFiles(
            in: searchDir,
            maxTotalBytes: budget,
            filter: { $0.hasPrefix("kernelcache.") }
          )
          for file in found {
            if !kernelFiles.contains(where: { $0.relativePath == file.relativePath }) {
              kernelFiles.append(file)
              budget = budget.saturatingSubtract(UInt64(file.data.count))
            }
          }
        }

        // 6. Optional fallback ALS files (aop-als-cal.bin / HmCA*)
        let alsRoot = mountedRoot.appendingPathComponent(
          "usr/share/firmware/als", isDirectory: true)
        let alsFiles = try Self.collectRegularFiles(
          under: alsRoot,
          relativePrefix: nil,
          maxTotalBytes: budget,
          optionalIfMissing: true,
          filter: { path in
            let name = path.split(separator: "/").last.map(String.init) ?? path
            return name == "aop-als-cal.bin"
              || FirmwareAcquisitionManifest.isAllowlistedHmCAName(name)
          }
        )
        budget = budget.saturatingSubtract(Self.sumBytes(alsFiles))

        // 7. Optional fallback ASMedia binary (asm2214a-apple.bin)
        let asmediaRoot = mountedRoot.appendingPathComponent(
          "usr/share/firmware/asmedia", isDirectory: true)
        let asmediaFiles = try Self.collectRegularFiles(
          under: asmediaRoot,
          relativePrefix: nil,
          maxTotalBytes: budget,
          optionalIfMissing: true,
          filter: { ($0.split(separator: "/").last.map(String.init) ?? $0) == "asm2214a-apple.bin" }
        )

        return LiveRecoveryInputTree(
          wifiFiles: wifiFiles,
          wifiAliases: wifiAliases,
          bluetoothFiles: bluetoothFiles,
          cameraDaemons: cameraDaemons,
          multitouchFiles: multitouchFiles,
          kernelFiles: kernelFiles,
          alsFiles: alsFiles,
          asmediaFiles: asmediaFiles
        )
      }
    }

    public func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
      var budget = maxBytes
      var fudFiles = [LiveCapturedFileSource]()
      if let fudDir = fudFirmwareDirectory {
        fudFiles = try Self.collectRegularFiles(
          under: fudDir,
          relativePrefix: nil,
          maxTotalBytes: budget,
          optionalIfMissing: true,
          filter: { $0.hasSuffix(".im4p") }
        )
        budget = budget.saturatingSubtract(Self.sumBytes(fudFiles))
      }

      var kernelcache: LiveCapturedFileSource?
      if let kcURL = kernelcacheURL {
        let baseName = kcURL.lastPathComponent
        if baseName.hasPrefix("kernelcache.") {
          kernelcache = try Self.readOptionalRegularFile(
            at: kcURL,
            relativePath: baseName,
            maxBytes: budget
          )
        }
      }

      var displayVendorCalibration: LiveCapturedFileSource?
      var centauriFiles = [LiveCapturedFileSource]()
      var touchscreenFirmware: LiveCapturedFileSource?
      if let restoreBundleURL, let selectedIdentity {
        if let dvenAsset = selectedIdentity.manifestAssets.first(where: {
          $0.manifestKey == "Ap,DisplayVendorCalibration" && $0.relativePath.hasSuffix(".im4p")
        }),
          let raw = try? wave2ReadConfinedFile(
            root: restoreBundleURL,
            relativePath: dvenAsset.relativePath,
            maximumBytes: DisplayCalibrationFirmware.maximumRecordBytes
          )
        {
          displayVendorCalibration = LiveCapturedFileSource(relativePath: "dven.im4p", data: raw)
        }
        let centauriResult = try NativeCentauriFirmware.readSources(
          restoreBundleURL: restoreBundleURL,
          identity: selectedIdentity
        )
        if let warning = centauriResult.warning {
          onWarning?(warning)
        }
        centauriFiles = centauriResult.files
        let touchAssets = selectedIdentity.manifestAssets.filter {
          $0.manifestKey == "Ap,TouchASICFW" && $0.relativePath.hasSuffix(".im4p")
        }
        if touchAssets.count == 1,
          let raw = try? wave2ReadConfinedFile(
            root: restoreBundleURL,
            relativePath: touchAssets[0].relativePath,
            maximumBytes: 64 << 20
          )
        {
          touchscreenFirmware = LiveCapturedFileSource(
            relativePath: "touch_asic_fw.im4p",
            data: raw
          )
        }
      }

      return LiveIPSWInputTree(
        fudFirmwareFiles: fudFiles,
        kernelcache: kernelcache,
        pinnedRadio25G83Files: preExtractedNeoRadioFiles,
        audioTuningFiles: preExtractedAudioTuningFiles,
        displayCalibrationFiles: preExtractedDisplayCalibrationFiles,
        displayVendorCalibration: displayVendorCalibration,
        ispANEFile: preExtractedISPANEFile,
        centauriFiles: centauriFiles,
        touchscreenFirmware: touchscreenFirmware
      )
    }

    public func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
      if !preExtractedStubWiFiFiles.isEmpty {
        return LiveInstalledSystemWiFiTree(
          sourceVolumeReadOnly: true,
          files: preExtractedStubWiFiFiles,
          wifiAliases: [:]
        )
      }
      if skipInstalledSystemWiFiRead {
        return nil
      }
      var st = stat()
      guard lstat(installedSystemWiFiPath, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFDIR
      else {
        return nil
      }
      var fsStat = statfs()
      guard statfs(installedSystemWiFiPath, &fsStat) == 0 else {
        return nil
      }
      let isReadOnly = (Int32(fsStat.f_flags) & MNT_RDONLY) != 0
      let (files, aliases) = try Self.collectWiFiFilesAndAliases(
        under: URL(fileURLWithPath: installedSystemWiFiPath, isDirectory: true),
        maxTotalBytes: maxBytes,
        maxAliasCount: FirmwareCaptureLimits.default.maxWiFiAliasCount,
        optionalIfMissing: true
      )
      return LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: isReadOnly,
        files: files,
        wifiAliases: aliases
      )
    }

    // MARK: - Bounded Symlink-Safe File Collection Helpers

    static func readBoundedRegularFD(fd: Int32, maxBytes: UInt64) throws -> Data {
      var st = stat()
      guard fstat(fd, &st) == 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
      guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw PrivilegedFirmwareAcquisitionError.nonRegularInputRejected("fd \(fd)")
      }
      guard st.st_size >= 0, UInt64(st.st_size) <= maxBytes else {
        throw PrivilegedFirmwareAcquisitionError.totalByteLimitExceeded(
          bytes: st.st_size >= 0 ? UInt64(st.st_size) : maxBytes + 1,
          limit: maxBytes
        )
      }
      if st.st_size == 0 { return Data() }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
      guard let data = try handle.readToEnd(), data.count == Int(st.st_size) else {
        throw POSIXError(.EIO)
      }
      return data
    }

    static func readOptionalRegularFile(
      at url: URL,
      relativePath: String,
      maxBytes: UInt64
    ) throws -> LiveCapturedFileSource? {
      var st = stat()
      guard lstat(url.path, &st) == 0 else { return nil }
      guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else { return nil }
      defer { Darwin.close(fd) }
      let data = try readBoundedRegularFD(fd: fd, maxBytes: maxBytes)
      return LiveCapturedFileSource(
        relativePath: relativePath,
        data: data,
        isSymlink: false,
        isRegularFile: true
      )
    }

    static func collectShallowRegularFiles(
      in directory: URL,
      maxTotalBytes: UInt64,
      filter: (String) -> Bool
    ) throws -> [LiveCapturedFileSource] {
      let dirFD = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else { return [] }
      guard let dir = fdopendir(dirFD) else {
        Darwin.close(dirFD)
        return []
      }
      defer { closedir(dir) }

      var names = [String]()
      while let entry = readdir(dir) {
        let name = withUnsafePointer(to: &entry.pointee.d_name) { ptr in
          ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN)) { String(cString: $0) }
        }
        if name == "." || name == ".." { continue }
        if filter(name) { names.append(name) }
      }
      names.sort()
      var results = [LiveCapturedFileSource]()
      var used: UInt64 = 0
      for name in names {
        let fd = Darwin.openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { continue }
        defer { Darwin.close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
        let remaining = maxTotalBytes.saturatingSubtract(used)
        let data = try readBoundedRegularFD(fd: fd, maxBytes: remaining)
        used += UInt64(data.count)
        results.append(LiveCapturedFileSource(relativePath: name, data: data))
      }
      return results
    }

    static func collectWiFiFilesAndAliases(
      under rootDirectory: URL,
      maxTotalBytes: UInt64,
      maxAliasCount: Int = FirmwareCaptureLimits.default.maxWiFiAliasCount,
      optionalIfMissing: Bool = false
    ) throws -> (files: [LiveCapturedFileSource], aliases: [String: String]) {
      let rootFD = Darwin.open(rootDirectory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard rootFD >= 0 else {
        if optionalIfMissing { return ([], [:]) }
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
      }
      defer { Darwin.close(rootFD) }

      var results = [LiveCapturedFileSource]()
      var aliases = [String: String]()
      var usedBytes: UInt64 = 0

      func readlinkAt(dirFD: Int32, name: String) throws -> String? {
        var buf = [UInt8](repeating: 0, count: Int(PATH_MAX))
        let count = readlinkat(dirFD, name, &buf, buf.count)
        if count < 0 {
          if errno == ENOENT || errno == ENOTDIR { return nil }
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard count < buf.count else {
          throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(name)
        }
        return String(decoding: buf[0..<count], as: UTF8.self)
      }

      /// Resolves a file symlink strictly inside `rootFD` using only `readlinkat`
      /// and `openat(..., O_NOFOLLOW)` (zero path-based TOCTOU), rejecting absolute
      /// targets, `..` escapes above `rootFD`, or symlink loops (>8 hops). Returns
      /// the resolved canonical relative path components without reading target bytes,
      /// or `nil` for dangling/non-regular targets.
      func resolveConfinedSymlinkTargetComponents(
        startingRelativeComponents: [String],
        aliasOutputRelativePath: String
      ) throws -> [String]? {
        let maxHops = 8
        var components = startingRelativeComponents
        var hops = 0

        while true {
          guard !components.isEmpty else {
            throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(aliasOutputRelativePath)
          }
          var currentDirFD = rootFD
          var openedDirFDs = [Int32]()
          defer {
            for fd in openedDirFDs.reversed() { Darwin.close(fd) }
          }

          var resolvedIntermediateLink: [String]?
          for index in 0..<(components.count - 1) {
            let segment = components[index]
            var segStat = stat()
            if fstatat(currentDirFD, segment, &segStat, AT_SYMLINK_NOFOLLOW) != 0 {
              if errno == ENOENT || errno == ENOTDIR { return nil }
              throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            let segType = segStat.st_mode & S_IFMT
            if segType == S_IFLNK {
              hops += 1
              guard hops <= maxHops else {
                throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
                  aliasOutputRelativePath)
              }
              guard let target = try readlinkAt(dirFD: currentDirFD, name: segment) else {
                return nil
              }
              guard !target.isEmpty, !target.hasPrefix("/") else {
                throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
                  aliasOutputRelativePath)
              }
              var base = Array(components[0..<index])
              for part in target.split(separator: "/", omittingEmptySubsequences: true) {
                let s = String(part)
                if s == "." { continue }
                if s == ".." {
                  guard !base.isEmpty else {
                    throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
                      aliasOutputRelativePath)
                  }
                  base.removeLast()
                } else {
                  base.append(s)
                }
              }
              base.append(contentsOf: components[(index + 1)...])
              resolvedIntermediateLink = base
              break
            }
            guard segType == S_IFDIR else { return nil }
            let nextFD = Darwin.openat(
              currentDirFD, segment, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard nextFD >= 0 else {
              if errno == ENOENT || errno == ENOTDIR { return nil }
              throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            openedDirFDs.append(nextFD)
            currentDirFD = nextFD
          }

          if let rewritten = resolvedIntermediateLink {
            components = rewritten
            continue
          }

          let leaf = components[components.count - 1]
          var leafStat = stat()
          if fstatat(currentDirFD, leaf, &leafStat, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT || errno == ENOTDIR { return nil }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
          }
          let leafType = leafStat.st_mode & S_IFMT
          if leafType == S_IFLNK {
            hops += 1
            guard hops <= maxHops else {
              throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
                aliasOutputRelativePath)
            }
            guard let target = try readlinkAt(dirFD: currentDirFD, name: leaf) else {
              return nil
            }
            guard !target.isEmpty, !target.hasPrefix("/") else {
              throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
                aliasOutputRelativePath)
            }
            var base = Array(components.dropLast())
            for part in target.split(separator: "/", omittingEmptySubsequences: true) {
              let s = String(part)
              if s == "." { continue }
              if s == ".." {
                guard !base.isEmpty else {
                  throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(
                    aliasOutputRelativePath)
                }
                base.removeLast()
              } else {
                base.append(s)
              }
            }
            components = base
            continue
          }
          guard leafType == S_IFREG else { return nil }
          let fileFD = Darwin.openat(currentDirFD, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
          guard fileFD >= 0 else {
            if errno == ENOENT || errno == ENOTDIR { return nil }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
          }
          Darwin.close(fileFD)
          return components
        }
      }

      func relativePath(fromParent parentComponents: [String], to targetComponents: [String])
        -> String
      {
        var common = 0
        while common < parentComponents.count && common < targetComponents.count
          && parentComponents[common] == targetComponents[common]
        {
          common += 1
        }
        var parts = Array(repeating: "..", count: parentComponents.count - common)
        parts.append(contentsOf: targetComponents[common...])
        return parts.joined(separator: "/")
      }

      func walk(dirFD: Int32, relativeDir: String) throws {
        let dupFD = Darwin.dup(dirFD)
        guard dupFD >= 0, let dir = fdopendir(dupFD) else {
          if dupFD >= 0 { Darwin.close(dupFD) }
          return
        }
        var names = [String]()
        while let entry = readdir(dir) {
          let name = withUnsafePointer(to: &entry.pointee.d_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN)) { String(cString: $0) }
          }
          if name == "." || name == ".." { continue }
          names.append(name)
        }
        closedir(dir)
        names.sort()

        for name in names {
          var st = stat()
          guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
          let fileType = st.st_mode & S_IFMT
          let rel = relativeDir.isEmpty ? name : "\(relativeDir)/\(name)"
          if fileType == S_IFDIR {
            let subFD = Darwin.openat(dirFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard subFD >= 0 else { continue }
            defer { Darwin.close(subFD) }
            try walk(dirFD: subFD, relativeDir: rel)
          } else if fileType == S_IFREG {
            guard FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath(rel) else { continue }
            let fd = Darwin.openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { continue }
            defer { Darwin.close(fd) }
            let remaining = maxTotalBytes.saturatingSubtract(usedBytes)
            let data = try readBoundedRegularFD(fd: fd, maxBytes: remaining)
            usedBytes += UInt64(data.count)
            results.append(LiveCapturedFileSource(relativePath: rel, data: data))
          } else if fileType == S_IFLNK {
            guard FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath(rel) else { continue }
            let relComponents = rel.split(separator: "/").map(String.init)
            guard
              let targetComponents = try resolveConfinedSymlinkTargetComponents(
                startingRelativeComponents: relComponents,
                aliasOutputRelativePath: rel
              )
            else {
              // Skip dangling or non-regular symlinks cleanly.
              continue
            }
            let targetRel = targetComponents.joined(separator: "/")
            guard FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath(targetRel),
              !FirmwareAcquisitionManifest.isForbiddenKeyPath(targetRel)
            else {
              continue
            }
            guard aliases.count < maxAliasCount else {
              throw PrivilegedFirmwareAcquisitionError.fileCountExceeded(
                count: aliases.count + 1,
                limit: maxAliasCount
              )
            }
            let parentComponents = Array(relComponents.dropLast())
            aliases[rel] = relativePath(fromParent: parentComponents, to: targetComponents)
          }
        }
      }

      try walk(dirFD: rootFD, relativeDir: "")
      return (results, aliases)
    }

    static func collectRegularFiles(
      under rootDirectory: URL,
      relativePrefix: String?,
      maxTotalBytes: UInt64,
      optionalIfMissing: Bool = false,
      filter: ((String) -> Bool)? = nil
    ) throws -> [LiveCapturedFileSource] {
      let rootFD = Darwin.open(rootDirectory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard rootFD >= 0 else {
        if optionalIfMissing { return [] }
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
      }
      defer { Darwin.close(rootFD) }

      var results = [LiveCapturedFileSource]()
      var usedBytes: UInt64 = 0

      func walk(dirFD: Int32, relativeDir: String) throws {
        let dupFD = Darwin.dup(dirFD)
        guard dupFD >= 0, let dir = fdopendir(dupFD) else {
          if dupFD >= 0 { Darwin.close(dupFD) }
          return
        }
        var names = [String]()
        while let entry = readdir(dir) {
          let name = withUnsafePointer(to: &entry.pointee.d_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN)) { String(cString: $0) }
          }
          if name == "." || name == ".." { continue }
          names.append(name)
        }
        closedir(dir)
        names.sort()

        for name in names {
          var st = stat()
          guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else { continue }
          let fileType = st.st_mode & S_IFMT
          let rel = relativeDir.isEmpty ? name : "\(relativeDir)/\(name)"
          if fileType == S_IFDIR {
            let subFD = Darwin.openat(dirFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard subFD >= 0 else { continue }
            defer { Darwin.close(subFD) }
            try walk(dirFD: subFD, relativeDir: rel)
          } else if fileType == S_IFREG {
            let outputRel = relativePrefix.map { "\($0)/\(rel)" } ?? rel
            if let filter, !filter(outputRel) { continue }
            let fd = Darwin.openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { continue }
            defer { Darwin.close(fd) }
            let remaining = maxTotalBytes.saturatingSubtract(usedBytes)
            let data = try readBoundedRegularFD(fd: fd, maxBytes: remaining)
            usedBytes += UInt64(data.count)
            results.append(LiveCapturedFileSource(relativePath: outputRel, data: data))
          }
        }
      }

      try walk(dirFD: rootFD, relativeDir: "")
      return results
    }

    private static func sumBytes(_ files: [LiveCapturedFileSource]) -> UInt64 {
      files.reduce(UInt64(0)) { $0 + UInt64($1.data.count) }
    }
  }

  // MARK: - Live Startup Disk Blesser

  public protocol StartupDiskBlessing: Sendable {
    func blessAndPrepareForStep2(
      systemVolumeIdentifier: String,
      systemMountURL: URL,
      recoveryTarget: RecoveryAccountTarget,
      authorization: MachineOwnerAuthorization
    ) throws
  }

  /// Production Stage 3 bless adapter:
  /// 1. `AppleStubBuilder.prepareForBless(systemMount:)`
  /// 2. `/usr/sbin/bless --setBoot --device /dev/<sys> --user <owner> --stdinpass`
  ///    with dedicated pipe stdin & `memset_s` buffer zeroing (120 s timeout)
  /// 3. `RecoveryAccountHandoff.requireStartupSelection(for: recoveryTarget)`
  /// 4. `AppleStubBuilder.prepareForStep2(systemMount:)`
  public struct LiveStartupDiskBlesser: StartupDiskBlessing, Sendable {
    public static let blessTimeout: TimeInterval = 120
    private let mountController: any StubMountControlling

    public init(mountController: any StubMountControlling = LiveStubMountController()) {
      self.mountController = mountController
    }

    public func blessAndPrepareForStep2(
      systemVolumeIdentifier: String,
      systemMountURL: URL,
      recoveryTarget: RecoveryAccountTarget,
      authorization: MachineOwnerAuthorization
    ) throws {
      try AppleStubBuilder.prepareForBless(
        systemMount: systemMountURL, mountController: mountController)
      try runBlessWithStdinPassword(
        systemVolumeIdentifier: systemVolumeIdentifier,
        username: authorization.username,
        password: authorization.password
      )
      do {
        try RecoveryAccountHandoff.requireStartupSelection(for: recoveryTarget)
      } catch {
        throw NativeStage1LiveAdapterError.startupSelectionUnverified(error.localizedDescription)
      }
      try AppleStubBuilder.prepareForStep2(
        systemMount: systemMountURL, mountController: mountController)
    }

    private func runBlessWithStdinPassword(
      systemVolumeIdentifier: String,
      username: String,
      password: Data
    ) throws {
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/sbin/bless")
      process.arguments = [
        "--setBoot",
        "--device", "/dev/\(systemVolumeIdentifier)",
        "--user", username,
        "--stdinpass",
      ]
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

      let waitNanos = Int(Self.blessTimeout * 1_000_000_000)
      if exited.wait(timeout: .now() + .nanoseconds(waitNanos)) == .timedOut {
        let pid = process.processIdentifier
        process.terminate()
        if exited.wait(timeout: .now() + .milliseconds(500)) == .timedOut, pid > 0 {
          _ = Darwin.kill(pid, SIGKILL)
          _ = exited.wait(timeout: .now() + .seconds(2))
        }
        throw NativeStage1LiveAdapterError.blessFailed(status: -1)
      }
      process.waitUntilExit()
      _ = outCollector.finish()
      _ = errCollector.finish()

      guard process.terminationReason == .exit, process.terminationStatus == 0 else {
        throw NativeStage1LiveAdapterError.blessFailed(status: process.terminationStatus)
      }
    }
  }

  // MARK: - Exact ESP Tree Verification & Historical Python Compatibility

  public enum ESPTreeVerifier {
    private static let confinedStage2MemberPattern =
      #"\Aesp/m1n1/boot-ctxr(?:-[jk][0-9]+[a-z]*)?\.bin\z"#

    /// Exact port of `omarchy_asahi.py:925-959` (`esp_board_layout`) used ONLY
    /// read-only during record 7–8 checkpoint verification when a Python-created
    /// journal retained foreign board-specific raw Stage 1 files (`#288`) on a
    /// non-common installation.
    public static func computeHistoricalPythonESPLayout(
      deviceClass: String,
      members: [String],
      strategy: Stage1BootStrategy
    ) throws -> [String: String] {
      let memberSet = Set(members)
      let prefix = Stage1BootObjectBuilder.espSourcePrefix + "/"
      let common =
        strategy.isCommonAuroraRaw
        && memberSet.contains(Stage1BootObjectBuilder.commonStage1Member)
      let confined = strategy.confinedSelection
      if common && !memberSet.contains(Stage1BootObjectBuilder.standardStage2Member) {
        throw NativeStage1LiveAdapterError.espVerificationFailed(
          "common image missing \(Stage1BootObjectBuilder.standardStage2Member)")
      }
      let ownStage2: String?
      if common || memberSet.contains(Stage1BootObjectBuilder.machoStage1Member) {
        ownStage2 = nil
      } else {
        ownStage2 = Stage1BootObjectBuilder.preMachOStage2Table[deviceClass]
      }
      if let ownStage2, !memberSet.contains(ownStage2) {
        throw NativeStage1LiveAdapterError.espVerificationFailed("missing \(ownStage2)")
      }
      let boardStage1Members = Set(
        Stage1BootObjectBuilder.boardStage1Table.values.map(\.member)
          + Stage1BootObjectBuilder.preMachOStage1Table.values.map(\.member)
      )
      let preMachOStage2Members = Set(Stage1BootObjectBuilder.preMachOStage2Table.values)

      var layout = [String: String]()
      for member in memberSet.sorted() {
        guard member.hasPrefix(prefix) else {
          throw NativeStage1LiveAdapterError.espVerificationFailed(
            "ESP member outside esp/: \(member)")
        }
        let relative = String(member.dropFirst(prefix.count))
        if let ownStage2, member == ownStage2 {
          layout[member] = AuraStage1Format.standardStage2Path
        } else if let confined, member == confined.stage2Member {
          layout[member] = AuraStage1Format.confinedStage2Path
        } else if member == Stage1BootObjectBuilder.machoStage1Member
          || member.range(of: confinedStage2MemberPattern, options: .regularExpression) != nil
        {
          continue
        } else if (member == Stage1BootObjectBuilder.commonStage1Member && !common)
          || preMachOStage2Members.contains(member)
          || (common && boardStage1Members.contains(member))
          || (ownStage2 != nil && member == Stage1BootObjectBuilder.standardStage2Member)
        {
          continue
        } else {
          layout[member] = relative
        }
      }
      return layout
    }

    /// Exact port of `omarchy_asahi.py:2787-2863`: checks every dropped/moved
    /// member is absent on disk, verifies every retained member byte-for-byte
    /// against `payloadZIP`, and computes the exact length-prefixed SHA-256
    /// tree digest over sorted original ZIP member names.
    public static func verifyESPTree(
      espMountURL: URL,
      payloadZIP: PayloadZIPArchive,
      layout: [String: String]
    ) throws -> (installedBytes: UInt64, sha256Hex: String) {
      var mountStat = stat()
      guard lstat(espMountURL.path, &mountStat) == 0,
        (mountStat.st_mode & S_IFMT) == S_IFDIR
      else {
        throw NativeStage1LiveAdapterError.espVerificationFailed("ESP mount is not a directory")
      }

      let members = payloadZIP.nonDirectoryESPMembers
      guard !members.isEmpty else {
        throw NativeStage1LiveAdapterError.espVerificationFailed("installed tree source is empty")
      }
      let prefix = Stage1BootObjectBuilder.espSourcePrefix + "/"
      let retainedRelatives = Set(layout.values)

      // Dropped or moved members must leave no copy behind (`omarchy_asahi.py:2812-2824`).
      for member in members {
        let relative = String(member.dropFirst(prefix.count))
        if retainedRelatives.contains(relative) { continue }
        let droppedURL = relative.split(separator: "/").reduce(espMountURL) {
          $0.appendingPathComponent(String($1), isDirectory: false)
        }
        var st = stat()
        if lstat(droppedURL.path, &st) == 0 {
          throw NativeStage1LiveAdapterError.espVerificationFailed(
            "installed tree holds a dropped member: \(relative)")
        } else if errno != ENOENT {
          throw NativeStage1LiveAdapterError.espVerificationFailed(
            "lstat failed on dropped member check \(relative) (errno=\(errno))")
        }
      }

      var treeHasher = SHA256()
      var installedBytes: UInt64 = 0
      for member in members {
        guard let targetRelative = layout[member] else { continue }
        let targetURL = targetRelative.split(separator: "/").reduce(espMountURL) {
          $0.appendingPathComponent(String($1), isDirectory: false)
        }
        let (sizeBytes, memberDigestBytes) = try payloadZIP.verifyMatchingFile(
          memberPath: member,
          onDiskURL: targetURL
        )
        let encodedName = Array(member.utf8)
        var nameLengthBE = UInt64(encodedName.count).bigEndian
        withUnsafeBytes(of: &nameLengthBE) { treeHasher.update(bufferPointer: $0) }
        treeHasher.update(data: encodedName)
        treeHasher.update(data: memberDigestBytes)
        installedBytes += sizeBytes
      }

      let hex = treeHasher.finalize().map { String(format: "%02x", $0) }.joined()
      return (installedBytes, hex)
    }

    /// Verifies an existing ESP against `stub-and-esp-installed.evidence`
    /// during record 7–8 resume/retry. Tries Swift's `ESPBoardLayout.plan`
    /// first; on ANY layout-related failure (including dropped-member presence
    /// failure before hashing OR bytes/digest mismatch), falls back read-only
    /// to Python's historical `esp_board_layout` when it differs for this host
    /// and payload (e.g. a Python-created ESP that retained `stage1-j700.bin`).
    /// When `fallbackStrategy` is supplied (e.g. pre-Wave-1C raw strategy for
    /// a checkpoint created before `macho-standard`), it is accepted only on
    /// an exact `(installedBytes, sha256Hex)` match.
    public static func verifyRecordedESPCheckpoint(
      espMountURL: URL,
      payloadZIP: PayloadZIPArchive,
      deviceClass: String,
      osFirmware: String?,
      strategy: Stage1BootStrategy,
      fallbackStrategy: Stage1BootStrategy? = nil,
      expectedBytes: UInt64,
      expectedSHA256: String
    ) throws {
      let members = payloadZIP.nonDirectoryESPMembers
      var candidateStrategies: [Stage1BootStrategy] = [strategy]
      if let fallbackStrategy, fallbackStrategy != strategy {
        candidateStrategies.append(fallbackStrategy)
      }
      var testedLayouts: [[String: String]] = []
      for candidate in candidateStrategies {
        let swiftLayout = try ESPBoardLayout.plan(
          deviceClass: deviceClass,
          osFirmware: osFirmware,
          members: members,
          strategy: candidate
        )
        if !testedLayouts.contains(swiftLayout) {
          testedLayouts.append(swiftLayout)
          do {
            let verified = try verifyESPTree(
              espMountURL: espMountURL,
              payloadZIP: payloadZIP,
              layout: swiftLayout
            )
            if verified.installedBytes == expectedBytes
              && verified.sha256Hex == expectedSHA256.lowercased()
            {
              return
            }
          } catch {
            // Fall through to check historical Python / legacy fallback layouts.
          }
        }

        let pythonLayout = try computeHistoricalPythonESPLayout(
          deviceClass: deviceClass,
          members: members,
          strategy: candidate
        )
        if !testedLayouts.contains(pythonLayout) {
          testedLayouts.append(pythonLayout)
          do {
            let historicalVerified = try verifyESPTree(
              espMountURL: espMountURL,
              payloadZIP: payloadZIP,
              layout: pythonLayout
            )
            if historicalVerified.installedBytes == expectedBytes
              && historicalVerified.sha256Hex == expectedSHA256.lowercased()
            {
              return
            }
          } catch {
            // Continue checking remaining candidate layouts.
          }
        }
      }
      throw NativeStage1LiveAdapterError.espVerificationFailed(
        "ESP tree did not match recorded checkpoint under Swift, legacy, or historical Python layout"
      )
    }
  }

  // MARK: - Scoped Live-Stub Reconstruction for Committed Resume (Records 7–8)

  public struct ReconstructedStage3Target: Equatable, Sendable {
    public let systemVolumeIdentifier: String
    public let systemMountURL: URL
    public let volumeGroupUUID: String
    public let recoveryTarget: RecoveryAccountTarget

    public init(
      systemVolumeIdentifier: String,
      systemMountURL: URL,
      volumeGroupUUID: String,
      recoveryTarget: RecoveryAccountTarget
    ) {
      self.systemVolumeIdentifier = systemVolumeIdentifier
      self.systemMountURL = systemMountURL
      self.volumeGroupUUID = volumeGroupUUID
      self.recoveryTarget = recoveryTarget
    }
  }

  /// Describes who owns a read-write volume mount so scoped cleanup restores
  /// the exact pre-existing mount state (`alreadyWritable` untouched,
  /// `newlyMountedWritable` unmounted, `remountedWritableFromReadOnly`
  /// unmounted and restored read-only).
  public enum ReadWriteMountDisposition: String, Equatable, Sendable {
    case alreadyWritable = "already_writable"
    case newlyMountedWritable = "newly_mounted_writable"
    case remountedWritableFromReadOnly = "remounted_writable_from_read_only"
  }

  /// Durable root-owned sidecar recording an elevated System volume mount
  /// restoration obligation so a failed unmount/read-only-remount preserves
  /// the original mount state across retries and process restarts.
  enum PendingSystemMountRestorationStore {
    static func load(
      at url: URL,
      expectedOwner: uid_t,
      expectedSystemVolume: String
    ) throws -> ReadWriteMountDisposition? {
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      if fd < 0 {
        if errno == ENOENT { return nil }
        throw NativeStage1LiveAdapterError.mountFailed(
          "cannot open pending mount-restoration sidecar (errno=\(errno))")
      }
      defer { Darwin.close(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_uid == expectedOwner,
        (st.st_mode & 0o022) == 0,
        st.st_size > 0,
        st.st_size <= 4_096
      else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unsafe pending mount-restoration sidecar at \(url.path)")
      }
      let data = try LiveHostFirmwareInputReader.readBoundedRegularFD(fd: fd, maxBytes: 4_096)
      guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(obj.keys) == ["disposition", "system_volume"],
        let recordedVolume = obj["system_volume"] as? String,
        let rawDisposition = obj["disposition"] as? String,
        let disposition = ReadWriteMountDisposition(rawValue: rawDisposition),
        disposition != .alreadyWritable
      else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "malformed pending mount-restoration sidecar at \(url.path)")
      }
      guard recordedVolume == expectedSystemVolume else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "pending mount-restoration sidecar volume \(recordedVolume) disagrees with \(expectedSystemVolume)"
        )
      }
      return disposition
    }

    static func temporaryURL(for url: URL) -> URL {
      URL(fileURLWithPath: "\(url.path).new", isDirectory: false)
    }

    static func save(
      disposition: ReadWriteMountDisposition,
      systemVolume: String,
      to url: URL,
      fsyncFile: (Int32) -> Int32
    ) throws {
      let parentDir = url.deletingLastPathComponent()
      let payload = try JSONSerialization.data(
        withJSONObject: [
          "system_volume": systemVolume,
          "disposition": disposition.rawValue,
        ],
        options: [.sortedKeys]
      )
      // Use the canonical `<journal>.<suffix>.new` companion convention
      // (matching `omarchy_contract.py:314`) instead of a leading-dot temp
      // name so an abrupt crash before `rename` never wedges
      // `UncommittedAPFSJournalReconciler.scanJournalDirectory` at record 7/8.
      let tmpURL = temporaryURL(for: url)
      if Darwin.unlink(tmpURL.path) != 0 && errno != ENOENT {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unable to clear stale mount-restoration temp file (errno=\(errno))")
      }
      let fd = Darwin.open(
        tmpURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unable to create pending mount-restoration sidecar (errno=\(errno))")
      }
      var committed = false
      defer {
        if !committed { _ = Darwin.unlink(tmpURL.path) }
      }
      do {
        guard fchmod(fd, 0o600) == 0 else {
          throw NativeStage1LiveAdapterError.mountFailed(
            "fchmod pending mount-restoration sidecar failed (errno=\(errno))")
        }
        try PayloadZIPArchive.writeAll(fd: fd, data: payload)
        guard fsyncFile(fd) == 0 else {
          throw NativeStage1LiveAdapterError.mountFailed(
            "fsync pending mount-restoration sidecar failed (errno=\(errno))")
        }
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }
      guard Darwin.rename(tmpURL.path, url.path) == 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "rename pending mount-restoration sidecar failed (errno=\(errno))")
      }
      committed = true
      let dirFD = Darwin.open(parentDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "open parent dir for pending mount-restoration sidecar failed (errno=\(errno))")
      }
      defer { Darwin.close(dirFD) }
      guard fsyncFile(dirFD) == 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "fsync parent dir for pending mount-restoration sidecar failed (errno=\(errno))")
      }
    }

    static func clear(
      at url: URL,
      fsyncFile: (Int32) -> Int32
    ) throws {
      if Darwin.unlink(url.path) != 0 && errno != ENOENT {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unlink pending mount-restoration sidecar failed (errno=\(errno))")
      }
      let tmpURL = temporaryURL(for: url)
      if Darwin.unlink(tmpURL.path) != 0 && errno != ENOENT {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unlink stale mount-restoration temp file failed (errno=\(errno))")
      }
      let parentDir = url.deletingLastPathComponent()
      let dirFD = Darwin.open(parentDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "open parent dir clearing pending mount-restoration sidecar failed (errno=\(errno))")
      }
      defer { Darwin.close(dirFD) }
      guard fsyncFile(dirFD) == 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "fsync parent dir clearing pending mount-restoration sidecar failed (errno=\(errno))")
      }
    }

    static func clearStaleTemporary(
      for url: URL,
      fsyncFile: (Int32) -> Int32
    ) throws {
      let tmpURL = temporaryURL(for: url)
      if Darwin.unlink(tmpURL.path) != 0 {
        if errno == ENOENT { return }
        throw NativeStage1LiveAdapterError.mountFailed(
          "unlink stale mount-restoration temp file failed (errno=\(errno))")
      }
      let parentDir = url.deletingLastPathComponent()
      let dirFD = Darwin.open(parentDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "open parent dir clearing stale mount-restoration temp file failed (errno=\(errno))")
      }
      defer { Darwin.close(dirFD) }
      guard fsyncFile(dirFD) == 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "fsync parent dir clearing stale mount-restoration temp file failed (errno=\(errno))")
      }
    }
  }

  public struct ScopedReadWriteMount: Equatable, Sendable {
    public let mountURL: URL
    public let disposition: ReadWriteMountDisposition

    public init(mountURL: URL, disposition: ReadWriteMountDisposition) {
      self.mountURL = mountURL
      self.disposition = disposition
    }
  }

  public protocol Stage3DiskInspecting: Sendable {
    func probeTopology() throws -> StorageTopology
    func apfsListPlist() throws -> [String: Any]
    func diskInfoPlist(identifier: String) throws -> [String: Any]
    func mountVolumeReadWrite(identifier: String) throws -> ScopedReadWriteMount
    func mountPartitionReadOnly(identifier: String) throws -> URL
    func unmount(identifier: String) throws
  }

  public protocol RawPartitionPrefixReading: Sendable {
    func readPrefixSHA256(partitionIdentifier: String, byteCount: UInt64) throws -> String
  }

  public struct LiveStage3DiskInspector: Stage3DiskInspecting, Sendable {
    private let probeFactory: @Sendable () -> StorageTopologyProbe

    public init(
      probeFactory: @escaping @Sendable () -> StorageTopologyProbe = { StorageTopologyProbe() }
    ) {
      self.probeFactory = probeFactory
    }

    public func probeTopology() throws -> StorageTopology {
      try probeFactory().probe()
    }

    public func apfsListPlist() throws -> [String: Any] {
      let bytes = try BoundedProcessRunner.run(
        executable: "/usr/sbin/diskutil",
        arguments: ["apfs", "list", "-plist"],
        timeout: 30,
        outputLimit: 4 * 1_024 * 1_024
      )
      guard
        let plist = try? PropertyListSerialization.propertyList(
          from: bytes, options: [], format: nil
        ) as? [String: Any]
      else {
        throw NativeStage1LiveAdapterError.reconstructionFailed("invalid diskutil apfs list plist")
      }
      return plist
    }

    public func diskInfoPlist(identifier: String) throws -> [String: Any] {
      let bytes = try BoundedProcessRunner.run(
        executable: "/usr/sbin/diskutil",
        arguments: ["info", "-plist", identifier],
        timeout: 30,
        outputLimit: 4 * 1_024 * 1_024
      )
      guard
        let plist = try? PropertyListSerialization.propertyList(
          from: bytes, options: [], format: nil
        ) as? [String: Any]
      else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "invalid diskutil info plist for \(identifier)")
      }
      return plist
    }

    public func mountVolumeReadWrite(identifier: String) throws -> ScopedReadWriteMount {
      let infoBefore = try diskInfoPlist(identifier: identifier)
      let wasMountedReadOnly: Bool
      if let existing = infoBefore["MountPoint"] as? String, !existing.isEmpty {
        let isWritable =
          (infoBefore["WritableVolume"] as? Bool) ?? (infoBefore["Writable"] as? Bool)
        if isWritable == true {
          return ScopedReadWriteMount(
            mountURL: URL(fileURLWithPath: existing, isDirectory: true),
            disposition: .alreadyWritable
          )
        }
        wasMountedReadOnly = true
        // Remount read-write by unmounting read-only mount first.
        _ = try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: ["unmount", identifier],
          timeout: 30,
          outputLimit: 1 * 1_024 * 1_024
        )
      } else {
        wasMountedReadOnly = false
      }
      do {
        _ = try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: ["mount", identifier],
          timeout: 30,
          outputLimit: 1 * 1_024 * 1_024
        )
      } catch {
        if wasMountedReadOnly {
          _ = try? mountPartitionReadOnly(identifier: identifier)
        }
        throw error
      }
      do {
        let infoAfter = try diskInfoPlist(identifier: identifier)
        guard let mountPath = infoAfter["MountPoint"] as? String, !mountPath.isEmpty else {
          throw NativeStage1LiveAdapterError.mountFailed(
            "volume \(identifier) did not report MountPoint after mount")
        }
        if let writable = (infoAfter["WritableVolume"] as? Bool)
          ?? (infoAfter["Writable"] as? Bool),
          !writable
        {
          throw NativeStage1LiveAdapterError.mountFailed(
            "volume \(identifier) remained mounted read-only after remount")
        }
        return ScopedReadWriteMount(
          mountURL: URL(fileURLWithPath: mountPath, isDirectory: true),
          disposition: wasMountedReadOnly ? .remountedWritableFromReadOnly : .newlyMountedWritable
        )
      } catch {
        try? unmount(identifier: identifier)
        if wasMountedReadOnly {
          _ = try? mountPartitionReadOnly(identifier: identifier)
        }
        throw error
      }
    }

    public func mountPartitionReadOnly(identifier: String) throws -> URL {
      _ = try BoundedProcessRunner.run(
        executable: "/usr/sbin/diskutil",
        arguments: ["mount", "readOnly", identifier],
        timeout: 30,
        outputLimit: 1 * 1_024 * 1_024
      )
      do {
        let infoAfter = try diskInfoPlist(identifier: identifier)
        guard let mountPath = infoAfter["MountPoint"] as? String, !mountPath.isEmpty else {
          throw NativeStage1LiveAdapterError.mountFailed(
            "partition \(identifier) did not report MountPoint after readOnly mount")
        }
        return URL(fileURLWithPath: mountPath, isDirectory: true)
      } catch {
        try? unmount(identifier: identifier)
        throw error
      }
    }

    public func unmount(identifier: String) throws {
      _ = try BoundedProcessRunner.run(
        executable: "/usr/sbin/diskutil",
        arguments: ["unmount", identifier],
        timeout: 30,
        outputLimit: 1 * 1_024 * 1_024
      )
    }
  }

  public struct LiveRawPartitionPrefixReader: RawPartitionPrefixReading, Sendable {
    public init() {}

    public func readPrefixSHA256(partitionIdentifier: String, byteCount: UInt64) throws -> String {
      let path = "/dev/r\(partitionIdentifier)"
      let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "cannot open \(path) for prefix verification (errno=\(errno))")
      }
      defer { Darwin.close(fd) }

      let chunkSize = 4 * 1_024 * 1_024
      var buffer = [UInt8](repeating: 0, count: chunkSize)
      var hasher = SHA256()
      var remaining = byteCount
      while remaining > 0 {
        let toRead = Int(min(UInt64(chunkSize), remaining))
        let n = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return -1 }
          return Darwin.read(fd, base, toRead)
        }
        if n < 0 {
          if errno == EINTR { continue }
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "read failed on \(path) (errno=\(errno))")
        }
        if n == 0 {
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "raw partition \(path) truncated before \(byteCount) bytes")
        }
        hasher.update(data: buffer[0..<n])
        remaining -= UInt64(n)
      }
      return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
  }

  /// Reconstructs and verifies an already-installed Stage 1 stub + ESP + Boot +
  /// Root extent for records 7–8 resume and `.retryRecoveryAuthorization`
  /// without rebuilding the stub or requiring a completion record, holding the
  /// verified read-write System volume mount alive through Stage 3.
  public struct InstalledStubReconstructor: Sendable {
    private let inspector: any Stage3DiskInspecting
    private let rawPrefixReader: any RawPartitionPrefixReading
    private let performanceRecorder: (@Sendable (String, Double, String, [String: Any]) -> Void)?

    public init(
      inspector: any Stage3DiskInspecting = LiveStage3DiskInspector(),
      rawPrefixReader: any RawPartitionPrefixReading = LiveRawPartitionPrefixReader(),
      performanceRecorder: (@Sendable (String, Double, String, [String: Any]) -> Void)? = nil
    ) {
      self.inspector = inspector
      self.rawPrefixReader = rawPrefixReader
      self.performanceRecorder = performanceRecorder
    }

    public func withReconstructedStage3Target<T>(
      storeIdentifier: String,
      planOffsetBytes: UInt64,
      planLengthBytes: UInt64,
      apfsEvidence: APFSTargetPreparedEvidence,
      installedEvidence: StubAndESPInstalledEvidence,
      payloadZIP: PayloadZIPArchive,
      deviceClass: String,
      osFirmware: String?,
      strategy: Stage1BootStrategy,
      fallbackStrategy: Stage1BootStrategy? = nil,
      pendingSystemMountRestoreURL: URL? = nil,
      expectedOwner: uid_t = geteuid(),
      fsyncFile: @escaping @Sendable (Int32) -> Int32 = { Darwin.fsync($0) },
      body: (ReconstructedStage3Target) throws -> T
    ) throws -> T {
      let (extentEnd, overflow) = planOffsetBytes.addingReportingOverflow(planLengthBytes)
      guard !overflow, planLengthBytes > 0 else {
        throw NativeStage1LiveAdapterError.reconstructionFailed("invalid plan extent")
      }
      // Validate exact Python-equivalent `stub-and-esp-installed.evidence`
      // contract (`omarchy_asahi.py:2429-2443, 2680-2693`) before touching disk.
      guard
        NativeRawPartitionWriter.canonicalUUID(installedEvidence.apfsVGID, uppercase: true)
          == installedEvidence.apfsVGID,
        NativeRawPartitionWriter.canonicalUUID(installedEvidence.efiPartition, uppercase: false)
          == installedEvidence.efiPartition,
        installedEvidence.populatedPartitions.count == 3,
        installedEvidence.populatedPartitions.map(\.name) == ["EFI", "Boot", "Root"],
        installedEvidence.populatedPartitions.map(\.population) == ["esp", "boot.img", "root.img"],
        installedEvidence.populatedPartitions[0].partitionUUID == installedEvidence.efiPartition,
        installedEvidence.populatedPartitions[0].verification
          == PopulatedPartitionEvidence.copiedTreeVerification,
        installedEvidence.populatedPartitions[1].verification
          == NativeRawPartitionWriter.rawPrefixReadbackVerification,
        [
          NativeRawPartitionWriter.rawPrefixReadbackVerification,
          NativeRawPartitionWriter.writeFlushedVerification,
        ].contains(installedEvidence.populatedPartitions[2].verification),
        installedEvidence.populatedPartitions.allSatisfy({ part in
          NativeRawPartitionWriter.canonicalUUID(part.partitionUUID, uppercase: false)
            == part.partitionUUID
            && SHA256Digest(hexadecimal: part.contentSHA256) != nil
            && part.installedBytes > 0
            && part.partitionSizeBytes > 0
            && part.installedBytes <= part.partitionSizeBytes
        }),
        installedEvidence.startupVolumeIcon.member == NativeFullOSPackageMetadata.expectedIcon,
        installedEvidence.startupVolumeIcon.installedBytes > 0,
        installedEvidence.startupVolumeIcon.verification
          == StartupVolumeIconEvidence.expectedVerification,
        SHA256Digest(hexadecimal: installedEvidence.startupVolumeIcon.contentSHA256) != nil
      else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "stub-and-esp-installed evidence failed contract validation")
      }

      // 1. Ordered physical extent verification (`omarchy_asahi.py:2445-2466`).
      let topology = try inspector.probeTopology()
      guard topology.diskIdentifier == storeIdentifier else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "system store changed from \(storeIdentifier) to \(topology.diskIdentifier)")
      }
      guard
        let stubPart = topology.partitions.first(where: {
          $0.identifier == apfsEvidence.partitionIdentifier
        }),
        stubPart.contentType == "Apple_APFS",
        stubPart.offsetBytes == apfsEvidence.offsetBytes,
        stubPart.sizeBytes == apfsEvidence.sizeBytes,
        stubPart.uuid.lowercased() == apfsEvidence.uuid.lowercased()
      else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "prepared APFS stub partition does not match checkpoint")
      }
      let (stubEnd, stubOverflow) = stubPart.offsetBytes.addingReportingOverflow(stubPart.sizeBytes)
      guard !stubOverflow, stubPart.offsetBytes >= planOffsetBytes, stubEnd <= extentEnd else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "stub partition falls outside approved extent")
      }

      // Enumerate EVERY physical partition overlapping the approved extent
      // (excluding the stub itself) to reject any extra partition anywhere in
      // `[planOffsetBytes, extentEnd)` (`omarchy_asahi.py:2445-2466`).
      let overlappingNonStub = topology.partitions
        .filter { part in
          guard part.identifier != stubPart.identifier else { return false }
          let (pEnd, pOverflow) = part.offsetBytes.addingReportingOverflow(part.sizeBytes)
          if pOverflow { return true }
          return part.offsetBytes < extentEnd && pEnd > planOffsetBytes
        }
        .sorted { $0.offsetBytes < $1.offsetBytes }

      guard overlappingNonStub.count == 3,
        overlappingNonStub.allSatisfy({ $0.offsetBytes >= stubEnd })
      else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "expected exactly 3 OS partitions after stub inside approved extent, found \(overlappingNonStub.count)"
        )
      }
      for (livePart, recorded) in zip(overlappingNonStub, installedEvidence.populatedPartitions) {
        let (partEnd, partOverflow) = livePart.offsetBytes.addingReportingOverflow(
          livePart.sizeBytes)
        guard !partOverflow,
          partEnd <= extentEnd,
          livePart.identifier == recorded.partitionIdentifier,
          livePart.uuid.lowercased() == recorded.partitionUUID.lowercased(),
          livePart.sizeBytes == recorded.partitionSizeBytes
        else {
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "live partition \(livePart.identifier) diverges from checkpoint \(recorded.name)")
        }
      }

      // 2. Resolve System, Data, Preboot APFS volumes inside the stub container.
      let apfsTree = try inspector.apfsListPlist()
      guard let containers = apfsTree["Containers"] as? [[String: Any]] else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "diskutil apfs list missing Containers")
      }
      let matchingContainers = containers.filter { container in
        let stores = (container["PhysicalStores"] as? [[String: Any]]) ?? []
        return stores.contains {
          ($0["DeviceIdentifier"] as? String) == apfsEvidence.partitionIdentifier
        }
      }
      guard matchingContainers.count == 1, let stubContainer = matchingContainers.first else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "stub APFS container not found uniquely for \(apfsEvidence.partitionIdentifier)")
      }
      let volumes = (stubContainer["Volumes"] as? [[String: Any]]) ?? []
      var systemUUID: String?
      var dataUUID: String?
      var prebootUUID: String?
      for volume in volumes {
        let roles = (volume["Roles"] as? [String]) ?? []
        guard let uuid = (volume["APFSVolumeUUID"] as? String)?.uppercased() else { continue }
        if roles.contains("Preboot") {
          prebootUUID = uuid
        }
        if roles.contains("System") || roles.contains("Data") {
          let info = try inspector.diskInfoPlist(identifier: uuid)
          guard (info["APFSVolumeGroupID"] as? String)?.uppercased() == installedEvidence.apfsVGID
          else {
            continue
          }
          if roles.contains("System") { systemUUID = uuid }
          if roles.contains("Data") { dataUUID = uuid }
        }
      }
      guard let systemUUID, let dataUUID, let prebootUUID else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "stub APFS volume group \(installedEvidence.apfsVGID) is incomplete")
      }

      let systemInfo = try inspector.diskInfoPlist(identifier: installedEvidence.systemVolume)
      guard (systemInfo["VolumeUUID"] as? String)?.uppercased() == systemUUID,
        (systemInfo["APFSVolumeGroupID"] as? String)?.uppercased() == installedEvidence.apfsVGID,
        let volumeName = systemInfo["VolumeName"] as? String,
        !volumeName.isEmpty
      else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "system volume \(installedEvidence.systemVolume) does not match recorded stub")
      }

      let recoveryTarget = RecoveryAccountTarget(
        volumeName: volumeName,
        systemUUID: systemUUID,
        dataUUID: dataUUID,
        groupUUID: installedEvidence.apfsVGID,
        prebootUUID: prebootUUID
      )
      try recoveryTarget.validate()

      // 3. Acquire scoped read-write mount on System volume (held alive through Stage 3),
      //    committing any non-writable restoration obligation BEFORE mutating the mount
      //    so an abrupt crash before/during persistence can never lose the original
      //    unmounted or read-only mount state across retries.
      let priorDisposition: ReadWriteMountDisposition?
      if let restoreURL = pendingSystemMountRestoreURL {
        priorDisposition = try PendingSystemMountRestorationStore.load(
          at: restoreURL,
          expectedOwner: expectedOwner,
          expectedSystemVolume: installedEvidence.systemVolume
        )
      } else {
        priorDisposition = nil
      }
      let preMountDisposition: ReadWriteMountDisposition = {
        if let existing = systemInfo["MountPoint"] as? String, !existing.isEmpty {
          let isWritable =
            (systemInfo["WritableVolume"] as? Bool) ?? (systemInfo["Writable"] as? Bool)
          return isWritable == true ? .alreadyWritable : .remountedWritableFromReadOnly
        }
        return .newlyMountedWritable
      }()
      let plannedDisposition = priorDisposition ?? preMountDisposition
      if let restoreURL = pendingSystemMountRestoreURL,
        priorDisposition == nil,
        plannedDisposition != .alreadyWritable
      {
        try PendingSystemMountRestorationStore.save(
          disposition: plannedDisposition,
          systemVolume: installedEvidence.systemVolume,
          to: restoreURL,
          fsyncFile: fsyncFile
        )
      }
      let scopedSystemMount: ScopedReadWriteMount
      do {
        scopedSystemMount = try inspector.mountVolumeReadWrite(
          identifier: installedEvidence.systemVolume)
      } catch {
        if let restoreURL = pendingSystemMountRestoreURL,
          priorDisposition == nil,
          plannedDisposition != .alreadyWritable,
          let postFailInfo = try? inspector.diskInfoPlist(
            identifier: installedEvidence.systemVolume)
        {
          let postMount = (postFailInfo["MountPoint"] as? String) ?? ""
          let postWritable =
            (postFailInfo["WritableVolume"] as? Bool) ?? (postFailInfo["Writable"] as? Bool)
          let stillOriginal =
            (plannedDisposition == .newlyMountedWritable && postMount.isEmpty)
            || (plannedDisposition == .remountedWritableFromReadOnly
              && !postMount.isEmpty && postWritable == false)
          if stillOriginal {
            try? PendingSystemMountRestorationStore.clear(at: restoreURL, fsyncFile: fsyncFile)
          }
        }
        throw error
      }
      let effectiveDisposition = priorDisposition ?? scopedSystemMount.disposition
      let effectiveScopedMount = ScopedReadWriteMount(
        mountURL: scopedSystemMount.mountURL,
        disposition: effectiveDisposition
      )
      if let restoreURL = pendingSystemMountRestoreURL, priorDisposition == nil {
        if effectiveDisposition == .alreadyWritable && plannedDisposition != .alreadyWritable {
          // Another owner mounted the volume writable between `systemInfo` and
          // `mountVolumeReadWrite`; drop the speculative sidecar so we never
          // claim ownership of or unmount an externally acquired RW mount.
          try PendingSystemMountRestorationStore.clear(at: restoreURL, fsyncFile: fsyncFile)
        } else if effectiveDisposition != .alreadyWritable
          && effectiveDisposition != plannedDisposition
        {
          do {
            try PendingSystemMountRestorationStore.save(
              disposition: effectiveDisposition,
              systemVolume: installedEvidence.systemVolume,
              to: restoreURL,
              fsyncFile: fsyncFile
            )
          } catch {
            if (try? Self.restoreScopedReadWriteMount(
              effectiveScopedMount,
              identifier: installedEvidence.systemVolume,
              inspector: inspector
            )) != nil {
              try? PendingSystemMountRestorationStore.clear(at: restoreURL, fsyncFile: fsyncFile)
            }
            throw error
          }
        }
      }
      let systemMountURL = scopedSystemMount.mountURL

      let bodyOutcome: Result<T, Error>
      do {
        // 4. Verify stub files, Startup Options icon, ESP tree, and Boot + Root raw prefixes.
        guard AppleStubBuilder.checkExistingStub(systemMount: systemMountURL) else {
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "existing stub at \(systemMountURL.path) is incomplete")
        }

        // Verify Recovery config UUIDs if native Recovery is staged (converting
        // lowercase checkpoint efi_partition to uppercase for Recovery config match).
        if let configURL = try? RecoveryInstallData.configuration(
          system: systemMountURL,
          appName: InstallerProductIdentity.recoveryAppBundleName
        ),
          let configBytes = try? Data(contentsOf: configURL),
          let config = try? JSONSerialization.jsonObject(with: configBytes) as? [String: Any]
        {
          guard config["systemUUID"] as? String == systemUUID,
            config["groupUUID"] as? String == installedEvidence.apfsVGID,
            config["espUUID"] as? String == installedEvidence.efiPartition.uppercased(),
            config["prebootUUID"] as? String == prebootUUID
          else {
            throw NativeStage1LiveAdapterError.reconstructionFailed(
              "staged Recovery configuration disagrees with recorded checkpoint")
          }
        }

        // Verify Startup Options icon byte-for-byte against ZIP member (`omarchy_asahi.py:2740-2765`).
        let iconURL = systemMountURL.appendingPathComponent(".VolumeIcon.icns", isDirectory: false)
        let (iconBytes, iconDigestRaw) = try payloadZIP.verifyMatchingFile(
          memberPath: installedEvidence.startupVolumeIcon.member,
          onDiskURL: iconURL
        )
        let iconDigestHex = iconDigestRaw.map { String(format: "%02x", $0) }.joined()
        guard iconBytes == installedEvidence.startupVolumeIcon.installedBytes,
          iconDigestHex == installedEvidence.startupVolumeIcon.contentSHA256.lowercased(),
          installedEvidence.startupVolumeIcon.verification
            == StartupVolumeIconEvidence.expectedVerification
        else {
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "startup volume icon differs from checkpoint evidence")
        }

        // Verify ESP tree (mounting EFI read-only temporarily if not mounted).
        let efiRecorded = installedEvidence.populatedPartitions[0]
        let efiInfo = try inspector.diskInfoPlist(identifier: efiRecorded.partitionIdentifier)
        let existingEFIMount = (efiInfo["MountPoint"] as? String).flatMap {
          $0.isEmpty ? nil : URL(fileURLWithPath: $0, isDirectory: true)
        }
        let espMountURL: URL
        let mountedEFITemporarily: Bool
        if let existingEFIMount {
          espMountURL = existingEFIMount
          mountedEFITemporarily = false
        } else {
          espMountURL = try inspector.mountPartitionReadOnly(
            identifier: efiRecorded.partitionIdentifier)
          mountedEFITemporarily = true
        }
        do {
          try ESPTreeVerifier.verifyRecordedESPCheckpoint(
            espMountURL: espMountURL,
            payloadZIP: payloadZIP,
            deviceClass: deviceClass,
            osFirmware: osFirmware,
            strategy: strategy,
            fallbackStrategy: fallbackStrategy,
            expectedBytes: efiRecorded.installedBytes,
            expectedSHA256: efiRecorded.contentSHA256
          )
        } catch {
          if mountedEFITemporarily {
            try? inspector.unmount(identifier: efiRecorded.partitionIdentifier)
          }
          throw error
        }
        if mountedEFITemporarily {
          try Self.restoreScopedReadWriteMount(
            ScopedReadWriteMount(mountURL: espMountURL, disposition: .newlyMountedWritable),
            identifier: efiRecorded.partitionIdentifier,
            inspector: inspector
          )
        }

        // Verify BOTH Boot and Root raw prefixes AND match their recorded
        // installed_bytes against original ZIP uncompressed member lengths
        // (`omarchy_asahi.py:2675-2699`), preserving original verification labels.
        for rawRecorded in installedEvidence.populatedPartitions.dropFirst() {
          guard let memberInfo = payloadZIP.memberInfo(at: rawRecorded.population),
            memberInfo.uncompressedSize == rawRecorded.installedBytes
          else {
            throw NativeStage1LiveAdapterError.reconstructionFailed(
              "recorded \(rawRecorded.name) length does not match payload member \(rawRecorded.population)"
            )
          }
          let start = Date()
          let actualHex: String
          do {
            actualHex = try rawPrefixReader.readPrefixSHA256(
              partitionIdentifier: rawRecorded.partitionIdentifier,
              byteCount: rawRecorded.installedBytes
            )
            performanceRecorder?(
              "image_readback",
              Date().timeIntervalSince(start),
              "completed",
              ["partition": rawRecorded.partitionIdentifier, "bytes": rawRecorded.installedBytes]
            )
          } catch {
            performanceRecorder?(
              "image_readback",
              Date().timeIntervalSince(start),
              "failed",
              ["partition": rawRecorded.partitionIdentifier, "bytes": rawRecorded.installedBytes]
            )
            throw error
          }
          guard actualHex.lowercased() == rawRecorded.contentSHA256.lowercased() else {
            throw NativeStage1LiveAdapterError.reconstructionFailed(
              "raw readback digest mismatch for \(rawRecorded.name) (\(rawRecorded.partitionIdentifier))"
            )
          }
        }

        let target = ReconstructedStage3Target(
          systemVolumeIdentifier: installedEvidence.systemVolume,
          systemMountURL: systemMountURL,
          volumeGroupUUID: installedEvidence.apfsVGID,
          recoveryTarget: recoveryTarget
        )
        bodyOutcome = .success(try body(target))
      } catch {
        bodyOutcome = .failure(error)
      }

      switch bodyOutcome {
      case .success(let value):
        try Self.restoreScopedReadWriteMount(
          effectiveScopedMount,
          identifier: installedEvidence.systemVolume,
          inspector: inspector
        )
        if let restoreURL = pendingSystemMountRestoreURL {
          if effectiveDisposition != .alreadyWritable {
            try PendingSystemMountRestorationStore.clear(at: restoreURL, fsyncFile: fsyncFile)
          } else {
            try PendingSystemMountRestorationStore.clearStaleTemporary(
              for: restoreURL, fsyncFile: fsyncFile)
          }
        }
        return value
      case .failure(let primaryError):
        if (try? Self.restoreScopedReadWriteMount(
          effectiveScopedMount,
          identifier: installedEvidence.systemVolume,
          inspector: inspector
        )) != nil,
          let restoreURL = pendingSystemMountRestoreURL
        {
          if effectiveDisposition != .alreadyWritable {
            try? PendingSystemMountRestorationStore.clear(at: restoreURL, fsyncFile: fsyncFile)
          } else {
            try? PendingSystemMountRestorationStore.clearStaleTemporary(
              for: restoreURL, fsyncFile: fsyncFile)
          }
        }
        throw primaryError
      }
    }

    /// Restores a volume whose mount state was elevated by `mountVolumeReadWrite`
    /// and verifies the post-restoration mount state via `diskInfoPlist`, throwing
    /// on unmount/remount errors or state drift instead of silently claiming success.
    public static func restoreScopedReadWriteMount(
      _ scopedMount: ScopedReadWriteMount,
      identifier: String,
      inspector: any Stage3DiskInspecting
    ) throws {
      switch scopedMount.disposition {
      case .alreadyWritable:
        return
      case .newlyMountedWritable:
        try inspector.unmount(identifier: identifier)
        let infoAfter = try inspector.diskInfoPlist(identifier: identifier)
        if let mountPath = infoAfter["MountPoint"] as? String, !mountPath.isEmpty {
          throw NativeStage1LiveAdapterError.mountFailed(
            "volume \(identifier) remained mounted at \(mountPath) after unmount")
        }
      case .remountedWritableFromReadOnly:
        try inspector.unmount(identifier: identifier)
        _ = try inspector.mountPartitionReadOnly(identifier: identifier)
        let infoAfter = try inspector.diskInfoPlist(identifier: identifier)
        guard let mountPath = infoAfter["MountPoint"] as? String, !mountPath.isEmpty else {
          throw NativeStage1LiveAdapterError.mountFailed(
            "volume \(identifier) did not report MountPoint after read-only restoration")
        }
        guard
          let writable = (infoAfter["WritableVolume"] as? Bool)
            ?? (infoAfter["Writable"] as? Bool),
          !writable
        else {
          throw NativeStage1LiveAdapterError.mountFailed(
            "volume \(identifier) did not confirm read-only state after restoration")
        }
      }
    }
  }

  extension UInt64 {
    fileprivate func saturatingSubtract(_ rhs: UInt64) -> UInt64 {
      self > rhs ? (self - rhs) : 0
    }
  }
#endif
