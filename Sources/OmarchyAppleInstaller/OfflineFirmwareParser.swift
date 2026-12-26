#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation

  /// Seam protocol decoupling privileged host firmware acquisition from offline
  /// firmware parsing. Adapter A (`PythonOfflineFirmwareParserAdapter`) invokes
  /// the minimal offline Python worker; Phase 6's Adapter B plugs in a pure
  /// Swift implementation behind this exact interface.
  public protocol OfflineFirmwareParsing: Sendable {
    func parse(
      bundle: AcquiredFirmwareBundle,
      outputDirectory: URL
    ) throws -> ParsedFirmwareArtifacts
  }

  /// One verified artifact emitted across the `OfflineFirmwareParsing` output
  /// contract.
  public struct VerifiedOutputArtifact: Codable, Equatable, Hashable, Sendable {
    public let relativePath: String
    public let sizeBytes: UInt64
    public let sha256: String

    public init(relativePath: String, sizeBytes: UInt64, sha256: String) {
      self.relativePath = relativePath
      self.sizeBytes = sizeBytes
      self.sha256 = sha256
    }
  }

  /// Sanitized non-fatal warning recorded for an optional peripheral failure.
  public struct OfflineFirmwareWarning: Codable, Equatable, Hashable, Sendable {
    public let code: String
    public let message: String

    public init(code: String, message: String) {
      self.code = code
      self.message = message
    }
  }

  /// Complete verified output contract produced by an `OfflineFirmwareParsing`
  /// implementation.
  public struct ParsedFirmwareArtifacts: Equatable, Sendable {
    public let outputDirectoryURL: URL
    public let deviceClass: String
    public let firmwareTar: VerifiedOutputArtifact
    public let firmwareCPIO: VerifiedOutputArtifact
    public let manifestTxt: VerifiedOutputArtifact
    public let optionalASMediaBinary: VerifiedOutputArtifact?
    public let fallbackArchiveTarGz: VerifiedOutputArtifact
    public let manifestEntryCount: Int
    public let warnings: [OfflineFirmwareWarning]
    public let paritySnapshot: FirmwareOutputParitySnapshot
    public let selectedWiFiFromSystem: Bool?

    public init(
      outputDirectoryURL: URL,
      deviceClass: String,
      firmwareTar: VerifiedOutputArtifact,
      firmwareCPIO: VerifiedOutputArtifact,
      manifestTxt: VerifiedOutputArtifact,
      optionalASMediaBinary: VerifiedOutputArtifact?,
      fallbackArchiveTarGz: VerifiedOutputArtifact,
      manifestEntryCount: Int,
      warnings: [OfflineFirmwareWarning],
      paritySnapshot: FirmwareOutputParitySnapshot,
      selectedWiFiFromSystem: Bool? = nil
    ) {
      self.outputDirectoryURL = outputDirectoryURL
      self.deviceClass = deviceClass
      self.firmwareTar = firmwareTar
      self.firmwareCPIO = firmwareCPIO
      self.manifestTxt = manifestTxt
      self.optionalASMediaBinary = optionalASMediaBinary
      self.fallbackArchiveTarGz = fallbackArchiveTarGz
      self.manifestEntryCount = manifestEntryCount
      self.warnings = warnings
      self.paritySnapshot = paritySnapshot
      self.selectedWiFiFromSystem = selectedWiFiFromSystem
    }
  }

  // MARK: - Normalized Parity Extraction & Comparison

  public enum NormalizedManifestEntry: Codable, Equatable, Hashable, Sendable {
    case file(sha256: String)
    case link(target: String)
  }

  public enum NormalizedArchiveEntryKind: String, Codable, Equatable, Hashable, Sendable {
    case regularFile = "file"
    case hardlink = "hardlink"
    case directory = "directory"
  }

  public struct NormalizedTarEntry: Codable, Equatable, Hashable, Sendable {
    public let kind: NormalizedArchiveEntryKind
    public let sha256: String?
    public let linkTarget: String?
    public let sizeBytes: UInt64
    public let mode: UInt32

    public init(
      kind: NormalizedArchiveEntryKind,
      sha256: String?,
      linkTarget: String?,
      sizeBytes: UInt64,
      mode: UInt32
    ) {
      self.kind = kind
      self.sha256 = sha256
      self.linkTarget = linkTarget
      self.sizeBytes = sizeBytes
      self.mode = mode
    }
  }

  public struct NormalizedCPIOEntry: Codable, Equatable, Hashable, Sendable {
    public let isDirectory: Bool
    public let sha256: String?
    public let sizeBytes: UInt64
    public let mode: UInt32
    public let nlink: UInt32
    /// Lexicographically smallest archive path sharing this entry's
    /// `(devmajor, devminor, ino)` hardlink group, allowing exact hardlink
    /// group parity comparison independent of synthetic inode numbering.
    public let hardlinkGroupCanonicalMember: String

    public init(
      isDirectory: Bool,
      sha256: String?,
      sizeBytes: UInt64,
      mode: UInt32,
      nlink: UInt32,
      hardlinkGroupCanonicalMember: String
    ) {
      self.isDirectory = isDirectory
      self.sha256 = sha256
      self.sizeBytes = sizeBytes
      self.mode = mode
      self.nlink = nlink
      self.hardlinkGroupCanonicalMember = hardlinkGroupCanonicalMember
    }
  }

  /// Normalized snapshot of all 5 output contract artifacts for cross-adapter
  /// (Adapter A vs Adapter B) differential parity comparison.
  public struct FirmwareOutputParitySnapshot: Codable, Equatable, Sendable {
    public let manifestEntries: [String: NormalizedManifestEntry]
    public let tarEntries: [String: NormalizedTarEntry]
    public let cpioEntries: [String: NormalizedCPIOEntry]
    public let asmediaSHA256: String?
    public let fallbackArchiveEntries: [String: NormalizedTarEntry]

    public init(
      manifestEntries: [String: NormalizedManifestEntry],
      tarEntries: [String: NormalizedTarEntry],
      cpioEntries: [String: NormalizedCPIOEntry],
      asmediaSHA256: String?,
      fallbackArchiveEntries: [String: NormalizedTarEntry]
    ) {
      self.manifestEntries = manifestEntries
      self.tarEntries = tarEntries
      self.cpioEntries = cpioEntries
      self.asmediaSHA256 = asmediaSHA256
      self.fallbackArchiveEntries = fallbackArchiveEntries
    }
  }

  public enum FirmwareOutputParityDifference: Codable, Equatable, Hashable, Sendable {
    case manifestEntryMismatch(path: String, baseline: String?, candidate: String?)
    case tarEntryMismatch(path: String, detail: String)
    case cpioEntryMismatch(path: String, detail: String)
    case cpioHardlinkGroupMismatch(path: String, baselineGroup: String, candidateGroup: String)
    case cpioNlinkMismatch(path: String, baseline: UInt32, candidate: UInt32)
    case cpioModeMismatch(path: String, baseline: UInt32, candidate: UInt32)
    case asmediaDigestMismatch(baseline: String?, candidate: String?)
    case fallbackArchiveEntryMismatch(path: String, detail: String)
  }

  /// Differential parity report comparing two verified firmware output trees
  /// across inventory, SHA-256 hashes, TAR hardlinks, CPIO hardlink groups,
  /// `nlink` counts, file modes, optional ASMedia binary, and fallback archive.
  public struct FirmwareOutputParityReport: Codable, Equatable, Sendable {
    public let baselineLabel: String
    public let candidateLabel: String
    public let differences: [FirmwareOutputParityDifference]

    public var isExactMatch: Bool {
      differences.isEmpty
    }

    public init(
      baselineLabel: String,
      candidateLabel: String,
      differences: [FirmwareOutputParityDifference]
    ) {
      self.baselineLabel = baselineLabel
      self.candidateLabel = candidateLabel
      self.differences = differences
    }

    public static func compare(
      baseline: FirmwareOutputParitySnapshot,
      baselineLabel: String = "adapter-a",
      candidate: FirmwareOutputParitySnapshot,
      candidateLabel: String = "adapter-b"
    ) -> FirmwareOutputParityReport {
      var diffs: [FirmwareOutputParityDifference] = []

      let allManifestKeys = Set(baseline.manifestEntries.keys).union(candidate.manifestEntries.keys)
        .sorted()
      for key in allManifestKeys {
        let lhs = baseline.manifestEntries[key]
        let rhs = candidate.manifestEntries[key]
        if lhs != rhs {
          diffs.append(
            .manifestEntryMismatch(
              path: key,
              baseline: lhs.map { describeManifestEntry($0) },
              candidate: rhs.map { describeManifestEntry($0) }
            )
          )
        }
      }

      let allTarKeys = Set(baseline.tarEntries.keys).union(candidate.tarEntries.keys).sorted()
      for key in allTarKeys {
        let lhs = baseline.tarEntries[key]
        let rhs = candidate.tarEntries[key]
        if lhs != rhs {
          diffs.append(
            .tarEntryMismatch(
              path: key,
              detail: "baseline=\(String(describing: lhs)) candidate=\(String(describing: rhs))"
            )
          )
        }
      }

      let allCPIOKeys = Set(baseline.cpioEntries.keys).union(candidate.cpioEntries.keys).sorted()
      for key in allCPIOKeys {
        guard let lhs = baseline.cpioEntries[key], let rhs = candidate.cpioEntries[key] else {
          diffs.append(
            .cpioEntryMismatch(
              path: key,
              detail: baseline.cpioEntries[key] == nil
                ? "extra in candidate" : "missing in candidate"
            )
          )
          continue
        }
        if lhs.isDirectory != rhs.isDirectory || lhs.sha256 != rhs.sha256
          || lhs.sizeBytes != rhs.sizeBytes
        {
          diffs.append(
            .cpioEntryMismatch(
              path: key,
              detail: "content or type differs"
            )
          )
        }
        if lhs.hardlinkGroupCanonicalMember != rhs.hardlinkGroupCanonicalMember {
          diffs.append(
            .cpioHardlinkGroupMismatch(
              path: key,
              baselineGroup: lhs.hardlinkGroupCanonicalMember,
              candidateGroup: rhs.hardlinkGroupCanonicalMember
            )
          )
        }
        if lhs.nlink != rhs.nlink {
          diffs.append(.cpioNlinkMismatch(path: key, baseline: lhs.nlink, candidate: rhs.nlink))
        }
        if lhs.mode != rhs.mode {
          diffs.append(.cpioModeMismatch(path: key, baseline: lhs.mode, candidate: rhs.mode))
        }
      }

      if baseline.asmediaSHA256 != candidate.asmediaSHA256 {
        diffs.append(
          .asmediaDigestMismatch(
            baseline: baseline.asmediaSHA256,
            candidate: candidate.asmediaSHA256
          )
        )
      }

      let allFallbackKeys = Set(baseline.fallbackArchiveEntries.keys)
        .union(candidate.fallbackArchiveEntries.keys)
        .sorted()
      for key in allFallbackKeys {
        let lhs = baseline.fallbackArchiveEntries[key]
        let rhs = candidate.fallbackArchiveEntries[key]
        if lhs != rhs {
          diffs.append(
            .fallbackArchiveEntryMismatch(
              path: key,
              detail: "baseline=\(String(describing: lhs)) candidate=\(String(describing: rhs))"
            )
          )
        }
      }

      return FirmwareOutputParityReport(
        baselineLabel: baselineLabel,
        candidateLabel: candidateLabel,
        differences: diffs
      )
    }

    public static func compare(
      baselineOutputDirectory: URL,
      baselineLabel: String = "adapter-a",
      candidateOutputDirectory: URL,
      candidateLabel: String = "adapter-b",
      expectedOwner: uid_t = geteuid()
    ) throws -> FirmwareOutputParityReport {
      let lhs = try FirmwareOutputContractVerifier.verify(
        outputDirectory: baselineOutputDirectory,
        expectedOwner: expectedOwner
      )
      let rhs = try FirmwareOutputContractVerifier.verify(
        outputDirectory: candidateOutputDirectory,
        expectedOwner: expectedOwner
      )
      return compare(
        baseline: lhs.paritySnapshot,
        baselineLabel: baselineLabel,
        candidate: rhs.paritySnapshot,
        candidateLabel: candidateLabel
      )
    }

    private static func describeManifestEntry(_ entry: NormalizedManifestEntry) -> String {
      switch entry {
      case .file(let sha):
        return "FILE \(sha)"
      case .link(let target):
        return "LINK \(target)"
      }
    }
  }

  // MARK: - Output Contract Verifier

  public enum FirmwareOutputContractError: Error, Equatable, Sendable {
    case unsafeOutputDirectory(String)
    case unexpectedOutputEntry(String)
    case missingRequiredArtifact(String)
    case invalidArtifactFile(String)
    case invalidTarArchive(String)
    case unsafeTarMember(String)
    case brokenTarHardlink(member: String, target: String)
    case invalidCPIOArchive(String)
    case cpioHardlinkInvariantViolation(String)
    case cpioManifestMismatch
    case invalidManifestLine(String)
    case manifestCrossCheckMismatch(String)
    case asmediaMismatch(String)
    case invalidGzipStream(String)
    case gzipDecompressionLimitExceeded(UInt64)
    case forbiddenKeyInOutputArchive(String)
  }

  public struct VerifiedFirmwareOutputContract: Equatable, Sendable {
    public let firmwareTar: VerifiedOutputArtifact
    public let firmwareCPIO: VerifiedOutputArtifact
    public let manifestTxt: VerifiedOutputArtifact
    public let optionalASMediaBinary: VerifiedOutputArtifact?
    public let fallbackArchiveTarGz: VerifiedOutputArtifact
    public let manifestEntryCount: Int
    public let paritySnapshot: FirmwareOutputParitySnapshot
  }

  /// Verifies all 5 output contract artifacts inside a clean private `0700`
  /// output directory using descriptor-relative `O_NOFOLLOW | O_NONBLOCK`,
  /// strict USTAR/PAX tar verification, strict SVR4 newc (`070701`) CPIO
  /// verification, exact 1-to-1 manifest cross-checking, ASMedia cross-checking,
  /// and bounded RFC 1952 gzip + tar verification for `asahi/all_firmware.tar.gz`.
  public enum FirmwareOutputContractVerifier {
    /// Per-artifact ceilings aligned 1:1 with downstream consumers
    /// (`BootAndRecoveryStager` and macOS 13 `RecoveryInstallData`):
    /// `vendorfw/firmware.{tar,cpio}` <= 256 MiB, `vendorfw/manifest.txt` <= 1 MiB,
    /// `vendorfw/u-boot/asmedia/asm2214a-apple.bin` <= 16 MiB, and
    /// `asahi/all_firmware.tar.gz` <= 512 MiB.
    public static let defaultMaxVendorArchiveBytes: UInt64 = 256 * 1_024 * 1_024
    public static let defaultMaxManifestTxtBytes: UInt64 = 1 * 1_024 * 1_024
    public static let defaultMaxASMediaBytes: UInt64 = 16 * 1_024 * 1_024
    public static let defaultMaxFallbackArchiveBytes: UInt64 = 512 * 1_024 * 1_024
    public static let defaultMaxArtifactBytes: UInt64 = defaultMaxFallbackArchiveBytes
    public static let defaultMaxFallbackDecompressedBytes: UInt64 = 512 * 1_024 * 1_024
    static let asmediaManifestKey = "asmedia/asm2214a-apple.bin"
    static let asmediaOutputRelativePath = "vendorfw/u-boot/asmedia/asm2214a-apple.bin"

    public static func verify(
      outputDirectory: URL,
      expectedOwner: uid_t = geteuid(),
      maxArtifactBytes: UInt64 = defaultMaxArtifactBytes,
      maxFallbackDecompressedBytes: UInt64 = defaultMaxFallbackDecompressedBytes
    ) throws -> VerifiedFirmwareOutputContract {
      let canonicalDir: URL
      do {
        canonicalDir = try FirmwareBundlePOSIX.validateNoSymlinkAncestors(
          for: outputDirectory,
          leafMustExist: true
        )
      } catch {
        throw FirmwareOutputContractError.unsafeOutputDirectory(outputDirectory.path)
      }

      let rootFD: Int32
      do {
        rootFD = try FirmwareBundlePOSIX.openValidatedPrivateDirectory(
          at: canonicalDir,
          expectedOwner: expectedOwner
        )
      } catch {
        throw FirmwareOutputContractError.unsafeOutputDirectory(canonicalDir.path)
      }
      defer { Darwin.close(rootFD) }

      var rootStat = stat()
      guard fstat(rootFD, &rootStat) == 0 else {
        throw FirmwareOutputContractError.unsafeOutputDirectory(canonicalDir.path)
      }
      let rootDev = rootStat.st_dev

      // Top-level output directory must contain ONLY `vendorfw` and `asahi`.
      let topChildren = try listDirectoryNames(fd: rootFD, label: ".")
      guard Set(topChildren) == Set(["vendorfw", "asahi"]) else {
        let unexpected = Set(topChildren).subtracting(["vendorfw", "asahi"]).sorted()
        if let first = unexpected.first {
          throw FirmwareOutputContractError.unexpectedOutputEntry(first)
        }
        let missing =
          Set(["vendorfw", "asahi"]).subtracting(topChildren).sorted().first ?? "vendorfw"
        throw FirmwareOutputContractError.missingRequiredArtifact(missing)
      }

      let vendorfwFD = try openPrivateChildDir(
        parentFD: rootFD,
        name: "vendorfw",
        expectedOwner: expectedOwner,
        expectedDev: rootDev,
        label: "vendorfw"
      )
      defer { Darwin.close(vendorfwFD) }

      let asahiFD = try openPrivateChildDir(
        parentFD: rootFD,
        name: "asahi",
        expectedOwner: expectedOwner,
        expectedDev: rootDev,
        label: "asahi"
      )
      defer { Darwin.close(asahiFD) }

      // Check vendorfw contents strictly.
      let vendorChildren = Set(try listDirectoryNames(fd: vendorfwFD, label: "vendorfw"))
      let allowedVendorChildren: Set<String> = [
        "firmware.tar",
        "firmware.cpio",
        "manifest.txt",
        "u-boot",
      ]
      if let extra = vendorChildren.subtracting(allowedVendorChildren).sorted().first {
        throw FirmwareOutputContractError.unexpectedOutputEntry("vendorfw/\(extra)")
      }

      let vendorArchiveLimit = min(maxArtifactBytes, defaultMaxVendorArchiveBytes)
      let manifestTxtLimit = min(maxArtifactBytes, defaultMaxManifestTxtBytes)
      let asmediaLimit = min(maxArtifactBytes, defaultMaxASMediaBytes)
      let fallbackArchiveLimit = min(maxArtifactBytes, defaultMaxFallbackArchiveBytes)

      let (tarData, tarArtifact) = try readVerifiedOutputFile(
        dirFD: vendorfwFD,
        name: "firmware.tar",
        relativePath: "vendorfw/firmware.tar",
        expectedOwner: expectedOwner,
        expectedDev: rootDev,
        maxBytes: vendorArchiveLimit
      )
      let (cpioData, cpioArtifact) = try readVerifiedOutputFile(
        dirFD: vendorfwFD,
        name: "firmware.cpio",
        relativePath: "vendorfw/firmware.cpio",
        expectedOwner: expectedOwner,
        expectedDev: rootDev,
        maxBytes: vendorArchiveLimit
      )
      let (manifestData, manifestArtifact) = try readVerifiedOutputFile(
        dirFD: vendorfwFD,
        name: "manifest.txt",
        relativePath: "vendorfw/manifest.txt",
        expectedOwner: expectedOwner,
        expectedDev: rootDev,
        maxBytes: manifestTxtLimit
      )

      var optionalASMediaArtifact: VerifiedOutputArtifact?
      if vendorChildren.contains("u-boot") {
        let ubootFD = try openPrivateChildDir(
          parentFD: vendorfwFD,
          name: "u-boot",
          expectedOwner: expectedOwner,
          expectedDev: rootDev,
          label: "vendorfw/u-boot"
        )
        defer { Darwin.close(ubootFD) }
        let ubootChildren = Set(try listDirectoryNames(fd: ubootFD, label: "vendorfw/u-boot"))
        guard ubootChildren == Set(["asmedia"]) else {
          throw FirmwareOutputContractError.unexpectedOutputEntry("vendorfw/u-boot")
        }
        let asmediaFD = try openPrivateChildDir(
          parentFD: ubootFD,
          name: "asmedia",
          expectedOwner: expectedOwner,
          expectedDev: rootDev,
          label: "vendorfw/u-boot/asmedia"
        )
        defer { Darwin.close(asmediaFD) }
        let asmediaChildren = Set(
          try listDirectoryNames(fd: asmediaFD, label: "vendorfw/u-boot/asmedia")
        )
        guard asmediaChildren == Set(["asm2214a-apple.bin"]) else {
          throw FirmwareOutputContractError.unexpectedOutputEntry("vendorfw/u-boot/asmedia")
        }
        let (_, asmArtifact) = try readVerifiedOutputFile(
          dirFD: asmediaFD,
          name: "asm2214a-apple.bin",
          relativePath: asmediaOutputRelativePath,
          expectedOwner: expectedOwner,
          expectedDev: rootDev,
          maxBytes: asmediaLimit
        )
        optionalASMediaArtifact = asmArtifact
      }

      // Check asahi contents strictly.
      let asahiChildren = Set(try listDirectoryNames(fd: asahiFD, label: "asahi"))
      guard asahiChildren == Set(["all_firmware.tar.gz"]) else {
        if let extra = asahiChildren.subtracting(["all_firmware.tar.gz"]).sorted().first {
          throw FirmwareOutputContractError.unexpectedOutputEntry("asahi/\(extra)")
        }
        throw FirmwareOutputContractError.missingRequiredArtifact("asahi/all_firmware.tar.gz")
      }
      let (fallbackGzData, fallbackArtifact) = try readVerifiedOutputFile(
        dirFD: asahiFD,
        name: "all_firmware.tar.gz",
        relativePath: "asahi/all_firmware.tar.gz",
        expectedOwner: expectedOwner,
        expectedDev: rootDev,
        maxBytes: fallbackArchiveLimit
      )

      // Parse & cross-check all 5 artifacts in memory from pinned FD reads.
      let manifestEntries = try parseManifestTxt(manifestData)
      let tarEntries = try parseAndValidateTar(
        tarData,
        label: "vendorfw/firmware.tar",
        requireRegularFiles: true
      )
      let (cpioEntries, cpioEmbeddedManifest) = try parseAndValidateCPIO(cpioData)
      try crossCheckFirmwareArchives(
        manifestData: manifestData,
        manifestEntries: manifestEntries,
        tarEntries: tarEntries,
        cpioEntries: cpioEntries,
        cpioEmbeddedManifest: cpioEmbeddedManifest,
        optionalASMediaSHA256: optionalASMediaArtifact?.sha256
      )

      let fallbackTarData = try gunzipVerified(
        fallbackGzData,
        maxDecompressedBytes: maxFallbackDecompressedBytes
      )
      let fallbackEntries = try parseAndValidateTar(
        fallbackTarData,
        label: "asahi/all_firmware.tar.gz",
        requireRegularFiles: true
      )

      let snapshot = FirmwareOutputParitySnapshot(
        manifestEntries: manifestEntries,
        tarEntries: tarEntries,
        cpioEntries: cpioEntries,
        asmediaSHA256: optionalASMediaArtifact?.sha256,
        fallbackArchiveEntries: fallbackEntries
      )
      return VerifiedFirmwareOutputContract(
        firmwareTar: tarArtifact,
        firmwareCPIO: cpioArtifact,
        manifestTxt: manifestArtifact,
        optionalASMediaBinary: optionalASMediaArtifact,
        fallbackArchiveTarGz: fallbackArtifact,
        manifestEntryCount: manifestEntries.count,
        paritySnapshot: snapshot
      )
    }

    // MARK: - Manifest Parsing

    static func parseManifestTxt(_ data: Data) throws -> [String: NormalizedManifestEntry] {
      guard !data.isEmpty else {
        throw FirmwareOutputContractError.invalidManifestLine("manifest.txt is empty")
      }
      guard let text = String(data: data, encoding: .utf8) else {
        throw FirmwareOutputContractError.invalidManifestLine("manifest.txt is not valid UTF-8")
      }
      var entries: [String: NormalizedManifestEntry] = [:]
      let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
      // Allow a single trailing newline; reject embedded blank lines.
      let effectiveLines = lines.last == "" ? Array(lines.dropLast()) : Array(lines)
      guard !effectiveLines.isEmpty else {
        throw FirmwareOutputContractError.invalidManifestLine("manifest.txt has no entries")
      }
      for rawLine in effectiveLines {
        let line = String(rawLine)
        guard !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
          throw FirmwareOutputContractError.invalidManifestLine("blank line in manifest.txt")
        }
        let parts = line.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        if parts.count == 4 && parts[0] == "FILE" && parts[2] == "SHA256" {
          let name = try normalizeArchivePath(parts[1], label: "manifest.txt")
          if FirmwareAcquisitionManifest.isForbiddenKeyPath(name) {
            throw FirmwareOutputContractError.forbiddenKeyInOutputArchive(name)
          }
          let digest = parts[3]
          guard FirmwareAcquisitionManifest.isLowercaseSHA256Hex(digest) else {
            throw FirmwareOutputContractError.invalidManifestLine("bad digest for \(name)")
          }
          guard entries[name] == nil else {
            throw FirmwareOutputContractError.invalidManifestLine("duplicate entry \(name)")
          }
          entries[name] = .file(sha256: digest)
        } else if parts.count == 3 && parts[0] == "LINK" {
          let name = try normalizeArchivePath(parts[1], label: "manifest.txt")
          let target = try normalizeArchivePath(parts[2], label: "manifest.txt")
          if FirmwareAcquisitionManifest.isForbiddenKeyPath(name)
            || FirmwareAcquisitionManifest.isForbiddenKeyPath(target)
          {
            throw FirmwareOutputContractError.forbiddenKeyInOutputArchive(name)
          }
          guard entries[name] == nil else {
            throw FirmwareOutputContractError.invalidManifestLine("duplicate entry \(name)")
          }
          entries[name] = .link(target: target)
        } else {
          throw FirmwareOutputContractError.invalidManifestLine(line)
        }
      }
      return entries
    }

    // MARK: - Strict USTAR / PAX / GNU TAR Verifier

    static func parseAndValidateTar(
      _ data: Data,
      label: String,
      requireRegularFiles: Bool
    ) throws -> [String: NormalizedTarEntry] {
      guard !data.isEmpty, data.count % 512 == 0 else {
        throw FirmwareOutputContractError.invalidTarArchive("\(label) is empty or misaligned")
      }
      let bytes = [UInt8](data)
      var offset = 0
      var entries: [String: NormalizedTarEntry] = [:]
      var regularFiles: Set<String> = []
      var globalPAX: [String: String] = [:]
      var nextPAX: [String: String] = [:]
      var hasPendingPAX = false
      var nextGNULongName: String?
      var nextGNULongLink: String?
      var zeroBlockCount = 0

      while offset < bytes.count {
        let block = bytes[offset..<(offset + 512)]
        if block.allSatisfy({ $0 == 0 }) {
          zeroBlockCount += 1
          offset += 512
          if zeroBlockCount >= 2 {
            // Remaining bytes after two zero blocks must also be zero padding only.
            while offset < bytes.count {
              if bytes[offset] != 0 {
                throw FirmwareOutputContractError.invalidTarArchive(
                  "\(label) has trailing non-zero bytes after end-of-archive"
                )
              }
              offset += 1
            }
            break
          }
          continue
        }
        guard zeroBlockCount == 0 else {
          throw FirmwareOutputContractError.invalidTarArchive(
            "\(label) has unexpected data after a zero block"
          )
        }

        // Verify header checksum (unsigned or signed).
        guard let storedChecksum = parseTarOctal(bytes[(offset + 148)..<(offset + 156)]) else {
          throw FirmwareOutputContractError.invalidTarArchive("\(label) has malformed checksum")
        }
        var unsignedSum: UInt64 = 0
        var signedSum: Int64 = 0
        for idx in 0..<512 {
          let b: UInt8 = (148..<156).contains(idx) ? 0x20 : bytes[offset + idx]
          unsignedSum += UInt64(b)
          signedSum += Int64(Int8(bitPattern: b))
        }
        if storedChecksum != unsignedSum && Int64(bitPattern: storedChecksum) != signedSum {
          throw FirmwareOutputContractError.invalidTarArchive("\(label) header checksum mismatch")
        }

        let typeFlag = bytes[offset + 156]
        let rawMode = parseTarNumeric(bytes[(offset + 100)..<(offset + 108)])
        let rawSize = parseTarNumeric(bytes[(offset + 124)..<(offset + 136)])
        guard let mode64 = rawMode, let headerSize = rawSize else {
          throw FirmwareOutputContractError.invalidTarArchive(
            "\(label) has malformed numeric field")
        }

        var mergedPAX = globalPAX
        for (k, v) in nextPAX { mergedPAX[k] = v }

        let size: UInt64
        if let paxSizeStr = mergedPAX["size"], typeFlag != 0x78 && typeFlag != 0x67 {
          guard let parsed = UInt64(paxSizeStr) else {
            throw FirmwareOutputContractError.invalidTarArchive("\(label) has invalid PAX size")
          }
          size = parsed
        } else {
          size = headerSize
        }

        offset += 512
        let remainingAfterHeader = UInt64(bytes.count - offset)
        guard size <= remainingAfterHeader else {
          throw FirmwareOutputContractError.invalidTarArchive(
            "\(label) entry exceeds archive bounds")
        }
        let remainder = size % 512
        let padding: UInt64 = remainder == 0 ? 0 : (512 - remainder)
        let (paddedSize, paddedOverflow) = size.addingReportingOverflow(padding)
        guard !paddedOverflow, paddedSize <= remainingAfterHeader else {
          throw FirmwareOutputContractError.invalidTarArchive(
            "\(label) entry exceeds archive bounds")
        }
        let payloadStart = offset
        let payloadEnd = offset + Int(size)
        offset += Int(paddedSize)

        // PAX extended header ('x') or global PAX header ('g')
        if typeFlag == 0x78 || typeFlag == 0x67 {
          let paxAttrs = try parsePAXRecords(
            Array(bytes[payloadStart..<payloadEnd]),
            label: label
          )
          if typeFlag == 0x78 {
            nextPAX = paxAttrs
            hasPendingPAX = true
          } else {
            for (k, v) in paxAttrs { globalPAX[k] = v }
          }
          continue
        }

        // GNU long name ('L') or long link ('K')
        if typeFlag == 0x4C || typeFlag == 0x4B {
          var rawSlice = Array(bytes[payloadStart..<payloadEnd])
          if rawSlice.last == 0 { rawSlice.removeLast() }
          guard let str = String(bytes: rawSlice, encoding: .utf8) else {
            throw FirmwareOutputContractError.invalidTarArchive(
              "\(label) has non-UTF8 GNU long header"
            )
          }
          if typeFlag == 0x4C {
            nextGNULongName = str
          } else {
            nextGNULongLink = str
          }
          continue
        }

        // Consume pending extended attributes for this entry.
        defer {
          nextPAX = [:]
          hasPendingPAX = false
          nextGNULongName = nil
          nextGNULongLink = nil
        }

        let headerBlockOffset = payloadStart - 512
        let rawName: String
        if let paxPath = mergedPAX["path"] {
          rawName = paxPath
        } else if let gnuName = nextGNULongName {
          rawName = gnuName
        } else {
          let namePart = extractTarString(
            bytes[(headerBlockOffset + 0)..<(headerBlockOffset + 100)])
          let prefixPart = extractTarString(
            bytes[(headerBlockOffset + 345)..<(headerBlockOffset + 500)]
          )
          rawName = prefixPart.isEmpty ? namePart : "\(prefixPart)/\(namePart)"
        }

        let rawLinkName: String
        if let paxLink = mergedPAX["linkpath"] {
          rawLinkName = paxLink
        } else if let gnuLink = nextGNULongLink {
          rawLinkName = gnuLink
        } else {
          rawLinkName = extractTarString(
            bytes[(headerBlockOffset + 157)..<(headerBlockOffset + 257)]
          )
        }

        let normalizedName = try normalizeArchivePath(rawName, label: label)
        if FirmwareAcquisitionManifest.isForbiddenKeyPath(normalizedName) {
          throw FirmwareOutputContractError.forbiddenKeyInOutputArchive(normalizedName)
        }
        let permMode = UInt32(mode64 & 0o7777)

        guard entries[normalizedName] == nil else {
          throw FirmwareOutputContractError.invalidTarArchive(
            "\(label) contains duplicate entry \(normalizedName)"
          )
        }

        if typeFlag == 0x35 {  // '5' directory
          guard size == 0 else {
            throw FirmwareOutputContractError.invalidTarArchive(
              "\(label) directory \(normalizedName) has non-zero size"
            )
          }
          entries[normalizedName] = NormalizedTarEntry(
            kind: .directory,
            sha256: nil,
            linkTarget: nil,
            sizeBytes: 0,
            mode: permMode
          )
          continue
        }

        if typeFlag == 0x30 || typeFlag == 0x00 {  // '0' or '\0' regular file
          let payloadData = Data(bytes[payloadStart..<payloadEnd])
          let digest = SHA256.hash(data: payloadData).map { String(format: "%02x", $0) }.joined()
          entries[normalizedName] = NormalizedTarEntry(
            kind: .regularFile,
            sha256: digest,
            linkTarget: nil,
            sizeBytes: size,
            mode: permMode
          )
          regularFiles.insert(normalizedName)
        } else if typeFlag == 0x31 {  // '1' hardlink
          guard size == 0 else {
            throw FirmwareOutputContractError.invalidTarArchive(
              "\(label) hardlink \(normalizedName) has non-zero size"
            )
          }
          let target = try normalizeArchivePath(rawLinkName, label: label)
          guard regularFiles.contains(target) else {
            throw FirmwareOutputContractError.brokenTarHardlink(
              member: normalizedName,
              target: target
            )
          }
          entries[normalizedName] = NormalizedTarEntry(
            kind: .hardlink,
            sha256: nil,
            linkTarget: target,
            sizeBytes: 0,
            mode: permMode
          )
        } else {
          // Explicitly rejects symlinks ('2'), char/block devices ('3'/'4'), FIFOs ('6'), etc.
          throw FirmwareOutputContractError.unsafeTarMember(
            "\(label): unsupported typeflag \(typeFlag) for \(normalizedName)"
          )
        }
      }

      guard zeroBlockCount >= 2 else {
        throw FirmwareOutputContractError.invalidTarArchive(
          "\(label) is truncated (missing end-of-archive zero blocks)"
        )
      }
      guard !hasPendingPAX, nextPAX.isEmpty, nextGNULongName == nil, nextGNULongLink == nil else {
        throw FirmwareOutputContractError.invalidTarArchive(
          "\(label) has trailing unconsumed PAX or GNU extended header"
        )
      }
      if requireRegularFiles && regularFiles.isEmpty {
        throw FirmwareOutputContractError.invalidTarArchive("\(label) contains no regular files")
      }
      return entries
    }

    private static func parsePAXRecords(_ bytes: [UInt8], label: String) throws -> [String: String]
    {
      var attrs: [String: String] = [:]
      var cursor = 0
      while cursor < bytes.count {
        guard let spaceIdx = bytes[cursor...].firstIndex(of: 0x20) else {
          throw FirmwareOutputContractError.invalidTarArchive("\(label) malformed PAX record")
        }
        guard let lenStr = String(bytes: bytes[cursor..<spaceIdx], encoding: .ascii),
          let recLen = Int(lenStr),
          recLen > (spaceIdx - cursor + 2),
          recLen <= bytes.count - cursor,
          bytes[cursor + recLen - 1] == 0x0A
        else {
          throw FirmwareOutputContractError.invalidTarArchive("\(label) invalid PAX length")
        }
        let body = bytes[(spaceIdx + 1)..<(cursor + recLen - 1)]
        guard let eqIdx = body.firstIndex(of: 0x3D),
          let key = String(bytes: body[body.startIndex..<eqIdx], encoding: .utf8),
          let value = String(bytes: body[body.index(after: eqIdx)..<body.endIndex], encoding: .utf8)
        else {
          throw FirmwareOutputContractError.invalidTarArchive("\(label) invalid PAX key=value")
        }
        attrs[key] = value
        cursor += recLen
      }
      return attrs
    }

    private static func parseTarOctal(_ slice: ArraySlice<UInt8>) -> UInt64? {
      var trimmed = slice
      while let first = trimmed.first, first == 0x20 || first == 0x00 {
        trimmed = trimmed.dropFirst()
      }
      while let last = trimmed.last, last == 0x20 || last == 0x00 {
        trimmed = trimmed.dropLast()
      }
      if trimmed.isEmpty { return 0 }
      var value: UInt64 = 0
      for b in trimmed {
        guard b >= 0x30 && b <= 0x37 else { return nil }
        let (shifted, ov1) = value.multipliedReportingOverflow(by: 8)
        let (added, ov2) = shifted.addingReportingOverflow(UInt64(b - 0x30))
        if ov1 || ov2 { return nil }
        value = added
      }
      return value
    }

    private static func parseTarNumeric(_ slice: ArraySlice<UInt8>) -> UInt64? {
      guard let first = slice.first else { return nil }
      if first & 0x80 != 0 {
        // GNU base-256 unsigned encoding
        var value: UInt64 = UInt64(first & 0x7F)
        for b in slice.dropFirst() {
          let (shifted, ov) = value.multipliedReportingOverflow(by: 256)
          if ov { return nil }
          value = shifted | UInt64(b)
        }
        return value
      }
      return parseTarOctal(slice)
    }

    private static func extractTarString(_ slice: ArraySlice<UInt8>) -> String {
      let end = slice.firstIndex(of: 0) ?? slice.endIndex
      return String(decoding: slice[slice.startIndex..<end], as: UTF8.self)
    }

    // MARK: - Strict SVR4 Newc (070701) CPIO Verifier

    private struct RawCPIOEntry {
      let name: String
      let devmajor: UInt32
      let devminor: UInt32
      let inode: UInt32
      let mode: UInt32
      let nlink: UInt32
      let size: UInt64
      let sha256: String?
    }

    private struct CPIOInodeKey: Hashable {
      let devmajor: UInt32
      let devminor: UInt32
      let inode: UInt32
    }

    static func parseAndValidateCPIO(
      _ data: Data
    ) throws -> ([String: NormalizedCPIOEntry], Data?) {
      let bytes = [UInt8](data)
      let total = bytes.count
      let magic: [UInt8] = Array("070701".utf8)
      var offset = 0
      var sawTrailer = false
      var rawEntries: [RawCPIOEntry] = []
      var seenNames: Set<String> = []
      var byInode: [CPIOInodeKey: [RawCPIOEntry]] = [:]
      var embeddedManifest: Data?

      while offset < total {
        let pad = (4 - (offset & 3)) & 3
        guard offset + pad + 110 <= total else {
          throw FirmwareOutputContractError.invalidCPIOArchive("truncated CPIO header")
        }
        for idx in offset..<(offset + pad) where bytes[idx] != 0 {
          throw FirmwareOutputContractError.invalidCPIOArchive("non-zero CPIO header alignment pad")
        }
        let aligned = offset + pad
        guard Array(bytes[aligned..<(aligned + 6)]) == magic else {
          throw FirmwareOutputContractError.invalidCPIOArchive("invalid CPIO newc magic")
        }
        var fields: [UInt32] = []
        fields.reserveCapacity(13)
        for fieldIdx in 0..<13 {
          let start = aligned + 6 + fieldIdx * 8
          guard let val = parseHex8(bytes[start..<(start + 8)]) else {
            throw FirmwareOutputContractError.invalidCPIOArchive("malformed CPIO hex field")
          }
          fields.append(val)
        }
        let inode = fields[0]
        let mode = fields[1]
        let nlink = fields[4]
        let filesize = UInt64(fields[6])
        let devmajor = fields[7]
        let devminor = fields[8]
        let rawNameSize = UInt64(fields[11])

        guard rawNameSize > 0 else {
          throw FirmwareOutputContractError.invalidCPIOArchive("CPIO entry has zero namesize")
        }
        let nameStart = aligned + 110
        guard rawNameSize <= UInt64(total - nameStart) else {
          throw FirmwareOutputContractError.invalidCPIOArchive("truncated CPIO entry name")
        }
        let nameEnd = nameStart + Int(rawNameSize)
        guard bytes[nameEnd - 1] == 0 else {
          throw FirmwareOutputContractError.invalidCPIOArchive(
            "missing NUL terminator in CPIO name")
        }
        let nameBytes = bytes[nameStart..<(nameEnd - 1)]
        guard !nameBytes.contains(0), nameBytes.allSatisfy({ $0 < 0x80 }) else {
          throw FirmwareOutputContractError.invalidCPIOArchive("invalid ASCII/NUL in CPIO name")
        }
        let rawName = String(decoding: nameBytes, as: UTF8.self)

        let namePad = (4 - (nameEnd & 3)) & 3
        let dataStart = nameEnd + namePad
        guard dataStart <= total else {
          throw FirmwareOutputContractError.invalidCPIOArchive("truncated CPIO name padding")
        }
        for idx in nameEnd..<dataStart where bytes[idx] != 0 {
          throw FirmwareOutputContractError.invalidCPIOArchive("non-zero CPIO name padding")
        }
        guard filesize <= UInt64(total - dataStart) else {
          throw FirmwareOutputContractError.invalidCPIOArchive("CPIO payload exceeds archive")
        }
        let dataEnd = dataStart + Int(filesize)
        guard dataEnd > offset else {
          throw FirmwareOutputContractError.invalidCPIOArchive("CPIO offset did not advance")
        }

        if rawName == "TRAILER!!!" {
          guard filesize == 0 else {
            throw FirmwareOutputContractError.invalidCPIOArchive(
              "CPIO TRAILER!!! must have zero size"
            )
          }
          sawTrailer = true
          offset = dataEnd
          break
        }

        let normalized = try normalizeArchivePath(rawName, label: "firmware.cpio")
        if FirmwareAcquisitionManifest.isForbiddenKeyPath(normalized) {
          throw FirmwareOutputContractError.forbiddenKeyInOutputArchive(normalized)
        }
        guard seenNames.insert(normalized).inserted else {
          throw FirmwareOutputContractError.invalidCPIOArchive("duplicate CPIO entry \(normalized)")
        }

        let fmt = mode & UInt32(S_IFMT)
        guard fmt == UInt32(S_IFREG) || fmt == UInt32(S_IFDIR) else {
          throw FirmwareOutputContractError.invalidCPIOArchive(
            "unsupported CPIO file type for \(normalized)"
          )
        }
        if fmt == UInt32(S_IFDIR) {
          guard normalized == "vendorfw" || normalized.hasPrefix("vendorfw/") else {
            throw FirmwareOutputContractError.invalidCPIOArchive(
              "CPIO directory outside vendorfw/: \(normalized)"
            )
          }
        } else {
          guard normalized.hasPrefix("vendorfw/") else {
            throw FirmwareOutputContractError.invalidCPIOArchive(
              "CPIO regular file outside vendorfw/: \(normalized)"
            )
          }
        }
        guard nlink >= 1 else {
          throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
            "invalid nlink=0 for \(normalized)"
          )
        }

        let payload = Data(bytes[dataStart..<dataEnd])
        let digest: String?
        if fmt == UInt32(S_IFREG) {
          digest = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
        } else {
          guard filesize == 0 else {
            throw FirmwareOutputContractError.invalidCPIOArchive(
              "CPIO directory \(normalized) has non-zero payload"
            )
          }
          digest = nil
        }

        if normalized == "vendorfw/.vendorfw.manifest" {
          guard fmt == UInt32(S_IFREG), nlink == 1 else {
            throw FirmwareOutputContractError.invalidCPIOArchive(
              "vendorfw/.vendorfw.manifest must be a regular non-hardlinked file"
            )
          }
          embeddedManifest = payload
        }

        let entry = RawCPIOEntry(
          name: normalized,
          devmajor: devmajor,
          devminor: devminor,
          inode: inode,
          mode: mode,
          nlink: nlink,
          size: filesize,
          sha256: digest
        )
        rawEntries.append(entry)
        byInode[CPIOInodeKey(devmajor: devmajor, devminor: devminor, inode: inode), default: []]
          .append(entry)
        offset = dataEnd
      }

      guard sawTrailer, !rawEntries.isEmpty else {
        throw FirmwareOutputContractError.invalidCPIOArchive(
          "CPIO archive is empty or missing TRAILER!!!"
        )
      }

      let trailingCount = total - offset
      if trailingCount >= 512 || bytes[offset..<total].contains(where: { $0 != 0 }) {
        throw FirmwareOutputContractError.invalidCPIOArchive(
          "unexpected trailing bytes after CPIO TRAILER!!!"
        )
      }

      // Every nested CPIO entry must have all ancestor directories present as S_IFDIR entries.
      let cpioDirectories = Set(
        rawEntries
          .filter { ($0.mode & UInt32(S_IFMT)) == UInt32(S_IFDIR) }
          .map(\.name)
      )
      for entry in rawEntries {
        let components = entry.name.split(separator: "/").map(String.init)
        if components.count > 1 {
          var prefix = components[0]
          for idx in 0..<(components.count - 1) {
            if idx > 0 {
              prefix += "/\(components[idx])"
            }
            guard cpioDirectories.contains(prefix) else {
              throw FirmwareOutputContractError.invalidCPIOArchive(
                "CPIO entry \(entry.name) is missing parent directory \(prefix)"
              )
            }
          }
        }
      }

      // Validate hardlink groups & build normalized output map.
      var normalizedMap: [String: NormalizedCPIOEntry] = [:]
      for (inodeKey, group) in byInode {
        let nlinks = Set(group.map(\.nlink))
        guard nlinks.count == 1, let declaredNlink = nlinks.first else {
          throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
            "inconsistent nlink values for inode \(inodeKey.inode)"
          )
        }
        let fullModes = Set(group.map(\.mode))
        guard fullModes.count == 1, let sharedMode = fullModes.first else {
          throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
            "inconsistent modes sharing inode \(inodeKey.inode)"
          )
        }
        let fmt = sharedMode & UInt32(S_IFMT)
        let canonicalMember = group.map(\.name).sorted().first ?? group[0].name
        if fmt == UInt32(S_IFREG) {
          guard Int(declaredNlink) == group.count else {
            throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
              "nlink \(declaredNlink) disagrees with group size \(group.count) for \(canonicalMember)"
            )
          }
          // Accept both upstream asahi_firmware/cpio.py (data on first link) and
          // standard SVR4 newc cpio (data on last link), enforcing that at most
          // one link in any hardlink group carries non-zero payload.
          let dataBearing = group.filter { $0.size > 0 }
          guard dataBearing.count <= 1 else {
            throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
              "multiple CPIO hardlink entries carry payload for \(canonicalMember)"
            )
          }
          let primary = dataBearing.first ?? group[0]
          let canonicalSHA = primary.sha256
          let canonicalSize = primary.size
          for member in group {
            normalizedMap[member.name] = NormalizedCPIOEntry(
              isDirectory: false,
              sha256: canonicalSHA,
              sizeBytes: canonicalSize,
              mode: member.mode,
              nlink: member.nlink,
              hardlinkGroupCanonicalMember: canonicalMember
            )
          }
        } else {
          guard group.count == 1 else {
            throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
              "multiple directories share inode \(inodeKey.inode)"
            )
          }
          let dir = group[0]
          normalizedMap[dir.name] = NormalizedCPIOEntry(
            isDirectory: true,
            sha256: nil,
            sizeBytes: 0,
            mode: dir.mode,
            nlink: dir.nlink,
            hardlinkGroupCanonicalMember: canonicalMember
          )
        }
      }

      return (normalizedMap, embeddedManifest)
    }

    private static func parseHex8(_ slice: ArraySlice<UInt8>) -> UInt32? {
      guard slice.count == 8 else { return nil }
      var value: UInt32 = 0
      for b in slice {
        let nibble: UInt32
        if b >= 0x30 && b <= 0x39 {
          nibble = UInt32(b - 0x30)
        } else if b >= 0x61 && b <= 0x66 {
          nibble = UInt32(b - 0x61 + 10)
        } else if b >= 0x41 && b <= 0x46 {
          nibble = UInt32(b - 0x41 + 10)
        } else {
          return nil
        }
        value = (value << 4) | nibble
      }
      return value
    }

    // MARK: - 1-to-1 Cross-Check Across manifest.txt, firmware.tar, firmware.cpio, and ASMedia

    private static func crossCheckFirmwareArchives(
      manifestData: Data,
      manifestEntries: [String: NormalizedManifestEntry],
      tarEntries: [String: NormalizedTarEntry],
      cpioEntries: [String: NormalizedCPIOEntry],
      cpioEmbeddedManifest: Data?,
      optionalASMediaSHA256: String?
    ) throws {
      guard let embedded = cpioEmbeddedManifest, embedded == manifestData else {
        throw FirmwareOutputContractError.cpioManifestMismatch
      }

      // Cross-check TAR 1-to-1 against manifest.txt.
      let tarAsManifest: [String: NormalizedManifestEntry] = tarEntries.reduce(into: [:]) {
        acc,
        pair in
        switch pair.value.kind {
        case .regularFile:
          if let sha = pair.value.sha256 {
            acc[pair.key] = .file(sha256: sha)
          }
        case .hardlink:
          if let target = pair.value.linkTarget {
            acc[pair.key] = .link(target: target)
          }
        case .directory:
          break
        }
      }
      guard tarAsManifest == manifestEntries else {
        throw FirmwareOutputContractError.manifestCrossCheckMismatch(
          "firmware.tar entries do not match vendorfw/manifest.txt"
        )
      }

      // Cross-check CPIO regular files (excluding vendorfw/.vendorfw.manifest) 1-to-1 against manifest.txt.
      var cpioRegularFiles: [String: NormalizedCPIOEntry] = [:]
      for (name, entry) in cpioEntries where !entry.isDirectory {
        if name == "vendorfw/.vendorfw.manifest" {
          continue
        }
        guard name.hasPrefix("vendorfw/") else {
          throw FirmwareOutputContractError.manifestCrossCheckMismatch(
            "CPIO entry outside vendorfw/: \(name)"
          )
        }
        let stripped = String(name.dropFirst("vendorfw/".count))
        cpioRegularFiles[stripped] = entry
      }

      guard Set(cpioRegularFiles.keys) == Set(manifestEntries.keys) else {
        throw FirmwareOutputContractError.manifestCrossCheckMismatch(
          "firmware.cpio file inventory does not match vendorfw/manifest.txt"
        )
      }

      var seenFileRootGroups: [String: String] = [:]
      for (name, manifestEntry) in manifestEntries.sorted(by: { $0.key < $1.key }) {
        guard let cpioEntry = cpioRegularFiles[name] else {
          throw FirmwareOutputContractError.manifestCrossCheckMismatch("missing CPIO entry \(name)")
        }
        switch manifestEntry {
        case .file(let expectedSHA):
          guard cpioEntry.sha256 == expectedSHA else {
            throw FirmwareOutputContractError.manifestCrossCheckMismatch(
              "CPIO SHA-256 mismatch for \(name)"
            )
          }
          if let priorFile = seenFileRootGroups[cpioEntry.hardlinkGroupCanonicalMember] {
            throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
              "distinct manifest FILE entries \(priorFile) and \(name) share a CPIO hardlink group"
            )
          }
          seenFileRootGroups[cpioEntry.hardlinkGroupCanonicalMember] = name
        case .link(let target):
          guard let targetEntry = cpioRegularFiles[target],
            cpioEntry.hardlinkGroupCanonicalMember == targetEntry.hardlinkGroupCanonicalMember
          else {
            throw FirmwareOutputContractError.cpioHardlinkInvariantViolation(
              "CPIO hardlink group mismatch for \(name) -> \(target)"
            )
          }
        }
      }

      // Bidirectional ASMedia cross-check.
      let manifestASMediaSHA = resolveManifestSHA256(
        manifestEntries: manifestEntries,
        name: asmediaManifestKey
      )
      if let actualASMedia = optionalASMediaSHA256 {
        guard manifestASMediaSHA == actualASMedia else {
          throw FirmwareOutputContractError.asmediaMismatch(
            "u-boot/asmedia/asm2214a-apple.bin does not match manifest/firmware.tar"
          )
        }
      } else if manifestASMediaSHA != nil {
        throw FirmwareOutputContractError.asmediaMismatch(
          "manifest carries \(asmediaManifestKey) but u-boot/asmedia/asm2214a-apple.bin is missing"
        )
      }
    }

    private static func resolveManifestSHA256(
      manifestEntries: [String: NormalizedManifestEntry],
      name: String
    ) -> String? {
      var seen: Set<String> = []
      var current = name
      while let entry = manifestEntries[current], seen.insert(current).inserted {
        switch entry {
        case .file(let sha):
          return sha
        case .link(let target):
          current = target
        }
      }
      return nil
    }

    // MARK: - Bounded RFC 1952 GZIP Decompressor

    static func gunzipVerified(
      _ data: Data,
      maxDecompressedBytes: UInt64
    ) throws -> Data {
      let bytes = [UInt8](data)
      guard bytes.count >= 18 else {
        throw FirmwareOutputContractError.invalidGzipStream(
          "gzip stream shorter than header+trailer")
      }
      guard bytes[0] == 0x1F && bytes[1] == 0x8B && bytes[2] == 0x08 else {
        throw FirmwareOutputContractError.invalidGzipStream("invalid gzip magic or method")
      }
      let flg = bytes[3]
      guard (flg & 0xE0) == 0 else {
        throw FirmwareOutputContractError.invalidGzipStream("reserved gzip flag bits set")
      }
      var cursor = 10
      if (flg & 0x04) != 0 {  // FEXTRA
        guard cursor + 2 <= bytes.count else {
          throw FirmwareOutputContractError.invalidGzipStream("truncated gzip FEXTRA length")
        }
        let xlen = Int(bytes[cursor]) | (Int(bytes[cursor + 1]) << 8)
        cursor += 2 + xlen
        guard cursor <= bytes.count else {
          throw FirmwareOutputContractError.invalidGzipStream("truncated gzip FEXTRA")
        }
      }
      if (flg & 0x08) != 0 {  // FNAME
        while cursor < bytes.count && bytes[cursor] != 0 { cursor += 1 }
        guard cursor < bytes.count else {
          throw FirmwareOutputContractError.invalidGzipStream("unterminated gzip FNAME")
        }
        cursor += 1
      }
      if (flg & 0x10) != 0 {  // FCOMMENT
        while cursor < bytes.count && bytes[cursor] != 0 { cursor += 1 }
        guard cursor < bytes.count else {
          throw FirmwareOutputContractError.invalidGzipStream("unterminated gzip FCOMMENT")
        }
        cursor += 1
      }
      if (flg & 0x02) != 0 {  // FHCRC
        guard cursor + 2 <= bytes.count else {
          throw FirmwareOutputContractError.invalidGzipStream("truncated gzip FHCRC")
        }
        let headerCRC = ieeeCRC32(bytes[0..<cursor]) & 0xFFFF
        let storedHeaderCRC = UInt32(bytes[cursor]) | (UInt32(bytes[cursor + 1]) << 8)
        guard headerCRC == storedHeaderCRC else {
          throw FirmwareOutputContractError.invalidGzipStream("gzip FHCRC mismatch")
        }
        cursor += 2
      }

      guard cursor + 8 <= bytes.count else {
        throw FirmwareOutputContractError.invalidGzipStream("truncated gzip deflate body")
      }
      let deflateEnd = bytes.count - 8
      let deflateSlice = Array(bytes[cursor..<deflateEnd])
      let expectedCRC = readUInt32LE(bytes, at: deflateEnd)
      let expectedISize = readUInt32LE(bytes, at: deflateEnd + 4)

      let streamPtr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
      defer { streamPtr.deallocate() }
      guard
        compression_stream_init(streamPtr, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
          == COMPRESSION_STATUS_OK
      else {
        throw FirmwareOutputContractError.invalidGzipStream("failed to initialize DEFLATE decoder")
      }
      defer { compression_stream_destroy(streamPtr) }

      var output = Data()
      var dstBuffer = [UInt8](repeating: 0, count: 65_536)
      var finished = false
      var remainingSource = 0

      try deflateSlice.withUnsafeBufferPointer { srcBuf in
        guard let srcBase = srcBuf.baseAddress else {
          throw FirmwareOutputContractError.invalidGzipStream("empty DEFLATE stream")
        }
        streamPtr.pointee.src_ptr = srcBase
        streamPtr.pointee.src_size = srcBuf.count

        try dstBuffer.withUnsafeMutableBufferPointer { dstBuf in
          guard let dstBase = dstBuf.baseAddress else { return }
          while true {
            streamPtr.pointee.dst_ptr = dstBase
            streamPtr.pointee.dst_size = dstBuf.count
            let status = compression_stream_process(
              streamPtr,
              Int32(COMPRESSION_STREAM_FINALIZE.rawValue)
            )
            let produced = dstBuf.count - streamPtr.pointee.dst_size
            if produced > 0 {
              let nextCount = UInt64(output.count) + UInt64(produced)
              if nextCount > maxDecompressedBytes {
                throw FirmwareOutputContractError.gzipDecompressionLimitExceeded(nextCount)
              }
              output.append(dstBase, count: produced)
            }
            if status == COMPRESSION_STATUS_END {
              finished = true
              remainingSource = streamPtr.pointee.src_size
              break
            }
            if status != COMPRESSION_STATUS_OK {
              throw FirmwareOutputContractError.invalidGzipStream("DEFLATE decode error")
            }
            if produced == 0 && streamPtr.pointee.src_size == 0 {
              throw FirmwareOutputContractError.invalidGzipStream("truncated DEFLATE stream")
            }
          }
        }
      }

      guard finished, remainingSource == 0 else {
        throw FirmwareOutputContractError.invalidGzipStream(
          "DEFLATE stream did not consume exact gzip payload"
        )
      }
      let actualCRC = ieeeCRC32([UInt8](output))
      guard actualCRC == expectedCRC else {
        throw FirmwareOutputContractError.invalidGzipStream("gzip CRC-32 mismatch")
      }
      guard UInt32(truncatingIfNeeded: output.count) == expectedISize else {
        throw FirmwareOutputContractError.invalidGzipStream("gzip ISIZE mismatch")
      }
      return output
    }

    private static func readUInt32LE(_ bytes: [UInt8], at index: Int) -> UInt32 {
      UInt32(bytes[index])
        | (UInt32(bytes[index + 1]) << 8)
        | (UInt32(bytes[index + 2]) << 16)
        | (UInt32(bytes[index + 3]) << 24)
    }

    private static let crc32Table: [UInt32] = (0..<256).map { i in
      var c = UInt32(i)
      for _ in 0..<8 {
        c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1)
      }
      return c
    }

    private static func ieeeCRC32<S: Sequence>(_ bytes: S) -> UInt32 where S.Element == UInt8 {
      var crc: UInt32 = 0xFFFF_FFFF
      for byte in bytes {
        crc = crc32Table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
      }
      return crc ^ 0xFFFF_FFFF
    }

    // MARK: - Path & FD Verification Helpers

    private static func normalizeArchivePath(_ raw: String, label: String) throws -> String {
      guard !raw.isEmpty,
        !raw.contains("\0"),
        !raw.contains("\\"),
        !raw.hasPrefix("/"),
        raw.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw FirmwareOutputContractError.unsafeTarMember("\(label): unsafe path \(raw)")
      }
      var normalizedParts: [String] = []
      for part in raw.split(separator: "/", omittingEmptySubsequences: false).map(String.init) {
        if part == "" || part == "." {
          continue
        }
        if part == ".." {
          throw FirmwareOutputContractError.unsafeTarMember("\(label): traversal in \(raw)")
        }
        guard part.utf8.count <= 255 else {
          throw FirmwareOutputContractError.unsafeTarMember(
            "\(label): path component exceeds 255 bytes in \(raw)"
          )
        }
        normalizedParts.append(part)
      }
      guard !normalizedParts.isEmpty else {
        throw FirmwareOutputContractError.unsafeTarMember("\(label): empty path \(raw)")
      }
      let joined = normalizedParts.joined(separator: "/")
      guard joined.utf8.count <= 1_024 else {
        throw FirmwareOutputContractError.unsafeTarMember(
          "\(label): normalized path exceeds 1024 bytes"
        )
      }
      return joined
    }

    private static func listDirectoryNames(fd: Int32, label: String) throws -> [String] {
      let dupFD = dup(fd)
      guard dupFD >= 0, let stream = fdopendir(dupFD) else {
        if dupFD >= 0 { Darwin.close(dupFD) }
        throw FirmwareOutputContractError.unsafeOutputDirectory(label)
      }
      defer { closedir(stream) }
      var names: [String] = []
      while true {
        errno = 0
        guard let ent = readdir(stream) else {
          if errno != 0 {
            throw FirmwareOutputContractError.unsafeOutputDirectory(label)
          }
          break
        }
        let name = withUnsafePointer(to: ent.pointee.d_name) { ptr in
          ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) {
            String(cString: $0)
          }
        }
        if name != "." && name != ".." {
          names.append(name)
        }
      }
      return names.sorted()
    }

    private static func openPrivateChildDir(
      parentFD: Int32,
      name: String,
      expectedOwner: uid_t,
      expectedDev: dev_t,
      label: String
    ) throws -> Int32 {
      let fd = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        if errno == ENOENT {
          throw FirmwareOutputContractError.missingRequiredArtifact(label)
        }
        throw FirmwareOutputContractError.unsafeOutputDirectory(label)
      }
      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFDIR,
        st.st_uid == expectedOwner,
        st.st_dev == expectedDev,
        (st.st_mode & 0o7777) == 0o700
      else {
        Darwin.close(fd)
        throw FirmwareOutputContractError.unsafeOutputDirectory(label)
      }
      return fd
    }

    private static func readVerifiedOutputFile(
      dirFD: Int32,
      name: String,
      relativePath: String,
      expectedOwner: uid_t,
      expectedDev: dev_t,
      maxBytes: UInt64
    ) throws -> (Data, VerifiedOutputArtifact) {
      let fd = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else {
        if errno == ENOENT {
          throw FirmwareOutputContractError.missingRequiredArtifact(relativePath)
        }
        throw FirmwareOutputContractError.invalidArtifactFile(relativePath)
      }
      defer { Darwin.close(fd) }

      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_nlink == 1,
        st.st_uid == expectedOwner,
        st.st_dev == expectedDev,
        (st.st_mode & 0o7777) == 0o600,
        st.st_size > 0,
        UInt64(st.st_size) <= maxBytes
      else {
        throw FirmwareOutputContractError.invalidArtifactFile(relativePath)
      }

      var data = Data()
      var hasher = SHA256()
      var buffer = [UInt8](repeating: 0, count: 262_144)
      var total: UInt64 = 0
      while true {
        let n = Darwin.read(fd, &buffer, buffer.count)
        if n == 0 { break }
        if n < 0 {
          if errno == EINTR { continue }
          throw FirmwareOutputContractError.invalidArtifactFile(relativePath)
        }
        total += UInt64(n)
        if total > maxBytes {
          throw FirmwareOutputContractError.invalidArtifactFile(relativePath)
        }
        data.append(contentsOf: buffer[0..<n])
        hasher.update(data: buffer[0..<n])
      }
      guard total == UInt64(st.st_size) else {
        throw FirmwareOutputContractError.invalidArtifactFile(relativePath)
      }
      let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
      return (
        data,
        VerifiedOutputArtifact(relativePath: relativePath, sizeBytes: total, sha256: digest)
      )
    }
  }

  // MARK: - Adapter A: Python Offline Firmware Parser

  public enum OfflineFirmwareParserError: Error, Equatable, Sendable {
    case bundleValidationFailed(FirmwareAcquisitionManifestError)
    case bundleDigestChanged
    case invalidOutputDirectory(String)
    case outputDirectoryNotEmpty(String)
    case overlappingPaths(String)
    case invalidPythonConfiguration(String)
    case processSetupFailed
    case processTimedOut(TimeInterval)
    case workerFailed(code: String, message: String, exitStatus: Int32)
    case invalidWorkerResult(String)
    case outputContractViolation(FirmwareOutputContractError)
    case workerResultMismatch(String)
    case missingRequiredPeripheralFirmware(peripheral: String, missingFiles: [String])
    case nativeParserFailed(code: String, message: String)
    case publishFailed(String)
  }

  /// Shared security-critical lifecycle helpers used identically by BOTH
  /// Adapter A (`PythonOfflineFirmwareParserAdapter`) and Adapter B
  /// (`SwiftOfflineFirmwareParserAdapter`): bundle re-validation, empty private
  /// `0700` output directory checks, sibling scratch directory creation,
  /// required-vs-optional peripheral enforcement, atomic `RENAME_EXCL` publish
  /// with full rollback, and diagnostic message redaction.
  enum OfflineFirmwareAdapterSupport {
    /// Re-validates the bundle and returns BOTH the validated bundle AND its
    /// pinned `rootFD` so callers never reopen `bundleDirectoryURL` by path.
    /// Caller owns closing `rootFD` on success.
    static func revalidateBundleWithPinnedRoot(
      _ bundle: AcquiredFirmwareBundle,
      expectedOwner: uid_t,
      limits: FirmwareCaptureLimits,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin]
    ) throws -> (bundle: AcquiredFirmwareBundle, rootFD: Int32) {
      let revalidatedBundle: AcquiredFirmwareBundle
      let rootFD: Int32
      do {
        (revalidatedBundle, rootFD) = try FirmwareAcquisitionManifest.validateBundleWithPinnedRoot(
          at: bundle.bundleDirectoryURL,
          expectedOwner: expectedOwner,
          limits: limits,
          pinned25G83RadioPins: pinned25G83RadioPins
        )
      } catch let error as FirmwareAcquisitionManifestError {
        throw OfflineFirmwareParserError.bundleValidationFailed(error)
      }
      guard revalidatedBundle.manifestSHA256 == bundle.manifestSHA256 else {
        Darwin.close(rootFD)
        throw OfflineFirmwareParserError.bundleDigestChanged
      }
      return (revalidatedBundle, rootFD)
    }

    static func openValidatedEmptyOutputDirectory(
      _ outputDirectory: URL,
      bundleDirectoryURL: URL,
      expectedOwner: uid_t
    ) throws -> (canonicalOutput: URL, outputFD: Int32, outputDev: dev_t) {
      let canonicalOutput: URL
      do {
        canonicalOutput = try FirmwareBundlePOSIX.validateNoSymlinkAncestors(
          for: outputDirectory,
          leafMustExist: true
        )
      } catch {
        throw OfflineFirmwareParserError.invalidOutputDirectory(outputDirectory.path)
      }
      if FirmwareBundlePOSIX.pathsOverlap(bundleDirectoryURL, canonicalOutput) {
        throw OfflineFirmwareParserError.overlappingPaths("bundle and outputDirectory overlap")
      }

      let outputFD: Int32
      do {
        outputFD = try FirmwareBundlePOSIX.openValidatedPrivateDirectory(
          at: canonicalOutput,
          expectedOwner: expectedOwner
        )
      } catch {
        throw OfflineFirmwareParserError.invalidOutputDirectory(canonicalOutput.path)
      }

      var outputStat = stat()
      guard fstat(outputFD, &outputStat) == 0 else {
        Darwin.close(outputFD)
        throw OfflineFirmwareParserError.invalidOutputDirectory(canonicalOutput.path)
      }

      do {
        guard try isDirectoryEmpty(fd: outputFD) else {
          Darwin.close(outputFD)
          throw OfflineFirmwareParserError.outputDirectoryNotEmpty(canonicalOutput.path)
        }
      } catch let error as OfflineFirmwareParserError {
        if case .outputDirectoryNotEmpty = error {
          throw error
        }
        Darwin.close(outputFD)
        throw error
      } catch {
        Darwin.close(outputFD)
        throw OfflineFirmwareParserError.invalidOutputDirectory(canonicalOutput.path)
      }

      return (canonicalOutput, outputFD, outputStat.st_dev)
    }

    static func createPrivateScratchDirectory(
      alongside canonicalOutput: URL,
      expectedOwner: uid_t,
      expectedDev: dev_t
    ) throws -> (scratchParentFD: Int32, scratchName: String, scratchURL: URL, scratchFD: Int32) {
      let scratchParentURL = canonicalOutput.deletingLastPathComponent()
      let scratchParentFD = open(
        scratchParentURL.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard scratchParentFD >= 0 else {
        throw OfflineFirmwareParserError.invalidOutputDirectory(scratchParentURL.path)
      }

      let scratchName = ".omarchy-fw-parse-\(UUID().uuidString.lowercased())"
      guard mkdirat(scratchParentFD, scratchName, 0o700) == 0 else {
        Darwin.close(scratchParentFD)
        throw OfflineFirmwareParserError.processSetupFailed
      }

      let scratchURL = scratchParentURL.appendingPathComponent(scratchName, isDirectory: true)
      let scratchFD = openat(
        scratchParentFD,
        scratchName,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard scratchFD >= 0 else {
        FirmwareBundlePOSIX.removeTreeDescriptorRelative(
          parentFD: scratchParentFD,
          name: scratchName
        )
        Darwin.close(scratchParentFD)
        throw OfflineFirmwareParserError.processSetupFailed
      }

      var scratchStat = stat()
      guard fchmod(scratchFD, 0o700) == 0,
        fstat(scratchFD, &scratchStat) == 0,
        (scratchStat.st_mode & S_IFMT) == S_IFDIR,
        scratchStat.st_uid == expectedOwner,
        (scratchStat.st_mode & 0o7777) == 0o700,
        scratchStat.st_dev == expectedDev
      else {
        Darwin.close(scratchFD)
        FirmwareBundlePOSIX.removeTreeDescriptorRelative(
          parentFD: scratchParentFD,
          name: scratchName
        )
        Darwin.close(scratchParentFD)
        throw OfflineFirmwareParserError.processSetupFailed
      }

      return (scratchParentFD, scratchName, scratchURL, scratchFD)
    }

    static func createPrivateSubdir(
      parentFD: Int32,
      parentURL: URL,
      name: String
    ) throws -> URL {
      guard mkdirat(parentFD, name, 0o700) == 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      let fd = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      defer { Darwin.close(fd) }
      guard fchmod(fd, 0o700) == 0 else {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      return parentURL.appendingPathComponent(name, isDirectory: true)
    }

    static func publishStagedOutput(
      from stageOutputURL: URL,
      toOutputFD outputFD: Int32
    ) throws {
      let stageFD = open(
        stageOutputURL.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard stageFD >= 0 else {
        throw OfflineFirmwareParserError.publishFailed("cannot open verified staging directory")
      }
      defer { Darwin.close(stageFD) }

      var published: [String] = []
      do {
        for topDir in ["vendorfw", "asahi"] {
          guard renameatx_np(stageFD, topDir, outputFD, topDir, UInt32(RENAME_EXCL)) == 0 else {
            throw OfflineFirmwareParserError.publishFailed(
              "atomic publish failed for \(topDir) (errno=\(errno))"
            )
          }
          published.append(topDir)
        }
        guard fsync(outputFD) == 0 else {
          throw OfflineFirmwareParserError.publishFailed("fsync outputDirectory failed")
        }
      } catch {
        var rollbackErrors: [String] = []
        for pub in published {
          rollbackErrors.append(
            contentsOf: FirmwareBundlePOSIX.removeTreeDescriptorRelativeCollectingErrors(
              parentFD: outputFD,
              name: pub
            )
          )
        }
        if fsync(outputFD) != 0 {
          rollbackErrors.append("fsync outputDirectory failed (errno=\(errno))")
        }
        if !rollbackErrors.isEmpty {
          let baseMessage: String
          if case OfflineFirmwareParserError.publishFailed(let msg) = error {
            baseMessage = msg
          } else {
            baseMessage = sanitizeDiagnosticMessage(String(describing: error), limit: 256)
          }
          throw OfflineFirmwareParserError.publishFailed(
            "\(baseMessage); rollback failed: \(rollbackErrors.joined(separator: "; "))"
          )
        }
        throw error
      }
    }

    static func enforcePeripheralRequirements(
      bundle: AcquiredFirmwareBundle,
      snapshot: FirmwareOutputParitySnapshot,
      pinnedBundleRootFD: Int32,
      preloadedVerifiedSPI2Data: Data? = nil,
      expectedOwner: uid_t,
      limits: FirmwareCaptureLimits
    ) throws {
      let host = bundle.manifest.host
      let names = Set(snapshot.manifestEntries.keys)
      let required = Set(host.requiredPeripherals)

      // MacBook Neo (j700ap) always requires trackpad, ALS, and 3 ISP setfiles.
      if host.deviceClass == "j700ap" {
        let mandatoryNeo = [
          "apple/tpmtfw-j700.bin",
          "apple/j700-aop-als-cal.bin",
          "apple/isp_1921_01XX.dat",
          "apple/isp_1922_02XX.dat",
          "apple/isp_1925_03XX.dat",
        ]
        let missing = mandatoryNeo.filter { !names.contains($0) }
        if !missing.isEmpty {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "j700-core",
            missingFiles: missing
          )
        }
        if !required.isDisjoint(with: [.radio, .wifi, .bluetooth]) {
          let requiredRadio = [
            "mediatek/mt7932/IZUBA_WIFI_MT7932_patch_mcu_1_2_hdr.bin",
            "mediatek/mt7932/IZUBA_W7932_2.bin",
            "mediatek/mt7932/ppr.bin",
            "mediatek/mt7932/oca2.bin",
            "mediatek/mt7932/wcal.bin",
            "mediatek/mt7932/config-original.bin",
            "mediatek/mt7932/policy/world-XZ.bin",
            "mediatek/mt7932/policy/US.bin",
            "mediatek/MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin",
            "mediatek/MT7932_PTB_IzubaA_0.1.0.0_20251021141303.ptx",
            "mediatek/j700-mt7932-btcal.bin",
            "mediatek/j700-mt7932-bdaddr.bin",
          ]
          var missingRadio = requiredRadio.filter { !names.contains($0) }
          let b1For25G83 = "mediatek/MT7932B1_OS_TypeB_0.1.133.0_260128190103.bin"
          let b1For26B123 = "mediatek/MT7932B1_OS_TypeB_2.0.177.0_260706180356.bin"
          let neoSubpaths = bundle.manifest.ipswInputs.pinnedRadio25G83Files.compactMap {
            file -> String? in
            guard file.relativePath.hasPrefix("ipsw_inputs/radio_25g83/") else { return nil }
            return String(file.relativePath.dropFirst("ipsw_inputs/radio_25g83/".count))
          }
          let (neoBuild, _) = FirmwareAcquisitionManifest.selectNeoRadioPinMap(
            forSubpaths: neoSubpaths,
            default25G83Pins: FirmwareAcquisitionManifest.authoritative25G83RadioPins
          )
          let expectedB1 = neoBuild == "26B123" ? b1For26B123 : b1For25G83
          let forbiddenB1 = neoBuild == "26B123" ? b1For25G83 : b1For26B123
          if !names.contains(expectedB1) {
            missingRadio.append(expectedB1)
          }
          if names.contains(forbiddenB1) {
            throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
              peripheral: "radio",
              missingFiles: ["unexpected-cross-build:\(forbiddenB1)"]
            )
          }
          if !missingRadio.isEmpty {
            throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
              peripheral: "radio",
              missingFiles: missingRadio
            )
          }
        }
        if required.contains(.touchID) {
          // Defense-in-depth: independently confirm whether arm-io advertises
          // built-in spi2; if present, `apple/mesacal-j700.bin` must exist.
          let hasSPI2 = try bundleHasBuiltinSPI2(
            bundle,
            pinnedBundleRootFD: pinnedBundleRootFD,
            preloadedVerifiedSPI2Data: preloadedVerifiedSPI2Data,
            expectedOwner: expectedOwner,
            limits: limits
          )
          if hasSPI2 && !names.contains("apple/mesacal-j700.bin") {
            throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
              peripheral: "touch-id",
              missingFiles: ["apple/mesacal-j700.bin"]
            )
          }
        }
        // Never emit or accept device-private root key `apple/msrk-j700.bin`.
        if names.contains("apple/msrk-j700.bin") {
          throw OfflineFirmwareParserError.outputContractViolation(
            .forbiddenKeyInOutputArchive("apple/msrk-j700.bin")
          )
        }
      }

      let machine =
        host.deviceClass.hasSuffix("ap") ? String(host.deviceClass.dropLast(2)) : host.deviceClass
      let hasCentauriOutput =
        !bundle.manifest.ipswInputs.centauriFiles.isEmpty
        && names.contains(CentauriFirmware.firmwareName(machine: machine))
      if host.deviceClass != "j700ap" && !hasCentauriOutput {
        guard bundle.manifest.ioregSnapshots.wlanPlist != nil else {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: required.contains(.bluetooth) && !required.contains(.wifi)
              ? "bluetooth" : "wifi",
            missingFiles: ["ioreg_snapshots/wlan.plist"]
          )
        }
      }
      if required.contains(.wifi) && host.deviceClass != "j700ap" && !hasCentauriOutput {
        let hasWiFi = names.contains { $0.hasPrefix("brcm/brcmfmac") && $0.hasSuffix(".bin") }
        if !hasWiFi {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "wifi",
            missingFiles: ["brcm/brcmfmac*.bin"]
          )
        }
      }
      if required.contains(.bluetooth) && host.deviceClass != "j700ap" && !hasCentauriOutput {
        let hasBT = names.contains { $0.hasPrefix("brcm/brcmbt") && $0.hasSuffix(".bin") }
        if !hasBT {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "bluetooth",
            missingFiles: ["brcm/brcmbt*.bin"]
          )
        }
      }
      if required.contains(.camera) {
        let hasISP = names.contains { $0.hasPrefix("apple/isp_") && $0.hasSuffix(".dat") }
        if !hasISP {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "camera",
            missingFiles: ["apple/isp_*.dat"]
          )
        }
      }
      if required.contains(.multitouch) {
        let machine =
          host.deviceClass.hasSuffix("ap")
          ? String(host.deviceClass.dropLast(2)) : host.deviceClass
        var expectedMT = ["apple/tpmtfw-\(machine).bin"]
        if machine == "j293" || machine == "j493" {
          expectedMT.append("apple/dfrmtfw-\(machine).bin")
        }
        let missingMT = expectedMT.filter { !names.contains($0) }
        if !missingMT.isEmpty {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "multitouch",
            missingFiles: missingMT
          )
        }
      }
      if required.contains(.asmedia) || required.contains(.kernel) {
        guard snapshot.asmediaSHA256 != nil else {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "asmedia",
            missingFiles: [FirmwareOutputContractVerifier.asmediaManifestKey]
          )
        }
      }
      if required.contains(.als) {
        let expectedALS =
          host.deviceClass == "j700ap" ? "apple/j700-aop-als-cal.bin" : "apple/aop-als-cal.bin"
        if !names.contains(expectedALS) {
          throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
            peripheral: "als",
            missingFiles: [expectedALS]
          )
        }
      }
    }

    static func bundleHasBuiltinSPI2(
      _ bundle: AcquiredFirmwareBundle,
      pinnedBundleRootFD: Int32,
      preloadedVerifiedSPI2Data: Data? = nil,
      expectedOwner: uid_t,
      limits: FirmwareCaptureLimits
    ) throws -> Bool {
      guard let spi2Entry = bundle.manifest.ioregSnapshots.armIOSPI2Plist else {
        throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
          peripheral: "touch-id",
          missingFiles: ["ioreg_snapshots/arm_io_spi2.plist"]
        )
      }
      let plistData: Data
      if let preloadedVerifiedSPI2Data {
        let digest = SHA256.hash(data: preloadedVerifiedSPI2Data)
          .map { String(format: "%02x", $0) }.joined()
        guard UInt64(preloadedVerifiedSPI2Data.count) == spi2Entry.sizeBytes,
          digest == spi2Entry.sha256
        else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        plistData = preloadedVerifiedSPI2Data
      } else {
        var rootStat = stat()
        guard fstat(pinnedBundleRootFD, &rootStat) == 0 else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        let parts = spi2Entry.relativePath.split(separator: "/").map(String.init)
        var dirFD = dup(pinnedBundleRootFD)
        guard dirFD >= 0 else { throw OfflineFirmwareParserError.bundleDigestChanged }
        defer { Darwin.close(dirFD) }
        for comp in parts.dropLast() {
          let nextFD = openat(dirFD, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
          guard nextFD >= 0 else { throw OfflineFirmwareParserError.bundleDigestChanged }
          var dirStat = stat()
          guard fstat(nextFD, &dirStat) == 0,
            (dirStat.st_mode & S_IFMT) == S_IFDIR,
            dirStat.st_uid == expectedOwner,
            dirStat.st_dev == rootStat.st_dev,
            (dirStat.st_mode & 0o7777) == 0o700
          else {
            Darwin.close(nextFD)
            throw OfflineFirmwareParserError.bundleDigestChanged
          }
          Darwin.close(dirFD)
          dirFD = nextFD
        }
        let fileFD = openat(
          dirFD,
          parts.last ?? "",
          O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        )
        guard fileFD >= 0 else { throw OfflineFirmwareParserError.bundleDigestChanged }
        defer { Darwin.close(fileFD) }
        var fileStat = stat()
        guard fstat(fileFD, &fileStat) == 0,
          (fileStat.st_mode & S_IFMT) == S_IFREG,
          fileStat.st_nlink == 1,
          fileStat.st_uid == expectedOwner,
          fileStat.st_dev == rootStat.st_dev,
          (fileStat.st_mode & 0o7777) == 0o600
        else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        let (readData, actualSHA) = try FirmwareBundlePOSIX.readBoundedFileAndHash(
          fd: fileFD,
          relativePath: spi2Entry.relativePath,
          maxBytes: limits.maxFactoryMetadataFileBytes
        )
        guard actualSHA == spi2Entry.sha256 else {
          throw OfflineFirmwareParserError.bundleDigestChanged
        }
        plistData = readData
      }
      guard
        let roots = try? PropertyListSerialization.propertyList(from: plistData, format: nil)
          as? [[String: Any]],
        roots.count == 1,
        let root = roots.first,
        (root["IORegistryEntryName"] as? String)?.split(separator: "@").first == "arm-io",
        let children = root["IORegistryEntryChildren"] as? [[String: Any]],
        !children.isEmpty
      else {
        throw OfflineFirmwareParserError.missingRequiredPeripheralFirmware(
          peripheral: "touch-id",
          missingFiles: ["apple/mesacal-j700.bin"]
        )
      }
      return children.contains { child in
        (child["IORegistryEntryName"] as? String)?.split(separator: "@").first == "spi2"
      }
    }

    static func isDirectoryEmpty(fd: Int32) throws -> Bool {
      let dupFD = dup(fd)
      guard dupFD >= 0, let stream = fdopendir(dupFD) else {
        if dupFD >= 0 { Darwin.close(dupFD) }
        throw OfflineFirmwareParserError.invalidOutputDirectory("cannot enumerate outputDirectory")
      }
      defer { closedir(stream) }
      while true {
        errno = 0
        guard let ent = readdir(stream) else {
          if errno != 0 {
            throw OfflineFirmwareParserError.invalidOutputDirectory(
              "cannot enumerate outputDirectory (errno=\(errno))"
            )
          }
          break
        }
        let name = withUnsafePointer(to: ent.pointee.d_name) { ptr in
          ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) {
            String(cString: $0)
          }
        }
        if name != "." && name != ".." {
          return false
        }
      }
      return true
    }

    static func sanitizeDiagnosticMessage(_ raw: String, limit: Int) -> String {
      var text = raw.replacingOccurrences(
        of: #"(?i)(https?://)[^/\s@]+@"#,
        with: "$1[redacted]@",
        options: .regularExpression
      )
      text = text.replacingOccurrences(
        of: #"(?i)(https?://[^\s?#]+)\?[^\s#]*"#,
        with: "$1?[redacted]",
        options: .regularExpression
      )
      text = EngineStandardErrorRedactor.summary(from: text, secrets: [])
      let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
      if trimmed.count > limit {
        return String(trimmed.prefix(max(0, limit - 3))) + "..."
      }
      return trimmed.isEmpty ? "offline firmware worker diagnostic" : trimmed
    }
  }

  /// Adapter A implementing `OfflineFirmwareParsing` by invoking the minimal
  /// offline-only Python worker (`omarchy_offline_firmware_worker`) in a
  /// strictly scrubbed environment (`PYTHONDONTWRITEBYTECODE=1`, isolated
  /// `HOME`/`TMPDIR`, zero inherited secrets, explicit timeout and bounded
  /// stderr capture), atomically verifying all 5 output contract artifacts,
  /// and enforcing required-vs-optional peripheral failure rules.
  public struct PythonOfflineFirmwareParserAdapter: OfflineFirmwareParsing, Sendable {
    public let pythonExecutableURL: URL
    public let workerModuleSearchPaths: [URL]
    public let timeout: TimeInterval
    public let expectedOwner: uid_t
    public let limits: FirmwareCaptureLimits
    public let pinned25G83RadioPins: [String: PinnedRadio25G83Pin]
    public let maxStderrBytes: Int
    public let maxResultBytes: UInt64

    public init(
      pythonExecutableURL: URL,
      workerModuleSearchPaths: [URL],
      timeout: TimeInterval = 120,
      expectedOwner: uid_t = geteuid(),
      limits: FirmwareCaptureLimits = .default,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin] = FirmwareAcquisitionManifest
        .authoritative25G83RadioPins,
      maxStderrBytes: Int = 16_384,
      maxResultBytes: UInt64 = 1_048_576
    ) {
      self.pythonExecutableURL = pythonExecutableURL
      self.workerModuleSearchPaths = workerModuleSearchPaths
      self.timeout = timeout
      self.expectedOwner = expectedOwner
      self.limits = limits
      self.pinned25G83RadioPins = pinned25G83RadioPins
      self.maxStderrBytes = maxStderrBytes
      self.maxResultBytes = maxResultBytes
    }

    public func parse(
      bundle: AcquiredFirmwareBundle,
      outputDirectory: URL
    ) throws -> ParsedFirmwareArtifacts {
      // 1. Re-validate bundle on disk and keep pinned rootFD alive across
      // enforcement so bundleDirectoryURL is never reopened by path.
      let (revalidatedBundle, bundleRootFD) =
        try OfflineFirmwareAdapterSupport.revalidateBundleWithPinnedRoot(
          bundle,
          expectedOwner: expectedOwner,
          limits: limits,
          pinned25G83RadioPins: pinned25G83RadioPins
        )
      defer { Darwin.close(bundleRootFD) }

      if revalidatedBundle.manifest.hasWave2SwiftOnlySections {
        throw OfflineFirmwareParserError.invalidPythonConfiguration(
          "Wave 2 peripheral firmware sections require SwiftOfflineFirmwareParserAdapter "
            + "(Engine/overlay/src/omarchy_offline_firmware_worker.py is hash-locked in "
            + "Engine/source-lock.json)"
        )
      }

      // 2. Validate python executable and module search paths.
      guard pythonExecutableURL.isFileURL,
        pythonExecutableURL.path.hasPrefix("/"),
        !workerModuleSearchPaths.isEmpty,
        workerModuleSearchPaths.allSatisfy({ $0.isFileURL && $0.path.hasPrefix("/") })
      else {
        throw OfflineFirmwareParserError.invalidPythonConfiguration(
          "pythonExecutableURL and workerModuleSearchPaths must be absolute file URLs"
        )
      }
      guard FileManager.default.isExecutableFile(atPath: pythonExecutableURL.path) else {
        throw OfflineFirmwareParserError.invalidPythonConfiguration(
          "python executable is not executable: \(pythonExecutableURL.path)"
        )
      }
      let canonicalSearchPaths: [String] = try workerModuleSearchPaths.map { pathURL in
        let canonical: URL
        do {
          canonical = try FirmwareBundlePOSIX.validateNoSymlinkAncestors(
            for: pathURL,
            leafMustExist: true
          )
        } catch {
          throw OfflineFirmwareParserError.invalidPythonConfiguration(pathURL.path)
        }
        return canonical.path
      }

      // 3. Validate outputDirectory is an existing, empty, private 0700 directory
      // disjoint from bundleDirectoryURL.
      let (canonicalOutput, outputFD, outputDev) =
        try OfflineFirmwareAdapterSupport.openValidatedEmptyOutputDirectory(
          outputDirectory,
          bundleDirectoryURL: revalidatedBundle.bundleDirectoryURL,
          expectedOwner: expectedOwner
        )
      defer { Darwin.close(outputFD) }

      // 4. Create isolated 0700 scratch directory alongside outputDirectory's
      // parent so staging renameat into outputDirectory stays on the same volume
      // while remaining strictly disjoint from both bundle and outputDirectory.
      let (scratchParentFD, scratchName, scratchURL, scratchFD) =
        try OfflineFirmwareAdapterSupport.createPrivateScratchDirectory(
          alongside: canonicalOutput,
          expectedOwner: expectedOwner,
          expectedDev: outputDev
        )
      defer {
        Darwin.close(scratchFD)
        FirmwareBundlePOSIX.removeTreeDescriptorRelative(
          parentFD: scratchParentFD,
          name: scratchName
        )
        Darwin.close(scratchParentFD)
      }

      let homeURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
        parentFD: scratchFD, parentURL: scratchURL, name: "home")
      let tmpURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
        parentFD: scratchFD, parentURL: scratchURL, name: "tmp")
      let resultDirURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
        parentFD: scratchFD,
        parentURL: scratchURL,
        name: "result"
      )
      let stageOutputURL = try OfflineFirmwareAdapterSupport.createPrivateSubdir(
        parentFD: scratchFD,
        parentURL: scratchURL,
        name: "stage-output"
      )
      let resultFileURL = resultDirURL.appendingPathComponent("result.json", isDirectory: false)

      // 5. Build strictly scrubbed environment (zero inherited env or secrets).
      var scrubbedEnv: [String: String] = [
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": homeURL.path,
        "TMPDIR": tmpURL.path,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONPATH": canonicalSearchPaths.joined(separator: ":"),
      ]
      for (key, value) in Self.bundledPythonDynamicLibraryEnvironment(for: pythonExecutableURL) {
        scrubbedEnv[key] = value
      }

      let arguments = [
        "-B",
        "-s",
        "-m",
        "omarchy_offline_firmware_worker",
        "--bundle",
        revalidatedBundle.bundleDirectoryURL.path,
        "--output",
        stageOutputURL.path,
        "--result",
        resultFileURL.path,
        "--expected-manifest-sha256",
        revalidatedBundle.manifestSHA256,
      ]

      let invocation = try runBoundedWorkerProcess(
        executableURL: pythonExecutableURL,
        arguments: arguments,
        environment: scrubbedEnv,
        workingDirectory: tmpURL
      )

      // 6. Inspect structured worker result JSON.
      let workerResult = try readWorkerResultIfPresent(
        resultDirURL: resultDirURL,
        fileName: "result.json"
      )

      guard invocation.exitStatus == 0 else {
        if let parsed = workerResult, !parsed.ok, let err = parsed.error {
          throw OfflineFirmwareParserError.workerFailed(
            code: Self.sanitizeDiagnosticMessage(err.code, limit: 128),
            message: Self.sanitizeDiagnosticMessage(err.message, limit: 512),
            exitStatus: invocation.exitStatus
          )
        }
        let fallbackMessage = invocation.stderrLastLine ?? "offline firmware worker failed"
        throw OfflineFirmwareParserError.workerFailed(
          code: "worker_exit_nonzero",
          message: Self.sanitizeDiagnosticMessage(fallbackMessage, limit: 512),
          exitStatus: invocation.exitStatus
        )
      }

      guard let parsed = workerResult else {
        throw OfflineFirmwareParserError.invalidWorkerResult("worker exited 0 without result JSON")
      }
      guard parsed.schemaVersion == FirmwareAcquisitionManifest.currentSchemaVersion,
        parsed.ok,
        parsed.deviceClass == revalidatedBundle.manifest.host.deviceClass,
        let reportedBundleManifestSHA = parsed.bundleManifestSHA256,
        let reportedOutputs = parsed.outputs,
        let reportedManifestEntryCount = parsed.manifestEntryCount,
        let reportedOptionalASMediaPresent = parsed.optionalASMediaPresent
      else {
        throw OfflineFirmwareParserError.invalidWorkerResult(
          "worker result JSON failed schema, device_class, or required summary field check"
        )
      }
      guard reportedBundleManifestSHA == revalidatedBundle.manifestSHA256 else {
        throw OfflineFirmwareParserError.bundleDigestChanged
      }

      // 7. Verify all 5 output contract artifacts in private stageOutputURL
      // BEFORE publishing anything into outputDirectory.
      let verifiedContract: VerifiedFirmwareOutputContract
      do {
        verifiedContract = try FirmwareOutputContractVerifier.verify(
          outputDirectory: stageOutputURL,
          expectedOwner: expectedOwner
        )
      } catch let error as FirmwareOutputContractError {
        throw OfflineFirmwareParserError.outputContractViolation(error)
      }

      try verifyWorkerReportedOutputs(
        reportedOutputs,
        reportedManifestEntryCount: reportedManifestEntryCount,
        reportedOptionalASMediaPresent: reportedOptionalASMediaPresent,
        matches: verifiedContract
      )

      // 8. Enforce required-vs-optional peripheral rules from the host manifest.
      try OfflineFirmwareAdapterSupport.enforcePeripheralRequirements(
        bundle: revalidatedBundle,
        snapshot: verifiedContract.paritySnapshot,
        pinnedBundleRootFD: bundleRootFD,
        expectedOwner: expectedOwner,
        limits: limits
      )

      // 9. Atomically publish verified vendorfw/ and asahi/ into outputDirectory.
      try OfflineFirmwareAdapterSupport.publishStagedOutput(
        from: stageOutputURL,
        toOutputFD: outputFD
      )

      let sanitizedWarnings = (parsed.warnings ?? []).prefix(32).map { warning in
        OfflineFirmwareWarning(
          code: Self.sanitizeDiagnosticMessage(warning.code, limit: 128),
          message: Self.sanitizeDiagnosticMessage(warning.message, limit: 256)
        )
      }

      return ParsedFirmwareArtifacts(
        outputDirectoryURL: canonicalOutput,
        deviceClass: revalidatedBundle.manifest.host.deviceClass,
        firmwareTar: verifiedContract.firmwareTar,
        firmwareCPIO: verifiedContract.firmwareCPIO,
        manifestTxt: verifiedContract.manifestTxt,
        optionalASMediaBinary: verifiedContract.optionalASMediaBinary,
        fallbackArchiveTarGz: verifiedContract.fallbackArchiveTarGz,
        manifestEntryCount: verifiedContract.manifestEntryCount,
        warnings: sanitizedWarnings,
        paritySnapshot: verifiedContract.paritySnapshot
      )
    }

    // MARK: - Subprocess & Result Decoding Helpers

    private struct ProcessOutcome {
      let exitStatus: Int32
      let stderrLastLine: String?
    }

    /// Derives `DYLD_FRAMEWORK_PATH` (and `DYLD_LIBRARY_PATH` when present)
    /// for a bundled relocatable `Python.framework` binary while returning an
    /// empty dictionary for system or non-framework Python binaries.
    static func bundledPythonDynamicLibraryEnvironment(
      for executableURL: URL,
      fileManager: FileManager = .default
    ) -> [String: String] {
      let resolved = executableURL.resolvingSymlinksInPath().standardizedFileURL
      // Expected layout:
      //   <Frameworks>/Python.framework/Versions/<ver>/bin/<executable>
      let binDir = resolved.deletingLastPathComponent()
      let versionDir = binDir.deletingLastPathComponent()
      let versionsDir = versionDir.deletingLastPathComponent()
      let frameworkDir = versionsDir.deletingLastPathComponent()
      let frameworksDir = frameworkDir.deletingLastPathComponent()

      guard binDir.lastPathComponent == "bin",
        versionsDir.lastPathComponent == "Versions",
        frameworkDir.lastPathComponent == "Python.framework",
        frameworksDir.lastPathComponent == "Frameworks",
        !versionDir.lastPathComponent.isEmpty
      else {
        return [:]
      }

      var isDir: ObjCBool = false
      guard fileManager.fileExists(atPath: frameworksDir.path, isDirectory: &isDir),
        isDir.boolValue,
        !frameworksDir.path.contains(":")
      else {
        return [:]
      }

      var env: [String: String] = [
        "DYLD_FRAMEWORK_PATH": frameworksDir.path
      ]

      let libDir = versionDir.appendingPathComponent("lib", isDirectory: true)
      var libIsDir: ObjCBool = false
      if fileManager.fileExists(atPath: libDir.path, isDirectory: &libIsDir), libIsDir.boolValue {
        let resolvedLib = libDir.resolvingSymlinksInPath().standardizedFileURL
        let versionPrefix =
          versionDir.path.hasSuffix("/") ? versionDir.path : versionDir.path + "/"
        if resolvedLib.path.hasPrefix(versionPrefix), !resolvedLib.path.contains(":") {
          env["DYLD_LIBRARY_PATH"] = resolvedLib.path
        }
      }
      return env
    }

    private func runBoundedWorkerProcess(
      executableURL: URL,
      arguments: [String],
      environment: [String: String],
      workingDirectory: URL
    ) throws -> ProcessOutcome {
      let process = Process()
      process.executableURL = executableURL
      process.arguments = arguments
      process.environment = environment
      process.currentDirectoryURL = workingDirectory
      process.standardInput = FileHandle.nullDevice

      let stdoutPipe = Pipe()
      let stderrPipe = Pipe()
      process.standardOutput = stdoutPipe
      process.standardError = stderrPipe

      let stdoutCollector = BoundedStandardErrorCollector(limit: 4_096)
      let stderrCollector = BoundedStandardErrorCollector(limit: maxStderrBytes)
      do {
        try stdoutCollector.start(reading: stdoutPipe.fileHandleForReading)
        try stderrCollector.start(reading: stderrPipe.fileHandleForReading)
      } catch {
        stdoutCollector.cancel()
        stderrCollector.cancel()
        throw OfflineFirmwareParserError.processSetupFailed
      }
      defer {
        stdoutCollector.cancel()
        stderrCollector.cancel()
      }

      let exited = DispatchSemaphore(value: 0)
      process.terminationHandler = { _ in exited.signal() }
      do {
        try process.run()
      } catch {
        throw OfflineFirmwareParserError.processSetupFailed
      }
      try? stdoutPipe.fileHandleForWriting.close()
      try? stderrPipe.fileHandleForWriting.close()

      let nanoseconds = Int(max(0.05, timeout) * 1_000_000_000)
      if exited.wait(timeout: .now() + .nanoseconds(nanoseconds)) == .timedOut {
        let pid = process.processIdentifier
        process.terminate()
        var reaped = exited.wait(timeout: .now() + .milliseconds(500)) == .success
        if !reaped, pid > 0 {
          _ = Darwin.kill(pid, SIGKILL)
          reaped = exited.wait(timeout: .now() + .seconds(2)) == .success
        }
        if reaped {
          process.waitUntilExit()
        } else {
          DispatchQueue.global(qos: .utility).async {
            process.waitUntilExit()
          }
        }
        throw OfflineFirmwareParserError.processTimedOut(timeout)
      }
      process.waitUntilExit()

      _ = stdoutCollector.finish()
      let stderrFinished = stderrCollector.finish()
      let redactedStderr = EngineStandardErrorRedactor.redact(
        stderrFinished.data,
        truncated: stderrFinished.truncated,
        secrets: []
      )
      let lastLine =
        redactedStderr
        .split(whereSeparator: \.isNewline)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .last { !$0.isEmpty }
        .map { Self.sanitizeDiagnosticMessage($0, limit: 300) }

      let exitStatus: Int32 =
        process.terminationReason == .exit ? process.terminationStatus : -1
      return ProcessOutcome(exitStatus: exitStatus, stderrLastLine: lastLine)
    }

    /// Defense-in-depth sanitizer/redactor applied to every worker stderr line,
    /// error message, and warning before leaving Adapter A.
    static func sanitizeDiagnosticMessage(_ raw: String, limit: Int) -> String {
      OfflineFirmwareAdapterSupport.sanitizeDiagnosticMessage(raw, limit: limit)
    }

    private struct WorkerResultJSON: Decodable {
      let schemaVersion: Int
      let ok: Bool
      let deviceClass: String?
      let bundleManifestSHA256: String?
      let manifestEntryCount: Int?
      let optionalASMediaPresent: Bool?
      let outputs: [String: WorkerOutputEntry]?
      let warnings: [OfflineFirmwareWarning]?
      let error: WorkerErrorEntry?

      enum CodingKeys: String, CaseIterable, CodingKey {
        case schemaVersion = "schema_version"
        case ok = "ok"
        case deviceClass = "device_class"
        case bundleManifestSHA256 = "bundle_manifest_sha256"
        case outputs = "outputs"
        case warnings = "warnings"
        case error = "error"
        case manifestEntryCount = "manifest_entry_count"
        case optionalASMediaPresent = "optional_asmedia_present"
      }

      init(from decoder: any Decoder) throws {
        try StrictJSONKeyValidator.rejectUnknownKeys(
          from: decoder,
          allowed: Set(CodingKeys.allCases.map(\.rawValue)),
          context: "worker_result"
        )
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        ok = try c.decode(Bool.self, forKey: .ok)
        deviceClass = try StrictJSONKeyValidator.decodeOptionalNoNull(
          String.self, from: c, forKey: .deviceClass, context: "worker_result"
        )
        bundleManifestSHA256 = try StrictJSONKeyValidator.decodeOptionalNoNull(
          String.self, from: c, forKey: .bundleManifestSHA256, context: "worker_result"
        )
        manifestEntryCount = try StrictJSONKeyValidator.decodeOptionalNoNull(
          Int.self, from: c, forKey: .manifestEntryCount, context: "worker_result"
        )
        optionalASMediaPresent = try StrictJSONKeyValidator.decodeOptionalNoNull(
          Bool.self, from: c, forKey: .optionalASMediaPresent, context: "worker_result"
        )
        outputs = try StrictJSONKeyValidator.decodeOptionalNoNull(
          [String: WorkerOutputEntry].self, from: c, forKey: .outputs, context: "worker_result"
        )
        warnings = try StrictJSONKeyValidator.decodeOptionalNoNull(
          [OfflineFirmwareWarning].self, from: c, forKey: .warnings, context: "worker_result"
        )
        error = try StrictJSONKeyValidator.decodeOptionalNoNull(
          WorkerErrorEntry.self, from: c, forKey: .error, context: "worker_result"
        )
      }
    }

    private struct WorkerOutputEntry: Decodable {
      let bytes: UInt64
      let sha256: String

      enum CodingKeys: String, CaseIterable, CodingKey {
        case bytes
        case sha256
      }

      init(from decoder: any Decoder) throws {
        try StrictJSONKeyValidator.rejectUnknownKeys(
          from: decoder,
          allowed: Set(CodingKeys.allCases.map(\.rawValue)),
          context: "worker_output"
        )
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bytes = try c.decode(UInt64.self, forKey: .bytes)
        sha256 = try c.decode(String.self, forKey: .sha256)
      }
    }

    private struct WorkerErrorEntry: Decodable {
      let code: String
      let message: String

      enum CodingKeys: String, CaseIterable, CodingKey {
        case code
        case message
      }

      init(from decoder: any Decoder) throws {
        try StrictJSONKeyValidator.rejectUnknownKeys(
          from: decoder,
          allowed: Set(CodingKeys.allCases.map(\.rawValue)),
          context: "worker_error"
        )
        let c = try decoder.container(keyedBy: CodingKeys.self)
        code = try c.decode(String.self, forKey: .code)
        message = try c.decode(String.self, forKey: .message)
      }
    }

    private func readWorkerResultIfPresent(
      resultDirURL: URL,
      fileName: String
    ) throws -> WorkerResultJSON? {
      let dirFD = open(resultDirURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else { return nil }
      defer { Darwin.close(dirFD) }

      var dirStat = stat()
      guard fstat(dirFD, &dirStat) == 0 else { return nil }

      let fd = openat(dirFD, fileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      if fd < 0 {
        if errno == ENOENT { return nil }
        throw OfflineFirmwareParserError.invalidWorkerResult("cannot open result JSON safely")
      }
      defer { Darwin.close(fd) }

      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_nlink == 1,
        st.st_uid == expectedOwner,
        st.st_dev == dirStat.st_dev,
        (st.st_mode & 0o7777) == 0o600,
        st.st_size > 0,
        UInt64(st.st_size) <= maxResultBytes
      else {
        throw OfflineFirmwareParserError.invalidWorkerResult("unsafe result JSON metadata")
      }

      let data: Data
      do {
        (data, _) = try FirmwareBundlePOSIX.readBoundedFileAndHash(
          fd: fd,
          relativePath: fileName,
          maxBytes: maxResultBytes
        )
        try StrictJSONKeyValidator.rejectDuplicateKeys(in: data)
      } catch {
        throw OfflineFirmwareParserError.invalidWorkerResult(
          "malformed or duplicate-key result JSON")
      }

      do {
        return try JSONDecoder().decode(WorkerResultJSON.self, from: data)
      } catch {
        let safeDesc = Self.sanitizeDiagnosticMessage(error.localizedDescription, limit: 256)
        throw OfflineFirmwareParserError.invalidWorkerResult(
          "failed to decode result JSON: \(safeDesc)"
        )
      }
    }

    private func verifyWorkerReportedOutputs(
      _ reported: [String: WorkerOutputEntry],
      reportedManifestEntryCount: Int,
      reportedOptionalASMediaPresent: Bool,
      matches verified: VerifiedFirmwareOutputContract
    ) throws {
      guard reportedManifestEntryCount == verified.manifestEntryCount else {
        throw OfflineFirmwareParserError.workerResultMismatch(
          "reported manifest_entry_count (\(reportedManifestEntryCount)) differs from verified (\(verified.manifestEntryCount))"
        )
      }
      let actualASMediaPresent = verified.optionalASMediaBinary != nil
      guard reportedOptionalASMediaPresent == actualASMediaPresent else {
        throw OfflineFirmwareParserError.workerResultMismatch(
          "reported optional_asmedia_present (\(reportedOptionalASMediaPresent)) differs from verified (\(actualASMediaPresent))"
        )
      }
      var expected: [String: VerifiedOutputArtifact] = [
        verified.firmwareTar.relativePath: verified.firmwareTar,
        verified.firmwareCPIO.relativePath: verified.firmwareCPIO,
        verified.manifestTxt.relativePath: verified.manifestTxt,
        verified.fallbackArchiveTarGz.relativePath: verified.fallbackArchiveTarGz,
      ]
      if let asm = verified.optionalASMediaBinary {
        expected[asm.relativePath] = asm
      }
      guard Set(reported.keys) == Set(expected.keys) else {
        throw OfflineFirmwareParserError.workerResultMismatch(
          "reported output keys differ from verified artifacts"
        )
      }
      for (key, artifact) in expected {
        guard let rep = reported[key],
          rep.bytes == artifact.sizeBytes,
          rep.sha256 == artifact.sha256
        else {
          throw OfflineFirmwareParserError.workerResultMismatch(
            "reported digest/size mismatch for \(key)"
          )
        }
      }
    }
  }
#endif
