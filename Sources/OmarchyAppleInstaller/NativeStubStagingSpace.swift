#if os(macOS)
  import Darwin
  import Foundation

  /// macOS lacks the free space an installation step needs on the volume that
  /// holds the helper's staging directory. Both values are `statfs` `f_bavail`
  /// bytes (excluding Finder purgeable space).
  public struct MacOSFreeSpaceShortfall: Error, Equatable, Sendable {
    public let requiredBytes: UInt64
    public let availableBytes: UInt64

    public init(requiredBytes: UInt64, availableBytes: UInt64) {
      self.requiredBytes = requiredBytes
      self.availableBytes = availableBytes
    }

    static let summaryPrefix = "macOS needs "

    /// One printable-ASCII sentence whose rounded figures always add up:
    /// required rounds up and available rounds down to a tenth of a GB.
    public var summary: String {
      let required = Self.tenths(requiredBytes, roundingUp: true)
      let available = Self.tenths(availableBytes, roundingUp: false)
      let missing = max(required - min(required, available), 1)
      return "\(Self.summaryPrefix)\(Self.gigabytes(required)) free to prepare the installation "
        + "and has \(Self.gigabytes(available)). Free up \(Self.gigabytes(missing)), "
        + "then try again."
    }

    public static func isSummary(_ text: String) -> Bool {
      text.hasPrefix(summaryPrefix)
        && text.contains(" free to prepare the installation and has ")
        && text.hasSuffix(", then try again.")
    }

    private static func tenths(_ bytes: UInt64, roundingUp: Bool) -> UInt64 {
      let unit: UInt64 = 100_000_000
      return bytes / unit + (roundingUp && bytes % unit != 0 ? 1 : 0)
    }

    private static func gigabytes(_ tenths: UInt64) -> String {
      "\(tenths / 10).\(tenths % 10) GB"
    }
  }

  /// Free-space budget for staging and decoding a restore stub on macOS
  /// (floor + decode headroom + cached ranges + decoder input/output copies).
  /// Mirrors Aurora's `NativeStubStagingRequirement` formula using `statfs`
  /// `f_bavail` so Finder purgeable space is never counted.
  public struct NativeStubStagingRequirement: Equatable, Sendable {
    /// Minimum reserve kept free on the macOS volume (4 GiB).
    public static let floorBytes: UInt64 = 4 << 30
    /// Headroom for concurrent macOS writes during AEA decode (1 GiB).
    public static let decodeHeadroomBytes: UInt64 = 1 << 30
    /// Largest single HTTP range read retained during staging (8 MiB).
    public static let largestRangeBytes: UInt64 = 8 << 20

    /// Conservative AEA-encoded Recovery BaseSystem ceiling for macOS 26/27
    /// stubs when the member size has not been inspected yet (~2 GiB).
    public static let defaultEncryptedDecodeMemberBytes: UInt64 = 2 << 30

    public let cacheBytes: UInt64
    public let largestDecodeBytes: UInt64

    public init(cacheBytes: UInt64 = 0, largestDecodeBytes: UInt64 = 0) {
      self.cacheBytes = cacheBytes
      self.largestDecodeBytes = largestDecodeBytes
    }

    /// Free space needed to decode an encrypted AEA member once staged:
    /// `floorBytes + 2 * memberBytes + decodeHeadroomBytes`.
    public static func decodeFreeBytes(memberBytes: UInt64) -> UInt64 {
      let (doubled, dOverflow) = memberBytes.multipliedReportingOverflow(by: 2)
      guard !dOverflow else { return .max }
      let (withFloor, fOverflow) = floorBytes.addingReportingOverflow(doubled)
      guard !fOverflow else { return .max }
      let (total, hOverflow) = withFloor.addingReportingOverflow(decodeHeadroomBytes)
      return hOverflow ? .max : total
    }

    public var fetchingFreeBytes: UInt64 {
      let (withCache, cOverflow) = Self.floorBytes.addingReportingOverflow(cacheBytes)
      guard !cOverflow else { return .max }
      let (total, rOverflow) = withCache.addingReportingOverflow(Self.largestRangeBytes)
      return rOverflow ? .max : total
    }

    public var requiredFreeBytes: UInt64 {
      let fetching = fetchingFreeBytes
      guard largestDecodeBytes > 0 else { return fetching }
      let decode = Self.decodeFreeBytes(memberBytes: largestDecodeBytes)
      let (withCache, cOverflow) = decode.addingReportingOverflow(cacheBytes)
      guard !cOverflow else { return .max }
      let (decodeTotal, mOverflow) = withCache.addingReportingOverflow(largestDecodeBytes)
      guard !mOverflow else { return .max }
      return max(fetching, decodeTotal)
    }

    /// Returns the requirement for the remaining uncached portion.
    public func remaining(cachedBytes: UInt64) -> Self {
      Self(
        cacheBytes: cacheBytes - min(cacheBytes, cachedBytes),
        largestDecodeBytes: largestDecodeBytes
      )
    }

    /// Default conservative requirement for a stub version (unencrypted
    /// 13.5/14.8.3 vs encrypted AEA 26.x/27.2 requiring ~11 GiB free).
    public static func conservative(forStubVersion version: String) -> Self {
      guard
        let versionKey = try? FirmwareVersionKey(version),
        let threshold = try? FirmwareVersionKey(FirmwareCatalog.macOS26Threshold),
        let comparison = try? FirmwareVersionKey.compare(versionKey, threshold),
        comparison != .orderedAscending
      else {
        return Self(cacheBytes: 0, largestDecodeBytes: 0)
      }
      return Self(
        cacheBytes: 0,
        largestDecodeBytes: defaultEncryptedDecodeMemberBytes
      )
    }

    /// Reads `statfs` `f_bavail * f_bsize` (non-purgeable free space) for the
    /// staging directory or its immediate parent if the directory does not
    /// exist yet.
    public static func availableFreeBytes(at directory: URL) -> UInt64? {
      for candidate in [directory, directory.deletingLastPathComponent()] {
        var info = statfs()
        if statfs(candidate.path, &info) == 0 {
          let (bytes, overflow) = UInt64(info.f_bavail).multipliedReportingOverflow(
            by: UInt64(info.f_bsize)
          )
          return overflow ? .max : bytes
        }
      }
      return nil
    }

    /// Fails closed with `MacOSFreeSpaceShortfall` when `availableBytes` is
    /// strictly below `requiredFreeBytes`.
    public func verify(
      at directory: URL,
      freeBytesProvider: (URL) -> UInt64? = NativeStubStagingRequirement.availableFreeBytes(at:)
    ) throws {
      let required = requiredFreeBytes
      guard let available = freeBytesProvider(directory) else {
        throw MacOSFreeSpaceShortfall(requiredBytes: required, availableBytes: 0)
      }
      if available < required {
        throw MacOSFreeSpaceShortfall(requiredBytes: required, availableBytes: available)
      }
    }
  }
#endif
