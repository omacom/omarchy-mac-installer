import Compression
import Foundation

/// Parsed semantic version from aura's embedded `##aura_ver##` banner
/// (for example `1.0.0b18-gbddf4541` or `1.0.0`). Beta releases sort before the
/// corresponding final release (`1.0.0b17 < 1.0.0b18 < 1.0.0 < 1.0.1`).
public struct AuraStage2Version: Comparable, Equatable, Sendable, CustomStringConvertible {
  public let major: Int
  public let minor: Int
  public let patch: Int
  /// `nil` means final release; a non-nil integer is a `b<N>` prerelease.
  public let beta: Int?

  /// Minimum live Stage 2 version required before switching Stage 1 to Mach-O.
  /// Matches the bundled `aura-boot.macho` Stage 1 (4.6 stable ships 1.0.0b18).
  public static let minimumConfinedUpdate = AuraStage2Version(
    major: 1, minor: 0, patch: 0, beta: 18)

  public init(major: Int, minor: Int, patch: Int, beta: Int? = nil) {
    self.major = major
    self.minor = minor
    self.patch = patch
    self.beta = beta
  }

  public var description: String {
    if let beta { return "\(major).\(minor).\(patch)b\(beta)" }
    return "\(major).\(minor).\(patch)"
  }

  public static func parse(_ raw: String) -> AuraStage2Version? {
    guard !raw.isEmpty else { return nil }
    let core: Substring
    if let suffix = raw.firstIndex(where: { $0 == "-" || $0 == "+" }) {
      core = raw[..<suffix]
    } else {
      core = raw[...]
    }
    let parts = core.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3,
      let major = Int(parts[0]), major >= 0,
      let minor = Int(parts[1]), minor >= 0
    else { return nil }
    let tail = parts[2]
    if let betaIndex = tail.firstIndex(of: "b") {
      let patchPart = tail[..<betaIndex]
      let betaPart = tail[tail.index(after: betaIndex)...]
      guard !patchPart.isEmpty, !betaPart.isEmpty,
        patchPart.allSatisfy(\.isASCII), patchPart.allSatisfy(\.isNumber),
        betaPart.allSatisfy(\.isASCII), betaPart.allSatisfy(\.isNumber),
        let patch = Int(patchPart), let beta = Int(betaPart)
      else { return nil }
      return AuraStage2Version(major: major, minor: minor, patch: patch, beta: beta)
    }
    guard !tail.isEmpty, tail.allSatisfy(\.isASCII), tail.allSatisfy(\.isNumber),
      let patch = Int(tail)
    else { return nil }
    return AuraStage2Version(major: major, minor: minor, patch: patch, beta: nil)
  }

  public static func < (lhs: AuraStage2Version, rhs: AuraStage2Version) -> Bool {
    if lhs.major != rhs.major { return lhs.major < rhs.major }
    if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
    if lhs.patch != rhs.patch { return lhs.patch < rhs.patch }
    switch (lhs.beta, rhs.beta) {
    case (.some(let a), .some(let b)): return a < b
    case (.some, .none): return true
    case (.none, .some), (.none, .none): return false
    }
  }
}

public enum Stage2ValidationError: Error, LocalizedError, Equatable, Sendable {
  case empty
  case exceedsExecuteWindowSlot(bytes: Int)
  case auraUpdateRequired(found: String?)
  case malformedBundle(reason: String)
  case ubootUpdateRequired

  public var errorDescription: String? {
    switch self {
    case .empty:
      return "The installed startup bundle on the EFI partition is empty."
    case .exceedsExecuteWindowSlot(let bytes):
      return
        "The installed startup bundle is \(bytes) bytes, which exceeds the 16 MiB slot required for Mach-O boot. Update Omarchy in Linux first, then retry."
    case .auraUpdateRequired(let found):
      if let found {
        return
          "The installed Aura Stage 2 (\(found)) is too old for Mach-O boot. Update Omarchy in Linux first, then retry the bootloader update."
      }
      return
        "This installation still boots legacy m1n1 Stage 2. Update Omarchy in Linux first, then retry the bootloader update."
    case .malformedBundle(let reason):
      return
        "The installed startup bundle on the EFI partition could not be verified (\(reason)). Update Omarchy in Linux first, then retry."
    case .ubootUpdateRequired:
      return
        "The installed U-Boot lacks execute-window support (aurora,ctxr-exec-window). Update Omarchy in Linux first, then retry the bootloader update."
    }
  }
}

public struct InspectedLiveStage2: Equatable, Sendable {
  public let auraVersion: AuraStage2Version
  public let auraVersionRaw: String
  public let dtbCount: Int
  public let ubootBytes: Int
  public let totalBytes: Int
}

/// Validates a live ESP `m1n1/boot.bin` before switching an execute-window Mac
/// from raw Stage 1 to padded Mach-O Stage 1.
public enum LiveStage2Validator {
  static let auraLoadMagic = Data("AURALOAD".utf8)
  static let auraVersionMarker = Data("##aura_ver##".utf8)
  static let fdtMagic: [UInt8] = [0xD0, 0x0D, 0xFE, 0xED]
  static let ctxrWindowProperty = Data("aurora,ctxr-exec-window".utf8)
  static let maxInflatedUBootBytes = 16 << 20
  static let maxRawStage2Bytes = 64 << 20

  public static func validateForRawMode(_ data: Data) throws {
    guard !data.isEmpty else { throw Stage2ValidationError.empty }
    guard data.count <= maxRawStage2Bytes else {
      throw Stage2ValidationError.malformedBundle(reason: "bundle exceeds 64 MiB")
    }
  }

  /// Extracts the `##aura_ver##` version from a staged Mach-O Stage 1's
  /// `__TEXT_EXEC` segment so the required live Stage 2 version automatically
  /// tracks the bundled Stage 1 (never dropping below `minimumConfinedUpdate`).
  public static func extractAuraVersion(fromMachOStage1 stage1: Data) throws -> AuraStage2Version {
    let (segments, _) = try MachOBootObject.layout(stage1)
    guard let code = segments["__TEXT_EXEC"] else {
      throw Stage2ValidationError.malformedBundle(reason: "Stage 1 lacks __TEXT_EXEC")
    }
    let start = Int(code.fileoff)
    let end = start + Int(code.filesize)
    guard start >= 0, end <= stage1.count else {
      throw Stage2ValidationError.malformedBundle(reason: "Stage 1 __TEXT_EXEC out of range")
    }
    let codeSlice = stage1[start..<end]
    guard let markerRange = codeSlice.range(of: auraVersionMarker) else {
      throw Stage2ValidationError.malformedBundle(reason: "Stage 1 lacks ##aura_ver##")
    }
    let versionSlice = codeSlice[
      markerRange.upperBound..<min(markerRange.upperBound + 128, codeSlice.endIndex)]
    guard let nul = versionSlice.firstIndex(of: 0) else {
      throw Stage2ValidationError.malformedBundle(reason: "unterminated Stage 1 Aura version")
    }
    let raw = String(decoding: versionSlice[..<nul], as: UTF8.self)
    guard let parsed = AuraStage2Version.parse(raw) else {
      throw Stage2ValidationError.malformedBundle(reason: "unparseable Stage 1 Aura version \(raw)")
    }
    return parsed
  }

  public static func requiredStage2Version(forMachOStage1 stage1: Data) throws -> AuraStage2Version
  {
    let stage1Version = try extractAuraVersion(fromMachOStage1: stage1)
    return max(stage1Version, .minimumConfinedUpdate)
  }

  public static func validateForConfinedMode(
    _ data: Data, minimumVersion: AuraStage2Version = .minimumConfinedUpdate
  ) throws -> InspectedLiveStage2 {
    guard !data.isEmpty else { throw Stage2ValidationError.empty }
    guard UInt64(data.count) <= ExecuteWindow.auraSlot else {
      throw Stage2ValidationError.exceedsExecuteWindowSlot(bytes: data.count)
    }

    let bytes = [UInt8](data)
    let headerStart = MachOBootObject.loadHeaderOffset
    guard bytes.count >= headerStart + 24,
      bytes[headerStart..<(headerStart + 8)].elementsEqual(auraLoadMagic)
    else {
      throw Stage2ValidationError.auraUpdateRequired(found: nil)
    }

    func u32LE(_ offset: Int) -> UInt32 {
      (0..<4).reduce(UInt32(0)) { $0 | UInt32(bytes[offset + $1]) << (8 * $1) }
    }
    func u64LE(_ offset: Int) -> UInt64 {
      UInt64(u32LE(offset)) | UInt64(u32LE(offset + 4)) << 32
    }
    func u32BE(_ offset: Int) -> UInt32 {
      (0..<4).reduce(UInt32(0)) { ($0 << 8) | UInt32(bytes[offset + $1]) }
    }

    let loadVersion = u32LE(headerStart + 8)
    guard loadVersion == 1 else {
      throw Stage2ValidationError.malformedBundle(
        reason: "unsupported AURALOAD version \(loadVersion)")
    }
    let imageSize = u64LE(headerStart + 16)
    guard imageSize >= UInt64(headerStart + 24), imageSize <= UInt64(bytes.count) else {
      throw Stage2ValidationError.malformedBundle(reason: "invalid AURALOAD image size")
    }

    // Locate `##aura_ver##` strictly within the aura Stage 2 binary prefix.
    let auraPrefix = Data(bytes[0..<Int(imageSize)])
    guard let markerRange = auraPrefix.range(of: auraVersionMarker) else {
      throw Stage2ValidationError.auraUpdateRequired(found: nil)
    }
    let versionSlice = auraPrefix[
      markerRange
        .upperBound..<min(
          markerRange.upperBound + 128, auraPrefix.endIndex)]
    guard let nul = versionSlice.firstIndex(of: 0) else {
      throw Stage2ValidationError.malformedBundle(reason: "unterminated Aura version string")
    }
    let versionRaw = String(decoding: versionSlice[..<nul], as: UTF8.self)
    guard let parsedVersion = AuraStage2Version.parse(versionRaw) else {
      throw Stage2ValidationError.malformedBundle(reason: "unparseable Aura version \(versionRaw)")
    }
    guard parsedVersion >= minimumVersion else {
      throw Stage2ValidationError.auraUpdateRequired(found: versionRaw)
    }

    // Walk concatenated FDT blobs immediately following aura's binary prefix.
    var offset = Int(imageSize)
    var dtbCount = 0
    while offset + 8 <= bytes.count && bytes[offset..<(offset + 4)].elementsEqual(fdtMagic) {
      let totalSize = Int(u32BE(offset + 4))
      guard totalSize >= 40, totalSize <= bytes.count - offset else {
        throw Stage2ValidationError.malformedBundle(reason: "truncated device tree blob")
      }
      offset += totalSize
      dtbCount += 1
    }
    guard dtbCount >= 1 else {
      throw Stage2ValidationError.malformedBundle(reason: "no device trees after Aura Stage 2")
    }

    // Parse the RFC 1952 gzip header and inflate raw DEFLATE U-Boot payload.
    let deflateStart = try gzipDeflateStart(bytes: bytes, offset: offset)
    let uboot = try inflateRawDeflate(
      bytes: bytes, from: deflateStart, maximumBytes: maxInflatedUBootBytes)
    guard uboot.range(of: ctxrWindowProperty) != nil else {
      throw Stage2ValidationError.ubootUpdateRequired
    }

    return InspectedLiveStage2(
      auraVersion: parsedVersion, auraVersionRaw: versionRaw, dtbCount: dtbCount,
      ubootBytes: uboot.count, totalBytes: data.count)
  }

  private static func gzipDeflateStart(bytes: [UInt8], offset: Int) throws -> Int {
    guard offset + 10 <= bytes.count,
      bytes[offset] == 0x1F, bytes[offset + 1] == 0x8B, bytes[offset + 2] == 0x08
    else {
      throw Stage2ValidationError.malformedBundle(reason: "missing gzipped U-Boot payload")
    }
    let flags = bytes[offset + 3]
    guard flags & 0xE0 == 0 else {
      throw Stage2ValidationError.malformedBundle(reason: "invalid gzip header flags")
    }
    var cursor = offset + 10
    if flags & 0x04 != 0 {  // FEXTRA
      guard cursor + 2 <= bytes.count else {
        throw Stage2ValidationError.malformedBundle(reason: "truncated gzip extra field")
      }
      let extraLength = Int(bytes[cursor]) | (Int(bytes[cursor + 1]) << 8)
      cursor += 2
      guard extraLength <= bytes.count - cursor else {
        throw Stage2ValidationError.malformedBundle(reason: "truncated gzip extra payload")
      }
      cursor += extraLength
    }
    if flags & 0x08 != 0 {  // FNAME
      guard let nul = bytes[cursor...].firstIndex(of: 0) else {
        throw Stage2ValidationError.malformedBundle(reason: "unterminated gzip filename")
      }
      cursor = nul + 1
    }
    if flags & 0x10 != 0 {  // FCOMMENT
      guard let nul = bytes[cursor...].firstIndex(of: 0) else {
        throw Stage2ValidationError.malformedBundle(reason: "unterminated gzip comment")
      }
      cursor = nul + 1
    }
    if flags & 0x02 != 0 {  // FHCRC
      guard cursor + 2 <= bytes.count else {
        throw Stage2ValidationError.malformedBundle(reason: "truncated gzip header CRC")
      }
      cursor += 2
    }
    guard cursor < bytes.count else {
      throw Stage2ValidationError.malformedBundle(reason: "empty gzip payload")
    }
    return cursor
  }

  private static func inflateRawDeflate(
    bytes: [UInt8], from start: Int, maximumBytes: Int
  ) throws -> Data {
    var stream = compression_stream(
      dst_ptr: UnsafeMutablePointer<UInt8>.allocate(capacity: 1), dst_size: 0,
      src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!, src_size: 0, state: nil)
    let dummyDst = stream.dst_ptr
    defer { dummyDst.deallocate() }
    guard
      compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
        == COMPRESSION_STATUS_OK
    else {
      throw Stage2ValidationError.malformedBundle(reason: "cannot initialize U-Boot decompressor")
    }
    defer { compression_stream_destroy(&stream) }

    let chunkSize = 64 * 1024
    let outBuffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
    defer { outBuffer.deallocate() }

    var result = Data()
    try bytes.withUnsafeBufferPointer { source in
      guard let base = source.baseAddress else {
        throw Stage2ValidationError.malformedBundle(reason: "empty gzip payload")
      }
      stream.src_ptr = base + start
      stream.src_size = bytes.count - start
      while true {
        stream.dst_ptr = outBuffer
        stream.dst_size = chunkSize
        let status = compression_stream_process(
          &stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
        let produced = chunkSize - stream.dst_size
        if produced > 0 {
          guard result.count + produced <= maximumBytes else {
            throw Stage2ValidationError.malformedBundle(reason: "U-Boot exceeds 16 MiB")
          }
          result.append(outBuffer, count: produced)
        }
        switch status {
        case COMPRESSION_STATUS_OK:
          if produced == 0 && stream.src_size == 0 {
            throw Stage2ValidationError.malformedBundle(reason: "truncated U-Boot stream")
          }
          continue
        case COMPRESSION_STATUS_END:
          return
        default:
          throw Stage2ValidationError.malformedBundle(reason: "corrupt gzipped U-Boot stream")
        }
      }
    }
    guard !result.isEmpty else {
      throw Stage2ValidationError.malformedBundle(reason: "empty inflated U-Boot")
    }
    return result
  }
}

extension Stage1Configuration {
  /// Fills an aura Stage 1 image (raw or Mach-O boot object) with `espUUID`
  /// (canonical lowercase, matching `omarchy_asahi.py`) and `stage2Path`.
  /// Accepts both unfilled template blocks (all-zero UUID/CRC) and already-filled
  /// blocks, enforcing version 1 and requiring the block to lie inside `__TEXT_EXEC`
  /// when `image` is a Mach-O boot object.
  public static func fill(
    _ image: Data, espUUID: String, stage2Path: String, proxyWindowMs: UInt32 = 0
  ) throws -> Data {
    guard let parsed = UUID(uuidString: espUUID),
      parsed.uuidString != "00000000-0000-0000-0000-000000000000"
    else {
      throw Invalid(reason: "its startup partition UUID is invalid")
    }
    let canonicalUUID = parsed.uuidString.lowercased()
    let encodedPath = Array((";" + stage2Path).utf8)
    guard !stage2Path.isEmpty, encodedPath.count < pathRange.count,
      stage2Path.utf8.allSatisfy({ $0 >= 0x20 && $0 < 0x7F && $0 != 0x3B && $0 != 0x5C }),
      stage2Path.split(separator: "/", omittingEmptySubsequences: false).allSatisfy({
        !$0.isEmpty && $0 != "." && $0 != ".."
      })
    else {
      throw Invalid(reason: "its Stage 2 path cannot be stored")
    }
    guard proxyWindowMs <= 99_999 else {
      throw Invalid(reason: "its proxy window is out of range")
    }

    let data = Data(image)
    let blockLength = magic.count + pathRange.upperBound + 4
    guard let first = data.range(of: magic),
      data.range(of: magic, in: first.upperBound..<data.endIndex) == nil,
      first.lowerBound + blockLength <= data.endIndex
    else {
      throw Invalid(reason: "it has no single configuration block")
    }

    // If this is a Mach-O image, verify the full layout and require the config
    // block to sit inside __TEXT_EXEC (matching omarchy_asahi.py).
    if data.count >= 4,
      data[0] == 0xCF && data[1] == 0xFA && data[2] == 0xED && data[3] == 0xFE
    {
      let (segments, _) = try MachOBootObject.layout(data)
      guard let code = segments["__TEXT_EXEC"] else {
        throw Invalid(reason: "it has no __TEXT_EXEC segment")
      }
      let start = Int(code.fileoff)
      let end = start + Int(code.filesize)
      guard first.lowerBound >= start, first.lowerBound + blockLength <= end else {
        throw Invalid(reason: "its configuration block is outside __TEXT_EXEC")
      }
    }

    let versionBytes = [UInt8](data[first.upperBound..<(first.upperBound + 4)])
    let version = (0..<4).reduce(UInt32(0)) { $0 | UInt32(versionBytes[$1]) << (8 * $1) }
    guard version == 1 else {
      throw Invalid(reason: "its version is not supported")
    }

    var body = [UInt8]()
    body.reserveCapacity(pathRange.upperBound)
    body += withUnsafeBytes(of: UInt32(1).littleEndian, Array.init)
    body += withUnsafeBytes(of: proxyWindowMs.littleEndian, Array.init)
    let uuidBytes = Array(canonicalUUID.utf8)
    body += uuidBytes
    body += [UInt8](repeating: 0, count: uuidRange.count - uuidBytes.count)
    body += encodedPath
    body += [UInt8](repeating: 0, count: pathRange.count - encodedPath.count)
    let checksum = withUnsafeBytes(of: crc32(body).littleEndian, Array.init)

    var result = data
    result.replaceSubrange(
      first.upperBound..<(first.upperBound + pathRange.upperBound + 4),
      with: body + checksum)
    return result
  }
}

/// Distinguishes a first-time Recovery enrollment from an in-place Stage 1
/// bootloader update so interrupted updates resume through `update()`, never
/// falling back to `install()`'s first-install account gate.
public enum RecoveryOperationKind: String, Codable, Equatable, Sendable {
  case install
  case update
}

/// Explicit marker written by the macOS stager at `InstallData/update-request.json`
/// so Recovery enters Update mode only when an update was deliberately staged
/// (never hijacking older stubs whose receipt predates `mode` or `stage1SHA256`).
public struct RecoveryUpdateRequest: Codable, Equatable, Sendable {
  public static let fileName = "update-request.json"
  public let schema: Int
  public let toMode: String
  public let stage1SHA256: String

  public init(schema: Int = 1, toMode: String, stage1SHA256: String) {
    self.schema = schema
    self.toMode = toMode
    self.stage1SHA256 = stage1SHA256
  }

  public static func decode(_ data: Data) throws -> RecoveryUpdateRequest {
    guard
      let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
      Set(object.keys) == ["schema", "toMode", "stage1SHA256"],
      let schema = object["schema"] as? Int, schema == 1,
      let toMode = object["toMode"] as? String, ["raw", "macho"].contains(toMode),
      let sha = object["stage1SHA256"] as? String,
      sha.count == 64, sha.allSatisfy({ "0123456789abcdef".contains($0) })
    else {
      throw RecoveryBootloaderUpdateState.PolicyError(
        message: "The staged bootloader update request is invalid.")
    }
    return RecoveryUpdateRequest(schema: schema, toMode: toMode, stage1SHA256: sha)
  }
}

/// Pure, filesystem-independent decision rules for in-place Stage 1 bootloader
/// updates (`raw -> macho` forward and `macho -> raw` rollback).
public enum RecoveryBootloaderUpdateState {
  public struct PolicyError: Error, LocalizedError, Equatable, Sendable {
    public let message: String
    public var errorDescription: String? { message }
  }

  /// True when Recovery should run `update()` instead of `install()` or repair.
  /// An interrupted journal always wins so crashed updates resume through
  /// `update()`; otherwise an explicit `update-request.json` matching the staged
  /// config and manifest is required.
  public static func isPendingUpdate(
    configuredMode: String,
    stagedStage1SHA256: String,
    receipt: [String: Any]?,
    updateRequest: RecoveryUpdateRequest?,
    pendingJournalKind: RecoveryOperationKind?
  ) -> Bool {
    if let pendingJournalKind {
      return pendingJournalKind == .update
    }
    guard let receipt, receipt["status"] as? String == "installed",
      let request = updateRequest,
      request.toMode == configuredMode,
      request.stage1SHA256 == stagedStage1SHA256
    else { return false }
    let installedMode = receipt["mode"] as? String
    let installedStage1 = receipt["stage1SHA256"] as? String
    return installedMode != configuredMode || installedStage1 != stagedStage1SHA256
  }

  /// Defense-in-depth: MacBook Neo (`j700ap`) requires `-nca` in `bputil` so
  /// custom boot arguments remain enabled. Case-insensitive because `hw.target`
  /// reports `J700AP`.
  public static func requireNeoCustomBootArguments(
    allowCustomBootArguments: Bool, hardwareTarget: String
  ) throws {
    if hardwareTarget.lowercased() == "j700ap" && !allowCustomBootArguments {
      throw PolicyError(
        message:
          "This MacBook Neo update configuration is missing custom boot argument authorization. Re-stage the bootloader update from macOS."
      )
    }
  }

  /// Builds the updated `installation.json` receipt starting from `previous`
  /// so existing recovery-account flags, `nestedVirtualization`, and any other
  /// unknown fields are preserved verbatim.
  public static func updatedReceipt(
    previous: [String: Any],
    mode: String,
    stage2Path: String,
    stage1SHA256: String,
    stage2SHA256: String,
    operationPath: String
  ) -> [String: Any] {
    var updated = previous
    updated["schema"] = 1
    updated["mode"] = mode
    updated["stage2Path"] = stage2Path
    updated["stage1SHA256"] = stage1SHA256
    updated["stage2SHA256"] = stage2SHA256
    updated["status"] = "installed"
    updated["operation"] = operationPath
    return updated
  }

  /// Refreshes `AuraPayloads/manifest.json` after validating live `m1n1/boot.bin`
  /// so subsequent `aura recover` runs restore the live Stage 2 instead of an
  /// obsolete 4.5 `m1n1-aurora` copy. Only updates `defaultMode` if present.
  public static func refreshedManifest(
    _ manifest: [String: Any],
    stage2Data: Data,
    mode: String,
    espStage2Path: String
  ) throws -> [String: Any] {
    guard manifest["schema"] as? Int == 2,
      var files = manifest["files"] as? [String: [String: Any]]
    else {
      throw PolicyError(message: "The recovery payload manifest is invalid.")
    }
    var updated = manifest
    if manifest["defaultMode"] != nil {
      updated["defaultMode"] = mode
    }
    var modes = (manifest["modes"] as? [String: [String: Any]]) ?? [:]
    var modeEntry = modes[mode] ?? [:]
    modeEntry["espPath"] = espStage2Path
    modes[mode] = modeEntry
    updated["modes"] = modes
    files["raw/boot.bin"] = [
      "sha256": RecoveryDigest.sha256(stage2Data),
      "bytes": stage2Data.count,
    ]
    updated["files"] = files
    return updated
  }
}
