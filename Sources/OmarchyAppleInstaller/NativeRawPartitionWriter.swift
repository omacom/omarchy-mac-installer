#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import OmarchyInstallerSystem

  /// Errors raised by `NativeRawPartitionWriter` and receipt I/O.
  public enum NativeRawPartitionWriterError: Error, Equatable, Sendable {
    case invalidChunkSize(Int)
    case invalidPartitionIdentifier(String)
    case invalidPartitionUUID(String)
    case invalidImageSize(declared: UInt64, partitionSize: UInt64)
    case invalidReadbackAttempts(Int)
    case readbackRequiredForBootPartition
    case unauthenticatedImageSource
    case unauthorizedPartitionTarget(String)
    case livePartitionIdentityMismatch(String)
    case unsafeDevicePath(String)
    case notRawCharacterDevice(String)
    case openFailed(String, Int32)
    case sourceStreamLengthMismatch(expected: UInt64, actual: UInt64)
    case sourceStreamExceedsDeclaredLength(declared: UInt64)
    case sourceCRCMismatch(expected: UInt32, actual: UInt32)
    case sourceDigestMismatch(expected: SHA256Digest, actual: SHA256Digest)
    case writeFailed(Int32)
    case invalidWriteProgress(written: Int, remaining: Int)
    case synchronizeFailed(Int32)
    case closeFailed(Int32)
    case readFailed(Int32)
    case readbackTruncated(expected: UInt64, actual: UInt64)
    case readbackInvalidProgress(read: Int, remaining: Int)
    case readbackDigestMismatch(expected: SHA256Digest, actual: SHA256Digest, attempts: Int)
    case invalidReceipt(String)
    case receiptIOFailed(String, Int32)
    case unsafeReceiptPath(String)
  }

  /// IEEE 802.3 CRC-32 accumulator matching Python's `zlib.crc32` and ZIP CRC-32.
  public struct StreamingCRC32: Sendable, Equatable {
    private static let table: [UInt32] = {
      (0..<256).map { index -> UInt32 in
        var value = UInt32(index)
        for _ in 0..<8 {
          if (value & 1) != 0 {
            value = (value >> 1) ^ 0xEDB8_8320
          } else {
            value >>= 1
          }
        }
        return value
      }
    }()

    private var state: UInt32 = 0xFFFF_FFFF

    public init() {}

    public mutating func update(_ data: Data) {
      data.withUnsafeBytes { raw in
        guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
        var crc = state
        for index in 0..<raw.count {
          let lookup = Int((crc ^ UInt32(base[index])) & 0xFF)
          crc = (crc >> 8) ^ Self.table[lookup]
        }
        state = crc
      }
    }

    public mutating func update(_ buffer: UnsafeRawBufferPointer) {
      guard let base = buffer.bindMemory(to: UInt8.self).baseAddress else { return }
      var crc = state
      for index in 0..<buffer.count {
        let lookup = Int((crc ^ UInt32(base[index])) & 0xFF)
        crc = (crc >> 8) ^ Self.table[lookup]
      }
      state = crc
    }

    public var value: UInt32 {
      ~state
    }

    public static func checksum(_ data: Data) -> UInt32 {
      var hasher = StreamingCRC32()
      hasher.update(data)
      return hasher.value
    }
  }

  /// Target partition metadata approved for a raw image write.
  public struct RawPartitionTarget: Equatable, Sendable {
    public let partitionIdentifier: String
    public let partitionUUID: String
    public let partitionSizeBytes: UInt64

    public init(
      partitionIdentifier: String,
      partitionUUID: String,
      partitionSizeBytes: UInt64
    ) {
      self.partitionIdentifier = partitionIdentifier
      self.partitionUUID = partitionUUID
      self.partitionSizeBytes = partitionSizeBytes
    }
  }

  /// Verifies the live partition table identity of a raw target immediately
  /// before `/dev/rdisk*` is opened writable (`omarchy_asahi.py:2445-2466`).
  public protocol LivePartitionIdentityVerifying: Sendable {
    func verifyLivePartition(partitionIdentifier: String) throws -> StoragePartition
  }

  /// Explicitly permitted raw-image partition roles (`boot.img` / `root.img`).
  /// APFS stub and FAT32 EFI partitions can NEVER be authorized for raw image writes.
  public enum RawImagePartitionRole: String, Equatable, Sendable {
    case boot
    case root

    public var preWriteRole: PreWritePartitionRole {
      switch self {
      case .boot: return .boot
      case .root: return .root
      }
    }
  }

  /// Authorization context binding a raw partition write to an explicit raw
  /// image role (`.boot` or `.root`), a durable pre-write partition receipt,
  /// and freshly verified live partition geometry.
  public struct RawPartitionWriteAuthorization: Sendable {
    public let role: RawImagePartitionRole
    public let receipt: PreWritePartitionReceipt
    public let liveVerifier: any LivePartitionIdentityVerifying

    public init(
      role: RawImagePartitionRole,
      receipt: PreWritePartitionReceipt,
      liveVerifier: any LivePartitionIdentityVerifying
    ) {
      self.role = role
      self.receipt = receipt
      self.liveVerifier = liveVerifier
    }
  }

  /// Readback verification policy for `NativeRawPartitionWriter.writeImage`.
  public enum RawPartitionReadbackPolicy: Equatable, Sendable {
    /// Performs independent reopen + readback SHA-256 verification, retrying
    /// only transient read/truncation I/O errors up to `maxAttempts` (and
    /// failing immediately on any completed digest mismatch).
    case verifyReadback(maxAttempts: Int = NativeRawPartitionWriter.defaultReadbackMaxAttempts)
    /// Accepts `source-sha256-write-flushed-v1` (e.g., `root.img` when full
    /// readback is disabled), still requiring authenticated source integrity
    /// and `DKIOCSYNCHRONIZE` flush.
    case writeFlushedOnly
  }

  /// Cryptographic proof that a `RawImageSource` streams directly from a
  /// retained `O_RDONLY` file descriptor whose enclosing container archive
  /// SHA-256 was authenticated against the signed catalog (`HardenedPayloadImporter`)
  /// and whose `(st_dev, st_ino)` identity was re-verified before streaming.
  ///
  /// The compiler-synthesized memberwise initializer stays `internal` so external
  /// callers cannot forge container authentication; plain CRC-only sources without
  /// explicit per-member SHA-256 remain rejected with `.unauthenticatedImageSource`.
  public struct VerifiedPayloadContainerToken: Equatable, Sendable {
    public let containerSHA256: SHA256Digest
    public let memberPath: String
    public let expectedCRC32: UInt32
  }

  /// Streaming source for a raw partition image (for example a ZIP archive
  /// member stream or regular file).
  public protocol RawImageSource: AnyObject {
    var declaredSizeBytes: UInt64 { get }
    var expectedCRC32: UInt32? { get }
    var expectedSHA256: SHA256Digest? { get }
    var containerAuthentication: VerifiedPayloadContainerToken? { get }
    /// Reads up to `maxBytes` bytes, returning empty `Data` on EOF.
    func read(maxBytes: Int) throws -> Data
  }

  extension RawImageSource {
    public var containerAuthentication: VerifiedPayloadContainerToken? { nil }
  }

  /// In-memory `RawImageSource` backed by `Data`, useful for unit tests and
  /// small synthetic images.
  public final class DataRawImageSource: RawImageSource {
    public let declaredSizeBytes: UInt64
    public let expectedCRC32: UInt32?
    public let expectedSHA256: SHA256Digest?

    private let data: Data
    private let maxChunkBytes: Int?
    private var cursor = 0

    public init(
      data: Data,
      declaredSizeBytes: UInt64? = nil,
      expectedCRC32: UInt32? = nil,
      expectedSHA256: SHA256Digest? = nil,
      maxChunkBytes: Int? = nil
    ) {
      self.data = data
      self.declaredSizeBytes = declaredSizeBytes ?? UInt64(data.count)
      self.expectedCRC32 = expectedCRC32
      self.expectedSHA256 = expectedSHA256
      self.maxChunkBytes = maxChunkBytes
    }

    public func read(maxBytes: Int) throws -> Data {
      guard maxBytes > 0, cursor < data.count else { return Data() }
      let limit = maxChunkBytes.map { min(maxBytes, $0) } ?? maxBytes
      let end = min(data.count, cursor + limit)
      let slice = data.subdata(in: cursor..<end)
      cursor = end
      return slice
    }
  }

  /// Descriptor-backed `RawImageSource` reading from a regular file without
  /// following symlinks.
  public final class FileRawImageSource: RawImageSource {
    public let declaredSizeBytes: UInt64
    public let expectedCRC32: UInt32?
    public let expectedSHA256: SHA256Digest?

    private var descriptor: Int32

    public init(
      fileURL: URL,
      declaredSizeBytes: UInt64? = nil,
      expectedCRC32: UInt32? = nil,
      expectedSHA256: SHA256Digest? = nil
    ) throws {
      let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else {
        throw NativeRawPartitionWriterError.openFailed(fileURL.path, errno)
      }
      var status = stat()
      guard fstat(fd, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG, status.st_size >= 0
      else {
        let code = errno
        Darwin.close(fd)
        throw NativeRawPartitionWriterError.openFailed(fileURL.path, code == 0 ? EINVAL : code)
      }
      self.descriptor = fd
      self.declaredSizeBytes = declaredSizeBytes ?? UInt64(status.st_size)
      self.expectedCRC32 = expectedCRC32
      self.expectedSHA256 = expectedSHA256
    }

    deinit {
      if descriptor >= 0 {
        Darwin.close(descriptor)
      }
    }

    public func read(maxBytes: Int) throws -> Data {
      guard maxBytes > 0, descriptor >= 0 else { return Data() }
      var buffer = Data(count: maxBytes)
      while true {
        let count = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return 0 }
          return Darwin.read(descriptor, base, maxBytes)
        }
        if count < 0 {
          if errno == EINTR { continue }
          throw NativeRawPartitionWriterError.readFailed(errno)
        }
        if count == 0 {
          return Data()
        }
        if count < maxBytes {
          buffer.count = count
        }
        return buffer
      }
    }
  }

  /// Open handle to a raw partition device (or test-injected backing file).
  public protocol RawPartitionDeviceHandle: AnyObject {
    func writeChunk(_ buffer: UnsafeRawBufferPointer) throws -> Int
    func readChunk(into buffer: UnsafeMutableRawBufferPointer) throws -> Int
    func synchronize() throws
    func close() throws
  }

  /// Injectable raw-device opener allowing unit tests to run without touching
  /// any real `/dev/rdisk*` block device.
  public protocol RawPartitionDeviceOpening: Sendable {
    func openRawDevice(
      partitionIdentifier: String,
      writable: Bool
    ) throws -> any RawPartitionDeviceHandle
  }

  /// POSIX descriptor handle for `/dev/rdiskNsM` (character devices use
  /// `omarchy_synchronize_raw_disk` -> `DKIOCSYNCHRONIZE` with a zeroed
  /// `dk_synchronize_t`; non-character descriptors fall back to `fsync`).
  public final class POSIXRawPartitionDeviceHandle: RawPartitionDeviceHandle {
    private var descriptor: Int32
    private let isCharacterDevice: Bool

    public init(descriptor: Int32, isCharacterDevice: Bool) {
      self.descriptor = descriptor
      self.isCharacterDevice = isCharacterDevice
    }

    deinit {
      if descriptor >= 0 {
        Darwin.close(descriptor)
      }
    }

    public func writeChunk(_ buffer: UnsafeRawBufferPointer) throws -> Int {
      guard descriptor >= 0 else {
        throw NativeRawPartitionWriterError.writeFailed(EBADF)
      }
      guard let base = buffer.baseAddress, !buffer.isEmpty else { return 0 }
      while true {
        let written = Darwin.write(descriptor, base, buffer.count)
        if written < 0 {
          if errno == EINTR { continue }
          throw NativeRawPartitionWriterError.writeFailed(errno)
        }
        return written
      }
    }

    public func readChunk(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
      guard descriptor >= 0 else {
        throw NativeRawPartitionWriterError.readFailed(EBADF)
      }
      guard let base = buffer.baseAddress, !buffer.isEmpty else { return 0 }
      while true {
        let count = Darwin.read(descriptor, base, buffer.count)
        if count < 0 {
          if errno == EINTR { continue }
          throw NativeRawPartitionWriterError.readFailed(errno)
        }
        return count
      }
    }

    public func synchronize() throws {
      guard descriptor >= 0 else {
        throw NativeRawPartitionWriterError.synchronizeFailed(EBADF)
      }
      if isCharacterDevice {
        guard omarchy_synchronize_raw_disk(descriptor) == 0 else {
          throw NativeRawPartitionWriterError.synchronizeFailed(errno)
        }
      } else {
        while Darwin.fsync(descriptor) < 0 {
          if errno == EINTR { continue }
          throw NativeRawPartitionWriterError.synchronizeFailed(errno)
        }
      }
    }

    public func close() throws {
      guard descriptor >= 0 else { return }
      let fd = descriptor
      descriptor = -1
      while Darwin.close(fd) < 0 {
        if errno == EINTR { continue }
        throw NativeRawPartitionWriterError.closeFailed(errno)
      }
    }
  }

  /// Live raw character-device opener enforcing `/dev/rdiskNsM`, `O_NOFOLLOW`,
  /// non-symlink `/dev`, and `S_ISCHR` (exact port of `omarchy_image.open_target`).
  public struct POSIXRawPartitionDeviceOpener: RawPartitionDeviceOpening {
    public init() {}

    public static func rawDevicePath(for partitionIdentifier: String) throws -> String {
      guard NativeRawPartitionWriter.isValidPartitionIdentifier(partitionIdentifier) else {
        throw NativeRawPartitionWriterError.invalidPartitionIdentifier(partitionIdentifier)
      }
      return "/dev/r\(partitionIdentifier)"
    }

    public func openRawDevice(
      partitionIdentifier: String,
      writable: Bool
    ) throws -> any RawPartitionDeviceHandle {
      let path = try Self.rawDevicePath(for: partitionIdentifier)
      var devStatus = stat()
      guard lstat("/dev", &devStatus) == 0, (devStatus.st_mode & S_IFMT) == S_IFDIR else {
        throw NativeRawPartitionWriterError.unsafeDevicePath("/dev")
      }
      let flags = (writable ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_CLOEXEC
      let fd = Darwin.open(path, flags)
      guard fd >= 0 else {
        if errno == ELOOP {
          throw NativeRawPartitionWriterError.unsafeDevicePath(path)
        }
        throw NativeRawPartitionWriterError.openFailed(path, errno)
      }
      var status = stat()
      guard fstat(fd, &status) == 0 else {
        let code = errno
        Darwin.close(fd)
        throw NativeRawPartitionWriterError.openFailed(path, code)
      }
      guard (status.st_mode & S_IFMT) == S_IFCHR else {
        Darwin.close(fd)
        throw NativeRawPartitionWriterError.notRawCharacterDevice(path)
      }
      return POSIXRawPartitionDeviceHandle(descriptor: fd, isCharacterDevice: true)
    }
  }

  /// Exact snake_case checkpoint record for `populated_partitions` matching
  /// `omarchy_asahi.py:2413-2431` and `RecoveryAccountHandoff.swift:458-460`.
  public struct PopulatedPartitionCheckpointEntry: Codable, Equatable, Sendable {
    public let name: String
    public let partitionIdentifier: String
    public let partitionUUID: String
    public let partitionSizeBytes: UInt64
    public let population: String
    public let installedBytes: UInt64
    public let verification: String
    public let contentSHA256: String

    public init(
      name: String,
      partitionIdentifier: String,
      partitionUUID: String,
      partitionSizeBytes: UInt64,
      population: String,
      installedBytes: UInt64,
      verification: String,
      contentSHA256: String
    ) {
      self.name = name
      self.partitionIdentifier = partitionIdentifier
      self.partitionUUID = partitionUUID
      self.partitionSizeBytes = partitionSizeBytes
      self.population = population
      self.installedBytes = installedBytes
      self.verification = verification
      self.contentSHA256 = contentSHA256
    }

    private enum CodingKeys: String, CodingKey {
      case name
      case partitionIdentifier = "partition_identifier"
      case partitionUUID = "partition_uuid"
      case partitionSizeBytes = "partition_size_bytes"
      case population
      case installedBytes = "installed_bytes"
      case verification
      case contentSHA256 = "content_sha256"
    }
  }

  /// Receipt returned by `NativeRawPartitionWriter.writeImage`, matching the
  /// exact shape and semantics of `omarchy_image.write_image` and
  /// `omarchy_asahi.py`'s `populated_partitions` records.
  public struct RawPartitionWriteReceipt: Codable, Equatable, Sendable {
    public let partitionIdentifier: String
    public let partitionUUID: String
    public let partitionSizeBytes: UInt64
    public let installedBytes: UInt64
    public let contentSHA256: String
    public let verification: String
    public let readbackAttempts: Int

    public init(
      partitionIdentifier: String,
      partitionUUID: String,
      partitionSizeBytes: UInt64,
      installedBytes: UInt64,
      contentSHA256: String,
      verification: String,
      readbackAttempts: Int
    ) {
      self.partitionIdentifier = partitionIdentifier
      self.partitionUUID = partitionUUID
      self.partitionSizeBytes = partitionSizeBytes
      self.installedBytes = installedBytes
      self.contentSHA256 = contentSHA256
      self.verification = verification
      self.readbackAttempts = readbackAttempts
    }

    public var contentDigest: SHA256Digest? {
      SHA256Digest(hexadecimal: contentSHA256)
    }

    /// Produces the exact `populated_partitions` checkpoint entry consumed by
    /// `RecoveryAccountHandoff.completedEvidence` and `requireLivePartitions`.
    public func checkpointEntry(
      name: String,
      population: String
    ) -> PopulatedPartitionCheckpointEntry {
      PopulatedPartitionCheckpointEntry(
        name: name,
        partitionIdentifier: partitionIdentifier,
        partitionUUID: partitionUUID,
        partitionSizeBytes: partitionSizeBytes,
        population: population,
        installedBytes: installedBytes,
        verification: verification,
        contentSHA256: contentSHA256
      )
    }

    private enum CodingKeys: String, CodingKey {
      case partitionIdentifier = "partition_identifier"
      case partitionUUID = "partition_uuid"
      case partitionSizeBytes = "partition_size_bytes"
      case installedBytes = "installed_bytes"
      case contentSHA256 = "content_sha256"
      case verification
      case readbackAttempts = "readback_attempts"
    }
  }

  /// Native Swift port of `Engine/overlay/src/omarchy_image.py` plus live
  /// partition identity binding, 4 KiB block-aligned write buffering, and
  /// independent readback verification (`omarchy_asahi.py`).
  public struct NativeRawPartitionWriter: Sendable {
    public static let defaultChunkBytes = 4 * 1024 * 1024
    public static let blockAlignmentBytes: UInt64 = 4_096
    public static let writeFlushedVerification = "source-sha256-write-flushed-v1"
    public static let rawPrefixReadbackVerification = "raw-prefix-sha256"
    public static let defaultReadbackMaxAttempts = 2

    private static let partitionPattern = #"\Adisk[0-9]+s[0-9]+\z"#
    private static let zeroUUID = "00000000-0000-0000-0000-000000000000"

    private let deviceOpener: any RawPartitionDeviceOpening
    private let chunkBytes: Int
    private let onReadbackRetry: (@Sendable (Int) -> Void)?

    public init(
      deviceOpener: any RawPartitionDeviceOpening = POSIXRawPartitionDeviceOpener(),
      chunkBytes: Int = NativeRawPartitionWriter.defaultChunkBytes,
      onReadbackRetry: (@Sendable (Int) -> Void)? = nil
    ) throws {
      guard chunkBytes > 0, chunkBytes % Int(Self.blockAlignmentBytes) == 0 else {
        throw NativeRawPartitionWriterError.invalidChunkSize(chunkBytes)
      }
      self.deviceOpener = deviceOpener
      self.chunkBytes = chunkBytes
      self.onReadbackRetry = onReadbackRetry
    }

    public static func isValidPartitionIdentifier(_ identifier: String) -> Bool {
      identifier.range(of: partitionPattern, options: .regularExpression) != nil
    }

    public static func canonicalUUID(_ raw: String, uppercase: Bool) -> String? {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      guard trimmed.count == 36,
        let parsed = UUID(uuidString: trimmed),
        parsed.uuidString != zeroUUID
      else {
        return nil
      }
      return uppercase ? parsed.uuidString.uppercased() : parsed.uuidString.lowercased()
    }

    /// Streams `source` into `target` after verifying `authorization` (binding
    /// the target against the durable `PreWritePartitionReceipt` and freshly
    /// observed live partition identity), accumulates 4 KiB-aligned buffers
    /// before every raw device write, verifies EOF + authenticated integrity
    /// (CRC-32 and/or SHA-256), flushes via `DKIOCSYNCHRONIZE`, and executes
    /// `readbackPolicy`.
    public func writeImage(
      source: any RawImageSource,
      target: RawPartitionTarget,
      authorization: RawPartitionWriteAuthorization,
      readbackPolicy: RawPartitionReadbackPolicy = .verifyReadback(),
      phaseObserver: (
        @Sendable (_ phase: String, _ seconds: Double, _ outcome: String, _ bytes: UInt64) -> Void
      )? = nil
    ) throws -> RawPartitionWriteReceipt {
      guard Self.isValidPartitionIdentifier(target.partitionIdentifier) else {
        throw NativeRawPartitionWriterError.invalidPartitionIdentifier(target.partitionIdentifier)
      }
      guard let canonicalUpperUUID = Self.canonicalUUID(target.partitionUUID, uppercase: true),
        let canonicalLowerUUID = Self.canonicalUUID(target.partitionUUID, uppercase: false)
      else {
        throw NativeRawPartitionWriterError.invalidPartitionUUID(target.partitionUUID)
      }

      // Enforce mandatory readback verification on the Boot partition
      // (matching omarchy_asahi.py:2689-2700,2905-2929).
      if authorization.role == .boot {
        guard case .verifyReadback = readbackPolicy else {
          throw NativeRawPartitionWriterError.readbackRequiredForBootPartition
        }
      }

      // Bind write target strictly to an approved `.boot` or `.root` record in
      // the durable pre-write receipt (never `.stub` or `.efi`).
      try authorization.receipt.validate()
      let expectedRole = authorization.role.preWriteRole
      guard
        let approvedRecord = authorization.receipt.partitions.first(where: {
          $0.role == expectedRole
            && ($0.role == .boot || $0.role == .root)
            && $0.partitionIdentifier == target.partitionIdentifier
            && $0.uuid == canonicalUpperUUID
            && $0.sizeBytes == target.partitionSizeBytes
        })
      else {
        throw NativeRawPartitionWriterError.unauthorizedPartitionTarget(
          target.partitionIdentifier
        )
      }

      // Re-verify live partition identity immediately before opening /dev/rdisk* writable.
      let livePartition: StoragePartition
      do {
        livePartition = try authorization.liveVerifier.verifyLivePartition(
          partitionIdentifier: target.partitionIdentifier
        )
      } catch let error as NativeRawPartitionWriterError {
        throw error
      } catch {
        throw NativeRawPartitionWriterError.livePartitionIdentityMismatch(
          "\(target.partitionIdentifier): \(error)"
        )
      }
      guard livePartition.identifier == approvedRecord.partitionIdentifier,
        Self.canonicalUUID(livePartition.uuid, uppercase: true) == approvedRecord.uuid,
        livePartition.offsetBytes == approvedRecord.offsetBytes,
        livePartition.sizeBytes == approvedRecord.sizeBytes
      else {
        throw NativeRawPartitionWriterError.livePartitionIdentityMismatch(
          "live partition \(target.partitionIdentifier) does not match pre-write receipt"
        )
      }

      // Require authenticated cryptographic integrity: either an explicit
      // per-member SHA-256 (from source or durable receipt) OR a module-minted
      // `VerifiedPayloadContainerToken` binding this member to a retained
      // SHA-256-authenticated payload ZIP descriptor with matching role & CRC-32.
      let expectedRoleMemberName: String
      switch authorization.role {
      case .boot:
        expectedRoleMemberName = "boot.img"
      case .root:
        expectedRoleMemberName = "root.img"
      }
      let hasExplicitMemberSHA256 =
        source.expectedSHA256 != nil || approvedRecord.expectedSHA256 != nil
      let hasValidContainerToken: Bool
      if let token = source.containerAuthentication,
        let expectedCRC = source.expectedCRC32,
        token.expectedCRC32 == expectedCRC,
        token.memberPath == expectedRoleMemberName
      {
        hasValidContainerToken = true
      } else {
        hasValidContainerToken = false
      }
      guard hasExplicitMemberSHA256 || hasValidContainerToken else {
        throw NativeRawPartitionWriterError.unauthenticatedImageSource
      }
      if let sourceSHA = source.expectedSHA256, let receiptSHA = approvedRecord.expectedSHA256,
        sourceSHA != receiptSHA
      {
        throw NativeRawPartitionWriterError.sourceDigestMismatch(
          expected: receiptSHA,
          actual: sourceSHA
        )
      }

      let declaredSize = source.declaredSizeBytes
      guard declaredSize > 0,
        declaredSize % Self.blockAlignmentBytes == 0,
        declaredSize <= target.partitionSizeBytes
      else {
        throw NativeRawPartitionWriterError.invalidImageSize(
          declared: declaredSize,
          partitionSize: target.partitionSizeBytes
        )
      }
      if case .verifyReadback(let maxAttempts) = readbackPolicy, maxAttempts < 1 {
        throw NativeRawPartitionWriterError.invalidReadbackAttempts(maxAttempts)
      }

      var hasher = SHA256()
      var crc = StreamingCRC32()
      var copied: UInt64 = 0

      let handle = try deviceOpener.openRawDevice(
        partitionIdentifier: target.partitionIdentifier,
        writable: true
      )
      var closed = false
      defer {
        if !closed {
          try? handle.close()
        }
      }

      // Accumulate into a 4 KiB-aligned staging buffer so raw character devices
      // (`IOMediaBSDClient`) never receive unaligned short source fragments.
      let alignment = Int(Self.blockAlignmentBytes)
      var stagingBuffer = [UInt8]()
      stagingBuffer.reserveCapacity(chunkBytes)

      let writeStart = Date()
      do {
        while copied < declaredSize {
          let remaining = declaredSize - copied
          let space = chunkBytes - stagingBuffer.count
          let toRead = Int(min(UInt64(space), remaining))
          let fragment = try source.read(maxBytes: toRead)
          guard !fragment.isEmpty, UInt64(fragment.count) <= remaining else {
            throw NativeRawPartitionWriterError.sourceStreamLengthMismatch(
              expected: declaredSize,
              actual: copied + UInt64(fragment.count)
            )
          }
          hasher.update(data: fragment)
          crc.update(fragment)
          stagingBuffer.append(contentsOf: fragment)
          copied += UInt64(fragment.count)

          let flushableBytes = (stagingBuffer.count / alignment) * alignment
          if flushableBytes == chunkBytes || copied == declaredSize {
            guard flushableBytes == stagingBuffer.count else {
              throw NativeRawPartitionWriterError.invalidImageSize(
                declared: declaredSize,
                partitionSize: target.partitionSizeBytes
              )
            }
            try writeAlignedBuffer(stagingBuffer, to: handle)
            stagingBuffer.removeAll(keepingCapacity: true)
          }
        }

        guard stagingBuffer.isEmpty else {
          throw NativeRawPartitionWriterError.invalidImageSize(
            declared: declaredSize,
            partitionSize: target.partitionSizeBytes
          )
        }

        // Reach EOF so archive readers finish CRC/trailer validation.
        let trailing = try source.read(maxBytes: 1)
        guard trailing.isEmpty else {
          throw NativeRawPartitionWriterError.sourceStreamExceedsDeclaredLength(
            declared: declaredSize)
        }

        if let expectedCRC = source.expectedCRC32, crc.value != expectedCRC {
          throw NativeRawPartitionWriterError.sourceCRCMismatch(
            expected: expectedCRC,
            actual: crc.value
          )
        }
        phaseObserver?("image_write", Date().timeIntervalSince(writeStart), "completed", copied)
      } catch {
        phaseObserver?("image_write", Date().timeIntervalSince(writeStart), "failed", copied)
        throw error
      }

      let computedHex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
      guard let computedDigest = SHA256Digest(hexadecimal: computedHex) else {
        throw NativeRawPartitionWriterError.invalidReceipt("computed digest format invalid")
      }
      if let expectedSHA256 = source.expectedSHA256, computedDigest != expectedSHA256 {
        throw NativeRawPartitionWriterError.sourceDigestMismatch(
          expected: expectedSHA256,
          actual: computedDigest
        )
      }
      if let receiptSHA256 = approvedRecord.expectedSHA256, computedDigest != receiptSHA256 {
        throw NativeRawPartitionWriterError.sourceDigestMismatch(
          expected: receiptSHA256,
          actual: computedDigest
        )
      }

      let flushStart = Date()
      do {
        try handle.synchronize()
        try handle.close()
        closed = true
        phaseObserver?("image_flush", Date().timeIntervalSince(flushStart), "completed", copied)
      } catch {
        phaseObserver?("image_flush", Date().timeIntervalSince(flushStart), "failed", copied)
        throw error
      }

      let readbackAttempts: Int
      let verification: String
      switch readbackPolicy {
      case .verifyReadback(let maxAttempts):
        let readbackStart = Date()
        do {
          readbackAttempts = try verifyPartitionReadback(
            partitionIdentifier: target.partitionIdentifier,
            expectedSizeBytes: declaredSize,
            expectedSHA256: computedDigest,
            maxAttempts: maxAttempts
          )
          phaseObserver?(
            "image_readback", Date().timeIntervalSince(readbackStart), "completed", copied)
        } catch {
          phaseObserver?(
            "image_readback", Date().timeIntervalSince(readbackStart), "failed", copied)
          throw error
        }
        verification = Self.rawPrefixReadbackVerification
      case .writeFlushedOnly:
        readbackAttempts = 0
        verification = Self.writeFlushedVerification
      }

      return RawPartitionWriteReceipt(
        partitionIdentifier: target.partitionIdentifier,
        partitionUUID: canonicalLowerUUID,
        partitionSizeBytes: target.partitionSizeBytes,
        installedBytes: copied,
        contentSHA256: computedHex,
        verification: verification,
        readbackAttempts: readbackAttempts
      )
    }

    /// Computes the SHA-256 of the first `sizeBytes` bytes of a raw partition
    /// (`omarchy_image.hash_target`).
    public func hashPartition(
      partitionIdentifier: String,
      sizeBytes: UInt64
    ) throws -> SHA256Digest {
      guard Self.isValidPartitionIdentifier(partitionIdentifier) else {
        throw NativeRawPartitionWriterError.invalidPartitionIdentifier(partitionIdentifier)
      }
      guard sizeBytes > 0 else {
        throw NativeRawPartitionWriterError.invalidImageSize(
          declared: sizeBytes,
          partitionSize: sizeBytes
        )
      }

      let handle = try deviceOpener.openRawDevice(
        partitionIdentifier: partitionIdentifier,
        writable: false
      )
      var closed = false
      defer {
        if !closed {
          try? handle.close()
        }
      }

      var hasher = SHA256()
      var buffer = [UInt8](repeating: 0, count: chunkBytes)
      var remaining = sizeBytes
      var totalRead: UInt64 = 0

      while remaining > 0 {
        let toRead = Int(min(UInt64(chunkBytes), remaining))
        let count = try buffer.withUnsafeMutableBytes { raw -> Int in
          let slice = UnsafeMutableRawBufferPointer(rebasing: raw.prefix(toRead))
          return try handle.readChunk(into: slice)
        }
        guard count > 0 else {
          throw NativeRawPartitionWriterError.readbackTruncated(
            expected: sizeBytes,
            actual: totalRead
          )
        }
        guard count <= toRead else {
          throw NativeRawPartitionWriterError.readbackInvalidProgress(
            read: count,
            remaining: toRead
          )
        }
        buffer.withUnsafeBytes { raw in
          hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: raw.prefix(count)))
        }
        totalRead += UInt64(count)
        remaining -= UInt64(count)
      }

      try handle.close()
      closed = true

      let hex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
      guard let digest = SHA256Digest(hexadecimal: hex) else {
        throw NativeRawPartitionWriterError.invalidReceipt("readback digest format invalid")
      }
      return digest
    }

    /// Independently reads back `expectedSizeBytes` from `partitionIdentifier`
    /// and verifies its SHA-256 matches `expectedSHA256`.
    ///
    /// A completed readback whose digest disagrees fails IMMEDIATELY without
    /// retrying (`omarchy_asahi.py:2694-2700`); only transient read/truncation
    /// I/O errors are retried up to `maxAttempts`.
    @discardableResult
    public func verifyPartitionReadback(
      partitionIdentifier: String,
      expectedSizeBytes: UInt64,
      expectedSHA256: SHA256Digest,
      maxAttempts: Int = NativeRawPartitionWriter.defaultReadbackMaxAttempts
    ) throws -> Int {
      guard maxAttempts >= 1 else {
        throw NativeRawPartitionWriterError.invalidReadbackAttempts(maxAttempts)
      }
      for attempt in 1...maxAttempts {
        do {
          let observed = try hashPartition(
            partitionIdentifier: partitionIdentifier,
            sizeBytes: expectedSizeBytes
          )
          guard observed == expectedSHA256 else {
            throw NativeRawPartitionWriterError.readbackDigestMismatch(
              expected: expectedSHA256,
              actual: observed,
              attempts: attempt
            )
          }
          return attempt
        } catch let error as NativeRawPartitionWriterError {
          switch error {
          case .readFailed, .readbackTruncated:
            if attempt < maxAttempts {
              onReadbackRetry?(attempt)
              continue
            }
            throw error
          default:
            throw error
          }
        }
      }
      throw NativeRawPartitionWriterError.invalidReadbackAttempts(maxAttempts)
    }

    private func writeAlignedBuffer(
      _ bytes: [UInt8],
      to handle: any RawPartitionDeviceHandle
    ) throws {
      try bytes.withUnsafeBytes { raw in
        var offset = 0
        while offset < raw.count {
          let remaining = raw.count - offset
          let slice = UnsafeRawBufferPointer(rebasing: raw[offset..<raw.count])
          let written = try handle.writeChunk(slice)
          guard written > 0, written <= remaining,
            written % Int(Self.blockAlignmentBytes) == 0
          else {
            throw NativeRawPartitionWriterError.invalidWriteProgress(
              written: written,
              remaining: remaining
            )
          }
          offset += written
        }
      }
    }
  }

  // MARK: - Pre-Write Partition Receipt & Legacy Receipt Compatibility

  /// Logical partition role within an Omarchy Apple Silicon installation.
  public enum PreWritePartitionRole: String, Codable, Equatable, Hashable, Sendable {
    case stub
    case efi
    case boot
    case root
  }

  /// One created partition recorded atomically BEFORE any image population.
  public struct PreWritePartitionRecord: Codable, Equatable, Hashable, Sendable {
    public let role: PreWritePartitionRole
    public let partitionIdentifier: String
    public let uuid: String
    public let offsetBytes: UInt64
    public let sizeBytes: UInt64
    public let expectedSHA256: SHA256Digest?

    public init(
      role: PreWritePartitionRole,
      partitionIdentifier: String,
      uuid: String,
      offsetBytes: UInt64,
      sizeBytes: UInt64,
      expectedSHA256: SHA256Digest? = nil
    ) {
      self.role = role
      self.partitionIdentifier = partitionIdentifier
      self.uuid = uuid.uppercased()
      self.offsetBytes = offsetBytes
      self.sizeBytes = sizeBytes
      self.expectedSHA256 = expectedSHA256
    }

    private enum CodingKeys: String, CodingKey {
      case role
      case partitionIdentifier = "partition_identifier"
      case uuid
      case offsetBytes = "offset_bytes"
      case sizeBytes = "size_bytes"
      case expectedSHA256 = "expected_sha256"
    }
  }

  /// Durable pre-write receipt written atomically and `fsync`ed BEFORE any
  /// image bytes are written to disk.
  ///
  /// The default on-disk format (`writeAtomically(to:)`) is the exact
  /// `<journal>.partitions.receipt` JSON schema consumed by
  /// `RemovalInterruptedInstall.parse` in `OmarchyRemovalRecognition.swift`.
  /// Extended metadata (roles, identifiers, expected image hashes) can
  /// additionally be persisted to a separate file via
  /// `writeExtendedAtomically(to:)`.
  public struct PreWritePartitionReceipt: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public static let maximumReceiptBytes = 1 << 20

    public let schemaVersion: Int
    public let planDigest: String
    public let partitions: [PreWritePartitionRecord]

    public init(
      schemaVersion: Int = PreWritePartitionReceipt.currentSchemaVersion,
      planDigest: String,
      partitions: [PreWritePartitionRecord]
    ) {
      self.schemaVersion = schemaVersion
      self.planDigest = planDigest
      self.partitions = partitions
    }

    private enum CodingKeys: String, CodingKey {
      case schemaVersion = "schema_version"
      case planDigest = "plan_digest"
      case partitions
    }

    public func validate(planOffset: UInt64? = nil, planLength: UInt64? = nil) throws {
      guard schemaVersion == Self.currentSchemaVersion else {
        throw NativeRawPartitionWriterError.invalidReceipt("unsupported schema_version")
      }
      guard SHA256Digest(hexadecimal: planDigest) != nil else {
        throw NativeRawPartitionWriterError.invalidReceipt("invalid plan_digest")
      }
      guard partitions.count == 4 else {
        throw NativeRawPartitionWriterError.invalidReceipt("expected 4 partitions")
      }
      let expectedRoles: [PreWritePartitionRole] = [.stub, .efi, .boot, .root]
      guard partitions.map(\.role) == expectedRoles else {
        throw NativeRawPartitionWriterError.invalidReceipt("unexpected partition role order")
      }
      var seenUUIDs = Set<String>()
      var seenIdentifiers = Set<String>()
      var previousEnd: UInt64 = 0
      for record in partitions {
        guard NativeRawPartitionWriter.isValidPartitionIdentifier(record.partitionIdentifier),
          seenIdentifiers.insert(record.partitionIdentifier).inserted
        else {
          throw NativeRawPartitionWriterError.invalidReceipt("invalid partition identifier")
        }
        guard let canonical = NativeRawPartitionWriter.canonicalUUID(record.uuid, uppercase: true),
          canonical == record.uuid,
          seenUUIDs.insert(canonical).inserted
        else {
          throw NativeRawPartitionWriterError.invalidReceipt("invalid or duplicate partition UUID")
        }
        guard record.sizeBytes > 0,
          record.offsetBytes.addingReportingOverflow(record.sizeBytes).overflow == false
        else {
          throw NativeRawPartitionWriterError.invalidReceipt("invalid partition extent")
        }
        if previousEnd > 0 {
          guard record.offsetBytes >= previousEnd else {
            throw NativeRawPartitionWriterError.invalidReceipt("overlapping or unsorted partitions")
          }
        }
        if let planOffset, let planLength {
          let planEnd = planOffset.addingReportingOverflow(planLength)
          guard !planEnd.overflow,
            record.offsetBytes >= planOffset,
            record.offsetBytes + record.sizeBytes <= planEnd.partialValue
          else {
            throw NativeRawPartitionWriterError.invalidReceipt("partition outside approved extent")
          }
        }
        previousEnd = record.offsetBytes + record.sizeBytes
      }
    }

    /// Exact JSON schema consumed by `RemovalInterruptedInstall.parse` in
    /// `OmarchyRemovalRecognition.swift` (`<journal>.partitions.receipt`).
    public func encodedRemovalReceiptData() throws -> Data {
      try validate()
      struct LegacyEntry: Encodable {
        let uuid: String
        let offsetBytes: UInt64
        let sizeBytes: UInt64

        enum CodingKeys: String, CodingKey {
          case uuid
          case offsetBytes = "offset_bytes"
          case sizeBytes = "size_bytes"
        }
      }
      struct LegacyDocument: Encodable {
        let planDigest: String
        let partitions: [LegacyEntry]

        enum CodingKeys: String, CodingKey {
          case planDigest = "plan_digest"
          case partitions
        }
      }
      let document = LegacyDocument(
        planDigest: planDigest,
        partitions: partitions.map {
          LegacyEntry(uuid: $0.uuid, offsetBytes: $0.offsetBytes, sizeBytes: $0.sizeBytes)
        }
      )
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      return try encoder.encode(document)
    }

    /// Canonical extended receipt JSON (including roles, identifiers, and
    /// expected image hashes).
    public func encodedExtendedData() throws -> Data {
      try validate()
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      return try encoder.encode(self)
    }

    /// Atomically writes and `fsync`s the default removal-compatible
    /// `.partitions.receipt` (consumed by `RemovalInterruptedInstall.parse`)
    /// without following symlinks.
    public func writeAtomically(to url: URL) throws {
      let bytes = try encodedRemovalReceiptData()
      try AtomicProtectedFileWriter.write(bytes, to: url, mode: 0o600)
    }

    /// Atomically writes and `fsync`s the extended pre-write receipt (roles,
    /// identifiers, expected hashes) without following symlinks.
    public func writeExtendedAtomically(to url: URL) throws {
      let bytes = try encodedExtendedData()
      try AtomicProtectedFileWriter.write(bytes, to: url, mode: 0o600)
    }

    /// Reads and validates an extended pre-write receipt without following
    /// symlinks.
    public static func readExtended(from url: URL) throws -> PreWritePartitionReceipt {
      let bytes = try AtomicProtectedFileWriter.readRegularFile(
        at: url,
        maximumBytes: maximumReceiptBytes
      )
      let receipt: PreWritePartitionReceipt
      do {
        receipt = try JSONDecoder().decode(PreWritePartitionReceipt.self, from: bytes)
      } catch {
        throw NativeRawPartitionWriterError.invalidReceipt("malformed pre-write receipt JSON")
      }
      try receipt.validate()
      return receipt
    }
  }

  /// Parsed `asahi/stub_info.json` legacy ESP receipt.
  public struct LegacyStubInfoReceipt: Equatable, Sendable {
    public let volumeGroupUUID: String
    public let systemVolumeUUID: String?
    public let prebootVolumeGroupUUID: String?
    public let version: String?

    public init(
      volumeGroupUUID: String,
      systemVolumeUUID: String? = nil,
      prebootVolumeGroupUUID: String? = nil,
      version: String? = nil
    ) {
      self.volumeGroupUUID = volumeGroupUUID
      self.systemVolumeUUID = systemVolumeUUID
      self.prebootVolumeGroupUUID = prebootVolumeGroupUUID
      self.version = version
    }
  }

  /// One `New partition: Partition(...)` entry parsed from `asahi/installer.log`.
  public struct LegacyInstallerLogPartition: Equatable, Hashable, Sendable {
    public let name: String
    public let offsetBytes: UInt64
    public let sizeBytes: UInt64
    public let contentType: String
    public let uuid: String

    public init(
      name: String,
      offsetBytes: UInt64,
      sizeBytes: UInt64,
      contentType: String,
      uuid: String
    ) {
      self.name = name
      self.offsetBytes = offsetBytes
      self.sizeBytes = sizeBytes
      self.contentType = contentType
      self.uuid = uuid
    }
  }

  /// Parsed `<journal>.partitions.receipt` legacy pre-write receipt.
  public struct LegacyPartitionReceipt: Equatable, Sendable {
    public struct PartitionEntry: Equatable, Hashable, Sendable {
      public let uuid: String
      public let offsetBytes: UInt64
      public let sizeBytes: UInt64

      public init(uuid: String, offsetBytes: UInt64, sizeBytes: UInt64) {
        self.uuid = uuid
        self.offsetBytes = offsetBytes
        self.sizeBytes = sizeBytes
      }
    }

    public let planDigest: String
    public let partitions: [PartitionEntry]

    public init(planDigest: String, partitions: [PartitionEntry]) {
      self.planDigest = planDigest
      self.partitions = partitions
    }
  }

  /// Readers for legacy Asahi/Omarchy receipts (`asahi/stub_info.json`,
  /// `asahi/installer.log`, and `.partitions.receipt`) using descriptor-relative
  /// `O_NOFOLLOW | O_NONBLOCK` traversal and exact-length verification
  /// (`OmarchyRemovalDiskOperator.swift:320-331`).
  public enum LegacyAsahiReceiptReader {
    public static let maxStubInfoBytes = 1 << 20
    public static let maxInstallerLogBytes = 32 << 20
    public static let maxPartitionReceiptBytes = 65_536

    public static func readStubInfo(underESPRoot espRoot: URL) throws -> LegacyStubInfoReceipt {
      let data = try AtomicProtectedFileWriter.readRelativeRegularFile(
        under: espRoot,
        components: ["asahi", "stub_info.json"],
        maximumBytes: maxStubInfoBytes
      )
      return try parseStubInfo(data)
    }

    public static func readStubInfo(at url: URL) throws -> LegacyStubInfoReceipt {
      let standardized = url.standardizedFileURL
      let parent = standardized.deletingLastPathComponent()
      let data: Data
      if parent.lastPathComponent == "asahi" {
        data = try AtomicProtectedFileWriter.readRelativeRegularFile(
          under: parent.deletingLastPathComponent(),
          components: ["asahi", standardized.lastPathComponent],
          maximumBytes: maxStubInfoBytes
        )
      } else {
        data = try AtomicProtectedFileWriter.readRegularFile(
          at: standardized,
          maximumBytes: maxStubInfoBytes
        )
      }
      return try parseStubInfo(data)
    }

    public static func parseStubInfo(_ data: Data) throws -> LegacyStubInfoReceipt {
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let rawVGID = object["vgid"] as? String,
        let vgid = NativeRawPartitionWriter.canonicalUUID(rawVGID, uppercase: true)
      else {
        throw NativeRawPartitionWriterError.invalidReceipt(
          "asahi/stub_info.json missing valid vgid"
        )
      }
      let systemVolumeUUID = (object["system_volume_uuid"] as? String).flatMap {
        NativeRawPartitionWriter.canonicalUUID($0, uppercase: true)
      }
      let prebootUUID = (object["preboot_vgid"] as? String).flatMap {
        NativeRawPartitionWriter.canonicalUUID($0, uppercase: true)
      }
      let version = object["version"] as? String ?? object["os_version"] as? String
      return LegacyStubInfoReceipt(
        volumeGroupUUID: vgid,
        systemVolumeUUID: systemVolumeUUID,
        prebootVolumeGroupUUID: prebootUUID,
        version: version
      )
    }

    public static func readInstallerLog(
      underESPRoot espRoot: URL
    ) throws -> [LegacyInstallerLogPartition] {
      let data = try AtomicProtectedFileWriter.readRelativeRegularFile(
        under: espRoot,
        components: ["asahi", "installer.log"],
        maximumBytes: maxInstallerLogBytes
      )
      return try parseInstallerLog(data)
    }

    public static func readInstallerLog(at url: URL) throws -> [LegacyInstallerLogPartition] {
      let standardized = url.standardizedFileURL
      let parent = standardized.deletingLastPathComponent()
      let data: Data
      if parent.lastPathComponent == "asahi" {
        data = try AtomicProtectedFileWriter.readRelativeRegularFile(
          under: parent.deletingLastPathComponent(),
          components: ["asahi", standardized.lastPathComponent],
          maximumBytes: maxInstallerLogBytes
        )
      } else {
        data = try AtomicProtectedFileWriter.readRegularFile(
          at: standardized,
          maximumBytes: maxInstallerLogBytes
        )
      }
      return try parseInstallerLog(data)
    }

    /// Parses every `New partition: Partition(...)` entry from
    /// `asahi/installer.log`, failing closed on malformed lines or duplicate
    /// partition UUIDs (parity with `RemovalEvidence.createdPartitions`).
    public static func parseInstallerLog(_ data: Data) throws -> [LegacyInstallerLogPartition] {
      let marker = "New partition: Partition("
      let pattern = try NSRegularExpression(
        pattern:
          #"\Aname='([^']*)', offset=([0-9]+), size=([0-9]+), free=False, type='([^']+)', uuid='([0-9A-Fa-f-]{36})'"#
      )
      var results = [LegacyInstallerLogPartition]()
      var seenUUIDs = Set<String>()
      for line in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) {
        guard let range = line.range(of: marker) else { continue }
        let rest = String(line[range.upperBound...])
        let whole = NSRange(rest.startIndex..., in: rest)
        guard let match = pattern.firstMatch(in: rest, range: whole),
          let nameRange = Range(match.range(at: 1), in: rest),
          let offsetRange = Range(match.range(at: 2), in: rest),
          let sizeRange = Range(match.range(at: 3), in: rest),
          let typeRange = Range(match.range(at: 4), in: rest),
          let uuidRange = Range(match.range(at: 5), in: rest),
          let offset = UInt64(rest[offsetRange]),
          let size = UInt64(rest[sizeRange]),
          size > 0,
          offset.addingReportingOverflow(size).overflow == false,
          let uuid = NativeRawPartitionWriter.canonicalUUID(
            String(rest[uuidRange]),
            uppercase: true
          )
        else {
          throw NativeRawPartitionWriterError.invalidReceipt(
            "asahi/installer.log contains an unreadable New partition entry"
          )
        }
        guard seenUUIDs.insert(uuid).inserted else {
          throw NativeRawPartitionWriterError.invalidReceipt(
            "asahi/installer.log contains a duplicate partition UUID"
          )
        }
        results.append(
          LegacyInstallerLogPartition(
            name: String(rest[nameRange]),
            offsetBytes: offset,
            sizeBytes: size,
            contentType: String(rest[typeRange]),
            uuid: uuid
          )
        )
      }
      return results
    }

    public static func readLegacyPartitionReceipt(
      underJournalDirectory journalDirectory: URL,
      fileName: String,
      requiredOwner: uid_t? = nil
    ) throws -> LegacyPartitionReceipt {
      let data = try AtomicProtectedFileWriter.readRelativeRegularFile(
        under: journalDirectory,
        components: [fileName],
        requiredOwner: requiredOwner,
        rejectGroupOrWorldWritable: true,
        maximumBytes: maxPartitionReceiptBytes
      )
      return try parseLegacyPartitionReceipt(data)
    }

    public static func readLegacyPartitionReceipt(
      at url: URL,
      requiredOwner: uid_t? = nil
    ) throws -> LegacyPartitionReceipt {
      let data = try AtomicProtectedFileWriter.readRegularFile(
        at: url.standardizedFileURL,
        requiredOwner: requiredOwner,
        rejectGroupOrWorldWritable: true,
        maximumBytes: maxPartitionReceiptBytes
      )
      return try parseLegacyPartitionReceipt(data)
    }

    public static func parseLegacyPartitionReceipt(_ data: Data) throws -> LegacyPartitionReceipt {
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(object.keys) == ["plan_digest", "partitions"],
        let planDigest = object["plan_digest"] as? String,
        SHA256Digest(hexadecimal: planDigest) != nil,
        let entries = object["partitions"] as? [[String: Any]],
        entries.count == 4
      else {
        throw NativeRawPartitionWriterError.invalidReceipt("invalid legacy partitions receipt")
      }
      var parsed = [LegacyPartitionReceipt.PartitionEntry]()
      var seenUUIDs = Set<String>()
      for entry in entries {
        guard Set(entry.keys) == ["uuid", "offset_bytes", "size_bytes"],
          let rawUUID = entry["uuid"] as? String,
          let uuid = NativeRawPartitionWriter.canonicalUUID(rawUUID, uppercase: true),
          let offset = exactUInt64(entry["offset_bytes"]),
          let size = exactUInt64(entry["size_bytes"]),
          size > 0,
          offset.addingReportingOverflow(size).overflow == false,
          seenUUIDs.insert(uuid).inserted
        else {
          throw NativeRawPartitionWriterError.invalidReceipt("invalid legacy partition entry")
        }
        parsed.append(.init(uuid: uuid, offsetBytes: offset, sizeBytes: size))
      }
      return LegacyPartitionReceipt(planDigest: planDigest, partitions: parsed)
    }

    private static func exactUInt64(_ value: Any?) -> UInt64? {
      guard let number = value as? NSNumber,
        CFGetTypeID(number as CFTypeRef) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(number)
      else {
        return nil
      }
      let signed = number.int64Value
      guard signed >= 0 else { return nil }
      return UInt64(signed)
    }
  }

  /// Shared atomic, symlink-rejecting file writer and descriptor-relative
  /// `O_NOFOLLOW | O_NONBLOCK` regular-file reader with file + parent `fsync`.
  enum AtomicProtectedFileWriter {
    static func write(_ data: Data, to url: URL, mode: mode_t) throws {
      let parentURL = url.deletingLastPathComponent()
      let fileName = url.lastPathComponent
      guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(url.path)
      }

      let parentFD = Darwin.open(
        parentURL.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard parentFD >= 0 else {
        if errno == ELOOP {
          throw NativeRawPartitionWriterError.unsafeReceiptPath(parentURL.path)
        }
        throw NativeRawPartitionWriterError.receiptIOFailed(parentURL.path, errno)
      }
      defer { Darwin.close(parentFD) }

      var targetStat = stat()
      if fstatat(parentFD, fileName, &targetStat, AT_SYMLINK_NOFOLLOW) == 0,
        (targetStat.st_mode & S_IFMT) == S_IFLNK
      {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(url.path)
      }

      let tempName = ".\(fileName).\(UUID().uuidString.lowercased()).tmp"
      let fd = openat(
        parentFD,
        tempName,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        mode
      )
      guard fd >= 0 else {
        throw NativeRawPartitionWriterError.receiptIOFailed(url.path, errno)
      }
      var closed = false
      var published = false
      defer {
        if !closed { Darwin.close(fd) }
        if !published { _ = unlinkat(parentFD, tempName, 0) }
      }

      try data.withUnsafeBytes { raw in
        var offset = 0
        while offset < raw.count {
          let written = Darwin.write(
            fd,
            raw.baseAddress!.advanced(by: offset),
            raw.count - offset
          )
          if written < 0 {
            if errno == EINTR { continue }
            throw NativeRawPartitionWriterError.receiptIOFailed(url.path, errno)
          }
          guard written > 0 else {
            throw NativeRawPartitionWriterError.receiptIOFailed(url.path, EIO)
          }
          offset += written
        }
      }
      guard fchmod(fd, mode) == 0 else {
        throw NativeRawPartitionWriterError.receiptIOFailed(url.path, errno)
      }
      while Darwin.fsync(fd) < 0 {
        if errno == EINTR { continue }
        throw NativeRawPartitionWriterError.receiptIOFailed(url.path, errno)
      }
      _ = fcntl(fd, F_FULLFSYNC)
      while Darwin.close(fd) < 0 {
        if errno == EINTR { continue }
        closed = true
        throw NativeRawPartitionWriterError.receiptIOFailed(url.path, errno)
      }
      closed = true

      guard renameat(parentFD, tempName, parentFD, fileName) == 0 else {
        throw NativeRawPartitionWriterError.receiptIOFailed(url.path, errno)
      }
      published = true

      while Darwin.fsync(parentFD) < 0 {
        if errno == EINTR { continue }
        throw NativeRawPartitionWriterError.receiptIOFailed(parentURL.path, errno)
      }
      _ = fcntl(parentFD, F_FULLFSYNC)
    }

    /// Walks `components` relative to `root` strictly via `openat` with
    /// `O_NOFOLLOW | O_NONBLOCK`, verifying filesystem identity (`st_dev`),
    /// regular-file type, optional owner/mode, and exact byte count.
    static func readRelativeRegularFile(
      under root: URL,
      components: [String],
      requiredOwner: uid_t? = nil,
      rejectGroupOrWorldWritable: Bool = false,
      maximumBytes: Int,
      allowEmpty: Bool = false
    ) throws -> Data {
      guard !components.isEmpty,
        components.allSatisfy({
          !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("/") && !$0.contains("\0")
        })
      else {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(components.joined(separator: "/"))
      }

      var currentFD = Darwin.open(
        root.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard currentFD >= 0 else {
        if errno == ELOOP {
          throw NativeRawPartitionWriterError.unsafeReceiptPath(root.path)
        }
        throw NativeRawPartitionWriterError.receiptIOFailed(root.path, errno)
      }
      var rootStat = stat()
      guard fstat(currentFD, &rootStat) == 0, (rootStat.st_mode & S_IFMT) == S_IFDIR else {
        let code = errno
        Darwin.close(currentFD)
        throw NativeRawPartitionWriterError.receiptIOFailed(root.path, code == 0 ? ENOTDIR : code)
      }
      if let owner = requiredOwner, rootStat.st_uid != owner {
        Darwin.close(currentFD)
        throw NativeRawPartitionWriterError.unsafeReceiptPath(root.path)
      }
      if rejectGroupOrWorldWritable, (rootStat.st_mode & 0o022) != 0 {
        Darwin.close(currentFD)
        throw NativeRawPartitionWriterError.unsafeReceiptPath(root.path)
      }

      for directoryName in components.dropLast() {
        let nextFD = openat(
          currentFD,
          directoryName,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        Darwin.close(currentFD)
        guard nextFD >= 0 else {
          if errno == ELOOP || errno == ENOTDIR {
            throw NativeRawPartitionWriterError.unsafeReceiptPath(directoryName)
          }
          throw NativeRawPartitionWriterError.receiptIOFailed(directoryName, errno)
        }
        var dirStat = stat()
        guard fstat(nextFD, &dirStat) == 0,
          (dirStat.st_mode & S_IFMT) == S_IFDIR,
          dirStat.st_dev == rootStat.st_dev,
          requiredOwner == nil || dirStat.st_uid == requiredOwner,
          !rejectGroupOrWorldWritable || (dirStat.st_mode & 0o022) == 0
        else {
          Darwin.close(nextFD)
          throw NativeRawPartitionWriterError.unsafeReceiptPath(directoryName)
        }
        currentFD = nextFD
      }

      let leaf = components.last!
      let fileFD = openat(currentFD, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      Darwin.close(currentFD)
      guard fileFD >= 0 else {
        if errno == ELOOP {
          throw NativeRawPartitionWriterError.unsafeReceiptPath(leaf)
        }
        throw NativeRawPartitionWriterError.receiptIOFailed(leaf, errno)
      }
      defer { Darwin.close(fileFD) }
      return try readValidatedRegularDescriptor(
        fileFD,
        pathDescription: leaf,
        expectedDevice: rootStat.st_dev,
        requiredOwner: requiredOwner,
        rejectGroupOrWorldWritable: rejectGroupOrWorldWritable,
        maximumBytes: maximumBytes,
        allowEmpty: allowEmpty
      )
    }

    static func readRegularFile(
      at url: URL,
      requiredOwner: uid_t? = nil,
      rejectGroupOrWorldWritable: Bool = false,
      maximumBytes: Int,
      allowEmpty: Bool = false
    ) throws -> Data {
      let parentURL = url.deletingLastPathComponent()
      let fileName = url.lastPathComponent
      guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(url.path)
      }
      return try readRelativeRegularFile(
        under: parentURL,
        components: [fileName],
        requiredOwner: requiredOwner,
        rejectGroupOrWorldWritable: rejectGroupOrWorldWritable,
        maximumBytes: maximumBytes,
        allowEmpty: allowEmpty
      )
    }

    private static func readValidatedRegularDescriptor(
      _ fd: Int32,
      pathDescription: String,
      expectedDevice: dev_t?,
      requiredOwner: uid_t?,
      rejectGroupOrWorldWritable: Bool,
      maximumBytes: Int,
      allowEmpty: Bool
    ) throws -> Data {
      var status = stat()
      guard fstat(fd, &status) == 0 else {
        throw NativeRawPartitionWriterError.receiptIOFailed(pathDescription, errno)
      }
      guard (status.st_mode & S_IFMT) == S_IFREG else {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(pathDescription)
      }
      if let expectedDevice, status.st_dev != expectedDevice {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(pathDescription)
      }
      if let owner = requiredOwner, status.st_uid != owner {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(pathDescription)
      }
      if rejectGroupOrWorldWritable, (status.st_mode & 0o022) != 0 {
        throw NativeRawPartitionWriterError.unsafeReceiptPath(pathDescription)
      }
      guard status.st_size >= 0,
        allowEmpty || status.st_size > 0,
        status.st_size <= Int64(maximumBytes)
      else {
        throw NativeRawPartitionWriterError.invalidReceipt(
          "file size invalid or exceeds maximum size"
        )
      }
      let expected = Int(status.st_size)
      var result = Data(capacity: expected)
      var chunk = [UInt8](repeating: 0, count: min(65_536, max(1, expected + 1)))
      while true {
        let count = chunk.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return 0 }
          return Darwin.read(fd, base, raw.count)
        }
        if count < 0 {
          if errno == EINTR { continue }
          throw NativeRawPartitionWriterError.receiptIOFailed(pathDescription, errno)
        }
        if count == 0 { break }
        result.append(contentsOf: chunk.prefix(count))
        guard result.count <= maximumBytes, result.count <= expected else {
          throw NativeRawPartitionWriterError.invalidReceipt("file grew while reading")
        }
      }
      guard result.count == expected else {
        throw NativeRawPartitionWriterError.invalidReceipt("file size changed while reading")
      }
      return result
    }
  }
#endif
