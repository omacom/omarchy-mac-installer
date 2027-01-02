#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import OmarchyInstallerSystem
  import zlib

  /// Storage layout selected for an APFS/HFS+ transparently compressed file.
  public enum AppleDecmpfsStorageMode: String, Equatable, Sendable {
    /// `com.apple.decmpfs` type 11 (`CMP_Type_LZFSE_INLINE`): 16-byte header +
    /// compressed payload stored inline in the `com.apple.decmpfs` xattr
    /// (valid only when `0 < uncompressedSize <= 65_536` and
    /// `16 + payload.count <= 3802`).
    case inlineLZFSE

    /// `com.apple.decmpfs` type 12 (`CMP_Type_LZFSE_RSRC`): 16-byte header in
    /// `com.apple.decmpfs` + 64 KiB chunk offset table and compressed chunks in
    /// `com.apple.ResourceFork` (matching upstream `.28/util.py:241-281`).
    case resourceForkLZFSE

    /// Zero-byte regular file (no `com.apple.decmpfs` attribute or
    /// `UF_COMPRESSED` flag).
    case emptyUncompressed
  }

  /// Policy controlling whether small files may use inline `com.apple.decmpfs`
  /// storage or must always use resource-fork type 12 storage.
  public enum AppleDecmpfsStoragePolicy: Equatable, Sendable {
    /// Use inline type 11 when `0 < uncompressedSize <= 65_536` and
    /// `16 + encoded.count <= 3802`; otherwise use resource-fork type 12.
    case automatic

    /// Always use resource-fork type 12 for non-empty inputs (matching
    /// upstream `.28/util.py:241-281` for streaming large images).
    case forceResourceFork
  }

  /// Parsed `com.apple.decmpfs` header read from disk with
  /// `XATTR_SHOWCOMPRESSION`.
  public struct AppleDecmpfsHeader: Equatable, Sendable {
    public let magic: UInt32
    public let compressionType: UInt32
    public let uncompressedSize: UInt64
    public let inlinePayload: Data

    public init(
      magic: UInt32,
      compressionType: UInt32,
      uncompressedSize: UInt64,
      inlinePayload: Data
    ) {
      self.magic = magic
      self.compressionType = compressionType
      self.uncompressedSize = uncompressedSize
      self.inlinePayload = inlinePayload
    }
  }

  /// Receipt returned after writing and transparently reading back an APFS
  /// LZFSE-compressed file through the macOS kernel.
  public struct AppleDecmpfsWriteReceipt: Equatable, Sendable {
    public let url: URL
    public let storageMode: AppleDecmpfsStorageMode
    public let uncompressedSize: UInt64
    public let compressedPayloadBytes: UInt64
    public let chunkCount: Int
    public let sha256: SHA256Digest
    public let crc32: UInt32
    public let readbackVerified: Bool

    public init(
      url: URL,
      storageMode: AppleDecmpfsStorageMode,
      uncompressedSize: UInt64,
      compressedPayloadBytes: UInt64,
      chunkCount: Int,
      sha256: SHA256Digest,
      crc32: UInt32,
      readbackVerified: Bool
    ) {
      self.url = url
      self.storageMode = storageMode
      self.uncompressedSize = uncompressedSize
      self.compressedPayloadBytes = compressedPayloadBytes
      self.chunkCount = chunkCount
      self.sha256 = sha256
      self.crc32 = crc32
      self.readbackVerified = readbackVerified
    }
  }

  public enum AppleDecmpfsError: Error, Equatable, Sendable {
    case invalidDestinationPath(String)
    case symlinkTargetRejected(String)
    case nonRegularTargetRejected(String)
    case fileTooLargeForResourceForkOffsetTable(UInt64)
    case compressionFailed(chunkIndex: Int)
    case streamLengthMismatch(expected: UInt64, actual: UInt64)
    case inputChecksumMismatch(algorithm: String)
    case posixError(operation: String, errno: Int32)
    case readbackVerificationFailed(reason: String)
    case invalidDecmpfsHeader(String)
    case invalidPBZXStream(String)
  }

  /// Native Swift writer for Apple HFS+/APFS transparent LZFSE compression
  /// (`com.apple.decmpfs` + `com.apple.ResourceFork` + `UF_COMPRESSED`),
  /// porting `.28/util.py:224-304` with atomic publication and mandatory
  /// transparent kernel readback verification.
  ///
  /// Kernel invariants verified on macOS APFS:
  /// - Magic `0x636d7066` (`"fpmc"` little-endian) + 32-bit LE compression type
  ///   + 64-bit LE uncompressed byte length (16-byte header).
  /// - Inline LZFSE (`type = 11`, `CMP_Type_LZFSE_INLINE`): valid strictly when
  ///   `0 < uncompressedSize <= 65_536` and `16 + payload.count <= 3802`.
  /// - Resource-fork LZFSE (`type = 12`, `CMP_Type_LZFSE_RSRC`): 16-byte
  ///   `com.apple.decmpfs` header + `com.apple.ResourceFork` holding
  ///   `(numChunks + 1)` little-endian `UInt32` byte offsets followed by
  ///   `numChunks` LZFSE-encoded (or `0xFF`-prefixed uncompressed fallback)
  ///   chunks of at most 64 KiB uncompressed each.
  public enum AppleDecmpfsWriter {
    public static let headerMagic: UInt32 = 0x636d_7066
    public static let inlineLZFSEType: UInt32 = 11
    public static let resourceForkLZFSEType: UInt32 = 12
    public static let headerSize = 16
    public static let maxInlineAttributeSize = 3802
    public static let chunkSize = 65_536
    public static let maxCompressedChunkSize = 65_537
    public static let rawUncompressedBlockPrefix: UInt8 = 0xFF
    public static let decmpfsXattrName = "com.apple.decmpfs"
    public static let resourceForkXattrName = "com.apple.ResourceFork"
    public static let maxInMemoryResourceForkXattrBytes = 16 * 1_024 * 1_024
    public static let maxPBZXChunkBytes = 64 * 1_024 * 1_024
    internal static let parallelBatchChunkCount = 64
    private static let maxParallelWorkers = 8
    private static let minParallelBatchChunkCount = 3
    private static let lzfseScratchBufferSize: Int = max(
      compression_encode_scratch_buffer_size(COMPRESSION_LZFSE),
      1
    )

    /// Encodes the 16-byte little-endian `com.apple.decmpfs` header.
    public static func encodeHeader(type: UInt32, uncompressedSize: UInt64) -> Data {
      var data = Data(capacity: headerSize)
      appendLittleEndian(headerMagic, to: &data)
      appendLittleEndian(type, to: &data)
      appendLittleEndian(uncompressedSize, to: &data)
      return data
    }

    /// Parses a raw `com.apple.decmpfs` attribute payload.
    public static func parseHeader(_ data: Data) throws -> AppleDecmpfsHeader {
      guard data.count >= headerSize else {
        throw AppleDecmpfsError.invalidDecmpfsHeader(
          "decmpfs attribute shorter than 16 bytes"
        )
      }
      let magic = readLittleEndianUInt32(data, at: 0)
      guard magic == headerMagic else {
        throw AppleDecmpfsError.invalidDecmpfsHeader("unexpected decmpfs magic")
      }
      let type = readLittleEndianUInt32(data, at: 4)
      let uncompressedSize = readLittleEndianUInt64(data, at: 8)
      let payload = Data(data.dropFirst(headerSize))
      return AppleDecmpfsHeader(
        magic: magic,
        compressionType: type,
        uncompressedSize: uncompressedSize,
        inlinePayload: payload
      )
    }

    /// Encodes one chunk (up to 64 KiB) using Apple's `COMPRESSION_LZFSE`,
    /// falling back to the XNU-recognized `0xFF` raw uncompressed block prefix
    /// whenever LZFSE would not shrink the chunk or would exceed 65,537 bytes.
    public static func encodeChunkLZFSE(_ chunk: Data, chunkIndex: Int = 0) throws -> Data {
      guard !chunk.isEmpty, chunk.count <= chunkSize else {
        throw AppleDecmpfsError.compressionFailed(chunkIndex: chunkIndex)
      }
      let scratch = UnsafeMutableRawPointer.allocate(
        byteCount: lzfseScratchBufferSize,
        alignment: 64
      )
      defer { scratch.deallocate() }
      let outputScratch = UnsafeMutablePointer<UInt8>.allocate(capacity: chunk.count)
      defer { outputScratch.deallocate() }
      var result = Data()
      result.reserveCapacity(chunk.count + 1)
      chunk.withUnsafeBytes { inRaw in
        guard let src = inRaw.bindMemory(to: UInt8.self).baseAddress else {
          return
        }
        _ = appendEncodedChunkLZFSE(
          src: src,
          srcCount: chunk.count,
          scratch: scratch,
          outputScratch: outputScratch,
          to: &result
        )
      }
      return result
    }

    @discardableResult
    private static func appendEncodedChunkLZFSE(
      src: UnsafePointer<UInt8>,
      srcCount: Int,
      scratch: UnsafeMutableRawPointer,
      outputScratch: UnsafeMutablePointer<UInt8>,
      to destination: inout Data
    ) -> Int {
      // Allocate one byte smaller than the uncompressed fallback (srcCount + 1)
      // so any output that fits is guaranteed strictly smaller than 0xFF + chunk
      // and within maxCompressedChunkSize (65,537 bytes).
      let encodedCount = compression_encode_buffer(
        outputScratch,
        srcCount,
        src,
        srcCount,
        scratch,
        COMPRESSION_LZFSE
      )
      if encodedCount > 0,
        encodedCount <= maxCompressedChunkSize,
        outputScratch[0] == UInt8(ascii: "b")
      {
        destination.append(outputScratch, count: encodedCount)
        return encodedCount
      }
      destination.append(rawUncompressedBlockPrefix)
      destination.append(src, count: srcCount)
      return 1 + srcCount
    }

    private struct SendableReadPointer: @unchecked Sendable {
      let base: UnsafePointer<UInt8>
    }

    private struct SendableIntPointer: @unchecked Sendable {
      let base: UnsafeMutablePointer<Int>
    }

    private final class LZFSEWorkerSlot: @unchecked Sendable {
      let scratch: UnsafeMutableRawPointer
      let output: UnsafeMutablePointer<UInt8>
      var payload = Data()

      init() {
        self.scratch = UnsafeMutableRawPointer.allocate(
          byteCount: AppleDecmpfsWriter.lzfseScratchBufferSize,
          alignment: 64
        )
        self.output = UnsafeMutablePointer<UInt8>.allocate(capacity: AppleDecmpfsWriter.chunkSize)
      }

      deinit {
        scratch.deallocate()
        output.deallocate()
      }
    }

    private final class LZFSEBatchEncoder {
      private let slots: [LZFSEWorkerSlot]
      private let chunkLengths: UnsafeMutablePointer<Int>
      private var coalescedPayload = Data()

      init(maxChunks: Int) {
        let cpuWorkers = max(
          1,
          min(
            AppleDecmpfsWriter.maxParallelWorkers,
            ProcessInfo.processInfo.activeProcessorCount
          )
        )
        let workerCount =
          maxChunks < AppleDecmpfsWriter.minParallelBatchChunkCount
          ? 1
          : min(maxChunks, cpuWorkers)
        self.slots = (0..<workerCount).map { _ in LZFSEWorkerSlot() }
        self.chunkLengths = UnsafeMutablePointer<Int>.allocate(
          capacity: AppleDecmpfsWriter.parallelBatchChunkCount
        )
      }

      deinit {
        chunkLengths.deallocate()
      }

      func encodeBatch(
        inputBase: UnsafePointer<UInt8>,
        byteCount: Int,
        onChunkLength: (Int) throws -> Void,
        onCoalescedPayload: (Data) throws -> Void
      ) throws {
        guard byteCount > 0 else { return }
        let (quot, rem) = byteCount.quotientAndRemainder(dividingBy: AppleDecmpfsWriter.chunkSize)
        let batchChunkCount = rem == 0 ? quot : quot + 1
        precondition(batchChunkCount <= AppleDecmpfsWriter.parallelBatchChunkCount)

        let activeWorkers =
          batchChunkCount < AppleDecmpfsWriter.minParallelBatchChunkCount
          ? 1
          : min(batchChunkCount, slots.count)

        if activeWorkers == 1 {
          let slot = slots[0]
          slot.payload.removeAll(keepingCapacity: true)
          for chunkIdx in 0..<batchChunkCount {
            let byteStart = chunkIdx * AppleDecmpfsWriter.chunkSize
            let len = min(AppleDecmpfsWriter.chunkSize, byteCount - byteStart)
            chunkLengths[chunkIdx] = AppleDecmpfsWriter.appendEncodedChunkLZFSE(
              src: inputBase.advanced(by: byteStart),
              srcCount: len,
              scratch: slot.scratch,
              outputScratch: slot.output,
              to: &slot.payload
            )
          }
          for chunkIdx in 0..<batchChunkCount {
            try onChunkLength(chunkLengths[chunkIdx])
          }
          try onCoalescedPayload(slot.payload)
          return
        }

        let baseChunks = batchChunkCount / activeWorkers
        let extraChunks = batchChunkCount % activeWorkers
        let inputRef = SendableReadPointer(base: inputBase)
        let lengthsRef = SendableIntPointer(base: chunkLengths)
        let workerSlots = slots

        DispatchQueue.concurrentPerform(iterations: activeWorkers) { workerIndex in
          let startChunk = workerIndex * baseChunks + min(workerIndex, extraChunks)
          let count = baseChunks + (workerIndex < extraChunks ? 1 : 0)
          let endChunk = startChunk + count
          let slot = workerSlots[workerIndex]
          slot.payload.removeAll(keepingCapacity: true)
          for chunkIdx in startChunk..<endChunk {
            let byteStart = chunkIdx * AppleDecmpfsWriter.chunkSize
            let len = min(AppleDecmpfsWriter.chunkSize, byteCount - byteStart)
            lengthsRef.base[chunkIdx] = AppleDecmpfsWriter.appendEncodedChunkLZFSE(
              src: inputRef.base.advanced(by: byteStart),
              srcCount: len,
              scratch: slot.scratch,
              outputScratch: slot.output,
              to: &slot.payload
            )
          }
        }

        for chunkIdx in 0..<batchChunkCount {
          try onChunkLength(chunkLengths[chunkIdx])
        }
        coalescedPayload.removeAll(keepingCapacity: true)
        var totalEncodedBytes = 0
        for workerIndex in 0..<activeWorkers {
          totalEncodedBytes += slots[workerIndex].payload.count
        }
        coalescedPayload.reserveCapacity(totalEncodedBytes)
        for workerIndex in 0..<activeWorkers {
          coalescedPayload.append(slots[workerIndex].payload)
        }
        try onCoalescedPayload(coalescedPayload)
      }
    }

    /// Builds an Apple APFS CMPF resource fork containing the little-endian
    /// `UInt32` offset table (`(chunks.count + 1)` entries) followed by the
    /// encoded chunks (exact layout of `.28/util.py:244-277`).
    public static func buildResourceFork(compressedChunks: [Data]) throws -> Data {
      guard !compressedChunks.isEmpty else {
        throw AppleDecmpfsError.compressionFailed(chunkIndex: 0)
      }
      let tableBytes = UInt64(compressedChunks.count + 1) * 4
      var cursor = tableBytes
      var offsets = [UInt32]()
      offsets.reserveCapacity(compressedChunks.count + 1)
      for chunk in compressedChunks {
        guard cursor <= UInt64(UInt32.max) else {
          throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(cursor)
        }
        offsets.append(UInt32(cursor))
        let (next, overflow) = cursor.addingReportingOverflow(UInt64(chunk.count))
        guard !overflow, next <= UInt64(UInt32.max) else {
          throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(cursor)
        }
        cursor = next
      }
      offsets.append(UInt32(cursor))

      var resourceFork = Data(capacity: Int(cursor))
      for offset in offsets {
        appendLittleEndian(offset, to: &resourceFork)
      }
      for chunk in compressedChunks {
        resourceFork.append(chunk)
      }
      return resourceFork
    }

    /// Reads the `com.apple.decmpfs` header of an existing file without
    /// following symlinks, using `XATTR_SHOWCOMPRESSION`.
    public static func readDecmpfsHeader(at url: URL) throws -> AppleDecmpfsHeader? {
      let fd = openNoFollow(url.path, flags: O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleDecmpfsError.posixError(operation: "open", errno: errno)
      }
      defer { closeIgnoringEINTR(fd) }

      let size = omarchy_fgetxattr(
        fd,
        decmpfsXattrName,
        nil,
        0,
        0,
        OMARCHY_XATTR_SHOWCOMPRESSION
      )
      if size < 0 {
        if errno == ENOATTR {
          return nil
        }
        throw AppleDecmpfsError.posixError(operation: "fgetxattr(size)", errno: errno)
      }
      guard size >= headerSize, size <= maxInlineAttributeSize + 64 else {
        throw AppleDecmpfsError.invalidDecmpfsHeader("unexpected decmpfs size \(size)")
      }
      var buffer = Data(count: Int(size))
      let readBytes = buffer.withUnsafeMutableBytes { raw in
        omarchy_fgetxattr(
          fd,
          decmpfsXattrName,
          raw.baseAddress,
          raw.count,
          0,
          OMARCHY_XATTR_SHOWCOMPRESSION
        )
      }
      guard readBytes == size else {
        throw AppleDecmpfsError.posixError(operation: "fgetxattr(read)", errno: errno)
      }
      return try parseHeader(buffer)
    }

    /// Compresses `data` into `destination` using Apple APFS transparent LZFSE
    /// compression, verifies transparent kernel readback byte-for-byte and by
    /// SHA-256 BEFORE publishing, and atomically replaces `destination`.
    @discardableResult
    public static func writeCompressed(
      data: Data,
      to destination: URL,
      mode: mode_t = 0o644,
      storagePolicy: AppleDecmpfsStoragePolicy = .automatic
    ) throws -> AppleDecmpfsWriteReceipt {
      let (parentFD, fileName) = try openParentAndValidateDestination(destination)
      defer { closeIgnoringEINTR(parentFD) }

      let inputSHA256 = SHA256Digest(hashing: data)
      let inputCRC32 = computeCRC32(data)

      let tempName = ".\(fileName).\(UUID().uuidString.lowercased()).decmpfs.tmp"
      let tempFD = openAtNoFollow(
        parentFD: parentFD,
        name: tempName,
        flags: O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        mode: 0o600
      )
      guard tempFD >= 0 else {
        throw AppleDecmpfsError.posixError(operation: "openat(temp)", errno: errno)
      }

      var tempFDClosed = false
      var published = false
      defer {
        if !tempFDClosed {
          closeIgnoringEINTR(tempFD)
        }
        if !published {
          _ = unlinkat(parentFD, tempName, 0)
        }
      }

      let storageMode: AppleDecmpfsStorageMode
      let compressedBytes: UInt64
      let chunkCount: Int

      if data.isEmpty {
        try truncateToZero(tempFD)
        storageMode = .emptyUncompressed
        compressedBytes = 0
        chunkCount = 0
      } else if storagePolicy == .automatic, data.count <= chunkSize {
        let encoded = try encodeChunkLZFSE(data, chunkIndex: 0)
        if headerSize + encoded.count <= maxInlineAttributeSize {
          try truncateToZero(tempFD)
          var attr = encodeHeader(type: inlineLZFSEType, uncompressedSize: UInt64(data.count))
          attr.append(encoded)
          try setXattr(fd: tempFD, name: decmpfsXattrName, data: attr)
          try setCompressedFlag(tempFD)
          storageMode = .inlineLZFSE
          compressedBytes = UInt64(encoded.count)
          chunkCount = 1
        } else {
          let resourceFork = try buildResourceFork(compressedChunks: [encoded])
          try writeResourceForkCompressedFile(
            fd: tempFD,
            parentFD: parentFD,
            tempName: tempName,
            resourceFork: resourceFork,
            uncompressedSize: UInt64(data.count)
          )
          storageMode = .resourceForkLZFSE
          compressedBytes = UInt64(resourceFork.count)
          chunkCount = 1
        }
      } else {
        let (quot, rem) = data.count.quotientAndRemainder(dividingBy: chunkSize)
        let totalChunks = rem == 0 ? quot : quot + 1
        let (tableBytesU64, tableOverflow) = UInt64(totalChunks + 1).multipliedReportingOverflow(
          by: 4)
        guard !tableOverflow, tableBytesU64 <= UInt64(UInt32.max) else {
          throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(UInt64(data.count))
        }

        var cursor = tableBytesU64
        var offsets = [UInt32]()
        offsets.reserveCapacity(totalChunks + 1)

        var resourceFork = Data(count: Int(tableBytesU64))
        let encoder = LZFSEBatchEncoder(maxChunks: totalChunks)
        let batchBytesLimit = parallelBatchChunkCount * chunkSize

        try data.withUnsafeBytes { raw in
          guard let base = raw.bindMemory(to: UInt8.self).baseAddress else {
            throw AppleDecmpfsError.compressionFailed(chunkIndex: 0)
          }
          var offset = 0
          while offset < data.count {
            let batchBytes = min(batchBytesLimit, data.count - offset)
            try encoder.encodeBatch(
              inputBase: base.advanced(by: offset),
              byteCount: batchBytes,
              onChunkLength: { encodedLen in
                guard cursor <= UInt64(UInt32.max) else {
                  throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(cursor)
                }
                offsets.append(UInt32(cursor))
                let (nextCursor, overflow) = cursor.addingReportingOverflow(UInt64(encodedLen))
                guard !overflow, nextCursor <= UInt64(UInt32.max) else {
                  throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(cursor)
                }
                cursor = nextCursor
              },
              onCoalescedPayload: { payload in
                resourceFork.append(payload)
              }
            )
            offset += batchBytes
          }
        }

        offsets.append(UInt32(cursor))
        resourceFork.withUnsafeMutableBytes { raw in
          let dst = raw.bindMemory(to: UInt8.self).baseAddress!
          for (idx, value) in offsets.enumerated() {
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { src in
              dst.advanced(by: idx * 4).update(
                from: src.bindMemory(to: UInt8.self).baseAddress!,
                count: 4
              )
            }
          }
        }

        try writeResourceForkCompressedFile(
          fd: tempFD,
          parentFD: parentFD,
          tempName: tempName,
          resourceFork: resourceFork,
          uncompressedSize: UInt64(data.count)
        )
        storageMode = .resourceForkLZFSE
        compressedBytes = UInt64(resourceFork.count)
        chunkCount = totalChunks
      }

      try finalizeTempDescriptor(tempFD, mode: mode)
      tempFDClosed = true

      // Mandatory transparent kernel readback verification BEFORE publication.
      try verifyKernelReadbackExact(
        parentFD: parentFD,
        fileName: tempName,
        expectedData: data,
        expectedSHA256: inputSHA256,
        expectCompressedFlag: storageMode != .emptyUncompressed
      )

      try publishAtomically(parentFD: parentFD, tempName: tempName, destinationName: fileName)
      published = true

      return AppleDecmpfsWriteReceipt(
        url: destination,
        storageMode: storageMode,
        uncompressedSize: UInt64(data.count),
        compressedPayloadBytes: compressedBytes,
        chunkCount: chunkCount,
        sha256: inputSHA256,
        crc32: inputCRC32,
        readbackVerified: true
      )
    }

    /// Streams `uncompressedSize` bytes through 64 KiB LZFSE chunk compression
    /// directly into the resource fork (`..namedfork/rsrc`), avoiding buffering
    /// multi-hundred-megabyte images such as `arm64eBaseSystem.dmg` in memory.
    /// Performs mandatory transparent kernel readback verification (length +
    /// SHA-256 + CRC32 + optional SHA-1) before atomic publication.
    @discardableResult
    public static func writeCompressedStream(
      uncompressedSize: UInt64,
      to destination: URL,
      mode: mode_t = 0o644,
      storagePolicy: AppleDecmpfsStoragePolicy = .forceResourceFork,
      expectedSHA256: SHA256Digest? = nil,
      expectedCRC32: UInt32? = nil,
      expectedSHA1: Data? = nil,
      readChunk: (_ maxBytes: Int) throws -> Data
    ) throws -> AppleDecmpfsWriteReceipt {
      try writeCompressedStream(
        uncompressedSize: uncompressedSize,
        to: destination,
        mode: mode,
        storagePolicy: storagePolicy,
        expectedSHA256: expectedSHA256,
        expectedCRC32: expectedCRC32,
        expectedSHA1: expectedSHA1,
        maxBatchChunks: parallelBatchChunkCount,
        onInputBufferCountChanged: nil,
        readChunk: readChunk
      )
    }

    @discardableResult
    internal static func writeCompressedStream(
      uncompressedSize: UInt64,
      to destination: URL,
      mode: mode_t = 0o644,
      storagePolicy: AppleDecmpfsStoragePolicy = .forceResourceFork,
      expectedSHA256: SHA256Digest? = nil,
      expectedCRC32: UInt32? = nil,
      expectedSHA1: Data? = nil,
      maxBatchChunks: Int,
      onInputBufferCountChanged: ((Int) -> Void)? = nil,
      readChunk: (_ maxBytes: Int) throws -> Data
    ) throws -> AppleDecmpfsWriteReceipt {
      if uncompressedSize == 0 {
        let trailing = try readChunk(1)
        guard trailing.isEmpty else {
          throw AppleDecmpfsError.streamLengthMismatch(
            expected: 0,
            actual: UInt64(trailing.count)
          )
        }
        let emptySHA256 = SHA256Digest(hashing: Data())
        if let expectedSHA256, expectedSHA256 != emptySHA256 {
          throw AppleDecmpfsError.inputChecksumMismatch(algorithm: "SHA-256")
        }
        if let expectedCRC32, expectedCRC32 != 0 {
          throw AppleDecmpfsError.inputChecksumMismatch(algorithm: "CRC32")
        }
        if let expectedSHA1, expectedSHA1 != Data(Insecure.SHA1.hash(data: Data())) {
          throw AppleDecmpfsError.inputChecksumMismatch(algorithm: "SHA-1")
        }
        return try writeCompressed(
          data: Data(),
          to: destination,
          mode: mode,
          storagePolicy: storagePolicy
        )
      }

      if storagePolicy == .automatic, uncompressedSize <= UInt64(chunkSize) {
        let singleBuffer = try readExactChunk(
          maxBytes: Int(uncompressedSize),
          readChunk: readChunk
        )
        guard UInt64(singleBuffer.count) == uncompressedSize else {
          throw AppleDecmpfsError.streamLengthMismatch(
            expected: uncompressedSize,
            actual: UInt64(singleBuffer.count)
          )
        }
        let trailing = try readChunk(1)
        guard trailing.isEmpty else {
          throw AppleDecmpfsError.streamLengthMismatch(
            expected: uncompressedSize,
            actual: uncompressedSize + UInt64(trailing.count)
          )
        }
        try validateDigests(
          sha256: SHA256Digest(hashing: singleBuffer),
          crc32: computeCRC32(singleBuffer),
          sha1: expectedSHA1 == nil ? nil : Data(Insecure.SHA1.hash(data: singleBuffer)),
          expectedSHA256: expectedSHA256,
          expectedCRC32: expectedCRC32,
          expectedSHA1: expectedSHA1
        )
        return try writeCompressed(
          data: singleBuffer,
          to: destination,
          mode: mode,
          storagePolicy: .automatic
        )
      }

      let (quotient, remainder) = uncompressedSize.quotientAndRemainder(
        dividingBy: UInt64(chunkSize)
      )
      let chunkCountU64 = remainder == 0 ? quotient : quotient + 1
      guard chunkCountU64 <= UInt64(Int.max - 1) else {
        throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(uncompressedSize)
      }
      let numChunks = Int(chunkCountU64)
      let (tableBytesU64, tableOverflow) = UInt64(numChunks + 1).multipliedReportingOverflow(by: 4)
      guard !tableOverflow, tableBytesU64 <= UInt64(UInt32.max) else {
        throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(uncompressedSize)
      }

      let (parentFD, fileName) = try openParentAndValidateDestination(destination)
      defer { closeIgnoringEINTR(parentFD) }

      let tempName = ".\(fileName).\(UUID().uuidString.lowercased()).decmpfs.tmp"
      let tempFD = openAtNoFollow(
        parentFD: parentFD,
        name: tempName,
        flags: O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        mode: 0o600
      )
      guard tempFD >= 0 else {
        throw AppleDecmpfsError.posixError(operation: "openat(temp)", errno: errno)
      }

      var tempFDClosed = false
      var published = false
      defer {
        if !tempFDClosed {
          closeIgnoringEINTR(tempFD)
        }
        if !published {
          _ = unlinkat(parentFD, tempName, 0)
        }
      }

      try truncateToZero(tempFD)

      let rsrcFD = openAtNoFollow(
        parentFD: parentFD,
        name: "\(tempName)/..namedfork/rsrc",
        flags: O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
        mode: 0o600
      )
      guard rsrcFD >= 0 else {
        throw AppleDecmpfsError.posixError(operation: "openat(rsrc)", errno: errno)
      }
      var rsrcFDClosed = false
      defer {
        if !rsrcFDClosed {
          closeIgnoringEINTR(rsrcFD)
        }
      }

      var cursor = tableBytesU64
      var offsets = [UInt32]()
      offsets.reserveCapacity(numChunks + 1)
      let placeholderTable = Data(count: Int(tableBytesU64))
      try writeAll(fd: rsrcFD, data: placeholderTable, operation: "write(rsrc_table_placeholder)")

      var sha256Hasher = CryptoKit.SHA256()
      var sha1Hasher = expectedSHA1 == nil ? nil : Insecure.SHA1()
      var crcAccumulator = uLong(zlib.crc32(0, nil, 0))
      var totalRead: UInt64 = 0

      let effectiveBatchChunks = max(1, min(maxBatchChunks, parallelBatchChunkCount))
      let encoder = LZFSEBatchEncoder(maxChunks: min(numChunks, effectiveBatchChunks))
      var batchInput = Data()
      batchInput.reserveCapacity(min(numChunks, effectiveBatchChunks) * chunkSize)

      var chunkIndex = 0
      while chunkIndex < numChunks {
        let batchChunks = min(effectiveBatchChunks, numChunks - chunkIndex)
        batchInput.removeAll(keepingCapacity: true)
        onInputBufferCountChanged?(0)
        for _ in 0..<batchChunks {
          let remaining = uncompressedSize - totalRead
          let expectedThisChunk = Int(min(UInt64(chunkSize), remaining))
          let got = try appendExactChunk(
            into: &batchInput,
            maxBytes: expectedThisChunk,
            onBufferCountChanged: onInputBufferCountChanged,
            readChunk: readChunk
          )
          guard got == expectedThisChunk else {
            throw AppleDecmpfsError.streamLengthMismatch(
              expected: uncompressedSize,
              actual: totalRead + UInt64(got)
            )
          }
          totalRead += UInt64(got)
        }

        sha256Hasher.update(data: batchInput)
        sha1Hasher?.update(data: batchInput)
        crcAccumulator = updateCRC32(crcAccumulator, with: batchInput)

        try batchInput.withUnsafeBytes { raw in
          guard let base = raw.bindMemory(to: UInt8.self).baseAddress else {
            throw AppleDecmpfsError.compressionFailed(chunkIndex: chunkIndex)
          }
          try encoder.encodeBatch(
            inputBase: base,
            byteCount: batchInput.count,
            onChunkLength: { encodedLen in
              guard cursor <= UInt64(UInt32.max) else {
                throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(cursor)
              }
              offsets.append(UInt32(cursor))
              let (nextCursor, overflow) = cursor.addingReportingOverflow(UInt64(encodedLen))
              guard !overflow, nextCursor <= UInt64(UInt32.max) else {
                throw AppleDecmpfsError.fileTooLargeForResourceForkOffsetTable(cursor)
              }
              cursor = nextCursor
            },
            onCoalescedPayload: { payload in
              try writeAll(fd: rsrcFD, data: payload, operation: "write(rsrc_batch)")
            }
          )
        }
        chunkIndex += batchChunks
      }
      batchInput.removeAll(keepingCapacity: true)
      onInputBufferCountChanged?(0)

      // Ensure input stream has reached exact EOF with no trailing bytes.
      let trailing = try readChunk(1)
      guard trailing.isEmpty else {
        throw AppleDecmpfsError.streamLengthMismatch(
          expected: uncompressedSize,
          actual: totalRead + UInt64(trailing.count)
        )
      }

      offsets.append(UInt32(cursor))
      var tableBytes = Data(capacity: Int(tableBytesU64))
      for value in offsets {
        appendLittleEndian(value, to: &tableBytes)
      }
      guard lseek(rsrcFD, 0, SEEK_SET) == 0 else {
        throw AppleDecmpfsError.posixError(operation: "lseek(rsrc)", errno: errno)
      }
      try writeAll(fd: rsrcFD, data: tableBytes, operation: "write(rsrc_table)")
      try fsyncIgnoringEINTR(rsrcFD, operation: "fsync(rsrc)")
      try closeChecked(rsrcFD, operation: "close(rsrc)")
      rsrcFDClosed = true

      let inputSHA256 = SHA256Digest(rawValue: SHA256Digest.prefixedHex(sha256Hasher.finalize()))!
      let inputCRC32 = UInt32(truncatingIfNeeded: crcAccumulator)
      let inputSHA1 = sha1Hasher.map { Data($0.finalize()) }
      try validateDigests(
        sha256: inputSHA256,
        crc32: inputCRC32,
        sha1: inputSHA1,
        expectedSHA256: expectedSHA256,
        expectedCRC32: expectedCRC32,
        expectedSHA1: expectedSHA1
      )

      let header = encodeHeader(type: resourceForkLZFSEType, uncompressedSize: uncompressedSize)
      try setXattr(fd: tempFD, name: decmpfsXattrName, data: header)
      try setCompressedFlag(tempFD)
      try finalizeTempDescriptor(tempFD, mode: mode)
      tempFDClosed = true

      // Mandatory transparent kernel readback verification BEFORE publication.
      try verifyKernelReadbackStream(
        parentFD: parentFD,
        fileName: tempName,
        expectedSize: uncompressedSize,
        expectedSHA256: inputSHA256,
        expectedCRC32: inputCRC32,
        expectedSHA1: inputSHA1
      )

      try publishAtomically(parentFD: parentFD, tempName: tempName, destinationName: fileName)
      published = true

      return AppleDecmpfsWriteReceipt(
        url: destination,
        storageMode: .resourceForkLZFSE,
        uncompressedSize: uncompressedSize,
        compressedPayloadBytes: cursor,
        chunkCount: numChunks,
        sha256: inputSHA256,
        crc32: inputCRC32,
        readbackVerified: true
      )
    }

    /// Ports `.28/util.py:137-175, 224-233` (`BXDIFF50` + `PBZX` OTA
    /// BaseSystem recompression) from an in-memory buffer.
    @discardableResult
    public static func writeRecompressedBXDIFF50(
      from bxdiffData: Data,
      to destination: URL,
      mode: mode_t = 0o644
    ) throws -> AppleDecmpfsWriteReceipt {
      var cursor = 0
      return try writeRecompressedBXDIFF50Stream(to: destination, mode: mode) { maxBytes in
        guard cursor < bxdiffData.count else { return Data() }
        let take = min(maxBytes, bxdiffData.count - cursor)
        let slice = bxdiffData.subdata(in: cursor..<(cursor + take))
        cursor += take
        return slice
      }
    }

    /// Streams a `BXDIFF50` + `PBZX` OTA BaseSystem patch (which can exceed
    /// 500–900 MiB) directly into an APFS LZFSE-compressed file without
    /// buffering the full patch or uncompressed image in memory.
    ///
    /// Uses streaming XZ decompression (`COMPRESSION_LZMA`) and permits valid
    /// Apple PBZX final chunks whose decompressed output is shorter than the
    /// chunk header's declared block size (`0 < decoded <= chunkUncompressed`,
    /// with total decoded stream length strictly equal to `uncompressedSize`
    /// and verified against the embedded 20-byte SHA-1 digest).
    @discardableResult
    public static func writeRecompressedBXDIFF50Stream(
      to destination: URL,
      mode: mode_t = 0o644,
      readChunk: (_ maxBytes: Int) throws -> Data
    ) throws -> AppleDecmpfsWriteReceipt {
      try writeRecompressedBXDIFF50Stream(
        to: destination,
        mode: mode,
        peakBufferedBytesObserver: nil,
        readChunk: readChunk
      )
    }

    @discardableResult
    internal static func writeRecompressedBXDIFF50Stream(
      to destination: URL,
      mode: mode_t = 0o644,
      peakBufferedBytesObserver: ((Int) -> Void)?,
      readChunk: (_ maxBytes: Int) throws -> Data
    ) throws -> AppleDecmpfsWriteReceipt {
      var inputBuffer = Data()
      var inputCursor = 0
      var inputEOF = false

      func readInputExact(_ count: Int, label: String) throws -> Data {
        guard count >= 0 else {
          throw AppleDecmpfsError.invalidPBZXStream("negative read length for \(label)")
        }
        if count == 0 { return Data() }
        var out = Data()
        out.reserveCapacity(count)
        while out.count < count {
          let avail = inputBuffer.count - inputCursor
          if avail > 0 {
            let take = min(count - out.count, avail)
            out.append(inputBuffer.subdata(in: inputCursor..<(inputCursor + take)))
            inputCursor += take
            if inputCursor == inputBuffer.count {
              inputBuffer.removeAll(keepingCapacity: true)
              inputCursor = 0
            }
            continue
          }
          if inputEOF {
            throw AppleDecmpfsError.invalidPBZXStream("unexpected EOF reading \(label)")
          }
          let fetched = try readChunk(chunkSize)
          if fetched.isEmpty {
            inputEOF = true
            throw AppleDecmpfsError.invalidPBZXStream("unexpected EOF reading \(label)")
          }
          inputBuffer = fetched
          inputCursor = 0
        }
        return out
      }

      // BXDIFF50 header: 8B magic + 8B reserved + 3*8B sizes + 20B SHA-1 = 60B
      let bxHeader = try readInputExact(60, label: "BXDIFF50 header")
      guard bxHeader.prefix(8) == Data("BXDIFF50".utf8) else {
        throw AppleDecmpfsError.invalidPBZXStream("missing BXDIFF50 magic")
      }
      let uncompressedSize = readLittleEndianUInt64(bxHeader, at: 16)
      let controlSize = readLittleEndianUInt64(bxHeader, at: 24)
      guard controlSize == 0 else {
        throw AppleDecmpfsError.invalidPBZXStream("non-zero BXDIFF50 control size")
      }
      let expectedSHA1 = bxHeader.subdata(in: 40..<60)

      // PBZX header: 4B "pbzx" + 8B big-endian block size
      let pbzxHeader = try readInputExact(12, label: "pbzx header")
      guard pbzxHeader.prefix(4) == Data("pbzx".utf8) else {
        throw AppleDecmpfsError.invalidPBZXStream("missing pbzx magic")
      }

      // Active PBZX chunk decompression state (streams 64 KiB slices with
      // bounded peak queued output and support for concatenated XZ streams).
      var outputBuffer = Data()
      var outputCursor = 0
      var writerBufferedBytes = 0
      var peakOutputBufferedBytes = 0
      var totalProduced: UInt64 = 0

      func recordPeakBufferedBytes() {
        peakOutputBufferedBytes = max(
          peakOutputBufferedBytes,
          (outputBuffer.count - outputCursor) + writerBufferedBytes
        )
      }

      var activeChunkCompressedRemaining: UInt64 = 0
      var activeCompressedSlice = Data()
      var activeCompressedCursor = 0
      var activeChunkMaxUncompressed: UInt64 = 0
      var activeChunkDecodedSoFar: UInt64 = 0
      var activeChunkIsXZ = false
      var xzStreamActive = false
      var xzStream = compression_stream(
        dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!,
        dst_size: 0,
        src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
        src_size: 0,
        state: nil
      )
      defer {
        if xzStreamActive {
          compression_stream_destroy(&xzStream)
          xzStreamActive = false
        }
        peakBufferedBytesObserver?(peakOutputBufferedBytes)
      }

      func destroyXZIfNeeded() {
        if xzStreamActive {
          compression_stream_destroy(&xzStream)
          xzStreamActive = false
        }
      }

      func remainingCompressedInActiveChunk() -> UInt64 {
        activeChunkCompressedRemaining
          + UInt64(activeCompressedSlice.count - activeCompressedCursor)
      }

      func ensureActiveCompressedBytes(minBytes: Int) throws {
        if activeCompressedCursor > 0 {
          activeCompressedSlice = Data(activeCompressedSlice.dropFirst(activeCompressedCursor))
          activeCompressedCursor = 0
        }
        while activeCompressedSlice.count < minBytes && activeChunkCompressedRemaining > 0 {
          let want = Int(min(activeChunkCompressedRemaining, UInt64(chunkSize)))
          let fetched = try readInputExact(want, label: "pbzx XZ payload")
          activeChunkCompressedRemaining -= UInt64(fetched.count)
          activeCompressedSlice.append(fetched)
        }
      }

      func handleXZStreamEnd() throws {
        destroyXZIfNeeded()
        // XZ Format Specification §2.2 permits 0 or more 4-byte-aligned zero
        // stream-padding blocks between concatenated streams or after the final
        // stream.
        while remainingCompressedInActiveChunk() > 0 {
          try ensureActiveCompressedBytes(minBytes: 4)
          let avail = activeCompressedSlice.count - activeCompressedCursor
          guard avail >= 4 else {
            throw AppleDecmpfsError.invalidPBZXStream(
              "unaligned trailing bytes after XZ end-of-stream in pbzx chunk"
            )
          }
          if activeCompressedSlice[activeCompressedCursor] == 0
            && activeCompressedSlice[activeCompressedCursor + 1] == 0
            && activeCompressedSlice[activeCompressedCursor + 2] == 0
            && activeCompressedSlice[activeCompressedCursor + 3] == 0
          {
            activeCompressedCursor += 4
            if activeCompressedCursor == activeCompressedSlice.count {
              activeCompressedSlice.removeAll(keepingCapacity: true)
              activeCompressedCursor = 0
            }
            continue
          }
          break
        }

        if remainingCompressedInActiveChunk() == 0 {
          guard activeChunkDecodedSoFar > 0 else {
            throw AppleDecmpfsError.invalidPBZXStream("pbzx XZ chunk decoded 0 bytes")
          }
          activeChunkIsXZ = false
          activeCompressedSlice.removeAll(keepingCapacity: true)
          activeCompressedCursor = 0
          return
        }

        // Remaining bytes in the same PBZX chunk must begin another valid XZ
        // stream (matching Python `lzma.decompress(..., format=FORMAT_XZ)`).
        try ensureActiveCompressedBytes(minBytes: 6)
        let avail = activeCompressedSlice.count - activeCompressedCursor
        let xzMagic: [UInt8] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]
        guard avail >= 6,
          Array(activeCompressedSlice[activeCompressedCursor..<(activeCompressedCursor + 6)])
            == xzMagic
        else {
          throw AppleDecmpfsError.invalidPBZXStream(
            "trailing bytes after XZ end-of-stream in pbzx chunk"
          )
        }
        guard
          compression_stream_init(&xzStream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA)
            == COMPRESSION_STATUS_OK
        else {
          throw AppleDecmpfsError.invalidPBZXStream("failed to initialize concatenated XZ decoder")
        }
        xzStreamActive = true
      }

      func startNextPBZXChunk() throws {
        destroyXZIfNeeded()
        activeCompressedSlice.removeAll(keepingCapacity: true)
        activeCompressedCursor = 0
        let hdr = try readInputExact(16, label: "pbzx chunk header")
        let chunkUncompressed = readBigEndianUInt64(hdr, at: 0)
        let chunkCompressed = readBigEndianUInt64(hdr, at: 8)
        guard chunkUncompressed > 0,
          chunkUncompressed <= UInt64(maxPBZXChunkBytes),
          chunkCompressed > 0,
          chunkCompressed <= UInt64(maxPBZXChunkBytes)
        else {
          throw AppleDecmpfsError.invalidPBZXStream("invalid pbzx chunk bounds")
        }
        activeChunkMaxUncompressed = chunkUncompressed
        activeChunkCompressedRemaining = chunkCompressed
        activeChunkDecodedSoFar = 0
        activeChunkIsXZ = (chunkCompressed != chunkUncompressed)
        if !activeChunkIsXZ {
          let (projected, overflow) = totalProduced.addingReportingOverflow(chunkUncompressed)
          guard !overflow, projected <= uncompressedSize else {
            throw AppleDecmpfsError.invalidPBZXStream(
              "pbzx raw chunk exceeds declared total uncompressed size"
            )
          }
        }
        if activeChunkIsXZ {
          guard
            compression_stream_init(&xzStream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA)
              == COMPRESSION_STATUS_OK
          else {
            throw AppleDecmpfsError.invalidPBZXStream("failed to initialize XZ decoder")
          }
          xzStreamActive = true
        }
      }

      func pumpDecodedBytes(minDesired: Int) throws {
        var decodeOut = [UInt8](repeating: 0, count: chunkSize)
        while ((outputBuffer.count - outputCursor) < minDesired && totalProduced < uncompressedSize)
          || (totalProduced == uncompressedSize
            && (xzStreamActive || remainingCompressedInActiveChunk() > 0))
        {
          if outputCursor > 0 {
            outputBuffer = Data(outputBuffer.dropFirst(outputCursor))
            outputCursor = 0
          }
          if !activeChunkIsXZ && remainingCompressedInActiveChunk() == 0 && !xzStreamActive {
            try startNextPBZXChunk()
          }
          if !activeChunkIsXZ {
            let take = Int(min(activeChunkCompressedRemaining, UInt64(chunkSize)))
            let raw = try readInputExact(take, label: "pbzx raw payload")
            activeChunkCompressedRemaining -= UInt64(raw.count)
            activeChunkDecodedSoFar += UInt64(raw.count)
            let (newTotal, overflow) = totalProduced.addingReportingOverflow(UInt64(raw.count))
            guard !overflow, newTotal <= uncompressedSize else {
              throw AppleDecmpfsError.invalidPBZXStream("pbzx raw chunk exceeded declared size")
            }
            totalProduced = newTotal
            outputBuffer.append(raw)
            recordPeakBufferedBytes()
          } else {
            if activeCompressedCursor == activeCompressedSlice.count
              && activeChunkCompressedRemaining > 0
            {
              let take = Int(min(activeChunkCompressedRemaining, UInt64(chunkSize)))
              activeCompressedSlice = try readInputExact(take, label: "pbzx XZ payload")
              activeCompressedCursor = 0
              activeChunkCompressedRemaining -= UInt64(activeCompressedSlice.count)
            }
            let unreadCount = activeCompressedSlice.count - activeCompressedCursor
            let atChunkInputEnd = (activeChunkCompressedRemaining == 0)
            let flags: Int32 =
              atChunkInputEnd ? Int32(COMPRESSION_STREAM_FINALIZE.rawValue) : 0

            // Run at most one bounded 64 KiB decode slice per outer iteration
            // so a 16 MiB PBZX chunk never expands into memory all at once.
            let (produced, consumed, status): (Int, Int, compression_status) =
              activeCompressedSlice.withUnsafeBytes { inRaw in
                decodeOut.withUnsafeMutableBytes { outRaw in
                  if unreadCount > 0, let base = inRaw.bindMemory(to: UInt8.self).baseAddress {
                    xzStream.src_ptr = base.advanced(by: activeCompressedCursor)
                    xzStream.src_size = unreadCount
                  } else {
                    xzStream.src_ptr = UnsafePointer<UInt8>(bitPattern: 1)!
                    xzStream.src_size = 0
                  }
                  xzStream.dst_ptr = outRaw.bindMemory(to: UInt8.self).baseAddress!
                  xzStream.dst_size = chunkSize
                  let st = compression_stream_process(&xzStream, flags)
                  return (chunkSize - xzStream.dst_size, unreadCount - xzStream.src_size, st)
                }
              }

            activeCompressedCursor += consumed
            if activeCompressedCursor == activeCompressedSlice.count {
              activeCompressedSlice.removeAll(keepingCapacity: true)
              activeCompressedCursor = 0
            }

            if produced > 0 {
              activeChunkDecodedSoFar += UInt64(produced)
              guard activeChunkDecodedSoFar <= activeChunkMaxUncompressed else {
                throw AppleDecmpfsError.invalidPBZXStream(
                  "pbzx XZ chunk exceeded declared chunk uncompressed size"
                )
              }
              let (newTotal, overflow) = totalProduced.addingReportingOverflow(UInt64(produced))
              guard !overflow, newTotal <= uncompressedSize else {
                throw AppleDecmpfsError.invalidPBZXStream(
                  "pbzx stream exceeded declared total uncompressed size"
                )
              }
              totalProduced = newTotal
              outputBuffer.append(contentsOf: decodeOut[0..<produced])
              recordPeakBufferedBytes()
            }

            if status == COMPRESSION_STATUS_END {
              try handleXZStreamEnd()
            } else if status == COMPRESSION_STATUS_OK {
              if produced == 0 && consumed == 0 {
                if atChunkInputEnd {
                  throw AppleDecmpfsError.invalidPBZXStream(
                    "truncated XZ stream in pbzx chunk before end-of-stream"
                  )
                }
                if unreadCount > 0 {
                  throw AppleDecmpfsError.invalidPBZXStream("pbzx XZ decoder made no progress")
                }
              }
            } else {
              throw AppleDecmpfsError.invalidPBZXStream("pbzx XZ decompression failed")
            }
          }
        }
      }

      return try writeCompressedStream(
        uncompressedSize: uncompressedSize,
        to: destination,
        mode: mode,
        storagePolicy: .forceResourceFork,
        expectedSHA1: expectedSHA1,
        maxBatchChunks: 1,
        onInputBufferCountChanged: { bufferedBytes in
          writerBufferedBytes = bufferedBytes
          recordPeakBufferedBytes()
        },
        readChunk: { maxBytes in
          try pumpDecodedBytes(minDesired: maxBytes)
          let available = outputBuffer.count - outputCursor
          guard available > 0 else { return Data() }
          let take = min(maxBytes, available)
          let slice = outputBuffer.subdata(in: outputCursor..<(outputCursor + take))
          outputCursor += take
          if outputCursor == outputBuffer.count {
            outputBuffer.removeAll(keepingCapacity: true)
            outputCursor = 0
          }
          return slice
        }
      )
    }

    // MARK: - Private Helpers

    private static func openParentAndValidateDestination(
      _ destination: URL
    ) throws -> (parentFD: Int32, fileName: String) {
      let standardized = destination.standardizedFileURL
      let fileName = standardized.lastPathComponent
      guard !fileName.isEmpty,
        fileName != ".",
        fileName != "..",
        !fileName.contains("/"),
        !fileName.contains("\0")
      else {
        throw AppleDecmpfsError.invalidDestinationPath(destination.path)
      }

      let parentPath = standardized.deletingLastPathComponent().path
      let parentFD = openNoFollow(
        parentPath, flags: O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard parentFD >= 0 else {
        if errno == ELOOP {
          throw AppleDecmpfsError.symlinkTargetRejected(parentPath)
        }
        throw AppleDecmpfsError.posixError(operation: "open(parent)", errno: errno)
      }

      var targetStat = stat()
      if fstatat(parentFD, fileName, &targetStat, AT_SYMLINK_NOFOLLOW) == 0 {
        let fileType = targetStat.st_mode & S_IFMT
        if fileType == S_IFLNK {
          closeIgnoringEINTR(parentFD)
          throw AppleDecmpfsError.symlinkTargetRejected(standardized.path)
        }
        if fileType != S_IFREG {
          closeIgnoringEINTR(parentFD)
          throw AppleDecmpfsError.nonRegularTargetRejected(standardized.path)
        }
      } else if errno != ENOENT {
        let err = errno
        closeIgnoringEINTR(parentFD)
        throw AppleDecmpfsError.posixError(operation: "fstatat(destination)", errno: err)
      }

      return (parentFD, fileName)
    }

    private static func writeResourceForkCompressedFile(
      fd: Int32,
      parentFD: Int32,
      tempName: String,
      resourceFork: Data,
      uncompressedSize: UInt64
    ) throws {
      try truncateToZero(fd)
      if resourceFork.count <= maxInMemoryResourceForkXattrBytes {
        try setXattr(fd: fd, name: resourceForkXattrName, data: resourceFork)
      } else {
        let rsrcFD = openAtNoFollow(
          parentFD: parentFD,
          name: "\(tempName)/..namedfork/rsrc",
          flags: O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
          mode: 0o600
        )
        guard rsrcFD >= 0 else {
          throw AppleDecmpfsError.posixError(operation: "openat(rsrc)", errno: errno)
        }
        var closed = false
        defer {
          if !closed {
            closeIgnoringEINTR(rsrcFD)
          }
        }
        try writeAll(fd: rsrcFD, data: resourceFork, operation: "write(rsrc)")
        try fsyncIgnoringEINTR(rsrcFD, operation: "fsync(rsrc)")
        try closeChecked(rsrcFD, operation: "close(rsrc)")
        closed = true
      }

      let header = encodeHeader(type: resourceForkLZFSEType, uncompressedSize: uncompressedSize)
      try setXattr(fd: fd, name: decmpfsXattrName, data: header)
      try setCompressedFlag(fd)
    }

    private static func verifyKernelReadbackExact(
      parentFD: Int32,
      fileName: String,
      expectedData: Data,
      expectedSHA256: SHA256Digest,
      expectCompressedFlag: Bool
    ) throws {
      let readFD = openAtNoFollow(
        parentFD: parentFD,
        name: fileName,
        flags: O_RDONLY | O_NOFOLLOW | O_CLOEXEC,
        mode: 0
      )
      guard readFD >= 0 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "failed to reopen compressed file for readback (errno \(errno))"
        )
      }
      defer { closeIgnoringEINTR(readFD) }

      var st = stat()
      guard fstat(readFD, &st) == 0 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "fstat failed during readback (errno \(errno))"
        )
      }
      guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw AppleDecmpfsError.readbackVerificationFailed(reason: "readback target is not regular")
      }
      guard st.st_size >= 0, UInt64(st.st_size) == UInt64(expectedData.count) else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "readback st_size \(st.st_size) != expected \(expectedData.count)"
        )
      }
      if expectCompressedFlag {
        guard (UInt32(st.st_flags) & OMARCHY_UF_COMPRESSED) != 0 else {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "UF_COMPRESSED flag missing on readback"
          )
        }
      }

      var hasher = CryptoKit.SHA256()
      var offset = 0
      var buffer = [UInt8](repeating: 0, count: chunkSize)
      while true {
        let count = readChunkIgnoringEINTR(fd: readFD, buffer: &buffer)
        if count < 0 {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "kernel transparent read failed (errno \(errno))"
          )
        }
        if count == 0 {
          break
        }
        guard offset + count <= expectedData.count else {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "kernel readback exceeded expected length"
          )
        }
        let readSlice = Data(buffer[0..<count])
        let expectedSlice = expectedData.subdata(in: offset..<(offset + count))
        guard readSlice == expectedSlice else {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "byte mismatch during kernel transparent decompression at offset \(offset)"
          )
        }
        hasher.update(data: readSlice)
        offset += count
      }
      guard offset == expectedData.count else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "truncated kernel readback: got \(offset), expected \(expectedData.count)"
        )
      }
      let actualSHA256 = SHA256Digest(rawValue: SHA256Digest.prefixedHex(hasher.finalize()))!
      guard actualSHA256 == expectedSHA256 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "SHA-256 mismatch on kernel transparent readback"
        )
      }
    }

    private static func verifyKernelReadbackStream(
      parentFD: Int32,
      fileName: String,
      expectedSize: UInt64,
      expectedSHA256: SHA256Digest,
      expectedCRC32: UInt32,
      expectedSHA1: Data?
    ) throws {
      let readFD = openAtNoFollow(
        parentFD: parentFD,
        name: fileName,
        flags: O_RDONLY | O_NOFOLLOW | O_CLOEXEC,
        mode: 0
      )
      guard readFD >= 0 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "failed to reopen streamed compressed file (errno \(errno))"
        )
      }
      defer { closeIgnoringEINTR(readFD) }

      var st = stat()
      guard fstat(readFD, &st) == 0 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "fstat failed during stream readback (errno \(errno))"
        )
      }
      guard (st.st_mode & S_IFMT) == S_IFREG,
        st.st_size >= 0,
        UInt64(st.st_size) == expectedSize,
        (UInt32(st.st_flags) & OMARCHY_UF_COMPRESSED) != 0
      else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "compressed metadata mismatch on stream readback"
        )
      }

      var sha256Hasher = CryptoKit.SHA256()
      var sha1Hasher = expectedSHA1 == nil ? nil : Insecure.SHA1()
      var crcAccumulator = uLong(zlib.crc32(0, nil, 0))
      var totalRead: UInt64 = 0
      var buffer = [UInt8](repeating: 0, count: chunkSize)

      while true {
        let count = readChunkIgnoringEINTR(fd: readFD, buffer: &buffer)
        if count < 0 {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "kernel transparent stream read failed (errno \(errno))"
          )
        }
        if count == 0 {
          break
        }
        let slice = Data(buffer[0..<count])
        totalRead += UInt64(count)
        guard totalRead <= expectedSize else {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "kernel stream readback exceeded expected size"
          )
        }
        sha256Hasher.update(data: slice)
        sha1Hasher?.update(data: slice)
        crcAccumulator = updateCRC32(crcAccumulator, with: slice)
      }

      guard totalRead == expectedSize else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "stream readback length \(totalRead) != expected \(expectedSize)"
        )
      }
      let actualSHA256 = SHA256Digest(rawValue: SHA256Digest.prefixedHex(sha256Hasher.finalize()))!
      guard actualSHA256 == expectedSHA256 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "stream readback SHA-256 mismatch"
        )
      }
      let actualCRC32 = UInt32(truncatingIfNeeded: crcAccumulator)
      guard actualCRC32 == expectedCRC32 else {
        throw AppleDecmpfsError.readbackVerificationFailed(
          reason: "stream readback CRC32 mismatch"
        )
      }
      if let expectedSHA1 {
        let actualSHA1 = Data(sha1Hasher!.finalize())
        guard actualSHA1 == expectedSHA1 else {
          throw AppleDecmpfsError.readbackVerificationFailed(
            reason: "stream readback SHA-1 mismatch"
          )
        }
      }
    }

    private static func readExactChunk(
      maxBytes: Int,
      readChunk: (_ maxBytes: Int) throws -> Data
    ) throws -> Data {
      var collected = Data()
      collected.reserveCapacity(maxBytes)
      _ = try appendExactChunk(into: &collected, maxBytes: maxBytes, readChunk: readChunk)
      return collected
    }

    private static func appendExactChunk(
      into buffer: inout Data,
      maxBytes: Int,
      onBufferCountChanged: ((Int) -> Void)? = nil,
      readChunk: (_ maxBytes: Int) throws -> Data
    ) throws -> Int {
      var collected = 0
      while collected < maxBytes {
        let piece = try readChunk(maxBytes - collected)
        if piece.isEmpty {
          break
        }
        guard piece.count <= maxBytes - collected else {
          throw AppleDecmpfsError.streamLengthMismatch(
            expected: UInt64(maxBytes),
            actual: UInt64(collected + piece.count)
          )
        }
        buffer.append(piece)
        onBufferCountChanged?(buffer.count)
        collected += piece.count
      }
      return collected
    }

    private static func validateDigests(
      sha256: SHA256Digest,
      crc32: UInt32,
      sha1: Data?,
      expectedSHA256: SHA256Digest?,
      expectedCRC32: UInt32?,
      expectedSHA1: Data?
    ) throws {
      if let expectedSHA256, sha256 != expectedSHA256 {
        throw AppleDecmpfsError.inputChecksumMismatch(algorithm: "SHA-256")
      }
      if let expectedCRC32, crc32 != expectedCRC32 {
        throw AppleDecmpfsError.inputChecksumMismatch(algorithm: "CRC32")
      }
      if let expectedSHA1, sha1 != expectedSHA1 {
        throw AppleDecmpfsError.inputChecksumMismatch(algorithm: "SHA-1")
      }
    }

    private static func truncateToZero(_ fd: Int32) throws {
      while ftruncate(fd, 0) < 0 {
        if errno == EINTR { continue }
        throw AppleDecmpfsError.posixError(operation: "ftruncate", errno: errno)
      }
    }

    private static func setXattr(fd: Int32, name: String, data: Data) throws {
      let status: Int32 = data.withUnsafeBytes { raw in
        omarchy_fsetxattr(fd, name, raw.baseAddress, raw.count, 0, 0)
      }
      guard status == 0 else {
        throw AppleDecmpfsError.posixError(operation: "fsetxattr(\(name))", errno: errno)
      }
    }

    private static func setCompressedFlag(_ fd: Int32) throws {
      guard omarchy_fupdate_flags(fd, OMARCHY_UF_COMPRESSED, 0) == 0 else {
        throw AppleDecmpfsError.posixError(operation: "fchflags(UF_COMPRESSED)", errno: errno)
      }
    }

    private static func finalizeTempDescriptor(_ fd: Int32, mode: mode_t) throws {
      while fchmod(fd, mode) < 0 {
        if errno == EINTR { continue }
        throw AppleDecmpfsError.posixError(operation: "fchmod", errno: errno)
      }
      try fsyncIgnoringEINTR(fd, operation: "fsync(temp)")
      try closeChecked(fd, operation: "close(temp)")
    }

    private static func publishAtomically(
      parentFD: Int32,
      tempName: String,
      destinationName: String
    ) throws {
      guard renameat(parentFD, tempName, parentFD, destinationName) == 0 else {
        throw AppleDecmpfsError.posixError(operation: "renameat", errno: errno)
      }
      try fsyncIgnoringEINTR(parentFD, operation: "fsync(parent)")
    }

    private static func openNoFollow(_ path: String, flags: Int32) -> Int32 {
      while true {
        let fd = Darwin.open(path, flags)
        if fd < 0, errno == EINTR { continue }
        return fd
      }
    }

    private static func openAtNoFollow(
      parentFD: Int32,
      name: String,
      flags: Int32,
      mode: mode_t
    ) -> Int32 {
      while true {
        let fd = openat(parentFD, name, flags, mode)
        if fd < 0, errno == EINTR { continue }
        return fd
      }
    }

    private static func readChunkIgnoringEINTR(fd: Int32, buffer: inout [UInt8]) -> Int {
      while true {
        let count = buffer.withUnsafeMutableBytes { raw in
          Darwin.read(fd, raw.baseAddress, raw.count)
        }
        if count < 0, errno == EINTR { continue }
        return count
      }
    }

    private static func writeAll(fd: Int32, data: Data, operation: String) throws {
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
            throw AppleDecmpfsError.posixError(operation: operation, errno: errno)
          }
          guard written > 0 else {
            throw AppleDecmpfsError.posixError(operation: operation, errno: EIO)
          }
          offset += written
        }
      }
    }

    private static func fsyncIgnoringEINTR(_ fd: Int32, operation: String) throws {
      while Darwin.fsync(fd) < 0 {
        if errno == EINTR { continue }
        throw AppleDecmpfsError.posixError(operation: operation, errno: errno)
      }
    }

    private static func closeChecked(_ fd: Int32, operation: String) throws {
      while Darwin.close(fd) < 0 {
        if errno == EINTR { continue }
        throw AppleDecmpfsError.posixError(operation: operation, errno: errno)
      }
    }

    private static func closeIgnoringEINTR(_ fd: Int32) {
      while Darwin.close(fd) < 0 && errno == EINTR {}
    }

    private static func computeCRC32(_ data: Data) -> UInt32 {
      let initial = uLong(zlib.crc32(0, nil, 0))
      return UInt32(truncatingIfNeeded: updateCRC32(initial, with: data))
    }

    private static func updateCRC32(_ accumulator: uLong, with data: Data) -> uLong {
      guard !data.isEmpty else { return accumulator }
      return data.withUnsafeBytes { raw in
        guard let bytes = raw.bindMemory(to: Bytef.self).baseAddress else {
          return accumulator
        }
        var current = accumulator
        var offset = 0
        while offset < raw.count {
          let step = min(raw.count - offset, Int(uInt.max))
          current = zlib.crc32(current, bytes.advanced(by: offset), uInt(step))
          offset += step
        }
        return current
      }
    }

    private static func appendLittleEndian(_ value: UInt32, to data: inout Data) {
      var le = value.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func appendLittleEndian(_ value: UInt64, to data: inout Data) {
      var le = value.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func readLittleEndianUInt32(_ data: Data, at offset: Int) -> UInt32 {
      UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
    }

    private static func readLittleEndianUInt64(_ data: Data, at offset: Int) -> UInt64 {
      var result: UInt64 = 0
      for idx in 0..<8 {
        result |= UInt64(data[offset + idx]) << (idx * 8)
      }
      return result
    }

    private static func readBigEndianUInt64(_ data: Data, at offset: Int) -> UInt64 {
      var result: UInt64 = 0
      for idx in 0..<8 {
        result = (result << 8) | UInt64(data[offset + idx])
      }
      return result
    }
  }
#endif
