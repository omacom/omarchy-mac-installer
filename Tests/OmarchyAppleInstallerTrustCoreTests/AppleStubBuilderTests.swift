#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import OmarchyInstallerSystem
  import XCTest
  import zlib

  @testable import OmarchyAppleInstallerTrustCore

  final class AppleStubBuilderTests: XCTestCase {
    private var tempRoot: URL!

    private let sourceVGID = "AAAAAAAA-1111-4111-8111-111111111111"
    private let targetPartUUID = "BBBBBBBB-2222-4222-8222-222222222222"
    private let stubVGID = "CCCCCCCC-3333-4333-8333-333333333333"
    private let stubSystemUUID = "DDDDDDDD-4444-4444-8444-444444444444"
    private let stubDataUUID = "EEEEEEEE-5555-4555-8555-555555555555"
    private let stubPrebootUUID = "FFFFFFFF-6666-4666-8666-666666666666"
    private let stubRecoveryUUID = "12121212-7777-4777-8777-777777777777"

    private let m1ProHost = StubHostIdentity(
      deviceIdentifier: "apple,j314s",
      deviceClass: "j314sap",
      boardID: 0x06,
      chipID: 0x6000
    )

    private let neoHost = StubHostIdentity(
      deviceIdentifier: "apple,j700",
      deviceClass: "j700ap",
      boardID: 0x18,
      chipID: 0x8140
    )

    override func setUpWithError() throws {
      try super.setUpWithError()
      let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-stub-tests-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: dir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      XCTAssertEqual(chmod(dir.path, 0o700), 0)
      tempRoot = dir
    }

    override func tearDownWithError() throws {
      if let tempRoot {
        try? FileManager.default.removeItem(at: tempRoot)
      }
      try super.tearDownWithError()
    }

    // MARK: - 1. Real macOS APFS AppleDecmpfsWriter Kernel Readback Tests

    func testDecmpfsInlineSmallFileRealAPFSKernelReadback() throws {
      let plistText = String(
        repeating: "<key>ProductVersion</key><string>26.6.2</string>\n",
        count: 60
      )
      let input = Data(plistText.utf8)
      let targetURL = tempRoot.appendingPathComponent("SystemVersion.plist", isDirectory: false)

      let receipt = try AppleDecmpfsWriter.writeCompressed(
        data: input,
        to: targetURL,
        mode: 0o644,
        storagePolicy: .automatic
      )

      XCTAssertEqual(receipt.storageMode, .inlineLZFSE)
      XCTAssertEqual(receipt.uncompressedSize, UInt64(input.count))
      XCTAssertEqual(receipt.chunkCount, 1)
      XCTAssertEqual(receipt.sha256, SHA256Digest(hashing: input))
      XCTAssertTrue(receipt.readbackVerified)

      // Inspect raw com.apple.decmpfs header via XATTR_SHOWCOMPRESSION.
      let header = try XCTUnwrap(try AppleDecmpfsWriter.readDecmpfsHeader(at: targetURL))
      XCTAssertEqual(header.magic, AppleDecmpfsWriter.headerMagic)
      XCTAssertEqual(header.compressionType, AppleDecmpfsWriter.inlineLZFSEType)
      XCTAssertEqual(header.uncompressedSize, UInt64(input.count))
      XCTAssertFalse(header.inlinePayload.isEmpty)
      XCTAssertLessThanOrEqual(
        AppleDecmpfsWriter.headerSize + header.inlinePayload.count,
        AppleDecmpfsWriter.maxInlineAttributeSize
      )

      // Verify UF_COMPRESSED flag and mode.
      var st = stat()
      XCTAssertEqual(lstat(targetURL.path, &st), 0)
      XCTAssertNotEqual(UInt32(st.st_flags) & OMARCHY_UF_COMPRESSED, 0)
      XCTAssertEqual(st.st_mode & 0o777, 0o644)

      // Real macOS kernel transparent decompression readback.
      let kernelReadback = try Data(contentsOf: targetURL)
      XCTAssertEqual(kernelReadback, input)
    }

    func testDecmpfsLargeMultiChunkResourceForkRealAPFSKernelReadback() throws {
      // > 192 KiB spanning 4 64-KiB chunks (e.g. kernelcache / Bootability / BaseSystem).
      var input = Data()
      for idx in 0..<4096 {
        let line = String(format: "Omarchy APFS LZFSE chunk-block %04d: Apple Silicon stub!\n", idx)
        input.append(Data(line.utf8))
      }
      XCTAssertGreaterThan(input.count, 192 * 1024)

      let targetURL = tempRoot.appendingPathComponent("kernelcache.bin", isDirectory: false)
      let receipt = try AppleDecmpfsWriter.writeCompressed(
        data: input,
        to: targetURL,
        mode: 0o644,
        storagePolicy: .automatic
      )

      XCTAssertEqual(receipt.storageMode, .resourceForkLZFSE)
      XCTAssertGreaterThanOrEqual(receipt.chunkCount, 4)
      XCTAssertTrue(receipt.readbackVerified)

      let header = try XCTUnwrap(try AppleDecmpfsWriter.readDecmpfsHeader(at: targetURL))
      XCTAssertEqual(header.magic, AppleDecmpfsWriter.headerMagic)
      XCTAssertEqual(header.compressionType, AppleDecmpfsWriter.resourceForkLZFSEType)
      XCTAssertEqual(header.uncompressedSize, UInt64(input.count))
      XCTAssertTrue(header.inlinePayload.isEmpty)

      // Verify com.apple.ResourceFork offset table structure and LZFSE chunk header.
      let fd = Darwin.open(targetURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(fd, 0)
      defer { Darwin.close(fd) }
      let rsrcSize = omarchy_fgetxattr(
        fd,
        AppleDecmpfsWriter.resourceForkXattrName,
        nil,
        0,
        0,
        OMARCHY_XATTR_SHOWCOMPRESSION
      )
      let tableBytes = (receipt.chunkCount + 1) * 4
      XCTAssertGreaterThan(rsrcSize, tableBytes)
      var rsrcData = Data(count: rsrcSize)
      let readRsrc = rsrcData.withUnsafeMutableBytes { raw in
        omarchy_fgetxattr(
          fd,
          AppleDecmpfsWriter.resourceForkXattrName,
          raw.baseAddress,
          raw.count,
          0,
          OMARCHY_XATTR_SHOWCOMPRESSION
        )
      }
      XCTAssertEqual(readRsrc, rsrcSize)
      var offsets = [Int]()
      for idx in 0...receipt.chunkCount {
        let base = idx * 4
        let val =
          UInt32(rsrcData[base])
          | (UInt32(rsrcData[base + 1]) << 8)
          | (UInt32(rsrcData[base + 2]) << 16)
          | (UInt32(rsrcData[base + 3]) << 24)
        offsets.append(Int(val))
      }
      XCTAssertEqual(offsets.first, tableBytes)
      XCTAssertEqual(offsets.last, rsrcSize)
      for idx in 0..<receipt.chunkCount {
        XCTAssertLessThan(offsets[idx], offsets[idx + 1])
        // Compressible chunks use Apple LZFSE magic "bvx" (0x62 0x76 0x78).
        XCTAssertEqual(
          rsrcData.subdata(in: offsets[idx]..<(offsets[idx] + 3)),
          Data("bvx".utf8)
        )
      }

      // Real macOS kernel transparent decompression readback.
      let kernelReadback = try Data(contentsOf: targetURL)
      XCTAssertEqual(kernelReadback, input)
    }

    func testDecmpfsIncompressibleMultiChunkFallbackRealAPFSKernelReadback() throws {
      // Deterministic pseudo-random incompressible payload > 130 KiB (3 chunks).
      var input = Data(count: 140_123)
      var state: UInt64 = 0x517cc1b7_27220a95
      input.withUnsafeMutableBytes { raw in
        let bytes = raw.bindMemory(to: UInt8.self)
        for idx in 0..<bytes.count {
          state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
          bytes[idx] = UInt8(truncatingIfNeeded: state >> 56)
        }
      }

      let targetURL = tempRoot.appendingPathComponent("incompressible.bin", isDirectory: false)
      let receipt = try AppleDecmpfsWriter.writeCompressed(
        data: input,
        to: targetURL,
        mode: 0o644,
        storagePolicy: .automatic
      )

      XCTAssertEqual(receipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(receipt.chunkCount, 3)
      XCTAssertTrue(receipt.readbackVerified)

      // Inspect raw com.apple.ResourceFork binary layout: each incompressible
      // chunk must begin with 0xFF followed by the exact raw uncompressed slice.
      let fd = Darwin.open(targetURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(fd, 0)
      defer { Darwin.close(fd) }
      let rsrcSize = omarchy_fgetxattr(
        fd,
        AppleDecmpfsWriter.resourceForkXattrName,
        nil,
        0,
        0,
        OMARCHY_XATTR_SHOWCOMPRESSION
      )
      XCTAssertGreaterThan(rsrcSize, (receipt.chunkCount + 1) * 4)
      var rsrcData = Data(count: rsrcSize)
      let readRsrc = rsrcData.withUnsafeMutableBytes { raw in
        omarchy_fgetxattr(
          fd,
          AppleDecmpfsWriter.resourceForkXattrName,
          raw.baseAddress,
          raw.count,
          0,
          OMARCHY_XATTR_SHOWCOMPRESSION
        )
      }
      XCTAssertEqual(readRsrc, rsrcSize)
      for idx in 0..<receipt.chunkCount {
        let base = idx * 4
        let start = Int(
          UInt32(rsrcData[base])
            | (UInt32(rsrcData[base + 1]) << 8)
            | (UInt32(rsrcData[base + 2]) << 16)
            | (UInt32(rsrcData[base + 3]) << 24)
        )
        let end = Int(
          UInt32(rsrcData[base + 4])
            | (UInt32(rsrcData[base + 5]) << 8)
            | (UInt32(rsrcData[base + 6]) << 16)
            | (UInt32(rsrcData[base + 7]) << 24)
        )
        let expectedPlainStart = idx * AppleDecmpfsWriter.chunkSize
        let expectedPlainEnd = min(expectedPlainStart + AppleDecmpfsWriter.chunkSize, input.count)
        let expectedSlice = input.subdata(in: expectedPlainStart..<expectedPlainEnd)
        XCTAssertEqual(rsrcData[start], 0xFF)
        XCTAssertEqual(rsrcData.subdata(in: (start + 1)..<end), expectedSlice)
      }

      // Real macOS kernel transparent readback across 0xFF fallback chunks.
      let kernelReadback = try Data(contentsOf: targetURL)
      XCTAssertEqual(kernelReadback, input)
    }

    func testDecmpfs128KiBHighlyCompressibleUsesResourceForkNotInline() throws {
      // XNU inline type 11 silently fails on > 64 KiB even if compressed < 3802 bytes.
      let input = Data(repeating: 0x00, count: 128 * 1024)
      let targetURL = tempRoot.appendingPathComponent("zeros-128k.bin", isDirectory: false)

      let receipt = try AppleDecmpfsWriter.writeCompressed(
        data: input,
        to: targetURL,
        mode: 0o644,
        storagePolicy: .automatic
      )

      XCTAssertEqual(receipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(receipt.chunkCount, 2)
      let header = try XCTUnwrap(try AppleDecmpfsWriter.readDecmpfsHeader(at: targetURL))
      XCTAssertEqual(header.compressionType, AppleDecmpfsWriter.resourceForkLZFSEType)
      XCTAssertEqual(try Data(contentsOf: targetURL), input)
    }

    func testDecmpfsStreamMultiChunkWithIrregularReadsAndChecksumVerification() throws {
      let input =
        Data(
          repeating: 0x41,
          count: 70_000
        )
        + Data(
          repeating: 0x42,
          count: 95_000
        )
      let expectedCRC = Self.crc32(input)
      let expectedSHA = SHA256Digest(hashing: input)
      let targetURL = tempRoot.appendingPathComponent("streamed-basesystem.dmg", isDirectory: false)

      var cursor = 0
      let receipt = try AppleDecmpfsWriter.writeCompressedStream(
        uncompressedSize: UInt64(input.count),
        to: targetURL,
        mode: 0o644,
        storagePolicy: .forceResourceFork,
        expectedSHA256: expectedSHA,
        expectedCRC32: expectedCRC
      ) { maxBytes in
        guard cursor < input.count else { return Data() }
        // Intentionally deliver irregular short reads (< 64 KiB) to verify exact reassembly.
        let take = min(maxBytes, 13_337, input.count - cursor)
        let slice = input.subdata(in: cursor..<(cursor + take))
        cursor += take
        return slice
      }

      XCTAssertEqual(receipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(receipt.chunkCount, 3)
      XCTAssertEqual(receipt.sha256, expectedSHA)
      XCTAssertEqual(receipt.crc32, expectedCRC)
      XCTAssertEqual(try Data(contentsOf: targetURL), input)

      // Wrong CRC32 must fail and never publish destination.
      let badURL = tempRoot.appendingPathComponent("bad-crc.dmg", isDirectory: false)
      var cursor2 = 0
      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeCompressedStream(
          uncompressedSize: UInt64(input.count),
          to: badURL,
          expectedCRC32: expectedCRC ^ 0xFFFF_FFFF
        ) { maxBytes in
          guard cursor2 < input.count else { return Data() }
          let take = min(maxBytes, input.count - cursor2)
          let slice = input.subdata(in: cursor2..<(cursor2 + take))
          cursor2 += take
          return slice
        }
      ) { error in
        XCTAssertEqual(error as? AppleDecmpfsError, .inputChecksumMismatch(algorithm: "CRC32"))
      }
      XCTAssertFalse(FileManager.default.fileExists(atPath: badURL.path))
    }

    func testDecmpfsEmptyFileAndSymlinkRejection() throws {
      let emptyURL = tempRoot.appendingPathComponent("empty.bin", isDirectory: false)
      let receipt = try AppleDecmpfsWriter.writeCompressed(data: Data(), to: emptyURL)
      XCTAssertEqual(receipt.storageMode, .emptyUncompressed)
      XCTAssertEqual(try Data(contentsOf: emptyURL), Data())
      XCTAssertNil(try AppleDecmpfsWriter.readDecmpfsHeader(at: emptyURL))

      let victimURL = tempRoot.appendingPathComponent("victim.bin", isDirectory: false)
      try Data("original".utf8).write(to: victimURL)
      let linkURL = tempRoot.appendingPathComponent("link.bin", isDirectory: false)
      try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: victimURL)

      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeCompressed(data: Data("overwrite".utf8), to: linkURL)
      ) { error in
        guard case .symlinkTargetRejected = error as? AppleDecmpfsError else {
          XCTFail("Expected symlinkTargetRejected, got \(error)")
          return
        }
      }
      XCTAssertEqual(try Data(contentsOf: victimURL), Data("original".utf8))
    }

    func testDecmpfsBXDIFF50PBZXRecompressionRealAPFSKernelReadback() throws {
      let chunk1 = Data(repeating: 0x33, count: 70_000)
      let chunk2 = Data("Uncompressed PBZX tail block for OTA BaseSystem!".utf8)
      let fullPlain = chunk1 + chunk2

      // Compress chunk1 with XZ (COMPRESSION_LZMA) and keep chunk2 raw.
      let xzChunk1 = try Self.encodeXZ(chunk1)
      let sha1 = Data(Insecure.SHA1.hash(data: fullPlain))

      var stream = Data("BXDIFF50".utf8)
      stream.append(Data(repeating: 0, count: 8))
      Self.appendLE64(UInt64(fullPlain.count), to: &stream)
      Self.appendLE64(0, to: &stream)  // csize == 0
      Self.appendLE64(UInt64(xzChunk1.count + chunk2.count), to: &stream)
      stream.append(sha1)
      stream.append(Data("pbzx".utf8))
      Self.appendBE64(0x0100_0000, to: &stream)
      // Chunk 1 (XZ compressed)
      Self.appendBE64(UInt64(chunk1.count), to: &stream)
      Self.appendBE64(UInt64(xzChunk1.count), to: &stream)
      stream.append(xzChunk1)
      // Chunk 2 (uncompressed)
      Self.appendBE64(UInt64(chunk2.count), to: &stream)
      Self.appendBE64(UInt64(chunk2.count), to: &stream)
      stream.append(chunk2)

      let outputURL = tempRoot.appendingPathComponent("ota-basesystem.dmg", isDirectory: false)
      let receipt = try AppleDecmpfsWriter.writeRecompressedBXDIFF50(from: stream, to: outputURL)
      XCTAssertEqual(receipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(receipt.uncompressedSize, UInt64(fullPlain.count))
      XCTAssertEqual(try Data(contentsOf: outputURL), fullPlain)
    }

    func testDecmpfsBXDIFF50PBZXShorterFinalXZChunkStreamingReadback() throws {
      // Apple OTA PBZX streams commonly stamp the final chunk header with the
      // nominal 16 MiB block size even though the XZ payload decodes to fewer
      // bytes (cf. `.28/util.py:164-170`).
      let chunk1 = Data(repeating: 0x5A, count: 65_536)
      let chunk2 = Data(repeating: 0xA5, count: 12_345)
      let fullPlain = chunk1 + chunk2

      let stream = try Self.makeBXDIFF50PBZXStream(
        chunks: [
          (declaredUncompressed: 65_536, plain: chunk1, xzCompress: true),
          (declaredUncompressed: UInt64(16 * 1_024 * 1_024), plain: chunk2, xzCompress: true),
        ],
        totalUncompressedSize: UInt64(fullPlain.count),
        sha1: Data(Insecure.SHA1.hash(data: fullPlain))
      )

      // Stream in irregular 7,777 B slices to verify true streaming reassembly.
      let outputURL = tempRoot.appendingPathComponent("ota-short-final.dmg", isDirectory: false)
      var cursor = 0
      let receipt = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(to: outputURL) {
        maxBytes in
        guard cursor < stream.count else { return Data() }
        let take = min(maxBytes, 7_777, stream.count - cursor)
        let slice = stream.subdata(in: cursor..<(cursor + take))
        cursor += take
        return slice
      }
      XCTAssertEqual(receipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(receipt.uncompressedSize, UInt64(fullPlain.count))
      XCTAssertEqual(try Data(contentsOf: outputURL), fullPlain)

      // Truncated XZ footer in final chunk must fail closed without publishing.
      let truncatedStream = Data(stream.dropLast(6))
      let truncURL = tempRoot.appendingPathComponent("ota-truncated.dmg", isDirectory: false)
      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeRecompressedBXDIFF50(from: truncatedStream, to: truncURL)
      ) { error in
        guard case .invalidPBZXStream = error as? AppleDecmpfsError else {
          XCTFail("Expected invalidPBZXStream for truncated XZ, got \(error)")
          return
        }
      }
      XCTAssertFalse(FileManager.default.fileExists(atPath: truncURL.path))

      // Trailing garbage appended inside XZ chunk must fail closed.
      let xzOnly = try Self.encodeXZ(chunk2) + Data([0xDE, 0xAD, 0xBE, 0xEF])
      var trailingStream = Data("BXDIFF50".utf8)
      trailingStream.append(Data(repeating: 0, count: 8))
      Self.appendLE64(UInt64(chunk2.count), to: &trailingStream)
      Self.appendLE64(0, to: &trailingStream)
      Self.appendLE64(UInt64(xzOnly.count), to: &trailingStream)
      trailingStream.append(Data(Insecure.SHA1.hash(data: chunk2)))
      trailingStream.append(Data("pbzx".utf8))
      Self.appendBE64(0x0100_0000, to: &trailingStream)
      Self.appendBE64(16 * 1_024 * 1_024, to: &trailingStream)
      Self.appendBE64(UInt64(xzOnly.count), to: &trailingStream)
      trailingStream.append(xzOnly)

      let trailURL = tempRoot.appendingPathComponent("ota-trailing.dmg", isDirectory: false)
      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeRecompressedBXDIFF50(from: trailingStream, to: trailURL)
      ) { error in
        guard case .invalidPBZXStream = error as? AppleDecmpfsError else {
          XCTFail("Expected invalidPBZXStream for trailing XZ bytes, got \(error)")
          return
        }
      }
      XCTAssertFalse(FileManager.default.fileExists(atPath: trailURL.path))
    }

    func testDecmpfsBXDIFF50ConcatenatedXZBoundedMemoryAndCompressedBoundary() throws {
      // 1. Concatenated XZ streams inside a single PBZX chunk (both direct
      // concatenation and 4-byte zero stream padding per XZ spec §2.2).
      let partA = Data(repeating: 0x11, count: 40_000)
      let partB = Data(repeating: 0x22, count: 35_000)
      let partC = Data(repeating: 0x33, count: 30_000)
      let partD = Data(repeating: 0x44, count: 25_000)
      let concatChunk1 = try Self.encodeXZ(partA) + Self.encodeXZ(partB)
      let concatChunk2 = try Self.encodeXZ(partC) + Data([0, 0, 0, 0]) + Self.encodeXZ(partD)
      let fullConcat = partA + partB + partC + partD

      var concatStream = Data("BXDIFF50".utf8)
      concatStream.append(Data(repeating: 0, count: 8))
      Self.appendLE64(UInt64(fullConcat.count), to: &concatStream)
      Self.appendLE64(0, to: &concatStream)
      Self.appendLE64(UInt64(concatChunk1.count + concatChunk2.count), to: &concatStream)
      concatStream.append(Data(Insecure.SHA1.hash(data: fullConcat)))
      concatStream.append(Data("pbzx".utf8))
      Self.appendBE64(0x0100_0000, to: &concatStream)
      Self.appendBE64(16 * 1_024 * 1_024, to: &concatStream)
      Self.appendBE64(UInt64(concatChunk1.count), to: &concatStream)
      concatStream.append(concatChunk1)
      Self.appendBE64(16 * 1_024 * 1_024, to: &concatStream)
      Self.appendBE64(UInt64(concatChunk2.count), to: &concatStream)
      concatStream.append(concatChunk2)

      let concatOut = tempRoot.appendingPathComponent("ota-concat-xz.dmg", isDirectory: false)
      var concatCursor = 0
      let concatReceipt = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(to: concatOut) {
        maxBytes in
        guard concatCursor < concatStream.count else { return Data() }
        let take = min(maxBytes, 5_113, concatStream.count - concatCursor)
        let slice = concatStream.subdata(in: concatCursor..<(concatCursor + take))
        concatCursor += take
        return slice
      }
      XCTAssertEqual(concatReceipt.uncompressedSize, UInt64(fullConcat.count))
      XCTAssertEqual(try Data(contentsOf: concatOut), fullConcat)

      // 1b. Concatenated XZ whose 6-byte XZ magic (FD 37 7A | 58 5A 00) is split
      // 3+3 bytes right across the 64 KiB compressed input slice boundary!
      var incompressibleHead = Data(count: 64_000)
      var splitRng: UInt64 = 0xCAFE_BABE_1234_5678
      incompressibleHead.withUnsafeMutableBytes { raw in
        let bytes = raw.bindMemory(to: UInt8.self)
        for idx in 0..<bytes.count {
          splitRng = splitRng &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
          bytes[idx] = UInt8(truncatingIfNeeded: splitRng >> 56)
        }
      }
      // Trim incompressibleHead so its XZ stream ends <= 65_532 bytes, then pad
      // with valid 4-byte zero stream padding until the exact offset 65_533 (mod 4
      // requires XZ stream length mod 4 == 1? XZ streams are always 4-byte aligned!).
      // Instead, force a 2-byte/4-byte split across the 64 KiB slice boundary by
      // placing stream 2's 6-byte magic starting at offset 65_532 (4 bytes in slice 1,
      // 2 bytes in slice 2 — exact 4-byte alignment per XZ spec!).
      let headPlain = incompressibleHead.prefix(65_000)
      var xzHead = try Self.encodeXZ(Data(headPlain))
      XCTAssertLessThanOrEqual(xzHead.count, AppleDecmpfsWriter.chunkSize - 4)
      XCTAssertEqual(xzHead.count % 4, 0)
      let zeroPadNeeded = (AppleDecmpfsWriter.chunkSize - 4) - xzHead.count
      xzHead.append(Data(repeating: 0, count: zeroPadNeeded))
      XCTAssertEqual(xzHead.count, AppleDecmpfsWriter.chunkSize - 4)
      let tailPlain = Data("split-6-byte-xz-magic-across-64KiB-boundary!".utf8)
      let splitCombinedXZ = xzHead + (try Self.encodeXZ(tailPlain))
      let splitFullPlain = Data(headPlain) + tailPlain

      var splitStream = Data("BXDIFF50".utf8)
      splitStream.append(Data(repeating: 0, count: 8))
      Self.appendLE64(UInt64(splitFullPlain.count), to: &splitStream)
      Self.appendLE64(0, to: &splitStream)
      Self.appendLE64(UInt64(splitCombinedXZ.count), to: &splitStream)
      splitStream.append(Data(Insecure.SHA1.hash(data: splitFullPlain)))
      splitStream.append(Data("pbzx".utf8))
      Self.appendBE64(0x0100_0000, to: &splitStream)
      Self.appendBE64(16 * 1_024 * 1_024, to: &splitStream)
      Self.appendBE64(UInt64(splitCombinedXZ.count), to: &splitStream)
      splitStream.append(splitCombinedXZ)

      let splitOut = tempRoot.appendingPathComponent("ota-split-magic-xz.dmg", isDirectory: false)
      var splitCursor = 0
      let splitReceipt = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(to: splitOut) {
        maxBytes in
        guard splitCursor < splitStream.count else { return Data() }
        let take = min(maxBytes, splitStream.count - splitCursor)
        let slice = splitStream.subdata(in: splitCursor..<(splitCursor + take))
        splitCursor += take
        return slice
      }
      XCTAssertEqual(splitReceipt.uncompressedSize, UInt64(splitFullPlain.count))
      XCTAssertEqual(try Data(contentsOf: splitOut), splitFullPlain)

      // 2. Unaligned trailing zero bytes (2 bytes, not 4-byte aligned) must fail closed.
      let badPadXZ = try Self.encodeXZ(partA) + Data([0x00, 0x00])
      var badPadStream = Data("BXDIFF50".utf8)
      badPadStream.append(Data(repeating: 0, count: 8))
      Self.appendLE64(UInt64(partA.count), to: &badPadStream)
      Self.appendLE64(0, to: &badPadStream)
      Self.appendLE64(UInt64(badPadXZ.count), to: &badPadStream)
      badPadStream.append(Data(Insecure.SHA1.hash(data: partA)))
      badPadStream.append(Data("pbzx".utf8))
      Self.appendBE64(0x0100_0000, to: &badPadStream)
      Self.appendBE64(16 * 1_024 * 1_024, to: &badPadStream)
      Self.appendBE64(UInt64(badPadXZ.count), to: &badPadStream)
      badPadStream.append(badPadXZ)
      let badPadOut = tempRoot.appendingPathComponent("ota-bad-pad.dmg", isDirectory: false)
      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeRecompressedBXDIFF50(from: badPadStream, to: badPadOut)
      ) { error in
        guard case .invalidPBZXStream = error as? AppleDecmpfsError else {
          XCTFail("Expected invalidPBZXStream for unaligned zero padding, got \(error)")
          return
        }
      }

      // 3. Compressed XZ chunk > 64 KiB spanning multiple compressed read slices.
      var randomData = Data(count: 160_000)
      var rngState: UInt64 = 0x1234_5678_9ABC_DEF0
      randomData.withUnsafeMutableBytes { raw in
        let bytes = raw.bindMemory(to: UInt8.self)
        for idx in 0..<bytes.count {
          rngState = rngState &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
          bytes[idx] = UInt8(truncatingIfNeeded: rngState >> 56)
        }
      }
      let largeCompressedXZ = try Self.encodeXZ(randomData)
      XCTAssertGreaterThan(largeCompressedXZ.count, AppleDecmpfsWriter.chunkSize * 2)
      let boundaryStream = try Self.makeBXDIFF50PBZXStream(
        chunks: [
          (declaredUncompressed: UInt64(16 * 1_024 * 1_024), plain: randomData, xzCompress: true)
        ],
        totalUncompressedSize: UInt64(randomData.count),
        sha1: Data(Insecure.SHA1.hash(data: randomData))
      )
      let boundaryOut = tempRoot.appendingPathComponent("ota-large-xz.dmg", isDirectory: false)
      var boundaryCursor = 0
      var boundaryPeak = 0
      _ = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(
        to: boundaryOut,
        peakBufferedBytesObserver: { boundaryPeak = $0 },
        readChunk: { maxBytes in
          guard boundaryCursor < boundaryStream.count else { return Data() }
          let take = min(maxBytes, 9_973, boundaryStream.count - boundaryCursor)
          let slice = boundaryStream.subdata(in: boundaryCursor..<(boundaryCursor + take))
          boundaryCursor += take
          return slice
        }
      )
      XCTAssertLessThanOrEqual(boundaryPeak, 2 * AppleDecmpfsWriter.chunkSize)
      XCTAssertEqual(try Data(contentsOf: boundaryOut), randomData)

      // 4. Highly compressible 4 MiB single PBZX chunk must NEVER queue the
      // whole chunk in memory: peak buffered decoded bytes stays <= 128 KiB.
      let fourMiB = Data(repeating: 0x7E, count: 4 * 1_024 * 1_024)
      let fourMiBStream = try Self.makeBXDIFF50PBZXStream(
        chunks: [
          (declaredUncompressed: UInt64(16 * 1_024 * 1_024), plain: fourMiB, xzCompress: true)
        ],
        totalUncompressedSize: UInt64(fourMiB.count),
        sha1: Data(Insecure.SHA1.hash(data: fourMiB))
      )
      let fourMiBOut = tempRoot.appendingPathComponent("ota-4mib-bounded.dmg", isDirectory: false)
      var fourCursor = 0
      var peakQueued = 0
      let fourReceipt = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(
        to: fourMiBOut,
        peakBufferedBytesObserver: { peakQueued = $0 },
        readChunk: { maxBytes in
          guard fourCursor < fourMiBStream.count else { return Data() }
          let take = min(maxBytes, fourMiBStream.count - fourCursor)
          let slice = fourMiBStream.subdata(in: fourCursor..<(fourCursor + take))
          fourCursor += take
          return slice
        }
      )
      XCTAssertEqual(fourReceipt.uncompressedSize, UInt64(fourMiB.count))
      XCTAssertGreaterThan(peakQueued, 0)
      XCTAssertLessThanOrEqual(peakQueued, 2 * AppleDecmpfsWriter.chunkSize)
      XCTAssertEqual(try Data(contentsOf: fourMiBOut), fourMiB)
    }

    func testDecmpfsOverflowUncompressedSizeThrowsTypedError() throws {
      let hugeSize = UInt64.max - 10
      let dest = tempRoot.appendingPathComponent("huge-overflow.dmg", isDirectory: false)
      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeCompressedStream(
          uncompressedSize: hugeSize,
          to: dest
        ) { _ in Data() }
      ) { error in
        XCTAssertEqual(
          error as? AppleDecmpfsError,
          .fileTooLargeForResourceForkOffsetTable(hugeSize)
        )
      }

      // Also verify BXDIFF50 header with huge uncompressedSize throws cleanly without trapping.
      var hugeBX = Data("BXDIFF50".utf8)
      hugeBX.append(Data(repeating: 0, count: 8))
      Self.appendLE64(hugeSize, to: &hugeBX)
      Self.appendLE64(0, to: &hugeBX)
      Self.appendLE64(0, to: &hugeBX)
      hugeBX.append(Data(repeating: 0, count: 20))
      hugeBX.append(Data("pbzx".utf8))
      Self.appendBE64(0x0100_0000, to: &hugeBX)
      XCTAssertThrowsError(
        try AppleDecmpfsWriter.writeRecompressedBXDIFF50(from: hugeBX, to: dest)
      ) { error in
        XCTAssertEqual(
          error as? AppleDecmpfsError,
          .fileTooLargeForResourceForkOffsetTable(hugeSize)
        )
      }
    }

    func testDecmpfsMultiBatchParallelMatchesSingleChunkByteForByte() throws {
      // > 8 MiB (130 full 64 KiB chunks + 17,321-byte non-64K tail = 131 chunks,
      // spanning 2 full 4 MiB parallel batches + a 3-chunk tail batch) with mixed
      // compressible, zero-filled, and incompressible pseudo-random regions.
      let fullChunks = (AppleDecmpfsWriter.parallelBatchChunkCount * 2) + 2
      let tailBytes = 17_321
      let totalBytes = fullChunks * AppleDecmpfsWriter.chunkSize + tailBytes
      var input = Data(count: totalBytes)
      input.withUnsafeMutableBytes { raw in
        let dst = raw.bindMemory(to: UInt8.self).baseAddress!
        var rng: UInt64 = 0xA5A5_1234_5678_9ABC
        for chunkIdx in 0..<(fullChunks + 1) {
          let start = chunkIdx * AppleDecmpfsWriter.chunkSize
          let len = min(AppleDecmpfsWriter.chunkSize, totalBytes - start)
          let base = dst.advanced(by: start)
          switch chunkIdx % 4 {
          case 0:
            // Highly compressible structured ASCII pattern
            let prefix = "Omarchy-MultiBatch-Chunk-\(chunkIdx)-LZFSE-Determinism!\n"
            let pBytes = Array(prefix.utf8)
            for i in 0..<len {
              base[i] = pBytes[i % pBytes.count]
            }
          case 1:
            // Incompressible pseudo-random bytes (triggers 0xFF fallback)
            for i in 0..<len {
              rng = rng &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
              base[i] = UInt8(truncatingIfNeeded: rng >> 56)
            }
          case 2:
            // Zero-filled block
            memset(base, 0, len)
          default:
            // Mixed half-compressible / half-random block
            let half = len / 2
            memset(base, 0x5A, half)
            for i in half..<len {
              rng = rng &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
              base[i] = UInt8(truncatingIfNeeded: rng >> 56)
            }
          }
        }
      }

      // Build reference resource fork + decmpfs header using single-chunk encoding.
      var referenceChunks = [Data]()
      referenceChunks.reserveCapacity(fullChunks + 1)
      var refOffset = 0
      var refIndex = 0
      while refOffset < input.count {
        let end = min(refOffset + AppleDecmpfsWriter.chunkSize, input.count)
        let slice = input.subdata(in: refOffset..<end)
        referenceChunks.append(
          try AppleDecmpfsWriter.encodeChunkLZFSE(slice, chunkIndex: refIndex)
        )
        refOffset = end
        refIndex += 1
      }
      let expectedResourceFork = try AppleDecmpfsWriter.buildResourceFork(
        compressedChunks: referenceChunks
      )
      let expectedDecmpfsHeader = AppleDecmpfsWriter.encodeHeader(
        type: AppleDecmpfsWriter.resourceForkLZFSEType,
        uncompressedSize: UInt64(input.count)
      )
      let expectedSHA = SHA256Digest(hashing: input)
      let expectedCRC = Self.crc32(input)

      func readRawXattr(url: URL, name: String) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }
        let size = omarchy_fgetxattr(fd, name, nil, 0, 0, OMARCHY_XATTR_SHOWCOMPRESSION)
        XCTAssertGreaterThan(size, 0)
        var out = Data(count: size)
        let got = out.withUnsafeMutableBytes { raw in
          omarchy_fgetxattr(fd, name, raw.baseAddress, raw.count, 0, OMARCHY_XATTR_SHOWCOMPRESSION)
        }
        XCTAssertEqual(got, size)
        return out
      }

      // 1. In-memory writeCompressed
      let memURL = tempRoot.appendingPathComponent("multibatch-mem.dmg", isDirectory: false)
      let memReceipt = try AppleDecmpfsWriter.writeCompressed(
        data: input,
        to: memURL,
        mode: 0o644,
        storagePolicy: .forceResourceFork
      )
      XCTAssertEqual(memReceipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(memReceipt.chunkCount, fullChunks + 1)
      XCTAssertEqual(memReceipt.uncompressedSize, UInt64(input.count))
      XCTAssertEqual(memReceipt.compressedPayloadBytes, UInt64(expectedResourceFork.count))
      XCTAssertEqual(memReceipt.sha256, expectedSHA)
      XCTAssertEqual(memReceipt.crc32, expectedCRC)
      XCTAssertTrue(memReceipt.readbackVerified)
      XCTAssertEqual(
        try readRawXattr(url: memURL, name: AppleDecmpfsWriter.decmpfsXattrName),
        expectedDecmpfsHeader
      )
      XCTAssertEqual(
        try readRawXattr(url: memURL, name: AppleDecmpfsWriter.resourceForkXattrName),
        expectedResourceFork
      )
      XCTAssertEqual(try Data(contentsOf: memURL), input)

      // 2. Streaming writeCompressedStream with irregular short reads
      let streamURL = tempRoot.appendingPathComponent("multibatch-stream.dmg", isDirectory: false)
      var cursor = 0
      let streamReceipt = try AppleDecmpfsWriter.writeCompressedStream(
        uncompressedSize: UInt64(input.count),
        to: streamURL,
        mode: 0o644,
        storagePolicy: .forceResourceFork,
        expectedSHA256: expectedSHA,
        expectedCRC32: expectedCRC
      ) { maxBytes in
        guard cursor < input.count else { return Data() }
        let take = min(maxBytes, 19_997, input.count - cursor)
        let slice = input.subdata(in: cursor..<(cursor + take))
        cursor += take
        return slice
      }
      XCTAssertEqual(streamReceipt.storageMode, .resourceForkLZFSE)
      XCTAssertEqual(streamReceipt.chunkCount, fullChunks + 1)
      XCTAssertEqual(streamReceipt.uncompressedSize, UInt64(input.count))
      XCTAssertEqual(streamReceipt.compressedPayloadBytes, UInt64(expectedResourceFork.count))
      XCTAssertEqual(streamReceipt.sha256, expectedSHA)
      XCTAssertEqual(streamReceipt.crc32, expectedCRC)
      XCTAssertTrue(streamReceipt.readbackVerified)
      XCTAssertEqual(
        try readRawXattr(url: streamURL, name: AppleDecmpfsWriter.decmpfsXattrName),
        expectedDecmpfsHeader
      )
      XCTAssertEqual(
        try readRawXattr(url: streamURL, name: AppleDecmpfsWriter.resourceForkXattrName),
        expectedResourceFork
      )
      XCTAssertEqual(try Data(contentsOf: streamURL), input)

      // 3. Also verify small sequential-batch (2 chunks) and minimal parallel (3 chunks)
      // payloads match single-chunk encoding byte-for-byte.
      for smallChunks in [2, 3] {
        let smallSize = smallChunks * AppleDecmpfsWriter.chunkSize - 1_234
        let smallData = input.subdata(in: 0..<smallSize)
        var smallRefChunks = [Data]()
        var off = 0
        var idx = 0
        while off < smallData.count {
          let end = min(off + AppleDecmpfsWriter.chunkSize, smallData.count)
          smallRefChunks.append(
            try AppleDecmpfsWriter.encodeChunkLZFSE(
              smallData.subdata(in: off..<end),
              chunkIndex: idx
            )
          )
          off = end
          idx += 1
        }
        let expectedSmallRsrc = try AppleDecmpfsWriter.buildResourceFork(
          compressedChunks: smallRefChunks
        )
        let smallURL = tempRoot.appendingPathComponent(
          "small-\(smallChunks)chunks.dmg", isDirectory: false)
        _ = try AppleDecmpfsWriter.writeCompressed(
          data: smallData,
          to: smallURL,
          storagePolicy: .forceResourceFork
        )
        XCTAssertEqual(
          try readRawXattr(url: smallURL, name: AppleDecmpfsWriter.resourceForkXattrName),
          expectedSmallRsrc
        )
        XCTAssertEqual(try Data(contentsOf: smallURL), smallData)
      }
    }

    func testDecmpfsStreamBoundedInputBufferAndOTAEndToEnd128KiBBudget() throws {
      // 1. Verify writeCompressedStream's onInputBufferCountChanged genuinely
      // observes batchInput accumulation: single-chunk mode caps batchInput at
      // <= 64 KiB, whereas default parallel batching accumulates up to 4 MiB
      // (while both emit byte-for-byte identical APFS compressed output).
      let payload = Data(repeating: 0x6D, count: 5 * 1_024 * 1_024)
      let expectedSHA = SHA256Digest(hashing: payload)
      let expectedCRC = Self.crc32(payload)

      let singleChunkURL = tempRoot.appendingPathComponent(
        "stream-single-chunk-bounded.dmg", isDirectory: false)
      var singleCursor = 0
      var singlePeakInputBuffer = 0
      let singleReceipt = try AppleDecmpfsWriter.writeCompressedStream(
        uncompressedSize: UInt64(payload.count),
        to: singleChunkURL,
        mode: 0o644,
        storagePolicy: .forceResourceFork,
        expectedSHA256: expectedSHA,
        expectedCRC32: expectedCRC,
        maxBatchChunks: 1,
        onInputBufferCountChanged: { count in
          singlePeakInputBuffer = max(singlePeakInputBuffer, count)
        },
        readChunk: { maxBytes in
          guard singleCursor < payload.count else { return Data() }
          let take = min(maxBytes, 17_389, payload.count - singleCursor)
          let slice = payload.subdata(in: singleCursor..<(singleCursor + take))
          singleCursor += take
          return slice
        }
      )
      XCTAssertEqual(singleReceipt.uncompressedSize, UInt64(payload.count))
      XCTAssertEqual(singlePeakInputBuffer, AppleDecmpfsWriter.chunkSize)
      XCTAssertEqual(try Data(contentsOf: singleChunkURL), payload)

      let parallelBatchURL = tempRoot.appendingPathComponent(
        "stream-parallel-batch-bounded.dmg", isDirectory: false)
      var parallelCursor = 0
      var parallelPeakInputBuffer = 0
      let parallelReceipt = try AppleDecmpfsWriter.writeCompressedStream(
        uncompressedSize: UInt64(payload.count),
        to: parallelBatchURL,
        mode: 0o644,
        storagePolicy: .forceResourceFork,
        expectedSHA256: expectedSHA,
        expectedCRC32: expectedCRC,
        maxBatchChunks: AppleDecmpfsWriter.parallelBatchChunkCount,
        onInputBufferCountChanged: { count in
          parallelPeakInputBuffer = max(parallelPeakInputBuffer, count)
        },
        readChunk: { maxBytes in
          guard parallelCursor < payload.count else { return Data() }
          let take = min(maxBytes, payload.count - parallelCursor)
          let slice = payload.subdata(in: parallelCursor..<(parallelCursor + take))
          parallelCursor += take
          return slice
        }
      )
      XCTAssertEqual(parallelReceipt.compressedPayloadBytes, singleReceipt.compressedPayloadBytes)
      XCTAssertEqual(
        parallelPeakInputBuffer,
        AppleDecmpfsWriter.parallelBatchChunkCount * AppleDecmpfsWriter.chunkSize
      )
      XCTAssertEqual(try Data(contentsOf: parallelBatchURL), payload)

      // 2. Verify OTA BXDIFF50/PBZX streaming keeps combined peak buffered
      // decoded bytes (PBZX decoder queue + downstream writer batchInput)
      // strictly <= 128 KiB across a 4 MiB highly compressible PBZX fixture.
      let otaPlain = Data(repeating: 0x3C, count: 4 * 1_024 * 1_024)
      let otaStream = try Self.makeBXDIFF50PBZXStream(
        chunks: [
          (declaredUncompressed: UInt64(16 * 1_024 * 1_024), plain: otaPlain, xzCompress: true)
        ],
        totalUncompressedSize: UInt64(otaPlain.count),
        sha1: Data(Insecure.SHA1.hash(data: otaPlain))
      )
      let otaOut = tempRoot.appendingPathComponent("ota-end-to-end-128k.dmg", isDirectory: false)
      var otaCursor = 0
      var otaCombinedPeak = 0
      let otaReceipt = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(
        to: otaOut,
        peakBufferedBytesObserver: { otaCombinedPeak = $0 },
        readChunk: { maxBytes in
          guard otaCursor < otaStream.count else { return Data() }
          let take = min(maxBytes, 4_096, otaStream.count - otaCursor)
          let slice = otaStream.subdata(in: otaCursor..<(otaCursor + take))
          otaCursor += take
          return slice
        }
      )
      XCTAssertEqual(otaReceipt.uncompressedSize, UInt64(otaPlain.count))
      XCTAssertGreaterThan(otaCombinedPeak, 0)
      XCTAssertLessThanOrEqual(otaCombinedPeak, 2 * AppleDecmpfsWriter.chunkSize)
      XCTAssertEqual(try Data(contentsOf: otaOut), otaPlain)
    }

    func testCShimsXattrFlagsAndAPFSBootableValidation() throws {
      let fileURL = tempRoot.appendingPathComponent("cshim-test.bin", isDirectory: false)
      try Data("shim".utf8).write(to: fileURL)

      let fd = Darwin.open(fileURL.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(fd, 0)
      defer { Darwin.close(fd) }

      let payload = Data("omarchy-xattr-value".utf8)
      let setRC: Int32 = payload.withUnsafeBytes { raw in
        omarchy_fsetxattr(fd, "com.omarchy.test", raw.baseAddress, raw.count, 0, 0)
      }
      XCTAssertEqual(setRC, 0)

      var readBuf = Data(count: payload.count)
      let getRC: Int = readBuf.withUnsafeMutableBytes { raw in
        omarchy_fgetxattr(fd, "com.omarchy.test", raw.baseAddress, raw.count, 0, 0)
      }
      XCTAssertEqual(getRC, payload.count)
      XCTAssertEqual(readBuf, payload)
      XCTAssertEqual(omarchy_fremovexattr(fd, "com.omarchy.test", 0), 0)

      // Set and clear UF_NODUMP (unprivileged user flag) via omarchy_update_flags.
      XCTAssertEqual(omarchy_update_flags(fileURL.path, UInt32(UF_NODUMP), 0), 0)
      var st = stat()
      XCTAssertEqual(lstat(fileURL.path, &st), 0)
      XCTAssertNotEqual(UInt32(st.st_flags) & UInt32(UF_NODUMP), 0)
      XCTAssertEqual(omarchy_update_flags(fileURL.path, 0, UInt32(UF_NODUMP)), 0)
      XCTAssertEqual(lstat(fileURL.path, &st), 0)
      XCTAssertEqual(UInt32(st.st_flags) & UInt32(UF_NODUMP), 0)

      // APFS bootable C shim rejects empty path with EINVAL without touching any real volume.
      errno = 0
      XCTAssertEqual(omarchy_set_apfs_volume_bootable("", 1), -1)
      XCTAssertEqual(errno, EINVAL)
      var queried: Int32 = -1
      errno = 0
      XCTAssertEqual(omarchy_get_apfs_volume_bootable("", &queried), -1)
      XCTAssertEqual(errno, EINVAL)
    }

    // MARK: - 2. Duplicate APFS Role Bug-Fix Tests (.28/stub.py:61-69)

    func testValidateAndClassifyContainerRolesAcceptsSingleRolesAndUnroled() throws {
      let volumes = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s1", uuid: "U1", name: "Omarchy - Data", roles: ["Data"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s2", uuid: "U2", name: "Omarchy", roles: ["System"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s3", uuid: "U3", name: "Preboot", roles: ["Preboot"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s4", uuid: "U4", name: "Recovery", roles: ["Recovery"]),
      ]
      let classified = try AppleStubBuilder.validateAndClassifyContainerRoles(volumes)
      XCTAssertEqual(classified.data?.deviceIdentifier, "disk4s1")
      XCTAssertEqual(classified.system?.deviceIdentifier, "disk4s2")
      XCTAssertEqual(classified.preboot?.deviceIdentifier, "disk4s3")
      XCTAssertEqual(classified.recovery?.deviceIdentifier, "disk4s4")
      XCTAssertTrue(classified.unroled.isEmpty)
    }

    func testValidateAndClassifyContainerRolesFixesDuplicateRoleBugForAllFourRoles() {
      for role in ["System", "Data", "Preboot", "Recovery"] {
        let volumes = [
          APFSContainerVolumeRecord(
            deviceIdentifier: "disk4s1", uuid: "U1", name: "A", roles: [role]),
          APFSContainerVolumeRecord(
            deviceIdentifier: "disk4s2", uuid: "U2", name: "B", roles: [role]),
        ]
        XCTAssertThrowsError(try AppleStubBuilder.validateAndClassifyContainerRoles(volumes)) {
          error in
          XCTAssertEqual(
            error as? AppleStubBuilderError,
            .duplicateAPFSVolumeRole(role: role, volumes: ["disk4s1", "disk4s2"])
          )
        }
      }
    }

    func testValidateAndClassifyContainerRolesRejectsMultiRoleAmbiguity() {
      let combinedCritical = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s1",
          uuid: "U1",
          name: "Combined",
          roles: ["System", "Data"]
        )
      ]
      XCTAssertThrowsError(
        try AppleStubBuilder.validateAndClassifyContainerRoles(combinedCritical)
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ambiguousAPFSVolumeRoles(volume: "disk4s1", roles: ["System", "Data"])
        )
      }

      let criticalPlusExtra = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s1",
          uuid: "U1",
          name: "Hybrid",
          roles: ["Data", "VM"]
        )
      ]
      XCTAssertThrowsError(
        try AppleStubBuilder.validateAndClassifyContainerRoles(criticalPlusExtra)
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ambiguousAPFSVolumeRoles(volume: "disk4s1", roles: ["Data", "VM"])
        )
      }

      // Duplicate role even when one volume carries multiple roles.
      let duplicateViaMultiRole = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s1", uuid: "U1", name: "A", roles: ["Data"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s2",
          uuid: "U2",
          name: "B",
          roles: ["Data", "Recovery"]
        ),
      ]
      XCTAssertThrowsError(
        try AppleStubBuilder.validateAndClassifyContainerRoles(duplicateViaMultiRole)
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .duplicateAPFSVolumeRole(role: "Data", volumes: ["disk4s1", "disk4s2"])
        )
      }
    }

    func testValidateAndClassifyContainerRolesAllowsSingleUngroupedUpdateAndRejectsInvalid() throws
    {
      let withSingleUpdate = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s1", uuid: "U1", name: "Omarchy - Data", roles: ["Data"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s2", uuid: "U2", name: "Omarchy", roles: ["System"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s3", uuid: "U3", name: "Preboot", roles: ["Preboot"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s4", uuid: "U4", name: "Recovery", roles: ["Recovery"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s5", uuid: "U5", name: "Update", roles: ["Update"]),
      ]
      let classified = try AppleStubBuilder.validateAndClassifyContainerRoles(withSingleUpdate)
      XCTAssertEqual(classified.update?.deviceIdentifier, "disk4s5")

      // Empty role strings are dropped consistently (`[""]` -> unroled,
      // `["", "Update"]` -> Update).
      let withEmptyRoleStrings = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s5", uuid: "U5", name: "Update", roles: ["", "Update"]),
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s1", uuid: "U1", name: "Omarchy", roles: [""]),
      ]
      let classifiedEmptyStrings = try AppleStubBuilder.validateAndClassifyContainerRoles(
        withEmptyRoleStrings
      )
      XCTAssertEqual(classifiedEmptyStrings.update?.deviceIdentifier, "disk4s5")
      XCTAssertEqual(classifiedEmptyStrings.unroled.map(\.deviceIdentifier), ["disk4s1"])

      let twoUpdates =
        withSingleUpdate + [
          APFSContainerVolumeRecord(
            deviceIdentifier: "disk4s6", uuid: "U6", name: "Update 2", roles: ["Update"])
        ]
      XCTAssertThrowsError(try AppleStubBuilder.validateAndClassifyContainerRoles(twoUpdates)) {
        error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .duplicateAPFSVolumeRole(role: "Update", volumes: ["disk4s5", "disk4s6"])
        )
      }

      let groupedUpdate = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s5",
          uuid: "U5",
          name: "Update",
          roles: ["Update"],
          volumeGroupUUID: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
        )
      ]
      XCTAssertThrowsError(try AppleStubBuilder.validateAndClassifyContainerRoles(groupedUpdate)) {
        error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ambiguousAPFSVolumeRoles(volume: "disk4s5", roles: ["Update"])
        )
      }

      let unexpectedRole = [
        APFSContainerVolumeRecord(
          deviceIdentifier: "disk4s5", uuid: "U5", name: "VM", roles: ["VM"])
      ]
      XCTAssertThrowsError(try AppleStubBuilder.validateAndClassifyContainerRoles(unexpectedRole)) {
        error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ambiguousAPFSVolumeRoles(volume: "disk4s5", roles: ["VM"])
        )
      }
    }

    func testBuildStubAcceptsSingleUngroupedUpdateVolumeAndRefusesTwoOrGrouped() async throws {
      let ungroupedUpdate: [String: Any] = [
        "DeviceIdentifier": "disk4s5",
        "APFSVolumeUUID": "44444444-5555-4555-8555-000000000005",
        "Name": "Update",
        "Roles": ["Update"],
        "CapacityInUse": NSNumber(value: 40_960 as UInt64),
        "FileVault": false,
        "Locked": false,
      ]
      let okFixture = try makeStubTestFixture(
        host: neoHost,
        aeaEncryptedRecovery: true,
        extraTargetVolumes: [ungroupedUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "FileVault": false,
            "Locked": false,
          ]
        ]
      )
      let okResult = try await okFixture.builder.buildStub(okFixture.request)
      XCTAssertFalse(okResult.volumeGroupUUID.isEmpty)

      // Empty role strings in `Roles` (`[""]` and `["", "Update"]`) are normalized
      // identically in empty-target admission and post-preparation role checks.
      let updateWithEmptyRoleString: [String: Any] = [
        "DeviceIdentifier": "disk4s5",
        "APFSVolumeUUID": "44444444-5555-4555-8555-000000000005",
        "Name": "Update",
        "Roles": ["", "Update"],
        "CapacityInUse": NSNumber(value: 40_960 as UInt64),
        "FileVault": false,
        "Locked": false,
      ]
      let normalizedFixture = try makeStubTestFixture(
        host: neoHost,
        aeaEncryptedRecovery: true,
        targetRoles: [""],
        extraTargetVolumes: [updateWithEmptyRoleString],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "FileVault": false,
            "Locked": false,
          ]
        ]
      )
      let normalizedResult = try await normalizedFixture.builder.buildStub(
        normalizedFixture.request
      )
      XCTAssertFalse(normalizedResult.volumeGroupUUID.isEmpty)

      // Two Update volumes in a fresh container -> refused before mutating.
      let secondUpdate: [String: Any] = [
        "DeviceIdentifier": "disk4s6",
        "APFSVolumeUUID": "44444444-6666-4666-8666-000000000006",
        "Name": "Update",
        "Roles": ["Update"],
        "CapacityInUse": NSNumber(value: 40_960 as UInt64),
        "FileVault": false,
        "Locked": false,
      ]
      let twoUpdatesFixture = try makeStubTestFixture(
        host: neoHost,
        extraTargetVolumes: [ungroupedUpdate, secondUpdate]
      )
      do {
        _ = try await twoUpdatesFixture.builder.buildStub(twoUpdatesFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for two Update volumes")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty = error else {
          return XCTFail("Expected targetPartitionNotEmpty, got \(error)")
        }
      }
      XCTAssertTrue(twoUpdatesFixture.diskRunner.recordedActions.isEmpty)

      // Update volume inside a volume group -> refused before mutating.
      let groupedUpdateFixture = try makeStubTestFixture(
        host: neoHost,
        extraTargetVolumes: [ungroupedUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "APFSVolumeGroupID": "99999999-9999-4999-8999-999999999999",
            "FileVault": false,
            "Locked": false,
          ]
        ]
      )
      do {
        _ = try await groupedUpdateFixture.builder.buildStub(groupedUpdateFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for grouped Update volume")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty = error else {
          return XCTFail("Expected targetPartitionNotEmpty, got \(error)")
        }
      }
      XCTAssertTrue(groupedUpdateFixture.diskRunner.recordedActions.isEmpty)
    }

    func testBuildStubRefusesNonEmptyUnverifiedOrProtectedUpdateVolumeBeforeMutating() async throws
    {
      // 1. Realistic unmounted stub Update volume (~4.36 MiB metadata, explicit
      //    Encryption=false, FileVault=false, Locked=false) is admitted.
      let realisticStubUpdate: [String: Any] = [
        "DeviceIdentifier": "disk4s5",
        "APFSVolumeUUID": "44444444-5555-4555-8555-000000000005",
        "Name": "Update",
        "Roles": ["Update"],
        "CapacityInUse": NSNumber(value: 4_575_232 as UInt64),
        "Encryption": false,
        "FileVault": false,
        "Locked": false,
      ]
      let realisticFixture = try makeStubTestFixture(
        host: neoHost,
        aeaEncryptedRecovery: true,
        extraTargetVolumes: [realisticStubUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": false,
            "FileVault": false,
            "Locked": false,
            "MountPoint": "",
          ]
        ]
      )
      let realisticResult = try await realisticFixture.builder.buildStub(realisticFixture.request)
      XCTAssertFalse(realisticResult.volumeGroupUUID.isEmpty)

      // 2. Hardware-encrypted Update volume (Encryption=true, zero crypto users) is admitted.
      var hwEncryptedUpdate = realisticStubUpdate
      hwEncryptedUpdate["Encryption"] = true
      let hwEncryptedFixture = try makeStubTestFixture(
        host: neoHost,
        aeaEncryptedRecovery: true,
        extraTargetVolumes: [hwEncryptedUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": true,
            "FileVault": false,
            "Locked": false,
          ]
        ],
        extraTargetVolumeCryptoUsers: ["disk4s5": []]
      )
      let hwEncryptedResult = try await hwEncryptedFixture.builder.buildStub(
        hwEncryptedFixture.request
      )
      XCTAssertFalse(hwEncryptedResult.volumeGroupUUID.isEmpty)

      // 2b. Idle macOS Update volume (~82.4 MiB, within 128 MiB cap) is admitted.
      var idleMacOSUpdate = realisticStubUpdate
      idleMacOSUpdate["CapacityInUse"] = NSNumber(value: 86_446_080 as UInt64)
      let idleMacOSFixture = try makeStubTestFixture(
        host: neoHost,
        aeaEncryptedRecovery: true,
        extraTargetVolumes: [idleMacOSUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": false,
            "FileVault": false,
            "Locked": false,
          ]
        ]
      )
      let idleMacOSResult = try await idleMacOSFixture.builder.buildStub(idleMacOSFixture.request)
      XCTAssertFalse(idleMacOSResult.volumeGroupUUID.isEmpty)

      // 3. Oversized Update volume (256 MiB staged update data > 128 MiB cap) -> refused before mutating.
      var oversizedUpdate = realisticStubUpdate
      oversizedUpdate["CapacityInUse"] = NSNumber(value: 256 * 1_024 * 1_024 as UInt64)
      let oversizedFixture = try makeStubTestFixture(
        host: neoHost,
        extraTargetVolumes: [oversizedUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": false,
            "FileVault": false,
            "Locked": false,
          ]
        ]
      )
      do {
        _ = try await oversizedFixture.builder.buildStub(oversizedFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for oversized Update volume")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty = error else {
          return XCTFail("Expected targetPartitionNotEmpty, got \(error)")
        }
      }
      XCTAssertTrue(oversizedFixture.diskRunner.recordedActions.isEmpty)

      // 4. Missing CapacityInUse on Update volume -> refused before mutating.
      var missingUsageUpdate = realisticStubUpdate
      missingUsageUpdate.removeValue(forKey: "CapacityInUse")
      let missingUsageFixture = try makeStubTestFixture(
        host: neoHost,
        extraTargetVolumes: [missingUsageUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": false,
            "FileVault": false,
            "Locked": false,
          ]
        ]
      )
      do {
        _ = try await missingUsageFixture.builder.buildStub(missingUsageFixture.request)
        XCTFail("Expected targetPartitionNotEmpty when Update CapacityInUse is missing")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty = error else {
          return XCTFail("Expected targetPartitionNotEmpty, got \(error)")
        }
      }
      XCTAssertTrue(missingUsageFixture.diskRunner.recordedActions.isEmpty)

      // 5. Omitted FileVault or Locked state on Update volume -> refused before mutating.
      for omittedKey in ["FileVault", "Locked"] {
        var omittedUpdate = realisticStubUpdate
        omittedUpdate.removeValue(forKey: omittedKey)
        var omittedInfo: [String: Any] = [
          "DeviceIdentifier": "disk4s5",
          "Encryption": false,
          "FileVault": false,
          "Locked": false,
        ]
        omittedInfo.removeValue(forKey: omittedKey)
        let omittedFixture = try makeStubTestFixture(
          host: neoHost,
          extraTargetVolumes: [omittedUpdate],
          extraTargetVolumeInfo: ["disk4s5": omittedInfo]
        )
        do {
          _ = try await omittedFixture.builder.buildStub(omittedFixture.request)
          XCTFail("Expected targetPartitionNotEmpty when Update \(omittedKey) is omitted")
        } catch let error as AppleStubBuilderError {
          guard case .targetPartitionNotEmpty = error else {
            return XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          }
        }
        XCTAssertTrue(omittedFixture.diskRunner.recordedActions.isEmpty)
      }

      // 6. Encrypted Update volume with cryptographic users -> refused before mutating.
      let cryptoUsersFixture = try makeStubTestFixture(
        host: neoHost,
        extraTargetVolumes: [hwEncryptedUpdate],
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": true,
            "FileVault": false,
            "Locked": false,
          ]
        ],
        extraTargetVolumeCryptoUsers: [
          "disk4s5": [
            [
              "APFSCryptoUserUUID": "77777777-7777-4777-8777-777777777777",
              "Type": "Local Open Directory User",
            ]
          ]
        ]
      )
      do {
        _ = try await cryptoUsersFixture.builder.buildStub(cryptoUsersFixture.request)
        XCTFail("Expected targetPartitionNotEmpty when Update volume has cryptographic users")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty = error else {
          return XCTFail("Expected targetPartitionNotEmpty, got \(error)")
        }
      }
      XCTAssertTrue(cryptoUsersFixture.diskRunner.recordedActions.isEmpty)

      // 7. Post-preparation check: an Update volume appearing during Phase D
      //    with omitted FileVault/Locked or crypto users fails closed with
      //    .invalidVolumeGroupState (while size check is skipped post-prep).
      var postPrepUnverifiedUpdate = realisticStubUpdate
      postPrepUnverifiedUpdate.removeValue(forKey: "FileVault")
      postPrepUnverifiedUpdate.removeValue(forKey: "Locked")
      let postPrepFixture = try makeStubTestFixture(
        host: neoHost,
        extraTargetVolumeInfo: [
          "disk4s5": [
            "DeviceIdentifier": "disk4s5",
            "Encryption": false,
          ]
        ],
        injectPostPrepUpdateVolume: postPrepUnverifiedUpdate
      )
      do {
        _ = try await postPrepFixture.builder.buildStub(postPrepFixture.request)
        XCTFail("Expected invalidVolumeGroupState when post-prep Update omits FileVault/Locked")
      } catch let error as AppleStubBuilderError {
        guard case .invalidVolumeGroupState = error else {
          return XCTFail("Expected invalidVolumeGroupState, got \(error)")
        }
      }
    }

    // MARK: - 3. Admission Safety Tests (Overlap, Non-Empty, AdminUserRecoveryInfo)

    func testBuildStubRefusesSourceTargetContainerOverlapWithoutMutating() async throws {
      let fixture = try makeStubTestFixture(host: m1ProHost, targetSharesSourceContainer: true)
      do {
        _ = try await fixture.builder.buildStub(fixture.request)
        XCTFail("Expected targetOverlapsSource")
      } catch let error as AppleStubBuilderError {
        guard case .targetOverlapsSource = error else {
          XCTFail("Expected targetOverlapsSource, got \(error)")
          return
        }
      }
      XCTAssertTrue(fixture.diskRunner.recordedActions.isEmpty)
    }

    func testBuildStubRefusesNonEmptyTargetVolumeBeforeAnyMutation() async throws {
      // Case A: CapacityInUse > 16 MiB
      let usedFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetCapacityInUseBytes: 32 * 1_024 * 1_024
      )
      do {
        _ = try await usedFixture.builder.buildStub(usedFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for CapacityInUse > 16 MiB")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("bytes of data"), "Unexpected detail: \(detail)")
      }
      XCTAssertTrue(usedFixture.diskRunner.recordedActions.isEmpty)

      // Case B: Unexpected user file inside mounted target volume
      let dirtyFixture = try makeStubTestFixture(host: m1ProHost)
      try Data("important user data".utf8).write(
        to: dirtyFixture.targetInitialMount.appendingPathComponent("Documents.txt")
      )
      do {
        _ = try await dirtyFixture.builder.buildStub(dirtyFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for existing file")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("Documents.txt"), "Unexpected detail: \(detail)")
      }
      XCTAssertTrue(dirtyFixture.diskRunner.recordedActions.isEmpty)

      // Case C1: Apple Silicon hardware-encrypted empty volume (Encryption=true, Users=[]) succeeds.
      let hwEncFixture = try makeStubTestFixture(
        host: m1ProHost, targetEncrypted: true, targetCryptoUsers: [])
      let hwEncResult = try await hwEncFixture.builder.buildStub(hwEncFixture.request)
      XCTAssertFalse(hwEncResult.systemVolumeUUID.isEmpty)

      // Case C2: Encrypted target volume with cryptographic users is rejected.
      let encUsersFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetCryptoUsers: [["APFSCryptoUserUUID": "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"]]
      )
      do {
        _ = try await encUsersFixture.builder.buildStub(encUsersFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for volume with cryptographic users")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("cryptographic users"), "Unexpected detail: \(detail)")
      }
      XCTAssertTrue(encUsersFixture.diskRunner.recordedActions.isEmpty)

      // Case C3: Encrypted target volume fails closed when listUsers fails.
      let encFailFixture = try makeStubTestFixture(
        host: m1ProHost, targetEncrypted: true, failTargetListUsers: true)
      do {
        _ = try await encFailFixture.builder.buildStub(encFailFixture.request)
        XCTFail("Expected targetPartitionNotEmpty when listUsers fails")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(
          detail.contains("cryptographic users could not be verified"),
          "Unexpected detail: \(detail)")
      }
      XCTAssertTrue(encFailFixture.diskRunner.recordedActions.isEmpty)

      // Case D: Target partition UUID mismatch
      let mismatchFixture = try makeStubTestFixture(
        host: m1ProHost,
        observedTargetUUID: "99999999-9999-4999-8999-999999999999"
      )
      do {
        _ = try await mismatchFixture.builder.buildStub(mismatchFixture.request)
        XCTFail("Expected targetPartitionUUIDMismatch")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionUUIDMismatch = error else {
          XCTFail("Expected targetPartitionUUIDMismatch, got \(error)")
          return
        }
      }
      XCTAssertTrue(mismatchFixture.diskRunner.recordedActions.isEmpty)

      // Case E: Locked volume reported only via `diskutil info -plist` (not `apfs list -plist`)
      let lockedFixture = try makeStubTestFixture(host: m1ProHost, targetInfoLocked: true)
      do {
        _ = try await lockedFixture.builder.buildStub(lockedFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for locked volume via diskutil info")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("FileVault-protected or locked"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(lockedFixture.diskRunner.recordedActions.isEmpty)

      // Case F: FileVault volume reported only via `diskutil info -plist`
      let fvFixture = try makeStubTestFixture(host: m1ProHost, targetInfoFileVault: true)
      do {
        _ = try await fvFixture.builder.buildStub(fvFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for FileVault volume via diskutil info")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("FileVault-protected or locked"), "Unexpected: \(detail)")
      }
      // Case G: Missing FileVault across both `apfs list` and `diskutil info` fails closed.
      let missingFVFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetListFileVaultOverride: .omit,
        targetInfoFileVaultOverride: .omit
      )
      do {
        _ = try await missingFVFixture.builder.buildStub(missingFVFixture.request)
        XCTFail("Expected targetPartitionNotEmpty when FileVault is missing")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("missing or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(missingFVFixture.diskRunner.recordedActions.isEmpty)

      // Case H: Missing Locked across both `apfs list` and `diskutil info` fails closed.
      let missingLockedFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetInfoLockedOverride: .omit
      )
      do {
        _ = try await missingLockedFixture.builder.buildStub(missingLockedFixture.request)
        XCTFail("Expected targetPartitionNotEmpty when Locked is missing")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("missing or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(missingLockedFixture.diskRunner.recordedActions.isEmpty)

      // Case I: Malformed non-Bool FileVault/Locked metadata in either response fails closed.
      let malformedListFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetListFileVaultOverride: .value("false")
      )
      do {
        _ = try await malformedListFixture.builder.buildStub(malformedListFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for malformed FileVault in apfs list")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("malformed or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(malformedListFixture.diskRunner.recordedActions.isEmpty)

      let malformedInfoFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetInfoLockedOverride: .value("false")
      )
      do {
        _ = try await malformedInfoFixture.builder.buildStub(malformedInfoFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for malformed Locked in diskutil info")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("malformed or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(malformedInfoFixture.diskRunner.recordedActions.isEmpty)

      // Case J: Numeric NSNumber(0/1) plist values must NOT bridge to Bool.
      let numericZeroListFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetListFileVaultOverride: .value(NSNumber(value: 0))
      )
      do {
        _ = try await numericZeroListFixture.builder.buildStub(numericZeroListFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for numeric 0 FileVault in apfs list")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("malformed or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(numericZeroListFixture.diskRunner.recordedActions.isEmpty)

      let numericOneInfoFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetInfoLockedOverride: .value(NSNumber(value: 1))
      )
      do {
        _ = try await numericOneInfoFixture.builder.buildStub(numericOneInfoFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for numeric 1 Locked in diskutil info")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("malformed or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(numericOneInfoFixture.diskRunner.recordedActions.isEmpty)

      let numericZeroInfoFVFixture = try makeStubTestFixture(
        host: m1ProHost,
        targetEncrypted: true,
        targetListFileVaultOverride: .omit,
        targetInfoFileVaultOverride: .value(NSNumber(value: 0))
      )
      do {
        _ = try await numericZeroInfoFVFixture.builder.buildStub(numericZeroInfoFVFixture.request)
        XCTFail("Expected targetPartitionNotEmpty for numeric 0 FileVault in diskutil info")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("malformed or unverifiable"), "Unexpected: \(detail)")
      }
      XCTAssertTrue(numericZeroInfoFVFixture.diskRunner.recordedActions.isEmpty)
    }

    func testBuildStubVerifiesUnmountedTargetVolumeReadOnlyBeforeAnyMutation() async throws {
      // Case 1: Both `apfs list -plist` and `diskutil info -plist` omit `MountPoint`
      // on a volume holding unexpected files. Must mount read-only, verify mount
      // identity, close mpFD BEFORE calling unmount, catch the file, and NEVER
      // run changeVolumeRole/rename/addVolume.
      let dirtyUnmounted = try makeStubTestFixture(host: m1ProHost, targetInitiallyMounted: false)
      try Data("secret".utf8).write(
        to: dirtyUnmounted.targetInitialMount.appendingPathComponent("Private.txt")
      )
      var dirtyObservedFD: Int32?
      var dirtyFDClosedAtUnmount = false
      dirtyUnmounted.mountController.onStatMountedVolumeFD = { fd in
        dirtyObservedFD = fd
      }
      dirtyUnmounted.diskRunner.onTargetUnmount = {
        if let fd = dirtyObservedFD {
          errno = 0
          dirtyFDClosedAtUnmount = (fcntl(fd, F_GETFD) == -1 && errno == EBADF)
        }
      }
      do {
        _ = try await dirtyUnmounted.builder.buildStub(dirtyUnmounted.request)
        XCTFail("Expected targetPartitionNotEmpty for dirty unmounted target")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("Private.txt"), "Unexpected detail: \(detail)")
      }
      XCTAssertNotNil(dirtyObservedFD)
      XCTAssertTrue(dirtyFDClosedAtUnmount, "mpFD MUST be closed before diskutil unmount runs")
      XCTAssertEqual(
        dirtyUnmounted.diskRunner.recordedActions,
        [
          ["mount", "readOnly", "nobrowse", "disk4s1"],
          ["unmount", "disk4s1"],
        ]
      )

      // Case 2: Unmounted target cannot be mounted read-only -> fail closed before role mutation.
      let unmountable = try makeStubTestFixture(
        host: m1ProHost,
        targetInitiallyMounted: false,
        failTargetReadOnlyMount: true
      )
      do {
        _ = try await unmountable.builder.buildStub(unmountable.request)
        XCTFail("Expected targetPartitionNotEmpty when read-only mount fails")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("read-only"), "Unexpected detail: \(detail)")
      }
      XCTAssertEqual(
        unmountable.diskRunner.recordedActions,
        [["mount", "readOnly", "nobrowse", "disk4s1"]]
      )

      // Case 3: Clean unmounted target -> mounts read-only, inspects, closes mpFD
      // BEFORE unmounting on both initial & pre-mutation admission, then succeeds.
      let cleanUnmounted = try makeStubTestFixture(host: m1ProHost, targetInitiallyMounted: false)
      var cleanObservedFD: Int32?
      var cleanUnmountClosedChecks = [Bool]()
      cleanUnmounted.mountController.onStatMountedVolumeFD = { fd in
        cleanObservedFD = fd
      }
      cleanUnmounted.diskRunner.onTargetUnmount = {
        if let fd = cleanObservedFD {
          errno = 0
          cleanUnmountClosedChecks.append(fcntl(fd, F_GETFD) == -1 && errno == EBADF)
        }
      }
      let result = try await cleanUnmounted.builder.buildStub(cleanUnmounted.request)
      XCTAssertEqual(result.volumeGroupUUID, stubVGID)
      XCTAssertEqual(cleanUnmountClosedChecks, [true, true])
      XCTAssertEqual(
        Array(cleanUnmounted.diskRunner.recordedActions.prefix(5)),
        [
          ["mount", "readOnly", "nobrowse", "disk4s1"],
          ["unmount", "disk4s1"],
          ["mount", "readOnly", "nobrowse", "disk4s1"],
          ["unmount", "disk4s1"],
          ["apfs", "changeVolumeRole", "disk4s1", "D"],
        ]
      )

      // Case 4: Unmount failure after clean inspection fails closed before role mutation.
      let cleanUnmountFail = try makeStubTestFixture(
        host: m1ProHost,
        targetInitiallyMounted: false,
        failTargetUnmount: true
      )
      do {
        _ = try await cleanUnmountFail.builder.buildStub(cleanUnmountFail.request)
        XCTFail("Expected targetPartitionNotEmpty when unmount fails after clean inspection")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("failed to unmount"), "Unexpected detail: \(detail)")
        XCTAssertTrue(detail.contains("unmount EBUSY"), "Unexpected detail: \(detail)")
      }
      XCTAssertEqual(
        cleanUnmountFail.diskRunner.recordedActions,
        [
          ["mount", "readOnly", "nobrowse", "disk4s1"],
          ["unmount", "disk4s1"],
        ]
      )

      // Case 5: Combined dirty inspection + unmount failure preserves BOTH errors.
      let combinedFail = try makeStubTestFixture(
        host: m1ProHost,
        targetInitiallyMounted: false,
        failTargetUnmount: true
      )
      try Data("secret".utf8).write(
        to: combinedFail.targetInitialMount.appendingPathComponent("Private.txt")
      )
      do {
        _ = try await combinedFail.builder.buildStub(combinedFail.request)
        XCTFail("Expected targetPartitionNotEmpty preserving both inspection and unmount errors")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("Private.txt"), "Missing inspection error in: \(detail)")
        XCTAssertTrue(detail.contains("unmount EBUSY"), "Missing unmount error in: \(detail)")
      }
      XCTAssertEqual(
        combinedFail.diskRunner.recordedActions,
        [
          ["mount", "readOnly", "nobrowse", "disk4s1"],
          ["unmount", "disk4s1"],
        ]
      )

      // Case 6: Temporary mount identity mismatch (wrong device or not MNT_RDONLY) fails closed.
      let badMountID = try makeStubTestFixture(host: m1ProHost, targetInitiallyMounted: false)
      badMountID.mountController.mountedVolumeIdentityOverride = StubMountedVolumeIdentity(
        mountedFromDevice: "/dev/disk9s9",
        mountPoint: badMountID.targetInitialMount.path,
        isReadOnly: false
      )
      do {
        _ = try await badMountID.builder.buildStub(badMountID.request)
        XCTFail("Expected targetPartitionNotEmpty when temporary mount identity mismatches")
      } catch let error as AppleStubBuilderError {
        guard case .targetPartitionNotEmpty(let detail) = error else {
          XCTFail("Expected targetPartitionNotEmpty, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("did not verify as read-only"), "Unexpected: \(detail)")
      }
      XCTAssertEqual(
        badMountID.diskRunner.recordedActions,
        [
          ["mount", "readOnly", "nobrowse", "disk4s1"],
          ["unmount", "disk4s1"],
        ]
      )

      // Case 7: readdir error (errno != 0) throws .ioFailed instead of treating as empty dir,
      // and live fstatfs on a real APFS temp dir returns valid mount identity.
      var steps: [StubFilesystemGuard.DirectoryReadStep] = [
        .entry("."), .entry(".."), .entry("a.txt"), .error(EIO),
      ]
      XCTAssertThrowsError(
        try StubFilesystemGuard.listDirectoryNames {
          steps.removeFirst()
        }
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ioFailed(operation: "readdir", detail: "errno \(EIO)")
        )
      }

      let realFD = Darwin.open(tempRoot.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(realFD, 0)
      defer { while Darwin.close(realFD) < 0 && errno == EINTR {} }
      let liveFS = try LiveStubMountController().statMountedVolumeIdentity(atFD: realFD)
      XCTAssertFalse(liveFS.mountedFromDevice.isEmpty)
      XCTAssertTrue(liveFS.mountPoint.hasPrefix("/"))
      XCTAssertFalse(liveFS.isReadOnly)
    }

    func testCloseFDCheckedThrowsOnNonEINTRError() throws {
      // 1. Non-EINTR error throws .ioFailed.
      XCTAssertThrowsError(
        try StubFilesystemGuard.closeFDChecked(-1, operation: "close(atomic_temp)")
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ioFailed(operation: "close(atomic_temp)", detail: "errno \(EBADF)")
        )
      }

      // 2. EINTR is treated as closed and never retried.
      var eintrCalls = 0
      try StubFilesystemGuard.closeFDChecked(42, operation: "close(eintr)") { _ in
        eintrCalls += 1
        errno = EINTR
        return -1
      }
      XCTAssertEqual(eintrCalls, 1)

      // 3. atomicWriteStream aborts before renameat and unlinks temp file on close() error.
      let atomicDir = tempRoot.appendingPathComponent(
        "close-err-atomic-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: atomicDir, withIntermediateDirectories: true)
      let atomicDest = atomicDir.appendingPathComponent("out.bin", isDirectory: false)
      XCTAssertThrowsError(
        try StubFilesystemGuard.atomicWriteStream(
          to: atomicDest,
          mode: 0o600,
          closeFile: { fd in
            _ = Darwin.close(fd)
            errno = EIO
            return -1
          }
        ) { fd in
          try StubFilesystemGuard.writeAll(fd: fd, data: Data("payload".utf8), operation: "write")
        }
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ioFailed(operation: "close(atomic_temp)", detail: "errno \(EIO)")
        )
      }
      XCTAssertFalse(FileManager.default.fileExists(atPath: atomicDest.path))
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: atomicDir.path), [])

      // 4. replaceConfinedRegularFile aborts before renameat, preserves target, and unlinks temp on close() error.
      let replaceDir = tempRoot.appendingPathComponent(
        "close-err-replace-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: replaceDir, withIntermediateDirectories: true)
      let srcFile = replaceDir.appendingPathComponent("src.dmg", isDirectory: false)
      let dstFile = replaceDir.appendingPathComponent("dst.dmg", isDirectory: false)
      try Data("new-bytes".utf8).write(to: srcFile)
      try Data("old-bytes".utf8).write(to: dstFile)
      XCTAssertThrowsError(
        try StubFilesystemGuard.replaceConfinedRegularFile(
          from: srcFile,
          replacing: dstFile,
          mode: 0o644,
          closeFile: { fd in
            _ = Darwin.close(fd)
            errno = EIO
            return -1
          }
        )
      ) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ioFailed(operation: "close(replace_tmp)", detail: "errno \(EIO)")
        )
      }
      XCTAssertEqual(try Data(contentsOf: dstFile), Data("old-bytes".utf8))
      let remaining = try FileManager.default.contentsOfDirectory(atPath: replaceDir.path).sorted()
      XCTAssertEqual(remaining, ["dst.dmg", "src.dmg"])
    }

    func testBuildStubStreamsRealOnDiskZIPMemberExceeding256MiBLimit() async throws {
      let plainDMG = Self.makeFakeUDIFDMG(size: 140_000)
      let baseArchive = try makeMockIPSWArchive(
        includeRestoreBundlePathInBootcaches: true,
        aeaEncryptedRecovery: false,
        plainBaseSystemDMG: plainDMG
      )

      // Real stored ZIP member strictly exceeding LocalZIPStubIPSWArchive's
      // 256 MiB in-memory readEntry() limit (257 MiB = 269,484,032 bytes).
      let largeMemberPath = "ExclaveOS.dmg.aea"
      let largeSize = 257 * 1_024 * 1_024
      let headSentinel = Data("LARGE-EXCLAVE-01".utf8)
      let tailSentinel = Data("LARGE-EXCLAVE-FF".utf8)
      let zeroMiddleBytes = largeSize - headSentinel.count - tailSentinel.count

      // Compute exact CRC-32 across headSentinel + zeroMiddleBytes + tailSentinel
      // incrementally with one 1 MiB zero buffer (constant ~1 MiB RAM).
      let zeroBlock = Data(count: 1_048_576)
      var runningCRC = uLong(zlib.crc32(0, nil, 0))
      runningCRC = headSentinel.withUnsafeBytes { raw in
        zlib.crc32(runningCRC, raw.bindMemory(to: Bytef.self).baseAddress!, uInt(raw.count))
      }
      var remainingZeros = zeroMiddleBytes
      zeroBlock.withUnsafeBytes { raw in
        let ptr = raw.bindMemory(to: Bytef.self).baseAddress!
        while remainingZeros > 0 {
          let step = min(remainingZeros, raw.count)
          runningCRC = zlib.crc32(runningCRC, ptr, uInt(step))
          remainingZeros -= step
        }
      }
      runningCRC = tailSentinel.withUnsafeBytes { raw in
        zlib.crc32(runningCRC, raw.bindMemory(to: Bytef.self).baseAddress!, uInt(raw.count))
      }
      let largeCRC = UInt32(truncatingIfNeeded: runningCRC)

      // Stream the real ZIP directly to a temp file using a sparse hole for the
      // 257 MiB zero middle so the source .ipsw occupies < 1 MiB on APFS.
      let ipswURL = tempRoot.appendingPathComponent("large-exclave-257m.ipsw", isDirectory: false)
      defer { try? FileManager.default.removeItem(at: ipswURL) }

      do {
        let fd = Darwin.open(
          ipswURL.path,
          O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
          0o600
        )
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { StubFilesystemGuard.closeFD(fd) }

        var currentOffset: UInt64 = 0
        var central = Data()
        var entryCount: UInt16 = 0

        func appendStoredEntryHeader(name: String, size: UInt32, crc: UInt32) throws {
          let nameBytes = Data(name.utf8)
          let localOffset = UInt32(currentOffset)
          var localHeader = Data()
          Self.appendLE32(0x0403_4b50, to: &localHeader)
          Self.appendLE16(20, to: &localHeader)
          Self.appendLE16(0, to: &localHeader)
          Self.appendLE16(0, to: &localHeader)
          Self.appendLE16(0, to: &localHeader)
          Self.appendLE16(0, to: &localHeader)
          Self.appendLE32(crc, to: &localHeader)
          Self.appendLE32(size, to: &localHeader)
          Self.appendLE32(size, to: &localHeader)
          Self.appendLE16(UInt16(nameBytes.count), to: &localHeader)
          Self.appendLE16(0, to: &localHeader)
          localHeader.append(nameBytes)
          try StubFilesystemGuard.writeAll(fd: fd, data: localHeader, operation: "write(zip_lh)")
          currentOffset += UInt64(localHeader.count)

          Self.appendLE32(0x0201_4b50, to: &central)
          Self.appendLE16(0x031E, to: &central)
          Self.appendLE16(20, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE32(crc, to: &central)
          Self.appendLE32(size, to: &central)
          Self.appendLE32(size, to: &central)
          Self.appendLE16(UInt16(nameBytes.count), to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE16(0, to: &central)
          Self.appendLE32(UInt32(0o100644) << 16, to: &central)
          Self.appendLE32(localOffset, to: &central)
          central.append(nameBytes)
          entryCount += 1
        }

        for path in baseArchive.files.keys.sorted() where path != largeMemberPath {
          let data = baseArchive.files[path]!
          try appendStoredEntryHeader(
            name: path,
            size: UInt32(data.count),
            crc: Self.crc32(data)
          )
          try StubFilesystemGuard.writeAll(fd: fd, data: data, operation: "write(zip_data)")
          currentOffset += UInt64(data.count)
        }

        try appendStoredEntryHeader(
          name: largeMemberPath,
          size: UInt32(largeSize),
          crc: largeCRC
        )
        try StubFilesystemGuard.writeAll(fd: fd, data: headSentinel, operation: "write(zip_head)")
        let sought = Darwin.lseek(fd, off_t(zeroMiddleBytes), SEEK_CUR)
        XCTAssertEqual(
          sought,
          off_t(currentOffset + UInt64(headSentinel.count + zeroMiddleBytes))
        )
        try StubFilesystemGuard.writeAll(fd: fd, data: tailSentinel, operation: "write(zip_tail)")
        currentOffset += UInt64(largeSize)

        let cdOffset = UInt32(currentOffset)
        let cdSize = UInt32(central.count)
        try StubFilesystemGuard.writeAll(fd: fd, data: central, operation: "write(zip_cd)")
        var eocd = Data()
        Self.appendLE32(0x0605_4b50, to: &eocd)
        Self.appendLE16(0, to: &eocd)
        Self.appendLE16(0, to: &eocd)
        Self.appendLE16(entryCount, to: &eocd)
        Self.appendLE16(entryCount, to: &eocd)
        Self.appendLE32(cdSize, to: &eocd)
        Self.appendLE32(cdOffset, to: &eocd)
        Self.appendLE16(0, to: &eocd)
        try StubFilesystemGuard.writeAll(fd: fd, data: eocd, operation: "write(zip_eocd)")
      }

      let localArchive = try LocalZIPStubIPSWArchive(fileURL: ipswURL, isOTA: false)

      // Old in-memory readEntry() path MUST fail on this real >256 MiB member.
      XCTAssertThrowsError(try localArchive.readEntry(at: largeMemberPath)) { error in
        XCTAssertEqual(
          error as? AppleStubBuilderError,
          .ipswArchiveError(
            "ZIP member \(largeMemberPath) exceeds in-memory read limit; use streamEntry"
          )
        )
      }

      // Streaming buildStub() path extracts the full 257 MiB member cleanly.
      let fixture = try makeStubTestFixture(
        host: neoHost,
        aeaEncryptedRecovery: false,
        overrideArchive: localArchive
      )
      let extractedURL =
        fixture.receiptDir
        .deletingLastPathComponent()
        .appendingPathComponent("mnt-stub-preboot/\(stubVGID)/Restore/\(largeMemberPath)")
      defer { try? FileManager.default.removeItem(at: extractedURL) }

      let result = try await fixture.builder.buildStub(fixture.request)
      XCTAssertEqual(result.volumeGroupUUID, stubVGID)

      let outFD = Darwin.open(extractedURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(outFD, 0)
      defer { StubFilesystemGuard.closeFD(outFD) }
      var st = stat()
      XCTAssertEqual(fstat(outFD, &st), 0)
      XCTAssertEqual(UInt64(st.st_size), UInt64(largeSize))

      var readHead = Data(count: headSentinel.count)
      let nHead = readHead.withUnsafeMutableBytes { raw in
        Darwin.pread(outFD, raw.baseAddress, raw.count, 0)
      }
      XCTAssertEqual(nHead, headSentinel.count)
      XCTAssertEqual(readHead, headSentinel)

      var readTail = Data(count: tailSentinel.count)
      let nTail = readTail.withUnsafeMutableBytes { raw in
        Darwin.pread(outFD, raw.baseAddress, raw.count, off_t(largeSize - tailSentinel.count))
      }
      XCTAssertEqual(nTail, tailSentinel.count)
      XCTAssertEqual(readTail, tailSentinel)
    }

    func testBuildStubRejectsSourceVGMemberWithMismatchedRole() async throws {
      let fixture = try makeStubTestFixture(host: m1ProHost, corruptSourceDataRole: true)
      do {
        _ = try await fixture.builder.buildStub(fixture.request)
        XCTFail("Expected sourceOSInvalid when source VG Data volume has wrong role")
      } catch let error as AppleStubBuilderError {
        guard case .sourceOSInvalid = error else {
          XCTFail("Expected sourceOSInvalid, got \(error)")
          return
        }
      }
      XCTAssertTrue(fixture.diskRunner.recordedActions.isEmpty)
    }

    func testBuildStubSupportsDualBootMultiMacOSSourceContainer() async throws {
      // Source APFS container `disk3` hosts TWO macOS System+Data volume groups
      // sharing a single Preboot volume (cf. `.28/osenum.py:144-166`).
      let fixture = try makeStubTestFixture(
        host: m1ProHost,
        includeSecondSourceMacOSGroup: true
      )
      let result = try await fixture.builder.buildStub(fixture.request)
      XCTAssertEqual(result.volumeGroupUUID, stubVGID)
      XCTAssertEqual(result.systemVolumeUUID, stubSystemUUID)
    }

    func testBuildStubRejectsTargetVolumeGroupBindingWrongDevices() async throws {
      let fixture = try makeStubTestFixture(
        host: m1ProHost,
        corruptTargetVGMemberDevice: true
      )
      do {
        _ = try await fixture.builder.buildStub(fixture.request)
        XCTFail("Expected invalidVolumeGroupState when target VG binds wrong device")
      } catch let error as AppleStubBuilderError {
        guard case .invalidVolumeGroupState = error else {
          XCTFail("Expected invalidVolumeGroupState, got \(error)")
          return
        }
      }
    }

    func testBuildStubRejectsTargetVolumeGroupWithMalformedExtraMember() async throws {
      let malformedMembers: [[String: Any]] = [
        [
          "Role": "Update",
          "DiskUUID": "44444444-5555-4555-8555-000000000005",
        ],
        [
          "DeviceIdentifier": "",
          "Role": "Update",
        ],
      ]
      for extraMember in malformedMembers {
        let fixture = try makeStubTestFixture(
          host: m1ProHost,
          extraTargetVGMember: extraMember
        )
        do {
          _ = try await fixture.builder.buildStub(fixture.request)
          XCTFail("Expected invalidVolumeGroupState when target VG has a malformed 3rd member")
        } catch let error as AppleStubBuilderError {
          guard case .invalidVolumeGroupState = error else {
            XCTFail("Expected invalidVolumeGroupState, got \(error)")
            return
          }
        }
      }
    }

    func testAdminUserRecoveryInfoValidationRefusesMissingFields() throws {
      let emptyDict = try PropertyListSerialization.data(
        fromPropertyList: [String: Any](),
        format: .xml,
        options: 0
      )
      XCTAssertThrowsError(try AppleStubBuilder.parseAndValidateAdminUserRecoveryInfo(emptyDict))

      let missingUID = try PropertyListSerialization.data(
        fromPropertyList: ["maralc": ["RealName": "Marcelo"]],
        format: .xml,
        options: 0
      )
      XCTAssertThrowsError(try AppleStubBuilder.parseAndValidateAdminUserRecoveryInfo(missingUID))

      let missingRealName = try PropertyListSerialization.data(
        fromPropertyList: ["maralc": ["GeneratedUID": "11111111-1111-4111-8111-111111111111"]],
        format: .xml,
        options: 0
      )
      XCTAssertThrowsError(
        try AppleStubBuilder.parseAndValidateAdminUserRecoveryInfo(missingRealName)
      )

      let validPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "maralc": [
            "GeneratedUID": "11111111-1111-4111-8111-111111111111",
            "RealName": "Marcelo Alcantara",
          ]
        ],
        format: .xml,
        options: 0
      )
      let parsed = try AppleStubBuilder.parseAndValidateAdminUserRecoveryInfo(validPlist)
      XCTAssertEqual(
        parsed["maralc"],
        StubAdminUserRecord(
          uid: "11111111-1111-4111-8111-111111111111",
          realName: "Marcelo Alcantara"
        )
      )
    }

    func testBuildStubRefusesMissingAdminUserRecoveryInfoFieldsBeforeMutating() async throws {
      let brokenPlist = try PropertyListSerialization.data(
        fromPropertyList: ["maralc": ["RealName": "No UID"]],
        format: .xml,
        options: 0
      )
      let fixture = try makeStubTestFixture(
        host: m1ProHost,
        overrideSourceAdminPlist: brokenPlist
      )
      do {
        _ = try await fixture.builder.buildStub(fixture.request)
        XCTFail("Expected invalidAdminUserRecoveryInfo")
      } catch let error as AppleStubBuilderError {
        guard case .invalidAdminUserRecoveryInfo = error else {
          XCTFail("Expected invalidAdminUserRecoveryInfo, got \(error)")
          return
        }
      }
      XCTAssertTrue(fixture.diskRunner.recordedActions.isEmpty)
    }

    // MARK: - 4. BuildManifest Selection, RestoreBundlePath & Apple CDN URL Tests

    func testBuildManifestIdentitySelectionFilteredManifestAndDefaultRestoreBundlePath() throws {
      let archive = try makeMockIPSWArchive(
        includeRestoreBundlePathInBootcaches: false,
        aeaEncryptedRecovery: false
      )

      let selectedM1 = try AppleStubBuilder.selectBuildIdentity(from: archive, host: m1ProHost)
      XCTAssertEqual(selectedM1.buildNumber, "25G83")
      XCTAssertEqual(selectedM1.deviceClass, "j314sap")
      XCTAssertEqual(selectedM1.boardID, "0x06")
      XCTAssertEqual(selectedM1.chipID, "0x6000")
      XCTAssertEqual(selectedM1.restoreBundlePath, "./Restore")

      // Filtered BuildManifest.plist must contain ONLY the matched identity.
      let filteredPlist = try XCTUnwrap(
        try PropertyListSerialization.propertyList(
          from: selectedM1.filteredBuildManifestPlistData,
          options: [],
          format: nil
        ) as? [String: Any]
      )
      let filteredIdentities = try XCTUnwrap(filteredPlist["BuildIdentities"] as? [[String: Any]])
      XCTAssertEqual(filteredIdentities.count, 1)
      let info = try XCTUnwrap(filteredIdentities[0]["Info"] as? [String: Any])
      XCTAssertEqual(info["DeviceClass"] as? String, "j314sap")

      // Selecting Neo matches the j700ap identity cleanly.
      let selectedNeo = try AppleStubBuilder.selectBuildIdentity(from: archive, host: neoHost)
      XCTAssertEqual(selectedNeo.deviceClass, "j700ap")
      XCTAssertEqual(selectedNeo.boardID, "0x18")
      XCTAssertEqual(selectedNeo.chipID, "0x8140")

      // Unknown host board fails closed.
      let unknownHost = StubHostIdentity(
        deviceIdentifier: "apple,j999",
        deviceClass: "j999ap",
        boardID: 0x99,
        chipID: 0x9999
      )
      XCTAssertThrowsError(
        try AppleStubBuilder.selectBuildIdentity(from: archive, host: unknownHost)
      ) {
        error in
        guard case .buildIdentityNotFound = error as? AppleStubBuilderError else {
          XCTFail("Expected buildIdentityNotFound, got \(error)")
          return
        }
      }
    }

    func testBuildManifestIdentitySelectionCoversM1ThroughM4AndNeo() throws {
      let hosts: [(StubHostIdentity, String, String)] = [
        (m1ProHost, "0x06", "0x6000"),
        (
          StubHostIdentity(
            deviceIdentifier: "apple,j416c",
            deviceClass: "j416cap",
            boardID: 0x0E,
            chipID: 0x6021
          ),
          "0x0e",
          "0x6021"
        ),
        (
          StubHostIdentity(
            deviceIdentifier: "apple,j516c",
            deviceClass: "j516cap",
            boardID: 0x06,
            chipID: 0x6031
          ),
          "0x06",
          "0x6031"
        ),
        (
          StubHostIdentity(
            deviceIdentifier: "apple,j616c",
            deviceClass: "j616cap",
            boardID: 0x06,
            chipID: 0x6041
          ),
          "0x06",
          "0x6041"
        ),
        (neoHost, "0x18", "0x8140"),
      ]
      let identities: [[String: Any]] = hosts.map { host, boardHex, chipHex in
        [
          "ApBoardID": boardHex,
          "ApChipID": chipHex,
          "Info": [
            "BuildNumber": "25G83",
            "DeviceClass": host.deviceClass,
            "RestoreBehavior": "Erase",
            "Variant": "macOS Customer",
          ],
          "Manifest": [
            "BaseSystem": ["Info": ["Path": "094-00001.dmg"]],
            "KernelCache": ["Info": ["Path": "kernelcache.\(host.deviceClass)"]],
          ],
        ]
      }
      let manifestData = try PropertyListSerialization.data(
        fromPropertyList: ["ProductVersion": "26.6.2", "BuildIdentities": identities],
        format: .xml,
        options: 0
      )
      let bootcaches = try PropertyListSerialization.data(
        fromPropertyList: ["bless2": ["RestoreBundlePath": "./Restore"]],
        format: .xml,
        options: 0
      )
      let archive = InMemoryStubIPSWArchive(
        isOTA: false,
        files: [
          "BuildManifest.plist": manifestData,
          "usr/standalone/bootcaches.plist": bootcaches,
          "094-00001.dmg": Self.makeFakeUDIFDMG(size: 4096),
        ]
      )

      for (host, expectedBoard, expectedChip) in hosts {
        let selected = try AppleStubBuilder.selectBuildIdentity(from: archive, host: host)
        XCTAssertEqual(selected.deviceClass, host.deviceClass)
        XCTAssertEqual(selected.boardID.lowercased(), expectedBoard.lowercased())
        XCTAssertEqual(selected.chipID.lowercased(), expectedChip.lowercased())
      }
    }

    func testRestoreBundlePathConfinementRejectsTraversalAndSymlinks() throws {
      let pbVGID = tempRoot.appendingPathComponent("pb-vgid", isDirectory: true)
      try FileManager.default.createDirectory(at: pbVGID, withIntermediateDirectories: true)

      for badPath in [
        "",
        ".",
        "./",
        "/etc/passwd",
        "../escape",
        "Restore/../../escape",
        "Restore\\Sub",
        "Restore\nEvil",
      ] {
        XCTAssertThrowsError(
          try AppleStubBuilder.validateRestoreBundlePath(
            prebootVolumeGroupRoot: pbVGID,
            rawPath: badPath,
            requireExists: false
          ),
          "Expected rejection for \(badPath)"
        ) { error in
          guard case .unsafeRestoreBundlePath = error as? AppleStubBuilderError else {
            XCTFail("Expected unsafeRestoreBundlePath for \(badPath), got \(error)")
            return
          }
        }
      }

      // Symlink inside pb_vgid must be rejected via O_NOFOLLOW.
      let outsideDir = tempRoot.appendingPathComponent("outside", isDirectory: true)
      try FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
      let symlinkRestore = pbVGID.appendingPathComponent("Restore", isDirectory: false)
      try FileManager.default.createSymbolicLink(at: symlinkRestore, withDestinationURL: outsideDir)

      XCTAssertThrowsError(
        try AppleStubBuilder.validateRestoreBundlePath(
          prebootVolumeGroupRoot: pbVGID,
          rawPath: "./Restore",
          requireExists: false
        )
      ) { error in
        guard case .unsafeRestoreBundlePath = error as? AppleStubBuilderError else {
          XCTFail("Expected unsafeRestoreBundlePath for symlinked Restore, got \(error)")
          return
        }
      }

      // Valid confined directory succeeds.
      let validDir = pbVGID.appendingPathComponent("ValidRestore", isDirectory: true)
      try FileManager.default.createDirectory(at: validDir, withIntermediateDirectories: true)
      let resolved = try AppleStubBuilder.validateRestoreBundlePath(
        prebootVolumeGroupRoot: pbVGID,
        rawPath: "./ValidRestore",
        requireExists: true
      )
      XCTAssertEqual(resolved.standardizedFileURL, validDir.standardizedFileURL)
    }

    func testAppleCDNURLAllowlistValidation() throws {
      let validIPSW = try XCTUnwrap(
        URL(
          string:
            "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-75212/UniversalMac_26.6.2_25G83_Restore.ipsw"
        )
      )
      XCTAssertNoThrow(try StubIPSWURLValidator.validateRemoteURL(validIPSW))

      let validOTA = try XCTUnwrap(
        URL(string: "https://updates.cdn-apple.com/2026SummerFCS/ota/ota-update.zip")
      )
      XCTAssertNoThrow(try StubIPSWURLValidator.validateRemoteURL(validOTA))

      let rejected = [
        "http://updates.cdn-apple.com/Restore.ipsw",
        "https://evil.example.com/Restore.ipsw",
        "https://updates.cdn-apple.com.evil.com/Restore.ipsw",
        "https://updates.cdn-apple.com:8443/Restore.ipsw",
        "https://updates.cdn-apple.com:443/Restore.ipsw",
        "https://user:pass@updates.cdn-apple.com/Restore.ipsw",
        "https://updates.cdn-apple.com/Restore.ipsw?token=abc",
        "https://updates.cdn-apple.com/Restore.ipsw#frag",
        "https://updates.cdn-apple.com/%2e%2e/Restore.ipsw",
        "https://updates.cdn-apple.com/a/../Restore.ipsw",
        "https://updates.cdn-apple.com/Restore.dmg",
      ]
      for raw in rejected {
        let url = try XCTUnwrap(URL(string: raw))
        XCTAssertThrowsError(
          try StubIPSWURLValidator.validateRemoteURL(url),
          "Expected disallowed URL: \(raw)"
        ) { error in
          guard case .disallowedIPSWURL = error as? AppleStubBuilderError else {
            XCTFail("Expected disallowedIPSWURL for \(raw), got \(error)")
            return
          }
        }
      }
    }

    func testLocalPinnedIPSWStagingAndRealZIPArchiveParsing() throws {
      let privateDir = tempRoot.appendingPathComponent("private-ipsw", isDirectory: true)
      let stageDir = tempRoot.appendingPathComponent("stage-ipsw", isDirectory: true)
      try FileManager.default.createDirectory(at: privateDir, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: stageDir, withIntermediateDirectories: true)
      XCTAssertEqual(chmod(privateDir.path, 0o700), 0)
      XCTAssertEqual(chmod(stageDir.path, 0o700), 0)

      let storedPayload = Data("Hello Stored IPSW Entry!".utf8)
      let deflatedPayload = Data(
        String(repeating: "Deflated Apple BuildManifest payload line\n", count: 100).utf8
      )
      let zipBytes = try Self.makeZIPArchive([
        ("stored.txt", storedPayload, false),
        ("deflated.txt", deflatedPayload, true),
      ])
      let ipswURL = privateDir.appendingPathComponent("UniversalMac_Restore.ipsw")
      try zipBytes.write(to: ipswURL)
      XCTAssertEqual(chmod(ipswURL.path, 0o600), 0)

      let digest = SHA256Digest(hashing: zipBytes)
      let fetcher = LiveStubIPSWFetcher()
      let archive = try fetcher.openArchive(
        source: .localPinned(version: "26.6.2", url: ipswURL, expectedSHA256: digest),
        stagingDirectory: stageDir
      )
      XCTAssertFalse(archive.isOTA)
      XCTAssertEqual(try archive.listEntryPaths(), ["stored.txt", "deflated.txt"])
      XCTAssertEqual(try archive.readEntry(at: "stored.txt"), storedPayload)
      XCTAssertEqual(try archive.readEntry(at: "deflated.txt"), deflatedPayload)

      // Digest mismatch must fail closed.
      let wrongDigest = SHA256Digest(hashing: Data("different".utf8))
      XCTAssertThrowsError(
        try fetcher.openArchive(
          source: .localPinned(version: "26.6.2", url: ipswURL, expectedSHA256: wrongDigest),
          stagingDirectory: stageDir
        )
      ) { error in
        guard case .ipswDigestMismatch = error as? AppleStubBuilderError else {
          XCTFail("Expected ipswDigestMismatch, got \(error)")
          return
        }
      }

      // World-readable 0644 local IPSW must fail closed.
      XCTAssertEqual(chmod(ipswURL.path, 0o644), 0)
      XCTAssertThrowsError(
        try fetcher.openArchive(
          source: .localPinned(version: "26.6.2", url: ipswURL, expectedSHA256: digest),
          stagingDirectory: stageDir
        )
      ) { error in
        guard case .unsafeLocalIPSW = error as? AppleStubBuilderError else {
          XCTFail("Expected unsafeLocalIPSW for 0644 file, got \(error)")
          return
        }
      }
    }

    func testAppleCDNRangeArchiveRetriesTransientErrorsAndCutoffBodiesWithoutDuplicateWrites()
      throws
    {
      // 192 KiB stored member (3 x 64 KiB ranges) with unique byte patterns per chunk.
      var payload = Data(capacity: 3 * 65_536)
      for index in 0..<(3 * 65_536) {
        payload.append(UInt8((index &* 31 &+ (index >> 8)) & 0xFF))
      }
      let zipBytes = try Self.makeZIPArchive([("ExclaveOS.dmg.aea", payload, false)])
      let url = try XCTUnwrap(
        URL(string: "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/000-00001/Test.ipsw")
      )

      final class ScriptState: @unchecked Sendable {
        private let lock = NSLock()
        var headAttempts = 0
        var rangeAttemptsByHeader: [String: Int] = [:]
        var sleepDelays: [UInt64] = []

        func nextHead() -> Int {
          lock.withLock {
            headAttempts += 1
            return headAttempts
          }
        }

        func nextRange(_ header: String) -> Int {
          lock.withLock {
            let n = (rangeAttemptsByHeader[header] ?? 0) + 1
            rangeAttemptsByHeader[header] = n
            return n
          }
        }

        func recordSleep(_ ns: UInt64) {
          lock.withLock { sleepDelays.append(ns) }
        }
      }

      let state = ScriptState()
      // Data offset of the first stored member in `makeZIPArchive`: 30 + len("ExclaveOS.dmg.aea").
      let chunk2Start = 30 + "ExclaveOS.dmg.aea".utf8.count + 65_536
      let chunk2Range = "bytes=\(chunk2Start)-\(chunk2Start + 65_536 - 1)"
      let chunk3Start = chunk2Start + 65_536
      let chunk3Range = "bytes=\(chunk3Start)-\(chunk3Start + 65_536 - 1)"

      // Default retry budget matches legacy Python (~55 s across 10 attempts).
      XCTAssertEqual(AppleCDNRangeIPSWArchive.defaultMaxAttempts, 10)
      XCTAssertEqual(
        AppleCDNRangeIPSWArchive.retryDelaysNanoseconds.reduce(0, +),
        55_500_000_000
      )

      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          let attempt = state.nextHead()
          if attempt == 1 {
            return .error(URLError(.dnsLookupFailed))
          }
          if attempt == 2 {
            return .http(url: url, statusCode: 503, headers: [:], body: Data())
          }
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        let attempt = state.nextRange(rangeHeader)
        let slice = zipBytes.subdata(in: start..<(end + 1))
        let headers = [
          "Content-Range": "bytes \(start)-\(end)/\(zipBytes.count)",
          "Content-Length": String(slice.count),
        ]
        if rangeHeader == chunk2Range {
          switch attempt {
          case 1:
            return .error(URLError(.networkConnectionLost))
          case 2:
            return .http(url: url, statusCode: 408, headers: [:], body: Data())
          case 3:
            // Cut-off body: valid 206 + Content-Range + Content-Length, truncated payload.
            return .http(
              url: url,
              statusCode: 206,
              headers: headers,
              body: slice.prefix(slice.count / 2)
            )
          default:
            return .http(url: url, statusCode: 206, headers: headers, body: slice)
          }
        }
        if rangeHeader == chunk3Range && attempt == 1 {
          return .error(URLError(.cannotFindHost))
        }
        if rangeHeader == chunk3Range && attempt == 2 {
          return .http(url: url, statusCode: 429, headers: [:], body: Data())
        }
        return .http(url: url, statusCode: 206, headers: headers, body: slice)
      }
      defer { MockAppleCDNURLProtocol.reset() }

      let config = URLSessionConfiguration.ephemeral
      config.protocolClasses = [MockAppleCDNURLProtocol.self]
      let archive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 4,
        retrySleep: { state.recordSleep($0) }
      )

      let outputURL = tempRoot.appendingPathComponent(
        "streamed-exclave.dmg.aea", isDirectory: false)
      try StubFilesystemGuard.atomicWriteStream(to: outputURL, mode: 0o600) { fd in
        try archive.streamEntry(at: "ExclaveOS.dmg.aea", chunkSize: 65_536) { chunk in
          try StubFilesystemGuard.writeAll(fd: fd, data: chunk, operation: "write(test)")
        }
      }

      let written = try Data(contentsOf: outputURL)
      XCTAssertEqual(written.count, payload.count, "Retry must never write duplicate bytes")
      XCTAssertEqual(written, payload)
      XCTAssertEqual(
        state.sleepDelays,
        [
          500_000_000, 1_000_000_000,
          500_000_000, 1_000_000_000, 2_000_000_000,
          500_000_000, 1_000_000_000,
        ]
      )

      // Persistent 503 exhausts exactly maxAttempts (4 tries, 3 sleeps) and fails.
      let exhaustState = ScriptState()
      MockAppleCDNURLProtocol.install { _ in
        _ = exhaustState.nextHead()
        return .http(url: url, statusCode: 503, headers: [:], body: Data())
      }
      XCTAssertThrowsError(
        try AppleCDNRangeIPSWArchive(
          url: url,
          isOTA: false,
          sessionConfiguration: config,
          maxAttempts: 4,
          retrySleep: { exhaustState.recordSleep($0) }
        )
      ) { error in
        let text = String(describing: error)
        XCTAssertTrue(text.contains("4 attempts"), "Expected attempt count in error, got \(text)")
        XCTAssertTrue(text.contains("3 retries"), "Expected retry count in error, got \(text)")
        XCTAssertTrue(text.contains("HTTP 503"), "Expected HTTP 503 in error, got \(text)")
      }
      XCTAssertEqual(exhaustState.headAttempts, 4)
      XCTAssertEqual(exhaustState.sleepDelays, [500_000_000, 1_000_000_000, 2_000_000_000])

      // Cancellation during the retry wait aborts immediately after attempt 1.
      let cancelState = ScriptState()
      MockAppleCDNURLProtocol.install { _ in
        _ = cancelState.nextHead()
        return .http(url: url, statusCode: 503, headers: [:], body: Data())
      }
      XCTAssertThrowsError(
        try AppleCDNRangeIPSWArchive(
          url: url,
          isOTA: false,
          sessionConfiguration: config,
          maxAttempts: 4,
          retrySleep: { _ in throw CancellationError() }
        )
      ) { error in
        XCTAssertTrue(error is CancellationError, "Expected CancellationError, got \(error)")
      }
      XCTAssertEqual(cancelState.headAttempts, 1)
    }

    func testAppleCDNRangeArchiveCancelsInFlightHTTPRequestAndRejectsPostCancel206() async throws {
      let payload = Data(repeating: 0xCD, count: 65_536)
      let zipBytes = try Self.makeZIPArchive([("ExclaveOS.dmg.aea", payload, false)])
      let url = try XCTUnwrap(
        URL(string: "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/000-00001/Test.ipsw")
      )
      let config = URLSessionConfiguration.ephemeral
      config.protocolClasses = [MockAppleCDNURLProtocol.self]
      defer { MockAppleCDNURLProtocol.reset() }

      final class CancelProbe: @unchecked Sendable {
        private let lock = NSLock()
        let started = DispatchSemaphore(value: 0)
        let stopped = DispatchSemaphore(value: 0)
        var wasStopped = false
        var cancelAction: (@Sendable () -> Void)?

        func markStarted() { started.signal() }
        func markStopped() {
          lock.withLock { wasStopped = true }
          stopped.signal()
        }
        func stoppedObserved() -> Bool { lock.withLock { wasStopped } }
        func setCancel(_ fn: @escaping @Sendable () -> Void) { lock.withLock { cancelAction = fn } }
        func triggerCancel() {
          let fn = lock.withLock { cancelAction }
          fn?()
        }
      }

      // 1. Task cancellation while a URLSessionDataTask is in flight on an
      //    already-open archive cancels the active task directly via
      //    task.cancel() (not via init()'s session.invalidateAndCancel()) and
      //    throws CancellationError promptly without waiting for URLSession's
      //    request/resource timeout.
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        let slice = zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let openArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 4
      )
      let hangProbe = CancelProbe()
      MockAppleCDNURLProtocol.install { _ in
        .hang(
          onStart: { hangProbe.markStarted() },
          onStop: { hangProbe.markStopped() }
        )
      }
      let inFlightTask = Task.detached {
        try openArchive.streamEntry(at: "ExclaveOS.dmg.aea", chunkSize: 65_536) { _ in }
      }
      XCTAssertEqual(
        hangProbe.started.wait(timeout: .now() + .seconds(5)),
        .success,
        "In-flight range GET request should start"
      )
      inFlightTask.cancel()
      do {
        try await inFlightTask.value
        XCTFail("Expected CancellationError when cancelled during in-flight HTTP request")
      } catch is CancellationError {
        // Expected
      } catch {
        XCTFail("Expected CancellationError, got \(error)")
      }
      // Keep `openArchive` (and its URLSession) alive across the stopLoading()
      // assertion so only `task.cancel()` in performSingleSynchronousAttempt
      // can satisfy it.
      withExtendedLifetime(openArchive) {
        XCTAssertEqual(
          hangProbe.stopped.wait(timeout: .now() + .seconds(2)),
          .success,
          "Active URLSessionDataTask must be cancelled via task.cancel() -> stopLoading()"
        )
        XCTAssertTrue(hangProbe.stoppedObserved())
      }

      // 2. If the task is cancelled just as an HTTP 206 range response completes
      //    cleanly, performSynchronousRequest must still throw CancellationError.
      let raceProbe = CancelProbe()
      let raceReady = DispatchSemaphore(value: 0)
      let memberStart = 30 + "ExclaveOS.dmg.aea".utf8.count
      let memberRange = "bytes=\(memberStart)-\(memberStart + payload.count - 1)"
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if rangeHeader == memberRange {
          _ = raceReady.wait(timeout: .now() + .seconds(5))
          raceProbe.triggerCancel()
        }
        let slice = zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let archive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 4
      )
      let raceTask = Task.detached {
        try archive.streamEntry(at: "ExclaveOS.dmg.aea", chunkSize: 65_536) { _ in }
      }
      raceProbe.setCancel { raceTask.cancel() }
      raceReady.signal()
      do {
        try await raceTask.value
        XCTFail("Expected CancellationError when HTTP 206 completes after task cancellation")
      } catch is CancellationError {
        // Expected
      } catch {
        XCTFail("Expected CancellationError, got \(error)")
      }
    }

    func testBuildStubStopsBeforePhaseDAPFSMutationWhenCancelledDuringIPSWRead() async throws {
      final class TaskCanceller: @unchecked Sendable {
        private let lock = NSLock()
        private var action: (@Sendable () -> Void)?
        func set(_ fn: @escaping @Sendable () -> Void) { lock.withLock { action = fn } }
        func cancel() {
          let fn = lock.withLock { action }
          fn?()
        }
      }

      let canceller = TaskCanceller()
      let ready = DispatchSemaphore(value: 0)
      let fixture = try makeStubTestFixture(
        host: m1ProHost,
        onReadIPSWEntry: { path in
          if path == "BuildManifest.plist" {
            _ = ready.wait(timeout: .now() + .seconds(5))
            canceller.cancel()
          }
        }
      )
      let builder = fixture.builder
      let request = fixture.request
      let buildTask = Task {
        try await builder.buildStub(request)
      }
      canceller.set { buildTask.cancel() }
      ready.signal()

      do {
        _ = try await buildTask.value
        XCTFail("Expected CancellationError before Phase D APFS mutation")
      } catch is CancellationError {
        // Expected
      } catch {
        XCTFail("Expected CancellationError, got \(error)")
      }
      XCTAssertTrue(
        fixture.diskRunner.recordedActions.isEmpty,
        "Cancelled buildStub must not execute Phase D APFS mutations: \(fixture.diskRunner.recordedActions)"
      )
    }

    func testAppleCDNRangeArchiveNeverRetriesNonTransientHostCertCancel4xxSizeOrHashErrors() throws
    {
      let payload = Data(repeating: 0xAB, count: 65_536)
      let zipBytes = try Self.makeZIPArchive([("ExclaveOS.dmg.aea", payload, false)])
      let url = try XCTUnwrap(
        URL(string: "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/000-00001/Test.ipsw")
      )
      let badHostURL = try XCTUnwrap(URL(string: "https://untrusted.example/Test.ipsw"))
      let config = URLSessionConfiguration.ephemeral
      config.protocolClasses = [MockAppleCDNURLProtocol.self]

      final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        var requests = 0
        var sleeps = 0
        func incRequests() { lock.withLock { requests += 1 } }
        func incSleeps() { lock.withLock { sleeps += 1 } }
      }

      // 1. Non-retryable HEAD failures: 404, 403, badURL, certificate, cancel, disallowed host.
      let headCases: [(String, MockAppleCDNURLProtocol.Response)] = [
        ("HTTP 404", .http(url: url, statusCode: 404, headers: [:], body: Data())),
        ("HTTP 403", .http(url: url, statusCode: 403, headers: [:], body: Data())),
        ("badURL", .error(URLError(.badURL))),
        ("serverCertificateUntrusted", .error(URLError(.serverCertificateUntrusted))),
        ("cancelled", .error(URLError(.cancelled))),
        (
          "disallowed final host",
          .http(
            url: badHostURL,
            statusCode: 200,
            headers: ["Content-Length": String(zipBytes.count)],
            body: Data()
          )
        ),
      ]
      for (label, scripted) in headCases {
        let counter = Counter()
        MockAppleCDNURLProtocol.install { _ in
          counter.incRequests()
          return scripted
        }
        XCTAssertThrowsError(
          try AppleCDNRangeIPSWArchive(
            url: url,
            isOTA: false,
            sessionConfiguration: config,
            maxAttempts: 4,
            retrySleep: { _ in counter.incSleeps() }
          ),
          "Expected failure for \(label)"
        )
        XCTAssertEqual(counter.requests, 1, "\(label) must not retry")
        XCTAssertEqual(counter.sleeps, 0, "\(label) must not sleep")
      }

      // 2. Pinned size mismatch -> 1 HEAD, 0 retries.
      let pinCounter = Counter()
      MockAppleCDNURLProtocol.install { _ in
        pinCounter.incRequests()
        return .http(
          url: url,
          statusCode: 200,
          headers: ["Content-Length": String(zipBytes.count)],
          body: Data()
        )
      }
      let wrongPin = FirmwarePin(
        build: "26B123",
        sourceBytes: UInt64(zipBytes.count + 1),
        manifestSHA256: "sha256:" + String(repeating: "a", count: 64)
      )
      XCTAssertThrowsError(
        try AppleCDNRangeIPSWArchive(
          url: url,
          isOTA: false,
          expectedPin: wrongPin,
          sessionConfiguration: config,
          maxAttempts: 4,
          retrySleep: { _ in pinCounter.incSleeps() }
        )
      )
      XCTAssertEqual(pinCounter.requests, 1)
      XCTAssertEqual(pinCounter.sleeps, 0)

      // 3. Range header/size mismatch (wrong Content-Range / wrong Content-Length) and
      //    CRC32 hash mismatch inside streamEntry -> never retried.
      let dataOffset = 30 + "ExclaveOS.dmg.aea".utf8.count
      let dataRange = "bytes=\(dataOffset)-\(dataOffset + payload.count - 1)"
      for mode in ["wrongRange", "wrongLength", "corruptCRC"] {
        let counter = Counter()
        MockAppleCDNURLProtocol.install { request in
          if request.httpMethod == "HEAD" {
            return .http(
              url: url,
              statusCode: 200,
              headers: ["Content-Length": String(zipBytes.count)],
              body: Data()
            )
          }
          guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
            let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
          else {
            return .http(url: url, statusCode: 400, headers: [:], body: Data())
          }
          let slice = zipBytes.subdata(in: start..<(end + 1))
          if rangeHeader == dataRange {
            counter.incRequests()
            switch mode {
            case "wrongRange":
              return .http(
                url: url,
                statusCode: 206,
                headers: [
                  "Content-Range": "bytes 0-\(slice.count - 1)/\(zipBytes.count)",
                  "Content-Length": String(slice.count),
                ],
                body: slice
              )
            case "wrongLength":
              return .http(
                url: url,
                statusCode: 206,
                headers: [
                  "Content-Range": "bytes \(start)-\(end)/\(zipBytes.count)",
                  "Content-Length": String(slice.count + 1),
                ],
                body: slice
              )
            default:
              var corrupted = slice
              corrupted[0] ^= 0xFF
              return .http(
                url: url,
                statusCode: 206,
                headers: [
                  "Content-Range": "bytes \(start)-\(end)/\(zipBytes.count)",
                  "Content-Length": String(corrupted.count),
                ],
                body: corrupted
              )
            }
          }
          return .http(
            url: url,
            statusCode: 206,
            headers: [
              "Content-Range": "bytes \(start)-\(end)/\(zipBytes.count)",
              "Content-Length": String(slice.count),
            ],
            body: slice
          )
        }
        let archive = try AppleCDNRangeIPSWArchive(
          url: url,
          isOTA: false,
          sessionConfiguration: config,
          maxAttempts: 4,
          retrySleep: { _ in counter.incSleeps() }
        )
        XCTAssertThrowsError(
          try archive.streamEntry(at: "ExclaveOS.dmg.aea", chunkSize: 65_536) { _ in },
          "Expected failure for \(mode)"
        )
        XCTAssertEqual(counter.requests, 1, "\(mode) must not retry")
        XCTAssertEqual(counter.sleeps, 0, "\(mode) must not sleep")
      }
      MockAppleCDNURLProtocol.reset()
    }

    func testAppleCDNRangeArchiveEnforcesWholeDownloadRetryCountAndTimeBudgetWithFakeClock() throws
    {
      let chunkSize = 65_536
      let url = try XCTUnwrap(
        URL(string: "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/000-00001/Test.ipsw")
      )
      let config = URLSessionConfiguration.ephemeral
      config.protocolClasses = [MockAppleCDNURLProtocol.self]
      let memberName = "ExclaveOS.dmg.aea"
      let dataOffset = 30 + memberName.utf8.count

      func makeFixture(rangeCount: Int) throws -> (payload: Data, zipBytes: Data, ranges: [String])
      {
        var payload = Data(capacity: rangeCount * chunkSize)
        for index in 0..<(rangeCount * chunkSize) {
          payload.append(UInt8((index &* 17 &+ (index >> 7)) & 0xFF))
        }
        let zipBytes = try Self.makeZIPArchive([(memberName, payload, false)])
        let ranges = (0..<rangeCount).map { idx in
          let start = dataOffset + idx * chunkSize
          return "bytes=\(start)-\(start + chunkSize - 1)"
        }
        return (payload, zipBytes, ranges)
      }

      final class FakeClockAndState: @unchecked Sendable {
        private let lock = NSLock()
        var nowNanoseconds: UInt64 = 1_000_000_000
        var attemptsByRange: [String: Int] = [:]
        var sleepCount = 0

        func now() -> UInt64 {
          lock.withLock { nowNanoseconds }
        }

        func advance(by ns: UInt64) {
          lock.withLock { nowNanoseconds += ns }
        }

        func nextAttempt(for range: String) -> Int {
          lock.withLock {
            let n = (attemptsByRange[range] ?? 0) + 1
            attemptsByRange[range] = n
            return n
          }
        }

        func recordSleep(_ ns: UInt64) {
          lock.withLock {
            sleepCount += 1
            nowNanoseconds += ns
          }
        }

        func totalSleeps() -> Int {
          lock.withLock { sleepCount }
        }
      }

      defer { MockAppleCDNURLProtocol.reset() }

      // Default whole-download and per-stretch caps match documented limits.
      XCTAssertEqual(AppleCDNRangeIPSWArchive.defaultMaxTotalRetries, 200)
      XCTAssertEqual(
        AppleCDNRangeIPSWArchive.defaultMaxRetryStreakDurationNanoseconds,
        180_000_000_000
      )
      XCTAssertEqual(AppleCDNRangeIPSWArchive.defaultResetSuccessThreshold, 4)

      // 1. Four 45 s stalls, 50 good ranges apart (total 182 s > 180 s):
      //    each run of clean ranges resets the stretch budget so the download
      //    completes cleanly with all 4 stalls recovered.
      let fourStall = try makeFixture(rangeCount: 205)
      let stallRanges: Set<String> = [
        fourStall.ranges[0],
        fourStall.ranges[51],
        fourStall.ranges[102],
        fourStall.ranges[153],
      ]
      let fourStallState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(fourStall.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if stallRanges.contains(rangeHeader), fourStallState.nextAttempt(for: rangeHeader) == 1 {
          fourStallState.advance(by: 45_000_000_000)
          return .error(URLError(.timedOut))
        }
        let slice = fourStall.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(fourStall.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let fourStallArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 10,
        retrySleep: { fourStallState.recordSleep($0) },
        nowNanoseconds: { fourStallState.now() }
      )
      var fourStallCollected = Data()
      try fourStallArchive.streamEntry(at: memberName, chunkSize: chunkSize) { chunk in
        fourStallCollected.append(chunk)
      }
      XCTAssertEqual(fourStallCollected, fourStall.payload)
      XCTAssertEqual(fourStallState.totalSleeps(), 4)

      // 2a. Single 300 s timeout (> 180 s stretch cap) still gets at least one
      //     retry and completes when the retry succeeds.
      let small = try makeFixture(rangeCount: 10)
      let singleTimeoutState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(small.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if rangeHeader == small.ranges[0], singleTimeoutState.nextAttempt(for: rangeHeader) == 1 {
          singleTimeoutState.advance(by: 300_000_000_000)
          return .error(URLError(.timedOut))
        }
        let slice = small.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(small.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let singleTimeoutArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 10,
        retrySleep: { singleTimeoutState.recordSleep($0) },
        nowNanoseconds: { singleTimeoutState.now() }
      )
      var timeoutCollected = Data()
      try singleTimeoutArchive.streamEntry(at: memberName, chunkSize: chunkSize) { chunk in
        timeoutCollected.append(chunk)
      }
      XCTAssertEqual(timeoutCollected, small.payload)
      XCTAssertEqual(singleTimeoutState.totalSleeps(), 1)

      // 2b. Single 300 s timeout followed by another 45 s timeout stops after
      //     that 1 retry and reports the real retry count (1), real seconds
      //     (346 s), limit (180 s), and underlying error (-1001).
      let doubleTimeoutState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(small.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if rangeHeader == small.ranges[0] {
          let attempt = doubleTimeoutState.nextAttempt(for: rangeHeader)
          doubleTimeoutState.advance(by: attempt == 1 ? 300_000_000_000 : 45_000_000_000)
          return .error(URLError(.timedOut))
        }
        let slice = small.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(small.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let doubleTimeoutArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 10,
        retrySleep: { doubleTimeoutState.recordSleep($0) },
        nowNanoseconds: { doubleTimeoutState.now() }
      )
      XCTAssertThrowsError(
        try doubleTimeoutArchive.streamEntry(at: memberName, chunkSize: chunkSize) { _ in }
      ) { error in
        let text = String(describing: error)
        XCTAssertTrue(text.contains("1 retry"), "Expected 1 retry in error, got \(text)")
        XCTAssertTrue(text.contains("346 s"), "Expected 346 s in error, got \(text)")
        XCTAssertTrue(text.contains("limit 180 s"), "Expected 180 s limit in error, got \(text)")
        XCTAssertTrue(text.contains("-1001"), "Expected underlying URLError -1001, got \(text)")
      }
      XCTAssertEqual(doubleTimeoutState.totalSleeps(), 1)

      // 3. Dead connection: every attempt stalls 45 s and times out -> stops
      //    in bounded time after 3 retries (184 s spent, limit 180 s) before a
      //    4th sleep, reporting the real count, seconds, and underlying error.
      let deadState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(small.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if rangeHeader == small.ranges[0] {
          _ = deadState.nextAttempt(for: rangeHeader)
          deadState.advance(by: 45_000_000_000)
          return .error(URLError(.timedOut))
        }
        let slice = small.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(small.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let deadArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 10,
        retrySleep: { deadState.recordSleep($0) },
        nowNanoseconds: { deadState.now() }
      )
      XCTAssertThrowsError(
        try deadArchive.streamEntry(at: memberName, chunkSize: chunkSize) { _ in }
      ) { error in
        let text = String(describing: error)
        XCTAssertTrue(text.contains("3 retries"), "Expected 3 retries in error, got \(text)")
        XCTAssertTrue(text.contains("184 s"), "Expected 184 s in error, got \(text)")
        XCTAssertTrue(text.contains("limit 180 s"), "Expected 180 s limit in error, got \(text)")
        XCTAssertTrue(text.contains("-1001"), "Expected underlying URLError -1001, got \(text)")
      }
      XCTAssertEqual(deadState.totalSleeps(), 3)

      // 4a. Alternating good/bad ranges (slow bad ranges): every even range
      //     stalls 45 s with HTTP 503 before recovering; every odd range is
      //     clean. Single good ranges (< 4) never reset the stretch timer, so
      //     the download stops in bounded time after 3 retries (182 s).
      let alternating = try makeFixture(rangeCount: 20)
      let alternatingBadRanges = Set(
        alternating.ranges.enumerated().compactMap {
          $0.offset.isMultiple(of: 2) ? $0.element : nil
        }
      )
      let slowAltState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(alternating.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if alternatingBadRanges.contains(rangeHeader),
          slowAltState.nextAttempt(for: rangeHeader) == 1
        {
          slowAltState.advance(by: 45_000_000_000)
          return .http(url: url, statusCode: 503, headers: [:], body: Data())
        }
        let slice = alternating.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(alternating.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let slowAltArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 10,
        retrySleep: { slowAltState.recordSleep($0) },
        nowNanoseconds: { slowAltState.now() }
      )
      XCTAssertThrowsError(
        try slowAltArchive.streamEntry(at: memberName, chunkSize: chunkSize) { _ in }
      ) { error in
        let text = String(describing: error)
        XCTAssertTrue(text.contains("3 retries"), "Expected 3 retries in error, got \(text)")
        XCTAssertTrue(text.contains("182 s"), "Expected 182 s in error, got \(text)")
        XCTAssertTrue(text.contains("limit 180 s"), "Expected 180 s limit in error, got \(text)")
        XCTAssertTrue(text.contains("HTTP 503"), "Expected HTTP 503 in error, got \(text)")
      }
      XCTAssertEqual(slowAltState.totalSleeps(), 3)

      // 4b. Alternating good/bad ranges (fast 503 failures): overall
      //     maxTotalRetries cap still bounds the whole download.
      let fastAltState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(alternating.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if alternatingBadRanges.contains(rangeHeader),
          fastAltState.nextAttempt(for: rangeHeader) == 1
        {
          return .http(url: url, statusCode: 503, headers: [:], body: Data())
        }
        let slice = alternating.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(alternating.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let fastAltArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 4,
        maxTotalRetries: 4,
        retrySleep: { fastAltState.recordSleep($0) },
        nowNanoseconds: { fastAltState.now() }
      )
      XCTAssertThrowsError(
        try fastAltArchive.streamEntry(at: memberName, chunkSize: chunkSize) { _ in }
      ) { error in
        let text = String(describing: error)
        XCTAssertTrue(text.contains("4 retries"), "Expected 4 retries in error, got \(text)")
        XCTAssertTrue(text.contains("2 s"), "Expected 2 s in error, got \(text)")
        XCTAssertTrue(
          text.contains("limit 4 retries"),
          "Expected total retry limit in error, got \(text)"
        )
        XCTAssertTrue(text.contains("HTTP 503"), "Expected HTTP 503 in error, got \(text)")
      }
      XCTAssertEqual(fastAltState.totalSleeps(), 4)

      // 4c. Actual elapsed sleep (not just planned delay) is charged against the
      //     failure-stretch budget: if a 0.5 s planned sleep overruns to 185 s,
      //     the next failure stops immediately instead of sleeping again.
      let overrunState = FakeClockAndState()
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(small.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if rangeHeader == small.ranges[0] {
          _ = overrunState.nextAttempt(for: rangeHeader)
          return .http(url: url, statusCode: 503, headers: [:], body: Data())
        }
        let slice = small.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(small.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let overrunArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 10,
        retrySleep: { _ in overrunState.recordSleep(185_000_000_000) },
        nowNanoseconds: { overrunState.now() }
      )
      XCTAssertThrowsError(
        try overrunArchive.streamEntry(at: memberName, chunkSize: chunkSize) { _ in }
      ) { error in
        let text = String(describing: error)
        XCTAssertTrue(text.contains("1 retry"), "Expected 1 retry in error, got \(text)")
        XCTAssertTrue(text.contains("185 s"), "Expected actual overrun 185 s in error, got \(text)")
        XCTAssertTrue(text.contains("limit 180 s"), "Expected 180 s limit in error, got \(text)")
      }
      XCTAssertEqual(overrunState.totalSleeps(), 1)

      // 5. Healthy slow download does NOT consume retry time: 10 ranges each
      //    take 30 s of healthy transfer (300 s total > 100 s stretch budget),
      //    plus one quick transient 503 on the last range -> succeeds cleanly.
      let slowHealthyState = FakeClockAndState()
      let dataRanges = Set(small.ranges)
      let lastRange = small.ranges[small.ranges.count - 1]
      MockAppleCDNURLProtocol.install { request in
        if request.httpMethod == "HEAD" {
          return .http(
            url: url,
            statusCode: 200,
            headers: ["Content-Length": String(small.zipBytes.count)],
            body: Data()
          )
        }
        guard let rangeHeader = request.value(forHTTPHeaderField: "Range"),
          let (start, end) = MockAppleCDNURLProtocol.parseByteRange(rangeHeader)
        else {
          return .http(url: url, statusCode: 400, headers: [:], body: Data())
        }
        if rangeHeader == lastRange, slowHealthyState.nextAttempt(for: rangeHeader) == 1 {
          slowHealthyState.advance(by: 1_000_000_000)
          return .http(url: url, statusCode: 503, headers: [:], body: Data())
        }
        if dataRanges.contains(rangeHeader) {
          slowHealthyState.advance(by: 30_000_000_000)
        }
        let slice = small.zipBytes.subdata(in: start..<(end + 1))
        return .http(
          url: url,
          statusCode: 206,
          headers: [
            "Content-Range": "bytes \(start)-\(end)/\(small.zipBytes.count)",
            "Content-Length": String(slice.count),
          ],
          body: slice
        )
      }
      let slowHealthyArchive = try AppleCDNRangeIPSWArchive(
        url: url,
        isOTA: false,
        sessionConfiguration: config,
        maxAttempts: 4,
        maxTotalRetries: 40,
        maxRetryStreakDurationNanoseconds: 100_000_000_000,
        retrySleep: { slowHealthyState.recordSleep($0) },
        nowNanoseconds: { slowHealthyState.now() }
      )
      var collected = Data()
      try slowHealthyArchive.streamEntry(at: memberName, chunkSize: chunkSize) { chunk in
        collected.append(chunk)
      }
      XCTAssertEqual(collected, small.payload)
      XCTAssertEqual(slowHealthyState.totalSleeps(), 1)
    }

    func testZIP64ParsingAndOutOfBoundsOffsetRejection() throws {
      let payload = Data(String(repeating: "ZIP64-Omarchy-Entry\n", count: 120).utf8)
      let zip64Bytes = try Self.makeZIP64Archive([("manifest/test.plist", payload, true)])
      let zip64URL = tempRoot.appendingPathComponent("valid-zip64.ipsw", isDirectory: false)
      try zip64Bytes.write(to: zip64URL)

      let archive = try LocalZIPStubIPSWArchive(fileURL: zip64URL, isOTA: false)
      XCTAssertEqual(try archive.listEntryPaths(), ["manifest/test.plist"])
      XCTAssertEqual(try archive.readEntry(at: "manifest/test.plist"), payload)

      // Corrupt ZIP64 locator offset to UInt64.max - 10 to verify checked overflow
      // handling fails cleanly with .ipswArchiveError instead of trapping.
      var corrupt = zip64Bytes
      let locatorOffset = corrupt.count - 22 - 20
      let badOffset = (UInt64.max - 10).littleEndian
      withUnsafeBytes(of: badOffset) { raw in
        corrupt.replaceSubrange((locatorOffset + 8)..<(locatorOffset + 16), with: raw)
      }
      let corruptURL = tempRoot.appendingPathComponent("corrupt-zip64.ipsw", isDirectory: false)
      try corrupt.write(to: corruptURL)

      XCTAssertThrowsError(try LocalZIPStubIPSWArchive(fileURL: corruptURL, isOTA: false)) {
        error in
        guard case .ipswArchiveError = error as? AppleStubBuilderError else {
          XCTFail("Expected ipswArchiveError for overflowing zip64Offset, got \(error)")
          return
        }
      }
    }

    // MARK: - 5. hdiutil st_dev Ownership Verification Tests

    func testRecoveryRamdiskOwnershipNormalAttachAndDetach() throws {
      let mountCtrl = MockStubMountController()
      let parentURL = tempRoot.appendingPathComponent("ramdisk-parent", isDirectory: true)
      let mountPoint = parentURL.appendingPathComponent("recovery", isDirectory: true)
      let imageURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)

      mountCtrl.deviceIdentities[parentURL.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.onAttach = { mp in
        mountCtrl.deviceIdentities[mp.standardizedFileURL.path] = StubPathDeviceIdentity(
          deviceID: 200,
          isDirectory: true,
          isSymbolicLink: false
        )
      }

      let bodyRan = try StubRecoveryRamdiskSession.withAttachedImage(
        imageURL: imageURL,
        mountPoint: mountPoint,
        mountController: mountCtrl
      ) { mp in
        XCTAssertEqual(mp, mountPoint.standardizedFileURL)
        return true
      }

      XCTAssertTrue(bodyRan)
      XCTAssertEqual(mountCtrl.attachCalls.count, 1)
      XCTAssertEqual(mountCtrl.detachCalls.count, 1)
      XCTAssertEqual(mountCtrl.detachCalls[0].force, false)
    }

    func testRecoveryRamdiskOwnershipRefusesTamperedDeviceOrSymlinkOnNormalAndErrorCleanup() {
      let parentURL = tempRoot.appendingPathComponent("ramdisk-parent", isDirectory: true)
      let mountPoint = parentURL.appendingPathComponent("recovery", isDirectory: true)
      let imageURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)

      func runScenario(throwInBody: Bool, tamper: (MockStubMountController) -> Void) {
        let mountCtrl = MockStubMountController()
        mountCtrl.deviceIdentities[parentURL.standardizedFileURL.path] = StubPathDeviceIdentity(
          deviceID: 100,
          isDirectory: true,
          isSymbolicLink: false
        )
        mountCtrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
          deviceID: 100,
          isDirectory: true,
          isSymbolicLink: false
        )
        mountCtrl.onAttach = { mp in
          mountCtrl.deviceIdentities[mp.standardizedFileURL.path] = StubPathDeviceIdentity(
            deviceID: 200,
            isDirectory: true,
            isSymbolicLink: false
          )
        }

        XCTAssertThrowsError(
          try StubRecoveryRamdiskSession.withAttachedImage(
            imageURL: imageURL,
            mountPoint: mountPoint,
            mountController: mountCtrl
          ) { _ in
            tamper(mountCtrl)
            if throwInBody {
              throw AppleStubBuilderError.ioFailed(operation: "body", detail: "simulated")
            }
          }
        ) { error in
          guard case .ramdiskOwnershipViolation = error as? AppleStubBuilderError else {
            XCTFail("Expected ramdiskOwnershipViolation, got \(error)")
            return
          }
        }
        // Detach MUST NEVER be called when ownership verification fails!
        XCTAssertTrue(mountCtrl.detachCalls.isEmpty)
      }

      // 1. Mountpoint replaced with symlink: rejected identically on normal & error paths.
      for throwInBody in [false, true] {
        runScenario(throwInBody: throwInBody) { ctrl in
          ctrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
            deviceID: 200,
            isDirectory: false,
            isSymbolicLink: true
          )
        }
      }

      // 2. Mountpoint st_dev changed to an unowned device: rejected identically on normal & error paths.
      for throwInBody in [false, true] {
        runScenario(throwInBody: throwInBody) { ctrl in
          ctrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
            deviceID: 999,
            isDirectory: true,
            isSymbolicLink: false
          )
        }
      }
    }

    func testRecoveryRamdiskErrorCleanupDetachesOwnedMountWithForceFallback() {
      let mountCtrl = MockStubMountController()
      let parentURL = tempRoot.appendingPathComponent("ramdisk-parent", isDirectory: true)
      let mountPoint = parentURL.appendingPathComponent("recovery", isDirectory: true)
      let imageURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)

      mountCtrl.deviceIdentities[parentURL.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.onAttach = { mp in
        mountCtrl.deviceIdentities[mp.standardizedFileURL.path] = StubPathDeviceIdentity(
          deviceID: 200,
          isDirectory: true,
          isSymbolicLink: false
        )
      }
      mountCtrl.failNonForceDetach = true

      struct BodyFailure: Error, Equatable {}
      XCTAssertThrowsError(
        try StubRecoveryRamdiskSession.withAttachedImage(
          imageURL: imageURL,
          mountPoint: mountPoint,
          mountController: mountCtrl
        ) { _ in
          throw BodyFailure()
        }
      ) { error in
        XCTAssertEqual(error as? BodyFailure, BodyFailure())
      }

      // First attempted normal detach, then fell back to -force detach, both after verifying st_dev!
      XCTAssertEqual(mountCtrl.detachCalls.count, 2)
      XCTAssertEqual(mountCtrl.detachCalls[0].force, false)
      XCTAssertEqual(mountCtrl.detachCalls[1].force, true)
    }

    func testRecoveryRamdiskPostAttachSameDevReportsDeviceNodeAndRefusesDetach() {
      let mountCtrl = MockStubMountController()
      let parentURL = tempRoot.appendingPathComponent("ramdisk-parent-same", isDirectory: true)
      let mountPoint = parentURL.appendingPathComponent("recovery", isDirectory: true)
      let imageURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)

      mountCtrl.deviceIdentities[parentURL.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      // Simulate hdiutil returning success without establishing a distinct st_dev.
      mountCtrl.onAttach = nil

      XCTAssertThrowsError(
        try StubRecoveryRamdiskSession.withAttachedImage(
          imageURL: imageURL,
          mountPoint: mountPoint,
          mountController: mountCtrl
        ) { _ in
          XCTFail("body must not run when post-attach st_dev verification fails")
        }
      ) { error in
        guard case .ramdiskOwnershipViolation(let detail) = error as? AppleStubBuilderError else {
          XCTFail("Expected ramdiskOwnershipViolation, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("/dev/disk9s1"), "Expected device node in detail: \(detail)")
      }
      XCTAssertTrue(mountCtrl.detachCalls.isEmpty)
    }

    func testRecoveryRamdiskCleanupFailurePreservesBothBodyAndCleanupErrors() {
      let mountCtrl = MockStubMountController()
      let parentURL = tempRoot.appendingPathComponent("ramdisk-parent-fail", isDirectory: true)
      let mountPoint = parentURL.appendingPathComponent("recovery", isDirectory: true)
      let imageURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)

      mountCtrl.deviceIdentities[parentURL.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.onAttach = { mp in
        mountCtrl.deviceIdentities[mp.standardizedFileURL.path] = StubPathDeviceIdentity(
          deviceID: 200,
          isDirectory: true,
          isSymbolicLink: false
        )
      }
      mountCtrl.failNonForceDetach = true
      mountCtrl.failForceDetach = true

      struct BodyFailure: Error, CustomStringConvertible {
        var description: String { "simulated-body-failure" }
      }
      XCTAssertThrowsError(
        try StubRecoveryRamdiskSession.withAttachedImage(
          imageURL: imageURL,
          mountPoint: mountPoint,
          mountController: mountCtrl
        ) { _ in
          throw BodyFailure()
        }
      ) { error in
        guard
          case .ramdiskCleanupFailed(let bodyDesc, let cleanupDesc) =
            error as? AppleStubBuilderError
        else {
          XCTFail("Expected ramdiskCleanupFailed, got \(error)")
          return
        }
        XCTAssertTrue(bodyDesc.contains("simulated-body-failure"), "bodyDesc: \(bodyDesc)")
        XCTAssertTrue(cleanupDesc.contains("resource busy"), "cleanupDesc: \(cleanupDesc)")
      }
      XCTAssertEqual(mountCtrl.detachCalls.count, 2)
      XCTAssertEqual(mountCtrl.detachCalls[0].force, false)
      XCTAssertEqual(mountCtrl.detachCalls[1].force, true)
    }

    func testHdiutilAttachPlistParserAndPostAttachStatFailurePreservesDeviceNode() throws {
      let mountDir = tempRoot.appendingPathComponent("hdiutil-recovery-mp", isDirectory: true)
      try FileManager.default.createDirectory(at: mountDir, withIntermediateDirectories: true)
      let resolvedPath = mountDir.resolvingSymlinksInPath().standardizedFileURL.path

      // 1. Real multi-entity `hdiutil attach -plist` output picks the exact mounted
      // dev-entry matching expectedMountPoint even when another mounted volume precedes it.
      let plistData = try PropertyListSerialization.data(
        fromPropertyList: [
          "system-entities": [
            [
              "content-hint": "GUID_partition_scheme",
              "dev-entry": "/dev/disk9",
            ],
            [
              "content-hint": "Apple_APFS_Volume",
              "dev-entry": "/dev/disk8s1",
              "mount-point": "/Volumes/Unrelated",
            ],
            [
              "content-hint": "Apple_APFS",
              "dev-entry": "/dev/disk9s1",
            ],
            [
              "content-hint": "Apple_APFS_Volume",
              "dev-entry": "/dev/disk10s1",
              "mount-point": resolvedPath,
            ],
          ]
        ],
        format: .xml,
        options: 0
      )
      XCTAssertEqual(
        LiveStubMountController.parseAttachedDeviceNode(
          fromPlistData: plistData,
          expectedMountPoint: mountDir
        ),
        "/dev/disk10s1"
      )

      // 2. Fallback preserves first mounted attached device identity when mountpoint differs.
      let otherMount = tempRoot.appendingPathComponent("other-mp", isDirectory: true)
      XCTAssertEqual(
        LiveStubMountController.parseAttachedDeviceNode(
          fromPlistData: plistData,
          expectedMountPoint: otherMount
        ),
        "/dev/disk8s1"
      )

      // 3. Invalid plist returns nil cleanly.
      XCTAssertNil(
        LiveStubMountController.parseAttachedDeviceNode(
          fromPlistData: Data("not-a-plist".utf8),
          expectedMountPoint: mountDir
        )
      )

      // 4. Post-attach statDeviceIdentity error still preserves attached deviceNode.
      let mountCtrl = MockStubMountController()
      let parentURL = tempRoot.appendingPathComponent("ramdisk-parent-statfail", isDirectory: true)
      let mountPoint = parentURL.appendingPathComponent("recovery", isDirectory: true)
      let imageURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)
      mountCtrl.deviceIdentities[parentURL.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.deviceIdentities[mountPoint.standardizedFileURL.path] = StubPathDeviceIdentity(
        deviceID: 100,
        isDirectory: true,
        isSymbolicLink: false
      )
      mountCtrl.onAttach = { _ in
        mountCtrl.throwOnStatPath = mountPoint.standardizedFileURL.path
      }

      XCTAssertThrowsError(
        try StubRecoveryRamdiskSession.withAttachedImage(
          imageURL: imageURL,
          mountPoint: mountPoint,
          mountController: mountCtrl
        ) { _ in
          XCTFail("body must not run when post-attach lstat fails")
        }
      ) { error in
        guard case .ramdiskOwnershipViolation(let detail) = error as? AppleStubBuilderError else {
          XCTFail("Expected ramdiskOwnershipViolation, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("/dev/disk9s1"), "Expected device node in detail: \(detail)")
        XCTAssertTrue(detail.contains("post-attach lstat failed"), "Unexpected detail: \(detail)")
      }
      XCTAssertTrue(mountCtrl.detachCalls.isEmpty)
    }

    // MARK: - 6. In-Process RestoreImageCore Linking Smoke Test

    func testInProcessRestoreImageCoreLinkingAndVerifyStage1() async throws {
      let decryptor = InProcessRestoreImageDecryptor()
      // 32 KiB (16 KiB aligned, > 2048 B) valid raw Stage 1 blob.
      let stage1Data = Data(repeating: 0xAA, count: 32_768)
      let stage1URL = tempRoot.appendingPathComponent("stage1.bin", isDirectory: false)
      try stage1Data.write(to: stage1URL)
      let sha = SHA256Digest(hashing: stage1Data).hexadecimal

      // Succeeds directly in-process via linked RestoreImageCore.verifyStage1.
      XCTAssertNoThrow(
        try decryptor.verifyStage1(
          input: stage1URL,
          expectedSHA256: sha,
          expectedSizeBytes: stage1Data.count
        )
      )

      // Digest mismatch fails closed through RestoreImageCore.RestoreFailure.
      XCTAssertThrowsError(
        try decryptor.verifyStage1(
          input: stage1URL,
          expectedSHA256: String(repeating: "0", count: 64),
          expectedSizeBytes: stage1Data.count
        )
      ) { error in
        guard case .aeaDecryptionFailed(let msg) = error as? AppleStubBuilderError else {
          XCTFail("Expected aeaDecryptionFailed, got \(error)")
          return
        }
        XCTAssertTrue(msg.contains("Stage 1"), "Unexpected message: \(msg)")
      }

      // In-process decodeImage rejects malformed digest immediately before touching network.
      let outURL = tempRoot.appendingPathComponent("decoded.dmg", isDirectory: false)
      do {
        try await decryptor.decryptAEAImage(
          input: stage1URL,
          expectedSHA256: "not-a-valid-sha256",
          output: outURL
        )
        XCTFail("Expected decodeImage to reject invalid digest")
      } catch let error as AppleStubBuilderError {
        guard case .aeaDecryptionFailed(let msg) = error else {
          XCTFail("Expected aeaDecryptionFailed, got \(error)")
          return
        }
        XCTAssertTrue(msg.contains("Invalid input digest"), "Unexpected message: \(msg)")
      }
    }

    // MARK: - 7. Full Mocked End-to-End buildStub Tests (M1 Pro & MacBook Neo)

    func testEndToEndBuildStubM1ProOrderBootabilityStep2AndReceipt() async throws {
      let fixture = try makeStubTestFixture(host: m1ProHost, aeaEncryptedRecovery: false)
      let result = try await fixture.builder.buildStub(fixture.request)

      // 1. Exact APFS diskutil mutation ordering.
      XCTAssertEqual(
        fixture.diskRunner.recordedActions,
        [
          ["apfs", "changeVolumeRole", "disk4s1", "D"],
          ["rename", "disk4s1", "Omarchy - Data"],
          ["apfs", "addVolume", "disk4", "apfs", "Omarchy", "-role", "S", "-groupWith", "disk4s1"],
          ["apfs", "addVolume", "disk4", "apfs", "Preboot", "-role", "B"],
          ["apfs", "addVolume", "disk4", "apfs", "Recovery", "-role", "R"],
          ["mount", "disk4s3"],
          ["mount", "disk4s4"],
          ["mount", "disk4s2"],
          ["mount", "disk4s1"],
        ]
      )

      // 2. Mount controller calls: FinderInfo, APFSIOC_VOL_BOOTABLE, and SF_IMMUTABLE schg.
      XCTAssertEqual(fixture.mountController.finderInfoPaths, [result.systemMountURL.path])
      XCTAssertEqual(
        fixture.mountController.bootableCalls.map(\.path),
        [result.systemMountURL.path]
      )
      XCTAssertEqual(fixture.mountController.bootableCalls.map(\.bootable), [true])
      let expectedAdminPath = result.prebootMountURL
        .appendingPathComponent(stubVGID)
        .appendingPathComponent("var/db/AdminUserRecoveryInfo.plist").path
      XCTAssertEqual(fixture.mountController.immutableCalls.count, 1)
      XCTAssertEqual(fixture.mountController.immutableCalls[0].path, expectedAdminPath)
      XCTAssertEqual(fixture.mountController.immutableCalls[0].immutable, true)

      // 3. System volume layout + Bootability + explicit 0755 modes.
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.systemMountURL.appendingPathComponent("usr/standalone/bootcaches.plist")
            .path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.systemMountURL.appendingPathComponent(".VolumeIcon.icns").path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.systemMountURL
            .appendingPathComponent("System/Library/CoreServices/PlatformSupport.plist").path
        )
      )
      let stubSysVer = try XCTUnwrap(
        try PropertyListSerialization.propertyList(
          from: Data(
            contentsOf: result.systemMountURL
              .appendingPathComponent("System/Library/CoreServices/SystemVersion.plist")
          ),
          options: [],
          format: nil
        ) as? [String: Any]
      )
      XCTAssertEqual(stubSysVer["ProductUserVisibleVersion"] as? String, "26.6.2 (stub)")

      // Verify explicit 0755 permissions on Finish Installation.app dirs, launcher, and step2.sh.
      let launcherURL = result.systemMountURL
        .appendingPathComponent("Finish Installation.app/Contents/MacOS/step2_launcher.sh")
      var launcherStat = stat()
      XCTAssertEqual(lstat(launcherURL.path, &launcherStat), 0)
      XCTAssertEqual(launcherStat.st_mode & 0o777, 0o755)
      var step2Stat = stat()
      XCTAssertEqual(lstat(result.step2ScriptURL.path, &step2Stat), 0)
      XCTAssertEqual(step2Stat.st_mode & 0o777, 0o755)

      // 4. STEP2_SCRIPT on M1 Pro MUST use -nc (NEVER -nca!) via CompiledHardwareCapabilityCeiling.
      let step2Text = try String(contentsOf: result.step2ScriptURL, encoding: .utf8)
      XCTAssertTrue(step2Text.contains("bputil -nc -v \"$VGID\""))
      XCTAssertFalse(step2Text.contains("bputil -nca"))
      XCTAssertFalse(step2Text.contains("Custom Aura boot arguments"))
      XCTAssertTrue(step2Text.contains("VGID=\"\(stubVGID)\""))
      XCTAssertTrue(step2Text.contains("PREBOOT=\"\(stubPrebootUUID)\""))
      XCTAssertTrue(step2Text.contains("OWNER=\"maralc\""))

      // 5. Data volume & Preboot Bootability layout.
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.dataMountURL.appendingPathComponent("private/var/db/dslocal").path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.restoreBundleURL.appendingPathComponent("BuildManifest.plist").path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.restoreBundleURL
            .appendingPathComponent("Bootability/Bootability.trustcache").path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.restoreBundleURL
            .appendingPathComponent("Bootability/Bootability.dmg").path
        )
      )
      XCTAssertEqual(result.kernelcacheURL?.lastPathComponent, "kernelcache.release.mac13")
      XCTAssertTrue(
        FileManager.default.fileExists(atPath: try XCTUnwrap(result.kernelcacheURL).path)
      )

      // 6. Recovery arm64eBaseSystem.dmg transparently compressed on real APFS & reads back intact!
      let baseHeader = try XCTUnwrap(
        try AppleDecmpfsWriter.readDecmpfsHeader(at: result.recoveryBaseSystemURL)
      )
      XCTAssertEqual(baseHeader.compressionType, AppleDecmpfsWriter.resourceForkLZFSEType)
      XCTAssertEqual(try Data(contentsOf: result.recoveryBaseSystemURL), fixture.plainBaseSystemDMG)
      XCTAssertTrue(fixture.decryptor.decryptedInputs.isEmpty)

      // 7. Visibility transitions (.28/stub.py:130-158).
      try Data("fake-boot-bin".utf8).write(to: result.bootObjectURL)
      XCTAssertTrue(AppleStubBuilder.checkExistingStub(systemMount: result.systemMountURL))
      try AppleStubBuilder.prepareForStep2(
        systemMount: result.systemMountURL,
        mountController: fixture.mountController
      )
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: result.systemMountURL
            .appendingPathComponent("System/Library/CoreServices/SystemVersion.plist").path
        )
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.systemMountURL
            .appendingPathComponent("System/Library/CoreServices/SystemVersion-disabled.plist").path
        )
      )
      XCTAssertEqual(fixture.mountController.bootableCalls.last?.bootable, false)
      var markerStat = stat()
      XCTAssertEqual(
        lstat(result.systemMountURL.appendingPathComponent(".IAPhysicalMedia").path, &markerStat),
        0
      )
      XCTAssertEqual(markerStat.st_mode & 0o777, 0o644)
      try AppleStubBuilder.prepareForBless(
        systemMount: result.systemMountURL,
        mountController: fixture.mountController
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: result.systemMountURL
            .appendingPathComponent("System/Library/CoreServices/SystemVersion.plist").path
        )
      )
      XCTAssertEqual(fixture.mountController.bootableCalls.last?.bootable, true)

      // 8. Versioned atomic 0600 asahi/stub_info.json receipt + legacy reader compatibility!
      let receiptURL = try XCTUnwrap(result.receiptURL)
      var receiptStat = stat()
      XCTAssertEqual(lstat(receiptURL.path, &receiptStat), 0)
      XCTAssertEqual(receiptStat.st_mode & 0o777, 0o600)

      let decoded = try JSONDecoder().decode(
        AppleStubOwnershipReceipt.self,
        from: Data(contentsOf: receiptURL)
      )
      XCTAssertEqual(decoded.schemaVersion, AppleStubOwnershipReceipt.currentSchemaVersion)
      XCTAssertEqual(decoded.vgid, stubVGID)
      XCTAssertEqual(decoded.systemUUID, stubSystemUUID)
      XCTAssertEqual(decoded.dataUUID, stubDataUUID)
      XCTAssertEqual(decoded.prebootUUID, stubPrebootUUID)
      XCTAssertEqual(decoded.recoveryUUID, stubRecoveryUUID)
      XCTAssertEqual(decoded.bootObjPath, result.bootObjectURL.path)
      XCTAssertEqual(decoded.osVersion, "26.6.2")
      XCTAssertEqual(decoded.ipswVersion, "26.6.2")
      XCTAssertEqual(decoded.adminUsers["maralc"]?.realName, "Marcelo Alcantara")
      XCTAssertEqual(decoded.systemVolumeUUID, stubSystemUUID)
      XCTAssertEqual(decoded.prebootVGID, stubPrebootUUID)
      XCTAssertEqual(decoded.systemVersion?["ProductVersion"], "26.6.2")

      // Cross-check full field compatibility with existing LegacyAsahiReceiptReader!
      let legacy = try LegacyAsahiReceiptReader.readStubInfo(
        underESPRoot: fixture.receiptDir
      )
      XCTAssertEqual(legacy.volumeGroupUUID, stubVGID)
      XCTAssertEqual(legacy.systemVolumeUUID, stubSystemUUID)
      XCTAssertEqual(legacy.prebootVolumeGroupUUID, stubPrebootUUID)
      XCTAssertEqual(legacy.version, "26.6.2")
    }

    func testEndToEndBuildStubOTAStreamedBXDIFF50AndManifestWithoutBaseSystem() async throws {
      // Full OTA archive: BuildManifest omits BaseSystem, Variant is
      // "macOS Customer Software Update", RestoreBehavior is "Update", and
      // BaseSystem lives at the fixed OTA BXDIFF50/PBZX patch path with a
      // shorter final XZ chunk header (16 MiB declared, 140 KiB decoded).
      let fixture = try makeStubTestFixture(host: m1ProHost, isOTA: true)
      let result = try await fixture.builder.buildStub(fixture.request)

      XCTAssertEqual(result.selectedIdentity.variant, "macOS Customer Software Update")
      XCTAssertEqual(result.selectedIdentity.restoreBehavior, "Update")
      XCTAssertEqual(
        result.selectedIdentity.baseSystemPath,
        "AssetData/payloadv2/basesystem_patches/arm64eBaseSystem.dmg"
      )
      let baseHeader = try XCTUnwrap(
        try AppleDecmpfsWriter.readDecmpfsHeader(at: result.recoveryBaseSystemURL)
      )
      XCTAssertEqual(baseHeader.compressionType, AppleDecmpfsWriter.resourceForkLZFSEType)
      XCTAssertEqual(try Data(contentsOf: result.recoveryBaseSystemURL), fixture.plainBaseSystemDMG)

      // Missing OTA BaseSystem member fails closed BEFORE any APFS mutation.
      let missingFixture = try makeStubTestFixture(
        host: m1ProHost,
        isOTA: true,
        omitBaseSystemMember: true
      )
      do {
        _ = try await missingFixture.builder.buildStub(missingFixture.request)
        XCTFail("Expected ipswArchiveError for missing OTA BaseSystem")
      } catch let error as AppleStubBuilderError {
        guard case .ipswArchiveError = error else {
          XCTFail("Expected ipswArchiveError, got \(error)")
          return
        }
      }
      XCTAssertTrue(missingFixture.diskRunner.recordedActions.isEmpty)
    }

    func testOTASelectBuildIdentitySkipsParentRelativePathsOnSkippedKeysOnly() throws {
      let m3Host = StubHostIdentity(
        deviceIdentifier: "apple,j514s",
        deviceClass: "j514sap",
        boardID: 0x04,
        chipID: 0x6030
      )
      let bootcaches = try PropertyListSerialization.data(
        fromPropertyList: ["bless2": ["Version": 1, "RestoreBundlePath": "./Restore"]],
        format: .xml,
        options: 0
      )

      func makeOTAArchive(iBootPath: String) throws -> InMemoryStubIPSWArchive {
        let identity: [String: Any] = [
          "ApBoardID": "0x04",
          "ApChipID": "0x6030",
          "Info": [
            "BuildNumber": "23J220",
            "DeviceClass": "j514sap",
            "RestoreBehavior": "Update",
            "Variant": "macOS Customer Software Update",
          ],
          "Manifest": [
            "BaseSystem": ["Info": ["Path": "../Restore/022-20791-031.dmg"]],
            "OS": ["Info": ["Path": "../Restore/094-04655-023.dmg"]],
            "RestoreRamDisk": [
              "Info": ["Path": "../usr/standalone/update/ramdisk/arm64eSURamDisk.dmg"]
            ],
            "Cryptex1,SystemOS": ["Info": ["Path": "../Restore/cryptex.dmg"]],
            "KernelCache": ["Info": ["Path": "kernelcache.release.mac15g"]],
            "iBoot": ["Info": ["Path": iBootPath]],
          ],
        ]
        let manifest = try PropertyListSerialization.data(
          fromPropertyList: ["ProductVersion": "14.8.3", "BuildIdentities": [identity]],
          format: .xml,
          options: 0
        )
        return InMemoryStubIPSWArchive(
          isOTA: true,
          files: [
            "AssetData/boot/BuildManifest.plist": manifest,
            "AssetData/boot/usr/standalone/bootcaches.plist": bootcaches,
            "AssetData/payloadv2/basesystem_patches/arm64eBaseSystem.dmg": Data("BXDIFF50".utf8),
          ]
        )
      }

      let validArchive = try makeOTAArchive(
        iBootPath: "Firmware/all_flash/iBoot.j514s.RELEASE.im4p")
      let selected = try AppleStubBuilder.selectBuildIdentity(from: validArchive, host: m3Host)
      XCTAssertEqual(selected.buildNumber, "23J220")
      XCTAssertEqual(selected.manifestAssets.map(\.manifestKey), ["KernelCache", "iBoot"])

      let badArchive = try makeOTAArchive(iBootPath: "../evil.im4p")
      XCTAssertThrowsError(
        try AppleStubBuilder.selectBuildIdentity(from: badArchive, host: m3Host)
      ) { error in
        guard case .unsafeFilesystemPath = error as? AppleStubBuilderError else {
          XCTFail("Expected unsafeFilesystemPath, got \(error)")
          return
        }
      }
    }

    func testBuildStubFailsClosedWhenMandatoryBootabilityTreeMissing() async throws {
      let fixture = try makeStubTestFixture(host: m1ProHost, omitBootabilityTree: true)
      do {
        _ = try await fixture.builder.buildStub(fixture.request)
        XCTFail("Expected ipswArchiveError when BootabilityBundle/Restore/Bootability is missing")
      } catch let error as AppleStubBuilderError {
        guard case .ipswArchiveError(let detail) = error else {
          XCTFail("Expected ipswArchiveError, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("Bootability"), "Unexpected detail: \(detail)")
      }
    }

    func testBuildStubReconcilesSpuriousAddVolumeMountingFailureAndFailsWhenAbsent() async throws {
      // 1. Spurious "Mounting APFS Volume" returned as output when Preboot WAS created -> succeeds.
      let okReturnFixture = try makeStubTestFixture(
        host: m1ProHost,
        simulateSpuriousAddVolumeMountErrorForRole: (
          role: "B", stillCreateVolume: true, throwError: false
        )
      )
      let result1 = try await okReturnFixture.builder.buildStub(okReturnFixture.request)
      XCTAssertEqual(result1.prebootVolumeUUID, stubPrebootUUID)

      // 2. Spurious "Mounting APFS Volume" thrown as .diskutilFailed when Recovery WAS created -> succeeds.
      let okThrowFixture = try makeStubTestFixture(
        host: m1ProHost,
        simulateSpuriousAddVolumeMountErrorForRole: (
          role: "R", stillCreateVolume: true, throwError: true
        )
      )
      let result2 = try await okThrowFixture.builder.buildStub(okThrowFixture.request)
      XCTAssertEqual(result2.recoveryVolumeUUID, stubRecoveryUUID)

      // 3. "Mounting APFS Volume" reported when volume was NOT created -> fails closed!
      let absentFixture = try makeStubTestFixture(
        host: m1ProHost,
        simulateSpuriousAddVolumeMountErrorForRole: (
          role: "B", stillCreateVolume: false, throwError: false
        )
      )
      do {
        _ = try await absentFixture.builder.buildStub(absentFixture.request)
        XCTFail("Expected diskutilFailed when reconciled Preboot volume is absent")
      } catch let error as AppleStubBuilderError {
        guard case .diskutilFailed(_, let detail) = error else {
          XCTFail("Expected diskutilFailed, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("Mounting APFS Volume"), "Unexpected detail: \(detail)")
      }
    }

    func testLiveDiskRunnerMergedOutputCapturesBothStdoutAndStderr() throws {
      let result = try LiveStubDiskCommandRunner.runMergedOutput(
        executable: "/bin/sh",
        arguments: [
          "-c",
          "echo 'Creating APFS Volume'; echo 'Mounting APFS Volume'; echo 'Error: -69842' >&2; exit 1",
        ],
        timeout: 10,
        outputLimit: 64 * 1_024
      )
      XCTAssertEqual(result.exitStatus, 1)
      XCTAssertTrue(result.combinedOutput.contains("Mounting APFS Volume"))
      XCTAssertTrue(result.combinedOutput.contains("Error: -69842"))
    }

    func testLiveDiskRunnerMergedOutputTimeoutCapAndRetainedWriter() throws {
      // 1. Output limit drains chatty child without deadlocking and enforces exact cap.
      let capped = try LiveStubDiskCommandRunner.runMergedOutput(
        executable: "/bin/sh",
        arguments: [
          "-c",
          "dd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'A'; exit 0",
        ],
        timeout: 10,
        outputLimit: 4096
      )
      XCTAssertEqual(capped.exitStatus, 0)
      XCTAssertEqual(capped.combinedOutput.utf8.count, 4096)

      // 2. Hanging process is terminated at deadline and throws .diskutilFailed("timed out").
      let timeoutStartNs = DispatchTime.now().uptimeNanoseconds
      XCTAssertThrowsError(
        try LiveStubDiskCommandRunner.runMergedOutput(
          executable: "/bin/sh",
          arguments: ["-c", "sleep 10"],
          timeout: 0.25,
          outputLimit: 4096
        )
      ) { error in
        guard case .diskutilFailed(_, let detail) = error as? AppleStubBuilderError else {
          XCTFail("Expected diskutilFailed timeout, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("timed out"), "Unexpected detail: \(detail)")
      }
      let timeoutElapsedSec =
        Double(DispatchTime.now().uptimeNanoseconds - timeoutStartNs) / 1_000_000_000
      XCTAssertLessThan(timeoutElapsedSec, 2.5)

      // 3. Descendant retaining the pipe write end after child exits MUST NOT hang
      // past the shared deadline (verified with monotonic clock).
      let retainedStartNs = DispatchTime.now().uptimeNanoseconds
      let retained = try LiveStubDiskCommandRunner.runMergedOutput(
        executable: "/bin/sh",
        arguments: [
          "-c",
          "echo 'Mounting APFS Volume'; (sleep 10) & exit 0",
        ],
        timeout: 0.4,
        outputLimit: 4096
      )
      let retainedElapsedSec =
        Double(DispatchTime.now().uptimeNanoseconds - retainedStartNs) / 1_000_000_000
      XCTAssertEqual(retained.exitStatus, 0)
      XCTAssertTrue(retained.combinedOutput.contains("Mounting APFS Volume"))
      XCTAssertLessThan(retainedElapsedSec, 2.0)
    }

    func testBuildStubSkipsFinderCustomIconWhenNoLogoProvided() async throws {
      let fixture = try makeStubTestFixture(host: m1ProHost, logoIconData: nil)
      let result = try await fixture.builder.buildStub(fixture.request)
      XCTAssertTrue(fixture.mountController.finderInfoPaths.isEmpty)
      XCTAssertFalse(FileManager.default.fileExists(atPath: result.volumeIconURL.path))
    }

    func testBuildStubIgnoresConnectedExternalAPFSContainer() async throws {
      let fixture = try makeStubTestFixture(
        host: m1ProHost, includeFailingExternalContainer: true)
      let result = try await fixture.builder.buildStub(fixture.request)
      XCTAssertFalse(result.systemVolumeUUID.isEmpty)
      XCTAssertFalse(
        fixture.diskRunner.queriedVolumeGroupContainers.contains("disk9"),
        "listVolumeGroups must not be called for external container disk9")
    }

    func testVisibilityTransitionsFailClosedWhenFilesMissing() throws {
      let fakeMount = tempRoot.appendingPathComponent("empty-visibility-sys", isDirectory: true)
      let csDir = fakeMount.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
      try FileManager.default.createDirectory(at: csDir, withIntermediateDirectories: true)
      let mountController = MockStubMountController()

      XCTAssertThrowsError(
        try AppleStubBuilder.prepareForBless(
          systemMount: fakeMount, mountController: mountController)
      ) { error in
        guard case .unsafeFilesystemPath = error as? AppleStubBuilderError else {
          XCTFail("Expected unsafeFilesystemPath, got \(error)")
          return
        }
      }
      XCTAssertThrowsError(
        try AppleStubBuilder.prepareForStep2(
          systemMount: fakeMount, mountController: mountController)
      ) { error in
        guard case .unsafeFilesystemPath = error as? AppleStubBuilderError else {
          XCTFail("Expected unsafeFilesystemPath, got \(error)")
          return
        }
      }

      // If SystemVersion.plist exists but BOTH .IAPhysicalMedia and disabled are missing,
      // prepareForStep2 must fail BEFORE renaming SystemVersion.plist.
      let svURL = csDir.appendingPathComponent("SystemVersion.plist")
      try Data("plist".utf8).write(to: svURL)
      XCTAssertThrowsError(
        try AppleStubBuilder.prepareForStep2(
          systemMount: fakeMount, mountController: mountController)
      ) { error in
        guard case .unsafeFilesystemPath = error as? AppleStubBuilderError else {
          XCTFail("Expected unsafeFilesystemPath, got \(error)")
          return
        }
      }
      XCTAssertTrue(FileManager.default.fileExists(atPath: svURL.path))
      XCTAssertTrue(mountController.bootableCalls.isEmpty)

      // prepareForStep2 normalizes a 0600 disabled marker to 0644 and clears VolBootable.
      let disabledMarkerURL = fakeMount.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      try Data("marker".utf8).write(to: disabledMarkerURL)
      XCTAssertEqual(Darwin.chmod(disabledMarkerURL.path, 0o600), 0)
      try AppleStubBuilder.prepareForStep2(
        systemMount: fakeMount, mountController: mountController)
      let activeMarkerURL = fakeMount.appendingPathComponent(".IAPhysicalMedia")
      var markerStat = stat()
      XCTAssertEqual(lstat(activeMarkerURL.path, &markerStat), 0)
      XCTAssertEqual(markerStat.st_mode & 0o777, 0o644)
      XCTAssertEqual(mountController.bootableCalls.last?.bootable, false)

      // Both prepareForBless and prepareForStep2 fail closed when setAPFSVolumeBootable throws.
      mountController.bootableError = AppleStubBuilderError.mountControlFailed(
        operation: "fsctl(APFSIOC_VOL_BOOTABLE)", detail: "injected failure")
      XCTAssertThrowsError(
        try AppleStubBuilder.prepareForBless(
          systemMount: fakeMount, mountController: mountController)
      ) { error in
        guard case .mountControlFailed = error as? AppleStubBuilderError else {
          XCTFail("Expected mountControlFailed, got \(error)")
          return
        }
      }
      XCTAssertThrowsError(
        try AppleStubBuilder.prepareForStep2(
          systemMount: fakeMount, mountController: mountController)
      ) { error in
        guard case .mountControlFailed = error as? AppleStubBuilderError else {
          XCTFail("Expected mountControlFailed, got \(error)")
          return
        }
      }
    }

    func testLiveSetAPFSVolumeBootableRejectsNonMountpointAndRoot() {
      let live = LiveStubMountController()
      XCTAssertThrowsError(
        try live.setAPFSVolumeBootable(mountPath: tempRoot, bootable: false)
      ) { error in
        guard case .mountControlFailed(_, let detail) = error as? AppleStubBuilderError else {
          XCTFail("Expected mountControlFailed, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("errno \(EINVAL)"), "got \(detail)")
      }
      XCTAssertThrowsError(
        try live.setAPFSVolumeBootable(mountPath: URL(fileURLWithPath: "/"), bootable: false)
      ) { error in
        guard case .mountControlFailed(_, let detail) = error as? AppleStubBuilderError else {
          XCTFail("Expected mountControlFailed, got \(error)")
          return
        }
        XCTAssertTrue(detail.contains("errno \(EINVAL)"), "got \(detail)")
      }
    }

    func testEndToEndBuildStubMacBookNeoUsesNCAAndDecryptsAEAImagesInPlace() async throws {
      let fixture = try makeStubTestFixture(host: neoHost, aeaEncryptedRecovery: true)
      let result = try await fixture.builder.buildStub(fixture.request)

      // 1. MacBook Neo (apple,j700) gets -nca + disclosure via CompiledHardwareCapabilityCeiling.
      let step2Text = try String(contentsOf: result.step2ScriptURL, encoding: .utf8)
      XCTAssertTrue(step2Text.contains("bputil -nca -v \"$VGID\""))
      XCTAssertTrue(
        step2Text.contains(
          "Custom Aura boot arguments, including USB proxy mode, will be allowed."
        )
      )

      // 2. Both AEA-encrypted arm64eBaseSystem.dmg and ExclaveOS.dmg.aea were decrypted in place!
      XCTAssertEqual(fixture.decryptor.decryptedInputs.count, 2)
      let decryptedBaseBytes = try Data(contentsOf: result.recoveryBaseSystemURL)
      XCTAssertGreaterThanOrEqual(decryptedBaseBytes.count, 512)
      let trailer = decryptedBaseBytes.subdata(
        in: (decryptedBaseBytes.count - 512)..<(decryptedBaseBytes.count - 508)
      )
      XCTAssertEqual(trailer, Data("koly".utf8))

      let exclaveURL = result.restoreBundleURL.appendingPathComponent("ExclaveOS.dmg.aea")
      XCTAssertEqual(
        try Data(contentsOf: exclaveURL),
        Data("DECRYPTED-EXCLAVE-OS-PAYLOAD".utf8)
      )

      // 3. Per-run private staging temp directory was cleaned up completely.
      let stagingLeftovers = try FileManager.default.contentsOfDirectory(
        atPath: fixture.stagingParent.path
      )
      XCTAssertTrue(stagingLeftovers.isEmpty, "Leftover staging dirs: \(stagingLeftovers)")
    }

    func testDecryptStubImagesRejectsMissingKolyTrailerAndSymlinkInRestoreBundle() async throws {
      let recBaseURL = tempRoot.appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)
      try (Data("AEA1".utf8) + Data(repeating: 0xAA, count: 1024)).write(to: recBaseURL)
      let pbVGID = tempRoot.appendingPathComponent("pb-vgid-aea", isDirectory: true)
      let restoreDir = pbVGID.appendingPathComponent("Restore", isDirectory: true)
      try FileManager.default.createDirectory(at: restoreDir, withIntermediateDirectories: true)

      // 1. Decrypted BaseSystem lacking UDIF 'koly' trailer fails closed.
      let badDecryptor = MockStubImageDecryptor(decryptedDMG: Data(repeating: 0x11, count: 1024))
      let badBuilder = AppleStubBuilder(
        diskRunner: MockStubDiskCommandRunner(
          sourceVGID: sourceVGID,
          sourcePrebootMount: tempRoot.path,
          targetPartitionUUID: targetPartUUID,
          targetInitialMount: tempRoot.path,
          targetSharesSourceContainer: false,
          targetCapacityInUseBytes: 0,
          targetEncrypted: false,
          stubVGID: stubVGID,
          stubSystemUUID: stubSystemUUID,
          stubDataUUID: stubDataUUID,
          stubPrebootUUID: stubPrebootUUID,
          stubRecoveryUUID: stubRecoveryUUID,
          stubSystemMount: tempRoot.path,
          stubDataMount: tempRoot.path,
          stubPrebootMount: tempRoot.path,
          stubRecoveryMount: tempRoot.path
        ),
        mountController: MockStubMountController(),
        imageDecryptor: badDecryptor
      )
      do {
        try await badBuilder.decryptStubImagesIfNeeded(
          recoveryBaseSystemURL: recBaseURL,
          prebootVolumeGroupRoot: pbVGID,
          restoreBundlePath: "./Restore",
          stagingParent: tempRoot
        )
        XCTFail("Expected invalidRecoveryDiskImage")
      } catch let error as AppleStubBuilderError {
        guard case .invalidRecoveryDiskImage = error else {
          XCTFail("Expected invalidRecoveryDiskImage, got \(error)")
          return
        }
      }

      // 2. Symlink inside RestoreBundlePath fails closed.
      let victim = tempRoot.appendingPathComponent("victim-exclave.aea")
      try Data("AEA1secret".utf8).write(to: victim)
      try FileManager.default.createSymbolicLink(
        at: restoreDir.appendingPathComponent("evil.aea"),
        withDestinationURL: victim
      )
      let goodDecryptor = MockStubImageDecryptor(decryptedDMG: Self.makeFakeUDIFDMG(size: 2048))
      let builder2 = AppleStubBuilder(
        diskRunner: LiveStubDiskCommandRunner(),
        mountController: MockStubMountController(),
        imageDecryptor: goodDecryptor
      )
      do {
        try await builder2.decryptStubImagesIfNeeded(
          recoveryBaseSystemURL: recBaseURL,
          prebootVolumeGroupRoot: pbVGID,
          restoreBundlePath: "./Restore",
          stagingParent: tempRoot
        )
        XCTFail("Expected unsafeRestoreBundlePath for symlink inside RestoreBundlePath")
      } catch let error as AppleStubBuilderError {
        guard case .unsafeRestoreBundlePath = error else {
          XCTFail("Expected unsafeRestoreBundlePath, got \(error)")
          return
        }
      }
    }

    func testExtractFUDFirmwareOTAMappingAndLiveFinderCustomIcon() throws {
      XCTAssertEqual(
        AppleStubBuilder.archiveMemberPath("BuildManifest.plist", isOTA: true),
        "AssetData/boot/BuildManifest.plist"
      )
      XCTAssertEqual(
        AppleStubBuilder.archiveMemberPath("BootabilityBundle/Restore/Bootability", isOTA: true),
        "AssetData/Restore/BootabilityBundle/Restore/Bootability"
      )
      XCTAssertEqual(
        AppleStubBuilder.archiveMemberPath("BuildManifest.plist", isOTA: false),
        "BuildManifest.plist"
      )

      let archive = InMemoryStubIPSWArchive(
        isOTA: false,
        files: [
          "Firmware/fud/mtp.im4p": Data("fud-mtp-payload".utf8),
          "Firmware/all_flash/iboot.im4p": Data("iboot-payload".utf8),
        ]
      )
      let identity = StubBuildIdentity(
        buildNumber: "25G83",
        variant: "macOS Customer",
        restoreBehavior: "Erase",
        deviceClass: "j700ap",
        boardID: "0x18",
        chipID: "0x8140",
        baseSystemPath: "094-00001.dmg",
        restoreBundlePath: "./Restore",
        manifestAssets: [
          StubManifestAsset(
            manifestKey: "Multitouch",
            relativePath: "Firmware/fud/mtp.im4p",
            isFUDFirmware: true,
            isLoadedByiBoot: false,
            isLoadedByiBootStage1: false
          ),
          StubManifestAsset(
            manifestKey: "iBoot",
            relativePath: "Firmware/all_flash/iboot.im4p",
            isFUDFirmware: true,
            isLoadedByiBoot: true,
            isLoadedByiBootStage1: false
          ),
        ],
        filteredBuildManifestPlistData: Data()
      )
      let fudDir = tempRoot.appendingPathComponent("fud-out", isDirectory: true)
      try FileManager.default.createDirectory(at: fudDir, withIntermediateDirectories: true)
      let extracted = try AppleStubBuilder.extractFUDFirmware(
        from: archive,
        identity: identity,
        into: fudDir
      )
      XCTAssertEqual(extracted.count, 1)
      let deviceCopy = fudDir.appendingPathComponent("j700/Multitouch.im4p")
      XCTAssertEqual(try Data(contentsOf: deviceCopy), Data("fud-mtp-payload".utf8))
      // Must be a regular file (symlink-free) rather than a symlink.
      var st = stat()
      XCTAssertEqual(lstat(deviceCopy.path, &st), 0)
      XCTAssertEqual(st.st_mode & S_IFMT, S_IFREG)

      // LiveStubMountController sets com.apple.FinderInfo custom icon xattr on a real temp dir.
      let iconDir = tempRoot.appendingPathComponent("custom-icon-dir", isDirectory: true)
      try FileManager.default.createDirectory(at: iconDir, withIntermediateDirectories: true)
      try LiveStubMountController().setFinderCustomIconFlag(at: iconDir)
      let fd = Darwin.open(iconDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(fd, 0)
      defer { Darwin.close(fd) }
      var finderInfo = Data(count: 32)
      let readLen = finderInfo.withUnsafeMutableBytes { raw in
        omarchy_fgetxattr(fd, "com.apple.FinderInfo", raw.baseAddress, raw.count, 0, 0)
      }
      XCTAssertEqual(readLen, 32)
      XCTAssertEqual(finderInfo, LiveStubMountController.finderCustomIconInfo)
    }

    func testExtractFUDFirmwareRejectsUnsafeManifestKeys() throws {
      let archive = InMemoryStubIPSWArchive(
        isOTA: false,
        files: ["Firmware/fud/mtp.im4p": Data("fud".utf8)]
      )
      let fudDir = tempRoot.appendingPathComponent("fud-unsafe", isDirectory: true)
      try FileManager.default.createDirectory(at: fudDir, withIntermediateDirectories: true)

      for badKey in ["", ".", "..", "../escape", "sub/key", "a\\b", "bad key"] {
        let identity = StubBuildIdentity(
          buildNumber: "25G83",
          variant: "macOS Customer",
          restoreBehavior: "Erase",
          deviceClass: "j700ap",
          boardID: "0x18",
          chipID: "0x8140",
          baseSystemPath: "094-00001.dmg",
          restoreBundlePath: "./Restore",
          manifestAssets: [
            StubManifestAsset(
              manifestKey: badKey,
              relativePath: "Firmware/fud/mtp.im4p",
              isFUDFirmware: true,
              isLoadedByiBoot: false,
              isLoadedByiBootStage1: false
            )
          ],
          filteredBuildManifestPlistData: Data()
        )
        XCTAssertThrowsError(
          try AppleStubBuilder.extractFUDFirmware(from: archive, identity: identity, into: fudDir),
          "Expected rejection for FUD manifestKey \(badKey)"
        ) { error in
          guard case .unsafeFilesystemPath = error as? AppleStubBuilderError else {
            XCTFail("Expected unsafeFilesystemPath for \(badKey), got \(error)")
            return
          }
        }
      }
    }

    func testStep2ScriptRejectsInvalidOwnerTitleOrNilUUID() {
      XCTAssertThrowsError(
        try AppleStubBuilder.renderStep2Script(
          host: m1ProHost,
          volumeGroupUUID: stubVGID,
          prebootVolumeGroupUUID: stubPrebootUUID,
          machineOwner: "bad;rm -rf /",
          installerTitle: "Omarchy installer"
        )
      )
      XCTAssertThrowsError(
        try AppleStubBuilder.renderStep2Script(
          host: m1ProHost,
          volumeGroupUUID: stubVGID,
          prebootVolumeGroupUUID: stubPrebootUUID,
          machineOwner: "maralc",
          installerTitle: "Bad`Title`"
        )
      )
      XCTAssertThrowsError(
        try AppleStubBuilder.renderStep2Script(
          host: m1ProHost,
          volumeGroupUUID: "00000000-0000-0000-0000-000000000000",
          prebootVolumeGroupUUID: stubPrebootUUID,
          machineOwner: "maralc",
          installerTitle: "Omarchy installer"
        )
      )
    }

    // MARK: - Test Fixtures & Mocks

    func testChildAssetPermissionsAndDirectoryTrustAreEnforced() throws {
      let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-asset-trust-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
      defer { try? FileManager.default.removeItem(at: root) }

      let step2 = root.appendingPathComponent("step2", isDirectory: true)
      let macosDir =
        step2
        .appendingPathComponent("Finish Installation.app/Contents/MacOS", isDirectory: true)
      try FileManager.default.createDirectory(
        at: macosDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
      let launcher = macosDir.appendingPathComponent("step2_launcher.sh", isDirectory: false)
      try Data("#!/bin/sh\nexit 0\n".utf8).write(to: launcher)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: launcher.path)

      let components = [
        "step2", "Finish Installation.app", "Contents", "MacOS", "step2_launcher.sh",
      ]
      XCTAssertFalse(
        try StubFilesystemGuard.readRelativeRegularFile(
          under: root,
          components: components,
          maximumBytes: 1_048_576,
          requireTrustedAsset: true,
          requireOwnerExecutable: true
        ).isEmpty
      )

      // Group-writable child launcher must fail closed even when top assetsDir is 0755.
      try FileManager.default.setAttributes([.posixPermissions: 0o775], ofItemAtPath: launcher.path)
      XCTAssertThrowsError(
        try StubFilesystemGuard.readRelativeRegularFile(
          under: root,
          components: components,
          maximumBytes: 1_048_576,
          requireTrustedAsset: true,
          requireOwnerExecutable: true
        )
      )
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: launcher.path)

      // Group-writable intermediate directory must also fail closed.
      try FileManager.default.setAttributes([.posixPermissions: 0o775], ofItemAtPath: step2.path)
      XCTAssertThrowsError(
        try StubFilesystemGuard.readRelativeRegularFile(
          under: root,
          components: components,
          maximumBytes: 1_048_576,
          requireTrustedAsset: true,
          requireOwnerExecutable: true
        )
      )
    }

    private struct StubTestFixture {
      let builder: AppleStubBuilder
      let request: StubBuildRequest
      let diskRunner: MockStubDiskCommandRunner
      let mountController: MockStubMountController
      let decryptor: MockStubImageDecryptor
      let targetInitialMount: URL
      let receiptDir: URL
      let stagingParent: URL
      let plainBaseSystemDMG: Data
    }

    private func makeStubTestFixture(
      host: StubHostIdentity,
      aeaEncryptedRecovery: Bool = false,
      targetSharesSourceContainer: Bool = false,
      targetCapacityInUseBytes: UInt64 = 1_048_576,
      targetEncrypted: Bool = false,
      targetCryptoUsers: [[String: Any]] = [],
      failTargetListUsers: Bool = false,
      includeFailingExternalContainer: Bool = false,
      targetInfoFileVault: Bool = false,
      targetInfoLocked: Bool = false,
      targetListFileVaultOverride: PlistFieldOverride = .default,
      targetInfoFileVaultOverride: PlistFieldOverride = .default,
      targetInfoLockedOverride: PlistFieldOverride = .default,
      targetInitiallyMounted: Bool = true,
      failTargetReadOnlyMount: Bool = false,
      failTargetUnmount: Bool = false,
      corruptSourceDataRole: Bool = false,
      observedTargetUUID: String? = nil,
      overrideSourceAdminPlist: Data? = nil,
      includeSecondSourceMacOSGroup: Bool = false,
      corruptTargetVGMemberDevice: Bool = false,
      extraTargetVGMember: [String: Any]? = nil,
      simulateSpuriousAddVolumeMountErrorForRole: (
        role: String, stillCreateVolume: Bool, throwError: Bool
      )? = nil,
      isOTA: Bool = false,
      omitBaseSystemMember: Bool = false,
      omitBootabilityTree: Bool = false,
      logoIconData: Data? = Data("icns-fake-logo".utf8),
      targetRoles: [String] = [],
      extraTargetVolumes: [[String: Any]] = [],
      extraTargetVolumeInfo: [String: [String: Any]] = [:],
      extraTargetVolumeCryptoUsers: [String: [[String: Any]]] = [:],
      injectPostPrepUpdateVolume: [String: Any]? = nil,
      onReadIPSWEntry: (@Sendable (String) -> Void)? = nil,
      overrideArchive: (any StubIPSWArchive)? = nil
    ) throws -> StubTestFixture {
      let fm = FileManager.default
      let fixtureRoot = tempRoot.appendingPathComponent(
        "fixture-\(UUID().uuidString)",
        isDirectory: true
      )
      let sourcePreboot = fixtureRoot.appendingPathComponent(
        "mnt-source-preboot", isDirectory: true)
      let targetInitial = fixtureRoot.appendingPathComponent(
        "mnt-target-initial", isDirectory: true)
      let stubSystem = fixtureRoot.appendingPathComponent("mnt-stub-system", isDirectory: true)
      let stubData = fixtureRoot.appendingPathComponent("mnt-stub-data", isDirectory: true)
      let stubPreboot = fixtureRoot.appendingPathComponent("mnt-stub-preboot", isDirectory: true)
      let stubRecovery = fixtureRoot.appendingPathComponent("mnt-stub-recovery", isDirectory: true)
      let receiptDir = fixtureRoot.appendingPathComponent("esp-receipt", isDirectory: true)
      let stagingParent = fixtureRoot.appendingPathComponent("staging-parent", isDirectory: true)

      for dir in [
        sourcePreboot, targetInitial, stubSystem, stubData, stubPreboot, stubRecovery, receiptDir,
        stagingParent,
      ] {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
      }

      // Allowed Apple metadata inside empty target mount should NOT trigger refusal.
      try fm.createDirectory(
        at: targetInitial.appendingPathComponent(".fseventsd", isDirectory: true),
        withIntermediateDirectories: true
      )

      // Source macOS AdminUserRecoveryInfo.plist
      let sourceDBDir =
        sourcePreboot
        .appendingPathComponent(sourceVGID, isDirectory: true)
        .appendingPathComponent("var/db", isDirectory: true)
      try fm.createDirectory(at: sourceDBDir, withIntermediateDirectories: true)
      let adminPlist: Data
      if let overrideSourceAdminPlist {
        adminPlist = overrideSourceAdminPlist
      } else {
        adminPlist = try PropertyListSerialization.data(
          fromPropertyList: [
            "maralc": [
              "GeneratedUID": "55555555-5555-4555-8555-555555555555",
              "RealName": "Marcelo Alcantara",
            ]
          ],
          format: .xml,
          options: 0
        )
      }
      try adminPlist.write(to: sourceDBDir.appendingPathComponent("AdminUserRecoveryInfo.plist"))

      let diskRunner = MockStubDiskCommandRunner(
        sourceVGID: sourceVGID,
        sourcePrebootMount: sourcePreboot.path,
        targetPartitionUUID: observedTargetUUID ?? targetPartUUID,
        targetInitialMount: targetInitial.path,
        targetSharesSourceContainer: targetSharesSourceContainer,
        targetCapacityInUseBytes: targetCapacityInUseBytes,
        targetEncrypted: targetEncrypted,
        targetCryptoUsers: targetCryptoUsers,
        failTargetListUsers: failTargetListUsers,
        includeFailingExternalContainer: includeFailingExternalContainer,
        targetInfoFileVault: targetInfoFileVault,
        targetInfoLocked: targetInfoLocked,
        targetListFileVaultOverride: targetListFileVaultOverride,
        targetInfoFileVaultOverride: targetInfoFileVaultOverride,
        targetInfoLockedOverride: targetInfoLockedOverride,
        targetInitiallyMounted: targetInitiallyMounted,
        failTargetReadOnlyMount: failTargetReadOnlyMount,
        failTargetUnmount: failTargetUnmount,
        corruptSourceDataRole: corruptSourceDataRole,
        includeSecondSourceMacOSGroup: includeSecondSourceMacOSGroup,
        corruptTargetVGMemberDevice: corruptTargetVGMemberDevice,
        extraTargetVGMember: extraTargetVGMember,
        simulateSpuriousAddVolumeMountErrorForRole: simulateSpuriousAddVolumeMountErrorForRole,
        stubVGID: stubVGID,
        stubSystemUUID: stubSystemUUID,
        stubDataUUID: stubDataUUID,
        stubPrebootUUID: stubPrebootUUID,
        stubRecoveryUUID: stubRecoveryUUID,
        stubSystemMount: stubSystem.path,
        stubDataMount: stubData.path,
        stubPrebootMount: stubPreboot.path,
        stubRecoveryMount: stubRecovery.path,
        targetRoles: targetRoles,
        extraTargetVolumes: extraTargetVolumes,
        extraTargetVolumeInfo: extraTargetVolumeInfo,
        extraTargetVolumeCryptoUsers: extraTargetVolumeCryptoUsers,
        injectPostPrepUpdateVolume: injectPostPrepUpdateVolume
      )

      let mountController = MockStubMountController()
      mountController.mountedVolumeIdentityOverride = StubMountedVolumeIdentity(
        mountedFromDevice: "/dev/disk4s1",
        mountPoint: targetInitial.path,
        isReadOnly: true
      )
      let plainDMG = Self.makeFakeUDIFDMG(size: 140_000)
      let fetcher: MockStubIPSWFetcher
      if let overrideArchive {
        fetcher = MockStubIPSWFetcher(archive: overrideArchive)
      } else {
        let archive = try makeMockIPSWArchive(
          includeRestoreBundlePathInBootcaches: true,
          aeaEncryptedRecovery: aeaEncryptedRecovery,
          plainBaseSystemDMG: plainDMG,
          isOTA: isOTA,
          omitBaseSystemMember: omitBaseSystemMember,
          omitBootabilityTree: omitBootabilityTree,
          onReadEntry: onReadIPSWEntry
        )
        fetcher = MockStubIPSWFetcher(archive: archive)
      }
      let decryptor = MockStubImageDecryptor(decryptedDMG: plainDMG)

      let builder = AppleStubBuilder(
        diskRunner: diskRunner,
        mountController: mountController,
        imageDecryptor: decryptor,
        ipswFetcher: fetcher
      )

      let ipswURL = try XCTUnwrap(
        URL(
          string: isOTA
            ? "https://updates.cdn-apple.com/2026SummerFCS/ota/macOS_26.6.2_OTA.zip"
            : "https://updates.cdn-apple.com/2026SummerFCS/UniversalMac_26.6.2_Restore.ipsw"
        )
      )
      let request = StubBuildRequest(
        targetPartition: "disk0s4",
        expectedPartitionUUID: targetPartUUID,
        expectedDisk: "disk0",
        expectedOffsetBytes: 200_000_000_000,
        expectedSizeBytes: 5_000_000_000,
        sourceOSVolumeGroupUUID: sourceVGID,
        host: host,
        ipsw: .remoteHTTPS(version: "26.6.2", url: ipswURL),
        volumeLabel: "Omarchy",
        machineOwner: "maralc",
        installerTitle: "Omarchy installer",
        assetsDirectory: nil,
        logoIconData: logoIconData,
        receiptDirectory: receiptDir,
        stagingParentDirectory: stagingParent
      )

      return StubTestFixture(
        builder: builder,
        request: request,
        diskRunner: diskRunner,
        mountController: mountController,
        decryptor: decryptor,
        targetInitialMount: targetInitial,
        receiptDir: receiptDir,
        stagingParent: stagingParent,
        plainBaseSystemDMG: plainDMG
      )
    }

    private func makeMockIPSWArchive(
      includeRestoreBundlePathInBootcaches: Bool,
      aeaEncryptedRecovery: Bool,
      plainBaseSystemDMG: Data? = nil,
      isOTA: Bool = false,
      omitBaseSystemMember: Bool = false,
      omitBootabilityTree: Bool = false,
      onReadEntry: (@Sendable (String) -> Void)? = nil
    ) throws -> InMemoryStubIPSWArchive {
      let baseDMGPayload: Data
      if aeaEncryptedRecovery {
        baseDMGPayload = Data("AEA1".utf8) + Data(repeating: 0xEE, count: 80_000)
      } else {
        baseDMGPayload = plainBaseSystemDMG ?? Self.makeFakeUDIFDMG(size: 140_000)
      }

      let exclavePayload =
        aeaEncryptedRecovery
        ? Data("AEA1".utf8) + Data("encrypted-exclave".utf8)
        : Data("plain-exclave".utf8)

      let variant = isOTA ? "macOS Customer Software Update" : "macOS Customer"
      let restoreBehavior = isOTA ? "Update" : "Erase"

      var m1Manifest: [String: Any] = [
        "OS": ["Info": ["Path": "094-00002.dmg"]],
        "Cryptex1,SystemOS": ["Info": ["Path": "cryptex.dmg"]],
        "KernelCache": ["Info": ["Path": "kernelcache.release.mac13"]],
        "iBoot": ["Info": ["Path": "Firmware/all_flash/iBoot.j314s.RELEASE.im4p"]],
        "ExclaveOS": ["Info": ["Path": "ExclaveOS.dmg.aea"]],
      ]
      var neoManifest: [String: Any] = [
        "KernelCache": ["Info": ["Path": "kernelcache.release.mac18"]],
        "ExclaveOS": ["Info": ["Path": "ExclaveOS.dmg.aea"]],
      ]
      if !isOTA {
        m1Manifest["BaseSystem"] = ["Info": ["Path": "094-00001.dmg"]]
        neoManifest["BaseSystem"] = ["Info": ["Path": "094-00001.dmg"]]
      }

      let m1Identity: [String: Any] = [
        "ApBoardID": "0x06",
        "ApChipID": "0x6000",
        "Info": [
          "BuildNumber": "25G83",
          "DeviceClass": "j314sap",
          "RestoreBehavior": restoreBehavior,
          "Variant": variant,
        ],
        "Manifest": m1Manifest,
      ]
      let neoIdentity: [String: Any] = [
        "ApBoardID": "0x18",
        "ApChipID": "0x8140",
        "Info": [
          "BuildNumber": "25G83",
          "DeviceClass": "j700ap",
          "RestoreBehavior": restoreBehavior,
          "Variant": variant,
        ],
        "Manifest": neoManifest,
      ]

      let manifestData = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductVersion": "26.6.2",
          "BuildIdentities": [m1Identity, neoIdentity],
        ],
        format: .xml,
        options: 0
      )
      var bless2: [String: Any] = ["Version": 2]
      if includeRestoreBundlePathInBootcaches {
        bless2["RestoreBundlePath"] = "./Restore"
      }
      let bootcachesData = try PropertyListSerialization.data(
        fromPropertyList: ["bless2": bless2],
        format: .xml,
        options: 0
      )
      let sysVerData = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductVersion": "26.6.2",
          "ProductBuildVersion": "25G83",
          "ProductUserVisibleVersion": "26.6.2",
        ],
        format: .xml,
        options: 0
      )
      let restoreVerData = try PropertyListSerialization.data(
        fromPropertyList: ["ProductVersion": "26.6.2"],
        format: .xml,
        options: 0
      )
      let platformSupportData = try PropertyListSerialization.data(
        fromPropertyList: ["SupportedBoardIds": ["j314sap", "j700ap"]],
        format: .xml,
        options: 0
      )

      func mapped(_ rel: String) -> String {
        AppleStubBuilder.archiveMemberPath(rel, isOTA: isOTA)
      }

      var files: [String: Data] = [
        mapped("BuildManifest.plist"): manifestData,
        mapped("usr/standalone/bootcaches.plist"): bootcachesData,
        mapped("SystemVersion.plist"): sysVerData,
        mapped("RestoreVersion.plist"): restoreVerData,
        mapped("PlatformSupport.plist"): platformSupportData,
        mapped("BootabilityBundle/Restore/Firmware/Bootability.dmg.trustcache"): Data(
          "trustcache".utf8),
        mapped("Firmware/Manifests/restore/\(variant)/manifest.plist"): Data("rm".utf8),
        mapped("kernelcache.release.mac13"): Data("kernelcache-m1pro".utf8),
        mapped("kernelcache.release.mac18"): Data("kernelcache-neo".utf8),
        mapped("Firmware/all_flash/iBoot.j314s.RELEASE.im4p"): Data("iboot-im4p".utf8),
        mapped("ExclaveOS.dmg.aea"): exclavePayload,
      ]
      if !omitBootabilityTree {
        files[mapped("BootabilityBundle/Restore/Bootability/Bootability.dmg")] = Data(
          "bootability-dmg".utf8
        )
      }
      if !omitBaseSystemMember {
        if isOTA {
          let split = min(65_536, baseDMGPayload.count / 2)
          let first = baseDMGPayload.subdata(in: 0..<split)
          let second = baseDMGPayload.subdata(in: split..<baseDMGPayload.count)
          let otaPatch = try Self.makeBXDIFF50PBZXStream(
            chunks: [
              (declaredUncompressed: UInt64(first.count), plain: first, xzCompress: true),
              (declaredUncompressed: UInt64(16 * 1_024 * 1_024), plain: second, xzCompress: true),
            ],
            totalUncompressedSize: UInt64(baseDMGPayload.count),
            sha1: Data(Insecure.SHA1.hash(data: baseDMGPayload))
          )
          files["AssetData/payloadv2/basesystem_patches/arm64eBaseSystem.dmg"] = otaPatch
        } else {
          files["094-00001.dmg"] = baseDMGPayload
        }
      }

      var forbidReadPaths: Set<String> = [
        mapped("ExclaveOS.dmg.aea"),
        mapped("BootabilityBundle/Restore/Bootability/Bootability.dmg"),
      ]
      if isOTA {
        forbidReadPaths.insert("AssetData/payloadv2/basesystem_patches/arm64eBaseSystem.dmg")
      } else {
        forbidReadPaths.insert("094-00001.dmg")
      }
      return InMemoryStubIPSWArchive(
        isOTA: isOTA,
        files: files,
        forbidReadEntryPaths: forbidReadPaths,
        onReadEntry: onReadEntry
      )
    }

    private static func makeBXDIFF50PBZXStream(
      chunks: [(declaredUncompressed: UInt64, plain: Data, xzCompress: Bool)],
      totalUncompressedSize: UInt64,
      sha1: Data
    ) throws -> Data {
      var pbzxBody = Data("pbzx".utf8)
      appendBE64(0x0100_0000, to: &pbzxBody)
      var totalCompressedPayload: UInt64 = 0
      for chunk in chunks {
        let encoded = chunk.xzCompress ? try encodeXZ(chunk.plain) : chunk.plain
        appendBE64(chunk.declaredUncompressed, to: &pbzxBody)
        appendBE64(UInt64(encoded.count), to: &pbzxBody)
        pbzxBody.append(encoded)
        totalCompressedPayload += UInt64(encoded.count)
      }

      var stream = Data("BXDIFF50".utf8)
      stream.append(Data(repeating: 0, count: 8))
      appendLE64(totalUncompressedSize, to: &stream)
      appendLE64(0, to: &stream)
      appendLE64(totalCompressedPayload, to: &stream)
      stream.append(sha1)
      stream.append(pbzxBody)
      return stream
    }

    private static func makeFakeUDIFDMG(size: Int) -> Data {
      var data = Data(repeating: 0x55, count: max(size, 1024))
      let trailerOffset = data.count - 512
      data.replaceSubrange(trailerOffset..<(trailerOffset + 4), with: Data("koly".utf8))
      return data
    }

    private static func crc32(_ data: Data) -> UInt32 {
      let initial = uLong(zlib.crc32(0, nil, 0))
      return data.withUnsafeBytes { raw in
        guard let ptr = raw.bindMemory(to: Bytef.self).baseAddress else { return 0 }
        return UInt32(truncatingIfNeeded: zlib.crc32(initial, ptr, uInt(raw.count)))
      }
    }

    private static func encodeXZ(_ plain: Data) throws -> Data {
      var out = Data(count: plain.count + 4096)
      let capacity = out.count
      let written: Int = out.withUnsafeMutableBytes { outRaw in
        plain.withUnsafeBytes { inRaw in
          compression_encode_buffer(
            outRaw.bindMemory(to: UInt8.self).baseAddress!,
            capacity,
            inRaw.bindMemory(to: UInt8.self).baseAddress!,
            plain.count,
            nil,
            COMPRESSION_LZMA
          )
        }
      }
      XCTAssertGreaterThan(written, 0)
      return Data(out.prefix(written))
    }

    private static func makeZIPArchive(_ members: [(String, Data, Bool)]) throws -> Data {
      var body = Data()
      var central = Data()
      var count: UInt16 = 0

      for (name, plain, deflate) in members {
        let crc = crc32(plain)
        let compressed: Data
        let method: UInt16
        if deflate {
          var out = Data(count: plain.count + 1024)
          let cap = out.count
          let n = out.withUnsafeMutableBytes { outRaw in
            plain.withUnsafeBytes { inRaw in
              compression_encode_buffer(
                outRaw.bindMemory(to: UInt8.self).baseAddress!,
                cap,
                inRaw.bindMemory(to: UInt8.self).baseAddress!,
                plain.count,
                nil,
                COMPRESSION_ZLIB
              )
            }
          }
          XCTAssertGreaterThan(n, 0)
          compressed = Data(out.prefix(n))
          method = 8
        } else {
          compressed = plain
          method = 0
        }

        let nameBytes = Data(name.utf8)
        let localOffset = UInt32(body.count)

        // Local file header
        appendLE32(0x0403_4b50, to: &body)
        appendLE16(20, to: &body)
        appendLE16(0, to: &body)
        appendLE16(method, to: &body)
        appendLE16(0, to: &body)
        appendLE16(0, to: &body)
        appendLE32(crc, to: &body)
        appendLE32(UInt32(compressed.count), to: &body)
        appendLE32(UInt32(plain.count), to: &body)
        appendLE16(UInt16(nameBytes.count), to: &body)
        appendLE16(0, to: &body)
        body.append(nameBytes)
        body.append(compressed)

        // Central directory header
        appendLE32(0x0201_4b50, to: &central)
        appendLE16(0x031E, to: &central)
        appendLE16(20, to: &central)
        appendLE16(0, to: &central)
        appendLE16(method, to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE32(crc, to: &central)
        appendLE32(UInt32(compressed.count), to: &central)
        appendLE32(UInt32(plain.count), to: &central)
        appendLE16(UInt16(nameBytes.count), to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE32(UInt32(0o100644) << 16, to: &central)
        appendLE32(localOffset, to: &central)
        central.append(nameBytes)
        count += 1
      }

      let cdOffset = UInt32(body.count)
      let cdSize = UInt32(central.count)
      body.append(central)

      // End of central directory
      appendLE32(0x0605_4b50, to: &body)
      appendLE16(0, to: &body)
      appendLE16(0, to: &body)
      appendLE16(count, to: &body)
      appendLE16(count, to: &body)
      appendLE32(cdSize, to: &body)
      appendLE32(cdOffset, to: &body)
      appendLE16(0, to: &body)
      return body
    }

    private static func makeZIP64Archive(_ members: [(String, Data, Bool)]) throws -> Data {
      var body = Data()
      var central = Data()
      var count: UInt64 = 0

      for (name, plain, deflate) in members {
        let crc = crc32(plain)
        let compressed: Data
        let method: UInt16
        if deflate {
          var out = Data(count: plain.count + 1024)
          let cap = out.count
          let n = out.withUnsafeMutableBytes { outRaw in
            plain.withUnsafeBytes { inRaw in
              compression_encode_buffer(
                outRaw.bindMemory(to: UInt8.self).baseAddress!,
                cap,
                inRaw.bindMemory(to: UInt8.self).baseAddress!,
                plain.count,
                nil,
                COMPRESSION_ZLIB
              )
            }
          }
          XCTAssertGreaterThan(n, 0)
          compressed = Data(out.prefix(n))
          method = 8
        } else {
          compressed = plain
          method = 0
        }

        let nameBytes = Data(name.utf8)
        let localOffset = UInt64(body.count)

        // Local file header
        appendLE32(0x0403_4b50, to: &body)
        appendLE16(45, to: &body)
        appendLE16(0, to: &body)
        appendLE16(method, to: &body)
        appendLE16(0, to: &body)
        appendLE16(0, to: &body)
        appendLE32(crc, to: &body)
        appendLE32(UInt32(compressed.count), to: &body)
        appendLE32(UInt32(plain.count), to: &body)
        appendLE16(UInt16(nameBytes.count), to: &body)
        appendLE16(0, to: &body)
        body.append(nameBytes)
        body.append(compressed)

        // ZIP64 extra field (0x0001) carrying 64-bit uncomp, comp, localOffset
        var extra = Data()
        appendLE16(0x0001, to: &extra)
        appendLE16(24, to: &extra)
        appendLE64(UInt64(plain.count), to: &extra)
        appendLE64(UInt64(compressed.count), to: &extra)
        appendLE64(localOffset, to: &extra)

        // Central directory header with 0xFFFF_FFFF sentinels
        appendLE32(0x0201_4b50, to: &central)
        appendLE16(0x032D, to: &central)
        appendLE16(45, to: &central)
        appendLE16(0, to: &central)
        appendLE16(method, to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE32(crc, to: &central)
        appendLE32(0xFFFF_FFFF, to: &central)
        appendLE32(0xFFFF_FFFF, to: &central)
        appendLE16(UInt16(nameBytes.count), to: &central)
        appendLE16(UInt16(extra.count), to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE16(0, to: &central)
        appendLE32(UInt32(0o100644) << 16, to: &central)
        appendLE32(0xFFFF_FFFF, to: &central)
        central.append(nameBytes)
        central.append(extra)
        count += 1
      }

      let cdOffset = UInt64(body.count)
      let cdSize = UInt64(central.count)
      body.append(central)

      let zip64EOCDOffset = UInt64(body.count)
      // ZIP64 End of Central Directory Record (56 bytes)
      appendLE32(0x0606_4b50, to: &body)
      appendLE64(44, to: &body)
      appendLE16(45, to: &body)
      appendLE16(45, to: &body)
      appendLE32(0, to: &body)
      appendLE32(0, to: &body)
      appendLE64(count, to: &body)
      appendLE64(count, to: &body)
      appendLE64(cdSize, to: &body)
      appendLE64(cdOffset, to: &body)

      // ZIP64 End of Central Directory Locator (20 bytes)
      appendLE32(0x0706_4b50, to: &body)
      appendLE32(0, to: &body)
      appendLE64(zip64EOCDOffset, to: &body)
      appendLE32(1, to: &body)

      // Standard EOCD with ZIP64 sentinel values (22 bytes)
      appendLE32(0x0605_4b50, to: &body)
      appendLE16(0, to: &body)
      appendLE16(0, to: &body)
      appendLE16(0xFFFF, to: &body)
      appendLE16(0xFFFF, to: &body)
      appendLE32(0xFFFF_FFFF, to: &body)
      appendLE32(0xFFFF_FFFF, to: &body)
      appendLE16(0, to: &body)
      return body
    }

    private static func appendLE16(_ v: UInt16, to data: inout Data) {
      var le = v.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func appendLE32(_ v: UInt32, to data: inout Data) {
      var le = v.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func appendLE64(_ v: UInt64, to data: inout Data) {
      var le = v.littleEndian
      withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func appendBE64(_ v: UInt64, to data: inout Data) {
      var be = v.bigEndian
      withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }
  }

  // MARK: - Test Doubles

  private final class InMemoryStubIPSWArchive: StubIPSWArchive, @unchecked Sendable {
    let isOTA: Bool
    let files: [String: Data]
    let forbidReadEntryPaths: Set<String>
    let onReadEntry: (@Sendable (String) -> Void)?

    init(
      isOTA: Bool,
      files: [String: Data],
      forbidReadEntryPaths: Set<String> = [],
      onReadEntry: (@Sendable (String) -> Void)? = nil
    ) {
      self.isOTA = isOTA
      self.files = files
      self.forbidReadEntryPaths = forbidReadEntryPaths
      self.onReadEntry = onReadEntry
    }

    func listEntryPaths() throws -> [String] {
      files.keys.sorted()
    }

    func entryInfo(at path: String) throws -> StubIPSWEntryInfo? {
      guard let data = files[path] else { return nil }
      let crc = data.withUnsafeBytes { raw -> UInt32 in
        guard let ptr = raw.bindMemory(to: Bytef.self).baseAddress else { return 0 }
        let initial = uLong(zlib.crc32(0, nil, 0))
        return UInt32(truncatingIfNeeded: zlib.crc32(initial, ptr, uInt(raw.count)))
      }
      return StubIPSWEntryInfo(
        path: path,
        uncompressedSize: UInt64(data.count),
        crc32: crc
      )
    }

    func readEntry(at path: String) throws -> Data {
      onReadEntry?(path)
      if forbidReadEntryPaths.contains(path) {
        throw AppleStubBuilderError.ipswArchiveError(
          "readEntry forbidden for large streaming member: \(path)"
        )
      }
      guard let data = files[path] else {
        throw AppleStubBuilderError.ipswArchiveError("missing mock IPSW entry: \(path)")
      }
      return data
    }

    func streamEntry(
      at path: String,
      chunkSize: Int,
      consumer: (Data) throws -> Void
    ) throws {
      guard let data = files[path] else {
        throw AppleStubBuilderError.ipswArchiveError("missing mock IPSW entry: \(path)")
      }
      var offset = 0
      while offset < data.count {
        let end = min(offset + chunkSize, data.count)
        try consumer(data.subdata(in: offset..<end))
        offset = end
      }
    }
  }

  private struct MockStubIPSWFetcher: StubIPSWFetching {
    let archive: any StubIPSWArchive

    func openArchive(
      source: StubIPSWSource,
      stagingDirectory: URL
    ) throws -> any StubIPSWArchive {
      archive
    }
  }

  private final class MockStubImageDecryptor: StubImageDecrypting, @unchecked Sendable {
    let decryptedDMG: Data
    var decryptedInputs: [(input: URL, sha256: String)] = []

    init(decryptedDMG: Data) {
      self.decryptedDMG = decryptedDMG
    }

    func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {
      decryptedInputs.append((input, expectedSHA256))
      if input.lastPathComponent == "arm64eBaseSystem.dmg" {
        try decryptedDMG.write(to: output)
      } else {
        try Data("DECRYPTED-EXCLAVE-OS-PAYLOAD".utf8).write(to: output)
      }
    }

    func extractFirmwareRanges(
      recipePath: URL,
      expectedSHA256: String,
      outputDirectory: URL
    ) async throws {}

    func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {}
  }

  private enum PlistFieldOverride {
    case `default`
    case omit
    case value(Any)
  }

  private final class MockStubMountController: StubMountControlling, @unchecked Sendable {
    var bootableCalls: [(path: String, bootable: Bool)] = []
    var immutableCalls: [(path: String, immutable: Bool)] = []
    var finderInfoPaths: [String] = []
    var attachCalls: [(image: URL, mountPoint: URL, readOnly: Bool)] = []
    var detachCalls: [(mountPoint: URL, force: Bool)] = []
    var deviceIdentities: [String: StubPathDeviceIdentity] = [:]
    var onAttach: ((URL) -> Void)?
    var failNonForceDetach = false
    var failForceDetach = false
    var throwOnStatPath: String?
    var bootableError: Error?
    var mountedVolumeIdentityOverride: StubMountedVolumeIdentity?
    var onStatMountedVolumeFD: ((Int32) -> Void)?

    func setAPFSVolumeBootable(mountPath: URL, bootable: Bool) throws {
      if let bootableError {
        throw bootableError
      }
      bootableCalls.append((mountPath.path, bootable))
    }

    func isAPFSVolumeBootable(mountPath: URL) throws -> Bool {
      bootableCalls.last { $0.path == mountPath.path }?.bootable ?? false
    }

    func setImmutableFlag(at url: URL, immutable: Bool) throws {
      immutableCalls.append((url.path, immutable))
    }

    func setFinderCustomIconFlag(at directoryURL: URL) throws {
      finderInfoPaths.append(directoryURL.path)
    }

    func attachDiskImage(
      imageURL: URL,
      mountPoint: URL,
      readOnly: Bool
    ) throws -> StubAttachedDiskImage {
      attachCalls.append((imageURL, mountPoint, readOnly))
      onAttach?(mountPoint)
      return StubAttachedDiskImage(mountPoint: mountPoint, deviceNode: "/dev/disk9s1")
    }

    func detachDiskImage(mountPoint: URL, force: Bool) throws {
      detachCalls.append((mountPoint, force))
      if failNonForceDetach && !force {
        throw AppleStubBuilderError.ramdiskOperationFailed("resource busy")
      }
      if failForceDetach && force {
        throw AppleStubBuilderError.ramdiskOperationFailed("resource busy (force)")
      }
    }

    func statDeviceIdentity(at url: URL) throws -> StubPathDeviceIdentity? {
      let key = url.standardizedFileURL.path
      if throwOnStatPath == key {
        throw AppleStubBuilderError.ramdiskOperationFailed("simulated EIO on lstat")
      }
      return deviceIdentities[key]
    }

    func statMountedVolumeIdentity(atFD fd: Int32) throws -> StubMountedVolumeIdentity {
      onStatMountedVolumeFD?(fd)
      if let override = mountedVolumeIdentityOverride {
        return override
      }
      return StubMountedVolumeIdentity(
        mountedFromDevice: "/dev/disk4s1",
        mountPoint: "/Volumes/Omarchy",
        isReadOnly: true
      )
    }
  }

  private final class MockStubDiskCommandRunner: StubDiskCommandRunning, @unchecked Sendable {
    let sourceVGID: String
    let sourcePrebootMount: String
    let targetPartitionUUID: String
    let targetInitialMount: String
    let targetSharesSourceContainer: Bool
    let targetCapacityInUseBytes: UInt64
    let targetEncrypted: Bool
    let targetCryptoUsers: [[String: Any]]
    let failTargetListUsers: Bool
    let includeFailingExternalContainer: Bool
    var queriedVolumeGroupContainers: [String] = []
    let targetInfoFileVault: Bool
    let targetInfoLocked: Bool
    let targetListFileVaultOverride: PlistFieldOverride
    let targetInfoFileVaultOverride: PlistFieldOverride
    let targetInfoLockedOverride: PlistFieldOverride
    let targetInitiallyMounted: Bool
    let failTargetReadOnlyMount: Bool
    let failTargetUnmount: Bool
    let corruptSourceDataRole: Bool
    var onTargetUnmount: (() -> Void)?
    let includeSecondSourceMacOSGroup: Bool
    let corruptTargetVGMemberDevice: Bool
    let extraTargetVGMember: [String: Any]?
    let simulateSpuriousAddVolumeMountErrorForRole:
      (role: String, stillCreateVolume: Bool, throwError: Bool)?
    let stubVGID: String
    let stubSystemUUID: String
    let stubDataUUID: String
    let stubPrebootUUID: String
    let stubRecoveryUUID: String
    let stubSystemMount: String
    let stubDataMount: String
    let stubPrebootMount: String
    let stubRecoveryMount: String
    let extraTargetVolumeInfo: [String: [String: Any]]
    let extraTargetVolumeCryptoUsers: [String: [[String: Any]]]
    let injectPostPrepUpdateVolume: [String: Any]?

    var recordedActions: [[String]] = []
    private var targetVolumes: [[String: Any]]
    private var targetVolumeGroups: [[String: Any]] = []
    private var mountedStubData = false
    private var targetInitialCurrentlyMounted: Bool

    init(
      sourceVGID: String,
      sourcePrebootMount: String,
      targetPartitionUUID: String,
      targetInitialMount: String,
      targetSharesSourceContainer: Bool,
      targetCapacityInUseBytes: UInt64,
      targetEncrypted: Bool,
      targetCryptoUsers: [[String: Any]] = [],
      failTargetListUsers: Bool = false,
      includeFailingExternalContainer: Bool = false,
      targetInfoFileVault: Bool = false,
      targetInfoLocked: Bool = false,
      targetListFileVaultOverride: PlistFieldOverride = .default,
      targetInfoFileVaultOverride: PlistFieldOverride = .default,
      targetInfoLockedOverride: PlistFieldOverride = .default,
      targetInitiallyMounted: Bool = true,
      failTargetReadOnlyMount: Bool = false,
      failTargetUnmount: Bool = false,
      corruptSourceDataRole: Bool = false,
      includeSecondSourceMacOSGroup: Bool = false,
      corruptTargetVGMemberDevice: Bool = false,
      extraTargetVGMember: [String: Any]? = nil,
      simulateSpuriousAddVolumeMountErrorForRole: (
        role: String, stillCreateVolume: Bool, throwError: Bool
      )? = nil,
      stubVGID: String,
      stubSystemUUID: String,
      stubDataUUID: String,
      stubPrebootUUID: String,
      stubRecoveryUUID: String,
      stubSystemMount: String,
      stubDataMount: String,
      stubPrebootMount: String,
      stubRecoveryMount: String,
      targetRoles: [String] = [],
      extraTargetVolumes: [[String: Any]] = [],
      extraTargetVolumeInfo: [String: [String: Any]] = [:],
      extraTargetVolumeCryptoUsers: [String: [[String: Any]]] = [:],
      injectPostPrepUpdateVolume: [String: Any]? = nil
    ) {
      self.sourceVGID = sourceVGID
      self.sourcePrebootMount = sourcePrebootMount
      self.targetPartitionUUID = targetPartitionUUID
      self.targetInitialMount = targetInitialMount
      self.targetSharesSourceContainer = targetSharesSourceContainer
      self.targetCapacityInUseBytes = targetCapacityInUseBytes
      self.targetEncrypted = targetEncrypted
      self.targetCryptoUsers = targetCryptoUsers
      self.failTargetListUsers = failTargetListUsers
      self.includeFailingExternalContainer = includeFailingExternalContainer
      self.targetInfoFileVault = targetInfoFileVault
      self.targetInfoLocked = targetInfoLocked
      self.targetListFileVaultOverride = targetListFileVaultOverride
      self.targetInfoFileVaultOverride = targetInfoFileVaultOverride
      self.targetInfoLockedOverride = targetInfoLockedOverride
      self.targetInitiallyMounted = targetInitiallyMounted
      self.targetInitialCurrentlyMounted = targetInitiallyMounted
      self.failTargetReadOnlyMount = failTargetReadOnlyMount
      self.failTargetUnmount = failTargetUnmount
      self.corruptSourceDataRole = corruptSourceDataRole
      self.includeSecondSourceMacOSGroup = includeSecondSourceMacOSGroup
      self.corruptTargetVGMemberDevice = corruptTargetVGMemberDevice
      self.extraTargetVGMember = extraTargetVGMember
      self.simulateSpuriousAddVolumeMountErrorForRole = simulateSpuriousAddVolumeMountErrorForRole
      self.stubVGID = stubVGID
      self.stubSystemUUID = stubSystemUUID
      self.stubDataUUID = stubDataUUID
      self.stubPrebootUUID = stubPrebootUUID
      self.stubRecoveryUUID = stubRecoveryUUID
      self.stubSystemMount = stubSystemMount
      self.stubDataMount = stubDataMount
      self.stubPrebootMount = stubPrebootMount
      self.stubRecoveryMount = stubRecoveryMount
      self.extraTargetVolumeInfo = extraTargetVolumeInfo
      self.extraTargetVolumeCryptoUsers = extraTargetVolumeCryptoUsers
      self.injectPostPrepUpdateVolume = injectPostPrepUpdateVolume

      // Matches real macOS `diskutil apfs list -plist`, which omits `MountPoint`
      // and `APFSVolumeGroupID` (those are queried via `diskutil info -plist`).
      var targetVolEntry: [String: Any] = [
        "DeviceIdentifier": "disk4s1",
        "APFSVolumeUUID": stubDataUUID,
        "Name": "Omarchy",
        "Roles": targetRoles,
        "CapacityInUse": NSNumber(value: targetCapacityInUseBytes),
        "Encryption": targetEncrypted,
      ]
      switch targetListFileVaultOverride {
      case .default:
        targetVolEntry["FileVault"] = false
      case .omit:
        break
      case .value(let raw):
        targetVolEntry["FileVault"] = raw
      }
      self.targetVolumes = [targetVolEntry] + extraTargetVolumes
    }

    func runDiskutilPlist(_ arguments: [String]) throws -> Data {
      if arguments == ["list", "-plist"] {
        let plist: [String: Any] = [
          "WholeDisks": ["disk0", "disk3", "disk4"],
          "AllDisksAndPartitions": [
            [
              "DeviceIdentifier": "disk0",
              "Partitions": [
                ["DeviceIdentifier": "disk0s2", "Content": "Apple_APFS"],
                ["DeviceIdentifier": "disk0s4", "Content": "Apple_APFS"],
              ],
            ]
          ],
        ]
        return try encodePlist(plist)
      }

      if arguments.count == 4 && arguments[0] == "apfs" && arguments[1] == "listUsers"
        && arguments[3] == "-plist"
      {
        if failTargetListUsers {
          throw AppleStubBuilderError.diskutilFailed(
            command: "diskutil apfs listUsers",
            detail: "injected listUsers failure"
          )
        }
        let users = extraTargetVolumeCryptoUsers[arguments[2]] ?? targetCryptoUsers
        return try encodePlist(["Users": users])
      }

      if arguments == ["info", "-plist", "disk0s4"] {
        let plist: [String: Any] = [
          "DeviceIdentifier": "disk0s4",
          "Content": "Apple_APFS",
          "DiskUUID": targetPartitionUUID,
          "PartitionMapPartitionOffset": NSNumber(value: 200_000_000_000 as UInt64),
          "Size": NSNumber(value: 5_000_000_000 as UInt64),
        ]
        return try encodePlist(plist)
      }

      if arguments == ["apfs", "list", "-plist"] {
        var sourceVolumes: [[String: Any]] = [
          [
            "DeviceIdentifier": "disk3s1",
            "APFSVolumeUUID": "33333333-1111-4111-8111-000000000001",
            "Name": "Macintosh HD",
            "Roles": ["System"],
            "CapacityInUse": NSNumber(value: 10_000_000_000 as UInt64),
          ],
          [
            "DeviceIdentifier": "disk3s5",
            "APFSVolumeUUID": "33333333-5555-4555-8555-000000000005",
            "Name": "Macintosh HD - Data",
            "Roles": corruptSourceDataRole ? ["VM"] : ["Data"],
            "CapacityInUse": NSNumber(value: 40_000_000_000 as UInt64),
          ],
          [
            "DeviceIdentifier": "disk3s2",
            "APFSVolumeUUID": "33333333-2222-4222-8222-000000000002",
            "Name": "Preboot",
            "Roles": ["Preboot"],
            "CapacityInUse": NSNumber(value: 500_000_000 as UInt64),
          ],
        ]
        if includeSecondSourceMacOSGroup {
          sourceVolumes.append([
            "DeviceIdentifier": "disk3s3",
            "APFSVolumeUUID": "33333333-3333-4333-8333-000000000003",
            "Name": "macOS Beta",
            "Roles": ["System"],
            "CapacityInUse": NSNumber(value: 10_000_000_000 as UInt64),
          ])
          sourceVolumes.append([
            "DeviceIdentifier": "disk3s4",
            "APFSVolumeUUID": "33333333-4444-4444-8444-000000000004",
            "Name": "macOS Beta - Data",
            "Roles": ["Data"],
            "CapacityInUse": NSNumber(value: 12_000_000_000 as UInt64),
          ])
        }
        let sourceContainer: [String: Any] = [
          "ContainerReference": "disk3",
          "APFSContainerUUID": "33333333-0000-4000-8000-000000000003",
          "DesignatedPhysicalStore": targetSharesSourceContainer ? "disk0s4" : "disk0s2",
          "Volumes": sourceVolumes,
        ]
        var containers: [[String: Any]] = [sourceContainer]
        if !targetSharesSourceContainer {
          containers.append([
            "ContainerReference": "disk4",
            "APFSContainerUUID": "44444444-0000-4000-8000-000000000004",
            "DesignatedPhysicalStore": "disk0s4",
            "Volumes": targetVolumes,
          ])
        }
        if includeFailingExternalContainer {
          containers.append([
            "ContainerReference": "disk9",
            "APFSContainerUUID": "99999999-0000-4000-8000-000000000009",
            "DesignatedPhysicalStore": "disk5s2",
            "Volumes": [
              [
                "DeviceIdentifier": "disk9s1",
                "APFSVolumeUUID": "99999999-1111-4111-8111-000000000001",
                "Name": "External Backup",
                "Roles": ["System"],
              ]
            ],
          ])
        }
        return try encodePlist(["Containers": containers])
      }

      if arguments == ["apfs", "list", "disk4", "-plist"] {
        return try encodePlist([
          "Containers": [
            [
              "ContainerReference": "disk4",
              "APFSContainerUUID": "44444444-0000-4000-8000-000000000004",
              "DesignatedPhysicalStore": "disk0s4",
              "Volumes": targetVolumes,
            ]
          ]
        ])
      }

      if arguments.count == 4 && arguments[0] == "apfs" && arguments[1] == "listVolumeGroups"
        && arguments[3] == "-plist"
      {
        queriedVolumeGroupContainers.append(arguments[2])
        if includeFailingExternalContainer && arguments[2] == "disk9" {
          throw AppleStubBuilderError.diskutilFailed(
            command: "diskutil apfs listVolumeGroups disk9",
            detail: "external drive disconnected or unreadable"
          )
        }
      }

      if arguments == ["apfs", "listVolumeGroups", "disk3", "-plist"] {
        var groups: [[String: Any]] = [
          [
            "APFSVolumeGroupUUID": sourceVGID,
            "Volumes": [
              ["DeviceIdentifier": "disk3s1", "Role": "System"],
              ["DeviceIdentifier": "disk3s5", "Role": "Data"],
            ],
          ]
        ]
        if includeSecondSourceMacOSGroup {
          groups.append([
            "APFSVolumeGroupUUID": "77777777-7777-4777-8777-777777777777",
            "Volumes": [
              ["DeviceIdentifier": "disk3s3", "Role": "System"],
              ["DeviceIdentifier": "disk3s4", "Role": "Data"],
            ],
          ])
        }
        return try encodePlist([
          "Containers": [
            [
              "ContainerReference": "disk3",
              "VolumeGroups": groups,
            ]
          ]
        ])
      }

      if arguments == ["apfs", "listVolumeGroups", "disk4", "-plist"] {
        return try encodePlist([
          "Containers": [
            [
              "ContainerReference": "disk4",
              "VolumeGroups": targetVolumeGroups,
            ]
          ]
        ])
      }

      if arguments.count == 3, arguments[0] == "info", arguments[1] == "-plist" {
        if arguments[2] == "disk4s1" {
          var dict: [String: Any] = [
            "DeviceIdentifier": "disk4s1"
          ]
          switch targetInfoFileVaultOverride {
          case .default:
            dict["FileVault"] = targetInfoFileVault
          case .omit:
            break
          case .value(let raw):
            dict["FileVault"] = raw
          }
          switch targetInfoLockedOverride {
          case .default:
            dict["Locked"] = targetInfoLocked
          case .omit:
            break
          case .value(let raw):
            dict["Locked"] = raw
          }
          if mountedStubData {
            dict["MountPoint"] = stubDataMount
          } else if targetInitialCurrentlyMounted {
            dict["MountPoint"] = targetInitialMount
          }
          return try encodePlist(dict)
        }
        if let extraInfo = extraTargetVolumeInfo[arguments[2]] {
          return try encodePlist(extraInfo)
        }
        let mountByDev: [String: String] = [
          "disk4s2": stubSystemMount,
          "disk4s3": stubPrebootMount,
          "disk4s4": stubRecoveryMount,
          "disk3s2": sourcePrebootMount,
        ]
        if let mp = mountByDev[arguments[2]] {
          return try encodePlist([
            "DeviceIdentifier": arguments[2],
            "MountPoint": mp,
          ])
        }
      }

      throw AppleStubBuilderError.diskutilFailed(
        command: "diskutil \(arguments.joined(separator: " "))",
        detail: "unmocked plist command"
      )
    }

    @discardableResult
    func runDiskutilAction(_ arguments: [String]) throws -> String {
      recordedActions.append(arguments)
      if arguments == ["mount", "readOnly", "nobrowse", "disk4s1"] {
        if failTargetReadOnlyMount {
          throw AppleStubBuilderError.diskutilFailed(
            command: "diskutil mount readOnly nobrowse disk4s1",
            detail: "status 1: mount failed"
          )
        }
        targetInitialCurrentlyMounted = true
      } else if arguments == ["unmount", "disk4s1"] {
        onTargetUnmount?()
        if failTargetUnmount {
          throw AppleStubBuilderError.diskutilFailed(
            command: "diskutil unmount disk4s1",
            detail: "status 1: unmount EBUSY"
          )
        }
        targetInitialCurrentlyMounted = false
      } else if arguments == ["mount", "disk4s1"] {
        mountedStubData = true
      } else if arguments == ["apfs", "changeVolumeRole", "disk4s1", "D"] {
        targetVolumes[0]["Roles"] = ["Data"]
      } else if arguments.prefix(2) == ["rename", "disk4s1"], arguments.count == 3 {
        targetVolumes[0]["Name"] = arguments[2]
      } else if arguments.prefix(3) == ["apfs", "addVolume", "disk4"] {
        if let roleIdx = arguments.firstIndex(of: "-role"), roleIdx + 1 < arguments.count {
          let roleCode = arguments[roleIdx + 1]
          let spurious =
            simulateSpuriousAddVolumeMountErrorForRole?.role == roleCode
            ? simulateSpuriousAddVolumeMountErrorForRole : nil
          let shouldCreate = spurious?.stillCreateVolume ?? true
          if shouldCreate {
            switch roleCode {
            case "S":
              targetVolumes.append([
                "DeviceIdentifier": "disk4s2",
                "APFSVolumeUUID": stubSystemUUID,
                "Name": arguments[4],
                "Roles": ["System"],
                "CapacityInUse": NSNumber(value: 0 as UInt64),
              ])
              var vgMembers: [[String: Any]] = [
                [
                  "DeviceIdentifier": corruptTargetVGMemberDevice ? "disk4s99" : "disk4s2",
                  "Role": "System",
                ],
                ["DeviceIdentifier": "disk4s1", "Role": "Data"],
              ]
              if let extraTargetVGMember {
                vgMembers.append(extraTargetVGMember)
              }
              targetVolumeGroups = [
                [
                  "APFSVolumeGroupUUID": stubVGID,
                  "Volumes": vgMembers,
                ]
              ]
            case "B":
              targetVolumes.append([
                "DeviceIdentifier": "disk4s3",
                "APFSVolumeUUID": stubPrebootUUID,
                "Name": "Preboot",
                "Roles": ["Preboot"],
                "CapacityInUse": NSNumber(value: 0 as UInt64),
              ])
            case "R":
              targetVolumes.append([
                "DeviceIdentifier": "disk4s4",
                "APFSVolumeUUID": stubRecoveryUUID,
                "Name": "Recovery",
                "Roles": ["Recovery"],
                "CapacityInUse": NSNumber(value: 0 as UInt64),
              ])
              if let postPrepUpdate = injectPostPrepUpdateVolume {
                targetVolumes.append(postPrepUpdate)
              }
            default:
              break
            }
          }
          if let spurious {
            if spurious.throwError {
              throw AppleStubBuilderError.diskutilFailed(
                command: "diskutil \(arguments.joined(separator: " "))",
                detail: "status 1: Mounting APFS Volume failed"
              )
            }
            return "Creating APFS Volume\nMounting APFS Volume\nError: -69842"
          }
        }
      }
      return ""
    }

    private func encodePlist(_ object: Any) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
    }
  }

  private final class MockAppleCDNURLProtocol: URLProtocol, @unchecked Sendable {
    enum Response: Sendable {
      case http(url: URL, statusCode: Int, headers: [String: String], body: Data)
      case error(any Error)
      case hang(onStart: @Sendable () -> Void, onStop: @Sendable () -> Void)
    }

    private static let lock = NSLock()
    // Guarded by `lock`.
    nonisolated(unsafe) private static var handler: (@Sendable (URLRequest) -> Response)?
    private let callbackLock = NSLock()
    nonisolated(unsafe) private var stopCallback: (@Sendable () -> Void)?

    static func install(_ newHandler: @escaping @Sendable (URLRequest) -> Response) {
      lock.withLock { handler = newHandler }
    }

    static func reset() {
      lock.withLock { handler = nil }
    }

    static func parseByteRange(_ header: String) -> (Int, Int)? {
      guard header.hasPrefix("bytes=") else { return nil }
      let parts = header.dropFirst("bytes=".count).split(separator: "-")
      guard parts.count == 2, let start = Int(parts[0]), let end = Int(parts[1]), start <= end
      else {
        return nil
      }
      return (start, end)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
      let current = Self.lock.withLock { Self.handler }
      guard let current else {
        client?.urlProtocol(self, didFailWithError: URLError(.badURL))
        return
      }
      switch current(request) {
      case .error(let error):
        client?.urlProtocol(self, didFailWithError: error)
      case .http(let url, let statusCode, let headers, let body):
        let response = HTTPURLResponse(
          url: url,
          statusCode: statusCode,
          httpVersion: "HTTP/1.1",
          headerFields: headers
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !body.isEmpty {
          client?.urlProtocol(self, didLoad: body)
        }
        client?.urlProtocolDidFinishLoading(self)
      case .hang(let onStart, let onStop):
        callbackLock.withLock { stopCallback = onStop }
        onStart()
      }
    }

    override func stopLoading() {
      let callback = callbackLock.withLock { () -> (@Sendable () -> Void)? in
        let cb = stopCallback
        stopCallback = nil
        return cb
      }
      callback?()
    }
  }
#endif
