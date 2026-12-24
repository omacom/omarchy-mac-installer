#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest
  import zlib

  @testable import OmarchyAppleInstallerTrustCore

  final class PayloadZIPArchiveTests: XCTestCase {
    // MARK: - Synthetic Archive Builders

    struct SyntheticZIPEntry {
      let path: String
      let data: Data
      let method: UInt16  // 0 = STORE, 8 = DEFLATE
      let externalMode: UInt32
      let forceZIP64: Bool
      let overrideCRC32: UInt32?
      let overrideUncompressedSize: UInt64?

      init(
        path: String,
        data: Data,
        method: UInt16 = 0,
        externalMode: UInt32 = 0o100644,
        forceZIP64: Bool = false,
        overrideCRC32: UInt32? = nil,
        overrideUncompressedSize: UInt64? = nil
      ) {
        self.path = path
        self.data = data
        self.method = method
        self.externalMode = externalMode
        self.forceZIP64 = forceZIP64
        self.overrideCRC32 = overrideCRC32
        self.overrideUncompressedSize = overrideUncompressedSize
      }
    }

    static func deflateRaw(_ input: Data) throws -> Data {
      if input.isEmpty { return Data([0x03, 0x00]) }
      let cap = max(64, input.count + 1024)
      var out = Data(count: cap)
      let written = input.withUnsafeBytes { src in
        out.withUnsafeMutableBytes { dst in
          compression_encode_buffer(
            dst.bindMemory(to: UInt8.self).baseAddress!,
            cap,
            src.bindMemory(to: UInt8.self).baseAddress!,
            input.count,
            nil,
            COMPRESSION_ZLIB
          )
        }
      }
      guard written > 0 else {
        throw NSError(domain: "PayloadZIPArchiveTests", code: 1)
      }
      return out.prefix(written)
    }

    static func buildZIP(_ entries: [SyntheticZIPEntry]) throws -> Data {
      var archive = Data()
      var centralDirectory = Data()

      func appendUInt16(_ target: inout Data, _ value: UInt16) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { target.append(contentsOf: $0) }
      }
      func appendUInt32(_ target: inout Data, _ value: UInt32) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { target.append(contentsOf: $0) }
      }
      func appendUInt64(_ target: inout Data, _ value: UInt64) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { target.append(contentsOf: $0) }
      }

      var needsZIP64EOCD = false
      for entry in entries {
        let localOffset = UInt64(archive.count)
        let nameData = Data(entry.path.utf8)
        let compressed = entry.method == 8 ? try deflateRaw(entry.data) : entry.data
        let crc = entry.overrideCRC32 ?? StreamingCRC32.checksum(entry.data)

        let uncompressedSize = entry.overrideUncompressedSize ?? UInt64(entry.data.count)
        var localExtra = Data()
        let localCompField: UInt32
        let localUncompField: UInt32
        if entry.forceZIP64 {
          needsZIP64EOCD = true
          localCompField = 0xFFFF_FFFF
          localUncompField = 0xFFFF_FFFF
          appendUInt16(&localExtra, 0x0001)
          appendUInt16(&localExtra, 16)
          appendUInt64(&localExtra, uncompressedSize)
          appendUInt64(&localExtra, UInt64(compressed.count))
        } else {
          localCompField = UInt32(compressed.count)
          localUncompField = UInt32(uncompressedSize)
        }

        // Local file header
        appendUInt32(&archive, 0x0403_4B50)
        appendUInt16(&archive, entry.forceZIP64 ? 45 : 20)
        appendUInt16(&archive, 0)
        appendUInt16(&archive, entry.method)
        appendUInt16(&archive, 0)
        appendUInt16(&archive, 0)
        appendUInt32(&archive, crc)
        appendUInt32(&archive, localCompField)
        appendUInt32(&archive, localUncompField)
        appendUInt16(&archive, UInt16(nameData.count))
        appendUInt16(&archive, UInt16(localExtra.count))
        archive.append(nameData)
        archive.append(localExtra)
        archive.append(compressed)

        // Central directory header
        var cdExtra = Data()
        let cdCompField: UInt32
        let cdUncompField: UInt32
        let cdOffsetField: UInt32
        if entry.forceZIP64 {
          cdCompField = 0xFFFF_FFFF
          cdUncompField = 0xFFFF_FFFF
          cdOffsetField = 0xFFFF_FFFF
          appendUInt16(&cdExtra, 0x0001)
          appendUInt16(&cdExtra, 24)
          appendUInt64(&cdExtra, uncompressedSize)
          appendUInt64(&cdExtra, UInt64(compressed.count))
          appendUInt64(&cdExtra, localOffset)
        } else {
          cdCompField = UInt32(compressed.count)
          cdUncompField = UInt32(uncompressedSize)
          cdOffsetField = UInt32(localOffset)
        }

        appendUInt32(&centralDirectory, 0x0201_4B50)
        appendUInt16(&centralDirectory, (3 << 8) | (entry.forceZIP64 ? 45 : 20))
        appendUInt16(&centralDirectory, entry.forceZIP64 ? 45 : 20)
        appendUInt16(&centralDirectory, 0)
        appendUInt16(&centralDirectory, entry.method)
        appendUInt16(&centralDirectory, 0)
        appendUInt16(&centralDirectory, 0)
        appendUInt32(&centralDirectory, crc)
        appendUInt32(&centralDirectory, cdCompField)
        appendUInt32(&centralDirectory, cdUncompField)
        appendUInt16(&centralDirectory, UInt16(nameData.count))
        appendUInt16(&centralDirectory, UInt16(cdExtra.count))
        appendUInt16(&centralDirectory, 0)
        appendUInt16(&centralDirectory, 0)
        appendUInt16(&centralDirectory, 0)
        appendUInt32(&centralDirectory, entry.externalMode << 16)
        appendUInt32(&centralDirectory, cdOffsetField)
        centralDirectory.append(nameData)
        centralDirectory.append(cdExtra)
      }

      let cdOffset = UInt64(archive.count)
      archive.append(centralDirectory)

      if needsZIP64EOCD {
        let zip64EOCDOffset = UInt64(archive.count)
        // ZIP64 EOCD record
        appendUInt32(&archive, 0x0606_4B50)
        appendUInt64(&archive, 44)
        appendUInt16(&archive, 45)
        appendUInt16(&archive, 45)
        appendUInt32(&archive, 0)
        appendUInt32(&archive, 0)
        appendUInt64(&archive, UInt64(entries.count))
        appendUInt64(&archive, UInt64(entries.count))
        appendUInt64(&archive, UInt64(centralDirectory.count))
        appendUInt64(&archive, cdOffset)

        // ZIP64 EOCD locator
        appendUInt32(&archive, 0x0706_4B50)
        appendUInt32(&archive, 0)
        appendUInt64(&archive, zip64EOCDOffset)
        appendUInt32(&archive, 1)
      }

      // Standard EOCD
      appendUInt32(&archive, 0x0605_4B50)
      appendUInt16(&archive, 0)
      appendUInt16(&archive, 0)
      appendUInt16(&archive, needsZIP64EOCD ? 0xFFFF : UInt16(entries.count))
      appendUInt16(&archive, needsZIP64EOCD ? 0xFFFF : UInt16(entries.count))
      appendUInt32(&archive, needsZIP64EOCD ? 0xFFFF_FFFF : UInt32(centralDirectory.count))
      appendUInt32(&archive, needsZIP64EOCD ? 0xFFFF_FFFF : UInt32(cdOffset))
      appendUInt16(&archive, 0)
      return archive
    }

    static func openArchive(from zipBytes: Data, fileName: String = "payload.zip", in dir: URL)
      throws -> (PayloadZIPArchive, URL)
    {
      let url = dir.appendingPathComponent(fileName, isDirectory: false)
      try zipBytes.write(to: url)
      let fh = try FileHandle(forReadingFrom: url)
      var st = stat()
      XCTAssertEqual(fstat(fh.fileDescriptor, &st), 0)
      let digest = SHA256Digest(hashing: zipBytes)
      let archive = try PayloadZIPArchive(
        fileHandle: fh,
        fileName: fileName,
        totalSizeBytes: UInt64(zipBytes.count),
        containerSHA256: digest,
        expectedDeviceID: st.st_dev,
        expectedInode: st.st_ino
      )
      return (archive, url)
    }

    static func makeGzipTar(entries: [(path: String, data: Data, usePAX: Bool)]) throws -> Data {
      var tar = Data()

      func makeHeader(name: String, size: Int, typeFlag: UInt8) -> Data {
        var header = Data(count: 512)
        let nameBytes = Array(name.utf8.prefix(100))
        header.replaceSubrange(0..<nameBytes.count, with: nameBytes)
        let modeBytes = Array("0000644\0".utf8)
        header.replaceSubrange(100..<(100 + modeBytes.count), with: modeBytes)
        let uidBytes = Array("0000000\0".utf8)
        header.replaceSubrange(108..<(108 + uidBytes.count), with: uidBytes)
        header.replaceSubrange(116..<(116 + uidBytes.count), with: uidBytes)
        let sizeStr = String(format: "%011o\0", size)
        let sizeBytes = Array(sizeStr.utf8)
        header.replaceSubrange(124..<(124 + sizeBytes.count), with: sizeBytes)
        let mtimeBytes = Array("00000000000\0".utf8)
        header.replaceSubrange(136..<(136 + mtimeBytes.count), with: mtimeBytes)
        header.replaceSubrange(148..<156, with: Array(repeating: UInt8(0x20), count: 8))
        header[156] = typeFlag
        let magicBytes = Array("ustar\0".utf8)
        header.replaceSubrange(257..<(257 + magicBytes.count), with: magicBytes)
        header[263] = UInt8(ascii: "0")
        header[264] = UInt8(ascii: "0")
        var sum: UInt32 = 0
        for byte in header { sum += UInt32(byte) }
        let sumStr = String(format: "%06o\0 ", sum)
        header.replaceSubrange(148..<156, with: Array(sumStr.utf8))
        return header
      }

      for entry in entries {
        if entry.usePAX {
          var body = "path=\(entry.path)\n"
          var totalLen = body.utf8.count + 2
          while true {
            let candidate = "\(totalLen) \(body)"
            if candidate.utf8.count == totalLen {
              body = candidate
              break
            }
            totalLen = candidate.utf8.count
          }
          let paxData = Data(body.utf8)
          tar.append(
            makeHeader(name: "PaxHeader", size: paxData.count, typeFlag: UInt8(ascii: "x")))
          tar.append(paxData)
          let paxPad = (512 - (paxData.count % 512)) % 512
          if paxPad > 0 { tar.append(Data(count: paxPad)) }
        }
        let headerName = entry.usePAX ? "placeholder" : entry.path
        tar.append(
          makeHeader(name: headerName, size: entry.data.count, typeFlag: UInt8(ascii: "0")))
        tar.append(entry.data)
        let pad = (512 - (entry.data.count % 512)) % 512
        if pad > 0 { tar.append(Data(count: pad)) }
      }
      tar.append(Data(count: 1024))

      // Compress with zlib gzip framing (windowBits = 15 + 16).
      var stream = z_stream()
      let initStatus = deflateInit2_(
        &stream,
        Z_DEFAULT_COMPRESSION,
        Z_DEFLATED,
        MAX_WBITS + 16,
        8,
        Z_DEFAULT_STRATEGY,
        ZLIB_VERSION,
        Int32(MemoryLayout<z_stream>.size)
      )
      XCTAssertEqual(initStatus, Z_OK)
      defer { deflateEnd(&stream) }

      var gzipped = Data()
      var outChunk = [UInt8](repeating: 0, count: 16_384)
      tar.withUnsafeBytes { rawIn in
        stream.next_in = UnsafeMutablePointer(
          mutating: rawIn.bindMemory(to: Bytef.self).baseAddress)
        stream.avail_in = uInt(tar.count)
        while true {
          let produced: Int = outChunk.withUnsafeMutableBytes { rawOut in
            stream.next_out = rawOut.bindMemory(to: Bytef.self).baseAddress
            stream.avail_out = uInt(rawOut.count)
            let status = deflate(&stream, Z_FINISH)
            XCTAssertTrue(status == Z_OK || status == Z_STREAM_END)
            return rawOut.count - Int(stream.avail_out)
          }
          if produced > 0 {
            gzipped.append(contentsOf: outChunk[0..<produced])
          }
          if stream.avail_out != 0 {
            break
          }
        }
      }
      return gzipped
    }

    // MARK: - 1. ZIP64, STORE, DEFLATE Chunk Boundaries & EOF

    func testZIP64StoreAndDeflateChunkBoundaryStreaming() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("payload-zip-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let storeBytes = Data((0..<12_288).map { UInt8(($0 * 31 + 7) & 0xFF) })
      let deflateBytes = Data((0..<32_768).map { UInt8((($0 / 16) ^ ($0 & 0x1F)) & 0xFF) })
      let zip64Bytes = Data((0..<20_480).map { UInt8(($0 * 17 + 3) & 0xFF) })

      let zipData = try Self.buildZIP([
        SyntheticZIPEntry(path: "boot.img", data: storeBytes, method: 0),
        SyntheticZIPEntry(path: "root.img", data: deflateBytes, method: 8),
        SyntheticZIPEntry(path: "esp/m1n1/boot.bin", data: zip64Bytes, method: 8, forceZIP64: true),
      ])

      let (archive, _) = try Self.openArchive(from: zipData, in: tempDir)

      // Stream STORE with prime chunk size (137 bytes) and verify EOF termination.
      let bootSource = try archive.openRawImageSource(for: "boot.img")
      XCTAssertEqual(bootSource.declaredSizeBytes, UInt64(storeBytes.count))
      XCTAssertNotNil(bootSource.containerAuthentication)
      var streamedBoot = Data()
      while true {
        let chunk = try bootSource.read(maxBytes: 137)
        if chunk.isEmpty { break }
        XCTAssertLessThanOrEqual(chunk.count, 137)
        streamedBoot.append(chunk)
      }
      XCTAssertEqual(streamedBoot, storeBytes)
      XCTAssertTrue(try bootSource.read(maxBytes: 16).isEmpty)

      // Stream DEFLATE with tiny chunk size (73 bytes) across compression block boundaries.
      let rootSource = try archive.openRawImageSource(for: "root.img")
      XCTAssertEqual(rootSource.declaredSizeBytes, UInt64(deflateBytes.count))
      var streamedRoot = Data()
      while true {
        let chunk = try rootSource.read(maxBytes: 73)
        if chunk.isEmpty { break }
        XCTAssertLessThanOrEqual(chunk.count, 73)
        streamedRoot.append(chunk)
      }
      XCTAssertEqual(streamedRoot, deflateBytes)
      XCTAssertTrue(try rootSource.read(maxBytes: 1).isEmpty)

      // Read ZIP64 DEFLATE member.
      let readZIP64 = try archive.readMemberData(at: "esp/m1n1/boot.bin", maximumBytes: 1_048_576)
      XCTAssertEqual(readZIP64, zip64Bytes)
    }

    // MARK: - 2. ZIP Path Safety (Symlinks, Traversal, Absolute, Backslash, Duplicates)

    func testZIPRejectsSymlinksTraversalAbsoluteBackslashAndDuplicates() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("payload-zip-safety-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let badSets: [(String, [SyntheticZIPEntry])] = [
        (
          "symlink",
          [SyntheticZIPEntry(path: "esp/link", data: Data("x".utf8), externalMode: 0o120777)]
        ),
        ("traversal", [SyntheticZIPEntry(path: "esp/../escape", data: Data("x".utf8))]),
        ("absolute", [SyntheticZIPEntry(path: "/etc/passwd", data: Data("x".utf8))]),
        ("backslash", [SyntheticZIPEntry(path: "esp\\file", data: Data("x".utf8))]),
        (
          "duplicate",
          [
            SyntheticZIPEntry(path: "esp/a", data: Data("1".utf8)),
            SyntheticZIPEntry(path: "esp/a", data: Data("2".utf8)),
          ]
        ),
      ]

      for (label, entries) in badSets {
        let zipData = try Self.buildZIP(entries)
        XCTAssertThrowsError(
          try Self.openArchive(from: zipData, fileName: "\(label).zip", in: tempDir), label)
      }
    }

    // MARK: - 3. Full-OS Metadata Parsing & Preserving Absent volume_id

    func testFullOSPackageMetadataPreservesAbsentVolumeIDAndParsesNeoPeripherals() throws {
      let json = """
        {
          "os_list": [
            {
              "omarchy_target": "apple-silicon-full-os",
              "default_os_name": "Omarchy",
              "boot_object": "m1n1.bin",
              "next_object": "m1n1/boot.bin",
              "icon": "omarchy-volume.icns",
              "package": "omarchy-edge.zip",
              "supported_fw": ["13.5", "26.4"],
              "recovery_gui": "omarchy-native-v1",
              "required_neo_peripherals": ["radio"],
              "partitions": [
                {
                  "name": "EFI",
                  "type": "EFI",
                  "size": "500MB",
                  "format": "fat",
                  "source": "esp",
                  "copy_firmware": true,
                  "copy_installer_data": true
                },
                {
                  "name": "Boot",
                  "type": "Linux",
                  "size": "1GB",
                  "image": "boot.img"
                },
                {
                  "name": "Root",
                  "type": "Linux",
                  "size": "10GB",
                  "image": "root.img",
                  "expand": true
                }
              ]
            }
          ]
        }
        """
      let parsed = try NativeFullOSPackageMetadata.parse(from: Data(json.utf8))
      XCTAssertEqual(parsed.packageName, "omarchy-edge.zip")
      XCTAssertEqual(parsed.defaultOSName, "Omarchy")
      XCTAssertTrue(parsed.usesNativeRecoveryPayload)
      XCTAssertEqual(parsed.requiredNeoPeripherals, [.radio])
      XCTAssertNil(
        parsed.efiPartition.volumeID, "absent volume_id must stay nil so -I is omitted")

      let specs = parsed.toOSPartitionSpecs()
      XCTAssertEqual(specs.count, 3)
      XCTAssertEqual(specs[0].format, .fat32(volumeID: nil))
      XCTAssertEqual(specs[2].expand, true)
    }

    // MARK: - 4. GzipTarMemberReader (POSIX, PAX, and Locked Engine Archive)

    func testGzipTarMemberReaderExtractsM1N1FromPOSIXAndPAXInMemory() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("gzip-tar-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let payload = Data("M1N1_STAGE1_BINARY_PAYLOAD".utf8) + Data(repeating: 0xAB, count: 8_192)

      for usePAX in [false, true] {
        let tarGz = try Self.makeGzipTar(entries: [
          (path: "./README.txt", data: Data("hello".utf8), usePAX: false),
          (path: "./boot/m1n1.bin", data: payload, usePAX: usePAX),
          (path: "./other.bin", data: Data("tail".utf8), usePAX: false),
        ])
        let fileURL = tempDir.appendingPathComponent(usePAX ? "pax.tar.gz" : "posix.tar.gz")
        try tarGz.write(to: fileURL)
        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }

        let extracted = try GzipTarMemberReader.readRegularMember(
          matching: ["./boot/m1n1.bin", "boot/m1n1.bin"],
          fileDescriptor: fd,
          totalSizeBytes: UInt64(tarGz.count)
        )
        XCTAssertEqual(extracted, payload, "PAX=\(usePAX)")
      }

      // Also verify against the repository's real pinned engine archive if present on disk.
      let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
      let artifactsDir = repoRoot.appendingPathComponent("Engine/artifacts", isDirectory: true)
      if let files = try? FileManager.default.contentsOfDirectory(
        at: artifactsDir, includingPropertiesForKeys: nil
      ),
        let engineTar = files.first(where: {
          $0.lastPathComponent.hasPrefix("installer-") && $0.lastPathComponent.hasSuffix(".tar.gz")
        })
      {
        let fd = Darwin.open(engineTar.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }
        var st = stat()
        XCTAssertEqual(fstat(fd, &st), 0)
        let m1n1 = try GzipTarMemberReader.readRegularMember(
          matching: ["./boot/m1n1.bin", "boot/m1n1.bin"],
          fileDescriptor: fd,
          totalSizeBytes: UInt64(st.st_size)
        )
        XCTAssertGreaterThan(m1n1.count, 500_000, "real pinned ./boot/m1n1.bin must be extracted")
      }
    }

    // MARK: - 5. NativeRawPartitionWriter: Container Token vs Plain CRC-Only Rejection

    private final class MockRawFileHandle: RawPartitionDeviceHandle {
      private let url: URL
      private let writable: Bool
      private var handle: FileHandle?
      init(url: URL, writable: Bool) throws {
        self.url = url
        self.writable = writable
        if writable && !FileManager.default.fileExists(atPath: url.path) {
          FileManager.default.createFile(atPath: url.path, contents: Data())
        }
        self.handle =
          writable
          ? try FileHandle(forWritingTo: url) : try FileHandle(forReadingFrom: url)
      }
      func writeChunk(_ buffer: UnsafeRawBufferPointer) throws -> Int {
        guard let handle else { throw NativeRawPartitionWriterError.writeFailed(EBADF) }
        try handle.write(contentsOf: Data(buffer))
        return buffer.count
      }
      func readChunk(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
        guard let handle else { throw NativeRawPartitionWriterError.readFailed(EBADF) }
        guard let chunk = try handle.read(upToCount: buffer.count), !chunk.isEmpty else { return 0 }
        chunk.copyBytes(to: buffer)
        return chunk.count
      }
      func synchronize() throws {
        guard let handle else { throw NativeRawPartitionWriterError.synchronizeFailed(EBADF) }
        try handle.synchronize()
      }
      func close() throws {
        try handle?.close()
        handle = nil
      }
    }

    private final class MockRawDeviceOpener: RawPartitionDeviceOpening, @unchecked Sendable {
      let backingURLs: [String: URL]
      init(backingURLs: [String: URL]) { self.backingURLs = backingURLs }
      func openRawDevice(partitionIdentifier: String, writable: Bool) throws
        -> any RawPartitionDeviceHandle
      {
        guard let url = backingURLs[partitionIdentifier] else {
          throw NativeRawPartitionWriterError.openFailed(partitionIdentifier, ENOENT)
        }
        return try MockRawFileHandle(url: url, writable: writable)
      }
    }

    private struct StaticPartitionVerifier: LivePartitionIdentityVerifying {
      let map: [String: StoragePartition]
      func verifyLivePartition(partitionIdentifier: String) throws -> StoragePartition {
        guard let match = map[partitionIdentifier] else {
          throw NativeStage1LiveAdapterError.partitionNotFound(partitionIdentifier)
        }
        return match
      }
    }

    func testNativeRawPartitionWriterContainerAuthVsPlainCRCOnlyAndWrongRole() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-container-auth-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let bootData = Data((0..<16_384).map { UInt8(($0 * 11 + 5) & 0xFF) })
      let rootData = Data((0..<24_576).map { UInt8(($0 * 23 + 9) & 0xFF) })
      let zipBytes = try Self.buildZIP([
        SyntheticZIPEntry(path: "boot.img", data: bootData, method: 8),
        SyntheticZIPEntry(path: "root.img", data: rootData, method: 8),
      ])
      let (archive, _) = try Self.openArchive(from: zipBytes, in: tempDir)

      let bootUUID = "33333333-3333-4333-8333-333333333333"
      let rootUUID = "44444444-4444-4444-8444-444444444444"
      let receipt = PreWritePartitionReceipt(
        planDigest: String(repeating: "a", count: 64),
        partitions: [
          PreWritePartitionRecord(
            role: .stub, partitionIdentifier: "disk0s4",
            uuid: "11111111-1111-4111-8111-111111111111",
            offsetBytes: 1_048_576, sizeBytes: 4_000_000_000),
          PreWritePartitionRecord(
            role: .efi, partitionIdentifier: "disk0s5",
            uuid: "22222222-2222-4222-8222-222222222222",
            offsetBytes: 4_001_048_576, sizeBytes: 524_288_000),
          PreWritePartitionRecord(
            role: .boot, partitionIdentifier: "disk0s6", uuid: bootUUID,
            offsetBytes: 4_525_336_576, sizeBytes: 65_536),
          PreWritePartitionRecord(
            role: .root, partitionIdentifier: "disk0s7", uuid: rootUUID,
            offsetBytes: 4_525_402_112, sizeBytes: 65_536),
        ]
      )
      let verifier = StaticPartitionVerifier(map: [
        "disk0s6": StoragePartition(
          identifier: "disk0s6", uuid: bootUUID, contentType: "Linux Filesystem",
          offsetBytes: 4_525_336_576, sizeBytes: 65_536),
        "disk0s7": StoragePartition(
          identifier: "disk0s7", uuid: rootUUID, contentType: "Linux Filesystem",
          offsetBytes: 4_525_402_112, sizeBytes: 65_536),
      ])
      let bootFile = tempDir.appendingPathComponent("disk0s6.raw")
      let rootFile = tempDir.appendingPathComponent("disk0s7.raw")
      let writer = try NativeRawPartitionWriter(
        deviceOpener: MockRawDeviceOpener(backingURLs: ["disk0s6": bootFile, "disk0s7": rootFile]),
        chunkBytes: 8_192
      )

      // 1. Plain CRC-only source WITHOUT containerAuthentication MUST STILL fail closed.
      let plainCRCOnly = DataRawImageSource(
        data: bootData,
        expectedCRC32: StreamingCRC32.checksum(bootData),
        expectedSHA256: nil
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: plainCRCOnly,
          target: RawPartitionTarget(
            partitionIdentifier: "disk0s6", partitionUUID: bootUUID, partitionSizeBytes: 65_536),
          authorization: RawPartitionWriteAuthorization(
            role: .boot, receipt: receipt, liveVerifier: verifier),
          readbackPolicy: .verifyReadback()
        )
      ) { error in
        XCTAssertEqual(error as? NativeRawPartitionWriterError, .unauthenticatedImageSource)
      }

      // 2. Wrong-role container token (boot.img source passed to .root) MUST fail closed.
      let wrongRoleSource = try archive.openRawImageSource(for: "boot.img")
      XCTAssertThrowsError(
        try writer.writeImage(
          source: wrongRoleSource,
          target: RawPartitionTarget(
            partitionIdentifier: "disk0s7", partitionUUID: rootUUID, partitionSizeBytes: 65_536),
          authorization: RawPartitionWriteAuthorization(
            role: .root, receipt: receipt, liveVerifier: verifier),
          readbackPolicy: .writeFlushedOnly
        )
      ) { error in
        XCTAssertEqual(error as? NativeRawPartitionWriterError, .unauthenticatedImageSource)
      }

      // 3. Container-authenticated Boot write with mandatory readback succeeds.
      let bootReceipt = try writer.writeImage(
        source: try archive.openRawImageSource(for: "boot.img"),
        target: RawPartitionTarget(
          partitionIdentifier: "disk0s6", partitionUUID: bootUUID, partitionSizeBytes: 65_536),
        authorization: RawPartitionWriteAuthorization(
          role: .boot, receipt: receipt, liveVerifier: verifier),
        readbackPolicy: .verifyReadback()
      )
      XCTAssertEqual(bootReceipt.verification, "raw-prefix-sha256")
      XCTAssertEqual(bootReceipt.installedBytes, UInt64(bootData.count))
      XCTAssertEqual(bootReceipt.contentSHA256, SHA256Digest(hashing: bootData).hexadecimal)

      // 4. Container-authenticated Root write supports both writeFlushedOnly and verifyReadback.
      let rootFlushed = try writer.writeImage(
        source: try archive.openRawImageSource(for: "root.img"),
        target: RawPartitionTarget(
          partitionIdentifier: "disk0s7", partitionUUID: rootUUID, partitionSizeBytes: 65_536),
        authorization: RawPartitionWriteAuthorization(
          role: .root, receipt: receipt, liveVerifier: verifier),
        readbackPolicy: .writeFlushedOnly
      )
      XCTAssertEqual(rootFlushed.verification, "source-sha256-write-flushed-v1")
      XCTAssertEqual(rootFlushed.readbackAttempts, 0)

      let rootReadback = try writer.writeImage(
        source: try archive.openRawImageSource(for: "root.img"),
        target: RawPartitionTarget(
          partitionIdentifier: "disk0s7", partitionUUID: rootUUID, partitionSizeBytes: 65_536),
        authorization: RawPartitionWriteAuthorization(
          role: .root, receipt: receipt, liveVerifier: verifier),
        readbackPolicy: .verifyReadback()
      )
      XCTAssertEqual(rootReadback.verification, "raw-prefix-sha256")
      XCTAssertEqual(rootReadback.readbackAttempts, 1)

      // 5. Corrupted member CRC inside ZIP fails closed.
      let badCRCZip = try Self.buildZIP([
        SyntheticZIPEntry(path: "boot.img", data: bootData, method: 0, overrideCRC32: 0xDEAD_BEEF)
      ])
      let (badArchive, _) = try Self.openArchive(
        from: badCRCZip, fileName: "badcrc.zip", in: tempDir)
      XCTAssertThrowsError(
        try writer.writeImage(
          source: try badArchive.openRawImageSource(for: "boot.img"),
          target: RawPartitionTarget(
            partitionIdentifier: "disk0s6", partitionUUID: bootUUID, partitionSizeBytes: 65_536),
          authorization: RawPartitionWriteAuthorization(
            role: .boot, receipt: receipt, liveVerifier: verifier),
          readbackPolicy: .verifyReadback()
        )
      ) { error in
        if case .sourceCRCMismatch = (error as? NativeRawPartitionWriterError) {
          // expected
        } else {
          XCTFail("expected sourceCRCMismatch, got \(error)")
        }
      }
    }

    // MARK: - 6. Pinned J700 25G83 Recipe Base64 Decode, 12-File Radio Filter & Optional/Required

    private struct FakeNeoDecryptor: StubImageDecrypting {
      let shouldFail: Bool
      let expectRecipeSHA: String
      let addUnexpectedSunriseFile: Bool
      let omitFirstRadioPin: Bool

      init(
        shouldFail: Bool,
        expectRecipeSHA: String,
        addUnexpectedSunriseFile: Bool = false,
        omitFirstRadioPin: Bool = false
      ) {
        self.shouldFail = shouldFail
        self.expectRecipeSHA = expectRecipeSHA
        self.addUnexpectedSunriseFile = addUnexpectedSunriseFile
        self.omitFirstRadioPin = omitFirstRadioPin
      }

      func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {}
      func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {}

      func extractFirmwareRanges(
        recipePath: URL,
        expectedSHA256: String,
        outputDirectory: URL
      ) async throws {
        // Verify recipe file is private 0600, exact size, exact SHA-256, and outputDirectory does not exist yet.
        var st = stat()
        XCTAssertEqual(lstat(recipePath.path, &st), 0)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)
        let bytes = try Data(contentsOf: recipePath)
        XCTAssertEqual(bytes.count, LiveHostFirmwareInputReader.expectedNeo25G83RecipeSizeBytes)
        XCTAssertEqual(expectedSHA256, expectRecipeSHA)
        XCTAssertFalse(FileManager.default.fileExists(atPath: outputDirectory.path))

        if shouldFail {
          throw NativeStage1LiveAdapterError.commandFailed(
            command: "range-extract", detail: "simulated network outage")
        }

        // Write 12 radio files under sunrise/ + bluetooth/ AND camera/appleh16camerad (must be excluded!).
        let fm = FileManager.default
        let sortedPins = FirmwareAcquisitionManifest.authoritative25G83RadioPins.keys.sorted()
        let pinsToWrite = omitFirstRadioPin ? Array(sortedPins.dropFirst()) : sortedPins
        for rel in pinsToWrite {
          let fileURL = rel.split(separator: "/").reduce(outputDirectory) {
            $0.appendingPathComponent(String($1))
          }
          try fm.createDirectory(
            at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
          try Data("radio-\(rel)".utf8).write(to: fileURL)
        }
        if addUnexpectedSunriseFile {
          let extraURL = outputDirectory.appendingPathComponent("sunrise/unexpected-extra.bin")
          try fm.createDirectory(
            at: extraURL.deletingLastPathComponent(), withIntermediateDirectories: true)
          try Data("unexpected-radio-file".utf8).write(to: extraURL)
        }
        let cameraURL = outputDirectory.appendingPathComponent("camera/appleh16camerad")
        try fm.createDirectory(
          at: cameraURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("camera-daemon-must-not-be-returned".utf8).write(to: cameraURL)
      }
    }

    func testPinnedNeo25G83RecipeDecodeAnd12FileRadioFilterAndOptionalVsRequired() async throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("neo-25g83-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      // Verify build-embedded Base64 decodes to exact 40,549 bytes and pinned SHA-256.
      let decoded = try XCTUnwrap(
        Data(base64Encoded: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeBase64))
      XCTAssertEqual(decoded.count, 40_549)
      XCTAssertEqual(
        InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256,
        "595d5acf3c4bca51c5749fc45691a7873f9216e2527436be9101757aae472834"
      )

      // 1. Happy path: collects ONLY the 12 sunrise/+bluetooth/ files, excluding camera/appleh16camerad.
      let ok = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
        scratchParent: tempDir,
        radioRequired: true,
        decryptor: FakeNeoDecryptor(
          shouldFail: false,
          expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256
        )
      )
      XCTAssertEqual(ok.files.count, 12)
      XCTAssertTrue(ok.warnings.isEmpty)
      XCTAssertFalse(ok.files.contains { $0.relativePath.hasPrefix("camera/") })
      XCTAssertEqual(
        Set(ok.files.map(\.relativePath)),
        Set(FirmwareAcquisitionManifest.authoritative25G83RadioPins.keys)
      )

      // 2. Optional radio failure degrades to warning + empty array.
      let optionalFail = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
        scratchParent: tempDir,
        radioRequired: false,
        decryptor: FakeNeoDecryptor(
          shouldFail: true,
          expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256
        )
      )
      XCTAssertTrue(optionalFail.files.isEmpty)
      XCTAssertEqual(optionalFail.warnings.count, 1)

      // 3. Required radio failure throws.
      do {
        _ = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
          scratchParent: tempDir,
          radioRequired: true,
          decryptor: FakeNeoDecryptor(
            shouldFail: true,
            expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256
          )
        )
        XCTFail("expected required radio extraction failure to throw")
      } catch {
        // expected
      }

      // 4. Unexpected extra file under sunrise/ fails closed when required...
      do {
        _ = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
          scratchParent: tempDir,
          radioRequired: true,
          decryptor: FakeNeoDecryptor(
            shouldFail: false,
            expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256,
            addUnexpectedSunriseFile: true
          )
        )
        XCTFail("expected unexpected extra sunrise file to throw when radioRequired == true")
      } catch {
        XCTAssertTrue(
          String(describing: error).contains("sunrise/unexpected-extra.bin"),
          "error must name unexpected pin: \(error)"
        )
      }

      // 5. ...and degrades to a warning + empty array when optional.
      let unexpectedOptional = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
        scratchParent: tempDir,
        radioRequired: false,
        decryptor: FakeNeoDecryptor(
          shouldFail: false,
          expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256,
          addUnexpectedSunriseFile: true
        )
      )
      XCTAssertTrue(unexpectedOptional.files.isEmpty)
      XCTAssertEqual(unexpectedOptional.warnings.count, 1)
      XCTAssertTrue(unexpectedOptional.warnings[0].contains("extra=1"))

      // 6. Missing pinned radio file fails closed when required...
      let expectedMissingPin = try XCTUnwrap(
        FirmwareAcquisitionManifest.authoritative25G83RadioPins.keys.sorted().first)
      do {
        _ = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
          scratchParent: tempDir,
          radioRequired: true,
          decryptor: FakeNeoDecryptor(
            shouldFail: false,
            expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256,
            omitFirstRadioPin: true
          )
        )
        XCTFail("expected missing radio pin to throw when radioRequired == true")
      } catch {
        XCTAssertTrue(
          String(describing: error).contains(expectedMissingPin),
          "error must name missing pin: \(error)"
        )
      }

      // 7. ...and degrades to a warning + empty array when optional.
      let missingOptional = try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
        scratchParent: tempDir,
        radioRequired: false,
        decryptor: FakeNeoDecryptor(
          shouldFail: false,
          expectRecipeSHA: InstallerBuildConfiguration.pinnedNeo25G83RangesRecipeSHA256,
          omitFirstRadioPin: true
        )
      )
      XCTAssertTrue(missingOptional.files.isEmpty)
      XCTAssertEqual(missingOptional.warnings.count, 1)
      XCTAssertTrue(missingOptional.warnings[0].contains("missing=1"))
    }

    // MARK: - 7. LiveHostFirmwareInputReader: FactoryData Path, MSRk Rejection, 7 Recovery Categories, Detach Propagation

    private final class MockRamdiskMountController: StubMountControlling, @unchecked Sendable {
      let populate: (URL) throws -> Void
      let failDetach: Bool
      var detachCalled = false
      var attached = false
      init(populate: @escaping (URL) throws -> Void, failDetach: Bool = false) {
        self.populate = populate
        self.failDetach = failDetach
      }
      func setAPFSVolumeBootable(mountPath: URL, bootable: Bool) throws {}
      func isAPFSVolumeBootable(mountPath: URL) throws -> Bool { true }
      func setImmutableFlag(at url: URL, immutable: Bool) throws {}
      func setFinderCustomIconFlag(at directoryURL: URL) throws {}
      func attachDiskImage(
        imageURL: URL,
        mountPoint: URL,
        readOnly: Bool
      ) throws -> StubAttachedDiskImage {
        try populate(mountPoint)
        attached = true
        return StubAttachedDiskImage(mountPoint: mountPoint, deviceNode: "/dev/disk99")
      }
      func detachDiskImage(mountPoint: URL, force: Bool) throws {
        detachCalled = true
        if failDetach {
          throw NativeStage1LiveAdapterError.mountFailed("simulated busy detach")
        }
        attached = false
      }
      func statDeviceIdentity(at url: URL) throws -> StubPathDeviceIdentity? {
        StubPathDeviceIdentity(
          deviceID: attached ? 2 : 1,
          isDirectory: true,
          isSymbolicLink: false
        )
      }
      func statMountedVolumeIdentity(atFD fd: Int32) throws -> StubMountedVolumeIdentity {
        StubMountedVolumeIdentity(
          mountedFromDevice: "/dev/disk99",
          mountPoint: "/tmp",
          isReadOnly: true
        )
      }
    }

    func testLiveHostFirmwareInputReaderFactoryDataRecoveryCategoriesIPSWAndDetachError() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("fw-reader-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      XCTAssertEqual(
        LiveHostFirmwareInputReader.defaultFactoryDataCachePath,
        "/System/Volumes/Hardware/FactoryData/System/Library/Caches/com.apple.factorydata"
      )

      // FactoryData: MSRk-* must be rejected before openat.
      let factoryDir = tempDir.appendingPathComponent("factorydata", isDirectory: true)
      try FileManager.default.createDirectory(at: factoryDir, withIntermediateDirectories: true)
      try Data("secret".utf8).write(to: factoryDir.appendingPathComponent("MSRk-deadbeef"))
      try Data("calib".utf8).write(to: factoryDir.appendingPathComponent("C437"))

      // FUD + kernelcache IPSW inputs.
      let fudDir = tempDir.appendingPathComponent("fud", isDirectory: true)
      try FileManager.default.createDirectory(
        at: fudDir.appendingPathComponent("j314s"), withIntermediateDirectories: true)
      try Data("im4p".utf8).write(
        to: fudDir.appendingPathComponent("j314s/Multitouch.im4p"))
      let kcURL = tempDir.appendingPathComponent("kernelcache.release.mac14g")
      try Data("kc".utf8).write(to: kcURL)

      let fakeDMG = tempDir.appendingPathComponent("arm64eBaseSystem.dmg")
      try Data("dmg".utf8).write(to: fakeDMG)

      // Verify resize runner uses no premature short deadline (healthy APFS resizes can take 10-60+ minutes).
      XCTAssertNil(LiveTargetPartitionCommandRunner.diskutilResizeTimeout)
      XCTAssertNil(LiveTargetPartitionCommandRunner().resizeTimeout)

      let mountController = MockRamdiskMountController { root in
        let fm = FileManager.default
        let files: [(String, String)] = [
          ("usr/share/firmware/wifi/C-4387__s-C2/trinidad.trx", "wifi"),
          ("usr/share/firmware/wifi/C-4388__s-C2/guam.trx", "guam-fw-bytes"),
          ("usr/share/firmware/bluetooth/bt.bin", "bt"),
          ("usr/sbin/appleh13camerad", "cam13"),
          ("usr/libexec/appleh16camerad", "cam16"),
          ("usr/share/firmware/multitouch/mt.bin", "mt"),
          ("kernelcache.release.mac14g", "rec-kc"),
          ("usr/share/firmware/als/aop-als-cal.bin", "als"),
          ("usr/share/firmware/asmedia/asm2214a-apple.bin", "asmedia"),
        ]
        for (rel, body) in files {
          let dest = rel.split(separator: "/").reduce(root) {
            $0.appendingPathComponent(String($1))
          }
          try fm.createDirectory(
            at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
          try Data(body.utf8).write(to: dest)
        }
        // Valid confined Wi-Fi board aliases (same-dir + cross-subdir) and a dangling link.
        let c4388 = root.appendingPathComponent("usr/share/firmware/wifi/C-4388__s-C2")
        try fm.createSymbolicLink(
          atPath: c4388.appendingPathComponent("hostomel.trx").path,
          withDestinationPath: "guam.trx"
        )
        try fm.createSymbolicLink(
          atPath: c4388.appendingPathComponent("alt-trinidad.trx").path,
          withDestinationPath: "../C-4387__s-C2/trinidad.trx"
        )
        try fm.createSymbolicLink(
          atPath: c4388.appendingPathComponent("dangling.trx").path,
          withDestinationPath: "nonexistent.trx"
        )
      }

      // Also test installed-macOS Wi-Fi tree with valid confined alias + dangling link.
      let installedWiFiDir = tempDir.appendingPathComponent("installed-wifi", isDirectory: true)
      let instSub = installedWiFiDir.appendingPathComponent("C-4388__s-C2", isDirectory: true)
      try FileManager.default.createDirectory(at: instSub, withIntermediateDirectories: true)
      try Data("installed-guam".utf8).write(to: instSub.appendingPathComponent("guam.trx"))
      try FileManager.default.createSymbolicLink(
        atPath: instSub.appendingPathComponent("hostomel.trx").path,
        withDestinationPath: "guam.trx"
      )
      try FileManager.default.createSymbolicLink(
        atPath: instSub.appendingPathComponent("broken.trx").path,
        withDestinationPath: "missing.trx"
      )

      let reader = LiveHostFirmwareInputReader(
        storeIdentifier: "disk0",
        recoveryBaseSystemURL: fakeDMG,
        fudFirmwareDirectory: fudDir,
        kernelcacheURL: kcURL,
        scratchParentDirectory: tempDir,
        factoryDataCachePath: factoryDir.path,
        installedSystemWiFiPath: installedWiFiDir.path,
        mountController: mountController
      )

      XCTAssertThrowsError(try reader.readFactoryDataEntry(named: "MSRk-deadbeef", maxBytes: 4096))
      {
        XCTAssertEqual(
          $0 as? PrivilegedFirmwareAcquisitionError, .disallowedFactoryRecord("MSRk-deadbeef"))
      }

      let recoveryTree = try reader.readRecoveryInputs(maxBytes: 10_000_000)
      XCTAssertTrue(mountController.detachCalled)
      let wifiByPath = Dictionary(
        uniqueKeysWithValues: recoveryTree.wifiFiles.map { ($0.relativePath, $0) })
      XCTAssertEqual(
        Set(wifiByPath.keys),
        Set([
          "C-4387__s-C2/trinidad.trx",
          "C-4388__s-C2/guam.trx",
        ])
      )
      XCTAssertEqual(
        recoveryTree.wifiAliases,
        [
          "C-4388__s-C2/hostomel.trx": "guam.trx",
          "C-4388__s-C2/alt-trinidad.trx": "../C-4387__s-C2/trinidad.trx",
        ]
      )
      XCTAssertNil(wifiByPath["C-4388__s-C2/dangling.trx"], "dangling alias must be skipped")
      XCTAssertNil(recoveryTree.wifiAliases["C-4388__s-C2/dangling.trx"])

      let installedWiFi = try XCTUnwrap(try reader.readInstalledSystemWiFi(maxBytes: 10_000_000))
      let instByPath = Dictionary(
        uniqueKeysWithValues: installedWiFi.files.map { ($0.relativePath, $0) })
      XCTAssertEqual(Set(instByPath.keys), Set(["C-4388__s-C2/guam.trx"]))
      XCTAssertEqual(installedWiFi.wifiAliases, ["C-4388__s-C2/hostomel.trx": "guam.trx"])
      XCTAssertNil(installedWiFi.wifiAliases["C-4388__s-C2/broken.trx"])

      // Synthetic tree where dereferenced aliases would exceed 256 MiB (2 MiB * 150 = 300 MiB)
      // MUST succeed because only regular files consume the byte budget.
      let hugeAliasDir = tempDir.appendingPathComponent("huge-alias-wifi", isDirectory: true)
      let hugeSub = hugeAliasDir.appendingPathComponent("C-4388__s-C2", isDirectory: true)
      try FileManager.default.createDirectory(at: hugeSub, withIntermediateDirectories: true)
      let twoMiB = Data(repeating: 0x5A, count: 2 * 1_024 * 1_024)
      try twoMiB.write(to: hugeSub.appendingPathComponent("guam.trx"))
      for idx in 0..<150 {
        try FileManager.default.createSymbolicLink(
          atPath: hugeSub.appendingPathComponent("alias\(idx).trx").path,
          withDestinationPath: "guam.trx"
        )
      }
      let hugeAliasReader = LiveHostFirmwareInputReader(
        storeIdentifier: "disk0",
        recoveryBaseSystemURL: fakeDMG,
        fudFirmwareDirectory: nil,
        kernelcacheURL: nil,
        scratchParentDirectory: tempDir,
        installedSystemWiFiPath: hugeAliasDir.path,
        mountController: mountController
      )
      let hugeWiFi = try XCTUnwrap(
        try hugeAliasReader.readInstalledSystemWiFi(
          maxBytes: FirmwareCaptureLimits.default.maxInstalledSystemWiFiBytes
        )
      )
      XCTAssertEqual(hugeWiFi.files.count, 1)
      XCTAssertEqual(hugeWiFi.wifiAliases.count, 150)

      // On macOS hosts carrying /usr/share/firmware/wifi, default limits MUST suffice.
      if FileManager.default.fileExists(
        atPath: LiveHostFirmwareInputReader.defaultInstalledSystemWiFiPath
      ) {
        let hostReader = LiveHostFirmwareInputReader(
          storeIdentifier: "disk0",
          recoveryBaseSystemURL: fakeDMG,
          fudFirmwareDirectory: nil,
          kernelcacheURL: nil,
          scratchParentDirectory: tempDir,
          mountController: mountController
        )
        let hostWiFi = try XCTUnwrap(
          try hostReader.readInstalledSystemWiFi(
            maxBytes: FirmwareCaptureLimits.default.maxInstalledSystemWiFiBytes
          )
        )
        let totalRegularBytes = hostWiFi.files.reduce(UInt64(0)) { $0 + UInt64($1.data.count) }
        XCTAssertLessThanOrEqual(
          totalRegularBytes,
          FirmwareCaptureLimits.default.maxInstalledSystemWiFiBytes
        )
        XCTAssertLessThanOrEqual(
          hostWiFi.wifiAliases.count,
          FirmwareCaptureLimits.default.maxWiFiAliasCount
        )
      }

      // Escaping Wi-Fi symlink (`../../outside.trx`) MUST fail closed!
      let escapeWiFiDir = tempDir.appendingPathComponent("escape-wifi", isDirectory: true)
      let escSub = escapeWiFiDir.appendingPathComponent("C-4388__s-C2", isDirectory: true)
      try FileManager.default.createDirectory(at: escSub, withIntermediateDirectories: true)
      try Data("secret-outside".utf8).write(to: tempDir.appendingPathComponent("outside.trx"))
      try FileManager.default.createSymbolicLink(
        atPath: escSub.appendingPathComponent("escape.trx").path,
        withDestinationPath: "../../outside.trx"
      )
      let escapeReader = LiveHostFirmwareInputReader(
        storeIdentifier: "disk0",
        recoveryBaseSystemURL: fakeDMG,
        fudFirmwareDirectory: nil,
        kernelcacheURL: nil,
        scratchParentDirectory: tempDir,
        installedSystemWiFiPath: escapeWiFiDir.path,
        mountController: mountController
      )
      XCTAssertThrowsError(try escapeReader.readInstalledSystemWiFi(maxBytes: 10_000_000)) {
        XCTAssertEqual(
          $0 as? PrivilegedFirmwareAcquisitionError,
          .symlinkInputRejected("C-4388__s-C2/escape.trx")
        )
      }

      XCTAssertEqual(recoveryTree.bluetoothFiles.map(\.relativePath), ["bt.bin"])
      XCTAssertEqual(
        Set(recoveryTree.cameraDaemons.map(\.relativePath)),
        Set(["usr/sbin/appleh13camerad", "usr/libexec/appleh16camerad"])
      )
      XCTAssertEqual(recoveryTree.multitouchFiles.map(\.relativePath), ["mt.bin"])
      XCTAssertEqual(recoveryTree.kernelFiles.map(\.relativePath), ["kernelcache.release.mac14g"])
      XCTAssertEqual(recoveryTree.alsFiles.map(\.relativePath), ["aop-als-cal.bin"])
      XCTAssertEqual(recoveryTree.asmediaFiles.map(\.relativePath), ["asm2214a-apple.bin"])

      let ipswTree = try reader.readIPSWInputs(maxBytes: 10_000_000)
      XCTAssertEqual(ipswTree.fudFirmwareFiles.map(\.relativePath), ["j314s/Multitouch.im4p"])
      XCTAssertEqual(ipswTree.kernelcache?.relativePath, "kernelcache.release.mac14g")

      // Detach error MUST propagate (never silently discarded!).
      let failingDetach = MockRamdiskMountController(populate: { _ in }, failDetach: true)
      let reader2 = LiveHostFirmwareInputReader(
        storeIdentifier: "disk0",
        recoveryBaseSystemURL: fakeDMG,
        fudFirmwareDirectory: nil,
        kernelcacheURL: nil,
        scratchParentDirectory: tempDir,
        mountController: failingDetach
      )
      XCTAssertThrowsError(try reader2.readRecoveryInputs(maxBytes: 1_000_000))
    }

    // MARK: - 8. macOS newfs_msdos FAT32 Volume Label & InstallConfESPLocator Compatibility

    func testNewfsMSDOSFAT32LabelNormalizesToEFIOMARCAndMatchesInstallConfESPLocator() throws {
      let cleaned = try TargetPartitionCommandBuilder.cleanedFAT32VolumeLabel(
        partitionName: "EFI", osName: "Omarchy")
      XCTAssertEqual(cleaned, "EFI - Omarc")

      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-fat32-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      let tempImg = tempDir.appendingPathComponent("esp.img", isDirectory: false)
      FileManager.default.createFile(atPath: tempImg.path, contents: nil)
      let fh = try FileHandle(forWritingTo: tempImg)
      try fh.truncate(atOffset: 64 * 1_024 * 1_024)
      try fh.close()

      // Attach the raw image as a virtual block device so `/sbin/newfs_msdos`
      // runs with the exact production flags (`-F 32 -v "EFI - Omarc"`) across
      // both macOS 26 (where regular files reject DKIOCGETBASE) and macOS 27+.
      // Follow `docs/validation.md`: retry normal detach a bounded number of
      // times, never force unmount, and remove tempDir only after detach succeeds.
      var attached = false
      var attachedDevice: String?
      var remainingDetachAttempts = 3
      func detachAttachedImage() throws {
        guard attached else { return }
        guard let dev = attachedDevice else {
          throw NSError(
            domain: "PayloadZIPArchiveTests", code: 3,
            userInfo: [
              NSLocalizedDescriptionKey:
                "cannot detach attached image because device path was not parsed"
            ])
        }
        var lastError: Error?
        while remainingDetachAttempts > 0 {
          remainingDetachAttempts -= 1
          do {
            _ = try BoundedProcessRunner.run(
              executable: "/usr/bin/hdiutil",
              arguments: ["detach", dev],
              timeout: 30,
              outputLimit: 65_536
            )
            attached = false
            attachedDevice = nil
            return
          } catch {
            lastError = error
            if remainingDetachAttempts > 0 {
              Thread.sleep(forTimeInterval: 0.2)
            }
          }
        }
        throw lastError
          ?? NSError(
            domain: "PayloadZIPArchiveTests", code: 4,
            userInfo: [
              NSLocalizedDescriptionKey: "hdiutil detach attempts already exhausted for \(dev)"
            ])
      }
      defer {
        if !attached || (try? detachAttachedImage()) != nil {
          try? FileManager.default.removeItem(at: tempDir)
        }
      }

      let attachOut = try BoundedProcessRunner.run(
        executable: "/usr/bin/hdiutil",
        arguments: [
          "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", tempImg.path,
        ],
        timeout: 30,
        outputLimit: 65_536
      )
      attached = true
      guard
        let rawDevicePath = String(decoding: attachOut, as: UTF8.self)
          .split(whereSeparator: { $0.isWhitespace })
          .first
          .map(String.init),
        rawDevicePath.range(of: #"^/dev/disk[0-9]+$"#, options: .regularExpression) != nil
      else {
        throw NSError(
          domain: "PayloadZIPArchiveTests", code: 2,
          userInfo: [
            NSLocalizedDescriptionKey:
              "unexpected hdiutil attach output (\(attachOut.count) bytes)"
          ])
      }
      attachedDevice = rawDevicePath

      XCTAssertEqual(
        try TargetPartitionCommandBuilder.formatFAT32Arguments(
          partitionIdentifier: "disk0s5",
          volumeLabel: cleaned,
          volumeID: nil
        ),
        ["-F", "32", "-v", cleaned, "/dev/rdisk0s5"]
      )
      _ = try BoundedProcessRunner.run(
        executable: "/sbin/newfs_msdos",
        arguments: ["-F", "32", "-v", cleaned, rawDevicePath],
        timeout: 30,
        outputLimit: 1_048_576
      )
      try detachAttachedImage()

      let bootSector = try Data(contentsOf: tempImg).prefix(512)
      let bpbLabel = String(decoding: bootSector[71..<82], as: UTF8.self)
        .trimmingCharacters(in: .whitespaces)
      XCTAssertEqual(bpbLabel, InstallConfESPLocator.volumeName)
      XCTAssertEqual(bpbLabel, "EFI - OMARC")

      // Verify InstallConfESPLocator identifies an ESP with the observed post-format label.
      let identified = try InstallConfESPLocator.identify(
        storeIdentifier: "disk0",
        offsetBytes: 100_000_000,
        lengthBytes: 50_000_000_000,
        partitions: [
          InstallConfESPPartition(
            identifier: "disk0s5",
            storeIdentifier: "disk0",
            type: "EFI",
            name: bpbLabel,
            offsetBytes: 5_000_000_000,
            lengthBytes: 524_288_000
          )
        ]
      )
      XCTAssertEqual(identified.partitionIdentifier, "disk0s5")
      XCTAssertEqual(identified.storeIdentifier, "disk0")
    }
  }
#endif
