#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  /// Thread-safe auditing file reader test double proving at runtime which files are
  /// opened during offline firmware collection (e.g. strictly ZERO `MSRk-*` opens).
  private final class RecordingFileReader: SwiftFirmwareFileReading, @unchecked Sendable {
    private let underlying = SwiftConfinedFileReader()
    private let lock = NSLock()
    private var _openedPaths: [String] = []

    var openedPaths: [String] {
      lock.lock()
      defer { lock.unlock() }
      return _openedPaths
    }

    func reset() {
      lock.lock()
      defer { lock.unlock() }
      _openedPaths.removeAll()
    }

    func readRegularFile(at url: URL, maxBytes: Int) throws -> Data {
      record(url.path)
      return try underlying.readRegularFile(
        at: url,
        maxBytes: maxBytes
      )
    }

    func readRegularFile(
      inDirectoryFD dirFD: Int32,
      name: String,
      logicalPath: String,
      maxBytes: Int
    ) throws -> Data {
      record(logicalPath)
      return try underlying.readRegularFile(
        inDirectoryFD: dirFD,
        name: name,
        logicalPath: logicalPath,
        maxBytes: maxBytes
      )
    }

    private func record(_ path: String) {
      lock.lock()
      defer { lock.unlock() }
      _openedPaths.append(path)
    }
  }

  /// Differential Python↔Swift parity & negative-safety test suite for Phase 6
  /// (`SwiftFirmwareCore`, `SwiftCorePeripheralParsers`, `SwiftNeoFirmwareParsers`,
  /// and `NativeSwiftOfflineFirmwareParser`).
  ///
  /// Strictly synthetic fixtures only — zero real Apple firmware, regulatory tables,
  /// or per-device factory-cache data are stored or read.
  final class SwiftFirmwareParsersTests: XCTestCase {
    private static let engine28ArchiveSHA256 =
      "0cf1aa87760f90a545298b7cef737c9b497f2cad421d79ac59f557a81f2eb146"

    private static var repoRoot: URL {
      URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    }

    private static var overlaySrcDir: URL {
      repoRoot.appendingPathComponent("Engine/overlay/src", isDirectory: true)
    }

    private var tempDirs: [URL] = []

    override func tearDown() {
      for dir in tempDirs {
        try? FileManager.default.removeItem(at: dir)
      }
      tempDirs.removeAll()
      super.tearDown()
    }

    // MARK: - Helpers

    private func makeTempDirectory(_ label: String = "phase6") throws -> URL {
      let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("omarchy-\(label)-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      tempDirs.append(dir)
      return dir
    }

    private func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func sha256FileHex(atPath path: String) throws -> String {
      let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
      defer { try? handle.close() }
      var hasher = SHA256()
      while true {
        let chunk = handle.readData(ofLength: 1 << 20)
        if chunk.isEmpty { break }
        hasher.update(data: chunk)
      }
      return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Verifies the locked `.28` engine tarball SHA-256 BEFORE extracting its Python modules.
    private func requireEngine28PythonDir() throws -> URL {
      let archivePath: String
      if let override = ProcessInfo.processInfo.environment["OMARCHY_ENGINE_28_ARCHIVE"],
        !override.isEmpty
      {
        archivePath = override
      } else {
        archivePath =
          FileManager.default.homeDirectoryForCurrentUser
          .appendingPathComponent(".cache/omarchy-engine/\(Self.engine28ArchiveSHA256)").path
      }
      guard FileManager.default.isReadableFile(atPath: archivePath) else {
        if ProcessInfo.processInfo.environment["OMARCHY_REQUIRE_ENGINE_28"] == "1" {
          XCTFail("Locked .28 engine archive required at \(archivePath)")
        }
        throw XCTSkip("Locked .28 engine archive absent at \(archivePath)")
      }
      let actualSHA = try sha256FileHex(atPath: archivePath)
      XCTAssertEqual(
        actualSHA,
        Self.engine28ArchiveSHA256,
        "Locked .28 engine archive SHA-256 mismatch before extraction"
      )
      guard actualSHA == Self.engine28ArchiveSHA256 else {
        throw NSError(domain: "Engine28Integrity", code: 1)
      }

      let extractDir = try makeTempDirectory("engine28")
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
      process.arguments = [
        "-xzf", archivePath,
        "-C", extractDir.path,
        "--exclude", "./Frameworks",
        "--exclude", "./bin",
        "--exclude", "./boot",
      ]
      let stderrPipe = Pipe()
      process.standardError = stderrPipe
      try process.run()
      process.waitUntilExit()
      guard process.terminationStatus == 0 else {
        let err = String(
          decoding: stderrPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTFail("Failed to extract .28 engine python modules: \(err)")
        throw NSError(domain: "Engine28Extract", code: Int(process.terminationStatus))
      }
      return extractDir
    }

    private func runPythonJSON(
      code: String,
      arguments: [String] = [],
      pythonPaths: [URL] = []
    ) throws -> Any {
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
      process.arguments = ["-c", code] + arguments
      var env = ProcessInfo.processInfo.environment
      let paths = ([Self.overlaySrcDir] + pythonPaths).map(\.path)
      env["PYTHONPATH"] = paths.joined(separator: ":")
      env["PYTHONDONTWRITEBYTECODE"] = "1"
      process.environment = env

      let stdoutPipe = Pipe()
      let stderrPipe = Pipe()
      process.standardOutput = stdoutPipe
      process.standardError = stderrPipe
      try process.run()
      let stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
      let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()

      guard process.terminationStatus == 0 else {
        let stderr = String(decoding: stderrData, as: UTF8.self)
        let stdout = String(decoding: stdoutData, as: UTF8.self)
        XCTFail(
          "Python helper failed (exit \(process.terminationStatus))\nSTDERR:\n\(stderr)\nSTDOUT:\n\(stdout)"
        )
        throw NSError(domain: "PythonHelper", code: Int(process.terminationStatus))
      }
      return try JSONSerialization.jsonObject(with: stdoutData, options: [])
    }

    private func inspectTarMembers(tarPath: URL, isGzipped: Bool = false) throws -> [[String: Any]]
    {
      let script = """
        import hashlib, json, sys, tarfile
        mode = "r:gz" if sys.argv[2] == "1" else "r:"
        out = []
        with tarfile.open(sys.argv[1], mode=mode) as tf:
            for m in tf.getmembers():
                kind = "dir" if m.isdir() else "lnk" if m.islnk() else "sym" if m.issym() else "reg" if m.isfile() else "other"
                sha = None
                if m.isfile():
                    sha = hashlib.sha256(tf.extractfile(m).read()).hexdigest()
                out.append({
                    "name": m.name,
                    "kind": kind,
                    "mode": m.mode & 0o777,
                    "size": m.size,
                    "linkname": m.linkname,
                    "sha256": sha,
                })
        print(json.dumps(out))
        """
      return try XCTUnwrap(
        try runPythonJSON(code: script, arguments: [tarPath.path, isGzipped ? "1" : "0"])
          as? [[String: Any]]
      )
    }

    private func assertOutputsPassStubWorkerCrossCheck(
      outputDir: URL,
      expectAsmedia: Bool
    ) throws {
      let script = """
        import hashlib, json, sys
        from pathlib import Path
        import omarchy_stub_worker as w

        out = Path(sys.argv[1])
        tar_bytes = (out / "vendorfw/firmware.tar").read_bytes()
        cpio_bytes = (out / "vendorfw/firmware.cpio").read_bytes()
        manifest_bytes = (out / "vendorfw/manifest.txt").read_bytes()
        fallback_bytes = (out / "asahi/all_firmware.tar.gz").read_bytes()
        asm_path = out / "vendorfw/u-boot/asmedia/asm2214a-apple.bin"
        asm_sha = hashlib.sha256(asm_path.read_bytes()).hexdigest() if asm_path.exists() else None

        tar_inv = w._verify_firmware_tar_bytes(tar_bytes)
        cpio_entries, cpio_manifest = w._parse_cpio_entries(cpio_bytes)
        parsed_manifest, manifest_entries = w._parse_manifest_bytes(manifest_bytes)
        w._cross_check_firmware_archives(
            parsed_manifest, manifest_entries, tar_inv, cpio_entries, cpio_manifest,
            asmedia_sha256=asm_sha,
        )
        w._verify_fallback_tar_gz_bytes(fallback_bytes)

        print(json.dumps({
            "tar_count": len(tar_inv),
            "cpio_count": len(cpio_entries),
            "manifest_count": len(manifest_entries),
            "has_asmedia": asm_sha is not None,
        }))
        """
      let obj = try XCTUnwrap(
        try runPythonJSON(code: script, arguments: [outputDir.path]) as? [String: Any]
      )
      XCTAssertEqual(obj["has_asmedia"] as? Bool, expectAsmedia)
      XCTAssertGreaterThan(obj["manifest_count"] as? Int ?? 0, 0)
    }

    // MARK: - Part A: Always-Running Pure-Swift Unit & Security-Invariant Tests (ZERO .28 dependency)

    func testASN1DERDecoderStrictBoundsAndCanonicalPrimitives() throws {
      // 2.999.3
      let oidArc2Large = ASN1DEREncoder.encode(tag: 0x06, content: Data([0x88, 0x37, 0x03]))
      let oidStd = ASN1DEREncoder.encode(
        tag: 0x06, content: Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]))
      let bitStr = ASN1DEREncoder.encode(tag: 0x03, content: Data([0x04, 0xA0]))
      let seq = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encodeInteger(0),
        ASN1DEREncoder.encodeInteger(-129),
        try ASN1DEREncoder.encodeIA5String("IM4P"),
        ASN1DEREncoder.encodeUTF8String("omarchy-utf8"),
        ASN1DEREncoder.encodeOctetString(Data([0xDE, 0xAD, 0xBE, 0xEF])),
        ASN1DEREncoder.encode(tag: 0x01, content: Data([0xFF])),
        ASN1DEREncoder.encode(tag: 0x01, content: Data([0x00])),
        ASN1DEREncoder.encode(tag: 0x05, content: Data()),
        oidArc2Large,
        oidStd,
        bitStr,
      ])

      let outer = try ASN1DERDecoder.decodeElement(in: seq, at: 0)
      let kids = try ASN1DERDecoder.decodeChildren(in: seq, of: outer)
      XCTAssertEqual(kids.count, 11)
      XCTAssertEqual(try ASN1DERDecoder.decodeInt64(in: seq, element: kids[0]), 0)
      XCTAssertEqual(try ASN1DERDecoder.decodeInt64(in: seq, element: kids[1]), -129)
      XCTAssertTrue(try ASN1DERDecoder.decodeBoolean(in: seq, element: kids[5]))
      XCTAssertFalse(try ASN1DERDecoder.decodeBoolean(in: seq, element: kids[6]))
      try ASN1DERDecoder.decodeNull(in: seq, element: kids[7])
      XCTAssertEqual(
        try ASN1DERDecoder.decodeObjectIdentifier(in: seq, element: kids[8]), "2.999.3")
      XCTAssertEqual(
        try ASN1DERDecoder.decodeObjectIdentifier(in: seq, element: kids[9]), "1.2.840.113549")
      XCTAssertEqual(
        try ASN1DERDecoder.decodeBitString(in: seq, element: kids[10]), Data([0x0A]))

      // Multi-byte DER BIT STRING with non-4 unusedBits verifies complementary (8 - unusedBits) carry shift.
      let multiBits3 = Data([0x03, 0x03, 0x03, 0xAB, 0xC0])
      let multiBits3El = try ASN1DERDecoder.decodeElement(in: multiBits3, at: 0)
      XCTAssertEqual(
        try ASN1DERDecoder.decodeBitString(in: multiBits3, element: multiBits3El),
        Data([0x15, 0x78])
      )
      let multiBits1 = Data([0x03, 0x03, 0x01, 0x81, 0xFE])
      let multiBits1El = try ASN1DERDecoder.decodeElement(in: multiBits1, at: 0)
      XCTAssertEqual(
        try ASN1DERDecoder.decodeBitString(in: multiBits1, element: multiBits1El),
        Data([0x40, 0xFF])
      )

      // P2: Numeric base-128 high-tag DER encoder round-trip across boundary tag numbers (including 10-septet UInt64!)
      for tagNum: UInt64 in [0, 30, 31, 127, 128, 0x3FFF, 0x1234_5678, UInt64(1) << 63, UInt64.max]
      {
        let encoded = ASN1DEREncoder.encode(
          tagClass: .private,
          isConstructed: true,
          number: tagNum,
          content: ASN1DEREncoder.encodeOctetString(Data("v".utf8))
        )
        let decoded = try ASN1DERDecoder.decodeElement(in: encoded, at: 0)
        XCTAssertEqual(decoded.tag.tagClass, .private)
        XCTAssertTrue(decoded.tag.isConstructed)
        XCTAssertEqual(decoded.tag.number, tagNum)
        XCTAssertEqual(decoded.end, encoded.count)
      }

      // Reject non-canonical BOOLEAN (0x01 instead of 0xFF)
      let badBool = Data([0x01, 0x01, 0x01])
      let badBoolEl = try ASN1DERDecoder.decodeElement(in: badBool, at: 0)
      XCTAssertThrowsError(try ASN1DERDecoder.decodeBoolean(in: badBool, element: badBoolEl))

      // Reject non-canonical BIT STRING with non-zero trailing unused bits
      let badBits = Data([0x03, 0x02, 0x04, 0xA1])
      let badBitsEl = try ASN1DERDecoder.decodeElement(in: badBits, at: 0)
      XCTAssertThrowsError(try ASN1DERDecoder.decodeBitString(in: badBits, element: badBitsEl))

      // Reject non-minimal high-tag-number encodings, high-tag overflow, and malformed lengths
      let malformedCases: [Data] = [
        Data(),
        Data([0x30]),
        Data([0x30, 0x80, 0x00, 0x00]),  // indefinite length
        Data([0x30, 0xFF, 0x01]),  // reserved 0x7f
        Data([0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00]),  // >4 length bytes
        Data([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF]),  // 2 GiB length claim
        Data([0x04, 0x81, 0x05, 1, 2, 3, 4, 5]),  // non-minimal long form
        Data([0x04, 0x82, 0x00, 0x80] + [UInt8](repeating: 0, count: 128)),  // leading zero length
        Data([0xDF, 0x80, 0x20, 0x00]),  // non-minimal leading 0x80 in high tag
        Data([0xDF, 0x1E, 0x00]),  // high-tag form for tag < 31
        // 10-septet UInt64 overflow (2^64)
        Data([0xDF, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00]),
        // 11-septet overflow
        Data([0xDF, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00]),
      ]
      for bad in malformedCases {
        XCTAssertThrowsError(try ASN1DERDecoder.decodeElement(in: bad, at: 0))
      }

      // Deep nesting guard
      var nested = ASN1DEREncoder.encodeOctetString(Data([0x42]))
      for _ in 0..<(ASN1DERDecoder.defaultMaxDepth + 5) {
        nested = ASN1DEREncoder.encodeSequence([nested])
      }
      func walkDepth(_ el: ASN1Element, depth: Int) throws {
        if el.tag.isConstructed {
          let sub = try ASN1DERDecoder.decodeChildren(in: nested, of: el, depth: depth)
          for kid in sub { try walkDepth(kid, depth: depth + 1) }
        }
      }
      let top = try ASN1DERDecoder.decodeElement(in: nested, at: 0)
      XCTAssertThrowsError(try walkDepth(top, depth: 0)) { error in
        XCTAssertEqual(
          error as? SwiftFirmwareCoreError,
          .asn1DepthLimitExceeded(ASN1DERDecoder.defaultMaxDepth + 1)
        )
      }
    }

    func testIMG4IndependentComplzssVectorsVersion0And1RawLimitsAndStreamingLZFSE() throws {
      // Independent known-answer Apple XNU complzss vector (NOT generated by our compressor):
      // Ring starts filled with 0x20 (' ') at r = 4096 - 18 = 0xFEE.
      // Flag 0x06 (bits 0..3 = 0,1,1,0):
      //   bit0=0: backref offset=0x000, len=0+3=3 -> "   " (ring[0xFEE..0xFF0]=' ', r=0xFF1)
      //   bit1=1: literal 'A' -> ring[0xFF1]='A', r=0xFF2
      //   bit2=1: literal 'B' -> ring[0xFF2]='B', r=0xFF3
      //   bit3=0: overlapping backref offset=0xFF1, len=1+3=4 -> "ABAB"
      // Expected output: "   ABABAB" (9 bytes).
      let expectedPlain = Data("   ABABAB".utf8)
      let rawCompressed = Data([0x06, 0x00, 0x00, 0x41, 0x42, 0xF1, 0xF1])

      func makeRawComplzss(version: UInt32, compressed: Data, declaredCompLen: Int? = nil) -> Data {
        var header = Data(count: 0x180)
        header.replaceSubrange(0..<8, with: Data("complzss".utf8))
        writeBigEndianUInt32(IMG4PayloadExtractor.adler32(expectedPlain), to: &header, at: 8)
        writeBigEndianUInt32(UInt32(expectedPlain.count), to: &header, at: 12)
        writeBigEndianUInt32(UInt32(declaredCompLen ?? compressed.count), to: &header, at: 16)
        writeBigEndianUInt32(version, to: &header, at: 20)
        header.append(compressed)
        return header
      }

      // Both Apple prelinkVersion 0 and 1 decode identically.
      for ver in [UInt32(0), UInt32(1)] {
        let blob = makeRawComplzss(version: ver, compressed: rawCompressed)
        XCTAssertEqual(try IMG4PayloadExtractor.decompressComplzss(blob), expectedPlain)
        let im4p = try makeIM4P(type: "krnl", description: "v\(ver)", payload: blob)
        XCTAssertEqual(try IMG4PayloadExtractor.extract(from: im4p).data, expectedPlain)
      }

      // Unsupported version 2 rejected
      XCTAssertThrowsError(
        try IMG4PayloadExtractor.decompressComplzss(
          makeRawComplzss(version: 2, compressed: rawCompressed)
        )
      )
      // Trailing unconsumed compressed bytes within declared compressedSize rejected
      XCTAssertThrowsError(
        try IMG4PayloadExtractor.decompressComplzss(
          makeRawComplzss(version: 1, compressed: rawCompressed + Data([0xFF, 0x43]))
        )
      )
      // Corrupted Adler-32 rejected
      var badAdler = makeRawComplzss(version: 1, compressed: rawCompressed)
      badAdler[8] ^= 0xFF
      XCTAssertThrowsError(try IMG4PayloadExtractor.decompressComplzss(badAdler))

      // Highly repetitive round-trip verifying non-overlapping compressor guard
      let repeatInput = Data(repeating: 0x41, count: 5000) + Data("tail".utf8)
      let repeatComp = IMG4PayloadExtractor.compressComplzss(repeatInput)
      XCTAssertLessThan(repeatComp.count, repeatInput.count / 2)
      XCTAssertEqual(try IMG4PayloadExtractor.decompressComplzss(repeatComp), repeatInput)

      // Raw uncompressed IM4P MUST enforce maxOutputBytes (F8!)
      let rawPayload = Data(repeating: 0x33, count: 2048)
      let rawIM4P = try makeIM4P(type: "krnl", description: "raw", payload: rawPayload)
      XCTAssertThrowsError(try IMG4PayloadExtractor.extract(from: rawIM4P, maxOutputBytes: 1024)) {
        error in
        XCTAssertEqual(error as? SwiftFirmwareCoreError, .outputLimitExceeded(1024))
      }
      let comp0IM4P = try makeIM4P(
        type: "krnl", description: "raw0", payload: rawPayload,
        compression: (type: 0, rawSize: rawPayload.count))
      XCTAssertThrowsError(
        try IMG4PayloadExtractor.extract(from: comp0IM4P, maxOutputBytes: 1024)
      ) { error in
        XCTAssertEqual(error as? SwiftFirmwareCoreError, .outputLimitExceeded(1024))
      }

      // Streaming LZFSE: bvx2 + bvx- + hostile size claims
      var lzfsePlain = Data()
      for i in 0..<400 {
        lzfsePlain.append(contentsOf: "STREAMING_LZFSE_BLOCK_\(i % 11):0123456789\n".utf8)
      }
      let lzfseComp = try IMG4PayloadExtractor.compressLZFSE(lzfsePlain)
      let lzfseIM4P = try makeIM4P(
        type: "mtfw", description: "lzfse", payload: lzfseComp,
        compression: (type: 1, rawSize: lzfsePlain.count))
      XCTAssertEqual(try IMG4PayloadExtractor.extract(from: lzfseIM4P).data, lzfsePlain)
      XCTAssertThrowsError(try IMG4PayloadExtractor.extract(from: lzfseIM4P, maxOutputBytes: 512)) {
        error in
        XCTAssertEqual(error as? SwiftFirmwareCoreError, .outputLimitExceeded(512))
      }
      let hostileLZFSE = try makeIM4P(
        type: "krnl", description: "hostile", payload: Data("bvx$".utf8),
        compression: (type: 1, rawSize: 200 * 1024 * 1024))
      XCTAssertThrowsError(try IMG4PayloadExtractor.extract(from: hostileLZFSE))

      // F8 regression: 4 MiB short-match Apple-LZFSE kernelcache carrying valid 98,304 B ASMedia
      // (~800k+ short LZFSE matches) MUST decode cleanly without false expansion-work rejection!
      let largeKernelPayload = makeShortMatchAppleKernelPayload(
        totalBytes: 4 * 1024 * 1024,
        asmediaPayload: Data((0..<0x18000).map { UInt8(($0 &* 13) & 0xFF) })
      )
      let largeKernelIM4P = try makeLZFSEIM4P(type: "krnl", payload: largeKernelPayload)
      let extractedLarge = try IMG4PayloadExtractor.extract(from: largeKernelIM4P)
      XCTAssertEqual(extractedLarge.data.count, largeKernelPayload.count)
      XCTAssertEqual(sha256Hex(extractedLarge.data), sha256Hex(largeKernelPayload))
      let extractedAsmedia = try SwiftKernelFirmwareParser.collect(
        fromKernelIM4PData: largeKernelIM4P)
      XCTAssertEqual(extractedAsmedia.count, 1)
      XCTAssertEqual(extractedAsmedia[0].0, SwiftASMediaExtractor.firmwareName)
      XCTAssertEqual(extractedAsmedia[0].1.data.count, SwiftASMediaExtractor.expectedSize)
    }

    func testIMG4Adler32KnownVectorsSlicesAndLargePayloadParity() throws {
      func referenceAdler32(_ data: Data) -> UInt32 {
        var s1: UInt32 = 1
        var s2: UInt32 = 0
        for byte in data {
          s1 = (s1 + UInt32(byte)) % 65521
          s2 = (s2 + s1) % 65521
        }
        return (s2 << 16) | s1
      }

      // Known RFC 1950 / Wikipedia vectors and zlib NMAX (5552) boundary cases.
      XCTAssertEqual(IMG4PayloadExtractor.adler32(Data()), 0x0000_0001)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(Data("Wikipedia".utf8)), 0x11E6_0398)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(Data([0x00])), 0x0001_0001)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(Data([0xFF])), 0x0100_0100)
      for nmaxBoundary in [5551, 5552, 5553, 11104] {
        let filled = Data(repeating: 0xFF, count: nmaxBoundary)
        XCTAssertEqual(IMG4PayloadExtractor.adler32(filled), referenceAdler32(filled))
      }

      // Sliced non-zero-start Data subsequences (including empty slice at non-zero index).
      let padded = Data([0xDE, 0xAD, 0xBE, 0xEF]) + Data("Wikipedia".utf8) + Data([0xCA, 0xFE])
      let wikiSlice = padded[4..<13]
      XCTAssertEqual(wikiSlice.startIndex, 4)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(wikiSlice), 0x11E6_0398)
      let emptySlice = padded[4..<4]
      XCTAssertEqual(emptySlice.startIndex, 4)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(emptySlice), 0x0000_0001)

      // Binary IM4P complzss round-trip checking big-endian header Adler-32.
      let binaryPayload = Data(
        (0..<4096).map { idx -> UInt8 in
          if idx % 64 < 16 { return 0x5A }
          return UInt8((idx &* 73 &+ 19) & 0xFF)
        }
      )
      let expectedBinaryAdler = referenceAdler32(binaryPayload)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(binaryPayload), expectedBinaryAdler)
      let compressed = IMG4PayloadExtractor.compressComplzss(binaryPayload)
      let headerAdler =
        (UInt32(compressed[8]) << 24)
        | (UInt32(compressed[9]) << 16)
        | (UInt32(compressed[10]) << 8)
        | UInt32(compressed[11])
      XCTAssertEqual(headerAdler, expectedBinaryAdler)
      let im4p = try makeIM4P(type: "krnl", description: "adler32-rt", payload: compressed)
      XCTAssertEqual(try IMG4PayloadExtractor.extract(from: im4p).data, binaryPayload)

      // Multi-megabyte payload parity against reference byte-by-byte formula (full + slice).
      let payloadSize = 4 * 1024 * 1024
      var largePayload = Data(count: payloadSize)
      largePayload.withUnsafeMutableBytes { raw in
        guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
        var state: UInt64 = 0x1234_5678_9ABC_DEF0
        for i in 0..<payloadSize {
          state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
          ptr[i] = UInt8(truncatingIfNeeded: state >> 56)
        }
      }
      XCTAssertEqual(IMG4PayloadExtractor.adler32(largePayload), referenceAdler32(largePayload))
      let largeSlice = largePayload[137..<(payloadSize - 59)]
      XCTAssertEqual(largeSlice.startIndex, 137)
      XCTAssertEqual(IMG4PayloadExtractor.adler32(largeSlice), referenceAdler32(largeSlice))
    }

    func testTransactionalOutputPublicationRefusesStaleAndMixedArtifacts() throws {
      let tmp = try makeTempDirectory("tx-output")
      let outDir = tmp.appendingPathComponent("out", isDirectory: true)

      let asmediaBlob = Data(repeating: 0xAA, count: 0x18000)
      var b1 = SwiftFirmwareArchiveBuilder()
      try b1.addFile(
        name: "asmedia/asm2214a-apple.bin",
        file: SwiftFirmwareFile(name: "asmedia/asm2214a-apple.bin", data: asmediaBlob))
      let res1 = try b1.writeOutputContract(
        to: outDir,
        fallbackEntries: [SwiftFallbackArchiveEntry(path: "firmware/a.txt", data: Data("a".utf8))]
      )
      XCTAssertNotNil(res1.asmediaBinary)
      var st = stat()
      XCTAssertEqual(stat(outDir.path, &st), 0)
      XCTAssertEqual(st.st_mode & 0o777, 0o700)

      // Publishing again into non-empty outputDir (which holds stale asm2214a-apple.bin) MUST fail closed!
      var b2 = SwiftFirmwareArchiveBuilder()
      try b2.addFile(
        name: "brcm/only.txt",
        file: SwiftFirmwareFile(name: "brcm/only.txt", data: Data("b=1\n".utf8)))
      XCTAssertThrowsError(
        try b2.writeOutputContract(
          to: outDir,
          fallbackEntries: [SwiftFallbackArchiveEntry(path: "firmware/b.txt", data: Data("b".utf8))]
        )
      )

      // Publishing into an EXISTING EMPTY directory succeeds atomically in one renameat (F2)!
      let emptyOut = tmp.appendingPathComponent("empty-existing-out", isDirectory: true)
      try FileManager.default.createDirectory(at: emptyOut, withIntermediateDirectories: true)
      let resEmpty = try b2.writeOutputContract(
        to: emptyOut,
        fallbackEntries: [SwiftFallbackArchiveEntry(path: "firmware/b.txt", data: Data("b".utf8))]
      )
      XCTAssertNil(resEmpty.asmediaBinary)
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: emptyOut.appendingPathComponent("vendorfw/manifest.txt").path))
      XCTAssertEqual(stat(emptyOut.path, &st), 0)
      XCTAssertEqual(st.st_mode & 0o777, 0o700)

      // Symlink output directory MUST fail closed!
      let symlinkOut = tmp.appendingPathComponent("sym-out")
      let realTarget = tmp.appendingPathComponent("real-target", isDirectory: true)
      try FileManager.default.createDirectory(at: realTarget, withIntermediateDirectories: true)
      try FileManager.default.createSymbolicLink(
        atPath: symlinkOut.path, withDestinationPath: realTarget.path)
      XCTAssertThrowsError(
        try b2.writeOutputContract(
          to: symlinkOut,
          fallbackEntries: [SwiftFallbackArchiveEntry(path: "firmware/b.txt", data: Data("b".utf8))]
        )
      )

      // Non-system symlink ANCESTOR on output path OR input path MUST fail closed (F4)!
      let linkedParent = tmp.appendingPathComponent("linked-parent")
      try FileManager.default.createSymbolicLink(
        atPath: linkedParent.path, withDestinationPath: realTarget.path)
      XCTAssertThrowsError(
        try b2.writeOutputContract(
          to: linkedParent.appendingPathComponent("nested-out", isDirectory: true),
          fallbackEntries: [SwiftFallbackArchiveEntry(path: "firmware/b.txt", data: Data("b".utf8))]
        )
      )
      let realInputDir = realTarget.appendingPathComponent("real-input", isDirectory: true)
      try FileManager.default.createDirectory(at: realInputDir, withIntermediateDirectories: true)
      XCTAssertThrowsError(
        try SwiftBoundedFileReader.ensureNoSymlinks(
          in: linkedParent.appendingPathComponent("real-input", isDirectory: true)
        )
      )
      XCTAssertThrowsError(
        try SwiftISPFirmwareParser.collect(
          from: linkedParent.appendingPathComponent("real-input", isDirectory: true)
        )
      )
      XCTAssertThrowsError(
        try SwiftMultitouchFirmwareParser.collect(
          from: linkedParent.appendingPathComponent("real-input", isDirectory: true)
        )
      )
      XCTAssertThrowsError(
        try SwiftKernelFirmwareParser.collect(
          from: linkedParent.appendingPathComponent("real-input", isDirectory: true)
        )
      )
      // Verified macOS system root symlink (/tmp -> private/tmp) is allowed as an ancestor
      // (even a 1-component ancestor), while /tmp itself as a leaf is rejected.
      let (tmpParentFD, tmpLeaf) = try SwiftBoundedFileReader.openParentAndLeaf(
        for: URL(fileURLWithPath: "/tmp/omarchy-phase6-probe-\(UUID().uuidString)")
      )
      close(tmpParentFD)
      XCTAssertTrue(tmpLeaf.hasPrefix("omarchy-phase6-probe-"))
      XCTAssertThrowsError(
        try SwiftBoundedFileReader.openConfinedDirectory(at: URL(fileURLWithPath: "/tmp"))
      )

      // Injected failure AFTER staging all 5 files (including optional ASMedia) leaves ZERO
      // leftover .staging-* dirs or partial outputs (F2 + P2)!
      var b2WithAsmedia = b2
      try b2WithAsmedia.addFile(
        name: SwiftASMediaExtractor.firmwareName,
        file: SwiftFirmwareFile(
          name: SwiftASMediaExtractor.firmwareName,
          data: Data(repeating: 0xAA, count: 64)
        )
      )
      let expectedInjectedError = SwiftFirmwareCoreError.ioFailed("injected post-staging failure")
      let postStageAbsentOut = tmp.appendingPathComponent("post-stage-absent", isDirectory: true)
      var absentHookInvoked = false
      XCTAssertThrowsError(
        try b2WithAsmedia.writeOutputContract(
          to: postStageAbsentOut,
          fallbackEntries: [
            SwiftFallbackArchiveEntry(path: "firmware/b.txt", data: Data("b".utf8))
          ],
          beforePublish: { stagingFD in
            absentHookInvoked = true
            // Verify staging dir is populated (including optional ASMedia) right before simulated failure.
            var vst = stat()
            XCTAssertEqual(fstatat(stagingFD, "vendorfw", &vst, AT_SYMLINK_NOFOLLOW), 0)
            XCTAssertEqual(fstatat(stagingFD, "asahi", &vst, AT_SYMLINK_NOFOLLOW), 0)
            XCTAssertEqual(
              fstatat(
                stagingFD, "vendorfw/u-boot/asmedia/asm2214a-apple.bin", &vst, AT_SYMLINK_NOFOLLOW),
              0
            )
            throw expectedInjectedError
          }
        )
      ) { error in
        XCTAssertEqual(error as? SwiftFirmwareCoreError, expectedInjectedError)
      }
      XCTAssertTrue(absentHookInvoked)
      XCTAssertFalse(FileManager.default.fileExists(atPath: postStageAbsentOut.path))

      // Same injected post-staging failure on an existing empty dir leaves it completely empty!
      let postStageEmptyOut = tmp.appendingPathComponent("post-stage-empty", isDirectory: true)
      try FileManager.default.createDirectory(
        at: postStageEmptyOut, withIntermediateDirectories: true)
      var emptyHookInvoked = false
      XCTAssertThrowsError(
        try b2WithAsmedia.writeOutputContract(
          to: postStageEmptyOut,
          fallbackEntries: [
            SwiftFallbackArchiveEntry(path: "firmware/b.txt", data: Data("b".utf8))
          ],
          beforePublish: { stagingFD in
            emptyHookInvoked = true
            var vst = stat()
            XCTAssertEqual(
              fstatat(
                stagingFD, "vendorfw/u-boot/asmedia/asm2214a-apple.bin", &vst, AT_SYMLINK_NOFOLLOW),
              0
            )
            throw expectedInjectedError
          }
        )
      ) { error in
        XCTAssertEqual(error as? SwiftFirmwareCoreError, expectedInjectedError)
      }
      XCTAssertTrue(emptyHookInvoked)
      XCTAssertEqual(
        try FileManager.default.contentsOfDirectory(atPath: postStageEmptyOut.path), [])

      let parentContents = try FileManager.default.contentsOfDirectory(atPath: tmp.path)
      XCTAssertFalse(parentContents.contains(where: { $0.contains(".staging-") }))

      // P2: Public SwiftConfinedFileReader.readRegularFile(inDirectoryFD:name:) rejects non-single basenames & MSRk-*
      let tmpFD = try SwiftBoundedFileReader.openConfinedDirectory(at: tmp)
      defer { close(tmpFD) }
      let directReader = SwiftConfinedFileReader()
      for badLeaf in ["", ".", "..", "sub/file", "sub\\file", "bad\nname", "MSRk-0001"] {
        XCTAssertThrowsError(
          try directReader.readRegularFile(
            inDirectoryFD: tmpFD,
            name: badLeaf,
            logicalPath: "\(tmp.path)/\(badLeaf)"
          )
        )
      }
      let directMSRk = tmp.appendingPathComponent("MSRk-direct")
      try Data("forbidden".utf8).write(to: directMSRk)
      XCTAssertThrowsError(try directReader.readRegularFile(at: directMSRk))

      // Vendorfw manifest path validator rejects whitespace, control characters, and MSRk-* (P2 & F3/S3)
      var b3 = SwiftFirmwareArchiveBuilder()
      for badName in [
        "brcm/has space.bin", "brcm/has\nnewline.bin", "brcm/has\ttab.bin",
        "apple/MSRk-0000", "apple/msrk-abcd",
      ] {
        XCTAssertThrowsError(
          try b3.addFile(name: badName, file: SwiftFirmwareFile(name: badName, data: Data([1])))
        )
      }
      XCTAssertThrowsError(
        try SwiftFirmwareArchiveBuilder.buildFallbackArchive(entries: [
          SwiftFallbackArchiveEntry(path: "firmware/MSRk-0000", data: Data("secret".utf8))
        ])
      )
      XCTAssertThrowsError(
        try SwiftFirmwareArchiveBuilder.buildFallbackArchive(entries: [
          SwiftFallbackArchiveEntry(path: "firmware/a.txt", data: Data("a".utf8)),
          SwiftFallbackArchiveEntry(path: "firmware/wifi/link.trx", symlinkTarget: "MSRk-0000"),
        ])
      )
    }

    func testMultitouchValidationMalformedCommandsNegativeIntsAndIDREFBomb() throws {
      // Touch Bar missing Type -> throws
      let missingType: OrderedPlistValue = .array([.dict([("Address", .integer(4096))])])
      XCTAssertThrowsError(try SwiftMultitouchFirmwareParser.serializeTouchbar(missingType))
      XCTAssertThrowsError(try SwiftMultitouchFirmwareParser.serializeTrackpad(missingType))

      // Touch Bar negative Address / Mask / Value -> throws (no silent UInt32 wrap!)
      let negAddr: OrderedPlistValue = .array([
        .dict([("Type", .string("Property")), ("Address", .integer(-1))])
      ])
      XCTAssertThrowsError(try SwiftMultitouchFirmwareParser.serializeTouchbar(negAddr))
      let negMask: OrderedPlistValue = .array([
        .dict([
          ("Type", .string("ReadModifyWrite")),
          ("Address", .integer(0)),
          ("Mask", .integer(-5)),
          ("Value", .integer(1)),
        ])
      ])
      XCTAssertThrowsError(try SwiftMultitouchFirmwareParser.serializeTouchbar(negMask))
      let hugeAddr: OrderedPlistValue = .array([
        .dict([("Type", .string("Property")), ("Address", .integer(Int64(UInt32.max) + 1))])
      ])
      XCTAssertThrowsError(try SwiftMultitouchFirmwareParser.serializeTouchbar(hugeAddr))

      // Trackpad Config missing Interface Config -> throws
      let badTrackpadCfg: OrderedPlistValue = .array([
        .dict([("Type", .string("Config")), ("Config", .dict([]))])
      ])
      XCTAssertThrowsError(try SwiftMultitouchFirmwareParser.serializeTrackpad(badTrackpadCfg))

      // Exponential XML ID/IDREF billion-laughs bomb (2^20 > 1,000,000 nodes) fails instantaneously!
      var bombXML =
        "<dict><key>l0</key><array ID=\"n0\"><string>a</string><string>b</string></array>"
      for level in 1...20 {
        bombXML +=
          "<key>l\(level)</key><array ID=\"n\(level)\"><array IDREF=\"n\(level - 1)\"/><array IDREF=\"n\(level - 1)\"/></array>"
      }
      bombXML += "</dict>"
      XCTAssertThrowsError(
        try SwiftMultitouchFirmwareParser.parsePlistXML(Data(bombXML.utf8))
      ) { error in
        guard case .multitouchError(let msg) = error as? SwiftPeripheralParserError else {
          XCTFail("Expected multitouchError, got \(error)")
          return
        }
        XCTAssertTrue(msg.contains("budget"))
      }

      // F9: Byte-amplification XML IDREF bomb (low node count ~2,005 < 100,000, but 128 MiB > 64 MiB)!
      let chunk64K = String(repeating: "A", count: 65536)
      var byteBomb =
        "<dict><key>big</key><string ID=\"b0\">\(chunk64K)</string><key>refs</key><array>"
      for _ in 0..<2000 {
        byteBomb += "<string IDREF=\"b0\"/>"
      }
      byteBomb += "</array></dict>"
      XCTAssertThrowsError(
        try SwiftMultitouchFirmwareParser.parsePlistXML(Data(byteBomb.utf8))
      ) { error in
        guard case .multitouchError(let msg) = error as? SwiftPeripheralParserError else {
          XCTFail("Expected multitouchError, got \(error)")
          return
        }
        XCTAssertTrue(msg.contains("byte budget"))
      }

      // F9: Attribute-amplification XML IDREF bomb (tiny leaf text, huge 64 KiB attribute x 2,000 refs)!
      var attrBomb =
        "<dict><key>a</key><string ID=\"a0\" bloat=\"\(chunk64K)\">x</string><key>refs</key><array>"
      for _ in 0..<2000 {
        attrBomb += "<string IDREF=\"a0\"/>"
      }
      attrBomb += "</array></dict>"
      XCTAssertThrowsError(
        try SwiftMultitouchFirmwareParser.parsePlistXML(Data(attrBomb.utf8))
      ) { error in
        guard case .multitouchError(let msg) = error as? SwiftPeripheralParserError else {
          XCTFail("Expected multitouchError, got \(error)")
          return
        }
        XCTAssertTrue(msg.contains("byte budget"))
      }
    }

    func testCorePeripheralEdgeCasesNVRAMCRLFPCIPrefixDuplicatePathsAndBoardInference() throws {
      // F6: NVRAM CRLF handling preserves '\r' in values and strips whitespace on keys only.
      let crlfInput = Data("  boardrev=0x1102\r\n\t ccode =US\r\n\n".utf8)
      let crlfOut = try SwiftWiFiFirmwareParser.processNVRAM(crlfInput)
      XCTAssertEqual(crlfOut, Data("boardrev=0x1102\r\nccode=US\r\n".utf8))

      // P2: PCI compatible prefix with trailing suffix (e.g. pci14e4,4433.1) matches Python re.match!
      let pciPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          [
            "compatible": Data("wlan-pcie,bcm4388\0pci14e4,4433.1\0".utf8),
            "module-instance": Data("aruba\0".utf8),
          ]
        ],
        format: .xml,
        options: 0
      )
      XCTAssertEqual(
        try SwiftWiFiFirmwareParser.parseBroadcomBoard(fromIORegPlist: pciPlist), "aruba")

      // F5: Duplicate normalized Wi-Fi path (distinct on case-insensitive APFS: C-4387/s-B0 vs C-4387__s-b0)
      // throws typed error, NEVER traps!
      let dupRoot = try makeTempDirectory("wifi-dup")
      let dUpper = dupRoot.appendingPathComponent("C-4387/s-B0", isDirectory: true)
      let dLower = dupRoot.appendingPathComponent("C-4387__s-b0", isDirectory: true)
      try FileManager.default.createDirectory(at: dUpper, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: dLower, withIntermediateDirectories: true)
      try Data("upper".utf8).write(to: dUpper.appendingPathComponent("j314s.trx"))
      try Data("lower".utf8).write(to: dLower.appendingPathComponent("j314s.trx"))
      XCTAssertThrowsError(try SwiftWiFiFirmwareParser.collect(from: dupRoot)) { error in
        guard case .wifiError(let msg) = error as? SwiftPeripheralParserError else {
          XCTFail("Expected wifiError, got \(error)")
          return
        }
        XCTAssertTrue(msg.contains("duplicate normalized Wi-Fi firmware path"))
      }

      // F5: Explicit 3-state SwiftWLANAcquisitionState fails closed on non-Neo when omitted or failed!
      let m1Root = try makeTempDirectory("wlan-3state")
      let recFw = m1Root.appendingPathComponent("rec-fw", isDirectory: true)
      let recWiFi = recFw.appendingPathComponent("wifi/C-4387__s-C2", isDirectory: true)
      let recBT = recFw.appendingPathComponent("bluetooth", isDirectory: true)
      try FileManager.default.createDirectory(at: recWiFi, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(at: recBT, withIntermediateDirectories: true)
      try Data("trx".utf8).write(to: recWiFi.appendingPathComponent("j314s.trx"))
      try Data("bt".utf8).write(
        to: recBT.appendingPathComponent("BCM4387C2_003.001_PCIE_J314S_USI.bin"))

      // Default wlanAcquisition (.failed("missing ...")) MUST fail closed on non-Neo!
      let omittedDescriptor = SwiftOfflineFirmwareInputDescriptor(
        deviceClass: "j314sap",
        recoveryFirmwareDirectory: recFw
      )
      XCTAssertThrowsError(
        try NativeSwiftOfflineFirmwareParser().parse(
          input: omittedDescriptor,
          outputDirectory: m1Root.appendingPathComponent("out-fail")
        )
      ) { error in
        guard case .wifiFirmwareFailed = error as? NativeSwiftOfflineFirmwareError else {
          XCTFail("Expected wifiFirmwareFailed, got \(error)")
          return
        }
      }

      // Explicit .verifiedEmpty succeeds cleanly without Broadcom board requirement.
      let verifiedEmptyDescriptor = SwiftOfflineFirmwareInputDescriptor(
        deviceClass: "j314sap",
        recoveryFirmwareDirectory: recFw,
        wlanAcquisition: .verifiedEmpty
      )
      let emptyRes = try NativeSwiftOfflineFirmwareParser().parse(
        input: verifiedEmptyDescriptor,
        outputDirectory: m1Root.appendingPathComponent("out-empty")
      )
      XCTAssertNil(emptyRes.broadcomBoard)

      // P2: Board family inference covers M1–M4, Ultra/Mini variants, Neo, and .unknown!
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j314sap"), .m1)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j493ap"), .m2)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j180dap"), .m2)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j613ap"), .m3)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j575dap"), .m3)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j575cap"), .m4)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j715ap"), .m4)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j773gap"), .m4)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j773sap"), .m4)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j700ap"), .neo)
      XCTAssertEqual(SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: "j999ap"), .unknown)

      // P2: Arbitrary-length decimal low-byte conversion & fiveRecordTable2 truncated tail check
      // 10^30 + 42 mod 256 == 42 (since 10^30 is divisible by 2^30 > 256)
      let hugePos = "1" + String(repeating: "0", count: 28) + "42"
      let hugeNeg = "-" + hugePos
      XCTAssertEqual(SwiftMT7932PolicyCompiler.powerByte(hugePos), 42)
      XCTAssertEqual(SwiftMT7932PolicyCompiler.powerByte(hugeNeg), UInt8((256 - 42) & 0xFF))
      XCTAssertEqual(SwiftMT7932PolicyCompiler.sarByte(hugePos), 42)
      XCTAssertEqual(SwiftMT7932PolicyCompiler.sdbByte(hugeNeg), UInt8((256 - 42) & 0xFF))
      let t11 = try SwiftMT7932PolicyCompiler.table11(backoffs: [1: hugePos, 2: hugeNeg])
      XCTAssertEqual(t11[0x2C], 42)
      XCTAssertEqual(t11[0x2D], UInt8((256 - 42) & 0xFF))

      // P2: Direct malformed J7RP binary policyParse & fiveRecordTable2 boundary checks
      let tables = makeSyntheticPolicyTables()
      let derivedPolicies = try SwiftMT7932PolicyCompiler.derive(
        tables: tables, pins: nil, inputPins: nil, inventoryPin: nil)
      let validUS = try XCTUnwrap(derivedPolicies["mediatek/mt7932/policy/US.bin"])
      let validXZ = try XCTUnwrap(derivedPolicies["mediatek/mt7932/policy/world-XZ.bin"])
      XCTAssertEqual(SwiftMT7932PolicyCompiler.policyParse(validUS, alpha2: Data("US".utf8)), 0)
      XCTAssertEqual(SwiftMT7932PolicyCompiler.policyParse(validXZ, alpha2: Data("XZ".utf8)), 0)

      // Bad magic, bad version, bad alpha2, bad mode count, bad table count, bad size, trailing byte
      XCTAssertEqual(
        SwiftMT7932PolicyCompiler.policyParse(
          Data("BAD!".utf8) + validUS.dropFirst(4), alpha2: Data("US".utf8)),
        -SwiftMT7932PolicyCompiler.einval)
      var badVer = validUS
      badVer[4] = 2
      XCTAssertEqual(
        SwiftMT7932PolicyCompiler.policyParse(badVer, alpha2: Data("US".utf8)),
        -SwiftMT7932PolicyCompiler.einval)
      XCTAssertEqual(
        SwiftMT7932PolicyCompiler.policyParse(validUS, alpha2: Data("CA".utf8)),
        -SwiftMT7932PolicyCompiler.einval)
      var badModes = validUS
      badModes[8] = 4
      XCTAssertEqual(
        SwiftMT7932PolicyCompiler.policyParse(badModes, alpha2: Data("US".utf8)),
        -SwiftMT7932PolicyCompiler.einval)
      var badTableCount = validUS
      badTableCount[9] = 12
      XCTAssertEqual(
        SwiftMT7932PolicyCompiler.policyParse(badTableCount, alpha2: Data("US".utf8)),
        -SwiftMT7932PolicyCompiler.einval)
      XCTAssertEqual(
        SwiftMT7932PolicyCompiler.policyParse(validUS + Data([0]), alpha2: Data("US".utf8)),
        -SwiftMT7932PolicyCompiler.einval)

      // fiveRecordTable2 boundary checks: valid 6-record XZ succeeds; already-5-record US, truncated,
      // and corrupted trailing table 12 all fail closed!
      XCTAssertNoThrow(try SwiftMT7932PolicyCompiler.fiveRecordTable2(validXZ))
      XCTAssertThrowsError(try SwiftMT7932PolicyCompiler.fiveRecordTable2(validUS))
      XCTAssertThrowsError(try SwiftMT7932PolicyCompiler.fiveRecordTable2(Data("J7RP".utf8)))
      var truncatedTail = validXZ.dropLast(10)
      let newLen = UInt32(truncatedTail.count)
      truncatedTail[12] = UInt8(newLen & 0xFF)
      truncatedTail[13] = UInt8((newLen >> 8) & 0xFF)
      truncatedTail[14] = UInt8((newLen >> 16) & 0xFF)
      truncatedTail[15] = UInt8((newLen >> 24) & 0xFF)
      XCTAssertThrowsError(try SwiftMT7932PolicyCompiler.fiveRecordTable2(Data(truncatedTail)))
    }

    func testNeoMesaFSClOptionalFactoryAndRuntimeZeroMSRkReadProof() throws {
      let tmp = try makeTempDirectory("fscl-msrk-audit")

      // 1. Complete combined FSCl calibration succeeds with factoryDirectory == nil (F1!)
      let fsclIMG4 = try makeSyntheticMesaIMG4(
        kind: "FSCl",
        payload: Data("CALB".utf8) + Data(repeating: 0x33, count: 128),
        manifestText: "IM4M FSCl"
      )
      let fsclComb = ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("comb"),
        ASN1DEREncoder.encodeSequence([
          try ASN1DEREncoder.encodeIA5String("fdrd"),
          ASN1DEREncoder.encodeOctetString(fsclIMG4),
        ]),
        ASN1DEREncoder.encodeSequence([try ASN1DEREncoder.encodeIA5String("secb")]),
      ])
      let fsclResult = try SwiftMesaFirmwareParser.collect(
        iscContainerData: Data(count: 1024) + fsclComb,
        factoryDirectory: nil
      )
      XCTAssertEqual(fsclResult.map(\.0), ["apple/mesacal-j700.bin"])
      XCTAssertEqual(fsclResult[0].1.data, fsclComb)

      // 2. Standalone FSC2 WITHOUT factoryDirectory fails closed (F1!)
      let fsc2IMG4 = try makeSyntheticMesaIMG4(
        kind: "FSC2",
        payload: Data("CALB".utf8) + Data(repeating: 0x5A, count: 256)
      )
      XCTAssertThrowsError(
        try SwiftMesaFirmwareParser.collect(
          iscContainerData: Data(count: 1024) + fsc2IMG4,
          factoryDirectory: nil
        )
      )

      // 3. End-to-end Neo FSCl with factoryDataDirectory == nil & Touch ID REQUIRED succeeds!
      let fixture = try makeFullSyntheticNeoFixture()
      let fsclISC = tmp.appendingPathComponent("fscl-isc.bin")
      try (Data(count: 2048) + fsclComb).write(to: fsclISC)
      let fsclDescriptor = SwiftOfflineFirmwareInputDescriptor(
        deviceClass: "j700ap",
        requiredNeoPeripherals: [.touchID],
        recoveryFirmwareDirectory: fixture.recFw,
        fudFirmwareDirectory: fixture.fudDir,
        recoveryCameraRoot: fixture.camRoot,
        alsIORegPlist: fixture.alsPlist,
        factoryDataDirectory: nil,
        neoRadioRoot: nil,
        neoChosenIORegPlist: nil,
        neoArmIOIORegPlist: fixture.armIOPlist,
        neoISCContainerPath: fsclISC,
        policyPinConfiguration: .unpinnedSynthetic
      )
      let fsclOut = tmp.appendingPathComponent("neo-fscl-out", isDirectory: true)
      let fsclRes = try NativeSwiftOfflineFirmwareParser().parse(
        input: fsclDescriptor, outputDirectory: fsclOut)
      XCTAssertTrue(
        fsclRes.outputs.manifestLines.contains(where: { $0.contains("apple/mesacal-j700.bin") }))

      // 4. Runtime ZERO MSRk-* open audit via RecordingFileReader with MSRk decoys planted in
      //    EVERY recursively traversed directory (wifi, bluetooth, fud_firmware, factory, plus MSRk-* subdir)! (F3/S3!)
      let msrkSubdir = fixture.recFw.appendingPathComponent("wifi/MSRk-nested", isDirectory: true)
      try FileManager.default.createDirectory(at: msrkSubdir, withIntermediateDirectories: true)
      for decoyPath in [
        fixture.recFw.appendingPathComponent("wifi/MSRk-0001"),
        fixture.recFw.appendingPathComponent("wifi/C-4388__s-C2/MSRk-0002"),
        msrkSubdir.appendingPathComponent("secret.bin"),
        fixture.recFw.appendingPathComponent("bluetooth/MSRk-0003"),
        fixture.fudDir.appendingPathComponent("MSRk-0004"),
        fixture.fudDir.appendingPathComponent("j700/MSRk-0005"),
      ] {
        try Data("FORBIDDEN_RECURSIVE_MSRK".utf8).write(to: decoyPath)
      }
      let recorder = RecordingFileReader()
      let neoOut = tmp.appendingPathComponent("neo-msrk-audit-out", isDirectory: true)
      let neoRes = try NativeSwiftOfflineFirmwareParser(fileReader: recorder).parse(
        input: fixture.descriptor(required: [.radio, .touchID]),
        outputDirectory: neoOut
      )
      XCTAssertFalse(recorder.openedPaths.isEmpty)
      XCTAssertTrue(
        recorder.openedPaths.allSatisfy { !$0.localizedCaseInsensitiveContains("msrk") },
        "Parser MUST NEVER open any MSRk-* file; opened: \(recorder.openedPaths.filter { $0.localizedCaseInsensitiveContains("msrk") })"
      )
      XCTAssertTrue(
        recorder.openedPaths.contains(where: { $0.contains("seal-0000") }),
        "Expected seal-0000 read to be audited by RecordingFileReader"
      )
      XCTAssertFalse(
        neoRes.outputs.manifestLines.contains(where: { $0.lowercased().contains("msrk") }))
      let neoFallbackMembers = try inspectTarMembers(
        tarPath: neoOut.appendingPathComponent("asahi/all_firmware.tar.gz"), isGzipped: true)
      XCTAssertFalse(
        neoFallbackMembers.contains(where: {
          ($0["name"] as? String ?? "").lowercased().contains("msrk")
        })
      )

      // 4b. Explicit reserved-name kernelcachePath & neoISCContainerPath (and direct collectors)
      //     MUST fail closed BEFORE any file-reader dispatch -> ZERO recorded reads! (F3/S3!)
      let reservedKernel = tmp.appendingPathComponent("MSRk-kernelcache")
      let reservedISC = tmp.appendingPathComponent("MSRk-isc.bin")
      try Data("FORBIDDEN_KERNEL".utf8).write(to: reservedKernel)
      try Data("FORBIDDEN_ISC".utf8).write(to: reservedISC)

      recorder.reset()
      XCTAssertThrowsError(
        try NativeSwiftOfflineFirmwareParser(fileReader: recorder).parse(
          input: SwiftOfflineFirmwareInputDescriptor(
            deviceClass: "j314sap",
            recoveryFirmwareDirectory: fixture.recFw,
            kernelcachePath: reservedKernel,
            wlanAcquisition: .verifiedEmpty
          ),
          outputDirectory: tmp.appendingPathComponent("msrk-kernel-out", isDirectory: true)
        )
      )
      XCTAssertTrue(
        recorder.openedPaths.isEmpty,
        "Explicit MSRk-* kernelcachePath must never dispatch reader; got \(recorder.openedPaths)"
      )

      recorder.reset()
      XCTAssertThrowsError(
        try NativeSwiftOfflineFirmwareParser(fileReader: recorder).parse(
          input: fixture.descriptor(required: [], iscOverride: reservedISC),
          outputDirectory: tmp.appendingPathComponent("msrk-isc-out", isDirectory: true)
        )
      )
      XCTAssertTrue(
        recorder.openedPaths.isEmpty,
        "Explicit MSRk-* neoISCContainerPath must never dispatch reader; got \(recorder.openedPaths)"
      )

      recorder.reset()
      XCTAssertThrowsError(
        try SwiftKernelFirmwareParser.collect(from: reservedKernel, reader: recorder))
      XCTAssertThrowsError(
        try SwiftMesaFirmwareParser.collect(
          iscContainerFile: reservedISC, factoryDirectory: fixture.factoryDir, reader: recorder)
      )
      XCTAssertTrue(
        recorder.openedPaths.isEmpty,
        "Direct collectors must never dispatch reader on MSRk-* paths; got \(recorder.openedPaths)"
      )

      // 5. Non-Neo with explicit empty factoryDataDirectory (containing only MSRk decoy)
      //    emits empty com.apple.factorydata directory entry and opens ZERO MSRk files! (P2 + F3/S3)
      let emptyFactory = tmp.appendingPathComponent("empty-factory-only-msrk", isDirectory: true)
      try FileManager.default.createDirectory(at: emptyFactory, withIntermediateDirectories: true)
      try Data("FORBIDDEN_MSRK".utf8).write(to: emptyFactory.appendingPathComponent("MSRk-0099"))
      recorder.reset()
      let m1Out = tmp.appendingPathComponent("m1-empty-factory-out", isDirectory: true)
      _ = try NativeSwiftOfflineFirmwareParser(fileReader: recorder).parse(
        input: SwiftOfflineFirmwareInputDescriptor(
          deviceClass: "j314sap",
          recoveryFirmwareDirectory: fixture.recFw,
          wlanAcquisition: .verifiedEmpty,
          factoryDataDirectory: emptyFactory
        ),
        outputDirectory: m1Out
      )
      XCTAssertTrue(
        recorder.openedPaths.allSatisfy { !$0.localizedCaseInsensitiveContains("msrk") })
      let m1Fb = try inspectTarMembers(
        tarPath: m1Out.appendingPathComponent("asahi/all_firmware.tar.gz"), isGzipped: true)
      XCTAssertTrue(
        m1Fb.contains(where: {
          ($0["name"] as? String) == "com.apple.factorydata" && ($0["kind"] as? String) == "dir"
        })
      )
      XCTAssertFalse(
        m1Fb.contains(where: { ($0["name"] as? String ?? "").lowercased().contains("msrk") }))
    }

    func testFallbackArchivePreservesDirectoriesExecutableModesAndApprovedWiFiAliases() throws {
      let tmp = try makeTempDirectory("fallback-modes-aliases")
      let recFw = tmp.appendingPathComponent("rec-fw", isDirectory: true)
      let recWiFi = recFw.appendingPathComponent("wifi/C-4388__s-C2", isDirectory: true)
      let recBT = recFw.appendingPathComponent("bluetooth", isDirectory: true)
      let sysWiFiRoot = tmp.appendingPathComponent("sys-wifi", isDirectory: true)
      let sysC2 = sysWiFiRoot.appendingPathComponent("C-4388__s-C2", isDirectory: true)
      let fudDir = tmp.appendingPathComponent("fud", isDirectory: true)
      let emptyFudSub = fudDir.appendingPathComponent("empty_sub", isDirectory: true)
      let camRoot = tmp.appendingPathComponent("cam", isDirectory: true)
      let camLibexec = camRoot.appendingPathComponent("usr/libexec", isDirectory: true)
      for dir in [recWiFi, recBT, sysC2, emptyFudSub, camLibexec] {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      }

      try Data("boardrev=0x22\n".utf8).write(
        to: recWiFi.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))
      try Data("sys-guam-trx".utf8).write(to: sysC2.appendingPathComponent("guam.trx"))
      try Data("sys-aruba-trx".utf8).write(to: sysC2.appendingPathComponent("aruba.trx"))
      try Data("sys-aruba-clm".utf8).write(to: sysC2.appendingPathComponent("aruba.clmb"))
      try Data("boardrev=0x22\n".utf8).write(
        to: sysC2.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))

      try Data("bt-bin".utf8).write(
        to: recBT.appendingPathComponent("BCM4388C2_004.001_PCIE_macOS_Willamette_Aruba_USI.bin"))
      try Data("bt-ptb".utf8).write(
        to: recBT.appendingPathComponent("BCM4388C2_004.001_PCIE_macOS_Willamette_Aruba_USI.ptb"))

      let camDaemonURL = camLibexec.appendingPathComponent("appleh16camerad")
      try padTo4K(makeSyntheticISPBlob(magic: 0x2224_0106, size: 0x6FF4, fill: 0x44))
        .write(to: camDaemonURL)
      XCTAssertEqual(chmod(camDaemonURL.path, 0o755), 0)

      let wlanPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          [
            "compatible": Data("wlan-pcie,bcm4387\0wlan-pcie,bcm\0".utf8),
            "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
            "module-instance": Data("aruba\0".utf8),
          ]
        ],
        format: .xml,
        options: 0
      )

      // Approved Wi-Fi alias metadata on strictly symlink-free disk bundle (F3 & F4!)
      let input = SwiftOfflineFirmwareInputDescriptor(
        deviceClass: "j715ap",
        recoveryFirmwareDirectory: recFw,
        installedSystemWiFiDirectory: sysWiFiRoot,
        installedSystemWiFiAliases: [
          "C-4388__s-C2/hostomel.trx": "guam.trx",
          "C-4388__s-C2/dangling.trx": "missing.trx",
        ],
        fudFirmwareDirectory: fudDir,
        recoveryCameraRoot: camRoot,
        wlanAcquisition: .found(wlanPlist)
      )
      let outDir = tmp.appendingPathComponent("out", isDirectory: true)
      let res = try NativeSwiftOfflineFirmwareParser().parse(input: input, outputDirectory: outDir)
      XCTAssertEqual(res.selectedWiFiSource, .system)
      XCTAssertTrue(
        res.outputs.manifestLines.contains(where: {
          $0.contains("brcm/brcmfmac4388c2-pcie.apple,hostomel.bin")
        })
      )
      try assertOutputsPassStubWorkerCrossCheck(outputDir: outDir, expectAsmedia: false)

      let members = try inspectTarMembers(
        tarPath: outDir.appendingPathComponent("asahi/all_firmware.tar.gz"), isGzipped: true)
      let byName = Dictionary(uniqueKeysWithValues: members.map { ($0["name"] as! String, $0) })

      // Directory entries preserved (including empty_sub and apple!)
      XCTAssertEqual(byName["fud_firmware"]?["kind"] as? String, "dir")
      XCTAssertEqual(byName["fud_firmware/empty_sub"]?["kind"] as? String, "dir")
      XCTAssertEqual(byName["firmware/wifi"]?["kind"] as? String, "dir")
      XCTAssertEqual(byName["apple"]?["kind"] as? String, "dir")

      // Executable camera daemon preserves 0o755 mode, regular NVRAM keeps 0o644!
      XCTAssertEqual(byName["appleh16camerad"]?["mode"] as? Int, 0o755)
      XCTAssertEqual(
        byName["firmware/wifi/C-4388__s-C2/P-aruba_M-WLMT_V-u__m-4.9.txt"]?["mode"] as? Int, 0o644)

      // Approved Wi-Fi alias metadata emitted as confined SYMTYPE entry in fallback archive!
      XCTAssertEqual(byName["firmware/wifi/C-4388__s-C2/hostomel.trx"]?["kind"] as? String, "sym")
      XCTAssertEqual(
        byName["firmware/wifi/C-4388__s-C2/hostomel.trx"]?["linkname"] as? String, "guam.trx")

      // Escaping alias metadata MUST fail closed!
      let evilInput = SwiftOfflineFirmwareInputDescriptor(
        deviceClass: "j715ap",
        recoveryFirmwareDirectory: recFw,
        installedSystemWiFiDirectory: sysWiFiRoot,
        installedSystemWiFiAliases: ["C-4388__s-C2/evil.trx": "../../../etc/passwd"],
        wlanAcquisition: .found(wlanPlist)
      )
      XCTAssertThrowsError(
        try NativeSwiftOfflineFirmwareParser().parse(
          input: evilInput, outputDirectory: tmp.appendingPathComponent("out-evil"))
      )
    }

    // MARK: - Part B: Overlay-Only Python↔Swift Differential Parity (ALWAYS runs, ZERO .28 dependency)

    func testNeoALSDifferentialParityIncludingUnsignedGainSteps() throws {
      let lsci = makeSyntheticLSCI(
        coefficients: [32768, 65536, 16384, -8192, 131072],
        gains: [2026, 4111, 32460, 2040, 4143, 32793]
      )
      let plistData = try PropertyListSerialization.data(
        fromPropertyList: [
          [
            "IORegistryEntryName": "root",
            "IORegistryEntryChildren": [
              ["IORegistryEntryName": "exbright", "LSCI": lsci]
            ],
          ]
        ],
        format: .xml,
        options: 0
      )

      let (swiftFile, swiftRaw) = try SwiftALSFirmwareParser.collectNeo(
        fromExbrightIORegPlist: plistData)
      XCTAssertEqual(swiftRaw, lsci)
      XCTAssertEqual(swiftFile.data.count, 80)

      let pyScript = """
        import base64, json, sys
        import omarchy_als
        raw = omarchy_als.from_ioreg(base64.b64decode(sys.argv[1]))
        cal = omarchy_als.calibration(raw)
        print(json.dumps({"raw": base64.b64encode(raw).decode(), "cal": base64.b64encode(cal).decode()}))
        """
      let pyRes = try XCTUnwrap(
        try runPythonJSON(code: pyScript, arguments: [plistData.base64EncodedString()])
          as? [String: String]
      )
      XCTAssertEqual(swiftRaw, Data(base64Encoded: pyRes["raw"] ?? ""))
      XCTAssertEqual(swiftFile.data, Data(base64Encoded: pyRes["cal"] ?? ""))

      let badLSCI = makeSyntheticLSCI(coefficients: [1, 2, 3, 4, 5], gains: [0, 1, 2, 3, 4, 5])
      XCTAssertThrowsError(try SwiftALSFirmwareParser.compileNeoCalibration(lsci: badLSCI))
    }

    func testNeoMesaFSC2AndFSClDifferentialParity() throws {
      let tmp = try makeTempDirectory("mesa-parity")
      let factoryDir = tmp.appendingPathComponent("factory", isDirectory: true)
      try FileManager.default.createDirectory(at: factoryDir, withIntermediateDirectories: true)

      let seal = try makeSyntheticMesaSeal()
      let trust = Data("synthetic-trust-object-bundle".utf8)
      let trustDigestUpper = sha256Hex(trust).uppercased()
      let fsc2IMG4 = try makeSyntheticMesaIMG4(
        kind: "FSC2", payload: Data("CALB".utf8) + Data(repeating: 0x5A, count: 256))
      let decoyMSRk = try makeSyntheticMesaIMG4(
        kind: "MSRk", payload: Data("PRIVATE_ROOT_KEY_DO_NOT_READ".utf8))

      try seal.write(to: factoryDir.appendingPathComponent("seal-0000"))
      try trust.write(to: factoryDir.appendingPathComponent("trustobject-\(trustDigestUpper)"))
      try trust.write(to: factoryDir.appendingPathComponent("trustobject-current"))
      try decoyMSRk.write(to: factoryDir.appendingPathComponent("MSRk-0000"))

      let iscFile = tmp.appendingPathComponent("isc-fsc2.bin")
      try (Data(count: 4096) + fsc2IMG4 + Data(repeating: 0xFF, count: 2048)).write(to: iscFile)

      let recorder = RecordingFileReader()
      let swiftFiles = try SwiftMesaFirmwareParser.collect(
        iscContainerFile: iscFile,
        factoryDirectory: factoryDir,
        reader: recorder
      )
      XCTAssertEqual(swiftFiles.map(\.0), ["apple/mesacal-j700.bin"])
      XCTAssertTrue(
        recorder.openedPaths.allSatisfy { !$0.localizedCaseInsensitiveContains("msrk") })

      // Also compare combined FSCl with factory=None against Python omarchy_mesa.collect(..., factory=None)
      let fsclIMG4 = try makeSyntheticMesaIMG4(
        kind: "FSCl",
        payload: Data("CALB".utf8) + Data(repeating: 0x33, count: 128),
        manifestText: "IM4M FSCl"
      )
      let fsclComb = ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("comb"),
        ASN1DEREncoder.encodeSequence([
          try ASN1DEREncoder.encodeIA5String("fdrd"),
          ASN1DEREncoder.encodeOctetString(fsclIMG4),
        ]),
        ASN1DEREncoder.encodeSequence([try ASN1DEREncoder.encodeIA5String("secb")]),
      ])
      let fsclFile = tmp.appendingPathComponent("isc-fscl.bin")
      try (Data(count: 1024) + fsclComb).write(to: fsclFile)
      let swiftFSCl = try SwiftMesaFirmwareParser.collect(
        iscContainerFile: fsclFile, factoryDirectory: nil)

      let pyScript = """
        import base64, json, sys
        import omarchy_mesa
        res_fsc2 = omarchy_mesa.collect(sys.argv[1], factory=sys.argv[2])
        res_fscl = omarchy_mesa.collect(sys.argv[3], factory=None)
        print(json.dumps({
            "fsc2": base64.b64encode(res_fsc2["apple/mesacal-j700.bin"]).decode(),
            "fscl": base64.b64encode(res_fscl["apple/mesacal-j700.bin"]).decode(),
        }))
        """
      let pyRes = try XCTUnwrap(
        try runPythonJSON(
          code: pyScript, arguments: [iscFile.path, factoryDir.path, fsclFile.path])
          as? [String: String]
      )
      XCTAssertEqual(swiftFiles[0].1.data, Data(base64Encoded: pyRes["fsc2"] ?? ""))
      XCTAssertEqual(swiftFSCl[0].1.data, Data(base64Encoded: pyRes["fscl"] ?? ""))

      // Reject MSRk combined envelope
      let msrkComb = ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("comb"),
        ASN1DEREncoder.encodeSequence([
          try ASN1DEREncoder.encodeIA5String("fdrd"),
          ASN1DEREncoder.encodeOctetString(decoyMSRk),
        ]),
        ASN1DEREncoder.encodeSequence([
          try ASN1DEREncoder.encodeIA5String("secb"),
          ASN1DEREncoder.encodeOctetString(trust),
        ]),
      ])
      XCTAssertThrowsError(try SwiftMesaFirmwareParser.validateSealedCalibration(msrkComb))
    }

    func testNeoMT7932AndPinnedJ7RPPolicyDifferentialParity() throws {
      let tmp = try makeTempDirectory("mt7932-parity")
      let radioRoot = tmp.appendingPathComponent("radio-root", isDirectory: true)
      let chosenPlist = try populateSyntheticNeoRadioRoot(at: radioRoot)
      let izubaDir = radioRoot.appendingPathComponent(
        SwiftMT7932FirmwareParser.izubaSubpath, isDirectory: true)

      let tables = try SwiftMT7932PolicyCompiler.readTables(from: izubaDir)
      let inputPins = Dictionary(uniqueKeysWithValues: tables.map { ($0.key, sha256Hex($0.value)) })

      // 1. Unpinned full collect parity against Python
      let swiftAll = try SwiftMT7932FirmwareParser.collect(
        fromRoot: radioRoot,
        chosenPlistData: chosenPlist,
        includePolicy: true,
        policyPins: .unpinnedSynthetic
      )
      let swiftPoliciesOnly = swiftAll.filter { $0.key.hasPrefix("mediatek/mt7932/policy/") }
      let syntheticInvPin = SwiftMT7932PolicyCompiler.inventoryDigest(swiftPoliciesOnly)
      let syntheticOutputPins: [String: String] = [
        "mediatek/mt7932/policy/world-XZ.bin": sha256Hex(
          swiftPoliciesOnly["mediatek/mt7932/policy/world-XZ.bin"]!),
        "mediatek/mt7932/policy/US.bin": sha256Hex(
          swiftPoliciesOnly["mediatek/mt7932/policy/US.bin"]!),
        "mediatek/mt7932/policy/CA.bin": sha256Hex(
          swiftPoliciesOnly["mediatek/mt7932/policy/CA.bin"]!),
      ]

      // 2. Pinned enforcement succeeds identically in Swift AND Python (S3!)
      let pinnedConfig = SwiftMT7932PolicyPinConfiguration(
        inputPins: inputPins,
        outputPins: syntheticOutputPins,
        inventoryPin: syntheticInvPin
      )
      let swiftPinned = try SwiftMT7932FirmwareParser.deriveCountryPolicy(
        fromRoot: radioRoot, pins: pinnedConfig)
      XCTAssertEqual(swiftPinned, swiftPoliciesOnly)

      let chosenFile = tmp.appendingPathComponent("chosen.plist")
      try chosenPlist.write(to: chosenFile)
      let pinsJSON = try JSONSerialization.data(
        withJSONObject: [
          "input_pins": inputPins,
          "output_pins": syntheticOutputPins,
          "inventory_pin": syntheticInvPin,
        ]
      )
      let pinsFile = tmp.appendingPathComponent("pins.json")
      try pinsJSON.write(to: pinsFile)

      let pyScript = """
        import base64, json, plistlib, sys
        import omarchy_mt7932 as mt
        import omarchy_mt7932_policy as pol

        root = sys.argv[1]
        chosen = plistlib.loads(open(sys.argv[2], "rb").read())
        if isinstance(chosen, list):
            chosen = chosen[0]
        pin_spec = json.loads(open(sys.argv[3]).read())
        base = mt.collect(root, chosen=chosen, policy=False)
        tables = pol.read_tables(root + "/" + mt.IZUBA)
        policies = pol.derive(
            tables,
            pins=pin_spec["output_pins"],
            input_pins=pin_spec["input_pins"],
            inventory_pin=pin_spec["inventory_pin"],
        )
        combined = {**base, **policies}

        # Negative parity checks in Python:
        negatives = {}
        def expect_fail(name, fn):
            try:
                fn()
                negatives[name] = False
            except (pol.SchemaError, pol.PolicyError, ValueError):
                negatives[name] = True

        bad_in_pins = dict(pin_spec["input_pins"])
        bad_in_pins[pol.POWER_NAME] = "0" * 64
        expect_fail("wrong_input_pin", lambda: pol.derive(tables, pins=pin_spec["output_pins"], input_pins=bad_in_pins, inventory_pin=pin_spec["inventory_pin"]))

        bad_ver = dict(tables)
        bad_ver[pol.POWER_NAME] = b"{Ver:Wrong}\\r\\n" + tables[pol.POWER_NAME]
        expect_fail("wrong_version", lambda: pol.derive(bad_ver, pins=None, input_pins=None, inventory_pin=None))

        bad_col = dict(tables)
        bad_col[pol.SAR_NAME] = tables[pol.SAR_NAME].replace(b"mimo_wf1", b"mimo_BAD")
        expect_fail("bad_column", lambda: pol.derive(bad_col, pins=None, input_pins=None, inventory_pin=None))

        bad_out_pins = dict(pin_spec["output_pins"])
        bad_out_pins["mediatek/mt7932/policy/US.bin"] = "f" * 64
        expect_fail("wrong_output_pin", lambda: pol.derive(tables, pins=bad_out_pins, input_pins=pin_spec["input_pins"], inventory_pin=pin_spec["inventory_pin"]))

        expect_fail("wrong_inventory_pin", lambda: pol.derive(tables, pins=pin_spec["output_pins"], input_pins=pin_spec["input_pins"], inventory_pin="e" * 64))

        no_us = dict(tables)
        no_us[pol.COMMON_NAME] = tables[pol.COMMON_NAME].replace(b"[US]", b"[ZZ]")
        expect_fail("missing_baseline_us", lambda: pol.derive(no_us, pins=None, input_pins=None, inventory_pin=None))

        print(json.dumps({
            "files": {k: base64.b64encode(v).decode() for k, v in sorted(combined.items())},
            "inventory_digest": pol.inventory_digest(policies),
            "negatives": negatives,
        }))
        """
      let pyRes = try XCTUnwrap(
        try runPythonJSON(
          code: pyScript, arguments: [radioRoot.path, chosenFile.path, pinsFile.path])
          as? [String: Any]
      )
      let pyFiles = try XCTUnwrap(pyRes["files"] as? [String: String])
      let pyInvDigest = try XCTUnwrap(pyRes["inventory_digest"] as? String)
      let pyNegatives = try XCTUnwrap(pyRes["negatives"] as? [String: Bool])

      XCTAssertEqual(Set(swiftAll.keys), Set(pyFiles.keys))
      for (path, b64) in pyFiles {
        XCTAssertEqual(swiftAll[path], Data(base64Encoded: b64), "MT7932 mismatch for \(path)")
      }
      XCTAssertEqual(syntheticInvPin, pyInvDigest)

      // Assert ALL 6 negative policy rejections match across Python AND Swift (S3!)
      for (caseName, pyRejected) in pyNegatives {
        XCTAssertTrue(pyRejected, "Python should have rejected \(caseName)")
      }
      var badInputPins = inputPins
      badInputPins[SwiftMT7932PolicyCompiler.powerName] = String(repeating: "0", count: 64)
      XCTAssertThrowsError(
        try SwiftMT7932PolicyCompiler.derive(
          tables: tables, pins: syntheticOutputPins, inputPins: badInputPins,
          inventoryPin: syntheticInvPin))

      var badVersionTables = tables
      badVersionTables[SwiftMT7932PolicyCompiler.powerName] =
        Data("{Ver:Wrong}\r\n".utf8) + tables[SwiftMT7932PolicyCompiler.powerName]!
      XCTAssertThrowsError(
        try SwiftMT7932PolicyCompiler.derive(
          tables: badVersionTables, pins: nil, inputPins: nil, inventoryPin: nil))

      var badColumnTables = tables
      let sarStr = String(decoding: tables[SwiftMT7932PolicyCompiler.sarName]!, as: UTF8.self)
      badColumnTables[SwiftMT7932PolicyCompiler.sarName] = Data(
        sarStr.replacingOccurrences(of: "mimo_wf1", with: "mimo_BAD").utf8)
      XCTAssertThrowsError(
        try SwiftMT7932PolicyCompiler.derive(
          tables: badColumnTables, pins: nil, inputPins: nil, inventoryPin: nil))

      var badOutputPins = syntheticOutputPins
      badOutputPins["mediatek/mt7932/policy/US.bin"] = String(repeating: "f", count: 64)
      XCTAssertThrowsError(
        try SwiftMT7932PolicyCompiler.derive(
          tables: tables, pins: badOutputPins, inputPins: inputPins, inventoryPin: syntheticInvPin))

      XCTAssertThrowsError(
        try SwiftMT7932PolicyCompiler.derive(
          tables: tables, pins: syntheticOutputPins, inputPins: inputPins,
          inventoryPin: String(repeating: "e", count: 64)))

      var noUSTables = tables
      let commonStr = String(decoding: tables[SwiftMT7932PolicyCompiler.commonName]!, as: UTF8.self)
      noUSTables[SwiftMT7932PolicyCompiler.commonName] = Data(
        commonStr.replacingOccurrences(of: "[US]", with: "[ZZ]").utf8)
      XCTAssertThrowsError(
        try SwiftMT7932PolicyCompiler.derive(
          tables: noUSTables, pins: nil, inputPins: nil, inventoryPin: nil))
    }

    // MARK: - Part C: .28-Backed Full Differential Parity Tests (SHA-256 verified before extraction)

    func testASN1AndIMG4DifferentialParityWithUpstream28() throws {
      let engine28 = try requireEngine28PythonDir()

      let seq = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encodeInteger(0),
        ASN1DEREncoder.encodeInteger(127),
        ASN1DEREncoder.encodeInteger(128),
        ASN1DEREncoder.encodeInteger(-1),
        ASN1DEREncoder.encodeInteger(-129),
        try ASN1DEREncoder.encodeIA5String("IM4P"),
        ASN1DEREncoder.encodeUTF8String("omarchy-utf8"),
        ASN1DEREncoder.encodeOctetString(Data([0xDE, 0xAD, 0xBE, 0xEF])),
      ])

      let rawPayload = Data("Synthetic raw payload\n".utf8)
      let rawIM4P = try makeIM4P(type: "krnl", description: "raw", payload: rawPayload)
      // F8 differential parity: 4 MiB short-match Apple-LZFSE kernelcache decoded by BOTH Swift and .28!
      let largeKernelPayload = makeShortMatchAppleKernelPayload(
        totalBytes: 4 * 1024 * 1024,
        asmediaPayload: Data((0..<0x18000).map { UInt8(($0 &* 17) & 0xFF) })
      )
      let lzfseIM4P = try makeLZFSEIM4P(type: "krnl", payload: largeKernelPayload)
      let tmpDir = try makeTempDirectory("img4-28-parity")
      let lzfseFile = tmpDir.appendingPathComponent("kernel.im4p")
      try lzfseIM4P.write(to: lzfseFile)

      let pyScript = """
        import base64, hashlib, json, sys
        from pathlib import Path
        from asahi_firmware import asn1
        from asahi_firmware.img4 import img4p_extract
        from asahi_firmware.kernel import KernelFWCollection
        dec = asn1.Decoder()
        dec.start(base64.b64decode(sys.argv[1]))
        dec.enter()
        ints = [dec.read()[1] for _ in range(5)]
        s1, s2, octs = dec.read()[1], dec.read()[1], dec.read()[1]
        r_name, r_data = img4p_extract(base64.b64decode(sys.argv[2]))
        l_name, l_data = img4p_extract(Path(sys.argv[3]).read_bytes())
        k_col = KernelFWCollection(sys.argv[3])
        k_files = {n: fw.sha for n, fw in k_col.files()}
        print(json.dumps({
            "ints": ints, "s1": s1, "s2": s2, "octs": octs.hex(),
            "r_name": r_name, "r_sha": hashlib.sha256(r_data).hexdigest(),
            "l_name": l_name, "l_sha": hashlib.sha256(l_data).hexdigest(),
            "k_files": k_files,
        }))
        """
      let pyOut = try XCTUnwrap(
        try runPythonJSON(
          code: pyScript,
          arguments: [
            seq.base64EncodedString(), rawIM4P.base64EncodedString(), lzfseFile.path,
          ],
          pythonPaths: [engine28]
        ) as? [String: Any]
      )
      XCTAssertEqual(pyOut["ints"] as? [Int], [0, 127, 128, -1, -129])
      XCTAssertEqual(pyOut["s1"] as? String, "IM4P")
      XCTAssertEqual(pyOut["s2"] as? String, "omarchy-utf8")
      XCTAssertEqual(pyOut["octs"] as? String, "deadbeef")

      let swiftRaw = try IMG4PayloadExtractor.extract(from: rawIM4P)
      let swiftLZFSE = try IMG4PayloadExtractor.extract(from: lzfseIM4P)
      let swiftKern = try SwiftKernelFirmwareParser.collect(from: lzfseFile)
      XCTAssertEqual(pyOut["r_name"] as? String, swiftRaw.type)
      XCTAssertEqual(pyOut["r_sha"] as? String, sha256Hex(swiftRaw.data))
      XCTAssertEqual(pyOut["l_name"] as? String, swiftLZFSE.type)
      XCTAssertEqual(pyOut["l_sha"] as? String, sha256Hex(swiftLZFSE.data))
      XCTAssertEqual(
        Dictionary(uniqueKeysWithValues: swiftKern.map { ($0.0, $0.1.sha256) }),
        pyOut["k_files"] as? [String: String]
      )
    }

    func testFirmwareArchiveBuilderExactByteForByteCPIOAndLongHardlinkTargetParity() throws {
      let engine28 = try requireEngine28PythonDir()
      let tmp = try makeTempDirectory("archive-parity")
      let pyDir = tmp.appendingPathComponent("py-vendorfw", isDirectory: true)
      let swiftDir = tmp.appendingPathComponent("swift-out", isDirectory: true)
      try FileManager.default.createDirectory(at: pyDir, withIntermediateDirectories: true)

      let sharedBlob = Data(repeating: 0x5A, count: 4097)
      let uniqueBlob = Data("unique-nvram-entry=1\n".utf8)
      let asmediaBlob = Data((0..<0x18000).map { UInt8($0 & 0xFF) })

      // S2: >100-byte CANONICAL hardlink target (added FIRST) + second hardlink pointing to it
      // so PAX extended `linkpath` headers are genuinely exercised and compared!
      let longCanonicalName =
        "brcm/brcmfmac4388c2-pcie.apple,canonical-very-long-synthetic-board-name-exercising-pax-linkpath-target-over-100-bytes.txt"
      let longHardlinkAlias =
        "brcm/brcmfmac4388c2-pcie.apple,second-very-long-synthetic-board-name-hardlinked-to-the-canonical-long-target-over-100-bytes.txt"
      XCTAssertGreaterThan(longCanonicalName.utf8.count, 100)
      XCTAssertGreaterThan(longHardlinkAlias.utf8.count, 100)

      let inputs: [(String, Data)] = [
        ("asmedia/asm2214a-apple.bin", asmediaBlob),
        (longCanonicalName, sharedBlob),  // canonical >100 bytes
        (longHardlinkAlias, sharedBlob),  // hardlink -> longCanonicalName (PAX path + linkpath!)
        // Short name hardlinked to longCanonicalName (PAX linkpath)
        ("brcm/brcmbt4387c2-apple,j314s-u.bin", sharedBlob),
        ("brcm/brcmfmac4387c2-pcie.apple,j314s.txt", uniqueBlob),
      ]

      var builder = SwiftFirmwareArchiveBuilder()
      for (name, blob) in inputs {
        try builder.addFile(name: name, file: SwiftFirmwareFile(name: name, data: blob))
      }
      let outputs = try builder.writeOutputContract(
        to: swiftDir,
        fallbackEntries: [
          SwiftFallbackArchiveEntry(path: "firmware/wifi/synthetic.txt", data: uniqueBlob)
        ]
      )

      let specPayload = inputs.map { ["name": $0.0, "b64": $0.1.base64EncodedString()] }
      let specFile = tmp.appendingPathComponent("spec.json")
      try JSONSerialization.data(withJSONObject: specPayload).write(to: specFile)

      let pyScript = """
        import base64, json, sys
        from asahi_firmware.core import FWFile, FWPackage
        spec = json.loads(open(sys.argv[1]).read())
        pkg = FWPackage(sys.argv[2])
        for item in spec:
            pkg.add_file(item["name"], FWFile(item["name"], base64.b64decode(item["b64"])))
        pkg.close()
        print(json.dumps({"manifest": pkg.manifest}))
        """
      _ = try runPythonJSON(
        code: pyScript, arguments: [specFile.path, pyDir.path], pythonPaths: [engine28])

      // Byte-for-byte parity on manifest.txt, firmware.cpio, and asm2214a-apple.bin!
      XCTAssertEqual(
        try Data(contentsOf: swiftDir.appendingPathComponent("vendorfw/manifest.txt")),
        try Data(contentsOf: pyDir.appendingPathComponent("manifest.txt"))
      )
      XCTAssertEqual(
        try Data(contentsOf: swiftDir.appendingPathComponent("vendorfw/firmware.cpio")),
        try Data(contentsOf: pyDir.appendingPathComponent("firmware.cpio"))
      )
      XCTAssertEqual(
        try Data(
          contentsOf: swiftDir.appendingPathComponent("vendorfw/u-boot/asmedia/asm2214a-apple.bin")),
        try Data(contentsOf: pyDir.appendingPathComponent("u-boot/asmedia/asm2214a-apple.bin"))
      )

      // Normalized TAR member parity (including long PAX linkname targets!)
      let swiftTarMembers = try inspectTarMembers(
        tarPath: swiftDir.appendingPathComponent("vendorfw/firmware.tar"))
      let pyTarMembers = try inspectTarMembers(
        tarPath: pyDir.appendingPathComponent("firmware.tar"))
      XCTAssertEqual(swiftTarMembers.count, pyTarMembers.count)
      for (s, p) in zip(swiftTarMembers, pyTarMembers) {
        XCTAssertEqual(s["name"] as? String, p["name"] as? String)
        XCTAssertEqual(s["kind"] as? String, p["kind"] as? String)
        XCTAssertEqual(s["linkname"] as? String, p["linkname"] as? String)
        XCTAssertEqual(s["sha256"] as? String, p["sha256"] as? String)
      }
      XCTAssertEqual(swiftTarMembers[2]["linkname"] as? String, longCanonicalName)
      XCTAssertEqual(swiftTarMembers[3]["linkname"] as? String, longCanonicalName)

      try assertOutputsPassStubWorkerCrossCheck(outputDir: swiftDir, expectAsmedia: true)

      // Determinism across fresh output directories
      let swiftDir2 = tmp.appendingPathComponent("swift-out-2", isDirectory: true)
      let outputs2 = try builder.writeOutputContract(
        to: swiftDir2,
        fallbackEntries: [
          SwiftFallbackArchiveEntry(path: "firmware/wifi/synthetic.txt", data: uniqueBlob)
        ]
      )
      XCTAssertEqual(outputs.firmwareTar.sha256, outputs2.firmwareTar.sha256)
      XCTAssertEqual(outputs.firmwareCpio.sha256, outputs2.firmwareCpio.sha256)
      XCTAssertEqual(outputs.manifestTxt.sha256, outputs2.manifestTxt.sha256)
      XCTAssertEqual(outputs.allFirmwareTarGz.sha256, outputs2.allFirmwareTarGz.sha256)
    }

    func testCorePeripheralsDifferentialParityWithUpstream28() throws {
      let engine28 = try requireEngine28PythonDir()
      let root = try makeTempDirectory("peripherals-parity")

      // 1. Bluetooth
      let btDir = root.appendingPathComponent("bt", isDirectory: true)
      try FileManager.default.createDirectory(at: btDir, withIntermediateDirectories: true)
      let btInputs: [String: Data] = [
        "BCM4387C2_003.001.001_PCIE_macOS_J314S_USI.bin": Data("bt-j314s-u-bin".utf8),
        "BCM4387C2_003.001.001_PCIE_macOS_J314S_USI.ptb": Data("bt-j314s-u-ptb".utf8),
        "BCM4387C2_003.001.001_PCIE_macOS_J314S_AMKOR.bin": Data("bt-j314s-u-bin".utf8),
        "BCM4387C2_003.001.001_PCIE_macOS_J314S_AMKOR.ptb": Data("bt-j314s-a-ptb".utf8),
        "BCM4388C2_004.001.001_PCIE_macOS_Willamette_ArubaES2_MUR.bin": Data("aruba-bin".utf8),
        "BCM4388C2_004.001.001_PCIE_macOS_Willamette_ArubaES2_MUR.ptb": Data("aruba-ptb".utf8),
        "BCM4387C2_003.001.001_PCIE_J416_GEN.bin": Data("gen-bin".utf8),
        "BCM4387C2_003.001.001_PCIE_J416_GEN.ptb": Data("gen-ptb".utf8),
        "BCM4388B0_002.001.001_PCIE_Tokara_USI.bin": Data("incomplete-tokara".utf8),
        "BCM4387C2_003.001.001_PCIE_J314_DEV_USI.bin": Data("skip-dev".utf8),
        "BCM4387C2_003.001.001_PCIE_J314_AMKOR_USI.bin": Data("ambiguous-vendor".utf8),
      ]
      for (name, data) in btInputs {
        try data.write(to: btDir.appendingPathComponent(name))
      }

      // 2. Wi-Fi: production symlink-free SwiftWiFiFirmwareParser.collect(from:aliases:) vs
      //    Python omarchy_wifi.collection_class(wifi) on identical symlinked trees (S2 #4 + F6 CRLF)!
      let recWiFiSwift = root.appendingPathComponent("rec-wifi-swift", isDirectory: true)
      let sysWiFiSwift = root.appendingPathComponent("sys-wifi-swift", isDirectory: true)
      let recWiFiPy = root.appendingPathComponent("rec-wifi-py", isDirectory: true)
      let sysWiFiPy = root.appendingPathComponent("sys-wifi-py", isDirectory: true)

      for recRoot in [recWiFiSwift, recWiFiPy] {
        let m1Dir = recRoot.appendingPathComponent("C-4387__s-C2", isDirectory: true)
        let c2Dir = recRoot.appendingPathComponent("C-4388__s-C2", isDirectory: true)
        try FileManager.default.createDirectory(at: m1Dir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: c2Dir, withIntermediateDirectories: true)
        try Data("m1-trx".utf8).write(to: m1Dir.appendingPathComponent("j314s-X0.trx"))
        try Data("m1-trx".utf8).write(to: m1Dir.appendingPathComponent("j314s-X2.trx"))
        try Data("  boardrev=0x1102\r\n\t ccode = US\r\n\n".utf8).write(
          to: m1Dir.appendingPathComponent("P-j314s_M-HRPN_V-u__m-1.2.txt"))
        try Data("boardrev=0x2200\r\n".utf8).write(
          to: c2Dir.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))
      }
      try FileManager.default.createSymbolicLink(
        atPath: recWiFiPy.appendingPathComponent("C-4388__s-C2/aruba.trx").path,
        withDestinationPath: "paradise.trx"
      )

      for sysRoot in [sysWiFiSwift, sysWiFiPy] {
        let c2Dir = sysRoot.appendingPathComponent("C-4388__s-C2", isDirectory: true)
        try FileManager.default.createDirectory(at: c2Dir, withIntermediateDirectories: true)
        try Data("c2-guam".utf8).write(to: c2Dir.appendingPathComponent("guam.trx"))
        try Data("c2-aruba".utf8).write(to: c2Dir.appendingPathComponent("aruba.trx"))
        try Data("c2-clm".utf8).write(to: c2Dir.appendingPathComponent("aruba.clmb"))
        try Data("  manfid=0x2d0\r\n".utf8).write(
          to: c2Dir.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))
      }
      try FileManager.default.createSymbolicLink(
        atPath: sysWiFiPy.appendingPathComponent("C-4388__s-C2/hostomel.trx").path,
        withDestinationPath: "guam.trx"
      )

      // 3. Multitouch (M2 C1FD + C1FB + Neo C1FE tested against REAL omarchy_asahi._newer_trackpad_keys!)
      let fudDir = root.appendingPathComponent("fud", isDirectory: true)
      let j493Dir = fudDir.appendingPathComponent("j493", isDirectory: true)
      let j700Dir = fudDir.appendingPathComponent("j700", isDirectory: true)
      for d in [j493Dir, j700Dir] {
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
      }
      try makeLZFSEIM4P(
        type: "mtfw",
        payload: Data(
          makeSyntheticMultitouchXML(trackpadKey: "C1FD0,0", includeTouchbar: true).utf8)
          + Data([0, 0])
      ).write(to: j493Dir.appendingPathComponent("Multitouch.im4p"))
      try makeLZFSEIM4P(
        type: "mtfw",
        payload: Data(
          makeSyntheticMultitouchXML(trackpadKey: "C1FE0,0", includeTouchbar: false).utf8)
      ).write(to: j700Dir.appendingPathComponent("Multitouch.im4p"))

      // 4. ISP (usr/sbin appleh13camerad + usr/libexec appleh16camerad with IMX958 + 1925)
      let camRoot = root.appendingPathComponent("cam", isDirectory: true)
      let camSbin = camRoot.appendingPathComponent("usr/sbin", isDirectory: true)
      let camLibexec = camRoot.appendingPathComponent("usr/libexec", isDirectory: true)
      for d in [camSbin, camLibexec] {
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
      }
      try
        (padTo4K(makeSyntheticISPBlob(magic: 0x1820_0103, size: 0x442C, fill: 0x11))
        + padTo4K(makeSyntheticISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x22)))
        .write(to: camSbin.appendingPathComponent("appleh13camerad"))
      try
        (padTo4K(makeSyntheticISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x33))
        + padTo4K(makeSyntheticISPBlob(magic: 0x2224_0106, size: 0x6FF4, fill: 0x44))
        + padTo4K(makeSyntheticISPBlob(magic: 0x2226_0201, size: 0x6FF4, fill: 0x55)))
        .write(to: camLibexec.appendingPathComponent("appleh16camerad"))

      // 5. Kernel/ASMedia
      let kernDir = root.appendingPathComponent("kern", isDirectory: true)
      try FileManager.default.createDirectory(at: kernDir, withIntermediateDirectories: true)
      let asmBlob = Data((0..<0x18000).map { UInt8(($0 &* 7) & 0xFF) })
      try makeSyntheticKernelcacheIM4P(asmediaPayload: asmBlob)
        .write(to: kernDir.appendingPathComponent("kernelcache.release.mac14"))

      // 6. Legacy ALS tree matching .28/asahi_firmware/als.py:AlsFWCollection(path) (S2!)
      let alsTree = root.appendingPathComponent("als-tree", isDirectory: true)
      let alsApple = alsTree.appendingPathComponent("apple", isDirectory: true)
      let alsFactory = alsTree.appendingPathComponent("com.apple.factorydata", isDirectory: true)
      for d in [alsApple, alsFactory] {
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
      }
      let alsCal = Data("legacy-aop-als-cal-bytes".utf8)
      try alsCal.write(to: alsApple.appendingPathComponent("aop-als-cal.bin"))
      try Data("hmca-raw-bytes".utf8).write(to: alsFactory.appendingPathComponent("HmCA0001"))
      try Data("ignored".utf8).write(to: alsFactory.appendingPathComponent("other"))

      let pyScript = """
        import base64, json, sys
        from asahi_firmware import bluetooth, wifi, multitouch, isp, kernel, als
        import omarchy_wifi, omarchy_isp, omarchy_asahi

        bt_col = bluetooth.BluetoothFWCollection(sys.argv[1])
        wifi_cls = omarchy_wifi.collection_class(wifi)
        rec_wifi = wifi_cls(sys.argv[2])
        sys_wifi = wifi_cls(sys.argv[3])
        with omarchy_asahi._newer_trackpad_keys():
            mt_col = multitouch.MultitouchFWCollection(sys.argv[4])
        isp_col = omarchy_isp.collection_class(isp)(sys.argv[5])
        kern_col = kernel.KernelFWCollection(sys.argv[6])
        als_col = als.AlsFWCollection(sys.argv[7])

        # Also verify Python rejects missing Type and negative Address in multitouch (F7 parity)
        mt_fail_type = False
        try:
            multitouch.plist_to_bin_touchbar([{"Address": 1}])
        except Exception:
            mt_fail_type = True
        mt_fail_neg = False
        try:
            multitouch.plist_to_bin_touchbar([{"Type": "Property", "Address": -1}])
        except Exception:
            mt_fail_neg = True

        def dump(col):
            return {name: base64.b64encode(fw.data).decode() for name, fw in sorted(col.files())}

        print(json.dumps({
            "bt": dump(bt_col),
            "rec_wifi": dump(rec_wifi),
            "sys_wifi": dump(sys_wifi),
            "mt": dump(mt_col),
            "isp": dump(isp_col),
            "kern": dump(kern_col),
            "als": dump(als_col),
            "mt_fail_type": mt_fail_type,
            "mt_fail_neg": mt_fail_neg,
        }))
        """
      let pyRes = try XCTUnwrap(
        try runPythonJSON(
          code: pyScript,
          arguments: [
            btDir.path, recWiFiPy.path, sysWiFiPy.path, fudDir.path,
            camSbin.path, kernDir.path, alsTree.path,
          ],
          pythonPaths: [engine28]
        ) as? [String: Any]
      )

      func decodeMap(_ key: String) throws -> [String: Data] {
        let raw = try XCTUnwrap(pyRes[key] as? [String: String])
        return try Dictionary(
          uniqueKeysWithValues: raw.map { k, v in (k, try XCTUnwrap(Data(base64Encoded: v))) })
      }

      XCTAssertEqual(
        Dictionary(
          uniqueKeysWithValues: try SwiftBluetoothFirmwareParser.collect(from: btDir).map {
            ($0.0, $0.1.data)
          }),
        try decodeMap("bt")
      )
      // Production symlink-free metadata alias path matches Python symlinked tree byte-for-byte!
      XCTAssertEqual(
        Dictionary(
          uniqueKeysWithValues: try SwiftWiFiFirmwareParser.collect(
            from: recWiFiSwift,
            skipUpstreamC2: false,
            aliases: ["C-4388__s-C2/aruba.trx": "paradise.trx"]
          ).map { ($0.0, $0.1.data) }),
        try decodeMap("rec_wifi")
      )
      XCTAssertEqual(
        Dictionary(
          uniqueKeysWithValues: try SwiftWiFiFirmwareParser.collect(
            from: sysWiFiSwift,
            skipUpstreamC2: false,
            aliases: ["C-4388__s-C2/hostomel.trx": "guam.trx"]
          ).map { ($0.0, $0.1.data) }),
        try decodeMap("sys_wifi")
      )
      XCTAssertEqual(
        Dictionary(
          uniqueKeysWithValues: try SwiftMultitouchFirmwareParser.collect(from: fudDir).map {
            ($0.0, $0.1.data)
          }),
        try decodeMap("mt")
      )
      XCTAssertEqual(
        Dictionary(
          uniqueKeysWithValues: try SwiftISPFirmwareParser.collect(from: camSbin).map {
            ($0.0, $0.1.data)
          }),
        try decodeMap("isp")
      )
      XCTAssertEqual(
        Dictionary(
          uniqueKeysWithValues: try SwiftKernelFirmwareParser.collect(from: kernDir).map {
            ($0.0, $0.1.data)
          }),
        try decodeMap("kern")
      )
      let swiftLegacyALS = try SwiftALSFirmwareParser.collectLegacy(
        fromALSIORegPlist: try makeLegacyALSIORegPlist(calibrationData: alsCal),
        factoryDataDirectory: alsFactory
      )
      XCTAssertEqual(
        Dictionary(uniqueKeysWithValues: swiftLegacyALS.map { ($0.0, $0.1.data) }),
        try decodeMap("als")
      )
      XCTAssertEqual(pyRes["mt_fail_type"] as? Bool, true)
      XCTAssertEqual(pyRes["mt_fail_neg"] as? Bool, true)
    }

    func testEndToEndFiveBoardFamiliesDifferentialParityM1M2M3M4Neo() throws {
      let engine28 = try requireEngine28PythonDir()
      let tmp = try makeTempDirectory("five-families-e2e")

      // Shared Python end-to-end reference builder using real .28 asahi_firmware + overlay omarchy_*
      // Emits BOTH vendorfw/{firmware.tar,firmware.cpio,manifest.txt,u-boot/...} AND asahi/all_firmware.tar.gz!
      let pyE2EScript = """
        import io, json, os, plistlib, stat, sys, tarfile
        from pathlib import Path
        from asahi_firmware import bluetooth, wifi, multitouch, isp, kernel, als, core
        import omarchy_wifi, omarchy_isp, omarchy_als, omarchy_mesa, omarchy_mt7932, omarchy_mt7932_policy, omarchy_asahi

        cfg = json.loads(open(sys.argv[1]).read())
        out_dir = Path(cfg["py_vendorfw"])
        out_dir.mkdir(parents=True, exist_ok=True)
        pkg = core.FWPackage(str(out_dir))

        wifi_cls = omarchy_wifi.collection_class(wifi)
        rec_wifi_col = wifi_cls(cfg["rec_wifi"])
        rec_wifi_map = omarchy_wifi.converted(rec_wifi_col)
        selected_wifi = rec_wifi_col
        selected_source = "recovery"

        if not cfg["is_neo"] and cfg.get("sys_wifi"):
            sys_wifi_col = wifi_cls(cfg["sys_wifi"])
            sys_wifi_map = omarchy_wifi.converted(sys_wifi_col)
            if omarchy_wifi.wifi_source(cfg["broadcom_board"], sys_wifi_map, rec_wifi_map) == "system":
                selected_wifi = sys_wifi_col
                selected_source = "system"

        pkg.add_files(sorted(selected_wifi.files()))
        bt_col = bluetooth.BluetoothFWCollection(cfg["rec_bt"])
        pkg.add_files(sorted(bt_col.files()))

        if cfg.get("fud_dir"):
            with omarchy_asahi._newer_trackpad_keys():
                mt_col = multitouch.MultitouchFWCollection(cfg["fud_dir"])
            pkg.add_files(sorted(mt_col.files()))

        if cfg.get("cam_root"):
            isp_col = omarchy_isp.collection_class(isp)(cfg["cam_root"])
            pkg.add_files(sorted(isp_col.files()))

        if cfg.get("kernel_path"):
            kern_col = kernel.KernelFWCollection(cfg["kernel_path"])
            pkg.add_files(sorted(kern_col.files()))

        als_files = []
        neo_raw_lsci = None
        if cfg["is_neo"]:
            neo_raw_lsci = omarchy_als.from_ioreg(Path(cfg["als_plist"]).read_bytes())
            cal = omarchy_als.calibration(neo_raw_lsci)
            als_files = [(omarchy_als.FIRMWARE_NAME, core.FWFile(omarchy_als.FIRMWARE_NAME, cal))]
            pkg.add_files(als_files)

            chosen = plistlib.loads(Path(cfg["chosen_plist"]).read_bytes())
            if isinstance(chosen, list):
                chosen = chosen[0]
            base_mt = omarchy_mt7932.collect(cfg["radio_root"], chosen=chosen, policy=False)
            tables = omarchy_mt7932_policy.read_tables(cfg["radio_root"] + "/" + omarchy_mt7932.IZUBA)
            policies = omarchy_mt7932_policy.derive(tables, pins=None, input_pins=None, inventory_pin=None)
            combined_mt = {**base_mt, **policies}
            pkg.add_files([(k, core.FWFile(k, v)) for k, v in sorted(combined_mt.items())])

            mesa_files = omarchy_mesa.collect(cfg["isc_file"], factory=cfg["factory_dir"])
            pkg.add_files([(k, core.FWFile(k, v)) for k, v in sorted(mesa_files.items())])
        elif cfg.get("als_tree"):
            als_col = als.AlsFWCollection(cfg["als_tree"])
            als_files = sorted(als_col.files())
            pkg.add_files(als_files)

        pkg.close()

        # Also build Python reference all_firmware.tar.gz matching stub.py + omarchy_wifi + allowlisted HmCA*
        fb_path = Path(cfg["py_fallback"])
        fb_path.parent.mkdir(parents=True, exist_ok=True)
        fb_entries = {}
        def add_dir(rel):
            fb_entries.setdefault(rel, ("dir", 0o755, None))
        def add_file(rel, data, mode):
            parts = rel.split("/")[:-1]
            for i in range(len(parts)):
                add_dir("/".join(parts[:i + 1]))
            fb_entries[rel] = ("reg", mode, data)
        def add_sym(rel, target):
            parts = rel.split("/")[:-1]
            for i in range(len(parts)):
                add_dir("/".join(parts[:i + 1]))
            fb_entries[rel] = ("sym", 0o777, target)
        def walk_tree(src, prefix, skip_top=()):
            add_dir(prefix)
            for dp, dirnames, filenames in os.walk(src):
                dirnames.sort()
                filenames.sort()
                rel_dir = os.path.relpath(dp, src)
                if rel_dir == ".":
                    dirnames[:] = [d for d in dirnames if d not in skip_top and not d.lower().startswith("msrk-")]
                else:
                    dirnames[:] = [d for d in dirnames if not d.lower().startswith("msrk-")]
                for d in dirnames:
                    sub = f"{prefix}/{d}" if rel_dir == "." else f"{prefix}/{rel_dir}/{d}"
                    add_dir(sub)
                for f in filenames:
                    if f.lower().startswith("msrk-") or f.lower() == "msrk":
                        continue
                    full = Path(dp) / f
                    sub = f"{prefix}/{f}" if rel_dir == "." else f"{prefix}/{rel_dir}/{f}"
                    lst = os.lstat(full)
                    if stat.S_ISLNK(lst.st_mode):
                        add_sym(sub, os.readlink(full))
                    elif stat.S_ISREG(lst.st_mode):
                        mode = 0o755 if (lst.st_mode & 0o111) else 0o644
                        add_file(sub, full.read_bytes(), mode)

        if cfg.get("fud_dir"):
            walk_tree(cfg["fud_dir"], "fud_firmware")
        rec_fw_root = str(Path(cfg["rec_wifi"]).parent)
        if selected_source == "system" and cfg.get("sys_wifi"):
            walk_tree(rec_fw_root, "firmware", skip_top=("wifi",))
            walk_tree(cfg["sys_wifi"], "firmware/wifi")
        else:
            walk_tree(rec_fw_root, "firmware")
        if cfg.get("cam_root_top"):
            for dname in ("appleh13camerad", "appleh16camerad"):
                found = omarchy_isp.find_daemon(cfg["cam_root_top"], dname)
                if found is not None:
                    st_d = os.stat(found)
                    add_file(dname, Path(found).read_bytes(), 0o755 if (st_d.st_mode & 0o111) else 0o644)
        add_dir("apple")
        for name, fwf in als_files:
            add_file(name, fwf.data, 0o644)
        if not cfg["is_neo"] and cfg.get("factory_dir"):
            add_dir("com.apple.factorydata")
            for f in sorted(os.listdir(cfg["factory_dir"])):
                if f.startswith("HmCA"):
                    add_file(f"com.apple.factorydata/{f}", (Path(cfg["factory_dir"]) / f).read_bytes(), 0o644)
        if neo_raw_lsci is not None:
            add_file("j700-exbright-LSCI.bin", neo_raw_lsci, 0o644)

        with tarfile.open(fb_path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
            for rel in sorted(fb_entries):
                kind, mode, payload = fb_entries[rel]
                ti = tarfile.TarInfo(rel)
                ti.mode = mode
                ti.mtime = 0
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                if kind == "dir":
                    ti.type = tarfile.DIRTYPE
                    tf.addfile(ti)
                elif kind == "sym":
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = payload
                    tf.addfile(ti)
                else:
                    ti.type = tarfile.REGTYPE
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))

        print(json.dumps({"selected_source": selected_source, "manifest_count": len(pkg.manifest)}))
        """

      func verifyFamilyParity(
        label: String,
        descriptor: SwiftOfflineFirmwareInputDescriptor,
        expectedFamily: SwiftOfflineFirmwareBoardFamily,
        expectedWiFiSource: WiFiFirmwareSource,
        expectAsmedia: Bool,
        expectedDaemons: [String],
        pyConfig: [String: Any]
      ) throws {
        let swiftOut = tmp.appendingPathComponent("swift-\(label)", isDirectory: true)
        let pyVendor = tmp.appendingPathComponent("py-\(label)", isDirectory: true)
        let pyFallback = tmp.appendingPathComponent("py-\(label)-fallback.tar.gz")
        var fullCfg = pyConfig
        fullCfg["py_vendorfw"] = pyVendor.path
        fullCfg["py_fallback"] = pyFallback.path
        let cfgFile = tmp.appendingPathComponent("cfg-\(label).json")
        try JSONSerialization.data(withJSONObject: fullCfg).write(to: cfgFile)

        let recorder = RecordingFileReader()
        let swiftRes = try NativeSwiftOfflineFirmwareParser(fileReader: recorder).parse(
          input: descriptor,
          outputDirectory: swiftOut
        )
        XCTAssertEqual(swiftRes.boardFamily, expectedFamily, "Board family mismatch for \(label)")
        XCTAssertEqual(
          swiftRes.selectedWiFiSource, expectedWiFiSource, "Wi-Fi source mismatch for \(label)")
        XCTAssertTrue(
          swiftRes.warnings.isEmpty, "Unexpected warnings for \(label): \(swiftRes.warnings)")
        XCTAssertTrue(
          recorder.openedPaths.allSatisfy { !$0.localizedCaseInsensitiveContains("msrk") },
          "Zero MSRk reads violated for \(label)"
        )

        let pyOut = try XCTUnwrap(
          try runPythonJSON(code: pyE2EScript, arguments: [cfgFile.path], pythonPaths: [engine28])
            as? [String: Any]
        )
        XCTAssertEqual(pyOut["selected_source"] as? String, expectedWiFiSource.rawValue)

        // Exact BYTE-FOR-BYTE parity for manifest.txt & firmware.cpio!
        XCTAssertEqual(
          try Data(contentsOf: swiftOut.appendingPathComponent("vendorfw/manifest.txt")),
          try Data(contentsOf: pyVendor.appendingPathComponent("manifest.txt")),
          "[\(label)] manifest.txt must match Python byte-for-byte"
        )
        XCTAssertEqual(
          try Data(contentsOf: swiftOut.appendingPathComponent("vendorfw/firmware.cpio")),
          try Data(contentsOf: pyVendor.appendingPathComponent("firmware.cpio")),
          "[\(label)] firmware.cpio must match Python byte-for-byte"
        )

        // Exact TAR member parity (names, types, modes, sizes, hardlinks, content SHA-256s)! (S2 #2)
        let swiftTar = try inspectTarMembers(
          tarPath: swiftOut.appendingPathComponent("vendorfw/firmware.tar"))
        let pyTar = try inspectTarMembers(tarPath: pyVendor.appendingPathComponent("firmware.tar"))
        XCTAssertEqual(swiftTar.count, pyTar.count, "[\(label)] tar member count mismatch")
        for (s, p) in zip(swiftTar, pyTar) {
          XCTAssertEqual(s["name"] as? String, p["name"] as? String)
          XCTAssertEqual(s["kind"] as? String, p["kind"] as? String)
          XCTAssertEqual(s["mode"] as? Int, p["mode"] as? Int)
          XCTAssertEqual(s["size"] as? Int, p["size"] as? Int)
          XCTAssertEqual(s["linkname"] as? String, p["linkname"] as? String)
          XCTAssertEqual(s["sha256"] as? String, p["sha256"] as? String)
        }

        // ASMedia byte-for-byte parity
        let swiftAsm = swiftOut.appendingPathComponent("vendorfw/u-boot/asmedia/asm2214a-apple.bin")
        let pyAsm = pyVendor.appendingPathComponent("u-boot/asmedia/asm2214a-apple.bin")
        XCTAssertEqual(FileManager.default.fileExists(atPath: swiftAsm.path), expectAsmedia)
        XCTAssertEqual(FileManager.default.fileExists(atPath: pyAsm.path), expectAsmedia)
        if expectAsmedia {
          XCTAssertEqual(try Data(contentsOf: swiftAsm), try Data(contentsOf: pyAsm))
        }

        try assertOutputsPassStubWorkerCrossCheck(outputDir: swiftOut, expectAsmedia: expectAsmedia)

        // Full normalized fallback archive parity against Python all_firmware.tar.gz! (S2 #1 & #3)
        let swiftFb = try inspectTarMembers(
          tarPath: swiftOut.appendingPathComponent("asahi/all_firmware.tar.gz"), isGzipped: true)
        let pyFb = try inspectTarMembers(tarPath: pyFallback, isGzipped: true)
        XCTAssertEqual(swiftFb.count, pyFb.count, "[\(label)] fallback member count mismatch")
        for (s, p) in zip(swiftFb, pyFb) {
          XCTAssertEqual(s["name"] as? String, p["name"] as? String, "[\(label)] fb name")
          XCTAssertEqual(s["kind"] as? String, p["kind"] as? String, "[\(label)] fb kind")
          XCTAssertEqual(s["mode"] as? Int, p["mode"] as? Int, "[\(label)] fb mode")
          XCTAssertEqual(s["size"] as? Int, p["size"] as? Int, "[\(label)] fb size")
          XCTAssertEqual(s["linkname"] as? String, p["linkname"] as? String, "[\(label)] fb link")
          XCTAssertEqual(s["sha256"] as? String, p["sha256"] as? String, "[\(label)] fb sha256")
        }
        XCTAssertFalse(
          swiftFb.contains(where: { ($0["name"] as? String ?? "").lowercased().contains("msrk") }),
          "[\(label)] fallback archive must never contain MSRk"
        )
        // Unconditionally assert EVERY expected camera daemon is present at mode 0755! (S2 #3)
        for daemonName in expectedDaemons {
          let daemon = try XCTUnwrap(
            swiftFb.first(where: { ($0["name"] as? String) == daemonName }),
            "[\(label)] missing expected camera daemon \(daemonName) in fallback archive"
          )
          XCTAssertEqual(daemon["kind"] as? String, "reg")
          XCTAssertEqual(daemon["mode"] as? Int, 0o755)
        }
      }

      // Helper for M1 / M2 / M3 synthetic fixtures
      func runBroadcomLegacyFamily(
        label: String,
        deviceClass: String,
        expectedFamily: SwiftOfflineFirmwareBoardFamily,
        board: String,
        chipDir: String,
        btPrefix: String,
        includeTouchbar: Bool,
        includeAsmedia: Bool
      ) throws {
        let base = tmp.appendingPathComponent("src-\(label)", isDirectory: true)
        let recFw = base.appendingPathComponent("rec-fw", isDirectory: true)
        let recWiFi = recFw.appendingPathComponent("wifi/\(chipDir)", isDirectory: true)
        let recBT = recFw.appendingPathComponent("bluetooth", isDirectory: true)
        let camRoot = base.appendingPathComponent("cam", isDirectory: true)
        let camSbin = camRoot.appendingPathComponent("usr/sbin", isDirectory: true)
        let fudDir = base.appendingPathComponent("fud", isDirectory: true)
        let machFud = fudDir.appendingPathComponent(board, isDirectory: true)
        let factoryDir = base.appendingPathComponent("factory", isDirectory: true)
        let alsTree = base.appendingPathComponent("als-tree", isDirectory: true)
        let alsApple = alsTree.appendingPathComponent("apple", isDirectory: true)
        let alsFactory = alsTree.appendingPathComponent("com.apple.factorydata", isDirectory: true)
        for d in [recWiFi, recBT, camSbin, machFud, factoryDir, alsApple, alsFactory] {
          try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        }

        try Data("\(label)-trx".utf8).write(to: recWiFi.appendingPathComponent("\(board).trx"))
        try Data("\(label)-clm".utf8).write(to: recWiFi.appendingPathComponent("\(board).clmb"))
        try Data("  boardrev=0x11\r\n ccode=US\r\n".utf8).write(
          to: recWiFi.appendingPathComponent("P-\(board)_M-HRPN_V-u__m-1.0.txt"))
        try Data("\(label)-bt-bin".utf8).write(
          to: recBT.appendingPathComponent("\(btPrefix)_\(board.uppercased())_USI.bin"))
        try Data("\(label)-bt-ptb".utf8).write(
          to: recBT.appendingPathComponent("\(btPrefix)_\(board.uppercased())_USI.ptb"))

        let h13URL = camSbin.appendingPathComponent("appleh13camerad")
        try makeSyntheticISPBlob(magic: 0x1820_0103, size: 0x442C, fill: 0x10).write(to: h13URL)
        XCTAssertEqual(chmod(h13URL.path, 0o755), 0)

        try makeLZFSEIM4P(
          type: "mtfw",
          payload: Data(
            makeSyntheticMultitouchXML(trackpadKey: "C1FD0,0", includeTouchbar: includeTouchbar)
              .utf8)
        ).write(to: machFud.appendingPathComponent("Multitouch.im4p"))

        var kernelURL: URL?
        if includeAsmedia {
          let url = base.appendingPathComponent("kernelcache.release.\(label)")
          try makeSyntheticKernelcacheIM4P(asmediaPayload: Data(repeating: 0x42, count: 0x18000))
            .write(to: url)
          kernelURL = url
        }

        let alsCal = Data("\(label)-als".utf8)
        try alsCal.write(to: alsApple.appendingPathComponent("aop-als-cal.bin"))
        try Data("\(label)-hmca".utf8).write(to: factoryDir.appendingPathComponent("HmCA0001"))
        try Data("\(label)-hmca".utf8).write(to: alsFactory.appendingPathComponent("HmCA0001"))
        // Plant decoy MSRk to prove M1–M3 never read it either!
        try Data("FORBIDDEN_MSRK".utf8).write(to: factoryDir.appendingPathComponent("MSRk-0000"))

        let wlanPlist = try PropertyListSerialization.data(
          fromPropertyList: [
            [
              "compatible": Data("wlan-pcie,bcm4387\0wlan-pcie,bcm\0".utf8),
              "module-instance": Data("\(board)\0".utf8),
            ]
          ],
          format: .xml,
          options: 0
        )

        let descriptor = SwiftOfflineFirmwareInputDescriptor(
          deviceClass: deviceClass,
          recoveryFirmwareDirectory: recFw,
          fudFirmwareDirectory: fudDir,
          recoveryCameraRoot: camRoot,
          kernelcachePath: kernelURL,
          wlanAcquisition: .found(wlanPlist),
          alsIORegPlist: try makeLegacyALSIORegPlist(calibrationData: alsCal),
          factoryDataDirectory: factoryDir
        )
        var pyCfg: [String: Any] = [
          "is_neo": false,
          "broadcom_board": board,
          "rec_wifi": recFw.appendingPathComponent("wifi").path,
          "rec_bt": recBT.path,
          "fud_dir": fudDir.path,
          "cam_root": camSbin.path,
          "cam_root_top": camRoot.path,
          "als_tree": alsTree.path,
          "factory_dir": factoryDir.path,
        ]
        if let kernelURL { pyCfg["kernel_path"] = kernelURL.path }

        try verifyFamilyParity(
          label: label,
          descriptor: descriptor,
          expectedFamily: expectedFamily,
          expectedWiFiSource: .recovery,
          expectAsmedia: includeAsmedia,
          expectedDaemons: ["appleh13camerad"],
          pyConfig: pyCfg
        )
      }

      // 1. M1 (j314sap)
      try runBroadcomLegacyFamily(
        label: "m1-j314s", deviceClass: "j314sap", expectedFamily: .m1, board: "j314s",
        chipDir: "C-4387__s-C2", btPrefix: "BCM4387C2_003.001_PCIE_macOS",
        includeTouchbar: false, includeAsmedia: true)

      // 2. M2 (j493ap with Touch Bar C1FB + Trackpad C1FD)
      try runBroadcomLegacyFamily(
        label: "m2-j493", deviceClass: "j493ap", expectedFamily: .m2, board: "j493",
        chipDir: "C-4387__s-C2", btPrefix: "BCM4387C2_003.001_PCIE_macOS",
        includeTouchbar: true, includeAsmedia: true)

      // 3. M3 (j613ap, no ASMedia)
      try runBroadcomLegacyFamily(
        label: "m3-j613", deviceClass: "j613ap", expectedFamily: .m3, board: "j613",
        chipDir: "C-4388__s-B0", btPrefix: "BCM4388B0_003.001_PCIE_macOS",
        includeTouchbar: false, includeAsmedia: false)

      // 4. M4 / J715 (j715ap: System C2 Wi-Fi fallback + approved alias metadata + usr/libexec appleh16camerad IMX958!)
      do {
        let base = tmp.appendingPathComponent("src-m4-j715", isDirectory: true)
        let recFw = base.appendingPathComponent("rec-fw", isDirectory: true)
        let recWiFi = recFw.appendingPathComponent("wifi/C-4388__s-C2", isDirectory: true)
        let recBT = recFw.appendingPathComponent("bluetooth", isDirectory: true)
        let sysWiFiSwift = base.appendingPathComponent("sys-wifi-swift", isDirectory: true)
        let sysWiFiPy = base.appendingPathComponent("sys-wifi-py", isDirectory: true)
        let camRoot = base.appendingPathComponent("cam", isDirectory: true)
        let camLibexec = camRoot.appendingPathComponent("usr/libexec", isDirectory: true)
        let fudDir = base.appendingPathComponent("fud", isDirectory: true)
        let j715Fud = fudDir.appendingPathComponent("j715", isDirectory: true)
        for d in [
          recWiFi, recBT,
          sysWiFiSwift.appendingPathComponent("C-4388__s-C2", isDirectory: true),
          sysWiFiPy.appendingPathComponent("C-4388__s-C2", isDirectory: true),
          camLibexec, j715Fud,
        ] {
          try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        }
        try Data("boardrev=0x22\r\n".utf8).write(
          to: recWiFi.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))
        for sysRoot in [sysWiFiSwift, sysWiFiPy] {
          let c2 = sysRoot.appendingPathComponent("C-4388__s-C2", isDirectory: true)
          try Data("sys-guam-trx".utf8).write(to: c2.appendingPathComponent("guam.trx"))
          try Data("sys-aruba-trx".utf8).write(to: c2.appendingPathComponent("aruba.trx"))
          try Data("sys-aruba-clm".utf8).write(to: c2.appendingPathComponent("aruba.clmb"))
          try Data("boardrev=0x22\r\n".utf8).write(
            to: c2.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))
        }
        // Python fixture uses disk symlink; Swift fixture is symlink-free with approved alias metadata!
        try FileManager.default.createSymbolicLink(
          atPath: sysWiFiPy.appendingPathComponent("C-4388__s-C2/hostomel.trx").path,
          withDestinationPath: "guam.trx"
        )
        try Data("aruba-bt-bin".utf8).write(
          to: recBT.appendingPathComponent("BCM4388C2_004.001_PCIE_macOS_Willamette_Aruba_USI.bin"))
        try Data("aruba-bt-ptb".utf8).write(
          to: recBT.appendingPathComponent("BCM4388C2_004.001_PCIE_macOS_Willamette_Aruba_USI.ptb"))

        let h16URL = camLibexec.appendingPathComponent("appleh16camerad")
        try
          (padTo4K(makeSyntheticISPBlob(magic: 0x2224_0106, size: 0x6FF4, fill: 0xA1))
          + padTo4K(makeSyntheticISPBlob(magic: 0x2226_0201, size: 0x6FF4, fill: 0xB2)))
          .write(to: h16URL)
        XCTAssertEqual(chmod(h16URL.path, 0o755), 0)

        try makeLZFSEIM4P(
          type: "mtfw",
          payload: Data(
            makeSyntheticMultitouchXML(trackpadKey: "C1FD0,0", includeTouchbar: false).utf8)
        ).write(to: j715Fud.appendingPathComponent("Multitouch.im4p"))

        let wlanPlist = try PropertyListSerialization.data(
          fromPropertyList: [
            [
              "compatible": Data("wlan-pcie,bcm4387\0wlan-pcie,bcm\0".utf8),
              "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
              "module-instance": Data("aruba\0".utf8),
            ]
          ],
          format: .xml,
          options: 0
        )

        let descriptor = SwiftOfflineFirmwareInputDescriptor(
          deviceClass: "j715ap",
          recoveryFirmwareDirectory: recFw,
          installedSystemWiFiDirectory: sysWiFiSwift,
          installedSystemWiFiAliases: ["C-4388__s-C2/hostomel.trx": "guam.trx"],
          fudFirmwareDirectory: fudDir,
          recoveryCameraRoot: camRoot,
          wlanAcquisition: .found(wlanPlist)
        )
        try verifyFamilyParity(
          label: "m4-j715",
          descriptor: descriptor,
          expectedFamily: .m4,
          expectedWiFiSource: .system,
          expectAsmedia: false,
          expectedDaemons: ["appleh16camerad"],
          pyConfig: [
            "is_neo": false,
            "broadcom_board": "aruba",
            "rec_wifi": recFw.appendingPathComponent("wifi").path,
            "sys_wifi": sysWiFiPy.path,
            "rec_bt": recBT.path,
            "fud_dir": fudDir.path,
            "cam_root": camLibexec.path,
            "cam_root_top": camRoot.path,
          ]
        )
      }

      // 5. Neo / J700 (j700ap: C1FE + 1921/1922/1925 + exbright LSCI + MT7932 + J7RP + Mesa FSC2 + zero MSRk)
      do {
        let fixture = try makeFullSyntheticNeoFixture()
        let alsPlistPath = tmp.appendingPathComponent("neo-als.plist")
        let chosenPlistPath = tmp.appendingPathComponent("neo-chosen.plist")
        try fixture.alsPlist.write(to: alsPlistPath)
        try fixture.chosenPlist.write(to: chosenPlistPath)

        try verifyFamilyParity(
          label: "neo-j700",
          descriptor: fixture.descriptor(required: [.radio, .touchID]),
          expectedFamily: .neo,
          expectedWiFiSource: .recovery,
          expectAsmedia: false,
          expectedDaemons: ["appleh13camerad", "appleh16camerad"],
          pyConfig: [
            "is_neo": true,
            "rec_wifi": fixture.recFw.appendingPathComponent("wifi").path,
            "rec_bt": fixture.recFw.appendingPathComponent("bluetooth").path,
            "fud_dir": fixture.fudDir.path,
            "cam_root": fixture.camRoot.appendingPathComponent("usr/sbin").path,
            "cam_root_top": fixture.camRoot.path,
            "als_plist": alsPlistPath.path,
            "chosen_plist": chosenPlistPath.path,
            "radio_root": fixture.radioRoot.path,
            "isc_file": fixture.iscFile.path,
            "factory_dir": fixture.factoryDir.path,
          ]
        )

        // Required-vs-optional Neo peripheral orchestration parity against REAL
        // omarchy_asahi._collect_neo_radios and _collect_neo_touch_id! (S2 #5)
        let auditRecorder = RecordingFileReader()
        let parser = NativeSwiftOfflineFirmwareParser(fileReader: auditRecorder)
        let brokenPolicyRoot = try makeTempDirectory("neo-broken-policy")
        _ = try populateSyntheticNeoRadioRoot(at: brokenPolicyRoot)
        try Data("BROKEN VERSION\n".utf8).write(
          to: brokenPolicyRoot.appendingPathComponent(
            "\(SwiftMT7932FirmwareParser.izubaSubpath)/\(SwiftMT7932PolicyCompiler.powerName)"
          )
        )
        let optPolicyOut = tmp.appendingPathComponent("neo-opt-policy", isDirectory: true)
        let resOptPolicy = try parser.parse(
          input: fixture.descriptor(required: [], radioRootOverride: brokenPolicyRoot),
          outputDirectory: optPolicyOut
        )
        XCTAssertEqual(resOptPolicy.warnings.map(\.code), [.neoWiFiPolicyOptionalUnavailable])
        XCTAssertThrowsError(
          try parser.parse(
            input: fixture.descriptor(required: [.radio], radioRootOverride: brokenPolicyRoot),
            outputDirectory: tmp.appendingPathComponent("neo-req-policy", isDirectory: true)
          )
        ) { error in
          guard case .neoRadioFirmwareFailed = error as? NativeSwiftOfflineFirmwareError else {
            XCTFail("Expected neoRadioFirmwareFailed, got \(error)")
            return
          }
        }

        let emptyISC = try makeTempDirectory("neo-empty-isc").appendingPathComponent("isc.bin")
        try Data(count: 4096).write(to: emptyISC)
        auditRecorder.reset()
        let optTouchOut = tmp.appendingPathComponent("neo-opt-touch", isDirectory: true)
        let resOptTouch = try parser.parse(
          input: fixture.descriptor(required: [], iscOverride: emptyISC),
          outputDirectory: optTouchOut
        )
        XCTAssertEqual(resOptTouch.warnings.map(\.code), [.neoTouchIDOptionalUnavailable])
        XCTAssertFalse(
          resOptTouch.outputs.manifestLines.contains(where: {
            $0.contains("apple/mesacal-j700.bin")
          })
        )
        XCTAssertEqual(
          auditRecorder.openedPaths.filter { $0 == emptyISC.path }.count, 1,
          "Swift Touch ID collector should attempt one ISC read when spi2 is present"
        )
        XCTAssertThrowsError(
          try parser.parse(
            input: fixture.descriptor(required: [.touchID], iscOverride: emptyISC),
            outputDirectory: tmp.appendingPathComponent("neo-req-touch", isDirectory: true)
          )
        ) { error in
          guard case .neoTouchIDFailed = error as? NativeSwiftOfflineFirmwareError else {
            XCTFail("Expected neoTouchIDFailed, got \(error)")
            return
          }
        }

        // Neo without built-in spi2 sensor skips Touch ID cleanly even when required (0 ISC reads!)
        let noSpi2 = try PropertyListSerialization.data(
          fromPropertyList: [
            [
              "IORegistryEntryName": "arm-io@10000000",
              "IORegistryEntryChildren": [["IORegistryEntryName": "spi0@1000"]],
            ]
          ],
          format: .xml,
          options: 0
        )
        let armIOPath = tmp.appendingPathComponent("with-spi2.plist")
        try fixture.armIOPlist.write(to: armIOPath)
        let noSpi2Path = tmp.appendingPathComponent("no-spi2.plist")
        try noSpi2.write(to: noSpi2Path)
        auditRecorder.reset()
        let noSpi2Out = tmp.appendingPathComponent("neo-no-spi2", isDirectory: true)
        let resNoSpi2 = try parser.parse(
          input: fixture.descriptor(
            required: [.touchID], iscOverride: emptyISC, armIOOverride: noSpi2),
          outputDirectory: noSpi2Out
        )
        XCTAssertTrue(resNoSpi2.warnings.isEmpty)
        XCTAssertFalse(
          resNoSpi2.outputs.manifestLines.contains(where: {
            $0.contains("apple/mesacal-j700.bin")
          })
        )
        XCTAssertEqual(
          auditRecorder.openedPaths.filter { $0 == emptyISC.path }.count, 0,
          "Swift Touch ID collector must never read ISC when spi2 is absent"
        )

        // Direct differential parity against real omarchy_asahi._collect_neo_radios & _collect_neo_touch_id!
        let pyNeoParityScript = """
          import hashlib, json, logging, plistlib, sys, types
          from pathlib import Path
          import omarchy_asahi, omarchy_mt7932, omarchy_mt7932_policy, omarchy_mesa

          valid_root = sys.argv[1]
          broken_root = sys.argv[2]
          chosen = plistlib.loads(Path(sys.argv[3]).read_bytes())
          if isinstance(chosen, list):
              chosen = chosen[0]
          valid_isc = sys.argv[4]
          empty_isc = sys.argv[5]
          factory_dir = sys.argv[6]
          with_spi2_plist = Path(sys.argv[7]).read_bytes()
          no_spi2_plist = Path(sys.argv[8]).read_bytes()

          class FakePkg:
              def __init__(self):
                  self.files = {}
              def add_file(self, name, fw):
                  self.files[name] = hashlib.sha256(fw.data).hexdigest()

          class FakeDutil:
              disk_parts = {"disk0": {"Partitions": [{"Content": "Apple_APFS_ISC", "DeviceIdentifier": "disk0s1"}]}}
              def find_system_disk(self):
                  return "disk0"

          class WarningCapture(logging.Handler):
              def __init__(self):
                  super().__init__(logging.WARNING)
                  self.messages = []
              def emit(self, record):
                  self.messages.append(record.getMessage())

          installer = types.SimpleNamespace(
              sysinfo=types.SimpleNamespace(device_class="j700ap"),
              dutil=FakeDutil(),
          )

          def run_with_warnings(fn):
              handler = WarningCapture()
              root_logger = logging.getLogger()
              root_logger.addHandler(handler)
              exc_type = None
              try:
                  fn()
              except Exception as err:
                  exc_type = type(err).__name__
              finally:
                  root_logger.removeHandler(handler)
              return exc_type, handler.messages

          # 1. Optional policy failure -> keeps 11 base files + warning
          pkg_opt_pol = FakePkg()
          exc_opt_pol, warn_opt_pol = run_with_warnings(lambda: omarchy_asahi._collect_neo_radios(
              installer, pkg_opt_pol,
              collect=lambda: omarchy_mt7932.collect(broken_root, chosen=chosen, policy=False),
              policy=lambda: omarchy_mt7932_policy.derive(
                  omarchy_mt7932_policy.read_tables(broken_root + "/" + omarchy_mt7932.IZUBA),
                  pins=None, input_pins=None, inventory_pin=None,
              ),
              required=False,
          ))

          # 2. Required policy failure -> raises AsahiAdapterError, 0 files
          pkg_req_pol = FakePkg()
          exc_req_pol, warn_req_pol = run_with_warnings(lambda: omarchy_asahi._collect_neo_radios(
              installer, pkg_req_pol,
              collect=lambda: omarchy_mt7932.collect(broken_root, chosen=chosen, policy=False),
              policy=lambda: omarchy_mt7932_policy.derive(
                  omarchy_mt7932_policy.read_tables(broken_root + "/" + omarchy_mt7932.IZUBA),
                  pins=None, input_pins=None, inventory_pin=None,
              ),
              required=True,
          ))

          # 3. Optional Touch ID failure -> warning, 0 files, 1 collect call
          pkg_opt_tid = FakePkg()
          opt_tid_calls = []
          exc_opt_tid, warn_opt_tid = run_with_warnings(lambda: omarchy_asahi._collect_neo_touch_id(
              installer, pkg_opt_tid,
              collect=lambda _dev, **kw: (opt_tid_calls.append(_dev), omarchy_mesa.collect(empty_isc, factory=factory_dir, **kw))[1],
              sensor_present=lambda: omarchy_mesa.has_builtin_sensor(run=lambda *a, **k: types.SimpleNamespace(stdout=with_spi2_plist)),
              required=False,
          ))

          # 4. Required Touch ID failure -> raises AsahiAdapterError, 1 collect call
          pkg_req_tid = FakePkg()
          req_tid_calls = []
          exc_req_tid, warn_req_tid = run_with_warnings(lambda: omarchy_asahi._collect_neo_touch_id(
              installer, pkg_req_tid,
              collect=lambda _dev, **kw: (req_tid_calls.append(_dev), omarchy_mesa.collect(empty_isc, factory=factory_dir, **kw))[1],
              sensor_present=lambda: omarchy_mesa.has_builtin_sensor(run=lambda *a, **k: types.SimpleNamespace(stdout=with_spi2_plist)),
              required=True,
          ))

          # 5. Missing SPI2 even when required -> 0 warnings, 0 files, 0 collect calls
          pkg_no_spi2 = FakePkg()
          no_spi2_calls = []
          exc_no_spi2, warn_no_spi2 = run_with_warnings(lambda: omarchy_asahi._collect_neo_touch_id(
              installer, pkg_no_spi2,
              collect=lambda _dev, **kw: (no_spi2_calls.append(_dev), omarchy_mesa.collect(empty_isc, factory=factory_dir, **kw))[1],
              sensor_present=lambda: omarchy_mesa.has_builtin_sensor(run=lambda *a, **k: types.SimpleNamespace(stdout=no_spi2_plist)),
              required=True,
          ))

          # 6. Valid Neo (required=True) -> 15 radio files + 1 Touch ID file, 0 root_key calls
          pkg_valid_radio = FakePkg()
          exc_valid_radio, warn_valid_radio = run_with_warnings(lambda: omarchy_asahi._collect_neo_radios(
              installer, pkg_valid_radio,
              collect=lambda: omarchy_mt7932.collect(valid_root, chosen=chosen, policy=False),
              policy=lambda: omarchy_mt7932_policy.derive(
                  omarchy_mt7932_policy.read_tables(valid_root + "/" + omarchy_mt7932.IZUBA),
                  pins=None, input_pins=None, inventory_pin=None,
              ),
              required=True,
          ))
          pkg_valid_tid = FakePkg()
          valid_tid_calls = []
          root_key_calls = []
          exc_valid_tid, warn_valid_tid = run_with_warnings(lambda: omarchy_asahi._collect_neo_touch_id(
              installer, pkg_valid_tid,
              collect=lambda _dev, **kw: (valid_tid_calls.append(_dev), omarchy_mesa.collect(valid_isc, factory=factory_dir, **kw))[1],
              sensor_present=lambda: omarchy_mesa.has_builtin_sensor(run=lambda *a, **k: types.SimpleNamespace(stdout=with_spi2_plist)),
              factory_root_key=lambda: root_key_calls.append(1),
              required=True,
          ))

          print(json.dumps({
              "opt_pol": {"exc": exc_opt_pol, "warnings": len(warn_opt_pol), "files": pkg_opt_pol.files},
              "req_pol": {"exc": exc_req_pol, "warnings": len(warn_req_pol), "files": pkg_req_pol.files},
              "opt_tid": {"exc": exc_opt_tid, "warnings": len(warn_opt_tid), "files": pkg_opt_tid.files, "calls": len(opt_tid_calls)},
              "req_tid": {"exc": exc_req_tid, "warnings": len(warn_req_tid), "files": pkg_req_tid.files, "calls": len(req_tid_calls)},
              "no_spi2": {"exc": exc_no_spi2, "warnings": len(warn_no_spi2), "files": pkg_no_spi2.files, "calls": len(no_spi2_calls)},
              "valid_radio": {"exc": exc_valid_radio, "warnings": len(warn_valid_radio), "files": pkg_valid_radio.files},
              "valid_tid": {"exc": exc_valid_tid, "warnings": len(warn_valid_tid), "files": pkg_valid_tid.files, "calls": len(valid_tid_calls), "root_key_calls": len(root_key_calls)},
          }))
          """
        let pyNeoRules = try XCTUnwrap(
          try runPythonJSON(
            code: pyNeoParityScript,
            arguments: [
              fixture.radioRoot.path, brokenPolicyRoot.path, chosenPlistPath.path,
              fixture.iscFile.path, emptyISC.path, fixture.factoryDir.path,
              armIOPath.path, noSpi2Path.path,
            ],
            pythonPaths: [engine28]
          ) as? [String: [String: Any]]
        )

        func manifestHashMap(for manifestLines: [String], prefix: String) -> [String: String] {
          var all: [String: String] = [:]
          for line in manifestLines {
            let parts = line.split(separator: " ")
            if parts.count == 4, parts[0] == "FILE", parts[2] == "SHA256" {
              all[String(parts[1])] = String(parts[3])
            } else if parts.count == 3, parts[0] == "LINK", let targetHash = all[String(parts[2])] {
              all[String(parts[1])] = targetHash
            }
          }
          return all.filter { $0.key.hasPrefix(prefix) }
        }

        // 1. Optional policy failure parity: exact 11 base radio files + warning, zero policy files
        let pyOptPol = try XCTUnwrap(pyNeoRules["opt_pol"])
        XCTAssertTrue(pyOptPol["exc"] is NSNull)
        XCTAssertEqual(pyOptPol["warnings"] as? Int, 1)
        let pyOptPolFiles = try XCTUnwrap(pyOptPol["files"] as? [String: String])
        XCTAssertEqual(pyOptPolFiles.count, 11)
        XCTAssertEqual(
          manifestHashMap(for: resOptPolicy.outputs.manifestLines, prefix: "mediatek/"),
          pyOptPolFiles
        )

        // 2. Required policy failure parity: AsahiAdapterError, 0 files
        let pyReqPol = try XCTUnwrap(pyNeoRules["req_pol"])
        XCTAssertEqual(pyReqPol["exc"] as? String, "AsahiAdapterError")
        XCTAssertEqual((pyReqPol["files"] as? [String: String])?.count, 0)

        // 3. Optional Touch ID failure parity: 1 warning, 0 files, 1 collect call
        let pyOptTid = try XCTUnwrap(pyNeoRules["opt_tid"])
        XCTAssertTrue(pyOptTid["exc"] is NSNull)
        XCTAssertEqual(pyOptTid["warnings"] as? Int, 1)
        XCTAssertEqual((pyOptTid["files"] as? [String: String])?.count, 0)
        XCTAssertEqual(pyOptTid["calls"] as? Int, 1)

        // 4. Required Touch ID failure parity: AsahiAdapterError, 1 collect call
        let pyReqTid = try XCTUnwrap(pyNeoRules["req_tid"])
        XCTAssertEqual(pyReqTid["exc"] as? String, "AsahiAdapterError")
        XCTAssertEqual((pyReqTid["files"] as? [String: String])?.count, 0)
        XCTAssertEqual(pyReqTid["calls"] as? Int, 1)

        // 5. Missing SPI2 skip parity: 0 warnings, 0 files, 0 collect calls
        let pyNoSpi2 = try XCTUnwrap(pyNeoRules["no_spi2"])
        XCTAssertTrue(pyNoSpi2["exc"] is NSNull)
        XCTAssertEqual(pyNoSpi2["warnings"] as? Int, 0)
        XCTAssertEqual((pyNoSpi2["files"] as? [String: String])?.count, 0)
        XCTAssertEqual(pyNoSpi2["calls"] as? Int, 0)

        // 6. Valid Neo parity: exact 11 base + 8 policy = 19 radio files + 1 Touch ID file, 0 root_key calls!
        let pyValidRadio = try XCTUnwrap(pyNeoRules["valid_radio"])
        XCTAssertTrue(pyValidRadio["exc"] is NSNull)
        XCTAssertEqual(pyValidRadio["warnings"] as? Int, 0)
        let pyValidRadioFiles = try XCTUnwrap(pyValidRadio["files"] as? [String: String])
        XCTAssertEqual(pyValidRadioFiles.count, 19)
        let validNeoOut = tmp.appendingPathComponent("neo-valid-orchestration", isDirectory: true)
        let resValidNeo = try parser.parse(
          input: fixture.descriptor(required: [.radio, .touchID]),
          outputDirectory: validNeoOut
        )
        XCTAssertTrue(resValidNeo.warnings.isEmpty)
        XCTAssertEqual(
          manifestHashMap(for: resValidNeo.outputs.manifestLines, prefix: "mediatek/"),
          pyValidRadioFiles
        )
        let pyValidTid = try XCTUnwrap(pyNeoRules["valid_tid"])
        XCTAssertTrue(pyValidTid["exc"] is NSNull)
        XCTAssertEqual(pyValidTid["warnings"] as? Int, 0)
        XCTAssertEqual(pyValidTid["calls"] as? Int, 1)
        XCTAssertEqual(pyValidTid["root_key_calls"] as? Int, 0)
        let pyValidTidFiles = try XCTUnwrap(pyValidTid["files"] as? [String: String])
        XCTAssertEqual(
          manifestHashMap(for: resValidNeo.outputs.manifestLines, prefix: "apple/mesacal-"),
          pyValidTidFiles
        )

        // Unconditional symlink rejection on input tree
        let symlinkedFactory = try makeTempDirectory("neo-symlink-factory")
        try FileManager.default.createSymbolicLink(
          atPath: symlinkedFactory.appendingPathComponent("seal-0000").path,
          withDestinationPath: "/etc/hosts"
        )
        XCTAssertThrowsError(
          try parser.parse(
            input: fixture.descriptor(required: [], factoryOverride: symlinkedFactory),
            outputDirectory: tmp.appendingPathComponent("neo-symlink-out", isDirectory: true)
          )
        )
      }
    }

    // MARK: - Synthetic Fixture Builders

    private func makeIM4P(
      type: String,
      description: String,
      payload: Data,
      compression: (type: Int, rawSize: Int)? = nil
    ) throws -> Data {
      var elements: [Data] = [
        try ASN1DEREncoder.encodeIA5String("IM4P"),
        try ASN1DEREncoder.encodeIA5String(type),
        try ASN1DEREncoder.encodeIA5String(description),
        ASN1DEREncoder.encodeOctetString(payload),
      ]
      if let compression {
        elements.append(
          ASN1DEREncoder.encodeSequence([
            ASN1DEREncoder.encodeInteger(Int64(compression.type)),
            ASN1DEREncoder.encodeInteger(Int64(compression.rawSize)),
          ])
        )
      }
      return ASN1DEREncoder.encodeSequence(elements)
    }

    private func makeLZFSEIM4P(type: String, payload: Data) throws -> Data {
      let compressed = try IMG4PayloadExtractor.compressLZFSE(payload)
      return try makeIM4P(
        type: type,
        description: "synthetic",
        payload: compressed,
        compression: (type: 1, rawSize: payload.count)
      )
    }

    private func makeIMG4(im4p: Data) throws -> Data {
      let manifest = ASN1DEREncoder.encodeContextConstructed(
        tagNumber: 0,
        content: ASN1DEREncoder.encodeSequence([try ASN1DEREncoder.encodeIA5String("IM4M")])
      )
      return ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("IMG4"),
        im4p,
        manifest,
      ])
    }

    private func makeSyntheticISPBlob(magic: UInt32, size: Int, fill: UInt8) -> Data {
      let aligned = (size + 63) & ~63
      var data = Data(repeating: fill, count: aligned)
      writeBigEndianUInt32(magic, to: &data, at: 0)
      writeBigEndianUInt32(1, to: &data, at: 4)
      writeBigEndianUInt32(0, to: &data, at: 8)
      writeBigEndianUInt32(0, to: &data, at: 12)
      writeBigEndianUInt32(0x0100_0000, to: &data, at: 16)
      writeBigEndianUInt32(0x0001_0000, to: &data, at: 20)
      writeBigEndianUInt32(0, to: &data, at: 24)
      writeBigEndianUInt32(0x03C0_0000, to: &data, at: 28)
      return data
    }

    private func padTo4K(_ data: Data) -> Data {
      let rem = data.count % 0x1000
      return rem == 0 ? data : data + Data(count: 0x1000 - rem)
    }

    private func makeSyntheticMultitouchXML(trackpadKey: String, includeTouchbar: Bool) -> String {
      let blobB64 = Data([0x10, 0x20, 0x30, 0x40, 0x50]).base64EncodedString()
      let initB64 = Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE]).base64EncodedString()
      let binB64 = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]).base64EncodedString()
      var touchbarSection = ""
      if includeTouchbar {
        touchbarSection = """
            <key>C1FB0,0</key>
            <array>
              <dict>
                <key>Type</key><string>Config</string>
                <key>Config</key>
                <dict>
                  <key>SPI Config</key>
                  <dict>
                    <key>Init Payload</key><data>\(initB64)</data>
                  </dict>
                </dict>
              </dict>
              <dict>
                <key>Type</key><string>Binary</string>
                <key>Address</key><integer>4096</integer>
                <key>Payload</key><data>\(binB64)</data>
              </dict>
              <dict>
                <key>Type</key><string>Property</string>
                <key>Address</key><integer>8192</integer>
              </dict>
              <dict>
                <key>Type</key><string>RequestCalibration</string>
              </dict>
              <dict>
                <key>Type</key><string>ReadModifyWrite</string>
                <key>Address</key><integer>12288</integer>
                <key>Mask</key><integer>255</integer>
                <key>Value</key><integer>17</integer>
              </dict>
            </array>
          """
      }
      return """
        <dict>
          <key>\(trackpadKey)</key>
          <array>
            <dict>
              <key>Type</key><string>Config</string>
              <key>Config</key>
              <dict>
                <key>Flag</key><true/>
                <key>SmallInt</key><integer>7</integer>
                <key>ByteInt</key><integer>200</integer>
                <key>ShortInt</key><integer>40000</integer>
                <key>WordInt</key><integer>100000</integer>
                <key>LongStringKeyValueTestField</key><string>this_string_exceeds_24_bytes_for_0x78_path</string>
                <key>SharedData</key><data ID="1">\(blobB64)</data>
                <key>RefData</key><data IDREF="1"/>
                <key>Interface Config</key>
                <array>
                  <dict>
                    <key>HIDRecorder Descriptor</key><data>\(blobB64)</data>
                  </dict>
                  <dict>
                    <key>bInterfaceNumber</key><integer>2</integer>
                    <key>Descriptor</key><data>\(blobB64)</data>
                  </dict>
                </array>
              </dict>
            </dict>
          </array>
          \(touchbarSection)
          <key>UNKNOWN_KEY</key>
          <array/>
        </dict>
        """
    }

    private func makeSyntheticKernelcacheIM4P(asmediaPayload: Data) throws -> Data {
      var kernel = Data(repeating: 0x90, count: 256)
      kernel.append(contentsOf: "2214A_RCFG".utf8)
      kernel.append(Data(count: 0x2F - 10))
      appendLittleEndianUInt32(UInt32(asmediaPayload.count), to: &kernel)
      kernel.append(asmediaPayload)
      kernel.append(Data(repeating: 0xCC, count: 128))
      return try makeLZFSEIM4P(type: "krnl", payload: kernel)
    }

    /// Generates a multi-megabyte synthetic kernelcache with dense 4-byte short-match patterns
    /// (mimicking real arm64 Mach-O instructions that generate hundreds of thousands of short
    /// LZFSE matches) plus a valid embedded ASMedia payload (F8 regression fixture).
    private func makeShortMatchAppleKernelPayload(totalBytes: Int, asmediaPayload: Data) -> Data {
      var out = [UInt8](repeating: 0, count: totalBytes)
      // Dense 4-byte patterns repeating on short strides -> ~800k LZFSE matches for 4 MiB!
      var idx = 0
      var state: UInt32 = 0x1357_9BDF
      while idx + 8 <= totalBytes {
        state = state &* 1_664_525 &+ 1_013_904_223
        let b0 = UInt8((state >> 24) & 0x07)
        let b1 = UInt8((state >> 16) & 0x07)
        out[idx] = b0
        out[idx + 1] = b1
        out[idx + 2] = 0xD5
        out[idx + 3] = 0x03
        out[idx + 4] = b0
        out[idx + 5] = b1
        out[idx + 6] = 0x1F
        out[idx + 7] = 0x20
        idx += 8
      }
      var data = Data(out)
      let embedOffset = min(0x10000, max(0, totalBytes - asmediaPayload.count - 0x100))
      var header = Data("2214A_RCFG".utf8)
      header.append(Data(count: 0x2F - 10))
      appendLittleEndianUInt32(UInt32(asmediaPayload.count), to: &header)
      data.replaceSubrange(embedOffset..<(embedOffset + header.count), with: header)
      let bodyStart = embedOffset + header.count
      data.replaceSubrange(bodyStart..<(bodyStart + asmediaPayload.count), with: asmediaPayload)
      return data
    }

    private func makeLegacyALSIORegPlist(calibrationData: Data) throws -> Data {
      let tree: [[String: Any]] = [
        [
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                [
                  "IORegistryEntryChildren": [
                    ["CalibrationData": calibrationData]
                  ]
                ]
              ]
            ]
          ]
        ]
      ]
      return try PropertyListSerialization.data(fromPropertyList: tree, format: .xml, options: 0)
    }

    private func makeSyntheticLSCI(coefficients: [Int32], gains: [UInt16]) -> Data {
      var data = Data(count: 156)
      data[0] = 0x05
      data[1] = 0x04
      data[4] = 156
      data[5] = 0
      for (idx, coeff) in coefficients.enumerated() {
        let bits = UInt32(bitPattern: coeff)
        let base = 28 + idx * 4
        data[base] = UInt8(bits & 0xFF)
        data[base + 1] = UInt8((bits >> 8) & 0xFF)
        data[base + 2] = UInt8((bits >> 16) & 0xFF)
        data[base + 3] = UInt8((bits >> 24) & 0xFF)
      }
      let offsets = [58, 62, 66, 60, 64, 68]
      for (offset, val) in zip(offsets, gains) {
        data[offset] = UInt8(val & 0xFF)
        data[offset + 1] = UInt8((val >> 8) & 0xFF)
      }
      return data
    }

    private func makeSyntheticMesaSeal() throws -> Data {
      ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("IM4M"),
        ASN1DEREncoder.encodeInteger(0),
        ASN1DEREncoder.encodeOctetString(Data("synthetic-sealing-manifest".utf8)),
      ])
    }

    private func makeSyntheticMesaIMG4(
      kind: String,
      payload: Data,
      manifestText: String = "IM4M"
    ) throws -> Data {
      let im4p = ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("IM4P"),
        try ASN1DEREncoder.encodeIA5String(kind),
        try ASN1DEREncoder.encodeIA5String("mesa"),
        ASN1DEREncoder.encodeOctetString(payload),
      ])
      let manifest = ASN1DEREncoder.encodeContextConstructed(
        tagNumber: 0,
        content: ASN1DEREncoder.encodeSequence([try ASN1DEREncoder.encodeIA5String(manifestText)])
      )
      return ASN1DEREncoder.encodeSequence([
        try ASN1DEREncoder.encodeIA5String("IMG4"),
        im4p,
        manifest,
      ])
    }

    private func makeSyntheticBWC2(fields: [(String, Data)]) throws -> Data {
      var setItems: [Data] = []
      for (name, blob) in fields {
        let reversedTag = Data(name.utf8.reversed())
        let fieldSeq = ASN1DEREncoder.encodeSequence([
          ASN1DEREncoder.encode(tag: 0x02, content: reversedTag),
          try ASN1DEREncoder.encodeIA5String("."),
          ASN1DEREncoder.encodeOctetString(blob),
        ])
        setItems.append(fieldSeq)
      }
      let keyed = ASN1DEREncoder.encode(
        tagBytes: Data([0xFF, 0x85, 0x9A, 0xC1, 0x82, 0x59]),
        content: ASN1DEREncoder.encodeSet(setItems)
      )
      let payload = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x02, content: Data("2CWB".utf8)),
        ASN1DEREncoder.encode(tag: 0x02, content: Data([0x03, 0x00, 0x03, 0x00])),
        keyed,
      ])
      let im4p = try makeIM4P(type: "BWC2", description: "1.0", payload: payload)
      return try makeIMG4(im4p: im4p)
    }

    private func makeSyntheticOCA2() -> Data {
      let entries: [(UInt16, Data)] = [
        (0x1001, Data(repeating: 0x61, count: 20)),
        (0x2001, Data(repeating: 0x62, count: 30)),
      ]
      let end = 16 + 20 * entries.count
      var records = Data()
      var bodies = Data()
      var offset = end
      for (kind, body) in entries {
        let length = 8 + body.count
        var chunk = Data()
        appendBigEndianUInt16(kind, to: &chunk)
        appendBigEndianUInt16(12, to: &chunk)
        appendBigEndianUInt32(UInt32(length), to: &chunk)
        chunk.append(body)
        let sum = chunk.reduce(UInt32(0)) { $0 &+ UInt32($1) }
        appendBigEndianUInt16(kind, to: &records)
        appendBigEndianUInt16(12, to: &records)
        appendBigEndianUInt32(UInt32(offset), to: &records)
        appendBigEndianUInt32(UInt32(length), to: &records)
        appendBigEndianUInt32(sum, to: &records)
        records.append(Data(count: 4))
        bodies.append(chunk)
        offset += length
      }
      var out = Data("BLOB".utf8)
      appendBigEndianUInt32(UInt32(end), to: &out)
      appendBigEndianUInt16(12, to: &out)
      appendBigEndianUInt16(UInt16(entries.count), to: &out)
      out.append(Data(count: 4))
      out.append(records)
      out.append(bodies)
      return out
    }

    private func makeSyntheticPTX() -> Data {
      let sections: [(UInt32, Data)] = [
        (0x101, Data(repeating: 0x70, count: 14)),
        (0x201, Data(repeating: 0x71, count: 44)),
        (0x301, Data(repeating: 0x72, count: 44)),
        (0x401, Data()),
      ]
      var records = Data()
      var bodies = Data()
      var offset: UInt32 = 96
      for (kind, body) in sections {
        let sum = body.reduce(UInt32(0)) { $0 &+ UInt32($1) }
        appendLittleEndianUInt32(kind, to: &records)
        appendLittleEndianUInt32(offset, to: &records)
        appendLittleEndianUInt32(UInt32(body.count), to: &records)
        appendLittleEndianUInt32(sum, to: &records)
        appendLittleEndianUInt32(0, to: &records)
        bodies.append(body)
        offset += UInt32(body.count)
      }
      var out = Data("BLOB".utf8)
      appendLittleEndianUInt32(96, to: &out)
      appendLittleEndianUInt16(1, to: &out)
      appendLittleEndianUInt16(4, to: &out)
      appendLittleEndianUInt32(0, to: &out)
      out.append(records)
      out.append(bodies)
      return out
    }

    private func makeSyntheticIzubaConfig() -> String {
      let keys = ["Sta5gBw", "DisRoaming"] + (0..<62).map { "Key\($0)" }
      var lines = ["# Synthetic IZUBA config", ""]
      for (idx, key) in keys.enumerated() {
        lines.append("\(key) \(idx % 3)")
      }
      return lines.joined(separator: "\n") + "\n"
    }

    private func makeSyntheticPolicyTables() -> [String: Data] {
      let countries = ["XZ", "US", "CA", "GB", "KR", "AU", "JP", "IN"]

      var powerParts = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.powerName]!,
        "<Ver:03>",
      ]
      for (cIdx, country) in countries.enumerated() {
        var block = ["[\(country)]"]
        for name in SwiftMT7932PolicyCompiler.groups {
          let cols = SwiftMT7932PolicyCompiler.powerColumns[name]!
          block.append("<\(name), \(cols.joined(separator: ", "))>")
          let baseVal = 20 + cIdx
          let plainVals = (0..<cols.count).map { idx -> String in
            if idx == 0 { return String(baseVal + 14) }
            return String(baseVal)
          }
          for ch in ["ch001", "ch014", "ch036", "ch038", "ch040", "ch042", "ch050"] {
            block.append("\(ch),\(plainVals.joined(separator: ","))")
          }
          if name == "ofdm" {
            block.append(
              "ch038-cdd,\(Array(repeating: "18", count: cols.count).joined(separator: ","))")
            block.append(
              "ch042-038,\(Array(repeating: "17", count: cols.count).joined(separator: ","))")
            block.append(
              "ch042-038-cdd,\(Array(repeating: "16", count: cols.count).joined(separator: ","))")
            block.append(
              "ch050-038,\(Array(repeating: "15", count: cols.count).joined(separator: ","))")
            block.append(
              "ch050-038-cdd,\(Array(repeating: "14", count: cols.count).joined(separator: ","))")
            block.append(
              "ch050-042,\(Array(repeating: "Y", count: cols.count).joined(separator: ","))")
          } else if name == "vht20" || name == "ru242" {
            block.append(
              "ch042-038,\(Array(repeating: "19", count: cols.count).joined(separator: ","))")
          }
          block.append("</\(name)>")
        }
        powerParts.append(block.joined(separator: "\r\n"))
      }
      let powerText = powerParts.joined(separator: "\r\n") + "\r\n"

      var sarParts = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.sarName]!,
        "<Ver:01>",
      ]
      let sarCols = SwiftMT7932PolicyCompiler.sarColumns
      for (cIdx, country) in countries.enumerated() {
        var block = ["[\(country)]", "<tab, \(sarCols.joined(separator: ", "))>"]
        for sub in 1...20 {
          block.append("subband\(sub),\(cIdx + 1),\(cIdx + 2),\(cIdx + 3),\(cIdx + 4)")
        }
        block.append("</tab>")
        sarParts.append(block.joined(separator: "\r\n"))
      }
      let sarText = sarParts.joined(separator: "\r\n") + "\r\n"

      var commonParts = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.commonName]!
      ]
      for (cIdx, country) in countries.enumerated() {
        commonParts.append(
          "[\(country)]\r\n<common_path_backoff, backoff>\r\nch001,\(cIdx)\r\nch013,-2\r\n</common_path_backoff>"
        )
      }
      let commonText = commonParts.joined(separator: "\r\n") + "\r\n"

      func makeDBBlock(name: String, count: Int, rows: [(String, String)]) -> String {
        let header = "<\(name),\((0..<count).map { "c\($0)" }.joined(separator: ","))>"
        var lines = [header]
        for (label, field75) in rows {
          var cells = Array(repeating: "1", count: count)
          cells[75] = field75
          lines.append("\(label),\(cells.joined(separator: ",")),")
        }
        lines.append("</end>")
        return lines.joined(separator: "\r\n")
      }
      let twoGRows: [(String, String)] = [
        ("XZ", "0"), ("US", "1"), ("CA", "1"), ("GB", "1"),
        ("KR", "1"), ("AU", "1"), ("JP", "1"), ("IN", "1"),
      ]
      let sixGRows: [(String, String)] = [("AU", "3/1/2")]
      let dbText =
        [
          SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.dbName]!,
          makeDBBlock(name: "2gCC", count: 76, rows: twoGRows),
          makeDBBlock(name: "6gCC", count: 116, rows: sixGRows),
        ].joined(separator: "\r\n") + "\r\n"

      var sdbLines = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.sdbName]!,
        "<sdb, \(SwiftMT7932PolicyCompiler.sdbColumns.joined(separator: ", "))>",
      ]
      for sub in 1...17 {
        let row = (0..<12).map { $0 == 0 ? "x" : String((sub + $0) % 10) }.joined(separator: ",")
        sdbLines.append("subband\(sub),\(row)")
      }
      sdbLines.append("</sdb>")
      let sdbText = sdbLines.joined(separator: "\r\n") + "\r\n"

      return [
        SwiftMT7932PolicyCompiler.powerName: Data(powerText.utf8),
        SwiftMT7932PolicyCompiler.sarName: Data(sarText.utf8),
        SwiftMT7932PolicyCompiler.commonName: Data(commonText.utf8),
        SwiftMT7932PolicyCompiler.dbName: Data(dbText.utf8),
        SwiftMT7932PolicyCompiler.sdbName: Data(sdbText.utf8),
      ]
    }

    private func populateSyntheticNeoRadioRoot(at root: URL) throws -> Data {
      let izuba = root.appendingPathComponent(
        SwiftMT7932FirmwareParser.izubaSubpath, isDirectory: true)
      let bt = root.appendingPathComponent(
        SwiftMT7932FirmwareParser.bluetoothSubpath, isDirectory: true)
      let factory = root.appendingPathComponent(
        SwiftMT7932FirmwareParser.factoryDataSubpath, isDirectory: true)
      for dir in [izuba, bt, factory] {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      }

      try Data("wifi-patch".utf8).write(
        to: izuba.appendingPathComponent(SwiftMT7932FirmwareParser.wifiPatch))
      try Data("wifi-ram".utf8).write(
        to: izuba.appendingPathComponent(SwiftMT7932FirmwareParser.wifiRAM))
      try (Data("BLOB".utf8) + Data(repeating: 0x11, count: 408)).write(
        to: izuba.appendingPathComponent("IZUBA_PPR_MT7932.bin"))
      try Data(makeSyntheticIzubaConfig().utf8).write(
        to: izuba.appendingPathComponent("IZUBA_wifi.cfg"))
      for (name, data) in makeSyntheticPolicyTables() {
        try data.write(to: izuba.appendingPathComponent(name))
      }

      let btBlob =
        Data(repeating: 0x01, count: 64) + Data(count: 16) + SwiftMT7932FirmwareParser.btTrailer
        + Data(count: 8)
      for name in SwiftMT7932FirmwareParser.btFirmware {
        try btBlob.write(to: bt.appendingPathComponent(name))
      }
      try makeSyntheticPTX().write(to: bt.appendingPathComponent(SwiftMT7932FirmwareParser.btPTX))

      let bwc2 = try makeSyntheticBWC2(fields: [
        ("OCA2", makeSyntheticOCA2()),
        ("WCAL", Data("BLOB".utf8) + Data(repeating: 0x22, count: 32)),
        ("BCAL", Data(repeating: 0x33, count: 64)),
      ])
      try bwc2.write(to: factory.appendingPathComponent("BWC2-0000"))

      return try PropertyListSerialization.data(
        fromPropertyList: [["mac-address-bluetooth0": Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])]],
        format: .xml,
        options: 0
      )
    }

    private struct SyntheticNeoFixture {
      let recFw: URL
      let fudDir: URL
      let camRoot: URL
      let factoryDir: URL
      let radioRoot: URL
      let iscFile: URL
      let alsPlist: Data
      let chosenPlist: Data
      let armIOPlist: Data

      func descriptor(
        required: Set<SwiftNeoRequiredPeripheral>,
        radioRootOverride: URL? = nil,
        iscOverride: URL? = nil,
        armIOOverride: Data? = nil,
        factoryOverride: URL? = nil
      ) -> SwiftOfflineFirmwareInputDescriptor {
        SwiftOfflineFirmwareInputDescriptor(
          deviceClass: "j700ap",
          requiredNeoPeripherals: required,
          recoveryFirmwareDirectory: recFw,
          fudFirmwareDirectory: fudDir,
          recoveryCameraRoot: camRoot,
          alsIORegPlist: alsPlist,
          factoryDataDirectory: factoryOverride ?? factoryDir,
          neoRadioRoot: radioRootOverride ?? radioRoot,
          neoChosenIORegPlist: chosenPlist,
          neoArmIOIORegPlist: armIOOverride ?? armIOPlist,
          neoISCContainerPath: iscOverride ?? iscFile,
          policyPinConfiguration: .unpinnedSynthetic
        )
      }
    }

    private func makeFullSyntheticNeoFixture() throws -> SyntheticNeoFixture {
      let root = try makeTempDirectory("neo-full-fixture")
      let recFw = root.appendingPathComponent("rec-fw", isDirectory: true)
      let recWiFi = recFw.appendingPathComponent("wifi/C-4388__s-C2", isDirectory: true)
      let recBT = recFw.appendingPathComponent("bluetooth", isDirectory: true)
      let fudDir = root.appendingPathComponent("fud", isDirectory: true)
      let j700Fud = fudDir.appendingPathComponent("j700", isDirectory: true)
      let camRoot = root.appendingPathComponent("cam", isDirectory: true)
      let camSbin = camRoot.appendingPathComponent("usr/sbin", isDirectory: true)
      let camLibexec = camRoot.appendingPathComponent("usr/libexec", isDirectory: true)
      let radioRoot = root.appendingPathComponent("radio-root", isDirectory: true)
      let factoryDir = radioRoot.appendingPathComponent(
        SwiftMT7932FirmwareParser.factoryDataSubpath, isDirectory: true)

      for dir in [recWiFi, recBT, j700Fud, camSbin, camLibexec] {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      }

      try Data("boardrev=0x1\n".utf8).write(
        to: recWiFi.appendingPathComponent("P-aruba_M-WLMT_V-u__m-4.9.txt"))
      try Data("bt-placeholder".utf8).write(
        to: recBT.appendingPathComponent("BCM4387C2_003.001_PCIE_J314S_USI.bin"))

      let mtIM4P = try makeLZFSEIM4P(
        type: "mtfw",
        payload: Data(
          makeSyntheticMultitouchXML(trackpadKey: "C1FE0,0", includeTouchbar: false).utf8)
      )
      try mtIM4P.write(to: j700Fud.appendingPathComponent("Multitouch.im4p"))

      let h13URL = camSbin.appendingPathComponent("appleh13camerad")
      let h13 =
        padTo4K(makeSyntheticISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x11))
        + padTo4K(makeSyntheticISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22))
      try h13.write(to: h13URL)
      XCTAssertEqual(chmod(h13URL.path, 0o755), 0)

      let h16URL = camLibexec.appendingPathComponent("appleh16camerad")
      try padTo4K(makeSyntheticISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x33))
        .write(to: h16URL)
      XCTAssertEqual(chmod(h16URL.path, 0o755), 0)

      let chosenPlist = try populateSyntheticNeoRadioRoot(at: radioRoot)
      let seal = try makeSyntheticMesaSeal()
      let trust = Data("neo-synthetic-trust".utf8)
      try seal.write(to: factoryDir.appendingPathComponent("seal-0000"))
      try trust.write(
        to: factoryDir.appendingPathComponent("trustobject-\(sha256Hex(trust).uppercased())"))
      try trust.write(to: factoryDir.appendingPathComponent("trustobject-current"))
      try makeSyntheticMesaIMG4(kind: "MSRk", payload: Data("FORBIDDEN_MSRK".utf8))
        .write(to: factoryDir.appendingPathComponent("MSRk-0000"))

      let iscFile = root.appendingPathComponent("isc.bin")
      let fsc2 = try makeSyntheticMesaIMG4(
        kind: "FSC2", payload: Data("CALB".utf8) + Data(repeating: 0x5A, count: 256))
      try (Data(count: 4096) + fsc2).write(to: iscFile)

      let lsci = makeSyntheticLSCI(
        coefficients: [32768, 65536, 16384, -8192, 131072],
        gains: [2040, 4080, 32640, 1785, 3825, 32793]
      )
      let alsPlist = try PropertyListSerialization.data(
        fromPropertyList: [["IORegistryEntryName": "exbright", "LSCI": lsci]],
        format: .xml,
        options: 0
      )
      let armIOPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          [
            "IORegistryEntryName": "arm-io@10000000",
            "IORegistryEntryChildren": [
              ["IORegistryEntryName": "spi0@1000"],
              ["IORegistryEntryName": "spi2@2000"],
            ],
          ]
        ],
        format: .xml,
        options: 0
      )

      return SyntheticNeoFixture(
        recFw: recFw,
        fudDir: fudDir,
        camRoot: camRoot,
        factoryDir: factoryDir,
        radioRoot: radioRoot,
        iscFile: iscFile,
        alsPlist: alsPlist,
        chosenPlist: chosenPlist,
        armIOPlist: armIOPlist
      )
    }
  }
#endif
