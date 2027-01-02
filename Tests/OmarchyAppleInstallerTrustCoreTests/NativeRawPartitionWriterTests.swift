#if os(macOS)
  import Darwin
  import Foundation
  import OmarchyInstallerSystem
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class NativeRawPartitionWriterTests: XCTestCase {
    private let stubUUID = "11111111-1111-4111-8111-111111111111"
    private let efiUUID = "22222222-2222-4222-8222-222222222222"
    private let bootUUID = "33333333-3333-4333-8333-333333333333"
    private let rootUUID = "44444444-4444-4444-8444-444444444444"
    private let validPlanDigest = String(repeating: "a", count: 64)

    func testCShimSynchronizeRawDiskCompilesAndRejectsNonDiskDescriptor() throws {
      let tempURL = FileManager.default.temporaryDirectory
        .appendingPathComponent("sync-shim-\(UUID().uuidString).bin")
      try Data(repeating: 0x5A, count: 4096).write(to: tempURL)
      defer { try? FileManager.default.removeItem(at: tempURL) }

      let fd = Darwin.open(tempURL.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
      XCTAssertGreaterThanOrEqual(fd, 0)
      defer { Darwin.close(fd) }

      // Calling DKIOCSYNCHRONIZE on a regular file (not a raw block device)
      // fails cleanly with ENOTTY/EINVAL/ENODEV, proving the real C ioctl wrapper ran.
      errno = 0
      let rc = omarchy_synchronize_raw_disk(fd)
      XCTAssertEqual(rc, -1)
      XCTAssertTrue([ENOTTY, EINVAL, ENODEV, EOPNOTSUPP].contains(errno), "errno=\(errno)")
    }

    func testPOSIXRawDevicePathValidationRejectsTraversalAndMalformedNames() throws {
      XCTAssertEqual(
        try POSIXRawPartitionDeviceOpener.rawDevicePath(for: "disk0s5"),
        "/dev/rdisk0s5"
      )
      XCTAssertEqual(
        try POSIXRawPartitionDeviceOpener.rawDevicePath(for: "disk12s34"),
        "/dev/rdisk12s34"
      )
      for bad in [
        "", "disk0", "/dev/rdisk0s5", "../disk0s5", "disk0s5/foo", "rdisk0s5", "disk0s5\n",
        "\ndisk0s5",
      ] {
        XCTAssertThrowsError(try POSIXRawPartitionDeviceOpener.rawDevicePath(for: bad), bad) {
          XCTAssertEqual($0 as? NativeRawPartitionWriterError, .invalidPartitionIdentifier(bad))
        }
      }
    }

    func testStreamingCRC32MatchesStandardIEEEVector() {
      XCTAssertEqual(StreamingCRC32.checksum(Data()), 0x0000_0000)
      XCTAssertEqual(StreamingCRC32.checksum(Data("123456789".utf8)), 0xCBF4_3926)
      var streamed = StreamingCRC32()
      streamed.update(Data())
      streamed.update(Data("1234".utf8))
      streamed.update(Data("56789".utf8))
      XCTAssertEqual(streamed.value, 0xCBF4_3926)
    }

    func testStreamingCRC32MatchesReferenceVectorsAndMultiChunkPayloads() {
      func referenceCRC32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
          crc ^= UInt32(byte)
          for _ in 0..<8 {
            if (crc & 1) != 0 {
              crc = (crc >> 1) ^ 0xEDB8_8320
            } else {
              crc >>= 1
            }
          }
        }
        return ~crc
      }

      let payloads: [Data] = [
        Data(),
        Data([0x00]),
        Data([0xFF]),
        Data("123456789".utf8),
        Data(repeating: 0x00, count: 4_096),
        Data(repeating: 0xFF, count: 4_096),
        makePatternData(count: 65_537),
      ]

      for payload in payloads {
        let expected = referenceCRC32(payload)
        XCTAssertEqual(StreamingCRC32.checksum(payload), expected)

        for chunkSize in [1, 137, 4_096, 16_384] {
          var dataHasher = StreamingCRC32()
          var bufferHasher = StreamingCRC32()
          var offset = 0
          while offset < payload.count {
            let end = min(offset + chunkSize, payload.count)
            let slice = payload[offset..<end]
            dataHasher.update(slice)
            slice.withUnsafeBytes { raw in
              bufferHasher.update(raw)
            }
            offset = end
          }
          XCTAssertEqual(dataHasher.value, expected, "chunkSize=\(chunkSize) len=\(payload.count)")
          XCTAssertEqual(
            bufferHasher.value, expected, "chunkSize=\(chunkSize) len=\(payload.count)")
          XCTAssertEqual(dataHasher, bufferHasher)
        }
      }
    }

    func testWriteBuffersUnalignedSourceChunksHandlesShortWritesSynchronizesAndVerifiesReadback()
      throws
    {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-writer-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let backingFile = tempDir.appendingPathComponent("disk0s6.img")
      let imageBytes = makePatternData(count: 32_768)  // 8 x 4 KiB blocks
      let expectedCRC = StreamingCRC32.checksum(imageBytes)
      let expectedSHA = SHA256Digest(hashing: imageBytes)

      let opener = MockRawPartitionOpener(
        backingFile: backingFile,
        maxBytesPerWrite: 4_096  // Simulate short writes at 4 KiB block boundary
      )
      let writer = try NativeRawPartitionWriter(deviceOpener: opener, chunkBytes: 8_192)
      // Feed tiny 137-byte unaligned fragments from source; writer MUST buffer into
      // 4 KiB-aligned writes before calling writeChunk.
      let source = DataRawImageSource(
        data: imageBytes,
        expectedCRC32: expectedCRC,
        expectedSHA256: expectedSHA,
        maxChunkBytes: 137
      )
      let (target, auth) = makeAuthorizedTarget(
        role: .boot,
        partitionIdentifier: "disk0s6",
        uuid: bootUUID,
        sizeBytes: 65_536,
        expectedBootSHA256: expectedSHA
      )

      let receipt = try writer.writeImage(
        source: source,
        target: target,
        authorization: auth,
        readbackPolicy: .verifyReadback()
      )
      XCTAssertEqual(receipt.partitionIdentifier, "disk0s6")
      XCTAssertEqual(receipt.partitionUUID, bootUUID.lowercased())
      XCTAssertEqual(receipt.partitionSizeBytes, 65_536)
      XCTAssertEqual(receipt.installedBytes, UInt64(imageBytes.count))
      XCTAssertEqual(receipt.contentSHA256, expectedSHA.hexadecimal)
      XCTAssertEqual(receipt.verification, NativeRawPartitionWriter.rawPrefixReadbackVerification)
      XCTAssertEqual(receipt.readbackAttempts, 1)
      XCTAssertEqual(opener.writeCalls, 8)
      XCTAssertTrue(
        opener.writeBufferSizes.allSatisfy { $0 % 4_096 == 0 },
        "Every raw device write MUST be 4 KiB aligned: \(opener.writeBufferSizes)"
      )
      XCTAssertEqual(opener.synchronizeCalls, 1)
      XCTAssertTrue(opener.synchronizedBeforeReadback)
      XCTAssertEqual(try Data(contentsOf: backingFile), imageBytes)

      // Verify exact checkpoint entry snake_case JSON schema (omarchy_asahi.py:2413-2442).
      let checkpoint = receipt.checkpointEntry(name: "Boot", population: "boot.img")
      let encoded = try JSONEncoder().encode(checkpoint)
      let dict = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
      XCTAssertEqual(
        Set(dict.keys),
        [
          "name", "partition_identifier", "partition_uuid", "partition_size_bytes",
          "population", "installed_bytes", "verification", "content_sha256",
        ]
      )
      XCTAssertEqual(dict["partition_uuid"] as? String, bootUUID.lowercased())
      XCTAssertEqual(dict["population"] as? String, "boot.img")
    }

    func testWriteRequiresSHA256EnforcesBootReadbackAndAllowsExplicitRootWriteFlushed() throws {
      let tempFile = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-writer-noread-\(UUID().uuidString).img")
      defer { try? FileManager.default.removeItem(at: tempFile) }

      let imageBytes = makePatternData(count: 8_192)
      let crc = StreamingCRC32.checksum(imageBytes)
      let sha = SHA256Digest(hashing: imageBytes)
      let opener = MockRawPartitionOpener(backingFile: tempFile)
      let writer = try NativeRawPartitionWriter(deviceOpener: opener, chunkBytes: 4_096)

      // 1. CRC-32 alone without SHA-256 fails closed BEFORE opening raw device!
      let (rootTarget, rootAuth) = makeAuthorizedTarget(
        role: .root,
        partitionIdentifier: "disk0s7",
        uuid: rootUUID,
        sizeBytes: 8_192
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedCRC32: crc),
          target: rootTarget,
          authorization: rootAuth,
          readbackPolicy: .writeFlushedOnly
        )
      ) {
        XCTAssertEqual($0 as? NativeRawPartitionWriterError, .unauthenticatedImageSource)
      }
      XCTAssertEqual(opener.writeOpenCalls, 0)

      // 2. .writeFlushedOnly is REFUSED on .boot (mandatory readback on Boot partition)!
      let (bootTarget, bootAuth) = makeAuthorizedTarget(
        role: .boot,
        partitionIdentifier: "disk0s6",
        uuid: bootUUID,
        sizeBytes: 8_192,
        expectedBootSHA256: sha
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
          target: bootTarget,
          authorization: bootAuth,
          readbackPolicy: .writeFlushedOnly
        )
      ) {
        XCTAssertEqual($0 as? NativeRawPartitionWriterError, .readbackRequiredForBootPartition)
      }
      XCTAssertEqual(opener.writeOpenCalls, 0)

      // 3. Authenticated SHA-256 on .root with explicit .writeFlushedOnly succeeds without readback.
      let receipt = try writer.writeImage(
        source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
        target: rootTarget,
        authorization: rootAuth,
        readbackPolicy: .writeFlushedOnly
      )
      XCTAssertEqual(receipt.verification, NativeRawPartitionWriter.writeFlushedVerification)
      XCTAssertEqual(receipt.readbackAttempts, 0)
      XCTAssertEqual(opener.synchronizeCalls, 1)
      XCTAssertEqual(opener.readOpenCalls, 0)
    }

    func testWriteRejectsStubEFIForeignTargetsAndLiveIdentityDriftBeforeOpeningRawDevice() throws {
      let tempFile = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-writer-auth-\(UUID().uuidString).img")
      defer { try? FileManager.default.removeItem(at: tempFile) }

      let imageBytes = makePatternData(count: 4_096)
      let sha = SHA256Digest(hashing: imageBytes)
      let opener = MockRawPartitionOpener(backingFile: tempFile)
      let writer = try NativeRawPartitionWriter(deviceOpener: opener, chunkBytes: 4_096)

      let (target, auth) = makeAuthorizedTarget(
        role: .boot,
        partitionIdentifier: "disk0s6",
        uuid: bootUUID,
        sizeBytes: 8_192,
        expectedBootSHA256: sha
      )

      // 1. Target is the APFS stub (disk0s4) or FAT32 EFI (disk0s5) from the SAME receipt:
      //    MUST be refused fail-closed because RawImagePartitionRole admits ONLY .boot or .root!
      let stubTarget = RawPartitionTarget(
        partitionIdentifier: "disk0s4",
        partitionUUID: stubUUID,
        partitionSizeBytes: 2_500_000_000
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
          target: stubTarget,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError, .unauthorizedPartitionTarget("disk0s4"))
      }
      let efiTarget = RawPartitionTarget(
        partitionIdentifier: "disk0s5",
        partitionUUID: efiUUID,
        partitionSizeBytes: 500_170_752
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
          target: efiTarget,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError, .unauthorizedPartitionTarget("disk0s5"))
      }
      XCTAssertEqual(opener.writeOpenCalls, 0)

      // 2. Target partition NOT present in pre-write receipt (e.g. macOS container disk0s2)
      let foreignTarget = RawPartitionTarget(
        partitionIdentifier: "disk0s2",
        partitionUUID: "99999999-9999-4999-8999-999999999999",
        partitionSizeBytes: 8_192
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
          target: foreignTarget,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError, .unauthorizedPartitionTarget("disk0s2"))
      }
      XCTAssertEqual(opener.writeOpenCalls, 0)

      // 3. Live partition UUID drifted since receipt creation -> rejected BEFORE opening /dev/rdisk*
      let driftedAuth = RawPartitionWriteAuthorization(
        role: .boot,
        receipt: auth.receipt,
        liveVerifier: MockLivePartitionVerifier(
          partitions: [
            "disk0s6": StoragePartition(
              identifier: "disk0s6",
              uuid: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
              contentType: "Linux Filesystem",
              offsetBytes: 3_100_170_752,
              sizeBytes: 8_192
            )
          ]
        )
      )
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
          target: target,
          authorization: driftedAuth
        )
      ) { error in
        guard case .livePartitionIdentityMismatch = error as? NativeRawPartitionWriterError else {
          return XCTFail("Expected livePartitionIdentityMismatch, got \(error)")
        }
      }
      XCTAssertEqual(opener.writeOpenCalls, 0)
    }

    func testWriteRejectsInvalidAlignmentSizeCRCAndEOFViolations() throws {
      let tempFile = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-writer-err-\(UUID().uuidString).img")
      defer { try? FileManager.default.removeItem(at: tempFile) }

      let opener = MockRawPartitionOpener(backingFile: tempFile)
      let writer = try NativeRawPartitionWriter(deviceOpener: opener, chunkBytes: 4_096)
      let (target, auth) = makeAuthorizedTarget(
        role: .boot,
        partitionIdentifier: "disk0s6",
        uuid: bootUUID,
        sizeBytes: 8_192
      )

      // Unaligned size (not multiple of 4 KiB)
      let unaligned = Data(repeating: 1, count: 4097)
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(
            data: unaligned, expectedSHA256: SHA256Digest(hashing: unaligned)),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .invalidImageSize(declared: 4097, partitionSize: 8_192)
        )
      }

      // Larger than partition
      let oversized = Data(repeating: 1, count: 12_288)
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(
            data: oversized, expectedSHA256: SHA256Digest(hashing: oversized)),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .invalidImageSize(declared: 12_288, partitionSize: 8_192)
        )
      }

      // Truncated stream (EOF before declared size)
      let truncated = Data(repeating: 2, count: 4_096)
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(
            data: truncated,
            declaredSizeBytes: 8_192,
            expectedCRC32: StreamingCRC32.checksum(truncated),
            expectedSHA256: SHA256Digest(hashing: truncated)
          ),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .sourceStreamLengthMismatch(expected: 8_192, actual: 4_096)
        )
      }

      // Extra trailing byte beyond declared length
      let trailing = Data(repeating: 3, count: 4_097)
      let trailingPrefix = Data(trailing.prefix(4_096))
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(
            data: trailing,
            declaredSizeBytes: 4_096,
            expectedCRC32: StreamingCRC32.checksum(trailingPrefix),
            expectedSHA256: SHA256Digest(hashing: trailingPrefix)
          ),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .sourceStreamExceedsDeclaredLength(declared: 4_096)
        )
      }

      // CRC-32 mismatch (even with matching SHA-256)
      let payload = makePatternData(count: 4_096)
      let realCRC = StreamingCRC32.checksum(payload)
      XCTAssertThrowsError(
        try writer.writeImage(
          source: DataRawImageSource(
            data: payload,
            expectedCRC32: realCRC ^ 0x1,
            expectedSHA256: SHA256Digest(hashing: payload)
          ),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .sourceCRCMismatch(expected: realCRC ^ 0x1, actual: realCRC)
        )
      }
      XCTAssertEqual(opener.synchronizeCalls, 0)
    }

    func testReadbackRetriesTransientIOErrorsAndFailsImmediatelyOnDigestMismatch() throws {
      let tempFile = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-writer-retry-\(UUID().uuidString).img")
      defer { try? FileManager.default.removeItem(at: tempFile) }

      let imageBytes = makePatternData(count: 8_192)
      let sha = SHA256Digest(hashing: imageBytes)
      let (target, auth) = makeAuthorizedTarget(
        role: .boot,
        partitionIdentifier: "disk0s6",
        uuid: bootUUID,
        sizeBytes: 8_192,
        expectedBootSHA256: sha
      )

      // 1. Transient read I/O error retries up to maxAttempts and succeeds on attempt 2.
      let transientOpener = MockRawPartitionOpener(
        backingFile: tempFile,
        transientReadErrorAttemptsRemaining: 1
      )
      let retryRecorder = RetryAttemptRecorder()
      let writer = try NativeRawPartitionWriter(
        deviceOpener: transientOpener,
        chunkBytes: 4_096,
        onReadbackRetry: { retryRecorder.record($0) }
      )
      let receipt = try writer.writeImage(
        source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
        target: target,
        authorization: auth,
        readbackPolicy: .verifyReadback(maxAttempts: 3)
      )
      XCTAssertEqual(receipt.readbackAttempts, 2)
      XCTAssertEqual(retryRecorder.attempts, [1])

      // 2. Completed readback digest mismatch (on-disk corruption) FAILS IMMEDIATELY on attempt 1
      //    with ZERO retries (exact parity with omarchy_asahi.py:2444-2456)!
      let corruptOpener = MockRawPartitionOpener(
        backingFile: tempFile,
        corruptReadAttemptsRemaining: 1
      )
      let mismatchRetries = RetryAttemptRecorder()
      let strictWriter = try NativeRawPartitionWriter(
        deviceOpener: corruptOpener,
        chunkBytes: 4_096,
        onReadbackRetry: { mismatchRetries.record($0) }
      )
      XCTAssertThrowsError(
        try strictWriter.writeImage(
          source: DataRawImageSource(data: imageBytes, expectedSHA256: sha),
          target: target,
          authorization: auth,
          readbackPolicy: .verifyReadback(maxAttempts: 3)
        )
      ) { error in
        guard
          case .readbackDigestMismatch(_, _, let attempts) = error
            as? NativeRawPartitionWriterError
        else {
          return XCTFail("Expected readbackDigestMismatch, got \(error)")
        }
        XCTAssertEqual(attempts, 1)
      }
      XCTAssertTrue(mismatchRetries.attempts.isEmpty)
      XCTAssertEqual(corruptOpener.readOpenCalls, 1)
    }

    func testWriteRejectsInvalidOrUnalignedWriteProgressAndSynchronizeFailure() throws {
      let tempFile = FileManager.default.temporaryDirectory
        .appendingPathComponent("raw-writer-fault-\(UUID().uuidString).img")
      defer { try? FileManager.default.removeItem(at: tempFile) }

      let image = Data(repeating: 0xAA, count: 4_096)
      let sha = SHA256Digest(hashing: image)
      let (target, auth) = makeAuthorizedTarget(
        role: .boot,
        partitionIdentifier: "disk0s6",
        uuid: bootUUID,
        sizeBytes: 4_096,
        expectedBootSHA256: sha
      )

      let zeroProgressOpener = MockRawPartitionOpener(
        backingFile: tempFile,
        forcedWriteReturn: 0
      )
      let writer1 = try NativeRawPartitionWriter(
        deviceOpener: zeroProgressOpener, chunkBytes: 4_096)
      XCTAssertThrowsError(
        try writer1.writeImage(
          source: DataRawImageSource(data: image, expectedSHA256: sha),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .invalidWriteProgress(written: 0, remaining: 4_096)
        )
      }

      // Non-4KiB-aligned short write from a raw device MUST fail closed!
      let unalignedShortOpener = MockRawPartitionOpener(
        backingFile: tempFile,
        maxBytesPerWrite: 137
      )
      let writerUnaligned = try NativeRawPartitionWriter(
        deviceOpener: unalignedShortOpener, chunkBytes: 4_096)
      XCTAssertThrowsError(
        try writerUnaligned.writeImage(
          source: DataRawImageSource(data: image, expectedSHA256: sha),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .invalidWriteProgress(written: 137, remaining: 4_096)
        )
      }

      let syncFailOpener = MockRawPartitionOpener(
        backingFile: tempFile,
        synchronizeErrno: EIO
      )
      let writer2 = try NativeRawPartitionWriter(deviceOpener: syncFailOpener, chunkBytes: 4_096)
      XCTAssertThrowsError(
        try writer2.writeImage(
          source: DataRawImageSource(data: image, expectedSHA256: sha),
          target: target,
          authorization: auth
        )
      ) {
        XCTAssertEqual($0 as? NativeRawPartitionWriterError, .synchronizeFailed(EIO))
      }
    }

    func testDefaultPreWriteReceiptMatchesRemovalInterruptedInstallAndRejectsSymlinks() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("receipts-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let bootDigest = SHA256Digest(hashing: Data("boot".utf8))
      let rootDigest = SHA256Digest(hashing: Data("root".utf8))
      let receipt = PreWritePartitionReceipt(
        planDigest: validPlanDigest,
        partitions: [
          .init(
            role: .stub,
            partitionIdentifier: "disk0s4",
            uuid: stubUUID,
            offsetBytes: 100_000_000,
            sizeBytes: 2_500_000_000
          ),
          .init(
            role: .efi,
            partitionIdentifier: "disk0s5",
            uuid: efiUUID,
            offsetBytes: 2_600_000_000,
            sizeBytes: 524_288_000
          ),
          .init(
            role: .boot,
            partitionIdentifier: "disk0s6",
            uuid: bootUUID,
            offsetBytes: 3_124_288_000,
            sizeBytes: 2_147_483_648,
            expectedSHA256: bootDigest
          ),
          .init(
            role: .root,
            partitionIdentifier: "disk0s7",
            uuid: rootUUID,
            offsetBytes: 5_271_771_648,
            sizeBytes: 49_728_228_352,
            expectedSHA256: rootDigest
          ),
        ]
      )
      try receipt.validate(planOffset: 100_000_000, planLength: 55_000_000_000)

      // Default writeAtomically(to:) MUST produce the exact RemovalInterruptedInstall schema!
      let defaultRemovalURL = tempDir.appendingPathComponent("journal.partitions.receipt")
      try receipt.writeAtomically(to: defaultRemovalURL)
      let removalBytes = try Data(contentsOf: defaultRemovalURL)
      let parsedLegacy = try LegacyAsahiReceiptReader.readLegacyPartitionReceipt(
        underJournalDirectory: tempDir,
        fileName: "journal.partitions.receipt"
      )
      XCTAssertEqual(parsedLegacy.planDigest, validPlanDigest)
      XCTAssertEqual(parsedLegacy.partitions.map(\.uuid), receipt.partitions.map(\.uuid))

      // Prove byte-level compatibility with OmarchyRemovalRecognition's RemovalInterruptedInstall.parse.
      let targetEvidence = try NativeTargetPartitioner.encodeTargetEvidence(
        planDigest: validPlanDigest,
        stub: StoragePartition(
          identifier: "disk0s4",
          uuid: stubUUID,
          contentType: "Apple_APFS",
          offsetBytes: 100_000_000,
          sizeBytes: 2_500_000_000
        )
      )
      let targetDigest = SHA256Digest(hashing: targetEvidence).rawValue
      let transcriptLines = [
        #"{"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#,
        #"{"schema_version":1,"sequence":2,"type":"inventory","payload":{}}"#,
        #"{"schema_version":1,"sequence":3,"type":"plan","payload":{"plan_digest":"\#(validPlanDigest)","offset_bytes":100000000,"length_bytes":55000000000,"engine_version":"0.7.15-omarchy.20261219.abcdef012345"}}"#,
        #"{"schema_version":1,"sequence":4,"type":"event","payload":{"plan_digest":"\#(validPlanDigest)","name":"apfs_preparation_started"}}"#,
        #"{"schema_version":1,"sequence":5,"type":"checkpoint","payload":{"plan_digest":"\#(validPlanDigest)","identifier":"apfs-target-prepared","phase":"apfs_preparation","evidence_digest":"\#(targetDigest)"}}"#,
        #"{"schema_version":1,"sequence":6,"type":"event","payload":{"plan_digest":"\#(validPlanDigest)","name":"stub_and_esp_started"}}"#,
      ]
      let transcriptData = Data((transcriptLines.joined(separator: "\n") + "\n").utf8)
      let interrupted = try XCTUnwrap(
        RemovalInterruptedInstall.parse(
          transcript: transcriptData,
          target: targetEvidence,
          receipt: removalBytes
        )
      )
      XCTAssertEqual(interrupted.partitions?.map(\.uuid), receipt.partitions.map(\.uuid))
      XCTAssertEqual(interrupted.partitions?.map(\.offset), receipt.partitions.map(\.offsetBytes))
      XCTAssertEqual(interrupted.partitions?.map(\.size), receipt.partitions.map(\.sizeBytes))

      // Extended pre-write receipt round-trips cleanly via writeExtendedAtomically/readExtended.
      let extendedURL = tempDir.appendingPathComponent("prewrite.extended.json")
      try receipt.writeExtendedAtomically(to: extendedURL)
      XCTAssertEqual(try PreWritePartitionReceipt.readExtended(from: extendedURL), receipt)

      // Symlink target must be rejected fail-closed.
      let linkURL = tempDir.appendingPathComponent("symlink.receipt")
      try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: extendedURL)
      XCTAssertThrowsError(try receipt.writeAtomically(to: linkURL)) {
        XCTAssertEqual($0 as? NativeRawPartitionWriterError, .unsafeReceiptPath(linkURL.path))
      }
      XCTAssertThrowsError(try PreWritePartitionReceipt.readExtended(from: linkURL)) {
        XCTAssertEqual(
          $0 as? NativeRawPartitionWriterError,
          .unsafeReceiptPath("symlink.receipt")
        )
      }
    }

    func testLegacyAsahiReceiptReadersParseAndEnforceDescriptorRelativeSymlinkContainment() throws {
      let espRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-legacy-\(UUID().uuidString)", isDirectory: true)
      let asahiDir = espRoot.appendingPathComponent("asahi", isDirectory: true)
      try FileManager.default.createDirectory(at: asahiDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: espRoot) }

      let stubInfoJSON = Data(
        """
        {"vgid":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","system_volume_uuid":"11111111-2222-4333-8444-555555555555","version":"14.8.3"}
        """.utf8
      )
      try stubInfoJSON.write(to: asahiDir.appendingPathComponent("stub_info.json"))

      let logText = """
        INFO: Starting install
        INFO: New partition: Partition(name='disk0s4', offset=1000, size=2500000000, free=False, type='Apple_APFS', uuid='11111111-1111-4111-8111-111111111111', info={})
        INFO: New partition: Partition(name='disk0s5', offset=2500001000, size=500000000, free=False, type='EFI', uuid='22222222-2222-4222-8222-222222222222', info={})
        """
      try Data(logText.utf8).write(to: asahiDir.appendingPathComponent("installer.log"))

      let stubInfo = try LegacyAsahiReceiptReader.readStubInfo(underESPRoot: espRoot)
      XCTAssertEqual(stubInfo.volumeGroupUUID, "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE")
      XCTAssertEqual(stubInfo.systemVolumeUUID, "11111111-2222-4333-8444-555555555555")
      XCTAssertEqual(stubInfo.version, "14.8.3")

      let entries = try LegacyAsahiReceiptReader.readInstallerLog(underESPRoot: espRoot)
      XCTAssertEqual(entries.count, 2)
      XCTAssertEqual(entries[0].name, "disk0s4")
      XCTAssertEqual(entries[0].contentType, "Apple_APFS")
      XCTAssertEqual(entries[1].uuid, "22222222-2222-4222-8222-222222222222")

      // Symlinked asahi/ directory MUST be rejected fail-closed!
      let symlinkESP = FileManager.default.temporaryDirectory
        .appendingPathComponent("esp-symlink-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: symlinkESP, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: symlinkESP) }
      try FileManager.default.createSymbolicLink(
        at: symlinkESP.appendingPathComponent("asahi"),
        withDestinationURL: asahiDir
      )
      XCTAssertThrowsError(try LegacyAsahiReceiptReader.readStubInfo(underESPRoot: symlinkESP))
      XCTAssertThrowsError(try LegacyAsahiReceiptReader.readInstallerLog(underESPRoot: symlinkESP))
      XCTAssertThrowsError(
        try LegacyAsahiReceiptReader.readStubInfo(
          at: symlinkESP.appendingPathComponent("asahi/stub_info.json")
        )
      )
      XCTAssertThrowsError(
        try LegacyAsahiReceiptReader.readInstallerLog(
          at: symlinkESP.appendingPathComponent("asahi/installer.log")
        )
      )

      // Duplicate UUID and malformed record fail closed
      XCTAssertThrowsError(try LegacyAsahiReceiptReader.parseStubInfo(Data("{}".utf8)))
      let duplicateLog =
        logText + "\n" + """
          INFO: New partition: Partition(name='disk0s6', offset=3000001000, size=500000000, free=False, type='Linux Filesystem', uuid='22222222-2222-4222-8222-222222222222')
          """
      XCTAssertThrowsError(try LegacyAsahiReceiptReader.parseInstallerLog(Data(duplicateLog.utf8)))
      let brokenLog = "INFO: New partition: Partition(name='disk0s4', corrupt)"
      XCTAssertThrowsError(try LegacyAsahiReceiptReader.parseInstallerLog(Data(brokenLog.utf8)))
    }

    private func makeAuthorizedTarget(
      role: RawImagePartitionRole,
      partitionIdentifier: String,
      uuid: String,
      sizeBytes: UInt64,
      expectedBootSHA256: SHA256Digest? = nil,
      expectedRootSHA256: SHA256Digest? = nil
    ) -> (RawPartitionTarget, RawPartitionWriteAuthorization) {
      let bootSize: UInt64 = partitionIdentifier == "disk0s6" ? sizeBytes : 1_000_341_504
      let rootSize: UInt64 = partitionIdentifier == "disk0s7" ? sizeBytes : 50_000_000_000
      let bootOffset: UInt64 = 3_100_170_752
      let rootOffset: UInt64 = bootOffset + bootSize
      let receipt = PreWritePartitionReceipt(
        planDigest: validPlanDigest,
        partitions: [
          .init(
            role: .stub,
            partitionIdentifier: "disk0s4",
            uuid: stubUUID,
            offsetBytes: 100_000_000,
            sizeBytes: 2_500_000_000
          ),
          .init(
            role: .efi,
            partitionIdentifier: "disk0s5",
            uuid: efiUUID,
            offsetBytes: 2_600_000_000,
            sizeBytes: 500_170_752
          ),
          .init(
            role: .boot,
            partitionIdentifier: "disk0s6",
            uuid: bootUUID,
            offsetBytes: bootOffset,
            sizeBytes: bootSize,
            expectedSHA256: expectedBootSHA256
          ),
          .init(
            role: .root,
            partitionIdentifier: "disk0s7",
            uuid: rootUUID,
            offsetBytes: rootOffset,
            sizeBytes: rootSize,
            expectedSHA256: expectedRootSHA256
          ),
        ]
      )
      var liveMap = [String: StoragePartition]()
      for record in receipt.partitions {
        let contentType: String
        switch record.role {
        case .stub: contentType = "Apple_APFS"
        case .efi: contentType = "EFI"
        case .boot, .root: contentType = "Linux Filesystem"
        }
        liveMap[record.partitionIdentifier] = StoragePartition(
          identifier: record.partitionIdentifier,
          uuid: record.uuid,
          contentType: contentType,
          offsetBytes: record.offsetBytes,
          sizeBytes: record.sizeBytes
        )
      }
      let verifier = MockLivePartitionVerifier(partitions: liveMap)
      return (
        RawPartitionTarget(
          partitionIdentifier: partitionIdentifier,
          partitionUUID: uuid,
          partitionSizeBytes: sizeBytes
        ),
        RawPartitionWriteAuthorization(role: role, receipt: receipt, liveVerifier: verifier)
      )
    }

    private func makePatternData(count: Int) -> Data {
      var bytes = [UInt8](repeating: 0, count: count)
      for i in 0..<count {
        bytes[i] = UInt8((i &* 31 &+ 17) & 0xFF)
      }
      return Data(bytes)
    }
  }

  private struct MockLivePartitionVerifier: LivePartitionIdentityVerifying {
    let partitions: [String: StoragePartition]

    func verifyLivePartition(partitionIdentifier: String) throws -> StoragePartition {
      guard let partition = partitions[partitionIdentifier] else {
        throw NativeRawPartitionWriterError.livePartitionIdentityMismatch(partitionIdentifier)
      }
      return partition
    }
  }

  private final class RetryAttemptRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded = [Int]()

    func record(_ attempt: Int) {
      lock.withLock { recorded.append(attempt) }
    }

    var attempts: [Int] {
      lock.withLock { recorded }
    }
  }

  private final class MockRawPartitionOpener: RawPartitionDeviceOpening, @unchecked Sendable {
    let backingFile: URL
    let maxBytesPerWrite: Int?
    let forcedWriteReturn: Int?
    let synchronizeErrno: Int32?

    private let lock = NSLock()
    private var corruptReadsLeft: Int
    private var transientReadErrorsLeft: Int
    private(set) var writeCalls = 0
    private(set) var writeBufferSizes = [Int]()
    private(set) var writeOpenCalls = 0
    private(set) var synchronizeCalls = 0
    private(set) var readOpenCalls = 0
    private(set) var synchronizedBeforeReadback = false

    init(
      backingFile: URL,
      maxBytesPerWrite: Int? = nil,
      forcedWriteReturn: Int? = nil,
      synchronizeErrno: Int32? = nil,
      corruptReadAttemptsRemaining: Int = 0,
      transientReadErrorAttemptsRemaining: Int = 0
    ) {
      self.backingFile = backingFile
      self.maxBytesPerWrite = maxBytesPerWrite
      self.forcedWriteReturn = forcedWriteReturn
      self.synchronizeErrno = synchronizeErrno
      self.corruptReadsLeft = corruptReadAttemptsRemaining
      self.transientReadErrorsLeft = transientReadErrorAttemptsRemaining
    }

    func openRawDevice(
      partitionIdentifier: String,
      writable: Bool
    ) throws -> any RawPartitionDeviceHandle {
      guard NativeRawPartitionWriter.isValidPartitionIdentifier(partitionIdentifier) else {
        throw NativeRawPartitionWriterError.invalidPartitionIdentifier(partitionIdentifier)
      }
      let flags =
        writable
        ? (O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)
        : (O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      let fd = Darwin.open(backingFile.path, flags, 0o600)
      guard fd >= 0 else {
        throw NativeRawPartitionWriterError.openFailed(backingFile.path, errno)
      }
      let (corruptThisRead, failThisRead): (Bool, Bool) = lock.withLock {
        if writable {
          writeOpenCalls += 1
          return (false, false)
        }
        readOpenCalls += 1
        if synchronizeCalls > 0 {
          synchronizedBeforeReadback = true
        }
        if transientReadErrorsLeft > 0 {
          transientReadErrorsLeft -= 1
          return (false, true)
        }
        if corruptReadsLeft > 0 {
          corruptReadsLeft -= 1
          return (true, false)
        }
        return (false, false)
      }
      return MockRawPartitionHandle(
        descriptor: fd,
        opener: self,
        corruptFirstByteOnRead: corruptThisRead,
        failReadWithEIO: failThisRead
      )
    }

    func recordWriteCall(bufferCount: Int) {
      lock.withLock {
        writeCalls += 1
        writeBufferSizes.append(bufferCount)
      }
    }

    func recordSynchronizeCall() {
      lock.withLock { synchronizeCalls += 1 }
    }
  }

  private final class MockRawPartitionHandle: RawPartitionDeviceHandle {
    private var descriptor: Int32
    private let opener: MockRawPartitionOpener
    private var corruptFirstByte: Bool
    private var failReadWithEIO: Bool

    init(
      descriptor: Int32,
      opener: MockRawPartitionOpener,
      corruptFirstByteOnRead: Bool,
      failReadWithEIO: Bool
    ) {
      self.descriptor = descriptor
      self.opener = opener
      self.corruptFirstByte = corruptFirstByteOnRead
      self.failReadWithEIO = failReadWithEIO
    }

    deinit {
      if descriptor >= 0 { Darwin.close(descriptor) }
    }

    func writeChunk(_ buffer: UnsafeRawBufferPointer) throws -> Int {
      opener.recordWriteCall(bufferCount: buffer.count)
      if let forced = opener.forcedWriteReturn {
        return forced
      }
      let limit = opener.maxBytesPerWrite.map { min($0, buffer.count) } ?? buffer.count
      let written = Darwin.write(descriptor, buffer.baseAddress!, limit)
      if written < 0 {
        throw NativeRawPartitionWriterError.writeFailed(errno)
      }
      return written
    }

    func readChunk(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
      if failReadWithEIO {
        failReadWithEIO = false
        throw NativeRawPartitionWriterError.readFailed(EIO)
      }
      let count = Darwin.read(descriptor, buffer.baseAddress!, buffer.count)
      if count < 0 {
        throw NativeRawPartitionWriterError.readFailed(errno)
      }
      if count > 0, corruptFirstByte {
        corruptFirstByte = false
        buffer.storeBytes(of: buffer.load(as: UInt8.self) ^ 0xFF, as: UInt8.self)
      }
      return count
    }

    func synchronize() throws {
      opener.recordSynchronizeCall()
      if let code = opener.synchronizeErrno {
        throw NativeRawPartitionWriterError.synchronizeFailed(code)
      }
      guard Darwin.fsync(descriptor) == 0 else {
        throw NativeRawPartitionWriterError.synchronizeFailed(errno)
      }
    }

    func close() throws {
      guard descriptor >= 0 else { return }
      let fd = descriptor
      descriptor = -1
      guard Darwin.close(fd) == 0 else {
        throw NativeRawPartitionWriterError.closeFailed(errno)
      }
    }
  }
#endif
